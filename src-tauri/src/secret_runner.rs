//! In-memory Secret Runner for Developer Tools UI.
//!
//! Decrypts selected EnvVault projects and API Keys strictly in memory, injects
//! them into a child process environment (without ever writing `.env` plaintext
//! to disk), streams stdout/stderr live via Tauri events, and supports clean
//! process tree termination.

use std::collections::HashMap;
use std::io::{BufRead, BufReader};
use std::path::Path;
use std::process::{Command, Stdio};
use std::sync::Mutex;

use serde::Serialize;
use tauri::{AppHandle, Emitter, State};
use zeroize::Zeroizing;

use crate::env_vault::EnvVault;
use crate::error::{Result, YeCryptError};
use crate::vault::KeyVault;
use crate::vault_items::{VaultItemFields, VaultItemVault};

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct SecretRunnerLogEvent {
    pub run_id: String,
    pub stream: String, // "stdout" | "stderr" | "system"
    pub line: String,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct SecretRunnerExitEvent {
    pub run_id: String,
    pub code: i32,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct SecretRunnerStarted {
    pub run_id: String,
    pub pid: u32,
    pub injected_count: usize,
    pub injected_keys: Vec<String>,
}

pub struct SecretRunnerState {
    active_pids: Mutex<HashMap<String, u32>>,
}

impl Default for SecretRunnerState {
    fn default() -> Self {
        Self {
            active_pids: Mutex::new(HashMap::new()),
        }
    }
}

fn parse_env_lines(content: &str, out: &mut HashMap<String, Zeroizing<String>>) {
    for raw in content.lines() {
        let line = raw.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let line = line.strip_prefix("export ").unwrap_or(line).trim();
        let Some((k, v)) = line.split_once('=') else {
            continue;
        };
        let key = k.trim();
        if key.is_empty() {
            continue;
        }
        let mut val = v.trim().to_string();
        if (val.starts_with('"') && val.ends_with('"') && val.len() >= 2)
            || (val.starts_with('\'') && val.ends_with('\'') && val.len() >= 2)
        {
            val = val[1..val.len() - 1].to_string();
        }
        out.insert(key.to_string(), Zeroizing::new(val));
    }
}

fn sanitize_env_prefix(label: &str) -> String {
    let mut s: String = label
        .trim()
        .to_ascii_uppercase()
        .chars()
        .map(|c| if c.is_ascii_alphanumeric() { c } else { '_' })
        .collect();
    while s.contains("__") {
        s = s.replace("__", "_");
    }
    s.trim_matches('_').to_string()
}

#[tauri::command]
pub async fn start_secret_runner(
    app: AppHandle,
    state: State<'_, SecretRunnerState>,
    env_vault: State<'_, EnvVault>,
    item_vault: State<'_, VaultItemVault>,
    key_vault: State<'_, KeyVault>,
    working_dir: String,
    command: String,
    env_entry_ids: Vec<String>,
    api_key_ids: Vec<String>,
    entry_passphrase: String,
    key_passphrase: Option<String>,
    clean_env: bool,
) -> Result<SecretRunnerStarted> {
    let cmd_str = command.trim().to_string();
    if cmd_str.is_empty() {
        return Err(YeCryptError::InvalidPath("Command cannot be empty.".into()));
    }
    let wd = Path::new(working_dir.trim());
    if !wd.is_dir() {
        return Err(YeCryptError::InvalidPath(format!(
            "Working directory does not exist: {working_dir}"
        )));
    }

    let mut env_map: HashMap<String, Zeroizing<String>> = HashMap::new();
    let kpass = key_passphrase.as_deref().filter(|s| !s.is_empty());

    // 1. Decrypt selected EnvVault projects in memory
    for eid in &env_entry_ids {
        let meta = env_vault
            .list_metadata()?
            .into_iter()
            .find(|m| m.id == *eid)
            .ok_or_else(|| YeCryptError::InvalidPath(format!("Env project not found: {eid}")))?;
        let key_rec = key_vault.get(&meta.key_id)?;
        let dec = env_vault.decrypt_entry(eid, &key_rec, kpass, &entry_passphrase)?;
        parse_env_lines(&dec.content, &mut env_map);
    }

    // 2. Decrypt selected API Keys in memory
    for aid in &api_key_ids {
        let meta = item_vault
            .list_metadata()?
            .into_iter()
            .find(|m| m.id == *aid)
            .ok_or_else(|| YeCryptError::InvalidPath(format!("API key item not found: {aid}")))?;
        let key_rec = key_vault.get(&meta.key_id)?;
        let dec = item_vault.decrypt_item(aid, &key_rec, kpass, &entry_passphrase)?;
        if let VaultItemFields::ApiKey {
            service,
            key_value,
            secret_value,
            license_key,
            ..
        } = dec.fields
        {
            let prefix = sanitize_env_prefix(if !service.trim().is_empty() {
                &service
            } else {
                &dec.title
            });
            let prefix = if prefix.is_empty() {
                "YEC_API".to_string()
            } else {
                prefix
            };
            if !key_value.is_empty() {
                env_map.insert(format!("{prefix}_KEY"), Zeroizing::new(key_value));
            }
            if !secret_value.is_empty() {
                env_map.insert(format!("{prefix}_SECRET"), Zeroizing::new(secret_value));
            }
            if !license_key.is_empty() {
                env_map.insert(format!("{prefix}_LICENSE"), Zeroizing::new(license_key));
            }
        }
    }

    let mut injected_keys: Vec<String> = env_map.keys().cloned().collect();
    injected_keys.sort();
    let injected_count = injected_keys.len();

    #[cfg(windows)]
    let mut cmd = {
        use std::os::windows::process::CommandExt;
        const CREATE_NO_WINDOW: u32 = 0x08000000;
        let mut c = Command::new("cmd.exe");
        c.args(["/C", &cmd_str]);
        c.creation_flags(CREATE_NO_WINDOW);
        c
    };

    #[cfg(not(windows))]
    let mut cmd = {
        let mut c = Command::new("sh");
        c.args(["-c", &cmd_str]);
        c
    };

    cmd.current_dir(wd)
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());

    if clean_env {
        cmd.env_clear();
        for keep in [
            "PATH",
            "Path",
            "SYSTEMROOT",
            "SystemRoot",
            "COMSPEC",
            "ComSpec",
            "TEMP",
            "TMP",
            "USERPROFILE",
            "HOME",
            "PATHEXT",
        ] {
            if let Ok(v) = std::env::var(keep) {
                cmd.env(keep, v);
            }
        }
    }

    for (k, v) in &env_map {
        cmd.env(k, v.as_str());
    }

    let mut child = cmd
        .spawn()
        .map_err(|e| YeCryptError::InvalidPath(format!("Failed to start command: {e}")))?;

    // Secrets are no longer needed in our process once inherited by child
    env_map.clear();

    let pid = child.id();
    let run_id = format!("run-{}-{}", chrono::Utc::now().timestamp_millis(), pid);

    if let Ok(mut map) = state.active_pids.lock() {
        map.insert(run_id.clone(), pid);
    }

    let stdout = child.stdout.take();
    let stderr = child.stderr.take();

    let app_out = app.clone();
    let rid_out = run_id.clone();
    if let Some(so) = stdout {
        std::thread::spawn(move || {
            let reader = BufReader::new(so);
            for line in reader.lines().map_while(|l| l.ok()) {
                let _ = app_out.emit(
                    "secret-runner://log",
                    SecretRunnerLogEvent {
                        run_id: rid_out.clone(),
                        stream: "stdout".into(),
                        line,
                    },
                );
            }
        });
    }

    let app_err = app.clone();
    let rid_err = run_id.clone();
    if let Some(se) = stderr {
        std::thread::spawn(move || {
            let reader = BufReader::new(se);
            for line in reader.lines().map_while(|l| l.ok()) {
                let _ = app_err.emit(
                    "secret-runner://log",
                    SecretRunnerLogEvent {
                        run_id: rid_err.clone(),
                        stream: "stderr".into(),
                        line,
                    },
                );
            }
        });
    }

    let app_wait = app.clone();
    let rid_wait = run_id.clone();
    std::thread::spawn(move || {
        let code = child
            .wait()
            .ok()
            .and_then(|s| s.code())
            .unwrap_or(-1);
        if let Some(st) = tauri::Manager::try_state::<SecretRunnerState>(&app_wait) {
            if let Ok(mut map) = st.active_pids.lock() {
                map.remove(&rid_wait);
            }
        }
        let _ = app_wait.emit(
            "secret-runner://exit",
            SecretRunnerExitEvent {
                run_id: rid_wait,
                code,
            },
        );
    });

    Ok(SecretRunnerStarted {
        run_id,
        pid,
        injected_count,
        injected_keys,
    })
}

#[tauri::command]
pub fn stop_secret_runner(state: State<'_, SecretRunnerState>, run_id: String) -> Result<()> {
    let pid = state
        .active_pids
        .lock()
        .map_err(|_| YeCryptError::PqcError("Runner lock poisoned".into()))?
        .remove(&run_id);

    let Some(pid) = pid else {
        return Ok(());
    };

    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        const CREATE_NO_WINDOW: u32 = 0x08000000;
        let _ = Command::new("taskkill")
            .args(["/PID", &pid.to_string(), "/T", "/F"])
            .creation_flags(CREATE_NO_WINDOW)
            .output();
    }

    Ok(())
}
