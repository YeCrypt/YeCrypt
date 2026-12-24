//! Windows Startup & Persistence Audit (Registry Run, Startup Folders, Scheduled Tasks).
//!
//! Verifies Authenticode signatures and BLAKE3 hashes, and alerts via the
//! Notification Center when a new unsigned persistence entry appears.

use std::collections::{HashMap, HashSet};
use std::fs;
use std::io::Read;
use std::path::{Path, PathBuf};
use std::sync::Mutex;
use std::time::Duration;

use serde::{Deserialize, Serialize};
use tauri::{AppHandle, Manager, State};

use crate::error::{Result, YeCryptError};

const STATE_FILE: &str = "startup-audit.json";
const MAX_HASH_BYTES: u64 = 64 * 1024 * 1024;

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct StartupEntry {
    pub id: String,
    pub source: String, // "Registry Run" | "Startup Folder" | "Scheduled Task"
    pub location: String,
    pub name: String,
    pub command: String,
    pub executable_path: Option<String>,
    pub exists: bool,
    pub blake3: Option<String>,
    pub signature_status: String, // "Valid" | "NotSigned" | "Invalid" | "Unknown"
    pub signer: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct StartupAlert {
    pub id: String,
    pub detected_at: String,
    pub source: String,
    pub name: String,
    pub location: String,
    pub command: String,
    pub signature_status: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
struct StartupPersisted {
    enabled: bool,
    interval_seconds: u64,
    known_keys: HashSet<String>,
    last_scan_at: Option<String>,
    alerts: Vec<StartupAlert>,
}

impl Default for StartupPersisted {
    fn default() -> Self {
        Self {
            enabled: false,
            interval_seconds: 300,
            known_keys: HashSet::new(),
            last_scan_at: None,
            alerts: Vec::new(),
        }
    }
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct StartupAuditStatus {
    pub enabled: bool,
    pub interval_seconds: u64,
    pub baseline_count: usize,
    pub last_scan_at: Option<String>,
    pub alerts: Vec<StartupAlert>,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct StartupAuditReport {
    pub scanned_at: String,
    pub total: usize,
    pub signed_valid: usize,
    pub unsigned_or_invalid: usize,
    pub entries: Vec<StartupEntry>,
    pub status: StartupAuditStatus,
}

pub struct StartupAuditState {
    path: PathBuf,
    inner: Mutex<StartupPersisted>,
}

impl StartupAuditState {
    pub fn load(dir: PathBuf) -> Self {
        let path = dir.join(STATE_FILE);
        let data: StartupPersisted = fs::read_to_string(&path)
            .ok()
            .and_then(|s| serde_json::from_str(&s).ok())
            .unwrap_or_default();
        Self {
            path,
            inner: Mutex::new(data),
        }
    }

    fn save_locked(&self, data: &StartupPersisted) {
        if let Some(parent) = self.path.parent() {
            let _ = fs::create_dir_all(parent);
        }
        if let Ok(json) = serde_json::to_string_pretty(data) {
            let _ = fs::write(&self.path, json);
        }
    }

    fn status(&self) -> StartupAuditStatus {
        let g = self.inner.lock().map(|d| d.clone()).unwrap_or_default();
        StartupAuditStatus {
            enabled: g.enabled,
            interval_seconds: g.interval_seconds,
            baseline_count: g.known_keys.len(),
            last_scan_at: g.last_scan_at,
            alerts: g.alerts,
        }
    }
}

fn run_hidden(program: &str, args: &[&str]) -> Option<String> {
    let mut cmd = std::process::Command::new(program);
    cmd.args(args);
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        cmd.creation_flags(0x08000000);
    }
    let out = cmd.output().ok()?;
    let txt = String::from_utf8_lossy(&out.stdout).to_string();
    if txt.trim().is_empty() {
        None
    } else {
        Some(txt)
    }
}

fn expand_env_vars(input: &str) -> String {
    let mut out = input.to_string();
    for var in [
        "SystemRoot",
        "windir",
        "ProgramFiles",
        "ProgramFiles(x86)",
        "ProgramData",
        "LOCALAPPDATA",
        "APPDATA",
        "USERPROFILE",
        "COMSPEC",
    ] {
        if let Some(val) = std::env::var_os(var) {
            let needle = format!("%{var}%");
            let val_s = val.to_string_lossy();
            // Case-insensitive replace
            let mut lower = out.to_ascii_lowercase();
            let needle_l = needle.to_ascii_lowercase();
            while let Some(idx) = lower.find(&needle_l) {
                out.replace_range(idx..idx + needle.len(), &val_s);
                lower = out.to_ascii_lowercase();
            }
        }
    }
    out
}

fn resolve_executable(command: &str) -> Option<String> {
    let expanded = expand_env_vars(command.trim());
    if expanded.is_empty() {
        return None;
    }
    let candidate = if let Some(rest) = expanded.strip_prefix('"') {
        rest.split('"').next().unwrap_or("").trim().to_string()
    } else {
        // Try splitting at known executable extensions first (handles unquoted spaces like `C:\Program Files\App\app.exe --arg`)
        let lower = expanded.to_ascii_lowercase();
        let mut found: Option<String> = None;
        for ext in [".exe", ".bat", ".cmd", ".ps1", ".vbs", ".msc", ".dll"] {
            if let Some(pos) = lower.find(ext) {
                let end = pos + ext.len();
                let after = expanded.as_bytes().get(end).copied();
                if after.is_none() || after == Some(b' ') || after == Some(b'\t') {
                    found = Some(expanded[..end].trim().to_string());
                    break;
                }
            }
        }
        found.unwrap_or_else(|| expanded.split_whitespace().next().unwrap_or("").to_string())
    };

    if candidate.is_empty() {
        return None;
    }
    let p = Path::new(&candidate);
    if p.is_file() {
        return Some(candidate);
    }
    // Check System32 if bare executable name like `cmd.exe` or `powershell.exe`
    if !candidate.contains('\\') && !candidate.contains('/') {
        if let Some(sys) = std::env::var_os("SystemRoot") {
            let sys32 = PathBuf::from(sys).join("System32").join(&candidate);
            if sys32.is_file() {
                return Some(sys32.display().to_string());
            }
        }
    }
    Some(candidate)
}

pub(crate) fn hash_blake3(path: &str) -> Option<String> {
    let p = Path::new(path);
    let meta = fs::metadata(p).ok()?;
    if !meta.is_file() || meta.len() > MAX_HASH_BYTES {
        return None;
    }
    let mut f = fs::File::open(p).ok()?;
    let mut hasher = blake3::Hasher::new();
    let mut buf = [0u8; 64 * 1024];
    loop {
        let n = f.read(&mut buf).ok()?;
        if n == 0 {
            break;
        }
        hasher.update(&buf[..n]);
    }
    Some(hasher.finalize().to_hex().to_string())
}

pub(crate) fn batch_authenticode(paths: &[String]) -> HashMap<String, (String, Option<String>)> {
    let mut map = HashMap::new();
    if paths.is_empty() {
        return map;
    }
    // Write paths to a temporary file so PowerShell doesn't hit command-line escaping issues
    let tmp = std::env::temp_dir().join(format!(
        "yec-sigcheck-{}-{}.txt",
        std::process::id(),
        chrono::Utc::now().timestamp_millis()
    ));
    let joined = paths.join("\n");
    if fs::write(&tmp, joined.as_bytes()).is_err() {
        return map;
    }
    let ps_script = format!(
        "$ErrorActionPreference='SilentlyContinue'; Get-Content -LiteralPath '{}' | ForEach-Object {{ $p=$_; if (Test-Path -LiteralPath $p) {{ $s=Get-AuthenticodeSignature -LiteralPath $p; $sub=if($s.SignerCertificate){{$s.SignerCertificate.Subject}}else{{''}}; [PSCustomObject]@{{path=$p;status=[string]$s.Status;signer=$sub}} }} }} | ConvertTo-Json -Compress",
        tmp.display().to_string().replace('\'', "''")
    );
    let out = run_hidden("powershell", &["-NoProfile", "-NonInteractive", "-Command", &ps_script]);
    let _ = fs::remove_file(&tmp);

    let Some(raw) = out else {
        return map;
    };
    let Ok(val) = serde_json::from_str::<serde_json::Value>(raw.trim()) else {
        return map;
    };
    let items: Vec<&serde_json::Value> = match val.as_array() {
        Some(arr) => arr.iter().collect(),
        None if val.is_object() => vec![&val],
        _ => Vec::new(),
    };
    for item in items {
        let Some(p) = item.get("path").and_then(|v| v.as_str()) else {
            continue;
        };
        let status_raw = item.get("status").and_then(|v| v.as_str()).unwrap_or("Unknown");
        let status = match status_raw {
            "Valid" => "Valid",
            "NotSigned" => "NotSigned",
            "UnknownError" => "Unknown",
            _ => "Invalid",
        }
        .to_string();
        let signer = item
            .get("signer")
            .and_then(|v| v.as_str())
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(|s| {
                // Extract CN=... for readability
                s.split(',')
                    .find(|part| part.trim().starts_with("CN="))
                    .map(|cn| cn.trim().trim_start_matches("CN=").to_string())
                    .unwrap_or_else(|| s.to_string())
            });
        map.insert(p.to_string(), (status, signer));
    }
    map
}

fn collect_registry_run() -> Vec<(String, String, String, String)> {
    let mut out = Vec::new();
    let keys = [
        r"HKCU\Software\Microsoft\Windows\CurrentVersion\Run",
        r"HKCU\Software\Microsoft\Windows\CurrentVersion\RunOnce",
        r"HKLM\Software\Microsoft\Windows\CurrentVersion\Run",
        r"HKLM\Software\Microsoft\Windows\CurrentVersion\RunOnce",
        r"HKLM\Software\WOW6432Node\Microsoft\Windows\CurrentVersion\Run",
    ];
    for key in keys {
        let Some(raw) = run_hidden("reg", &["query", key]) else {
            continue;
        };
        for line in raw.lines() {
            let trimmed = line.trim();
            if trimmed.is_empty() || trimmed.starts_with("HKEY_") || trimmed.starts_with("End of") {
                continue;
            }
            // Format: `<name>    REG_SZ    <command>`
            for reg_type in ["REG_SZ", "REG_EXPAND_SZ"] {
                if let Some((left, right)) = trimmed.split_once(reg_type) {
                    let name = left.trim().to_string();
                    let cmd = right.trim().to_string();
                    if !name.is_empty() && !cmd.is_empty() {
                        out.push(("Registry Run".into(), key.into(), name, cmd));
                    }
                    break;
                }
            }
        }
    }
    out
}

fn collect_startup_folders() -> Vec<(String, String, String, String)> {
    let mut out = Vec::new();
    let mut dirs = Vec::new();
    if let Some(app) = std::env::var_os("APPDATA") {
        dirs.push(PathBuf::from(app).join(r"Microsoft\Windows\Start Menu\Programs\Startup"));
    }
    if let Some(pd) = std::env::var_os("ProgramData") {
        dirs.push(PathBuf::from(pd).join(r"Microsoft\Windows\Start Menu\Programs\Startup"));
    }
    for dir in dirs {
        let Ok(rd) = fs::read_dir(&dir) else {
            continue;
        };
        for entry in rd.flatten() {
            let p = entry.path();
            if !p.is_file() {
                continue;
            }
            let name = entry.file_name().to_string_lossy().to_string();
            if name.eq_ignore_ascii_case("desktop.ini") {
                continue;
            }
            out.push((
                "Startup Folder".into(),
                dir.display().to_string(),
                name,
                p.display().to_string(),
            ));
        }
    }
    out
}

fn split_csv_line(line: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut cur = String::new();
    let mut in_q = false;
    let mut chars = line.chars().peekable();
    while let Some(c) = chars.next() {
        match c {
            '"' => {
                if in_q && chars.peek() == Some(&'"') {
                    cur.push('"');
                    chars.next();
                } else {
                    in_q = !in_q;
                }
            }
            ',' if !in_q => {
                out.push(cur.clone());
                cur.clear();
            }
            _ => cur.push(c),
        }
    }
    out.push(cur);
    out
}

fn collect_scheduled_tasks() -> Vec<(String, String, String, String)> {
    let mut out = Vec::new();
    let Some(raw) = run_hidden("schtasks", &["/Query", "/FO", "CSV", "/V"]) else {
        return out;
    };
    let mut lines = raw.lines();
    let Some(header_line) = lines.next() else {
        return out;
    };
    let headers: Vec<String> = split_csv_line(header_line)
        .into_iter()
        .map(|h| h.trim().to_ascii_lowercase())
        .collect();
    let idx_name = headers
        .iter()
        .position(|h| h == "taskname" || h.contains("nome da tarefa"))
        .unwrap_or(1);
    let idx_cmd = headers
        .iter()
        .position(|h| h == "task to run" || h.contains("tarefa a ser executada"))
        .unwrap_or(8);

    let mut seen = HashSet::new();
    for line in lines {
        if line.trim().is_empty() {
            continue;
        }
        let cols = split_csv_line(line);
        let Some(task_name) = cols.get(idx_name).map(|s| s.trim().to_string()) else {
            continue;
        };
        if task_name.is_empty()
            || task_name.starts_with(r"\Microsoft\Windows\")
            || task_name == "TaskName"
        {
            continue;
        }
        let Some(cmd) = cols.get(idx_cmd).map(|s| s.trim().to_string()) else {
            continue;
        };
        if cmd.is_empty() || cmd.eq_ignore_ascii_case("N/A") || cmd.starts_with("COM handler") {
            continue;
        }
        if seen.insert(task_name.clone()) {
            out.push(("Scheduled Task".into(), "Task Scheduler".into(), task_name, cmd));
        }
    }
    out
}

fn run_audit_internal(
    state: &StartupAuditState,
    app: Option<&AppHandle>,
    silent_baseline: bool,
) -> StartupAuditReport {
    let mut raw_items = Vec::new();
    raw_items.extend(collect_registry_run());
    raw_items.extend(collect_startup_folders());
    raw_items.extend(collect_scheduled_tasks());

    let mut resolved_paths: Vec<String> = Vec::new();
    let mut prepped = Vec::with_capacity(raw_items.len());
    for (source, location, name, command) in raw_items {
        let exe = resolve_executable(&command);
        let exists = exe.as_deref().is_some_and(|p| Path::new(p).is_file());
        if exists {
            if let Some(ref p) = exe {
                if !resolved_paths.contains(p) {
                    resolved_paths.push(p.clone());
                }
            }
        }
        prepped.push((source, location, name, command, exe, exists));
    }

    let sigs = batch_authenticode(&resolved_paths);
    let mut hash_cache: HashMap<String, Option<String>> = HashMap::new();

    let mut entries = Vec::with_capacity(prepped.len());
    for (source, location, name, command, exe, exists) in prepped {
        let blake3 = if exists {
            if let Some(ref p) = exe {
                hash_cache
                    .entry(p.clone())
                    .or_insert_with(|| hash_blake3(p))
                    .clone()
            } else {
                None
            }
        } else {
            None
        };
        let (signature_status, signer) = exe
            .as_ref()
            .and_then(|p| sigs.get(p).cloned())
            .unwrap_or_else(|| ("Unknown".into(), None));

        let id = format!("{source}|{location}|{name}");
        entries.push(StartupEntry {
            id,
            source,
            location,
            name,
            command,
            executable_path: exe,
            exists,
            blake3,
            signature_status,
            signer,
        });
    }

    entries.sort_by(|a, b| {
        let rank = |s: &str| match s {
            "NotSigned" | "Invalid" => 2,
            "Unknown" => 1,
            _ => 0,
        };
        rank(&b.signature_status)
            .cmp(&rank(&a.signature_status))
            .then_with(|| a.name.to_lowercase().cmp(&b.name.to_lowercase()))
    });

    let now_str = chrono::Local::now().format("%Y-%m-%d %H:%M:%S").to_string();
    let mut new_unsigned = Vec::new();

    let status = {
        let mut g = state.inner.lock().expect("startup audit lock");
        if silent_baseline || g.known_keys.is_empty() {
            g.known_keys = entries.iter().map(|e| e.id.clone()).collect();
            g.last_scan_at = Some(now_str.clone());
            state.save_locked(&g);
        } else {
            for e in &entries {
                if g.known_keys.insert(e.id.clone()) && e.signature_status != "Valid" {
                    let alert = StartupAlert {
                        id: format!("sa-{}-{}", chrono::Utc::now().timestamp_millis(), new_unsigned.len()),
                        detected_at: now_str.clone(),
                        source: e.source.clone(),
                        name: e.name.clone(),
                        location: e.location.clone(),
                        command: e.command.clone(),
                        signature_status: e.signature_status.clone(),
                    };
                    new_unsigned.push(alert.clone());
                    g.alerts.insert(0, alert);
                }
            }
            if g.alerts.len() > 100 {
                g.alerts.truncate(100);
            }
            g.last_scan_at = Some(now_str.clone());
            state.save_locked(&g);
        }

        StartupAuditStatus {
            enabled: g.enabled,
            interval_seconds: g.interval_seconds,
            baseline_count: g.known_keys.len(),
            last_scan_at: g.last_scan_at.clone(),
            alerts: g.alerts.clone(),
        }
    };

    if !new_unsigned.is_empty() {
        if let Some(app_handle) = app {
            let first = &new_unsigned[0];
            crate::notify::notify(
                app_handle,
                crate::notify::Category::UnusualAccess,
                &format!("startup:{}:{}", first.detected_at, new_unsigned.len()),
                "New Unsigned Startup Item",
                &format!(
                    "{} new unsigned persistence item(s) detected (e.g. '{}' in {}).",
                    new_unsigned.len(),
                    first.name,
                    first.source
                ),
            );
        }
    }

    let signed_valid = entries.iter().filter(|e| e.signature_status == "Valid").count();
    let unsigned_or_invalid = entries.len().saturating_sub(signed_valid);

    StartupAuditReport {
        scanned_at: now_str,
        total: entries.len(),
        signed_valid,
        unsigned_or_invalid,
        entries,
        status,
    }
}

pub fn spawn_monitor(app: AppHandle) {
    std::thread::spawn(move || loop {
        let interval = app
            .try_state::<StartupAuditState>()
            .and_then(|s| s.inner.lock().ok().map(|g| (g.enabled, g.interval_seconds)))
            .unwrap_or((false, 300));
        std::thread::sleep(Duration::from_secs(interval.1.clamp(30, 3600)));
        let Some(state) = app.try_state::<StartupAuditState>() else {
            continue;
        };
        let enabled = state.inner.lock().map(|g| g.enabled).unwrap_or(false);
        if !enabled {
            continue;
        }
        let _ = run_audit_internal(&state, Some(&app), false);
    });
}

#[tauri::command]
pub async fn scan_startup_persistence(app: AppHandle) -> Result<StartupAuditReport> {
    tauri::async_runtime::spawn_blocking(move || {
        let state = app
            .try_state::<StartupAuditState>()
            .ok_or_else(|| YeCryptError::InvalidPath("Startup audit state not initialized.".into()))?;
        Ok(run_audit_internal(&state, Some(&app), false))
    })
    .await
    .map_err(|e| YeCryptError::InvalidPath(e.to_string()))?
}

#[tauri::command]
pub async fn rebuild_startup_baseline(app: AppHandle) -> Result<StartupAuditReport> {
    tauri::async_runtime::spawn_blocking(move || {
        let state = app
            .try_state::<StartupAuditState>()
            .ok_or_else(|| YeCryptError::InvalidPath("Startup audit state not initialized.".into()))?;
        Ok(run_audit_internal(&state, None, true))
    })
    .await
    .map_err(|e| YeCryptError::InvalidPath(e.to_string()))?
}

#[tauri::command]
pub fn get_startup_audit_status(state: State<'_, StartupAuditState>) -> StartupAuditStatus {
    state.status()
}

#[tauri::command]
pub fn set_startup_audit_config(
    state: State<'_, StartupAuditState>,
    enabled: bool,
    interval_seconds: u64,
) -> Result<StartupAuditStatus> {
    let mut g = state
        .inner
        .lock()
        .map_err(|_| YeCryptError::PqcError("Startup audit lock poisoned".into()))?;
    g.enabled = enabled;
    g.interval_seconds = interval_seconds.clamp(30, 3600);
    state.save_locked(&g);
    Ok(StartupAuditStatus {
        enabled: g.enabled,
        interval_seconds: g.interval_seconds,
        baseline_count: g.known_keys.len(),
        last_scan_at: g.last_scan_at.clone(),
        alerts: g.alerts.clone(),
    })
}

#[tauri::command]
pub fn clear_startup_alerts(state: State<'_, StartupAuditState>) -> StartupAuditStatus {
    if let Ok(mut g) = state.inner.lock() {
        g.alerts.clear();
        state.save_locked(&g);
    }
    state.status()
}
