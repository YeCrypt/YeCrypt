//! Native Windows OpenSSH Agent (`\\.\pipe\openssh-ssh-agent`).
//!
//! Serves Ed25519 keys unlocked in YeCrypt's FileVault directly over the standard
//! Windows OpenSSH named pipe so `git`, `ssh`, `scp`, and VS Code can authenticate
//! or sign commits without writing private keys to `%USERPROFILE%\.ssh`.

use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::thread;

use base64::engine::general_purpose::STANDARD as B64;
use base64::Engine;
use ed25519_dalek::{Signer, SigningKey};
use serde::{Deserialize, Serialize};
use tauri::{AppHandle, Manager, State};
use zeroize::Zeroizing;

use crate::access_log::AccessLog;
use crate::error::{Result, YeCryptError};
use crate::file_vault::{decrypt_entry_logged, extract_ed25519_seed_from_openssh, FileVault, KIND_SSH};
use crate::vault::KeyVault;

pub const DEFAULT_PIPE_NAME: &str = r"\\.\pipe\openssh-ssh-agent";

const SSH_AGENT_FAILURE: u8 = 5;
const SSH_AGENT_SUCCESS: u8 = 6;
const SSH_AGENTC_REQUEST_IDENTITIES: u8 = 11;
const SSH_AGENT_IDENTITIES_ANSWER: u8 = 12;
const SSH_AGENTC_SIGN_REQUEST: u8 = 13;
const SSH_AGENT_SIGN_RESPONSE: u8 = 14;
const SSH_AGENTC_REMOVE_IDENTITY: u8 = 18;
const SSH_AGENTC_REMOVE_ALL_IDENTITIES: u8 = 19;

#[derive(Clone)]
struct LoadedSshKey {
    entry_id: String,
    label: String,
    fingerprint: String,
    public_blob: Vec<u8>,
    seed: Zeroizing<[u8; 32]>,
    comment: String,
    confirm_each_use: bool,
    loaded_at: String,
    sign_count: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct LoadedSshKeyInfo {
    pub entry_id: String,
    pub label: String,
    pub fingerprint: String,
    pub comment: String,
    pub confirm_each_use: bool,
    pub loaded_at: String,
    pub sign_count: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SshAgentStatus {
    pub running: bool,
    pub pipe_name: String,
    pub keys: Vec<LoadedSshKeyInfo>,
}

#[derive(Default)]
struct AgentInner {
    running: bool,
    pipe_name: String,
    keys: Vec<LoadedSshKey>,
    stop_flag: Option<Arc<AtomicBool>>,
}

#[derive(Clone)]
pub struct SshAgentManager {
    inner: Arc<Mutex<AgentInner>>,
    app: AppHandle,
}

impl SshAgentManager {
    pub fn new(app: AppHandle) -> Self {
        Self {
            inner: Arc::new(Mutex::new(AgentInner {
                running: false,
                pipe_name: DEFAULT_PIPE_NAME.to_string(),
                keys: Vec::new(),
                stop_flag: None,
            })),
            app,
        }
    }

    pub fn status(&self) -> Result<SshAgentStatus> {
        let guard = self
            .inner
            .lock()
            .map_err(|_| YeCryptError::PqcError("SSH agent state poisoned".into()))?;
        Ok(snapshot(&guard))
    }

    pub fn start(&self, pipe_name: Option<String>) -> Result<SshAgentStatus> {
        let mut guard = self
            .inner
            .lock()
            .map_err(|_| YeCryptError::PqcError("SSH agent state poisoned".into()))?;
        if guard.running {
            return Ok(snapshot(&guard));
        }
        let target_pipe = pipe_name
            .map(|p| p.trim().to_string())
            .filter(|p| !p.is_empty())
            .unwrap_or_else(|| DEFAULT_PIPE_NAME.to_string());

        let stop_flag = Arc::new(AtomicBool::new(false));
        guard.running = true;
        guard.pipe_name = target_pipe.clone();
        guard.stop_flag = Some(Arc::clone(&stop_flag));
        let status = snapshot(&guard);
        drop(guard);

        let inner_ref = Arc::clone(&self.inner);
        let app_ref = self.app.clone();
        let flag_ref = Arc::clone(&stop_flag);
        thread::spawn(move || {
            #[cfg(target_os = "windows")]
            run_windows_pipe_server(&target_pipe, inner_ref, app_ref, flag_ref);
            #[cfg(not(target_os = "windows"))]
            let _ = (target_pipe, inner_ref, app_ref, flag_ref);
        });

        Ok(status)
    }

    pub fn stop(&self) -> Result<SshAgentStatus> {
        let (pipe_name, flag) = {
            let mut guard = self
                .inner
                .lock()
                .map_err(|_| YeCryptError::PqcError("SSH agent state poisoned".into()))?;
            guard.running = false;
            let f = guard.stop_flag.take();
            (guard.pipe_name.clone(), f)
        };
        if let Some(f) = flag {
            f.store(true, Ordering::SeqCst);
            #[cfg(target_os = "windows")]
            wake_pipe(&pipe_name);
            #[cfg(not(target_os = "windows"))]
            let _ = pipe_name;
        }
        self.status()
    }

    pub fn load_key(
        &self,
        entry_id: String,
        label: String,
        fingerprint: String,
        pem: &str,
        confirm_each_use: bool,
    ) -> Result<SshAgentStatus> {
        let (public_blob, seed, comment) = extract_ed25519_seed_from_openssh(pem)?;
        let loaded_at = chrono::Utc::now().to_rfc3339();
        let mut guard = self
            .inner
            .lock()
            .map_err(|_| YeCryptError::PqcError("SSH agent state poisoned".into()))?;
        guard.keys.retain(|k| k.entry_id != entry_id && k.public_blob != public_blob);
        guard.keys.push(LoadedSshKey {
            entry_id,
            label,
            fingerprint,
            public_blob,
            seed,
            comment,
            confirm_each_use,
            loaded_at,
            sign_count: 0,
        });
        Ok(snapshot(&guard))
    }

    pub fn unload_key(&self, entry_id: &str) -> Result<SshAgentStatus> {
        let mut guard = self
            .inner
            .lock()
            .map_err(|_| YeCryptError::PqcError("SSH agent state poisoned".into()))?;
        guard.keys.retain(|k| k.entry_id != entry_id);
        Ok(snapshot(&guard))
    }

    pub fn unload_all(&self) -> Result<SshAgentStatus> {
        let mut guard = self
            .inner
            .lock()
            .map_err(|_| YeCryptError::PqcError("SSH agent state poisoned".into()))?;
        guard.keys.clear();
        Ok(snapshot(&guard))
    }
}

fn snapshot(inner: &AgentInner) -> SshAgentStatus {
    SshAgentStatus {
        running: inner.running,
        pipe_name: inner.pipe_name.clone(),
        keys: inner
            .keys
            .iter()
            .map(|k| LoadedSshKeyInfo {
                entry_id: k.entry_id.clone(),
                label: k.label.clone(),
                fingerprint: k.fingerprint.clone(),
                comment: k.comment.clone(),
                confirm_each_use: k.confirm_each_use,
                loaded_at: k.loaded_at.clone(),
                sign_count: k.sign_count,
            })
            .collect(),
    }
}

fn put_u32(buf: &mut Vec<u8>, v: u32) {
    buf.extend_from_slice(&v.to_be_bytes());
}

fn put_string(buf: &mut Vec<u8>, s: &[u8]) {
    put_u32(buf, s.len() as u32);
    buf.extend_from_slice(s);
}

fn read_u32(cur: &mut &[u8]) -> Option<u32> {
    if cur.len() < 4 {
        return None;
    }
    let (head, rest) = cur.split_at(4);
    *cur = rest;
    Some(u32::from_be_bytes([head[0], head[1], head[2], head[3]]))
}

fn read_string<'a>(cur: &mut &'a [u8]) -> Option<&'a [u8]> {
    let len = read_u32(cur)? as usize;
    if cur.len() < len {
        return None;
    }
    let (head, rest) = cur.split_at(len);
    *cur = rest;
    Some(head)
}

fn frame_reply(msg_type: u8, body: &[u8]) -> Vec<u8> {
    let len = 1 + body.len();
    let mut out = Vec::with_capacity(4 + len);
    put_u32(&mut out, len as u32);
    out.push(msg_type);
    out.extend_from_slice(body);
    out
}

#[cfg(target_os = "windows")]
fn confirm_ssh_sign_dialog(label: &str, fingerprint: &str) -> bool {
    use std::ffi::OsStr;
    use std::os::windows::ffi::OsStrExt;

    #[link(name = "user32")]
    extern "system" {
        fn MessageBoxW(
            hwnd: isize,
            lp_text: *const u16,
            lp_caption: *const u16,
            u_type: u32,
        ) -> i32;
    }

    const MB_YESNO: u32 = 0x0000_0004;
    const MB_ICONQUESTION: u32 = 0x0000_0020;
    const MB_TOPMOST: u32 = 0x0004_0000;
    const IDYES: i32 = 6;

    let text = format!(
        "An application is requesting an SSH signature using:\n\nKey: {label}\nFingerprint: {fingerprint}\n\nAllow this signature?"
    );
    let title = "YeCrypt SSH Agent";
    let w_text: Vec<u16> = OsStr::new(&text).encode_wide().chain(Some(0)).collect();
    let w_title: Vec<u16> = OsStr::new(title).encode_wide().chain(Some(0)).collect();
    unsafe { MessageBoxW(0, w_text.as_ptr(), w_title.as_ptr(), MB_YESNO | MB_ICONQUESTION | MB_TOPMOST) == IDYES }
}

#[cfg(not(target_os = "windows"))]
fn confirm_ssh_sign_dialog(_label: &str, _fingerprint: &str) -> bool {
    true
}

fn handle_agent_message(
    payload: &[u8],
    inner: &Arc<Mutex<AgentInner>>,
    access: Option<&AccessLog>,
) -> Vec<u8> {
    let Some((&msg_type, mut body)) = payload.split_first() else {
        return frame_reply(SSH_AGENT_FAILURE, &[]);
    };

    match msg_type {
        SSH_AGENTC_REQUEST_IDENTITIES => {
            let Ok(guard) = inner.lock() else {
                return frame_reply(SSH_AGENT_FAILURE, &[]);
            };
            let mut ans = Vec::new();
            put_u32(&mut ans, guard.keys.len() as u32);
            for k in &guard.keys {
                put_string(&mut ans, &k.public_blob);
                let c = if k.comment.is_empty() {
                    k.label.as_bytes()
                } else {
                    k.comment.as_bytes()
                };
                put_string(&mut ans, c);
            }
            frame_reply(SSH_AGENT_IDENTITIES_ANSWER, &ans)
        }
        SSH_AGENTC_SIGN_REQUEST => {
            let Some(key_blob) = read_string(&mut body) else {
                return frame_reply(SSH_AGENT_FAILURE, &[]);
            };
            let Some(data) = read_string(&mut body) else {
                return frame_reply(SSH_AGENT_FAILURE, &[]);
            };
            let _flags = read_u32(&mut body).unwrap_or(0);

            let matched = {
                let Ok(guard) = inner.lock() else {
                    return frame_reply(SSH_AGENT_FAILURE, &[]);
                };
                guard.keys.iter().find(|k| k.public_blob == key_blob).cloned()
            };
            let Some(k) = matched else {
                return frame_reply(SSH_AGENT_FAILURE, &[]);
            };
            if k.confirm_each_use && !confirm_ssh_sign_dialog(&k.label, &k.fingerprint) {
                return frame_reply(SSH_AGENT_FAILURE, &[]);
            }

            let signing = SigningKey::from_bytes(&k.seed);
            let sig = signing.sign(data);
            let mut sig_blob = Vec::new();
            put_string(&mut sig_blob, b"ssh-ed25519");
            put_string(&mut sig_blob, &sig.to_bytes());

            let mut resp = Vec::new();
            put_string(&mut resp, &sig_blob);

            if let Ok(mut guard) = inner.lock() {
                if let Some(entry) = guard.keys.iter_mut().find(|item| item.entry_id == k.entry_id) {
                    entry.sign_count += 1;
                }
            }
            if let Some(acc) = access {
                acc.record("ssh", &k.entry_id, &k.label, "ssh-agent-sign");
            }
            frame_reply(SSH_AGENT_SIGN_RESPONSE, &resp)
        }
        SSH_AGENTC_REMOVE_IDENTITY => {
            let Some(key_blob) = read_string(&mut body) else {
                return frame_reply(SSH_AGENT_FAILURE, &[]);
            };
            if let Ok(mut guard) = inner.lock() {
                guard.keys.retain(|k| k.public_blob != key_blob);
            }
            frame_reply(SSH_AGENT_SUCCESS, &[])
        }
        SSH_AGENTC_REMOVE_ALL_IDENTITIES => {
            if let Ok(mut guard) = inner.lock() {
                guard.keys.clear();
            }
            frame_reply(SSH_AGENT_SUCCESS, &[])
        }
        _ => frame_reply(SSH_AGENT_FAILURE, &[]),
    }
}

#[cfg(target_os = "windows")]
fn wake_pipe(pipe_name: &str) {
    use std::ffi::OsStr;
    use std::os::windows::ffi::OsStrExt;

    #[link(name = "kernel32")]
    extern "system" {
        fn CreateFileW(
            lp_file_name: *const u16,
            dw_desired_access: u32,
            dw_share_mode: u32,
            lp_security_attributes: *mut core::ffi::c_void,
            dw_creation_disposition: u32,
            dw_flags_and_attributes: u32,
            h_template_file: isize,
        ) -> isize;
        fn CloseHandle(h_object: isize) -> i32;
    }

    const GENERIC_READ: u32 = 0x8000_0000;
    const GENERIC_WRITE: u32 = 0x4000_0000;
    const OPEN_EXISTING: u32 = 3;
    const INVALID_HANDLE_VALUE: isize = -1;

    let wide: Vec<u16> = OsStr::new(pipe_name).encode_wide().chain(Some(0)).collect();
    unsafe {
        let h = CreateFileW(
            wide.as_ptr(),
            GENERIC_READ | GENERIC_WRITE,
            0,
            std::ptr::null_mut(),
            OPEN_EXISTING,
            0,
            0,
        );
        if h != INVALID_HANDLE_VALUE {
            CloseHandle(h);
        }
    }
}

#[cfg(target_os = "windows")]
fn run_windows_pipe_server(
    pipe_name: &str,
    inner: Arc<Mutex<AgentInner>>,
    app: AppHandle,
    stop_flag: Arc<AtomicBool>,
) {
    use std::ffi::OsStr;
    use std::os::windows::ffi::OsStrExt;

    #[link(name = "kernel32")]
    extern "system" {
        fn CreateNamedPipeW(
            lp_name: *const u16,
            dw_open_mode: u32,
            dw_pipe_mode: u32,
            n_max_instances: u32,
            n_out_buffer_size: u32,
            n_in_buffer_size: u32,
            n_default_time_out: u32,
            lp_security_attributes: *mut core::ffi::c_void,
        ) -> isize;
        fn ConnectNamedPipe(h_named_pipe: isize, lp_overlapped: *mut core::ffi::c_void) -> i32;
        fn ReadFile(
            h_file: isize,
            lp_buffer: *mut u8,
            n_number_of_bytes_to_read: u32,
            lp_number_of_bytes_read: *mut u32,
            lp_overlapped: *mut core::ffi::c_void,
        ) -> i32;
        fn WriteFile(
            h_file: isize,
            lp_buffer: *const u8,
            n_number_of_bytes_to_write: u32,
            lp_number_of_bytes_written: *mut u32,
            lp_overlapped: *mut core::ffi::c_void,
        ) -> i32;
        fn FlushFileBuffers(h_file: isize) -> i32;
        fn DisconnectNamedPipe(h_named_pipe: isize) -> i32;
        fn CloseHandle(h_object: isize) -> i32;
        fn GetLastError() -> u32;
    }

    const PIPE_ACCESS_DUPLEX: u32 = 0x0000_0003;
    const PIPE_TYPE_BYTE: u32 = 0x0000_0000;
    const PIPE_READMODE_BYTE: u32 = 0x0000_0000;
    const PIPE_WAIT: u32 = 0x0000_0000;
    const PIPE_UNLIMITED_INSTANCES: u32 = 255;
    const INVALID_HANDLE_VALUE: isize = -1;
    const ERROR_PIPE_CONNECTED: u32 = 535;

    let wide: Vec<u16> = OsStr::new(pipe_name).encode_wide().chain(Some(0)).collect();

    fn read_exact_pipe(
        h: isize,
        buf: &mut [u8],
        read_fn: unsafe extern "system" fn(isize, *mut u8, u32, *mut u32, *mut core::ffi::c_void) -> i32,
    ) -> bool {
        let mut offset = 0;
        while offset < buf.len() {
            let mut n: u32 = 0;
            let ok = unsafe {
                read_fn(
                    h,
                    buf[offset..].as_mut_ptr(),
                    (buf.len() - offset) as u32,
                    &mut n,
                    std::ptr::null_mut(),
                )
            };
            if ok == 0 || n == 0 {
                return false;
            }
            offset += n as usize;
        }
        true
    }

    fn write_all_pipe(
        h: isize,
        buf: &[u8],
        write_fn: unsafe extern "system" fn(isize, *const u8, u32, *mut u32, *mut core::ffi::c_void) -> i32,
    ) -> bool {
        let mut offset = 0;
        while offset < buf.len() {
            let mut n: u32 = 0;
            let ok = unsafe {
                write_fn(
                    h,
                    buf[offset..].as_ptr(),
                    (buf.len() - offset) as u32,
                    &mut n,
                    std::ptr::null_mut(),
                )
            };
            if ok == 0 || n == 0 {
                return false;
            }
            offset += n as usize;
        }
        true
    }

    while !stop_flag.load(Ordering::SeqCst) {
        let handle = unsafe {
            CreateNamedPipeW(
                wide.as_ptr(),
                PIPE_ACCESS_DUPLEX,
                PIPE_TYPE_BYTE | PIPE_READMODE_BYTE | PIPE_WAIT,
                PIPE_UNLIMITED_INSTANCES,
                65536,
                65536,
                0,
                std::ptr::null_mut(),
            )
        };
        if handle == INVALID_HANDLE_VALUE {
            if let Ok(mut guard) = inner.lock() {
                guard.running = false;
                guard.stop_flag = None;
            }
            break;
        }

        let connected = unsafe { ConnectNamedPipe(handle, std::ptr::null_mut()) };
        if connected == 0 && unsafe { GetLastError() } != ERROR_PIPE_CONNECTED {
            unsafe { CloseHandle(handle) };
            continue;
        }
        if stop_flag.load(Ordering::SeqCst) {
            unsafe {
                DisconnectNamedPipe(handle);
                CloseHandle(handle);
            }
            break;
        }

        let h_val = handle as usize;
        let inner_c = Arc::clone(&inner);
        let app_c = app.clone();
        thread::spawn(move || {
            let h = h_val as isize;
            let mut len_buf = [0u8; 4];
            while read_exact_pipe(h, &mut len_buf, ReadFile) {
                let msg_len = u32::from_be_bytes(len_buf) as usize;
                if msg_len == 0 || msg_len > 256 * 1024 {
                    break;
                }
                let mut payload = vec![0u8; msg_len];
                if !read_exact_pipe(h, &mut payload, ReadFile) {
                    break;
                }
                let access_opt = app_c.try_state::<AccessLog>();
                let reply = handle_agent_message(&payload, &inner_c, access_opt.as_deref());
                if !write_all_pipe(h, &reply, WriteFile) {
                    break;
                }
                unsafe { FlushFileBuffers(h) };
            }
            unsafe {
                DisconnectNamedPipe(h);
                CloseHandle(h);
            }
        });
    }
}

#[tauri::command]
pub fn ssh_agent_status(agent: State<'_, SshAgentManager>) -> Result<SshAgentStatus> {
    agent.status()
}

#[tauri::command]
pub fn ssh_agent_start(
    agent: State<'_, SshAgentManager>,
    pipe_name: Option<String>,
) -> Result<SshAgentStatus> {
    agent.start(pipe_name)
}

#[tauri::command]
pub fn ssh_agent_stop(agent: State<'_, SshAgentManager>) -> Result<SshAgentStatus> {
    agent.stop()
}

#[tauri::command]
pub async fn ssh_agent_load_key(
    vault: State<'_, KeyVault>,
    files: State<'_, FileVault>,
    access: State<'_, AccessLog>,
    agent: State<'_, SshAgentManager>,
    entry_id: String,
    key_id: String,
    key_passphrase: Option<String>,
    entry_passphrase: String,
    confirm_each_use: Option<bool>,
) -> Result<SshAgentStatus> {
    let entry =
        decrypt_entry_logged(&vault, &files, &access, entry_id, key_id, key_passphrase, entry_passphrase).await?;
    if entry.meta.kind != KIND_SSH {
        return Err(YeCryptError::InvalidFormat("That entry is not an SSH key".into()));
    }
    let data = Zeroizing::new(
        B64.decode(&entry.data_b64)
            .map_err(|e| YeCryptError::InvalidFormat(e.to_string()))?,
    );
    let pem = Zeroizing::new(
        String::from_utf8(data.to_vec())
            .map_err(|_| YeCryptError::InvalidFormat("SSH key is not valid UTF-8".into()))?,
    );
    let fp = entry.meta.fingerprint.clone().unwrap_or_default();
    agent.load_key(
        entry.meta.id,
        entry.meta.label,
        fp,
        &pem,
        confirm_each_use.unwrap_or(false),
    )
}

#[tauri::command]
pub fn ssh_agent_unload_key(
    agent: State<'_, SshAgentManager>,
    entry_id: String,
) -> Result<SshAgentStatus> {
    agent.unload_key(&entry_id)
}

#[tauri::command]
pub fn ssh_agent_unload_all(agent: State<'_, SshAgentManager>) -> Result<SshAgentStatus> {
    agent.unload_all()
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct GitIntegrationStatus {
    pub git_available: bool,
    pub gpg_format: Option<String>,
    pub signing_key: Option<String>,
    pub commit_gpgsign: Option<String>,
    pub credential_helper: Option<String>,
}

fn run_git(args: &[&str]) -> std::io::Result<std::process::Output> {
    let mut cmd = std::process::Command::new("git");
    cmd.args(args);
    #[cfg(target_os = "windows")]
    {
        use std::os::windows::process::CommandExt;
        cmd.creation_flags(0x0800_0000);
    }
    cmd.output()
}

fn git_config_get(key: &str) -> Option<String> {
    let out = run_git(&["config", "--global", "--get", key]).ok()?;
    if !out.status.success() {
        return None;
    }
    let val = String::from_utf8_lossy(&out.stdout).trim().to_string();
    if val.is_empty() { None } else { Some(val) }
}

#[tauri::command]
pub fn get_git_integration_status() -> GitIntegrationStatus {
    let git_available = run_git(&["--version"])
        .map(|o| o.status.success())
        .unwrap_or(false);
    if !git_available {
        return GitIntegrationStatus {
            git_available: false,
            gpg_format: None,
            signing_key: None,
            commit_gpgsign: None,
            credential_helper: None,
        };
    }
    GitIntegrationStatus {
        git_available: true,
        gpg_format: git_config_get("gpg.format"),
        signing_key: git_config_get("user.signingkey"),
        commit_gpgsign: git_config_get("commit.gpgsign"),
        credential_helper: git_config_get("credential.helper"),
    }
}

#[tauri::command]
pub fn configure_git_ssh_signing(public_key: String) -> Result<GitIntegrationStatus> {
    let trimmed = public_key.trim();
    if trimmed.is_empty() {
        return Err(YeCryptError::InvalidFormat("Public key is required".into()));
    }
    let signing_val = if trimmed.starts_with("key::") {
        trimmed.to_string()
    } else {
        format!("key::{trimmed}")
    };
    for (k, v) in [
        ("gpg.format", "ssh"),
        ("user.signingkey", signing_val.as_str()),
        ("commit.gpgsign", "true"),
        ("tag.gpgsign", "true"),
    ] {
        let out = run_git(&["config", "--global", k, v])
            .map_err(|e| YeCryptError::InvalidPath(format!("git config failed: {e}")))?;
        if !out.status.success() {
            return Err(YeCryptError::InvalidPath(format!(
                "git config {k} failed: {}",
                String::from_utf8_lossy(&out.stderr).trim()
            )));
        }
    }
    Ok(get_git_integration_status())
}

#[tauri::command]
pub fn configure_git_credential_helper() -> Result<GitIntegrationStatus> {
    let yec_bin = std::env::current_exe()
        .ok()
        .and_then(|p| p.parent().map(|d| d.join("yec.exe")))
        .filter(|p| p.is_file())
        .map(|p| p.display().to_string().replace('\\', "/"))
        .unwrap_or_else(|| "yec".to_string());
    let helper_cmd = if yec_bin.contains(' ') {
        format!("\"{yec_bin}\" git-credential")
    } else {
        format!("{yec_bin} git-credential")
    };
    let out = run_git(&["config", "--global", "credential.helper", &helper_cmd])
        .map_err(|e| YeCryptError::InvalidPath(format!("git config failed: {e}")))?;
    if !out.status.success() {
        return Err(YeCryptError::InvalidPath(format!(
            "git config credential.helper failed: {}",
            String::from_utf8_lossy(&out.stderr).trim()
        )));
    }
    Ok(get_git_integration_status())
}

#[cfg(test)]
mod tests {
    use super::*;
    use ed25519_dalek::{Signature, Verifier, VerifyingKey};
    use crate::file_vault::generate_ed25519;

    #[test]
    fn agent_protocol_lists_and_signs_ed25519_key() {
        let dir = std::env::temp_dir().join(format!("yec-ssh-agent-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let access = AccessLog::load(dir.join("access.json")).unwrap();
        let inner = Arc::new(Mutex::new(AgentInner {
            running: false,
            pipe_name: DEFAULT_PIPE_NAME.to_string(),
            keys: Vec::new(),
            stop_flag: None,
        }));

        let (pem, info) = generate_ed25519("git@yecrypt").unwrap();
        let (public_blob, seed, comment) = extract_ed25519_seed_from_openssh(&pem).unwrap();
        {
            let mut guard = inner.lock().unwrap();
            guard.keys.push(LoadedSshKey {
                entry_id: "ssh-1".into(),
                label: "GitHub Ed25519".into(),
                fingerprint: info.fingerprint.clone(),
                public_blob,
                seed,
                comment,
                confirm_each_use: false,
                loaded_at: chrono::Utc::now().to_rfc3339(),
                sign_count: 0,
            });
        }

        // 1. REQUEST_IDENTITIES
        let id_reply = handle_agent_message(&[SSH_AGENTC_REQUEST_IDENTITIES], &inner, Some(&access));
        let mut cur = &id_reply[4..];
        assert_eq!(cur[0], SSH_AGENT_IDENTITIES_ANSWER);
        cur = &cur[1..];
        assert_eq!(read_u32(&mut cur), Some(1));
        let pub_blob = read_string(&mut cur).unwrap();
        let comment = read_string(&mut cur).unwrap();
        assert_eq!(comment, b"git@yecrypt");

        // 2. SIGN_REQUEST
        let challenge = b"commit-payload-to-sign";
        let mut req = vec![SSH_AGENTC_SIGN_REQUEST];
        put_string(&mut req, pub_blob);
        put_string(&mut req, challenge);
        put_u32(&mut req, 0);

        let sign_reply = handle_agent_message(&req, &inner, Some(&access));
        let mut scur = &sign_reply[4..];
        assert_eq!(scur[0], SSH_AGENT_SIGN_RESPONSE);
        scur = &scur[1..];
        let mut sig_blob = read_string(&mut scur).unwrap();
        assert_eq!(read_string(&mut sig_blob), Some(b"ssh-ed25519".as_slice()));
        let sig_bytes = read_string(&mut sig_blob).unwrap();
        assert_eq!(sig_bytes.len(), 64);

        // Verify signature against public key blob
        let mut pb = pub_blob;
        assert_eq!(read_string(&mut pb), Some(b"ssh-ed25519".as_slice()));
        let raw_pk = read_string(&mut pb).unwrap();
        let vk = VerifyingKey::from_bytes(raw_pk.try_into().unwrap()).unwrap();
        let sig = Signature::from_slice(sig_bytes).unwrap();
        vk.verify(challenge, &sig).unwrap();

        // 3. REMOVE_IDENTITY
        let mut rm_req = vec![SSH_AGENTC_REMOVE_IDENTITY];
        put_string(&mut rm_req, pub_blob);
        let rm_reply = handle_agent_message(&rm_req, &inner, Some(&access));
        assert_eq!(rm_reply[4], SSH_AGENT_SUCCESS);
        assert_eq!(inner.lock().unwrap().keys.len(), 0);
    }
}
