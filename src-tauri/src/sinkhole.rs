//! System-level Hosts & Firewall Sinkhole powered by local Threat Intelligence datasets
//! (YecBot Catalog, URLhaus, OpenPhish, Phishing.Database, Phishing Army, and custom feeds).
//!
//! Writes a delimited block to the OS hosts file with automatic backup and 1-click rollback,
//! plus optional Windows Firewall IP blocking and automatic sync when scheduled datasets update.

use std::collections::HashSet;
use std::fs;
use std::io::ErrorKind;
use std::net::IpAddr;
use std::path::{Path, PathBuf};
use std::sync::Mutex;

use serde::{Deserialize, Serialize};
use tauri::{AppHandle, Manager, State};

use crate::browser_scanner::{feed_data_path, is_trusted_domain, load_dataset_statuses_sync};
use crate::error::{Result, YeCryptError};

const STATE_FILE: &str = "sinkhole-state.json";
const BACKUP_FILE: &str = "sinkhole-hosts.backup";
const MARKER_START: &str = "# >>> YECRYPT SINKHOLE START";
const MARKER_END: &str = "# <<< YECRYPT SINKHOLE END";
const FW_RULE_NAME: &str = "YeCrypt Threat Sinkhole (IPs)";

#[cfg(windows)]
const HOSTS_PATH: &str = r"C:\Windows\System32\drivers\etc\hosts";
#[cfg(not(windows))]
const HOSTS_PATH: &str = "/etc/hosts";

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct SinkholeDatasetSummary {
    pub id: String,
    pub name: String,
    pub kind: String,
    pub threat_type: String,
    pub entry_count: usize,
    pub downloaded: bool,
    pub enabled_in_scanner: bool,
    pub selected: bool,
    pub updated_at: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
struct SinkholePersisted {
    enabled: bool,
    auto_sync_with_datasets: bool,
    firewall_block_ips: bool,
    selected_dataset_ids: Vec<String>,
    allowlist: Vec<String>,
    blocked_domains_count: usize,
    blocked_ips_count: usize,
    backup_created_at: Option<String>,
    last_applied_at: Option<String>,
    last_error: Option<String>,
    pending_elevation: bool,
}

impl Default for SinkholePersisted {
    fn default() -> Self {
        Self {
            enabled: false,
            auto_sync_with_datasets: true,
            firewall_block_ips: false,
            selected_dataset_ids: Vec::new(),
            allowlist: Vec::new(),
            blocked_domains_count: 0,
            blocked_ips_count: 0,
            backup_created_at: None,
            last_applied_at: None,
            last_error: None,
            pending_elevation: false,
        }
    }
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct SinkholeStatus {
    pub enabled: bool,
    pub auto_sync_with_datasets: bool,
    pub firewall_block_ips: bool,
    pub selected_dataset_ids: Vec<String>,
    pub allowlist: Vec<String>,
    pub blocked_domains_count: usize,
    pub blocked_ips_count: usize,
    pub hosts_active_count: usize,
    pub has_backup: bool,
    pub backup_created_at: Option<String>,
    pub last_applied_at: Option<String>,
    pub last_error: Option<String>,
    pub pending_elevation: bool,
    pub available_datasets: Vec<SinkholeDatasetSummary>,
}

pub struct SinkholeState {
    app_data_dir: PathBuf,
    path: PathBuf,
    backup_path: PathBuf,
    inner: Mutex<SinkholePersisted>,
}

impl SinkholeState {
    pub fn load(dir: PathBuf) -> Self {
        let path = dir.join(STATE_FILE);
        let backup_path = dir.join(BACKUP_FILE);
        let mut data: SinkholePersisted = fs::read_to_string(&path)
            .ok()
            .and_then(|s| serde_json::from_str(&s).ok())
            .unwrap_or_default();

        if data.selected_dataset_ids.is_empty() {
            data.selected_dataset_ids = load_dataset_statuses_sync()
                .into_iter()
                .filter(|d| d.downloaded && d.enabled)
                .map(|d| d.id)
                .collect();
        }

        Self {
            app_data_dir: dir,
            path,
            backup_path,
            inner: Mutex::new(data),
        }
    }

    fn save_locked(&self, data: &SinkholePersisted) {
        if let Some(parent) = self.path.parent() {
            let _ = fs::create_dir_all(parent);
        }
        if let Ok(json) = serde_json::to_string_pretty(data) {
            let _ = fs::write(&self.path, json);
        }
    }

    fn build_status(&self) -> SinkholeStatus {
        let g = self.inner.lock().map(|d| d.clone()).unwrap_or_default();
        let selected_set: HashSet<&str> = g.selected_dataset_ids.iter().map(|s| s.as_str()).collect();
        let available_datasets = load_dataset_statuses_sync()
            .into_iter()
            .filter(|d| d.downloaded)
            .map(|d| SinkholeDatasetSummary {
                selected: selected_set.contains(d.id.as_str()),
                id: d.id,
                name: d.name,
                kind: d.kind,
                threat_type: d.threat_type,
                entry_count: d.entry_count,
                downloaded: d.downloaded,
                enabled_in_scanner: d.enabled,
                updated_at: d.updated_at,
            })
            .collect();

        SinkholeStatus {
            enabled: g.enabled,
            auto_sync_with_datasets: g.auto_sync_with_datasets,
            firewall_block_ips: g.firewall_block_ips,
            selected_dataset_ids: g.selected_dataset_ids,
            allowlist: g.allowlist,
            blocked_domains_count: g.blocked_domains_count,
            blocked_ips_count: g.blocked_ips_count,
            hosts_active_count: count_active_hosts_entries(),
            has_backup: self.backup_path.exists(),
            backup_created_at: g.backup_created_at,
            last_applied_at: g.last_applied_at,
            last_error: g.last_error,
            pending_elevation: g.pending_elevation,
            available_datasets,
        }
    }
}

fn count_active_hosts_entries() -> usize {
    let Ok(raw) = fs::read_to_string(HOSTS_PATH) else {
        return 0;
    };
    let mut in_block = false;
    let mut count = 0usize;
    for line in raw.lines() {
        let t = line.trim();
        if t == MARKER_START {
            in_block = true;
            continue;
        }
        if t == MARKER_END {
            in_block = false;
            continue;
        }
        if in_block && t.starts_with("0.0.0.0 ") {
            count += 1;
        }
    }
    count
}

fn strip_yecrypt_block(raw: &str) -> String {
    let mut out = Vec::new();
    let mut skipping = false;
    for line in raw.lines() {
        let t = line.trim();
        if t == MARKER_START {
            skipping = true;
            continue;
        }
        if t == MARKER_END {
            skipping = false;
            continue;
        }
        if !skipping {
            out.push(line);
        }
    }
    let mut joined = out.join("\r\n");
    while joined.ends_with("\r\n\r\n") {
        joined.truncate(joined.len() - 2);
    }
    if !joined.is_empty() && !joined.ends_with('\n') {
        joined.push_str("\r\n");
    }
    joined
}

fn extract_host_from_line(line: &str, kind: &str) -> Option<String> {
    let t = line.trim();
    if t.is_empty() || t.starts_with('#') {
        return None;
    }
    let raw_host = if kind == "urls" {
        let after_scheme = t
            .split_once("://")
            .map(|(_, rest)| rest)
            .unwrap_or(t);
        let host_port = after_scheme.split(['/', '?', '#']).next().unwrap_or("");
        host_port.split('@').next_back().unwrap_or("")
    } else {
        t
    };

    let host = if let Some(stripped) = raw_host.strip_prefix('[') {
        stripped.split(']').next().unwrap_or("")
    } else {
        raw_host.split(':').next().unwrap_or("")
    }
    .trim()
    .trim_end_matches('.')
    .to_ascii_lowercase();

    if host.is_empty()
        || host == "localhost"
        || host == "0.0.0.0"
        || host == "127.0.0.1"
        || host.contains(char::is_whitespace)
    {
        return None;
    }
    Some(host)
}

fn collect_targets(
    selected_ids: &[String],
    allowlist: &[String],
) -> (Vec<String>, Vec<String>) {
    let allow: HashSet<String> = allowlist
        .iter()
        .map(|s| s.trim().to_ascii_lowercase())
        .filter(|s| !s.is_empty())
        .collect();
    let selected: HashSet<&str> = selected_ids.iter().map(|s| s.as_str()).collect();
    let datasets = load_dataset_statuses_sync();

    let mut domains: HashSet<String> = HashSet::new();
    let mut ips: HashSet<String> = HashSet::new();

    for ds in datasets {
        if !ds.downloaded || !selected.contains(ds.id.as_str()) {
            continue;
        }
        let path = feed_data_path(&ds.id);
        let Ok(content) = fs::read_to_string(&path) else {
            continue;
        };
        for line in content.lines() {
            let Some(host) = extract_host_from_line(line, &ds.kind) else {
                continue;
            };
            if allow.contains(&host) || is_trusted_domain(&host) {
                continue;
            }
            if host.parse::<IpAddr>().is_ok() {
                ips.insert(host);
            } else if host.contains('.') && host.len() <= 253 {
                domains.insert(host);
            }
        }
    }

    let mut dom_vec: Vec<String> = domains.into_iter().collect();
    dom_vec.sort_unstable();
    let mut ip_vec: Vec<String> = ips.into_iter().collect();
    ip_vec.sort_unstable();
    (dom_vec, ip_vec)
}

#[cfg(windows)]
fn flush_dns_quiet() {
    use std::os::windows::process::CommandExt;
    const CREATE_NO_WINDOW: u32 = 0x08000000;
    let _ = std::process::Command::new("ipconfig")
        .arg("/flushdns")
        .creation_flags(CREATE_NO_WINDOW)
        .output();
}

#[cfg(not(windows))]
fn flush_dns_quiet() {}

#[cfg(windows)]
fn run_elevated_hosts_replace(staged_file: &Path) -> std::result::Result<(), String> {
    use std::os::windows::process::CommandExt;
    const CREATE_NO_WINDOW: u32 = 0x08000000;

    let src = staged_file.display().to_string().replace('\'', "''");
    let dst = HOSTS_PATH.replace('\'', "''");
    let inner = format!(
        "Copy-Item -LiteralPath '{src}' -Destination '{dst}' -Force; ipconfig /flushdns | Out-Null"
    );
    let outer = format!(
        "Start-Process -FilePath 'powershell.exe' -Verb RunAs -Wait -WindowStyle Hidden -ArgumentList '-NoProfile','-NonInteractive','-Command','{}'",
        inner.replace('\'', "''")
    );
    let out = std::process::Command::new("powershell.exe")
        .args(["-NoProfile", "-NonInteractive", "-Command", &outer])
        .creation_flags(CREATE_NO_WINDOW)
        .output()
        .map_err(|e| format!("Failed to invoke UAC elevation: {e}"))?;

    if !out.status.success() {
        return Err("Administrator approval was cancelled or failed.".into());
    }
    Ok(())
}

#[cfg(not(windows))]
fn run_elevated_hosts_replace(_staged_file: &Path) -> std::result::Result<(), String> {
    Err("Permission denied writing to /etc/hosts; run with elevated privileges.".into())
}

fn write_hosts_content(
    state: &SinkholeState,
    content: &str,
    allow_uac: bool,
) -> std::result::Result<(), (bool, String)> {
    match fs::write(HOSTS_PATH, content.as_bytes()) {
        Ok(()) => {
            flush_dns_quiet();
            Ok(())
        }
        Err(e) if e.kind() == ErrorKind::PermissionDenied => {
            if !allow_uac {
                return Err((true, "Administrator privileges required to update hosts file.".into()));
            }
            let staged = state.app_data_dir.join("sinkhole-hosts.staged");
            if let Err(we) = fs::write(&staged, content.as_bytes()) {
                return Err((false, format!("Failed to stage hosts file: {we}")));
            }
            let res = run_elevated_hosts_replace(&staged);
            let _ = fs::remove_file(&staged);
            match res {
                Ok(()) => Ok(()),
                Err(msg) => Err((true, msg)),
            }
        }
        Err(e) => Err((false, format!("Failed to write hosts file: {e}"))),
    }
}

#[cfg(windows)]
fn sync_firewall_ips(ips: &[String], enable: bool, allow_uac: bool) -> std::result::Result<(), String> {
    use std::os::windows::process::CommandExt;
    const CREATE_NO_WINDOW: u32 = 0x08000000;

    let del_cmd = format!("netsh advfirewall firewall delete rule name=\"{FW_RULE_NAME}\"");
    if !enable || ips.is_empty() {
        let out = std::process::Command::new("netsh")
            .args(["advfirewall", "firewall", "delete", "rule", &format!("name={FW_RULE_NAME}")])
            .creation_flags(CREATE_NO_WINDOW)
            .output();
        if let Ok(o) = out {
            if o.status.success() || !allow_uac {
                return Ok(());
            }
        }
        if allow_uac {
            let outer = format!(
                "Start-Process -FilePath 'cmd.exe' -Verb RunAs -Wait -WindowStyle Hidden -ArgumentList '/c','{}'",
                del_cmd.replace('\'', "''")
            );
            let _ = std::process::Command::new("powershell.exe")
                .args(["-NoProfile", "-NonInteractive", "-Command", &outer])
                .creation_flags(CREATE_NO_WINDOW)
                .output();
        }
        return Ok(());
    }

    // netsh remoteip supports comma-separated IPs (cap at 500 IPs for command length safety)
    let ip_list: String = ips.iter().take(500).cloned().collect::<Vec<_>>().join(",");
    let add_args = [
        "advfirewall",
        "firewall",
        "add",
        "rule",
        &format!("name={FW_RULE_NAME}"),
        "dir=out",
        "action=block",
        &format!("remoteip={ip_list}"),
        "enable=yes",
    ];

    let _ = std::process::Command::new("netsh")
        .args(["advfirewall", "firewall", "delete", "rule", &format!("name={FW_RULE_NAME}")])
        .creation_flags(CREATE_NO_WINDOW)
        .output();

    let out = std::process::Command::new("netsh")
        .args(add_args)
        .creation_flags(CREATE_NO_WINDOW)
        .output();

    if let Ok(o) = out {
        if o.status.success() {
            return Ok(());
        }
    }
    if !allow_uac {
        return Err("Firewall IP rule update requires administrator privileges.".into());
    }

    let full_cmd = format!(
        "netsh advfirewall firewall delete rule name=\"{FW_RULE_NAME}\" & netsh advfirewall firewall add rule name=\"{FW_RULE_NAME}\" dir=out action=block remoteip={ip_list} enable=yes"
    );
    let outer = format!(
        "Start-Process -FilePath 'cmd.exe' -Verb RunAs -Wait -WindowStyle Hidden -ArgumentList '/c','{}'",
        full_cmd.replace('\'', "''")
    );
    let elev = std::process::Command::new("powershell.exe")
        .args(["-NoProfile", "-NonInteractive", "-Command", &outer])
        .creation_flags(CREATE_NO_WINDOW)
        .output()
        .map_err(|e| format!("Firewall elevation failed: {e}"))?;
    if !elev.status.success() {
        return Err("Firewall rule update was cancelled or requires elevation.".into());
    }
    Ok(())
}

#[cfg(not(windows))]
fn sync_firewall_ips(_ips: &[String], _enable: bool, _allow_uac: bool) -> std::result::Result<(), String> {
    Ok(())
}

fn ensure_backup(state: &SinkholeState) -> std::result::Result<String, String> {
    if state.backup_path.exists() {
        let existing = fs::read_to_string(&state.backup_path).unwrap_or_default();
        return Ok(existing);
    }
    let current = fs::read_to_string(HOSTS_PATH)
        .map_err(|e| format!("Failed to read hosts file for backup: {e}"))?;
    let clean = strip_yecrypt_block(&current);
    if let Some(parent) = state.backup_path.parent() {
        let _ = fs::create_dir_all(parent);
    }
    fs::write(&state.backup_path, clean.as_bytes())
        .map_err(|e| format!("Failed to save hosts backup: {e}"))?;
    Ok(clean)
}

fn apply_internal(state: &SinkholeState, allow_uac: bool) -> Result<SinkholeStatus> {
    let (selected_ids, allowlist, firewall_ips_enabled) = {
        let g = state
            .inner
            .lock()
            .map_err(|_| YeCryptError::PqcError("Sinkhole lock poisoned".into()))?;
        (
            g.selected_dataset_ids.clone(),
            g.allowlist.clone(),
            g.firewall_block_ips,
        )
    };

    ensure_backup(state).map_err(YeCryptError::InvalidPath)?;
    let current_hosts = fs::read_to_string(HOSTS_PATH)
        .map_err(|e| YeCryptError::InvalidPath(format!("Cannot read {HOSTS_PATH}: {e}")))?;
    let base_hosts = strip_yecrypt_block(&current_hosts);

    let (domains, ips) = collect_targets(&selected_ids, &allowlist);
    let now_str = chrono::Local::now().format("%Y-%m-%d %H:%M:%S").to_string();

    let mut new_hosts = base_hosts;
    if !domains.is_empty() {
        if !new_hosts.is_empty() && !new_hosts.ends_with('\n') {
            new_hosts.push_str("\r\n");
        }
        new_hosts.push_str(MARKER_START);
        new_hosts.push_str("\r\n# Managed by YeCrypt — updated ");
        new_hosts.push_str(&now_str);
        new_hosts.push_str("\r\n");
        for d in &domains {
            new_hosts.push_str("0.0.0.0 ");
            new_hosts.push_str(d);
            new_hosts.push_str("\r\n");
        }
        new_hosts.push_str(MARKER_END);
        new_hosts.push_str("\r\n");
    }

    match write_hosts_content(state, &new_hosts, allow_uac) {
        Ok(()) => {
            let fw_err = if firewall_ips_enabled {
                sync_firewall_ips(&ips, true, allow_uac).err()
            } else {
                let _ = sync_firewall_ips(&[], false, false);
                None
            };

            let mut g = state
                .inner
                .lock()
                .map_err(|_| YeCryptError::PqcError("Sinkhole lock poisoned".into()))?;
            g.enabled = true;
            g.blocked_domains_count = domains.len();
            g.blocked_ips_count = if firewall_ips_enabled { ips.len().min(500) } else { 0 };
            if g.backup_created_at.is_none() {
                g.backup_created_at = Some(now_str.clone());
            }
            g.last_applied_at = Some(now_str);
            g.last_error = fw_err;
            g.pending_elevation = false;
            state.save_locked(&g);
        }
        Err((needs_elev, msg)) => {
            let mut g = state
                .inner
                .lock()
                .map_err(|_| YeCryptError::PqcError("Sinkhole lock poisoned".into()))?;
            g.pending_elevation = needs_elev;
            g.last_error = Some(msg.clone());
            state.save_locked(&g);
            if allow_uac {
                return Err(YeCryptError::InvalidPath(msg));
            }
        }
    }

    Ok(state.build_status())
}

pub fn sync_after_dataset_update(app: &AppHandle) {
    let Some(state) = app.try_state::<SinkholeState>() else {
        return;
    };
    let should_sync = state
        .inner
        .lock()
        .map(|g| g.enabled && g.auto_sync_with_datasets)
        .unwrap_or(false);
    if !should_sync {
        return;
    }

    if let Ok(st) = apply_internal(&state, false) {
        if st.pending_elevation {
            crate::notify::notify(
                app,
                crate::notify::Category::UnusualAccess,
                "sinkhole:pending-elevation",
                "Hosts Sinkhole Update Ready",
                "Threat datasets were updated. Open Hosts & Firewall Sinkhole to apply with Administrator approval.",
            );
        } else {
            crate::notify::notify(
                app,
                crate::notify::Category::UnusualAccess,
                &format!("sinkhole:synced:{}", st.blocked_domains_count),
                "System Sinkhole Synchronized",
                &format!(
                    "Hosts sinkhole updated automatically with {} blocked domain(s).",
                    st.blocked_domains_count
                ),
            );
        }
    }
}

#[tauri::command]
pub fn get_sinkhole_status(state: State<'_, SinkholeState>) -> SinkholeStatus {
    state.build_status()
}

#[tauri::command]
pub fn update_sinkhole_config(
    state: State<'_, SinkholeState>,
    auto_sync_with_datasets: bool,
    firewall_block_ips: bool,
    selected_dataset_ids: Vec<String>,
    allowlist: Vec<String>,
) -> Result<SinkholeStatus> {
    let mut g = state
        .inner
        .lock()
        .map_err(|_| YeCryptError::PqcError("Sinkhole lock poisoned".into()))?;
    g.auto_sync_with_datasets = auto_sync_with_datasets;
    g.firewall_block_ips = firewall_block_ips;
    g.selected_dataset_ids = selected_dataset_ids;
    g.allowlist = allowlist
        .into_iter()
        .map(|s| s.trim().to_ascii_lowercase())
        .filter(|s| !s.is_empty())
        .collect();
    state.save_locked(&g);
    drop(g);
    Ok(state.build_status())
}

#[tauri::command]
pub async fn apply_sinkhole(
    app: AppHandle,
    selected_dataset_ids: Vec<String>,
    allowlist: Vec<String>,
    auto_sync_with_datasets: bool,
    firewall_block_ips: bool,
) -> Result<SinkholeStatus> {
    tauri::async_runtime::spawn_blocking(move || {
        let state = app
            .try_state::<SinkholeState>()
            .ok_or_else(|| YeCryptError::InvalidPath("Sinkhole state not initialized.".into()))?;
        {
            let mut g = state
                .inner
                .lock()
                .map_err(|_| YeCryptError::PqcError("Sinkhole lock poisoned".into()))?;
            g.selected_dataset_ids = selected_dataset_ids;
            g.allowlist = allowlist
                .into_iter()
                .map(|s| s.trim().to_ascii_lowercase())
                .filter(|s| !s.is_empty())
                .collect();
            g.auto_sync_with_datasets = auto_sync_with_datasets;
            g.firewall_block_ips = firewall_block_ips;
            state.save_locked(&g);
        }
        apply_internal(&state, true)
    })
    .await
    .map_err(|e| YeCryptError::InvalidPath(e.to_string()))?
}

#[tauri::command]
pub async fn rollback_sinkhole(app: AppHandle) -> Result<SinkholeStatus> {
    if app
        .try_state::<crate::compliance::GovernanceState>()
        .map(|g| g.is_control_locked("sinkhole"))
        .unwrap_or(false)
    {
        return Err(YeCryptError::InvalidKey(
            "Sinkhole cannot be rolled back: locked by Administrator Governance Policy.".into(),
        ));
    }
    tauri::async_runtime::spawn_blocking(move || {
        let state = app
            .try_state::<SinkholeState>()
            .ok_or_else(|| YeCryptError::InvalidPath("Sinkhole state not initialized.".into()))?;

        let restored_content = if state.backup_path.exists() {
            fs::read_to_string(&state.backup_path)
                .map_err(|e| YeCryptError::InvalidPath(format!("Failed to read backup: {e}")))?
        } else {
            let current = fs::read_to_string(HOSTS_PATH)
                .map_err(|e| YeCryptError::InvalidPath(format!("Failed to read hosts: {e}")))?;
            strip_yecrypt_block(&current)
        };

        write_hosts_content(&state, &restored_content, true)
            .map_err(|(_, msg)| YeCryptError::InvalidPath(msg))?;
        let _ = sync_firewall_ips(&[], false, true);

        let mut g = state
            .inner
            .lock()
            .map_err(|_| YeCryptError::PqcError("Sinkhole lock poisoned".into()))?;
        g.enabled = false;
        g.blocked_domains_count = 0;
        g.blocked_ips_count = 0;
        g.pending_elevation = false;
        g.last_error = None;
        state.save_locked(&g);
        drop(g);
        Ok(state.build_status())
    })
    .await
    .map_err(|e| YeCryptError::InvalidPath(e.to_string()))?
}
