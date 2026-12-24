//! Process & Socket Guard: correlates running processes with active network
//! connections, verifies Authenticode signatures, computes BLAKE3 hashes, flags
//! unusual execution paths (%TEMP%, %APPDATA%, Downloads, Public, ProgramData),
//! and matches remote IPs/hostnames against local Threat Intelligence datasets.

use std::collections::{HashMap, HashSet};
use std::fs;
use std::path::PathBuf;
use std::sync::Mutex;
use std::time::Duration;

use serde::{Deserialize, Serialize};
use tauri::{AppHandle, Manager, State};

use crate::browser_scanner::LoadedDatasets;
use crate::error::{Result, YeCryptError};
use crate::port_monitor;
use crate::startup_audit::{batch_authenticode, hash_blake3};

const STATE_FILE: &str = "process-guard.json";

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ThreatMatchInfo {
    pub feed_name: String,
    pub threat_type: String,
    pub matched_on: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ProcessConnectionItem {
    pub local_address: String,
    pub local_port: u16,
    pub remote_address: String,
    pub remote_port: u16,
    pub remote_host: Option<String>,
    pub state: String,
    pub remote_kind: String, // "loopback" | "private" | "public"
    pub threat_match: Option<ThreatMatchInfo>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ProcessGuardEntry {
    pub pid: u32,
    pub process_name: String,
    pub executable_path: Option<String>,
    pub blake3: Option<String>,
    pub signature_status: String, // "Valid" | "NotSigned" | "Invalid" | "Unknown"
    pub signer: Option<String>,
    pub unusual_path: bool,
    pub unusual_path_reason: Option<String>,
    pub is_yecrypt: bool,
    pub connection_count: usize,
    pub public_connection_count: usize,
    pub threat_match_count: usize,
    pub risk_level: String, // "Critical" | "High" | "Medium" | "Low"
    pub connections: Vec<ProcessConnectionItem>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ProcessGuardAlert {
    pub id: String,
    pub detected_at: String,
    pub pid: u32,
    pub process_name: String,
    pub executable_path: Option<String>,
    pub signature_status: String,
    pub unusual_path: bool,
    pub remote_address: String,
    pub remote_port: u16,
    pub reason: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
struct ProcessGuardPersisted {
    enabled: bool,
    interval_seconds: u64,
    last_scan_at: Option<String>,
    alerts: Vec<ProcessGuardAlert>,
}

impl Default for ProcessGuardPersisted {
    fn default() -> Self {
        Self {
            enabled: false,
            interval_seconds: 120,
            last_scan_at: None,
            alerts: Vec::new(),
        }
    }
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ProcessGuardStatus {
    pub enabled: bool,
    pub interval_seconds: u64,
    pub last_scan_at: Option<String>,
    pub dataset_entries: usize,
    pub alerts: Vec<ProcessGuardAlert>,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ProcessGuardReport {
    pub scanned_at: String,
    pub total_processes: usize,
    pub total_connections: usize,
    pub unsigned_with_network: usize,
    pub unusual_path_count: usize,
    pub threat_matches: usize,
    pub dataset_entries: usize,
    pub entries: Vec<ProcessGuardEntry>,
    pub status: ProcessGuardStatus,
}

pub struct ProcessGuardState {
    path: PathBuf,
    inner: Mutex<ProcessGuardPersisted>,
    alerted_keys: Mutex<HashSet<String>>,
    ptr_cache: Mutex<HashMap<String, Option<String>>>,
}

impl ProcessGuardState {
    pub fn load(dir: PathBuf) -> Self {
        let path = dir.join(STATE_FILE);
        let data: ProcessGuardPersisted = fs::read_to_string(&path)
            .ok()
            .and_then(|s| serde_json::from_str(&s).ok())
            .unwrap_or_default();
        Self {
            path,
            inner: Mutex::new(data),
            alerted_keys: Mutex::new(HashSet::new()),
            ptr_cache: Mutex::new(HashMap::new()),
        }
    }

    fn save_locked(&self, data: &ProcessGuardPersisted) {
        if let Some(parent) = self.path.parent() {
            let _ = fs::create_dir_all(parent);
        }
        if let Ok(json) = serde_json::to_string_pretty(data) {
            let _ = fs::write(&self.path, json);
        }
    }

    fn status(&self, dataset_entries: usize) -> ProcessGuardStatus {
        let g = self.inner.lock().map(|d| d.clone()).unwrap_or_default();
        ProcessGuardStatus {
            enabled: g.enabled,
            interval_seconds: g.interval_seconds,
            last_scan_at: g.last_scan_at,
            dataset_entries,
            alerts: g.alerts,
        }
    }
}

fn check_unusual_path(path: &str) -> (bool, Option<String>) {
    let lower = path.replace('/', "\\").to_ascii_lowercase();
    if lower.contains("\\appdata\\local\\temp\\") || lower.contains("\\windows\\temp\\") {
        return (true, Some("Running from Temp directory (%TEMP%)".into()));
    }
    if lower.contains("\\appdata\\roaming\\") {
        return (true, Some("Running from %APPDATA% (Roaming)".into()));
    }
    if lower.contains("\\appdata\\local\\") {
        return (true, Some("Running from %LOCALAPPDATA%".into()));
    }
    if lower.contains("\\users\\public\\") {
        return (true, Some("Running from C:\\Users\\Public".into()));
    }
    if lower.contains("\\downloads\\") {
        return (true, Some("Running from Downloads folder".into()));
    }
    if lower.contains("\\programdata\\") {
        return (true, Some("Running from %ProgramData%".into()));
    }
    (false, None)
}

#[cfg(windows)]
fn resolve_ptr_batch(ips: &[String]) -> HashMap<String, Option<String>> {
    use std::os::windows::process::CommandExt;
    const CREATE_NO_WINDOW: u32 = 0x08000000;

    let mut out_map = HashMap::new();
    if ips.is_empty() {
        return out_map;
    }
    let slice: Vec<&str> = ips.iter().take(25).map(|s| s.as_str()).collect();
    let joined = slice
        .iter()
        .map(|ip| format!("'{}'", ip.replace('\'', "''")))
        .collect::<Vec<_>>()
        .join(",");
    let ps_script = format!(
        "$ErrorActionPreference='SilentlyContinue'; @({joined}) | ForEach-Object {{ $ip=$_; $h=''; try {{ $h=[System.Net.Dns]::GetHostEntry($ip).HostName }} catch {{}}; [PSCustomObject]@{{ip=$ip;host=$h}} }} | ConvertTo-Json -Compress"
    );
    let output = std::process::Command::new("powershell")
        .args(["-NoProfile", "-NonInteractive", "-Command", &ps_script])
        .creation_flags(CREATE_NO_WINDOW)
        .output();
    let Ok(output) = output else {
        return out_map;
    };
    if !output.status.success() {
        return out_map;
    }
    let raw = String::from_utf8_lossy(&output.stdout);
    let Ok(val) = serde_json::from_str::<serde_json::Value>(raw.trim()) else {
        return out_map;
    };
    let items: Vec<&serde_json::Value> = match val.as_array() {
        Some(arr) => arr.iter().collect(),
        None if val.is_object() => vec![&val],
        _ => Vec::new(),
    };
    for item in items {
        let Some(ip) = item.get("ip").and_then(|v| v.as_str()) else {
            continue;
        };
        let host = item
            .get("host")
            .and_then(|v| v.as_str())
            .map(|s| s.trim().to_ascii_lowercase())
            .filter(|s| !s.is_empty() && s != ip);
        out_map.insert(ip.to_string(), host);
    }
    out_map
}

#[cfg(not(windows))]
fn resolve_ptr_batch(_ips: &[String]) -> HashMap<String, Option<String>> {
    HashMap::new()
}

fn run_guard_internal(
    state: &ProcessGuardState,
    app: Option<&AppHandle>,
    resolve_dns: bool,
) -> Result<ProcessGuardReport> {
    let conn_report = port_monitor::scan_conns()?;
    let datasets = LoadedDatasets::load_enabled();
    let dataset_entries = datasets.total_entries;

    // Optionally resolve public remote IPs not yet in cache
    if resolve_dns {
        let missing_ips: Vec<String> = {
            let cache = state.ptr_cache.lock().map_err(|_| YeCryptError::PqcError("PTR cache poisoned".into()))?;
            let mut set = HashSet::new();
            for c in &conn_report.entries {
                if c.remote_kind == "public" && !cache.contains_key(&c.remote_address) {
                    set.insert(c.remote_address.clone());
                }
            }
            set.into_iter().collect()
        };
        if !missing_ips.is_empty() {
            let resolved = resolve_ptr_batch(&missing_ips);
            if let Ok(mut cache) = state.ptr_cache.lock() {
                for ip in missing_ips {
                    let val = resolved.get(&ip).cloned().unwrap_or(None);
                    cache.insert(ip, val);
                }
            }
        }
    }

    // Group connections by PID
    struct PidBucket {
        pid: u32,
        process_name: String,
        executable_path: Option<String>,
        is_yecrypt: bool,
        connections: Vec<port_monitor::ConnEntry>,
    }

    let mut by_pid: HashMap<u32, PidBucket> = HashMap::new();
    for c in conn_report.entries {
        let b = by_pid.entry(c.pid).or_insert_with(|| PidBucket {
            pid: c.pid,
            process_name: c.process.clone(),
            executable_path: c.path.clone(),
            is_yecrypt: c.is_yecrypt,
            connections: Vec::new(),
        });
        if b.executable_path.is_none() && c.path.is_some() {
            b.executable_path = c.path.clone();
        }
        b.connections.push(c);
    }

    // Unique executable paths for Authenticode + BLAKE3
    let unique_paths: Vec<String> = by_pid
        .values()
        .filter_map(|b| b.executable_path.clone())
        .collect::<HashSet<_>>()
        .into_iter()
        .collect();

    let sigs = batch_authenticode(&unique_paths);
    let mut hashes: HashMap<String, Option<String>> = HashMap::new();
    for p in &unique_paths {
        hashes.insert(p.clone(), hash_blake3(p));
    }

    let ptr_snapshot: HashMap<String, Option<String>> = state
        .ptr_cache
        .lock()
        .map(|c| c.clone())
        .unwrap_or_default();

    let mut entries: Vec<ProcessGuardEntry> = Vec::with_capacity(by_pid.len());
    let mut total_connections = 0usize;
    let mut unsigned_with_network = 0usize;
    let mut unusual_path_count = 0usize;
    let mut threat_matches = 0usize;

    let now_str = chrono::Local::now().format("%Y-%m-%d %H:%M:%S").to_string();
    let mut new_alerts: Vec<ProcessGuardAlert> = Vec::new();

    for (_pid, bucket) in by_pid {
        let (sig_status, signer) = match bucket.executable_path.as_ref().and_then(|p| sigs.get(p)) {
            Some((st, sn)) => (st.clone(), sn.clone()),
            None => (
                if bucket.executable_path.is_some() {
                    "Unknown".to_string()
                } else {
                    "Unknown".to_string()
                },
                None,
            ),
        };
        let blake3 = bucket
            .executable_path
            .as_ref()
            .and_then(|p| hashes.get(p).cloned().flatten());
        let (unusual_path, unusual_path_reason) = bucket
            .executable_path
            .as_deref()
            .map(check_unusual_path)
            .unwrap_or((false, None));

        if unusual_path {
            unusual_path_count += 1;
        }

        let mut conn_items = Vec::with_capacity(bucket.connections.len());
        let mut pub_count = 0usize;
        let mut proc_threat_count = 0usize;

        for c in bucket.connections {
            total_connections += 1;
            if c.remote_kind == "public" {
                pub_count += 1;
            }
            let remote_host = ptr_snapshot.get(&c.remote_address).cloned().flatten();

            let mut threat_match = datasets
                .match_entry("", &c.remote_address.to_ascii_lowercase())
                .map(|(matched_on, feed_name, threat_type)| ThreatMatchInfo {
                    feed_name,
                    threat_type,
                    matched_on: format!("IP ({matched_on})"),
                });
            if threat_match.is_none() {
                if let Some(ref host) = remote_host {
                    threat_match = datasets.match_entry("", host).map(|(matched_on, feed_name, threat_type)| {
                        ThreatMatchInfo {
                            feed_name,
                            threat_type,
                            matched_on: format!("PTR ({matched_on})"),
                        }
                    });
                }
            }

            if let Some(ref tm) = threat_match {
                proc_threat_count += 1;
                threat_matches += 1;

                let alert_key = format!(
                    "threat:{}:{}:{}",
                    bucket.process_name.to_ascii_lowercase(),
                    c.remote_address,
                    c.remote_port
                );
                let is_new = state
                    .alerted_keys
                    .lock()
                    .map(|mut s| s.insert(alert_key))
                    .unwrap_or(false);
                if is_new {
                    new_alerts.push(ProcessGuardAlert {
                        id: format!("pg-{}-{}", chrono::Utc::now().timestamp_millis(), new_alerts.len()),
                        detected_at: now_str.clone(),
                        pid: bucket.pid,
                        process_name: bucket.process_name.clone(),
                        executable_path: bucket.executable_path.clone(),
                        signature_status: sig_status.clone(),
                        unusual_path,
                        remote_address: c.remote_address.clone(),
                        remote_port: c.remote_port,
                        reason: format!(
                            "Matched threat dataset '{}' ({}) on {}",
                            tm.feed_name, tm.threat_type, c.remote_address
                        ),
                    });
                }
            } else if !bucket.is_yecrypt
                && bucket.executable_path.is_some()
                && sig_status != "Valid"
                && sig_status != "Unknown"
                && c.remote_kind == "public"
            {
                let alert_key = format!(
                    "unsigned:{}:{}:{}",
                    bucket
                        .executable_path
                        .as_deref()
                        .unwrap_or(&bucket.process_name)
                        .to_ascii_lowercase(),
                    c.remote_address,
                    c.remote_port
                );
                let is_new = state
                    .alerted_keys
                    .lock()
                    .map(|mut s| s.insert(alert_key))
                    .unwrap_or(false);
                if is_new {
                    let reason = if let Some(ref up) = unusual_path_reason {
                        format!(
                            "Unsigned process ({}) opened public connection to {}:{}",
                            up, c.remote_address, c.remote_port
                        )
                    } else {
                        format!(
                            "Unsigned process opened public connection to {}:{}",
                            c.remote_address, c.remote_port
                        )
                    };
                    new_alerts.push(ProcessGuardAlert {
                        id: format!("pg-{}-{}", chrono::Utc::now().timestamp_millis(), new_alerts.len()),
                        detected_at: now_str.clone(),
                        pid: bucket.pid,
                        process_name: bucket.process_name.clone(),
                        executable_path: bucket.executable_path.clone(),
                        signature_status: sig_status.clone(),
                        unusual_path,
                        remote_address: c.remote_address.clone(),
                        remote_port: c.remote_port,
                        reason,
                    });
                }
            }

            conn_items.push(ProcessConnectionItem {
                local_address: c.local_address,
                local_port: c.local_port,
                remote_address: c.remote_address,
                remote_port: c.remote_port,
                remote_host,
                state: c.state,
                remote_kind: c.remote_kind,
                threat_match,
            });
        }

        let is_unsigned_or_invalid = sig_status == "NotSigned" || sig_status == "Invalid";
        if is_unsigned_or_invalid && !conn_items.is_empty() {
            unsigned_with_network += 1;
        }

        let risk_level = if proc_threat_count > 0 {
            "Critical"
        } else if is_unsigned_or_invalid && (unusual_path || pub_count > 0) {
            "High"
        } else if is_unsigned_or_invalid || (unusual_path && pub_count > 0) {
            "Medium"
        } else {
            "Low"
        }
        .to_string();

        entries.push(ProcessGuardEntry {
            pid: bucket.pid,
            process_name: bucket.process_name,
            executable_path: bucket.executable_path,
            blake3,
            signature_status: sig_status,
            signer,
            unusual_path,
            unusual_path_reason,
            is_yecrypt: bucket.is_yecrypt,
            connection_count: conn_items.len(),
            public_connection_count: pub_count,
            threat_match_count: proc_threat_count,
            risk_level,
            connections: conn_items,
        });
    }

    // Sort by risk severity (Critical -> High -> Medium -> Low), then public connections
    entries.sort_by(|a, b| {
        let rank = |r: &str| match r {
            "Critical" => 3,
            "High" => 2,
            "Medium" => 1,
            _ => 0,
        };
        rank(&b.risk_level)
            .cmp(&rank(&a.risk_level))
            .then_with(|| b.public_connection_count.cmp(&a.public_connection_count))
            .then_with(|| a.process_name.to_lowercase().cmp(&b.process_name.to_lowercase()))
    });

    let status = {
        let mut g = state
            .inner
            .lock()
            .map_err(|_| YeCryptError::PqcError("Process guard lock poisoned".into()))?;
        for a in new_alerts.iter().rev() {
            g.alerts.insert(0, a.clone());
        }
        if g.alerts.len() > 100 {
            g.alerts.truncate(100);
        }
        g.last_scan_at = Some(now_str.clone());
        state.save_locked(&g);
        ProcessGuardStatus {
            enabled: g.enabled,
            interval_seconds: g.interval_seconds,
            last_scan_at: g.last_scan_at.clone(),
            dataset_entries,
            alerts: g.alerts.clone(),
        }
    };

    if !new_alerts.is_empty() {
        if let Some(app_handle) = app {
            let first = &new_alerts[0];
            crate::notify::notify(
                app_handle,
                crate::notify::Category::UnusualAccess,
                &format!("procguard:{}:{}", first.detected_at, new_alerts.len()),
                "Suspicious Process Network Activity",
                &format!(
                    "{} suspicious network event(s) detected: '{}' -> {}:{} ({})",
                    new_alerts.len(),
                    first.process_name,
                    first.remote_address,
                    first.remote_port,
                    first.reason
                ),
            );
        }
    }

    Ok(ProcessGuardReport {
        scanned_at: now_str,
        total_processes: entries.len(),
        total_connections,
        unsigned_with_network,
        unusual_path_count,
        threat_matches,
        dataset_entries,
        entries,
        status,
    })
}

pub fn spawn_monitor(app: AppHandle) {
    std::thread::spawn(move || loop {
        let interval = app
            .try_state::<ProcessGuardState>()
            .and_then(|s| s.inner.lock().ok().map(|g| (g.enabled, g.interval_seconds)))
            .unwrap_or((false, 120));
        std::thread::sleep(Duration::from_secs(interval.1.clamp(30, 3600)));
        let Some(state) = app.try_state::<ProcessGuardState>() else {
            continue;
        };
        let enabled = state.inner.lock().map(|g| g.enabled).unwrap_or(false);
        if !enabled {
            continue;
        }
        let _ = run_guard_internal(&state, Some(&app), false);
    });
}

#[tauri::command]
pub async fn scan_process_guard(
    app: AppHandle,
    resolve_dns: Option<bool>,
) -> Result<ProcessGuardReport> {
    let resolve = resolve_dns.unwrap_or(false);
    tauri::async_runtime::spawn_blocking(move || {
        let state = app
            .try_state::<ProcessGuardState>()
            .ok_or_else(|| YeCryptError::InvalidPath("Process guard state not initialized.".into()))?;
        run_guard_internal(&state, Some(&app), resolve)
    })
    .await
    .map_err(|e| YeCryptError::InvalidPath(e.to_string()))?
}

#[tauri::command]
pub fn get_process_guard_status(state: State<'_, ProcessGuardState>) -> ProcessGuardStatus {
    let count = LoadedDatasets::load_enabled().total_entries;
    state.status(count)
}

#[tauri::command]
pub fn set_process_guard_config(
    state: State<'_, ProcessGuardState>,
    enabled: bool,
    interval_seconds: u64,
) -> Result<ProcessGuardStatus> {
    let mut g = state
        .inner
        .lock()
        .map_err(|_| YeCryptError::PqcError("Process guard lock poisoned".into()))?;
    g.enabled = enabled;
    g.interval_seconds = interval_seconds.clamp(30, 3600);
    state.save_locked(&g);
    let count = LoadedDatasets::load_enabled().total_entries;
    Ok(ProcessGuardStatus {
        enabled: g.enabled,
        interval_seconds: g.interval_seconds,
        last_scan_at: g.last_scan_at.clone(),
        dataset_entries: count,
        alerts: g.alerts.clone(),
    })
}

#[tauri::command]
pub fn clear_process_guard_alerts(state: State<'_, ProcessGuardState>) -> Result<ProcessGuardStatus> {
    let mut g = state
        .inner
        .lock()
        .map_err(|_| YeCryptError::PqcError("Process guard lock poisoned".into()))?;
    g.alerts.clear();
    state.save_locked(&g);
    if let Ok(mut keys) = state.alerted_keys.lock() {
        keys.clear();
    }
    let count = LoadedDatasets::load_enabled().total_entries;
    Ok(ProcessGuardStatus {
        enabled: g.enabled,
        interval_seconds: g.interval_seconds,
        last_scan_at: g.last_scan_at.clone(),
        dataset_entries: count,
        alerts: g.alerts.clone(),
    })
}
