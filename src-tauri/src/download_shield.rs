//! Real-Time Download Shield (Firewall / Audit).
//!
//! Continuously watches the Downloads folder (and any user-configured folders).
//! When a `.exe`, `.msi`, `.ps1`, `.zip`, or other executable/archive finishes
//! downloading (ignoring `.crdownload` / `.part` / `.tmp`), it automatically:
//! - Computes SHA-256 and BLAKE3 hashes
//! - Verifies Authenticode digital signature
//! - Detects masqueraded double extensions (e.g. `.pdf.exe`) & RLO spoofing
//! - Dispatches a Notification Center alert and lets the user paste an
//!   official checksum to verify integrity in one click.

use std::collections::{HashMap, HashSet};
use std::fs::{self, File};
use std::io::Read;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::{Duration, SystemTime};

use chrono::Utc;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use tauri::{AppHandle, Emitter, Manager, State};

use crate::error::{Result, YeCryptError};
use crate::startup_audit::batch_authenticode;

const STATE_FILE: &str = "download-shield.json";
const MAX_EVENTS: usize = 100;

const WATCHED_EXTS: &[&str] = &[
    "exe", "msi", "msix", "ps1", "psm1", "bat", "cmd", "vbs", "vbe", "js", "jse", "hta", "wsf",
    "lnk", "scr", "dll", "com", "cpl", "reg", "zip", "rar", "7z", "iso", "img",
];

const EXEC_EXTS: &[&str] = &[
    "exe", "msi", "msix", "ps1", "psm1", "bat", "cmd", "vbs", "vbe", "js", "jse", "hta", "wsf",
    "lnk", "scr", "dll", "com", "cpl", "reg",
];

const DECOY_EXTS: &[&str] = &[
    "pdf", "doc", "docx", "xls", "xlsx", "ppt", "pptx", "txt", "rtf", "jpg", "jpeg", "png",
    "gif", "webp", "mp3", "mp4", "zip", "rar", "7z", "csv", "html",
];

const PARTIAL_EXTS: &[&str] = &["crdownload", "part", "tmp", "download", "opdownload", "partial"];

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct DownloadShieldEvent {
    pub id: String,
    pub file_name: String,
    pub path: String,
    pub extension: String,
    pub size_bytes: u64,
    pub detected_at: String,
    pub sha256: String,
    pub blake3: String,
    pub signature_status: String, // "Valid" | "NotSigned" | "Invalid" | "Unknown"
    pub signer: Option<String>,
    pub double_extension: Option<String>,
    pub rlo_spoof: bool,
    pub risk_level: String, // "Critical" | "High" | "Medium" | "Low"
    pub expected_checksum: Option<String>,
    pub checksum_match: Option<bool>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct DownloadShieldStatus {
    pub enabled: bool,
    pub watched_folders: Vec<String>,
    pub last_event_at: Option<String>,
    pub events: Vec<DownloadShieldEvent>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
struct PersistedShield {
    enabled: bool,
    watched_folders: Vec<String>,
    last_event_at: Option<String>,
    events: Vec<DownloadShieldEvent>,
    seen_keys: Vec<String>,
}

impl Default for PersistedShield {
    fn default() -> Self {
        Self {
            enabled: true,
            watched_folders: default_download_folders(),
            last_event_at: None,
            events: Vec::new(),
            seen_keys: Vec::new(),
        }
    }
}

pub struct DownloadShieldState {
    file_path: PathBuf,
    inner: Arc<Mutex<PersistedShield>>,
}

fn default_download_folders() -> Vec<String> {
    let mut out = Vec::new();
    if let Ok(home) = std::env::var("USERPROFILE").or_else(|_| std::env::var("HOME")) {
        let dl = PathBuf::from(home).join("Downloads");
        if dl.is_dir() {
            out.push(dl.to_string_lossy().to_string());
        }
    }
    out
}

fn detect_double_extension(file_name: &str) -> Option<String> {
    let parts: Vec<&str> = file_name.split('.').collect();
    if parts.len() < 3 {
        return None;
    }
    let last = parts.last()?.to_ascii_lowercase();
    let prev = parts[parts.len() - 2].to_ascii_lowercase();
    if EXEC_EXTS.contains(&last.as_str()) && DECOY_EXTS.contains(&prev.as_str()) {
        Some(format!(".{prev}.{last}"))
    } else {
        None
    }
}

fn compute_hashes(path: &Path) -> Result<(String, String)> {
    let mut file = File::open(path)?;
    let mut sha = Sha256::new();
    let mut b3 = blake3::Hasher::new();
    let mut buf = [0u8; 65536];
    loop {
        let n = file.read(&mut buf)?;
        if n == 0 {
            break;
        }
        sha.update(&buf[..n]);
        b3.update(&buf[..n]);
    }
    Ok((
        hex::encode(sha.finalize()),
        b3.finalize().to_hex().to_string(),
    ))
}

fn file_key(path: &Path, size: u64, modified: SystemTime) -> String {
    let secs = modified
        .duration_since(SystemTime::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);
    format!("{}|{}|{}", path.to_string_lossy(), size, secs)
}

fn analyze_file(path: &Path, size_bytes: u64) -> Result<DownloadShieldEvent> {
    let file_name = path
        .file_name()
        .map(|s| s.to_string_lossy().to_string())
        .unwrap_or_default();
    let extension = path
        .extension()
        .map(|s| s.to_string_lossy().to_ascii_lowercase())
        .unwrap_or_default();

    let (sha256, blake3) = compute_hashes(path)?;
    let path_str = path.to_string_lossy().to_string();
    let sig_map = batch_authenticode(&[path_str.clone()]);
    let (signature_status, signer) = match sig_map.get(&path_str) {
        Some((status, signer)) => (status.clone(), signer.clone()),
        None => ("Unknown".to_string(), None),
    };

    let double_extension = detect_double_extension(&file_name);
    let rlo_spoof = file_name.contains('\u{202E}');
    let is_exec = EXEC_EXTS.contains(&extension.as_str());

    let risk_level = if double_extension.is_some()
        || rlo_spoof
        || signature_status == "Invalid"
    {
        "Critical".to_string()
    } else if is_exec && signature_status != "Valid" {
        "High".to_string()
    } else if !is_exec && signature_status != "Valid" {
        "Low".to_string()
    } else {
        "Low".to_string()
    };

    let now = Utc::now().to_rfc3339();
    Ok(DownloadShieldEvent {
        id: format!("dl-{}", Utc::now().timestamp_nanos_opt().unwrap_or(0)),
        file_name,
        path: path_str,
        extension,
        size_bytes,
        detected_at: now,
        sha256,
        blake3,
        signature_status,
        signer,
        double_extension,
        rlo_spoof,
        risk_level,
        expected_checksum: None,
        checksum_match: None,
    })
}

fn scan_folders_for_new(
    state: &DownloadShieldState,
    app: Option<&AppHandle>,
    max_age_secs: Option<u64>,
) -> Vec<DownloadShieldEvent> {
    let (folders, seen_set): (Vec<String>, HashSet<String>) = {
        let Ok(g) = state.inner.lock() else {
            return Vec::new();
        };
        if !g.enabled && max_age_secs.is_none() {
            return Vec::new();
        }
        (
            g.watched_folders.clone(),
            g.seen_keys.iter().cloned().collect(),
        )
    };

    let mut candidates: Vec<(PathBuf, u64, SystemTime, String)> = Vec::new();
    let now = SystemTime::now();

    for folder in &folders {
        let Ok(entries) = fs::read_dir(folder) else {
            continue;
        };
        for entry in entries.flatten() {
            let path = entry.path();
            if !path.is_file() {
                continue;
            }
            let Some(ext) = path.extension().map(|e| e.to_string_lossy().to_ascii_lowercase())
            else {
                continue;
            };
            if PARTIAL_EXTS.contains(&ext.as_str()) {
                continue;
            }
            let file_name = path
                .file_name()
                .map(|s| s.to_string_lossy().to_string())
                .unwrap_or_default();
            let has_double = detect_double_extension(&file_name).is_some();
            if !WATCHED_EXTS.contains(&ext.as_str()) && !has_double {
                continue;
            }
            let Ok(meta) = entry.metadata() else {
                continue;
            };
            let size = meta.len();
            if size == 0 {
                continue;
            }
            let modified = meta.modified().unwrap_or(now);
            if let Some(age) = max_age_secs {
                if let Ok(elapsed) = now.duration_since(modified) {
                    if elapsed.as_secs() > age {
                        continue;
                    }
                }
            }
            let key = file_key(&path, size, modified);
            if !seen_set.contains(&key) {
                candidates.push((path, size, modified, key));
            }
        }
    }

    if candidates.is_empty() {
        return Vec::new();
    }

    let mut new_events = Vec::new();
    for (path, size, _, key) in candidates {
        if let Ok(ev) = analyze_file(&path, size) {
            new_events.push((ev, key));
        }
    }

    if new_events.is_empty() {
        return Vec::new();
    }

    let mut emitted = Vec::new();
    if let Ok(mut g) = state.inner.lock() {
        for (ev, key) in new_events {
            if !g.seen_keys.contains(&key) {
                g.seen_keys.push(key);
            }
            if g.seen_keys.len() > 500 {
                let drain = g.seen_keys.len() - 500;
                g.seen_keys.drain(0..drain);
            }
            g.last_event_at = Some(ev.detected_at.clone());
            if let Some(app_handle) = app {
                let title = if ev.risk_level == "Critical" || ev.risk_level == "High" {
                    format!("Download Shield Alert: {}", ev.file_name)
                } else {
                    format!("Download Verified: {}", ev.file_name)
                };
                let body = format!(
                    "Sig: {} | BLAKE3: {}... | SHA-256: {}...",
                    ev.signature_status,
                    &ev.blake3[..12],
                    &ev.sha256[..12]
                );
                crate::notify::notify(
                    app_handle,
                    crate::notify::Category::UnusualAccess,
                    &format!("dlshield:{}", ev.id),
                    &title,
                    &body,
                );
                let _ = app_handle.emit("download-shield:new", &ev);
            }
            g.events.insert(0, ev.clone());
            emitted.push(ev);
        }
        if g.events.len() > MAX_EVENTS {
            g.events.truncate(MAX_EVENTS);
        }
        state.save_locked(&g);
    }

    emitted
}

impl DownloadShieldState {
    pub fn load(app_data_dir: PathBuf) -> Self {
        let _ = fs::create_dir_all(&app_data_dir);
        let file_path = app_data_dir.join(STATE_FILE);
        let mut persisted: PersistedShield = if file_path.exists() {
            fs::read_to_string(&file_path)
                .ok()
                .and_then(|s| serde_json::from_str(&s).ok())
                .unwrap_or_default()
        } else {
            PersistedShield::default()
        };
        if persisted.watched_folders.is_empty() {
            persisted.watched_folders = default_download_folders();
        }
        // Seed existing files on first run so old downloads do not flood alerts.
        if persisted.seen_keys.is_empty() {
            for folder in &persisted.watched_folders {
                if let Ok(entries) = fs::read_dir(folder) {
                    for entry in entries.flatten() {
                        let p = entry.path();
                        if p.is_file() {
                            if let Ok(meta) = entry.metadata() {
                                let modified = meta.modified().unwrap_or(SystemTime::now());
                                persisted.seen_keys.push(file_key(&p, meta.len(), modified));
                            }
                        }
                    }
                }
            }
        }
        Self {
            file_path,
            inner: Arc::new(Mutex::new(persisted)),
        }
    }

    fn save_locked(&self, data: &PersistedShield) {
        if let Ok(json) = serde_json::to_string_pretty(data) {
            let _ = fs::write(&self.file_path, json);
        }
    }

    pub fn start_watcher(&self, app: AppHandle) {
        let state_arc = Arc::clone(&self.inner);
        let file_path = self.file_path.clone();
        std::thread::spawn(move || {
            let shadow = DownloadShieldState {
                file_path,
                inner: state_arc,
            };
            let mut stabilizing: HashMap<String, u64> = HashMap::new();
            loop {
                std::thread::sleep(Duration::from_secs(4));
                let enabled = shadow
                    .inner
                    .lock()
                    .map(|g| g.enabled)
                    .unwrap_or(false);
                if !enabled {
                    continue;
                }
                // Simple size-stabilization check before scanning new files
                let folders = shadow
                    .inner
                    .lock()
                    .map(|g| g.watched_folders.clone())
                    .unwrap_or_default();
                let mut ready = false;
                for folder in &folders {
                    if let Ok(entries) = fs::read_dir(folder) {
                        for entry in entries.flatten() {
                            let p = entry.path();
                            if !p.is_file() {
                                continue;
                            }
                            if let Ok(meta) = entry.metadata() {
                                let k = p.to_string_lossy().to_string();
                                let sz = meta.len();
                                match stabilizing.get(&k) {
                                    Some(&prev) if prev == sz && sz > 0 => {
                                        ready = true;
                                    }
                                    _ => {
                                        stabilizing.insert(k, sz);
                                    }
                                }
                            }
                        }
                    }
                }
                if ready {
                    let _ = scan_folders_for_new(&shadow, Some(&app), None);
                }
            }
        });
    }
}

#[tauri::command]
pub fn get_download_shield_status(state: State<'_, DownloadShieldState>) -> Result<DownloadShieldStatus> {
    let g = state
        .inner
        .lock()
        .map_err(|_| YeCryptError::InvalidKey("Failed to read Download Shield state".into()))?;
    Ok(DownloadShieldStatus {
        enabled: g.enabled,
        watched_folders: g.watched_folders.clone(),
        last_event_at: g.last_event_at.clone(),
        events: g.events.clone(),
    })
}

#[tauri::command]
pub fn set_download_shield_config(
    app: AppHandle,
    state: State<'_, DownloadShieldState>,
    enabled: bool,
    watched_folders: Option<Vec<String>>,
) -> Result<DownloadShieldStatus> {
    if !enabled
        && app
            .try_state::<crate::compliance::GovernanceState>()
            .map(|g| g.is_control_locked("download_shield"))
            .unwrap_or(false)
    {
        return Err(YeCryptError::InvalidKey(
            "Download Shield cannot be disabled: locked by Administrator Governance Policy."
                .into(),
        ));
    }
    let mut g = state
        .inner
        .lock()
        .map_err(|_| YeCryptError::InvalidKey("Failed to update Download Shield".into()))?;
    g.enabled = enabled;
    if let Some(folders) = watched_folders {
        let cleaned: Vec<String> = folders
            .into_iter()
            .map(|f| f.trim().to_string())
            .filter(|f| !f.is_empty())
            .collect();
        if !cleaned.is_empty() {
            g.watched_folders = cleaned;
        }
    }
    state.save_locked(&g);
    Ok(DownloadShieldStatus {
        enabled: g.enabled,
        watched_folders: g.watched_folders.clone(),
        last_event_at: g.last_event_at.clone(),
        events: g.events.clone(),
    })
}

#[tauri::command]
pub async fn scan_downloads_now(
    app: AppHandle,
    state: State<'_, DownloadShieldState>,
) -> Result<Vec<DownloadShieldEvent>> {
    let arc = Arc::clone(&state.inner);
    let path = state.file_path.clone();
    tauri::async_runtime::spawn_blocking(move || {
        let shadow = DownloadShieldState {
            file_path: path,
            inner: arc,
        };
        scan_folders_for_new(&shadow, Some(&app), Some(7 * 86400))
    })
    .await
    .map_err(|e| YeCryptError::InvalidPath(e.to_string()))
}

#[tauri::command]
pub fn verify_download_checksum(
    state: State<'_, DownloadShieldState>,
    event_id: String,
    expected_checksum: String,
) -> Result<DownloadShieldEvent> {
    let cleaned = expected_checksum
        .trim()
        .trim_start_matches("sha256:")
        .trim_start_matches("SHA256:")
        .trim_start_matches("blake3:")
        .trim_start_matches("BLAKE3:")
        .trim()
        .to_ascii_lowercase();

    if cleaned.is_empty() {
        return Err(YeCryptError::InvalidFormat(
            "Expected checksum cannot be empty".into(),
        ));
    }

    let mut g = state
        .inner
        .lock()
        .map_err(|_| YeCryptError::InvalidKey("Failed to lock Download Shield".into()))?;
    let ev = g
        .events
        .iter_mut()
        .find(|e| e.id == event_id)
        .ok_or_else(|| YeCryptError::InvalidPath("Download event not found".into()))?;

    let matched = ev.sha256.eq_ignore_ascii_case(&cleaned)
        || ev.blake3.eq_ignore_ascii_case(&cleaned);
    ev.expected_checksum = Some(cleaned);
    ev.checksum_match = Some(matched);
    let updated = ev.clone();
    state.save_locked(&g);
    Ok(updated)
}

#[tauri::command]
pub fn clear_download_shield_events(state: State<'_, DownloadShieldState>) -> Result<()> {
    let mut g = state
        .inner
        .lock()
        .map_err(|_| YeCryptError::InvalidKey("Failed to lock Download Shield".into()))?;
    g.events.clear();
    state.save_locked(&g);
    Ok(())
}
