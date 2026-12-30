//! File Integrity Monitor (FIM) — BLAKE3 background watchdog for sensitive folders
//! (.ssh, .kube, .aws, .gnupg, .docker, etc.).

use std::collections::{HashMap, HashSet};
use std::fs;
use std::io::Read;
use std::path::{Path, PathBuf};
use std::sync::Mutex;
use std::time::{Duration, UNIX_EPOCH};

use serde::{Deserialize, Serialize};
use tauri::{AppHandle, Manager, State};
use walkdir::WalkDir;

use crate::error::{Result, YeCryptError};

const STATE_FILE: &str = "fim-state.json";
const MAX_FILE_BYTES: u64 = 32 * 1024 * 1024;

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct FimBaselineEntry {
    pub path: String,
    pub size: u64,
    pub modified_unix: i64,
    pub blake3: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct FimAlert {
    pub id: String,
    pub detected_at: String,
    pub kind: String, // "created" | "modified" | "deleted"
    pub path: String,
    pub folder: String,
    pub old_hash: Option<String>,
    pub new_hash: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
struct FimPersisted {
    enabled: bool,
    interval_seconds: u64,
    folders: Vec<String>,
    baseline: HashMap<String, FimBaselineEntry>,
    last_scan_at: Option<String>,
    alerts: Vec<FimAlert>,
}

impl Default for FimPersisted {
    fn default() -> Self {
        Self {
            enabled: false,
            interval_seconds: 60,
            folders: discover_default_folders(),
            baseline: HashMap::new(),
            last_scan_at: None,
            alerts: Vec::new(),
        }
    }
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct FimStatus {
    pub enabled: bool,
    pub interval_seconds: u64,
    pub folders: Vec<String>,
    pub baseline_count: usize,
    pub last_scan_at: Option<String>,
    pub alerts: Vec<FimAlert>,
}

pub struct FimState {
    path: PathBuf,
    inner: Mutex<FimPersisted>,
}

impl FimState {
    pub fn load(dir: PathBuf) -> Self {
        let path = dir.join(STATE_FILE);
        let data: FimPersisted = fs::read_to_string(&path)
            .ok()
            .and_then(|s| serde_json::from_str(&s).ok())
            .unwrap_or_default();
        Self {
            path,
            inner: Mutex::new(data),
        }
    }

    fn save_locked(&self, data: &FimPersisted) {
        if let Some(parent) = self.path.parent() {
            let _ = fs::create_dir_all(parent);
        }
        if let Ok(json) = serde_json::to_string_pretty(data) {
            let _ = fs::write(&self.path, json);
        }
    }

    fn status(&self) -> FimStatus {
        let g = self.inner.lock().map(|d| d.clone()).unwrap_or_default();
        FimStatus {
            enabled: g.enabled,
            interval_seconds: g.interval_seconds,
            folders: g.folders,
            baseline_count: g.baseline.len(),
            last_scan_at: g.last_scan_at,
            alerts: g.alerts,
        }
    }
}

pub fn discover_default_folders() -> Vec<String> {
    let Some(home) = std::env::var_os("USERPROFILE")
        .or_else(|| std::env::var_os("HOME"))
        .map(PathBuf::from)
    else {
        return Vec::new();
    };
    let candidates = [
        ".ssh",
        ".kube",
        ".aws",
        ".gnupg",
        ".docker",
        ".azure",
        ".config/gcloud",
    ];
    candidates
        .iter()
        .map(|rel| home.join(rel))
        .filter(|p| p.is_dir())
        .map(|p| p.display().to_string())
        .collect()
}

fn hash_file_blake3(path: &Path) -> Option<FimBaselineEntry> {
    let meta = fs::metadata(path).ok()?;
    if !meta.is_file() || meta.len() > MAX_FILE_BYTES {
        return None;
    }
    let modified_unix = meta
        .modified()
        .ok()
        .and_then(|t| t.duration_since(UNIX_EPOCH).ok())
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0);

    let mut file = fs::File::open(path).ok()?;
    let mut hasher = blake3::Hasher::new();
    let mut buf = [0u8; 64 * 1024];
    loop {
        let n = file.read(&mut buf).ok()?;
        if n == 0 {
            break;
        }
        hasher.update(&buf[..n]);
    }
    Some(FimBaselineEntry {
        path: path.display().to_string(),
        size: meta.len(),
        modified_unix,
        blake3: hasher.finalize().to_hex().to_string(),
    })
}

fn collect_folder_entries(folders: &[String]) -> HashMap<String, (String, FimBaselineEntry)> {
    let mut out = HashMap::new();
    for folder in folders {
        let root = Path::new(folder);
        if !root.is_dir() {
            continue;
        }
        for entry in WalkDir::new(root)
            .max_depth(4)
            .follow_links(false)
            .into_iter()
            .filter_map(|e| e.ok())
        {
            if !entry.file_type().is_file() {
                continue;
            }
            let p = entry.path();
            let s = p.to_string_lossy();
            if s.ends_with(".tmp") || s.contains("\\.git\\") || s.contains("/.git/") {
                continue;
            }
            if let Some(hashed) = hash_file_blake3(p) {
                out.insert(hashed.path.clone(), (folder.clone(), hashed));
            }
        }
    }
    out
}

fn run_scan_internal(state: &FimState, app: Option<&AppHandle>, silent_baseline: bool) -> FimStatus {
    let folders = {
        let g = state.inner.lock().map(|d| d.folders.clone()).unwrap_or_default();
        g
    };
    let current = collect_folder_entries(&folders);
    let now_str = chrono::Local::now().format("%Y-%m-%d %H:%M:%S").to_string();

    let mut new_alerts = Vec::new();
    let status = {
        let mut g = state.inner.lock().expect("fim lock");
        if silent_baseline || g.baseline.is_empty() {
            g.baseline = current.into_iter().map(|(k, (_, v))| (k, v)).collect();
            g.last_scan_at = Some(now_str);
            state.save_locked(&g);
            return FimStatus {
                enabled: g.enabled,
                interval_seconds: g.interval_seconds,
                folders: g.folders.clone(),
                baseline_count: g.baseline.len(),
                last_scan_at: g.last_scan_at.clone(),
                alerts: g.alerts.clone(),
            };
        }

        let folder_set: Vec<String> = g.folders.clone();
        let seen_paths: HashSet<String> = current.keys().cloned().collect();

        // Detect created and modified files
        for (path, (folder, entry)) in &current {
            match g.baseline.get(path) {
                None => {
                    new_alerts.push(FimAlert {
                        id: format!("fim-{}-c-{}", chrono::Utc::now().timestamp_millis(), new_alerts.len()),
                        detected_at: now_str.clone(),
                        kind: "created".into(),
                        path: path.clone(),
                        folder: folder.clone(),
                        old_hash: None,
                        new_hash: Some(entry.blake3.clone()),
                    });
                }
                Some(prev) if prev.blake3 != entry.blake3 => {
                    new_alerts.push(FimAlert {
                        id: format!("fim-{}-m-{}", chrono::Utc::now().timestamp_millis(), new_alerts.len()),
                        detected_at: now_str.clone(),
                        kind: "modified".into(),
                        path: path.clone(),
                        folder: folder.clone(),
                        old_hash: Some(prev.blake3.clone()),
                        new_hash: Some(entry.blake3.clone()),
                    });
                }
                _ => {}
            }
        }

        // Detect deleted files under currently watched folders
        let existing_keys: Vec<String> = g.baseline.keys().cloned().collect();
        for old_path in existing_keys {
            if !seen_paths.contains(&old_path) {
                if let Some(folder) = folder_set.iter().find(|f| old_path.starts_with(f.as_str())) {
                    let prev_hash = g.baseline.get(&old_path).map(|e| e.blake3.clone());
                    new_alerts.push(FimAlert {
                        id: format!("fim-{}-d-{}", chrono::Utc::now().timestamp_millis(), new_alerts.len()),
                        detected_at: now_str.clone(),
                        kind: "deleted".into(),
                        path: old_path,
                        folder: folder.clone(),
                        old_hash: prev_hash,
                        new_hash: None,
                    });
                }
            }
        }

        // Update baseline so the same change doesn't spam every interval
        g.baseline = current.into_iter().map(|(k, (_, v))| (k, v)).collect();
        g.last_scan_at = Some(now_str);
        for a in new_alerts.iter().rev() {
            g.alerts.insert(0, a.clone());
        }
        if g.alerts.len() > 200 {
            g.alerts.truncate(200);
        }
        state.save_locked(&g);

        FimStatus {
            enabled: g.enabled,
            interval_seconds: g.interval_seconds,
            folders: g.folders.clone(),
            baseline_count: g.baseline.len(),
            last_scan_at: g.last_scan_at.clone(),
            alerts: g.alerts.clone(),
        }
    };

    if !new_alerts.is_empty() {
        if let Some(app_handle) = app {
            let count = new_alerts.len();
            let first = &new_alerts[0];
            crate::notify::notify(
                app_handle,
                crate::notify::Category::UnusualAccess,
                &format!("fim:{}:{}", first.detected_at, count),
                "File Integrity Alert",
                &format!(
                    "{count} sensitive file change(s) detected outside YeCrypt (e.g. {} in {}).",
                    first.kind, first.folder
                ),
            );
        }
    }

    status
}

pub fn spawn_monitor(app: AppHandle) {
    std::thread::spawn(move || loop {
        let interval = app
            .try_state::<FimState>()
            .and_then(|s| s.inner.lock().ok().map(|g| (g.enabled, g.interval_seconds)))
            .unwrap_or((false, 60));
        std::thread::sleep(Duration::from_secs(interval.1.clamp(15, 3600)));
        let Some(state) = app.try_state::<FimState>() else {
            continue;
        };
        let enabled = state.inner.lock().map(|g| g.enabled).unwrap_or(false);
        if !enabled {
            continue;
        }
        let _ = run_scan_internal(&state, Some(&app), false);
    });
}

#[tauri::command]
pub fn get_fim_status(state: State<'_, FimState>) -> FimStatus {
    state.status()
}

#[tauri::command]
pub fn get_default_fim_folders() -> Vec<String> {
    discover_default_folders()
}

pub(crate) fn add_monitored_folder(state: &FimState, folder: String) {
    let changed = {
        let Ok(mut g) = state.inner.lock() else {
            return;
        };
        if g.folders.iter().any(|f| f.eq_ignore_ascii_case(&folder)) {
            false
        } else {
            g.folders.push(folder);
            g.enabled = true;
            state.save_locked(&g);
            true
        }
    };
    if changed {
        let _ = run_scan_internal(state, None, true);
    }
}

#[tauri::command]
pub async fn set_fim_config(
    app: AppHandle,
    enabled: bool,
    interval_seconds: u64,
    folders: Vec<String>,
) -> Result<FimStatus> {
    if !enabled
        && app
            .try_state::<crate::compliance::GovernanceState>()
            .map(|g| g.is_control_locked("fim"))
            .unwrap_or(false)
    {
        return Err(YeCryptError::InvalidKey(
            "FIM cannot be disabled: locked by Administrator Governance Policy.".into(),
        ));
    }
    tauri::async_runtime::spawn_blocking(move || {
        let state = app
            .try_state::<FimState>()
            .ok_or_else(|| YeCryptError::InvalidPath("FIM state not initialized.".into()))?;
        let need_baseline = {
            let mut g = state
                .inner
                .lock()
                .map_err(|_| YeCryptError::PqcError("FIM lock poisoned".into()))?;
            let folders_changed = g.folders != folders;
            g.enabled = enabled;
            g.interval_seconds = interval_seconds.clamp(15, 3600);
            g.folders = folders;
            let empty_base = g.baseline.is_empty();
            state.save_locked(&g);
            folders_changed || (enabled && empty_base)
        };
        if need_baseline {
            Ok(run_scan_internal(&state, None, true))
        } else {
            Ok(state.status())
        }
    })
    .await
    .map_err(|e| YeCryptError::InvalidPath(e.to_string()))?
}

#[tauri::command]
pub async fn rebuild_fim_baseline(app: AppHandle) -> Result<FimStatus> {
    tauri::async_runtime::spawn_blocking(move || {
        let state = app
            .try_state::<FimState>()
            .ok_or_else(|| YeCryptError::InvalidPath("FIM state not initialized.".into()))?;
        Ok(run_scan_internal(&state, None, true))
    })
    .await
    .map_err(|e| YeCryptError::InvalidPath(e.to_string()))?
}

#[tauri::command]
pub async fn scan_fim_now(app: AppHandle) -> Result<FimStatus> {
    tauri::async_runtime::spawn_blocking(move || {
        let state = app
            .try_state::<FimState>()
            .ok_or_else(|| YeCryptError::InvalidPath("FIM state not initialized.".into()))?;
        Ok(run_scan_internal(&state, Some(&app), false))
    })
    .await
    .map_err(|e| YeCryptError::InvalidPath(e.to_string()))?
}

#[tauri::command]
pub fn clear_fim_alerts(state: State<'_, FimState>) -> FimStatus {
    if let Ok(mut g) = state.inner.lock() {
        g.alerts.clear();
        state.save_locked(&g);
    }
    state.status()
}
