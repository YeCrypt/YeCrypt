//! Projects the person asked to keep an eye on.
//!
//! A watched project is re-scanned in the background against the databases already on this
//! computer (no network), and a notification says when a scan finds something new and serious. The
//! text of that notification never names the project or the package: it can be read on a lock
//! screen.

use std::fs;
use std::path::{Path, PathBuf};
use std::time::Duration;

use serde::{Deserialize, Serialize};
use tauri::{AppHandle, Manager, State};

use super::{history, scan_project_with, VulnReport};
use crate::error::{Result, YeCryptError};
use crate::notify::{self, Category};
use crate::ActiveVaultPaths;

const FILE: &str = "watched.json";
const FIRST_CHECK_AFTER: Duration = Duration::from_secs(120);
const CHECK_EVERY: Duration = Duration::from_secs(6 * 60 * 60);

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct WatchEntry {
    pub root: String,
    pub added_at: String,
    #[serde(default)]
    pub last_checked: Option<String>,
    #[serde(default)]
    pub vulnerable_packages: usize,
    #[serde(default)]
    pub new_findings: usize,
    #[serde(default)]
    pub last_error: Option<String>,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct WatchResult {
    pub root: String,
    pub ok: bool,
    pub error: Option<String>,
    pub vulnerable_packages: usize,
    pub new_findings: usize,
    /// New findings that are critical, high or malicious.
    pub new_serious: usize,
}

fn file(dir: &Path) -> PathBuf {
    dir.join(FILE)
}

pub fn list(dir: &Path) -> Vec<WatchEntry> {
    fs::read(file(dir)).ok().and_then(|b| serde_json::from_slice(&b).ok()).unwrap_or_default()
}

fn save(dir: &Path, entries: &[WatchEntry]) -> Result<()> {
    fs::create_dir_all(dir)?;
    let json = serde_json::to_vec_pretty(entries).map_err(|e| YeCryptError::Serialization(e.to_string()))?;
    fs::write(file(dir), json)?;
    Ok(())
}

pub fn add(dir: &Path, root: &str) -> Result<Vec<WatchEntry>> {
    if !Path::new(root).is_dir() {
        return Err(YeCryptError::InvalidPath(root.to_string()));
    }
    let mut entries = list(dir);
    if !entries.iter().any(|e| history::root_id(&e.root) == history::root_id(root)) {
        entries.push(WatchEntry {
            root: root.to_string(),
            added_at: chrono::Utc::now().to_rfc3339(),
            last_checked: None,
            vulnerable_packages: 0,
            new_findings: 0,
            last_error: None,
        });
        save(dir, &entries)?;
    }
    Ok(entries)
}

pub fn remove(dir: &Path, root: &str) -> Result<Vec<WatchEntry>> {
    let id = history::root_id(root);
    let mut entries = list(dir);
    entries.retain(|e| history::root_id(&e.root) != id);
    save(dir, &entries)?;
    history::forget(dir, root);
    Ok(entries)
}

/// Scans a project and records it as the new reference, like a manual scan does.
pub fn scan_and_record(root: &Path, dir: &Path, online: bool) -> Result<VulnReport> {
    let mut report = scan_project_with(root, dir, online)?;
    history::apply(&mut report, dir)?;
    Ok(report)
}

fn serious(r: &VulnReport) -> usize {
    r.findings.iter().filter(|f| f.is_new && (f.malware || f.severity == "critical" || f.severity == "high")).count()
}

/// Re-scans every watched project and stores the outcome next to the entry.
pub fn check_all(dir: &Path) -> Vec<WatchResult> {
    let mut entries = list(dir);
    let mut out = Vec::new();
    for e in entries.iter_mut() {
        e.last_checked = Some(chrono::Utc::now().to_rfc3339());
        match scan_and_record(Path::new(&e.root), dir, false) {
            Ok(r) => {
                e.vulnerable_packages = r.vulnerable_packages;
                e.new_findings = r.new_count;
                e.last_error = None;
                out.push(WatchResult {
                    root: e.root.clone(),
                    ok: true,
                    error: None,
                    vulnerable_packages: r.vulnerable_packages,
                    new_findings: r.new_count,
                    new_serious: serious(&r),
                });
            }
            Err(err) => {
                e.last_error = Some(err.to_string());
                out.push(WatchResult {
                    root: e.root.clone(),
                    ok: false,
                    error: Some(err.to_string()),
                    vulnerable_packages: e.vulnerable_packages,
                    new_findings: 0,
                    new_serious: 0,
                });
            }
        }
    }
    let _ = save(dir, &entries);
    out
}

pub fn spawn_watcher(app: AppHandle) {
    std::thread::spawn(move || {
        std::thread::sleep(FIRST_CHECK_AFTER);
        loop {
            if let Some(paths) = app.try_state::<ActiveVaultPaths>() {
                let dir = paths.app_data_dir.join("osv");
                if !list(&dir).is_empty() {
                    let results = check_all(&dir);
                    let serious: usize = results.iter().map(|r| r.new_serious).sum();
                    if serious > 0 {
                        // One alert per distinct set of results, so a repeat check stays quiet.
                        let sig: String = results.iter().map(|r| format!("{}:{};", r.root, r.new_serious)).collect();
                        notify::notify(
                            &app,
                            Category::VulnFound,
                            &format!("vuln:{sig}"),
                            "New vulnerabilities in a project you watch",
                            "A dependency scan found new serious issues. Open the Dependency Scanner to review them.",
                        );
                    }
                }
            }
            std::thread::sleep(CHECK_EVERY);
        }
    });
}

#[tauri::command]
pub fn vuln_watch_list(paths: State<'_, ActiveVaultPaths>) -> Vec<WatchEntry> {
    list(&paths.app_data_dir.join("osv"))
}

#[tauri::command]
pub fn save_vuln_watch(paths: State<'_, ActiveVaultPaths>, root_dir: String) -> Result<Vec<WatchEntry>> {
    add(&paths.app_data_dir.join("osv"), &root_dir)
}

#[tauri::command]
pub fn delete_vuln_watch(paths: State<'_, ActiveVaultPaths>, root_dir: String) -> Result<Vec<WatchEntry>> {
    remove(&paths.app_data_dir.join("osv"), &root_dir)
}

#[tauri::command]
pub async fn vuln_check_watched(paths: State<'_, ActiveVaultPaths>) -> Result<Vec<WatchResult>> {
    let dir = paths.app_data_dir.join("osv");
    tauri::async_runtime::spawn_blocking(move || check_all(&dir))
        .await
        .map_err(|e| YeCryptError::InvalidPath(e.to_string()))
}
