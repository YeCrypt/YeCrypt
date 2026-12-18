//! How many CPU cores heavy, parallel work (like building the vault search index) may use.
//!
//! Every entry costs a 64 MiB Argon2 derivation, so more threads is faster but uses more memory
//! and CPU. 0 means automatic. The setting is machine-level, so it lives next to the app data.

use std::path::PathBuf;
use std::sync::atomic::{AtomicUsize, Ordering};

use serde::{Deserialize, Serialize};
use tauri::{AppHandle, Manager};

use crate::error::{Result, YeCryptError};

const FILE: &str = "performance.json";
/// Automatic never goes above this, to keep memory reasonable (about 64 MiB per thread).
const AUTO_CAP: usize = 6;

static THREADS: AtomicUsize = AtomicUsize::new(0);

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
#[serde(rename_all = "camelCase")]
struct Stored {
    #[serde(default)]
    threads: usize,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct PerformanceConfig {
    /// 0 = automatic.
    pub threads: usize,
    /// Logical cores on this machine.
    pub available: usize,
    /// What automatic resolves to.
    pub auto: usize,
}

fn available() -> usize {
    std::thread::available_parallelism().map(|n| n.get()).unwrap_or(2)
}

/// Threads to use for parallel work right now (always at least 1).
pub fn worker_threads() -> usize {
    resolve(THREADS.load(Ordering::Relaxed), available())
}

fn resolve(configured: usize, available: usize) -> usize {
    if configured == 0 {
        available.clamp(1, AUTO_CAP)
    } else {
        configured.clamp(1, available.max(1))
    }
}

fn path(app: &AppHandle) -> Result<PathBuf> {
    app.path()
        .app_data_dir()
        .map(|d| d.join(FILE))
        .map_err(|e| YeCryptError::InvalidPath(e.to_string()))
}

pub fn load(app: &AppHandle) {
    if let Ok(p) = path(app) {
        if let Some(s) = std::fs::read(&p).ok().and_then(|b| serde_json::from_slice::<Stored>(&b).ok()) {
            THREADS.store(s.threads, Ordering::Relaxed);
        }
    }
}

fn view() -> PerformanceConfig {
    PerformanceConfig {
        threads: THREADS.load(Ordering::Relaxed),
        available: available(),
        auto: resolve(0, available()),
    }
}

#[tauri::command]
pub fn get_performance_config() -> PerformanceConfig {
    view()
}

#[tauri::command]
pub fn set_performance_config(app: AppHandle, threads: usize) -> Result<PerformanceConfig> {
    let threads = if threads == 0 { 0 } else { threads.clamp(1, available()) };
    let p = path(&app)?;
    if let Some(dir) = p.parent() {
        std::fs::create_dir_all(dir)?;
    }
    let json = serde_json::to_vec_pretty(&Stored { threads })
        .map_err(|e| YeCryptError::Serialization(e.to_string()))?;
    std::fs::write(&p, json)?;
    THREADS.store(threads, Ordering::Relaxed);
    Ok(view())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn automatic_is_capped_and_manual_stays_within_the_machine() {
        assert_eq!(resolve(0, 16), AUTO_CAP);
        assert_eq!(resolve(0, 4), 4);
        assert_eq!(resolve(0, 1), 1);
        assert_eq!(resolve(3, 8), 3);
        assert_eq!(resolve(32, 8), 8);
    }
}
