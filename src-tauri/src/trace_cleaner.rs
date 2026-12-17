use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::Instant;

use serde::{Deserialize, Serialize};
use walkdir::WalkDir;

use crate::crypto::shredder::shred_path;
use crate::error::Result;

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct TraceCategoryStats {
    pub id: String,
    pub label: String,
    pub description: String,
    pub file_count: usize,
    pub total_bytes: u64,
    pub paths: Vec<String>,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct TraceScanReport {
    pub categories: Vec<TraceCategoryStats>,
    pub total_files: usize,
    pub total_bytes: u64,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct TraceCleanRequest {
    pub recent_files: bool,
    pub thumbnail_cache: bool,
    pub temp_files: bool,
    pub clipboard: bool,
    #[serde(default = "default_passes")]
    pub shred_passes: u8,
}

fn default_passes() -> u8 {
    1
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct TraceCleanResult {
    pub files_removed: usize,
    pub bytes_freed: u64,
    pub skipped_locked: usize,
    pub clipboard_cleared: bool,
    pub duration_ms: u64,
}

pub struct TraceDirs {
    pub recent_dir: Option<PathBuf>,
    pub explorer_cache_dir: Option<PathBuf>,
    pub temp_dir: Option<PathBuf>,
}

impl TraceDirs {
    pub fn system_default() -> Self {
        let appdata = std::env::var_os("APPDATA").map(PathBuf::from);
        let local_appdata = std::env::var_os("LOCALAPPDATA").map(PathBuf::from);
        Self {
            recent_dir: appdata.map(|p| p.join("Microsoft").join("Windows").join("Recent")),
            explorer_cache_dir: local_appdata
                .map(|p| p.join("Microsoft").join("Windows").join("Explorer")),
            temp_dir: Some(std::env::temp_dir()),
        }
    }
}

fn collect_recent_files(recent_dir: &Path) -> Vec<(PathBuf, u64)> {
    let mut files = Vec::new();
    if !recent_dir.is_dir() {
        return files;
    }
    for entry in WalkDir::new(recent_dir).max_depth(3).into_iter().filter_map(|e| e.ok()) {
        let p = entry.path();
        if p.is_file() {
            let size = fs::metadata(p).map(|m| m.len()).unwrap_or(0);
            files.push((p.to_path_buf(), size));
        }
    }
    files
}

fn collect_explorer_caches(explorer_dir: &Path) -> Vec<(PathBuf, u64)> {
    let mut files = Vec::new();
    if !explorer_dir.is_dir() {
        return files;
    }
    if let Ok(rd) = fs::read_dir(explorer_dir) {
        for entry in rd.filter_map(|e| e.ok()) {
            let p = entry.path();
            if p.is_file() {
                let name = p
                    .file_name()
                    .and_then(|n| n.to_str())
                    .map(|s| s.to_ascii_lowercase())
                    .unwrap_or_default();
                if name.starts_with("thumbcache_") || name.starts_with("iconcache_") {
                    let size = fs::metadata(&p).map(|m| m.len()).unwrap_or(0);
                    files.push((p, size));
                }
            }
        }
    }
    files
}

fn is_runtime_temp_file(name_lower: &str) -> bool {
    name_lower.contains("webview")
        || name_lower.contains("msedge")
        || name_lower.contains("mojo")
        || name_lower.contains("chrome")
        || name_lower.contains("crashpad")
        || name_lower.contains("yecrypt")
        || name_lower.starts_with("etilqs")
        || name_lower.ends_with(".pma")
        || name_lower.ends_with(".lock")
}

fn collect_temp_files(temp_dir: &Path) -> Vec<(PathBuf, u64)> {
    let mut files = Vec::new();
    if !temp_dir.is_dir() {
        return files;
    }
    if let Ok(rd) = fs::read_dir(temp_dir) {
        for entry in rd.filter_map(|e| e.ok()) {
            let p = entry.path();
            if p.is_file() {
                let name_lower = p
                    .file_name()
                    .and_then(|n| n.to_str())
                    .map(|s| s.to_ascii_lowercase())
                    .unwrap_or_default();
                if is_runtime_temp_file(&name_lower) {
                    continue;
                }
                let size = fs::metadata(&p).map(|m| m.len()).unwrap_or(0);
                files.push((p, size));
            }
        }
    }
    files
}

pub fn scan_traces_with_dirs(dirs: &TraceDirs) -> TraceScanReport {
    let recent = dirs
        .recent_dir
        .as_deref()
        .map(collect_recent_files)
        .unwrap_or_default();
    let thumbs = dirs
        .explorer_cache_dir
        .as_deref()
        .map(collect_explorer_caches)
        .unwrap_or_default();
    let temps = dirs
        .temp_dir
        .as_deref()
        .map(collect_temp_files)
        .unwrap_or_default();

    let build_cat = |id: &str, label: &str, desc: &str, items: &[(PathBuf, u64)]| {
        let total_bytes = items.iter().map(|(_, s)| *s).sum();
        let paths = items
            .iter()
            .take(5)
            .map(|(p, _)| p.display().to_string())
            .collect();
        TraceCategoryStats {
            id: id.into(),
            label: label.into(),
            description: desc.into(),
            file_count: items.len(),
            total_bytes,
            paths,
        }
    };

    let categories = vec![
        build_cat(
            "recent_files",
            "Recent Files & Quick Access",
            "Windows Explorer .lnk shortcuts, AutomaticDestinations, and CustomDestinations jump lists.",
            &recent,
        ),
        build_cat(
            "thumbnail_cache",
            "Explorer Thumbnail & Icon Cache",
            "thumbcache_*.db and iconcache_*.db databases storing image/document previews.",
            &thumbs,
        ),
        build_cat(
            "temp_files",
            "User Temporary Files",
            "Top-level temporary files in %TEMP% created by viewers and applications.",
            &temps,
        ),
    ];

    let total_files = categories.iter().map(|c| c.file_count).sum();
    let total_bytes = categories.iter().map(|c| c.total_bytes).sum();

    TraceScanReport {
        categories,
        total_files,
        total_bytes,
    }
}

pub fn scan_os_traces() -> TraceScanReport {
    scan_traces_with_dirs(&TraceDirs::system_default())
}

pub fn clear_system_clipboard() -> bool {
    #[cfg(target_os = "windows")]
    {
        use std::os::windows::process::CommandExt;
        const CREATE_NO_WINDOW: u32 = 0x08000000;
        let status = Command::new("cmd")
            .args(["/C", "echo off | clip"])
            .creation_flags(CREATE_NO_WINDOW)
            .status();
        return status.map(|s| s.success()).unwrap_or(false);
    }
    #[cfg(not(target_os = "windows"))]
    {
        false
    }
}

fn wipe_targets(
    targets: &[(PathBuf, u64)],
    passes: u8,
    files_removed: &mut usize,
    bytes_freed: &mut u64,
    skipped_locked: &mut usize,
) {
    let passes = passes.clamp(1, 7);
    for (path, size) in targets {
        match shred_path(path, passes) {
            Ok(_) => {
                *files_removed += 1;
                *bytes_freed += *size;
            }
            Err(_) => {
                // Fallback to simple unlink if shred failed; if locked by explorer.exe, skip safely
                if fs::remove_file(path).is_ok() {
                    *files_removed += 1;
                    *bytes_freed += *size;
                } else {
                    *skipped_locked += 1;
                }
            }
        }
    }
}

pub fn clean_traces_with_dirs(
    dirs: &TraceDirs,
    req: &TraceCleanRequest,
    clear_clip_fn: impl FnOnce() -> bool,
) -> Result<TraceCleanResult> {
    let started = Instant::now();
    let mut files_removed = 0usize;
    let mut bytes_freed = 0u64;
    let mut skipped_locked = 0usize;

    if req.recent_files {
        if let Some(dir) = dirs.recent_dir.as_deref() {
            let list = collect_recent_files(dir);
            wipe_targets(
                &list,
                req.shred_passes,
                &mut files_removed,
                &mut bytes_freed,
                &mut skipped_locked,
            );
        }
    }

    if req.thumbnail_cache {
        if let Some(dir) = dirs.explorer_cache_dir.as_deref() {
            let list = collect_explorer_caches(dir);
            wipe_targets(
                &list,
                req.shred_passes,
                &mut files_removed,
                &mut bytes_freed,
                &mut skipped_locked,
            );
        }
    }

    if req.temp_files {
        if let Some(dir) = dirs.temp_dir.as_deref() {
            let list = collect_temp_files(dir);
            wipe_targets(
                &list,
                req.shred_passes,
                &mut files_removed,
                &mut bytes_freed,
                &mut skipped_locked,
            );
        }
    }

    let clipboard_cleared = if req.clipboard {
        clear_clip_fn()
    } else {
        false
    };

    Ok(TraceCleanResult {
        files_removed,
        bytes_freed,
        skipped_locked,
        clipboard_cleared,
        duration_ms: started.elapsed().as_millis() as u64,
    })
}

pub fn clean_os_traces(req: &TraceCleanRequest) -> Result<TraceCleanResult> {
    clean_traces_with_dirs(&TraceDirs::system_default(), req, clear_system_clipboard)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn scan_and_clean_os_traces_removes_selected_categories() {
        let root = std::env::temp_dir().join(format!("yecrypt_trace_{}", std::process::id()));
        let _ = fs::remove_dir_all(&root);
        let recent = root.join("Recent");
        let explorer = root.join("Explorer");
        let temp = root.join("Temp");
        fs::create_dir_all(recent.join("AutomaticDestinations")).unwrap();
        fs::create_dir_all(&explorer).unwrap();
        fs::create_dir_all(&temp).unwrap();

        fs::write(recent.join("secret.lnk"), vec![1u8; 512]).unwrap();
        fs::write(
            recent.join("AutomaticDestinations/abc.automaticDestinations-ms"),
            vec![2u8; 256],
        )
        .unwrap();
        fs::write(explorer.join("thumbcache_256.db"), vec![3u8; 1024]).unwrap();
        fs::write(explorer.join("keep_me.txt"), b"do not touch").unwrap();
        fs::write(temp.join("tmp_preview.pdf"), vec![4u8; 128]).unwrap();

        let dirs = TraceDirs {
            recent_dir: Some(recent.clone()),
            explorer_cache_dir: Some(explorer.clone()),
            temp_dir: Some(temp.clone()),
        };

        let scan = scan_traces_with_dirs(&dirs);
        assert_eq!(scan.total_files, 4);
        assert_eq!(scan.total_bytes, 512 + 256 + 1024 + 128);

        let res = clean_traces_with_dirs(
            &dirs,
            &TraceCleanRequest {
                recent_files: true,
                thumbnail_cache: true,
                temp_files: false,
                clipboard: true,
                shred_passes: 1,
            },
            || true,
        )
        .unwrap();

        assert_eq!(res.files_removed, 3);
        assert_eq!(res.bytes_freed, 512 + 256 + 1024);
        assert!(res.clipboard_cleared);
        assert!(explorer.join("keep_me.txt").exists());
        assert!(temp.join("tmp_preview.pdf").exists());

        let _ = fs::remove_dir_all(&root);
    }
}
