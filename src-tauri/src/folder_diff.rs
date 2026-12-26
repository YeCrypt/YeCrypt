//! BLAKE3 Folder Diff & Silent Corruption (Bit-Rot) Detector.
//!
//! Compares two local directories using streaming BLAKE3 hashes rather than
//! relying solely on timestamps and sizes. Files that share the exact same
//! size and modification timestamp but differ in BLAKE3 digest are flagged as
//! potential bit-rot / silent corruption.

use std::collections::{BTreeMap, BTreeSet};
use std::fs::{self, File};
use std::io::{BufReader, Read};
use std::path::{Path, PathBuf};
use std::time::UNIX_EPOCH;

use serde::{Deserialize, Serialize};

use crate::error::{Result, YeCryptError};

const STREAM_BUF_SIZE: usize = 65_536;

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct FolderDiffEntry {
    pub relative_path: String,
    /// "identical" | "modified" | "bit_rot_suspect" | "only_left" | "only_right"
    pub status: String,
    pub left_size: Option<u64>,
    pub right_size: Option<u64>,
    pub left_blake3: Option<String>,
    pub right_blake3: Option<String>,
    pub left_modified: Option<String>,
    pub right_modified: Option<String>,
    pub same_size_and_mtime: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct FolderDiffReport {
    pub left_dir: String,
    pub right_dir: String,
    pub generated_at: String,
    pub total_entries: usize,
    pub identical_count: usize,
    pub modified_count: usize,
    pub bit_rot_count: usize,
    pub only_left_count: usize,
    pub only_right_count: usize,
    pub total_bytes_hashed: u64,
    pub entries: Vec<FolderDiffEntry>,
}

struct FileMetaInfo {
    size: u64,
    mtime_secs: u64,
    mtime_human: String,
    blake3: String,
}

fn hash_file_blake3(path: &Path) -> Result<String> {
    let file = File::open(path)?;
    let mut reader = BufReader::with_capacity(STREAM_BUF_SIZE, file);
    let mut hasher = blake3::Hasher::new();
    let mut buf = [0u8; STREAM_BUF_SIZE];
    loop {
        let n = reader.read(&mut buf)?;
        if n == 0 {
            break;
        }
        hasher.update(&buf[..n]);
    }
    Ok(hasher.finalize().to_hex().to_string())
}

fn collect_tree(
    root: &Path,
    cur: &Path,
    recursive: bool,
    out: &mut BTreeMap<String, FileMetaInfo>,
    total_bytes: &mut u64,
) -> Result<()> {
    let entries = fs::read_dir(cur)?;
    for entry in entries.flatten() {
        let p: PathBuf = entry.path();
        let Ok(meta) = fs::symlink_metadata(&p) else {
            continue;
        };
        if meta.file_type().is_symlink() {
            continue;
        }
        if meta.is_dir() {
            if recursive {
                collect_tree(root, &p, true, out, total_bytes)?;
            }
            continue;
        }
        if !meta.is_file() {
            continue;
        }
        let rel = p
            .strip_prefix(root)
            .unwrap_or(&p)
            .to_string_lossy()
            .replace('\\', "/");
        let size = meta.len();
        let mtime_secs = meta
            .modified()
            .ok()
            .and_then(|t| t.duration_since(UNIX_EPOCH).ok())
            .map(|d| d.as_secs())
            .unwrap_or(0);
        let mtime_human = chrono::DateTime::<chrono::Utc>::from_timestamp(mtime_secs as i64, 0)
            .map(|u| u.with_timezone(&chrono::Local).format("%Y-%m-%d %H:%M:%S").to_string())
            .unwrap_or_else(|| "-".into());

        let blake3 = hash_file_blake3(&p)?;
        *total_bytes += size;
        out.insert(
            rel,
            FileMetaInfo {
                size,
                mtime_secs,
                mtime_human,
                blake3,
            },
        );
    }
    Ok(())
}

fn status_rank(status: &str) -> u8 {
    match status {
        "bit_rot_suspect" => 0,
        "modified" => 1,
        "only_left" => 2,
        "only_right" => 3,
        _ => 4,
    }
}

pub fn compare_folders_internal(
    left_dir: &Path,
    right_dir: &Path,
    recursive: bool,
) -> Result<FolderDiffReport> {
    if !left_dir.is_dir() {
        return Err(YeCryptError::InvalidPath(format!(
            "Left folder not found: {}",
            left_dir.display()
        )));
    }
    if !right_dir.is_dir() {
        return Err(YeCryptError::InvalidPath(format!(
            "Right folder not found: {}",
            right_dir.display()
        )));
    }

    let mut left_map = BTreeMap::new();
    let mut right_map = BTreeMap::new();
    let mut total_bytes_hashed = 0u64;

    collect_tree(left_dir, left_dir, recursive, &mut left_map, &mut total_bytes_hashed)?;
    collect_tree(right_dir, right_dir, recursive, &mut right_map, &mut total_bytes_hashed)?;

    let mut all_keys = BTreeSet::new();
    all_keys.extend(left_map.keys().cloned());
    all_keys.extend(right_map.keys().cloned());

    let mut entries = Vec::with_capacity(all_keys.len());
    let mut identical_count = 0usize;
    let mut modified_count = 0usize;
    let mut bit_rot_count = 0usize;
    let mut only_left_count = 0usize;
    let mut only_right_count = 0usize;

    for rel in all_keys {
        match (left_map.get(&rel), right_map.get(&rel)) {
            (Some(l), Some(r)) => {
                let same_size_and_mtime = l.size == r.size && l.mtime_secs == r.mtime_secs;
                let status = if l.blake3 == r.blake3 {
                    identical_count += 1;
                    "identical"
                } else if same_size_and_mtime {
                    bit_rot_count += 1;
                    "bit_rot_suspect"
                } else {
                    modified_count += 1;
                    "modified"
                };
                entries.push(FolderDiffEntry {
                    relative_path: rel,
                    status: status.into(),
                    left_size: Some(l.size),
                    right_size: Some(r.size),
                    left_blake3: Some(l.blake3.clone()),
                    right_blake3: Some(r.blake3.clone()),
                    left_modified: Some(l.mtime_human.clone()),
                    right_modified: Some(r.mtime_human.clone()),
                    same_size_and_mtime,
                });
            }
            (Some(l), None) => {
                only_left_count += 1;
                entries.push(FolderDiffEntry {
                    relative_path: rel,
                    status: "only_left".into(),
                    left_size: Some(l.size),
                    right_size: None,
                    left_blake3: Some(l.blake3.clone()),
                    right_blake3: None,
                    left_modified: Some(l.mtime_human.clone()),
                    right_modified: None,
                    same_size_and_mtime: false,
                });
            }
            (None, Some(r)) => {
                only_right_count += 1;
                entries.push(FolderDiffEntry {
                    relative_path: rel,
                    status: "only_right".into(),
                    left_size: None,
                    right_size: Some(r.size),
                    left_blake3: None,
                    right_blake3: Some(r.blake3.clone()),
                    left_modified: None,
                    right_modified: Some(r.mtime_human.clone()),
                    same_size_and_mtime: false,
                });
            }
            (None, None) => {}
        }
    }

    entries.sort_by(|a, b| {
        status_rank(&a.status)
            .cmp(&status_rank(&b.status))
            .then_with(|| a.relative_path.cmp(&b.relative_path))
    });

    Ok(FolderDiffReport {
        left_dir: left_dir.display().to_string(),
        right_dir: right_dir.display().to_string(),
        generated_at: chrono::Local::now().format("%Y-%m-%d %H:%M:%S").to_string(),
        total_entries: entries.len(),
        identical_count,
        modified_count,
        bit_rot_count,
        only_left_count,
        only_right_count,
        total_bytes_hashed,
        entries,
    })
}

#[tauri::command]
pub async fn compare_folders_blake3(
    left_dir: String,
    right_dir: String,
    recursive: Option<bool>,
) -> Result<FolderDiffReport> {
    tauri::async_runtime::spawn_blocking(move || {
        compare_folders_internal(
            Path::new(left_dir.trim()),
            Path::new(right_dir.trim()),
            recursive.unwrap_or(true),
        )
    })
    .await
    .map_err(|e| YeCryptError::InvalidPath(e.to_string()))?
}

#[tauri::command]
pub fn export_folder_diff_report(
    report: FolderDiffReport,
    output_path: String,
    format: String,
) -> Result<String> {
    let content = match format.to_ascii_lowercase().as_str() {
        "json" => serde_json::to_string_pretty(&report)
            .map_err(|e| YeCryptError::InvalidFormat(e.to_string()))?,
        "csv" => {
            let mut lines = vec![
                "relative_path,status,left_size,right_size,left_blake3,right_blake3,left_modified,right_modified".to_string(),
            ];
            for e in &report.entries {
                lines.push(format!(
                    "\"{}\",{},{},{},{},{},{},{}",
                    e.relative_path.replace('"', "\"\""),
                    e.status,
                    e.left_size.map(|v| v.to_string()).unwrap_or_default(),
                    e.right_size.map(|v| v.to_string()).unwrap_or_default(),
                    e.left_blake3.as_deref().unwrap_or(""),
                    e.right_blake3.as_deref().unwrap_or(""),
                    e.left_modified.as_deref().unwrap_or(""),
                    e.right_modified.as_deref().unwrap_or(""),
                ));
            }
            lines.join("\n")
        }
        _ => {
            let mut md = format!(
                "# YeCrypt BLAKE3 Folder Diff Report\n\n\
                - **Generated:** {}\n\
                - **Left (Source):** `{}`\n\
                - **Right (Target):** `{}`\n\
                - **Identical:** {} | **Modified:** {} | **Bit-Rot Suspects:** {} | **Only Left:** {} | **Only Right:** {}\n\n\
                | File | Status | Left BLAKE3 | Right BLAKE3 |\n\
                | --- | --- | --- | --- |\n",
                report.generated_at,
                report.left_dir,
                report.right_dir,
                report.identical_count,
                report.modified_count,
                report.bit_rot_count,
                report.only_left_count,
                report.only_right_count,
            );
            for e in &report.entries {
                let lb = e.left_blake3.as_deref().map(|h| &h[..16]).unwrap_or("-");
                let rb = e.right_blake3.as_deref().map(|h| &h[..16]).unwrap_or("-");
                md.push_str(&format!("| `{}` | {} | `{lb}` | `{rb}` |\n", e.relative_path, e.status));
            }
            md
        }
    };

    fs::write(&output_path, content)?;
    Ok(output_path)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn detects_identical_modified_and_missing_files() {
        let base = std::env::temp_dir().join("yecrypt_folder_diff_test");
        let _ = fs::remove_dir_all(&base);
        let left = base.join("left");
        let right = base.join("right");
        fs::create_dir_all(&left).unwrap();
        fs::create_dir_all(&right).unwrap();

        fs::write(left.join("same.txt"), b"hello world").unwrap();
        fs::write(right.join("same.txt"), b"hello world").unwrap();

        fs::write(left.join("changed.txt"), b"version 1").unwrap();
        fs::write(right.join("changed.txt"), b"version 2 extra").unwrap();

        fs::write(left.join("left_only.txt"), b"only left").unwrap();
        fs::write(right.join("right_only.txt"), b"only right").unwrap();

        let rep = compare_folders_internal(&left, &right, true).unwrap();
        assert_eq!(rep.identical_count, 1);
        assert_eq!(rep.modified_count, 1);
        assert_eq!(rep.only_left_count, 1);
        assert_eq!(rep.only_right_count, 1);

        let _ = fs::remove_dir_all(&base);
    }
}
