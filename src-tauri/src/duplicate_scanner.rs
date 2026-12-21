//! Sensitive Duplicate File Scanner (BLAKE3 + Shredder).
//!
//! Walks selected folders (e.g. Downloads, Desktop, Documents), groups files
//! by exact byte size, hashes size-colliding files with BLAKE3, and returns
//! duplicate groups so extra copies of sensitive documents/keys can be shredded.

use std::collections::HashMap;
use std::fs::File;
use std::io::{BufReader, Read};
use std::path::{Path, PathBuf};
use std::time::UNIX_EPOCH;

use serde::Serialize;
use walkdir::{DirEntry, WalkDir};

use crate::error::{Result, YeCryptError};

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct DuplicateFileItem {
    pub path: String,
    pub name: String,
    pub modified_unix: u64,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct DuplicateGroup {
    pub hash_hex: String,
    pub size: u64,
    pub sensitive_label: Option<String>,
    pub files: Vec<DuplicateFileItem>,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct DuplicateScanReport {
    pub scanned_files: u64,
    pub total_groups: usize,
    pub wasted_bytes: u64,
    pub groups: Vec<DuplicateGroup>,
}

fn should_skip_dir(entry: &DirEntry) -> bool {
    if !entry.file_type().is_dir() {
        return false;
    }
    let name = entry.file_name().to_string_lossy();
    matches!(
        name.as_ref(),
        ".git" | "node_modules" | "target" | "target-dev" | "$RECYCLE.BIN" | "System Volume Information"
    )
}

pub fn classify_sensitive_file(path: &Path) -> Option<&'static str> {
    let name = path.file_name()?.to_string_lossy().to_ascii_lowercase();
    let ext = path
        .extension()
        .and_then(|e| e.to_str())
        .map(|e| e.to_ascii_lowercase())
        .unwrap_or_default();

    if matches!(
        ext.as_str(),
        "pem" | "key" | "ppk" | "p12" | "pfx" | "crt" | "cer" | "kdbx" | "ovpn" | "yec" | "yecsig" | "yec-share"
    ) || matches!(name.as_str(), "id_rsa" | "id_ed25519" | "id_ecdsa" | "known_hosts")
    {
        return Some("Key / Certificate / Vault");
    }

    if name == ".env"
        || name.starts_with(".env.")
        || matches!(name.as_str(), "kubeconfig" | ".npmrc" | ".netrc" | ".pypirc")
        || matches!(ext.as_str(), "sql" | "sqlite" | "db")
    {
        return Some("Secret / Config / Database");
    }

    if matches!(
        ext.as_str(),
        "pdf" | "docx" | "xlsx" | "pptx" | "txt" | "csv" | "json" | "zip" | "7z"
    ) {
        return Some("Document / Archive");
    }

    None
}

fn blake3_file(path: &Path) -> Result<String> {
    let mut reader = BufReader::new(File::open(path)?);
    let mut hasher = blake3::Hasher::new();
    let mut buf = [0u8; 64 * 1024];
    loop {
        let n = reader.read(&mut buf)?;
        if n == 0 {
            break;
        }
        hasher.update(&buf[..n]);
    }
    Ok(hasher.finalize().to_hex().to_string())
}

pub fn scan_duplicates(folders: &[String], sensitive_only: bool) -> Result<DuplicateScanReport> {
    let mut by_size: HashMap<u64, Vec<(PathBuf, u64, Option<String>)>> = HashMap::new();
    let mut scanned_files: u64 = 0;

    for folder in folders {
        let root = Path::new(folder);
        if !root.is_dir() {
            continue;
        }
        for entry in WalkDir::new(root)
            .follow_links(false)
            .into_iter()
            .filter_entry(|e| !should_skip_dir(e))
            .filter_map(|e| e.ok())
        {
            if !entry.file_type().is_file() {
                continue;
            }
            let path = entry.path();
            let sens = classify_sensitive_file(path).map(str::to_string);
            if sensitive_only && sens.is_none() {
                continue;
            }
            let Ok(meta) = entry.metadata() else {
                continue;
            };
            let size = meta.len();
            if size == 0 {
                continue;
            }
            scanned_files += 1;
            let mod_unix = meta
                .modified()
                .ok()
                .and_then(|t| t.duration_since(UNIX_EPOCH).ok())
                .map(|d| d.as_secs())
                .unwrap_or(0);
            by_size
                .entry(size)
                .or_default()
                .push((path.to_path_buf(), mod_unix, sens));
        }
    }

    let mut by_hash: HashMap<(u64, String), (Option<String>, Vec<DuplicateFileItem>)> =
        HashMap::new();

    for (size, candidates) in by_size {
        if candidates.len() < 2 {
            continue;
        }
        for (path, mod_unix, sens) in candidates {
            let Ok(hash_hex) = blake3_file(&path) else {
                continue;
            };
            let name = path
                .file_name()
                .map(|n| n.to_string_lossy().to_string())
                .unwrap_or_else(|| path.display().to_string());
            let entry = by_hash
                .entry((size, hash_hex))
                .or_insert_with(|| (sens.clone(), Vec::new()));
            if entry.0.is_none() {
                entry.0 = sens;
            }
            entry.1.push(DuplicateFileItem {
                path: path.display().to_string(),
                name,
                modified_unix: mod_unix,
            });
        }
    }

    let mut groups: Vec<DuplicateGroup> = by_hash
        .into_iter()
        .filter(|(_, (_, files))| files.len() >= 2)
        .map(|((size, hash_hex), (sensitive_label, mut files))| {
            files.sort_by(|a, b| b.modified_unix.cmp(&a.modified_unix));
            DuplicateGroup {
                hash_hex,
                size,
                sensitive_label,
                files,
            }
        })
        .collect();

    groups.sort_by(|a, b| {
        let wa = a.size * (a.files.len().saturating_sub(1) as u64);
        let wb = b.size * (b.files.len().saturating_sub(1) as u64);
        wb.cmp(&wa)
    });

    let wasted_bytes: u64 = groups
        .iter()
        .map(|g| g.size * (g.files.len().saturating_sub(1) as u64))
        .sum();
    let total_groups = groups.len();

    Ok(DuplicateScanReport {
        scanned_files,
        total_groups,
        wasted_bytes,
        groups,
    })
}

#[tauri::command]
pub fn get_default_duplicate_folders() -> Vec<String> {
    let home = std::env::var_os("USERPROFILE")
        .or_else(|| std::env::var_os("HOME"))
        .map(PathBuf::from);
    let Some(base) = home else {
        return Vec::new();
    };
    ["Downloads", "Desktop", "Documents"]
        .iter()
        .map(|sub| base.join(sub))
        .filter(|p| p.is_dir())
        .map(|p| p.display().to_string())
        .collect()
}

#[tauri::command]
pub async fn scan_sensitive_duplicates(
    folders: Vec<String>,
    sensitive_only: bool,
) -> Result<DuplicateScanReport> {
    tauri::async_runtime::spawn_blocking(move || scan_duplicates(&folders, sensitive_only))
        .await
        .map_err(|e| YeCryptError::InvalidPath(e.to_string()))?
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn finds_duplicate_sensitive_files_with_blake3() {
        let dir = std::env::temp_dir().join(format!("yec-dup-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let sub = dir.join("sub");
        std::fs::create_dir_all(&sub).unwrap();

        std::fs::write(dir.join("id_ed25519.pem"), b"-----BEGIN OPENSSH PRIVATE KEY-----\nsecret").unwrap();
        std::fs::write(sub.join("copy_key.pem"), b"-----BEGIN OPENSSH PRIVATE KEY-----\nsecret").unwrap();
        std::fs::write(dir.join("unique.txt"), b"different content").unwrap();

        let report = scan_duplicates(&[dir.display().to_string()], true).unwrap();
        assert_eq!(report.total_groups, 1);
        assert_eq!(report.groups[0].files.len(), 2);
        assert_eq!(
            report.groups[0].sensitive_label.as_deref(),
            Some("Key / Certificate / Vault")
        );
        let _ = std::fs::remove_dir_all(&dir);
    }
}
