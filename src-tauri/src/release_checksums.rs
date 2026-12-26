//! Signed Release Checksums Generator & Batch Verifier.
//!
//! Walks a release folder, computes SHA-256 + BLAKE3 for every file into a
//! structured `RELEASE-CHECKSUMS.json` manifest, signs it with ML-DSA-87 +
//! Ed25519 (`.yecsig`), and verifies received release folders against the
//! signed manifest in a single batch pass.

use std::collections::HashSet;
use std::fs::{self, File};
use std::io::Read;
use std::path::Path;

use serde::{Deserialize, Serialize};
use sha2::{Digest as Sha2Digest, Sha256};
use tauri::State;
use walkdir::WalkDir;

use crate::crypto::signatures::{sign_file_hybrid, verify_file_hybrid, SigningVault};
use crate::error::{Result, YeCryptError};

const DEFAULT_MANIFEST_NAME: &str = "RELEASE-CHECKSUMS.json";

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ReleaseChecksumEntry {
    pub relative_path: String,
    pub size_bytes: u64,
    pub sha256: String,
    pub blake3: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ReleaseChecksumManifest {
    pub version: u32,
    pub created_at: String,
    pub root_name: String,
    pub file_count: usize,
    pub files: Vec<ReleaseChecksumEntry>,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct GenerateReleaseResult {
    pub manifest_path: String,
    pub signature_path: String,
    pub signer_label: String,
    pub file_count: usize,
    pub total_bytes: u64,
    pub files: Vec<ReleaseChecksumEntry>,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct VerifiedReleaseFile {
    pub relative_path: String,
    pub status: String, // "ok" | "modified" | "missing"
    pub expected_sha256: String,
    pub actual_sha256: Option<String>,
    pub expected_blake3: String,
    pub actual_blake3: Option<String>,
    pub size_bytes: u64,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct VerifyReleaseReport {
    pub verified_at: String,
    pub manifest_path: String,
    pub signature_path: String,
    pub signature_valid: bool,
    pub signature_error: Option<String>,
    pub signer_label: Option<String>,
    pub signer_fingerprint: Option<String>,
    pub algorithm: Option<String>,
    pub total_files: usize,
    pub ok_count: usize,
    pub modified_count: usize,
    pub missing_count: usize,
    pub extra_files: Vec<String>,
    pub all_passed: bool,
    pub files: Vec<VerifiedReleaseFile>,
}

fn hash_file_both(path: &Path) -> Result<(u64, String, String)> {
    let mut f = File::open(path)?;
    let mut sha = Sha256::new();
    let mut b3 = blake3::Hasher::new();
    let mut buf = [0u8; 64 * 1024];
    let mut total = 0u64;

    loop {
        let n = f.read(&mut buf)?;
        if n == 0 {
            break;
        }
        total += n as u64;
        sha.update(&buf[..n]);
        b3.update(&buf[..n]);
    }

    let sha_hex = hex::encode(sha.finalize());
    let b3_hex = b3.finalize().to_hex().to_string();
    Ok((total, sha_hex, b3_hex))
}

fn should_skip_manifest_file(rel: &str) -> bool {
    let lower = rel.to_ascii_lowercase();
    lower == "release-checksums.json"
        || lower == "release-checksums.json.yecsig"
        || lower.ends_with(".yecsig")
}

#[tauri::command]
pub async fn generate_release_checksums(
    signing: State<'_, SigningVault>,
    folder_path: String,
    signing_key_id: String,
    key_passphrase: Option<String>,
    recursive: bool,
) -> Result<GenerateReleaseResult> {
    let record = signing.get(&signing_key_id)?;
    tauri::async_runtime::spawn_blocking(move || {
        let root = Path::new(&folder_path);
        if !root.is_dir() {
            return Err(YeCryptError::InvalidPath(format!(
                "Release folder does not exist: {folder_path}"
            )));
        }

        let mut walker = WalkDir::new(root);
        if !recursive {
            walker = walker.max_depth(1);
        }

        let mut entries = Vec::new();
        let mut total_bytes = 0u64;

        for item in walker.into_iter().filter_map(|e| e.ok()) {
            if !item.file_type().is_file() {
                continue;
            }
            let Ok(rel_p) = item.path().strip_prefix(root) else {
                continue;
            };
            let rel = rel_p.to_string_lossy().replace('\\', "/");
            if rel.is_empty() || should_skip_manifest_file(&rel) {
                continue;
            }
            let (sz, sha256, blake3) = hash_file_both(item.path())?;
            total_bytes += sz;
            entries.push(ReleaseChecksumEntry {
                relative_path: rel,
                size_bytes: sz,
                sha256,
                blake3,
            });
        }

        entries.sort_by(|a, b| a.relative_path.cmp(&b.relative_path));
        if entries.is_empty() {
            return Err(YeCryptError::InvalidPath(
                "No release files found in selected folder.".into(),
            ));
        }

        let now_str = chrono::Local::now().format("%Y-%m-%d %H:%M:%S").to_string();
        let root_name = root
            .file_name()
            .map(|n| n.to_string_lossy().to_string())
            .unwrap_or_else(|| "release".into());

        let manifest = ReleaseChecksumManifest {
            version: 1,
            created_at: now_str,
            root_name,
            file_count: entries.len(),
            files: entries.clone(),
        };

        let manifest_path = root.join(DEFAULT_MANIFEST_NAME);
        let sig_path = root.join(format!("{DEFAULT_MANIFEST_NAME}.yecsig"));
        let json = serde_json::to_string_pretty(&manifest)
            .map_err(|e| YeCryptError::Serialization(e.to_string()))?;
        fs::write(&manifest_path, json.as_bytes())?;

        let m_str = manifest_path.to_string_lossy().to_string();
        let s_str = sig_path.to_string_lossy().to_string();
        let sign_res = sign_file_hybrid(
            &m_str,
            &s_str,
            &record,
            key_passphrase.as_deref().filter(|s| !s.is_empty()),
        )?;

        Ok(GenerateReleaseResult {
            manifest_path: m_str,
            signature_path: sign_res.signature_path,
            signer_label: sign_res.signer_label,
            file_count: entries.len(),
            total_bytes,
            files: entries,
        })
    })
    .await
    .map_err(|e| YeCryptError::InvalidPath(e.to_string()))?
}

#[tauri::command]
pub async fn verify_release_checksums(
    folder_path: String,
    manifest_path: Option<String>,
    signature_path: Option<String>,
) -> Result<VerifyReleaseReport> {
    tauri::async_runtime::spawn_blocking(move || {
        let root = Path::new(&folder_path);
        if !root.is_dir() {
            return Err(YeCryptError::InvalidPath(format!(
                "Release folder does not exist: {folder_path}"
            )));
        }

        let m_path = manifest_path
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty())
            .unwrap_or_else(|| root.join(DEFAULT_MANIFEST_NAME).to_string_lossy().to_string());
        let s_path = signature_path
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty())
            .unwrap_or_else(|| format!("{m_path}.yecsig"));

        let raw_manifest = fs::read_to_string(&m_path).map_err(|e| {
            YeCryptError::InvalidPath(format!("Cannot read manifest '{m_path}': {e}"))
        })?;
        let manifest: ReleaseChecksumManifest =
            serde_json::from_str(&raw_manifest).map_err(|e| {
                YeCryptError::InvalidFormat(format!("Invalid release checksum manifest: {e}"))
            })?;

        let (signature_valid, signature_error, signer_label, signer_fingerprint, algorithm) =
            if Path::new(&s_path).exists() {
                match verify_file_hybrid(&m_path, &s_path) {
                    Ok(rep) => (
                        rep.valid,
                        if rep.valid {
                            None
                        } else {
                            Some("Detached signature does not match manifest.".into())
                        },
                        Some(rep.signer_label),
                        Some(rep.signer_fingerprint_hex),
                        Some(rep.algorithm),
                    ),
                    Err(e) => (false, Some(e.to_string()), None, None, None),
                }
            } else {
                (
                    false,
                    Some(format!("Signature file not found: {s_path}")),
                    None,
                    None,
                    None,
                )
            };

        let mut verified_files = Vec::with_capacity(manifest.files.len());
        let mut expected_set = HashSet::new();
        let mut ok_count = 0usize;
        let mut modified_count = 0usize;
        let mut missing_count = 0usize;

        for entry in manifest.files {
            expected_set.insert(entry.relative_path.clone());
            let target = root.join(entry.relative_path.replace('/', std::path::MAIN_SEPARATOR_STR));
            if !target.is_file() {
                missing_count += 1;
                verified_files.push(VerifiedReleaseFile {
                    relative_path: entry.relative_path,
                    status: "missing".into(),
                    expected_sha256: entry.sha256,
                    actual_sha256: None,
                    expected_blake3: entry.blake3,
                    actual_blake3: None,
                    size_bytes: entry.size_bytes,
                });
                continue;
            }

            let (actual_sz, actual_sha, actual_b3) = hash_file_both(&target)?;
            let matched = actual_sha == entry.sha256 && actual_b3 == entry.blake3;
            if matched {
                ok_count += 1;
            } else {
                modified_count += 1;
            }
            verified_files.push(VerifiedReleaseFile {
                relative_path: entry.relative_path,
                status: if matched { "ok" } else { "modified" }.into(),
                expected_sha256: entry.sha256,
                actual_sha256: Some(actual_sha),
                expected_blake3: entry.blake3,
                actual_blake3: Some(actual_b3),
                size_bytes: actual_sz,
            });
        }

        // Check for unexpected extra files in release folder
        let mut extra_files = Vec::new();
        for item in WalkDir::new(root).into_iter().filter_map(|e| e.ok()) {
            if !item.file_type().is_file() {
                continue;
            }
            let Ok(rel_p) = item.path().strip_prefix(root) else {
                continue;
            };
            let rel = rel_p.to_string_lossy().replace('\\', "/");
            if rel.is_empty() || should_skip_manifest_file(&rel) {
                continue;
            }
            if !expected_set.contains(&rel) {
                extra_files.push(rel);
            }
        }
        extra_files.sort();

        let all_passed =
            signature_valid && modified_count == 0 && missing_count == 0 && extra_files.is_empty();

        Ok(VerifyReleaseReport {
            verified_at: chrono::Local::now().format("%Y-%m-%d %H:%M:%S").to_string(),
            manifest_path: m_path,
            signature_path: s_path,
            signature_valid,
            signature_error,
            signer_label,
            signer_fingerprint,
            algorithm,
            total_files: verified_files.len(),
            ok_count,
            modified_count,
            missing_count,
            extra_files,
            all_passed,
            files: verified_files,
        })
    })
    .await
    .map_err(|e| YeCryptError::InvalidPath(e.to_string()))?
}
