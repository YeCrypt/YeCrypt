use std::collections::BTreeMap;
use std::fs;
use std::path::Path;

use serde::{Deserialize, Serialize};
use sha3::{Digest, Sha3_512};
use walkdir::WalkDir;

use crate::crypto::signatures::{
    sign_raw_message_hybrid, verify_raw_message_hybrid, StoredSigningKeyRecord,
};
use crate::error::{Result, YeCryptError};
use crate::history::compute_sha3_256_file;

const MANIFEST_MAGIC: &str = "YEC-MANIFEST-v1";

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ManifestFileEntry {
    pub relative_path: String,
    pub size: u64,
    pub sha3_256: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SignedFolderManifest {
    pub magic: String,
    pub created_at: String,
    pub root_name: String,
    pub entries: Vec<ManifestFileEntry>,
    pub signer_label: String,
    pub signer_fingerprint_hex: String,
    pub signer_public_key_b64: String,
    pub ml_dsa_sig_b64: String,
    pub ed25519_sig_b64: String,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ManifestCreateResult {
    pub manifest_path: String,
    pub file_count: usize,
    pub total_size: u64,
    pub signer_label: String,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ManifestModifiedEntry {
    pub relative_path: String,
    pub expected_size: u64,
    pub actual_size: u64,
    pub expected_sha3: String,
    pub actual_sha3: String,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ManifestVerifyReport {
    pub signature_valid: bool,
    pub ml_dsa_valid: bool,
    pub ed25519_valid: bool,
    pub is_clean: bool,
    pub signer_label: String,
    pub signer_fingerprint_hex: String,
    pub created_at: String,
    pub total_expected: usize,
    pub matched_count: usize,
    pub modified: Vec<ManifestModifiedEntry>,
    pub added: Vec<String>,
    pub removed: Vec<String>,
}

fn canonical_manifest_digest(
    created_at: &str,
    root_name: &str,
    entries: &[ManifestFileEntry],
) -> Result<[u8; 64]> {
    let entries_json = serde_json::to_vec(entries)
        .map_err(|e| YeCryptError::Serialization(e.to_string()))?;
    let mut hasher = Sha3_512::new();
    hasher.update(MANIFEST_MAGIC.as_bytes());
    hasher.update(created_at.as_bytes());
    hasher.update(root_name.as_bytes());
    hasher.update(&entries_json);
    let digest = hasher.finalize();
    let mut out = [0u8; 64];
    out.copy_from_slice(&digest);
    Ok(out)
}

fn scan_folder_entries(folder: &Path, skip_file: Option<&Path>) -> Result<Vec<ManifestFileEntry>> {
    if !folder.is_dir() {
        return Err(YeCryptError::InvalidPath(
            "Target path is not a directory.".into(),
        ));
    }
    let skip_canon = skip_file.and_then(|p| fs::canonicalize(p).ok());
    let mut entries = Vec::new();
    for entry in WalkDir::new(folder).into_iter().filter_map(|e| e.ok()) {
        if !entry.file_type().is_file() {
            continue;
        }
        let path = entry.path();
        if let Some(ref sc) = skip_canon {
            if let Ok(cp) = fs::canonicalize(path) {
                if &cp == sc {
                    continue;
                }
            }
        }
        if path
            .extension()
            .and_then(|e| e.to_str())
            .map(|e| e.eq_ignore_ascii_case("yec-manifest"))
            .unwrap_or(false)
        {
            continue;
        }
        let rel = path
            .strip_prefix(folder)
            .map_err(|e| YeCryptError::InvalidPath(e.to_string()))?
            .to_string_lossy()
            .replace('\\', "/");
        let size = entry.metadata().map(|m| m.len()).unwrap_or(0);
        let sha3_256 = compute_sha3_256_file(path)?;
        entries.push(ManifestFileEntry {
            relative_path: rel,
            size,
            sha3_256,
        });
    }
    entries.sort_by(|a, b| a.relative_path.cmp(&b.relative_path));
    Ok(entries)
}

pub fn create_folder_manifest(
    folder_path: &str,
    manifest_path: &str,
    record: &StoredSigningKeyRecord,
    key_passphrase: Option<&str>,
) -> Result<ManifestCreateResult> {
    let folder = Path::new(folder_path);
    let manifest_p = Path::new(manifest_path);
    let entries = scan_folder_entries(folder, Some(manifest_p))?;
    let total_size: u64 = entries.iter().map(|e| e.size).sum();
    let file_count = entries.len();

    let created_at = chrono::Utc::now().to_rfc3339();
    let root_name = folder
        .file_name()
        .map(|n| n.to_string_lossy().to_string())
        .unwrap_or_else(|| folder_path.to_string());

    let msg = canonical_manifest_digest(&created_at, &root_name, &entries)?;
    let (ml_dsa_sig_b64, ed25519_sig_b64) =
        sign_raw_message_hybrid(record, key_passphrase, &msg)?;

    let doc = SignedFolderManifest {
        magic: MANIFEST_MAGIC.to_string(),
        created_at,
        root_name,
        entries,
        signer_label: record.label.clone(),
        signer_fingerprint_hex: record.fingerprint_hex.clone(),
        signer_public_key_b64: record.public_key_b64.clone(),
        ml_dsa_sig_b64,
        ed25519_sig_b64,
    };
    let json = serde_json::to_string_pretty(&doc)
        .map_err(|e| YeCryptError::Serialization(e.to_string()))?;
    fs::write(manifest_p, json)?;

    Ok(ManifestCreateResult {
        manifest_path: manifest_path.to_string(),
        file_count,
        total_size,
        signer_label: record.label.clone(),
    })
}

pub fn verify_folder_manifest(
    folder_path: &str,
    manifest_path: &str,
) -> Result<ManifestVerifyReport> {
    let raw = fs::read_to_string(manifest_path)?;
    let doc: SignedFolderManifest = serde_json::from_str(&raw)
        .map_err(|e| YeCryptError::InvalidFormat(format!("Invalid .yec-manifest file: {e}")))?;
    if doc.magic != MANIFEST_MAGIC {
        return Err(YeCryptError::InvalidFormat(
            "Invalid .yec-manifest magic header.".into(),
        ));
    }

    let msg = canonical_manifest_digest(&doc.created_at, &doc.root_name, &doc.entries)?;
    let (ml_dsa_valid, ed25519_valid) = verify_raw_message_hybrid(
        &doc.signer_public_key_b64,
        &doc.ml_dsa_sig_b64,
        &doc.ed25519_sig_b64,
        &msg,
    )?;
    let signature_valid = ml_dsa_valid && ed25519_valid;

    let current_entries = scan_folder_entries(Path::new(folder_path), Some(Path::new(manifest_path)))?;
    let mut current_map: BTreeMap<String, ManifestFileEntry> = current_entries
        .into_iter()
        .map(|e| (e.relative_path.clone(), e))
        .collect();

    let mut matched_count = 0usize;
    let mut modified = Vec::new();
    let mut removed = Vec::new();

    for expected in &doc.entries {
        match current_map.remove(&expected.relative_path) {
            Some(actual) => {
                if actual.size == expected.size && actual.sha3_256 == expected.sha3_256 {
                    matched_count += 1;
                } else {
                    modified.push(ManifestModifiedEntry {
                        relative_path: expected.relative_path.clone(),
                        expected_size: expected.size,
                        actual_size: actual.size,
                        expected_sha3: expected.sha3_256.clone(),
                        actual_sha3: actual.sha3_256,
                    });
                }
            }
            None => removed.push(expected.relative_path.clone()),
        }
    }

    let added: Vec<String> = current_map.into_keys().collect();
    let is_clean =
        signature_valid && modified.is_empty() && added.is_empty() && removed.is_empty();

    Ok(ManifestVerifyReport {
        signature_valid,
        ml_dsa_valid,
        ed25519_valid,
        is_clean,
        signer_label: doc.signer_label,
        signer_fingerprint_hex: doc.signer_fingerprint_hex,
        created_at: doc.created_at,
        total_expected: doc.entries.len(),
        matched_count,
        modified,
        added,
        removed,
    })
}
