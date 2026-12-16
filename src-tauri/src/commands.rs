use std::fs;
use std::path::Path;

use serde::Serialize;
use tauri::{AppHandle, Emitter, State};
use walkdir::WalkDir;

use crate::crypto::container::{decrypt_from_binary, encrypt_to_binary, inspect_binary};
use crate::crypto::generator::{generate_secret_impl, GenerateSecretRequest, GeneratedSecret};
use crate::crypto::hasher::{compute_file_hashes, FileHashesReport};
use crate::crypto::pqc::{generate_hybrid_keypair, StoredKeyRecord};
use crate::crypto::shredder::shred_path;
use crate::crypto::types::{
    DecryptRequest, DecryptResult, EncryptRequest, EncryptResult, InspectReport, KeyPairSummary,
};
use crate::error::{Result, YeCryptError};
use crate::vault::KeyVault;

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct PathInfo {
    pub path: String,
    pub name: String,
    pub is_file: bool,
    pub is_dir: bool,
    pub size: u64,
    pub item_count: u64,
}

#[tauri::command]
pub async fn get_path_info(path: String) -> Result<PathInfo> {
    tokio::task::spawn_blocking(move || {
        let p = Path::new(&path);
        if !p.exists() {
            return Err(YeCryptError::InvalidPath(path));
        }
        let name = p
            .file_name()
            .map(|n| n.to_string_lossy().to_string())
            .unwrap_or_else(|| path.clone());

        if p.is_file() {
            let size = fs::metadata(p)?.len();
            Ok(PathInfo {
                path,
                name,
                is_file: true,
                is_dir: false,
                size,
                item_count: 1,
            })
        } else {
            let mut size = 0u64;
            let mut item_count = 0u64;
            for entry in WalkDir::new(p).into_iter().filter_map(|e| e.ok()) {
                item_count += 1;
                if entry.file_type().is_file() {
                    size += entry.metadata().map(|m| m.len()).unwrap_or(0);
                }
            }
            Ok(PathInfo {
                path,
                name,
                is_file: false,
                is_dir: true,
                size,
                item_count,
            })
        }
    })
    .await
    .map_err(|e| YeCryptError::InvalidPath(e.to_string()))?
}

#[tauri::command]
pub async fn encrypt_target(app: AppHandle, req: EncryptRequest) -> Result<EncryptResult> {
    tokio::task::spawn_blocking(move || {
        encrypt_to_binary(&req, |progress| {
            let _ = app.emit("crypto://progress", progress);
        })
    })
    .await
    .map_err(|e| YeCryptError::PqcError(e.to_string()))?
}

#[tauri::command]
pub async fn decrypt_target(
    app: AppHandle,
    vault: State<'_, KeyVault>,
    req: DecryptRequest,
) -> Result<DecryptResult> {
    let key_record = match &req.key_id {
        Some(id) if !id.is_empty() => Some(vault.get(id)?),
        _ => None,
    };

    tokio::task::spawn_blocking(move || {
        decrypt_from_binary(&req, key_record.as_ref(), |progress| {
            let _ = app.emit("crypto://progress", progress);
        })
    })
    .await
    .map_err(|e| YeCryptError::PqcError(e.to_string()))?
}

#[tauri::command]
pub async fn inspect_target(file_path: String) -> Result<InspectReport> {
    tokio::task::spawn_blocking(move || inspect_binary(&file_path))
        .await
        .map_err(|e| YeCryptError::InvalidFormat(e.to_string()))?
}

#[tauri::command]
pub async fn hash_file(app: AppHandle, file_path: String) -> Result<FileHashesReport> {
    tokio::task::spawn_blocking(move || {
        compute_file_hashes(&file_path, |progress| {
            let _ = app.emit("crypto://progress", progress);
        })
    })
    .await
    .map_err(|e| YeCryptError::InvalidPath(e.to_string()))?
}

#[tauri::command]
pub fn list_keys(vault: State<'_, KeyVault>) -> Result<Vec<KeyPairSummary>> {
    vault.list()
}

#[tauri::command]
pub async fn generate_key(
    vault: State<'_, KeyVault>,
    label: String,
    passphrase: Option<String>,
) -> Result<KeyPairSummary> {
    if label.trim().is_empty() {
        return Err(YeCryptError::InvalidKey("Key label is required".into()));
    }
    let record = tokio::task::spawn_blocking(move || {
        generate_hybrid_keypair(&label, passphrase.as_deref())
    })
    .await
    .map_err(|e| YeCryptError::PqcError(e.to_string()))??;

    vault.add(record)
}

#[tauri::command]
pub fn delete_key(vault: State<'_, KeyVault>, key_id: String) -> Result<()> {
    vault.delete(&key_id)
}

#[tauri::command]
pub fn export_key(vault: State<'_, KeyVault>, key_id: String, dest_path: String) -> Result<()> {
    let record = vault.get(&key_id)?;
    let json = serde_json::to_string_pretty(&record)
        .map_err(|e| YeCryptError::Serialization(e.to_string()))?;
    fs::write(dest_path, json)?;
    Ok(())
}

#[tauri::command]
pub fn import_key(vault: State<'_, KeyVault>, src_path: String) -> Result<KeyPairSummary> {
    let content = fs::read_to_string(src_path)?;
    let record: StoredKeyRecord = serde_json::from_str(&content)
        .map_err(|e| YeCryptError::InvalidKey(format!("Invalid key file: {e}")))?;
    vault.add(record)
}

#[tauri::command]
pub fn export_checksums(dest_path: String, content: String) -> Result<()> {
    fs::write(dest_path, content)?;
    Ok(())
}

#[tauri::command]
pub async fn shred_target(path: String, passes: u8) -> Result<u64> {
    tokio::task::spawn_blocking(move || shred_path(Path::new(&path), passes))
        .await
        .map_err(|e| YeCryptError::InvalidPath(e.to_string()))?
}

#[tauri::command]
pub fn generate_secret(req: GenerateSecretRequest) -> Result<GeneratedSecret> {
    generate_secret_impl(&req)
}
