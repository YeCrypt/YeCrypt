use std::fs;
use std::path::{Path, PathBuf};
use std::sync::Mutex;

use serde::Serialize;
use tauri::{AppHandle, Emitter, Manager, State};
use walkdir::WalkDir;

use crate::audit::{
    export_audit_report, record_backup_timestamp, run_security_audit, AuditExportResult,
    SecurityAuditReport,
};
use crate::authenticator::{
    AddOtpRequest, AuthenticatorVault, OtpBatchImportResult, OtpCodeView,
};
use crate::backup::{
    export_full_backup, import_full_backup, BackupExportResult, BackupImportResult,
};
use crate::cloud_sync::{
    connect_provider_oauth, delete_remote_file, download_bytes_from_cloud, list_remote_files,
    upload_bytes_to_cloud, AutoSyncConfig, AutoSyncManager, AutoSyncStatus, CloudFileItem,
    CloudProvider, CloudProviderStatus, CloudSyncStore,
};
use crate::crypto::container::{
    decrypt_from_binary, decrypt_to_memory_preview, encrypt_to_binary, inspect_binary,
    list_archive_from_binary,
};
use crate::crypto::generator::{generate_secret_impl, GenerateSecretRequest, GeneratedSecret};
use crate::crypto::hasher::{
    compute_file_hashes, verify_checksum_manifest, ChecksumVerifyReport, FileHashesReport,
};
use crate::crypto::hidden_disk::{
    create_hidden_disk, DiskEntryInfo, HiddenDiskCreateResult,
};
use crate::crypto::types::CipherSuite;
use crate::crypto::manifest::{
    create_folder_manifest, verify_folder_manifest, ManifestCreateResult, ManifestVerifyReport,
};
use crate::crypto::metadata::{
    collect_supported_metadata_files, inspect_file_metadata, strip_file_metadata, MetadataReport,
    MetadataStripResult,
};
use crate::crypto::password_check::{check_password_offline, PasswordCheckReport};
use crate::crypto::stego::{
    embed_in_carrier, extract_from_carrier, measure_stego_capacity, StegoCapacityReport,
    StegoEmbedResult, StegoExtractResult,
};
use crate::crypto::text_armor::{
    decrypt_text_impl, encrypt_text_impl, inspect_text_impl, TextDecryptRequest,
    TextDecryptResult, TextEncryptRequest, TextInspectReport,
};
use crate::crypto::pqc::{generate_hybrid_keypair, StoredKeyRecord};
use crate::crypto::shamir::{combine_shares, split_secret};
use crate::crypto::shredder::shred_path;
use crate::crypto::signatures::{
    generate_signing_keypair, sign_file_hybrid, verify_file_hybrid, SignResult,
    SigningKeySummary, SigningVault, VerifySignatureReport,
};
use crate::crypto::splitter::{
    merge_part_files, split_binary_file, strip_part_suffix, MergeResult, SplitResult,
};
use crate::crypto::types::{
    ArchiveListingResult, DecryptRequest, DecryptResult, EncryptRequest, EncryptResult,
    InMemoryPreviewResult, InspectReport, KeyPairSummary,
};
use crate::env_vault::{
    scan_env_files, scan_hardcoded_secrets, DecryptedEnvEntry, EnvEntryMetadata, EnvScanItem,
    EnvVault, HardcodedSecretFinding,
};
use crate::hardware_key::{
    enroll_hardware_key_native, verify_hardware_key_native, HardwareKeySummary, HardwareKeyVault,
};
use crate::license::{LicenseStatus, LicenseStore};
use crate::error::{Result, YeCryptError};
use crate::history::{
    verify_history_output, HistorySnapshot, HistoryVerifyResult, OperationHistory,
};
use crate::lock::{BinaryAttemptTracker, LockConfigPublic, MasterLockState, VerifyLockResult};
use crate::notes::{DecryptedNote, NoteMetadata, NotesVault};
use crate::passwords::{
    DecryptedPasswordEntry, PasswordCsvImportResult, PasswordEntryMetadata, PasswordVault,
};
use crate::portable::{
    create_or_switch_profile_impl, get_portable_status_impl, list_vault_profiles_impl,
    set_custom_vault_dir_impl, PortableStatus, VaultProfileInfo,
};
use crate::trace_cleaner::{
    clean_os_traces, scan_os_traces, TraceCleanRequest, TraceCleanResult, TraceScanReport,
};
use crate::vault::KeyVault;
use crate::watcher::{StartWatchRequest, WatchFolderState, WatchStatus};
use crate::webdav_mount::{MountedDiskInfo, MountedDiskManager};
use crate::ActiveVaultPaths;

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct LaunchAction {
    pub action: String, // "encrypt" | "decrypt"
    pub path: String,
}

pub struct PendingLaunch(pub Mutex<Option<LaunchAction>>);

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct WindowsIntegrationStatus {
    pub supported: bool,
    pub yec_associated: bool,
    pub context_menu_installed: bool,
    pub exe_path: String,
}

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
pub async fn encrypt_target(
    app: AppHandle,
    history: State<'_, OperationHistory>,
    req: EncryptRequest,
) -> Result<EncryptResult> {
    let target_name = Path::new(&req.input_path)
        .file_name()
        .map(|n| n.to_string_lossy().to_string())
        .unwrap_or_else(|| req.input_path.clone());
    let cipher_label = format!("{:?}", req.cipher);
    let res = tokio::task::spawn_blocking(move || {
        encrypt_to_binary(&req, |progress| {
            let _ = app.emit("crypto://progress", progress);
        })
    })
    .await
    .map_err(|e| YeCryptError::PqcError(e.to_string()))??;
    history.record(
        "Encrypt",
        &target_name,
        Some(&res.output_path),
        &format!("{cipher_label} · {} bytes", res.output_size),
    );
    Ok(res)
}

fn apply_binary_attempt_policy<T>(
    res: Result<T>,
    inspect_info: Option<&InspectReport>,
    tracker: &BinaryAttemptTracker,
    input_path: &str,
) -> Result<T> {
    if let Some(info) = inspect_info {
        if info.max_failed_attempts > 0 {
            match res {
                Ok(v) => {
                    tracker.clear(&info.header_hash_hex);
                    return Ok(v);
                }
                Err(err) => {
                    let count = tracker.record_failure(&info.header_hash_hex);
                    if count >= info.max_failed_attempts {
                        let p = Path::new(input_path);
                        if crate::crypto::splitter::strip_part_suffix(p).is_some() {
                            if let Ok((_, parts)) = crate::crypto::splitter::discover_parts(p) {
                                for part in parts {
                                    let _ = shred_path(&part, 3);
                                }
                            }
                        } else {
                            let _ = shred_path(p, 3);
                        }
                        tracker.clear(&info.header_hash_hex);
                        return Err(YeCryptError::InvalidPath(format!(
                            "SELF-DESTROY TRIGGERED: Binary shredded after {count} failed attempts"
                        )));
                    }
                    return Err(YeCryptError::InvalidKey(format!(
                        "{err} (attempt {count}/{} before self-destroy)",
                        info.max_failed_attempts
                    )));
                }
            }
        }
    }
    res
}

#[tauri::command]
pub async fn list_yec_archive(
    app: AppHandle,
    vault: State<'_, KeyVault>,
    tracker: State<'_, BinaryAttemptTracker>,
    req: DecryptRequest,
) -> Result<ArchiveListingResult> {
    let key_record = match &req.key_id {
        Some(id) if !id.is_empty() => Some(vault.get(id)?),
        _ => None,
    };

    let inspect_info = inspect_binary(&req.input_path).ok();
    let input_path_clone = req.input_path.clone();

    let res = tokio::task::spawn_blocking(move || {
        list_archive_from_binary(&req, key_record.as_ref(), |progress| {
            let _ = app.emit("crypto://progress", progress);
        })
    })
    .await
    .map_err(|e| YeCryptError::PqcError(e.to_string()))?;

    apply_binary_attempt_policy(res, inspect_info.as_ref(), &tracker, &input_path_clone)
}

#[tauri::command]
pub async fn mount_yec_container(
    vault: State<'_, KeyVault>,
    disks: State<'_, crate::webdav_mount::MountedDiskManager>,
    req: DecryptRequest,
    capacity_mib: Option<u64>,
    drive_letter: Option<String>,
    auto_dismount_minutes: Option<u64>,
) -> Result<crate::webdav_mount::MountedDiskInfo> {
    let key_record = match req.key_id.as_deref() {
        Some(id) if !id.trim().is_empty() => Some(vault.get(id)?),
        _ => None,
    };
    let path_str = req.input_path.clone();
    let label = Path::new(&path_str)
        .file_stem()
        .map(|s| s.to_string_lossy().to_string());
    let (cipher, files) = tokio::task::spawn_blocking(move || {
        crate::crypto::container::decrypt_to_memory_entries(&req, key_record.as_ref(), capacity_mib)
    })
    .await
    .map_err(|e| YeCryptError::PqcError(e.to_string()))??;
    disks.mount_yec(
        &path_str,
        cipher,
        label,
        files,
        capacity_mib,
        drive_letter,
        auto_dismount_minutes,
    )
}

#[tauri::command]
pub async fn preview_yec_in_memory(
    app: AppHandle,
    vault: State<'_, KeyVault>,
    tracker: State<'_, BinaryAttemptTracker>,
    req: DecryptRequest,
) -> Result<InMemoryPreviewResult> {
    let key_record = match &req.key_id {
        Some(id) if !id.is_empty() => Some(vault.get(id)?),
        _ => None,
    };

    let inspect_info = inspect_binary(&req.input_path).ok();
    let input_path_clone = req.input_path.clone();

    let res = tokio::task::spawn_blocking(move || {
        decrypt_to_memory_preview(&req, key_record.as_ref(), |progress| {
            let _ = app.emit("crypto://progress", progress);
        })
    })
    .await
    .map_err(|e| YeCryptError::PqcError(e.to_string()))?;

    apply_binary_attempt_policy(res, inspect_info.as_ref(), &tracker, &input_path_clone)
}

#[tauri::command]
pub async fn decrypt_target(
    app: AppHandle,
    vault: State<'_, KeyVault>,
    tracker: State<'_, BinaryAttemptTracker>,
    history: State<'_, OperationHistory>,
    req: DecryptRequest,
) -> Result<DecryptResult> {
    let key_record = match &req.key_id {
        Some(id) if !id.is_empty() => Some(vault.get(id)?),
        _ => None,
    };

    let inspect_info = inspect_binary(&req.input_path).ok();
    let input_path_clone = req.input_path.clone();

    let res = tokio::task::spawn_blocking(move || {
        decrypt_from_binary(&req, key_record.as_ref(), |progress| {
            let _ = app.emit("crypto://progress", progress);
        })
    })
    .await
    .map_err(|e| YeCryptError::PqcError(e.to_string()))?;

    let res = apply_binary_attempt_policy(res, inspect_info.as_ref(), &tracker, &input_path_clone);

    if let Ok(ref ok_res) = res {
        let target_name = Path::new(&input_path_clone)
            .file_name()
            .map(|n| n.to_string_lossy().to_string())
            .unwrap_or_else(|| input_path_clone.clone());
        let out_opt = if Path::new(&ok_res.restored_path).is_file() {
            Some(ok_res.restored_path.as_str())
        } else {
            None
        };
        history.record(
            "Decrypt",
            &target_name,
            out_opt,
            &format!(
                "{:?} · {} bytes ({} ms)",
                ok_res.source_kind, ok_res.original_size, ok_res.duration_ms
            ),
        );
    }

    res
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
pub fn delete_key(
    vault: State<'_, KeyVault>,
    auto_sync: State<'_, AutoSyncManager>,
    key_id: String,
) -> Result<()> {
    vault.delete(&key_id)?;
    auto_sync.notify_vault_changed();
    Ok(())
}

#[tauri::command]
pub fn clear_key_vault(
    vault: State<'_, KeyVault>,
    auto_sync: State<'_, AutoSyncManager>,
) -> Result<usize> {
    let n = vault.clear_all()?;
    auto_sync.notify_vault_changed();
    Ok(n)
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
pub fn import_key(
    vault: State<'_, KeyVault>,
    auto_sync: State<'_, AutoSyncManager>,
    src_path: String,
) -> Result<KeyPairSummary> {
    let content = fs::read_to_string(src_path)?;
    let record: StoredKeyRecord = serde_json::from_str(&content)
        .map_err(|e| YeCryptError::InvalidKey(format!("Invalid key file: {e}")))?;
    let summary = vault.add(record)?;
    auto_sync.notify_vault_changed();
    Ok(summary)
}

#[tauri::command]
pub fn list_signing_keys(vault: State<'_, SigningVault>) -> Result<Vec<SigningKeySummary>> {
    vault.list()
}

#[tauri::command]
pub async fn generate_signing_key(
    vault: State<'_, SigningVault>,
    label: String,
    passphrase: Option<String>,
) -> Result<SigningKeySummary> {
    if label.trim().is_empty() {
        return Err(YeCryptError::InvalidKey("Signing key label is required".into()));
    }
    let record = tokio::task::spawn_blocking(move || {
        generate_signing_keypair(&label, passphrase.as_deref())
    })
    .await
    .map_err(|e| YeCryptError::PqcError(e.to_string()))??;
    vault.add(record)
}

#[tauri::command]
pub fn delete_signing_key(vault: State<'_, SigningVault>, key_id: String) -> Result<()> {
    vault.delete(&key_id)
}

#[tauri::command]
pub async fn sign_file(
    vault: State<'_, SigningVault>,
    file_path: String,
    signature_path: String,
    key_id: String,
    key_passphrase: Option<String>,
) -> Result<SignResult> {
    let record = vault.get(&key_id)?;
    tokio::task::spawn_blocking(move || {
        sign_file_hybrid(&file_path, &signature_path, &record, key_passphrase.as_deref())
    })
    .await
    .map_err(|e| YeCryptError::PqcError(e.to_string()))?
}

#[tauri::command]
pub async fn verify_signature(
    file_path: String,
    signature_path: String,
) -> Result<VerifySignatureReport> {
    tokio::task::spawn_blocking(move || verify_file_hybrid(&file_path, &signature_path))
        .await
        .map_err(|e| YeCryptError::InvalidFormat(e.to_string()))?
}

#[tauri::command]
pub fn list_notes_metadata(notes: State<'_, NotesVault>) -> Result<Vec<NoteMetadata>> {
    notes.list_metadata()
}

#[tauri::command]
pub async fn save_secure_note(
    vault: State<'_, KeyVault>,
    notes: State<'_, NotesVault>,
    key_id: String,
    note_passphrase: String,
    note_id: Option<String>,
    title: String,
    category: String,
    content: String,
    attachments: Option<Vec<crate::notes::ItemAttachment>>,
) -> Result<DecryptedNote> {
    let key_record = vault.get(&key_id)?;
    let notes_vault = (*notes).clone();
    let att = attachments.unwrap_or_default();
    let note = tokio::task::spawn_blocking(move || {
        notes_vault.save_note_with_attachments(
            &key_record,
            &note_passphrase,
            note_id.as_deref(),
            &title,
            &category,
            &content,
            att,
        )
    })
    .await
    .map_err(|e| YeCryptError::PqcError(e.to_string()))??;
    Ok(note)
}

#[tauri::command]
pub async fn decrypt_secure_note(
    vault: State<'_, KeyVault>,
    notes: State<'_, NotesVault>,
    access: State<'_, crate::access_log::AccessLog>,
    note_id: String,
    key_id: String,
    key_passphrase: Option<String>,
    note_passphrase: String,
) -> Result<DecryptedNote> {
    let key_record = vault.get(&key_id)?;
    let notes_vault = (*notes).clone();
    let note = tokio::task::spawn_blocking(move || {
        notes_vault.decrypt_note(
            &note_id,
            &key_record,
            key_passphrase.as_deref(),
            &note_passphrase,
        )
    })
    .await
    .map_err(|e| YeCryptError::PqcError(e.to_string()))??;
    access.record("note", &note.id, &note.title, "reveal");
    Ok(note)
}

#[tauri::command]
pub fn delete_secure_note(
    notes: State<'_, NotesVault>,
    trash: State<'_, crate::trash::TrashStore>,
    auto_sync: State<'_, AutoSyncManager>,
    note_id: String,
) -> Result<()> {
    if let Some(rec) = notes.export_record(&note_id)? {
        trash.put("note", rec)?;
    }
    notes.delete_note(&note_id)?;
    auto_sync.notify_vault_changed();
    Ok(())
}

#[tauri::command]
pub fn clear_secure_notes(
    notes: State<'_, NotesVault>,
    auto_sync: State<'_, AutoSyncManager>,
) -> Result<usize> {
    let n = notes.clear_all()?;
    auto_sync.notify_vault_changed();
    Ok(n)
}

#[tauri::command]
pub fn list_password_metadata(
    passwords: State<'_, PasswordVault>,
) -> Result<Vec<PasswordEntryMetadata>> {
    passwords.list_metadata()
}

#[tauri::command]
pub async fn save_password_entry(
    vault: State<'_, KeyVault>,
    passwords: State<'_, PasswordVault>,
    auto_sync: State<'_, AutoSyncManager>,
    key_id: String,
    entry_passphrase: String,
    entry_id: Option<String>,
    service: String,
    username: String,
    password: String,
    url: String,
    category: String,
    notes: String,
    attachments: Option<Vec<crate::notes::ItemAttachment>>,
) -> Result<PasswordEntryMetadata> {
    let key_record = vault.get(&key_id)?;
    let pw_vault = (*passwords).clone();
    let att = attachments.unwrap_or_default();
    let meta = tokio::task::spawn_blocking(move || {
        pw_vault.save_entry_with_attachments(
            &key_record,
            &entry_passphrase,
            entry_id,
            &service,
            &username,
            &password,
            &url,
            &category,
            &notes,
            att,
        )
    })
    .await
    .map_err(|e| YeCryptError::PqcError(e.to_string()))??;
    auto_sync.notify_vault_changed();
    Ok(meta)
}

#[tauri::command]
pub fn save_item_attachment(dest_path: String, data_b64: String) -> Result<usize> {
    use base64::{engine::general_purpose::STANDARD as B64, Engine as _};
    let bytes = B64
        .decode(&data_b64)
        .map_err(|e| YeCryptError::InvalidFormat(e.to_string()))?;
    std::fs::write(&dest_path, &bytes)?;
    Ok(bytes.len())
}

#[tauri::command]
pub async fn decrypt_password_entry(
    vault: State<'_, KeyVault>,
    passwords: State<'_, PasswordVault>,
    access: State<'_, crate::access_log::AccessLog>,
    entry_id: String,
    key_id: String,
    key_passphrase: Option<String>,
    entry_passphrase: String,
    quiet: Option<bool>,
) -> Result<DecryptedPasswordEntry> {
    let key_record = vault.get(&key_id)?;
    let pw_vault = (*passwords).clone();
    let entry = tokio::task::spawn_blocking(move || {
        pw_vault.decrypt_entry(
            &entry_id,
            &key_record,
            key_passphrase.as_deref(),
            &entry_passphrase,
        )
    })
    .await
    .map_err(|e| YeCryptError::PqcError(e.to_string()))??;
    // "Unlock all" decrypts quietly and logs one bulk event instead (see `log_bulk_reveal`).
    if !quiet.unwrap_or(false) {
        access.record("password", &entry.id, &entry.service, "reveal");
    }
    Ok(entry)
}

/// Every saved version of a password entry, decrypted, newest first.
#[tauri::command]
pub async fn get_password_history(
    vault: State<'_, KeyVault>,
    passwords: State<'_, PasswordVault>,
    access: State<'_, crate::access_log::AccessLog>,
    entry_id: String,
    key_passphrase: Option<String>,
    entry_passphrase: String,
) -> Result<Vec<crate::passwords::PasswordVersionView>> {
    let pw_vault = (*passwords).clone();
    let keys: Vec<_> = vault.snapshot()?;
    let id = entry_id.clone();
    let views = tokio::task::spawn_blocking(move || {
        let key_for = |kid: &str| {
            keys.iter()
                .find(|k| k.id == kid)
                .cloned()
                .ok_or_else(|| YeCryptError::InvalidKey(format!("PQC key not found: {kid}")))
        };
        pw_vault.history_views(&id, &key_for, key_passphrase.as_deref(), &entry_passphrase)
    })
    .await
    .map_err(|e| YeCryptError::PqcError(e.to_string()))??;
    // Looking at old passwords is looking at secrets: it goes in the access log too.
    if let Some(cur) = views.iter().find(|v| v.is_current) {
        access.record("password", &entry_id, &format!("{} (history)", cur.service), "reveal");
    }
    Ok(views)
}

/// Makes an earlier version the current one again. The version it replaces goes into the history.
#[tauri::command]
pub async fn restore_password_version(
    vault: State<'_, KeyVault>,
    passwords: State<'_, PasswordVault>,
    auto_sync: State<'_, AutoSyncManager>,
    entry_id: String,
    version_index: usize,
    key_id: String,
    key_passphrase: Option<String>,
    entry_passphrase: String,
) -> Result<PasswordEntryMetadata> {
    let pw_vault = (*passwords).clone();
    let keys: Vec<_> = vault.snapshot()?;
    let key_record = vault.get(&key_id)?;
    let meta = tokio::task::spawn_blocking(move || {
        let key_for = |kid: &str| {
            keys.iter()
                .find(|k| k.id == kid)
                .cloned()
                .ok_or_else(|| YeCryptError::InvalidKey(format!("PQC key not found: {kid}")))
        };
        let views =
            pw_vault.history_views(&entry_id, &key_for, key_passphrase.as_deref(), &entry_passphrase)?;
        let v = views
            .iter()
            .find(|v| v.index == version_index)
            .ok_or_else(|| YeCryptError::InvalidPath("That version no longer exists".into()))?;
        if v.is_current {
            return Err(YeCryptError::InvalidPath("That is already the current version".into()));
        }
        pw_vault.save_entry(
            &key_record,
            &entry_passphrase,
            Some(entry_id.clone()),
            &v.service,
            &v.username,
            &v.password,
            &v.url,
            &v.category,
            &v.notes,
        )
    })
    .await
    .map_err(|e| YeCryptError::PqcError(e.to_string()))??;
    auto_sync.notify_vault_changed();
    Ok(meta)
}

/// Forgets the earlier versions of an entry; the current one stays.
#[tauri::command]
pub fn clear_password_history(
    passwords: State<'_, PasswordVault>,
    auto_sync: State<'_, AutoSyncManager>,
    entry_id: String,
) -> Result<usize> {
    let n = passwords.clear_history(&entry_id)?;
    auto_sync.notify_vault_changed();
    Ok(n)
}

#[tauri::command]
pub fn delete_password_entry(
    passwords: State<'_, PasswordVault>,
    trash: State<'_, crate::trash::TrashStore>,
    auto_sync: State<'_, AutoSyncManager>,
    entry_id: String,
) -> Result<()> {
    if let Some(rec) = passwords.export_record(&entry_id)? {
        trash.put("password", rec)?;
    }
    passwords.delete_entry(&entry_id)?;
    auto_sync.notify_vault_changed();
    Ok(())
}

#[tauri::command]
pub fn clear_password_vault(
    passwords: State<'_, PasswordVault>,
    auto_sync: State<'_, AutoSyncManager>,
) -> Result<usize> {
    let n = passwords.clear_all()?;
    auto_sync.notify_vault_changed();
    Ok(n)
}

#[tauri::command]
pub fn open_external_url(url: String) -> Result<()> {
    let trimmed = url.trim();
    if trimmed.is_empty() {
        return Err(YeCryptError::InvalidPath("URL cannot be empty.".into()));
    }
    let normalized = if trimmed.starts_with("https://") || trimmed.starts_with("http://") {
        trimmed.to_string()
    } else if trimmed.contains("://") {
        return Err(YeCryptError::InvalidPath(
            "Only http:// and https:// URLs can be opened.".into(),
        ));
    } else {
        format!("https://{trimmed}")
    };
    if normalized
        .chars()
        .any(|c| c.is_control() || c.is_whitespace())
    {
        return Err(YeCryptError::InvalidPath("Invalid characters in URL.".into()));
    }

    #[cfg(target_os = "windows")]
    {
        std::process::Command::new("rundll32")
            .args(["url.dll,FileProtocolHandler", &normalized])
            .spawn()
            .map_err(|e| YeCryptError::Io(e))?;
    }
    #[cfg(target_os = "macos")]
    {
        std::process::Command::new("open")
            .arg(&normalized)
            .spawn()
            .map_err(|e| YeCryptError::Io(e))?;
    }
    #[cfg(all(unix, not(target_os = "macos")))]
    {
        std::process::Command::new("xdg-open")
            .arg(&normalized)
            .spawn()
            .map_err(|e| YeCryptError::Io(e))?;
    }
    Ok(())
}

#[tauri::command]
pub async fn import_passwords_csv(
    vault: State<'_, KeyVault>,
    passwords: State<'_, PasswordVault>,
    history: State<'_, OperationHistory>,
    key_id: String,
    entry_passphrase: String,
    csv_path: String,
    shred_source: bool,
) -> Result<PasswordCsvImportResult> {
    let key_record = vault.get(&key_id)?;
    let pw_vault = (*passwords).clone();
    let csv_name = Path::new(&csv_path)
        .file_name()
        .map(|n| n.to_string_lossy().to_string())
        .unwrap_or_else(|| csv_path.clone());
    let res = tokio::task::spawn_blocking(move || {
        pw_vault.import_csv(&key_record, &entry_passphrase, &csv_path, shred_source)
    })
    .await
    .map_err(|e| YeCryptError::PqcError(e.to_string()))??;

    history.record(
        "Import Passwords",
        &csv_name,
        None,
        &format!(
            "{} · {} imported, {} skipped{}",
            res.detected_format,
            res.imported_count,
            res.skipped_count,
            if res.shredded { " · CSV shredded" } else { "" }
        ),
    );
    Ok(res)
}

#[tauri::command]
pub fn shamir_split(secret: String, threshold: u8, total: u8) -> Result<Vec<String>> {
    split_secret(&secret, threshold, total)
}

#[tauri::command]
pub fn shamir_combine(shares: Vec<String>) -> Result<String> {
    combine_shares(&shares)
}

#[tauri::command]
pub async fn split_binary(
    app: AppHandle,
    file_path: String,
    part_size_mib: u64,
) -> Result<SplitResult> {
    tokio::task::spawn_blocking(move || {
        split_binary_file(&file_path, part_size_mib, |progress| {
            let _ = app.emit("crypto://progress", progress);
        })
    })
    .await
    .map_err(|e| YeCryptError::InvalidPath(e.to_string()))?
}

#[tauri::command]
pub async fn merge_binary(
    app: AppHandle,
    part_path: String,
    dest_path: Option<String>,
) -> Result<MergeResult> {
    tokio::task::spawn_blocking(move || {
        let p = Path::new(&part_path);
        let out = match dest_path {
            Some(d) if !d.trim().is_empty() => std::path::PathBuf::from(d),
            _ => strip_part_suffix(p).unwrap_or_else(|| p.with_extension("yec")),
        };
        merge_part_files(p, &out, |progress| {
            let _ = app.emit("crypto://progress", progress);
        })
    })
    .await
    .map_err(|e| YeCryptError::InvalidPath(e.to_string()))?
}

#[tauri::command]
pub fn export_checksums(dest_path: String, content: String) -> Result<()> {
    fs::write(dest_path, content)?;
    Ok(())
}

#[tauri::command]
pub async fn verify_checksums(
    app: AppHandle,
    manifest_path: String,
) -> Result<ChecksumVerifyReport> {
    tokio::task::spawn_blocking(move || {
        verify_checksum_manifest(&manifest_path, |progress| {
            let _ = app.emit("crypto://progress", progress);
        })
    })
    .await
    .map_err(|e| YeCryptError::InvalidPath(e.to_string()))?
}

#[tauri::command]
pub fn take_launch_action(pending: State<'_, PendingLaunch>) -> Option<LaunchAction> {
    pending.0.lock().ok().and_then(|mut g| g.take())
}

#[tauri::command]
pub fn get_lock_status(
    paths: State<'_, ActiveVaultPaths>,
    lock: State<'_, MasterLockState>,
) -> Result<LockConfigPublic> {
    let mut status = lock.status()?;
    // A decoy session must not be able to tell that it is one.
    if paths.mode == "profile:decoy" {
        status.has_decoy = false;
    }
    Ok(status)
}

#[tauri::command]
pub fn set_master_lock(
    paths: State<'_, ActiveVaultPaths>,
    lock: State<'_, MasterLockState>,
    passphrase: String,
    timeout_minutes: u32,
    self_destroy_enabled: bool,
    max_attempts: u32,
) -> Result<LockConfigPublic> {
    let encrypted = crate::at_rest::is_enabled(&paths.active_dir);
    if encrypted {
        // Re-wrap the vault key first, so a failure leaves the old passphrase fully working.
        crate::at_rest::rewrap_passphrase(&paths.active_dir, &passphrase)?;
    }
    let cfg = lock.set_lock(&passphrase, timeout_minutes, self_destroy_enabled, max_attempts)?;
    if encrypted {
        // set_lock turned Windows Hello off; drop its wrap and credential as well.
        let _ = crate::at_rest::remove_wrap(&paths.active_dir, "hello");
        crate::hello::delete_token();
    }
    Ok(cfg)
}

#[tauri::command]
pub fn update_lock_policy(
    lock: State<'_, MasterLockState>,
    timeout_minutes: u32,
    self_destroy_enabled: bool,
    max_attempts: u32,
) -> Result<LockConfigPublic> {
    lock.update_policy(timeout_minutes, self_destroy_enabled, max_attempts)
}

#[tauri::command]
pub fn disable_master_lock(
    app: AppHandle,
    paths: State<'_, ActiveVaultPaths>,
    lock: State<'_, MasterLockState>,
    passphrase: String,
) -> Result<LockConfigPublic> {
    if app
        .try_state::<crate::compliance::GovernanceState>()
        .map(|g| g.is_control_locked("master_lock"))
        .unwrap_or(false)
    {
        return Err(YeCryptError::InvalidKey(
            "Master Lock cannot be disabled: locked by Administrator Governance Policy.".into(),
        ));
    }
    if crate::at_rest::is_enabled(&paths.active_dir) {
        return Err(YeCryptError::InvalidKey(
            "Turn off encryption at rest first: the Master Lock protects the vault key.".into(),
        ));
    }
    lock.disable(&passphrase)
}

/// After a successful unlock: loads the vault key when it is not in memory (cold start, or wiped by
/// the auto-lock) and builds the vault stores on a cold start.
fn finish_vault_unlock(
    app: &AppHandle,
    dir: &std::path::Path,
    kind: &str,
    secret: &[u8],
) -> Result<()> {
    if crate::at_rest::is_enabled(dir) && !crate::at_rest::is_unlocked(dir) {
        crate::at_rest::unlock(dir, kind, secret)?;
    }
    if let Some(state) = app.try_state::<crate::at_rest::AtRestState>() {
        if !state.is_ready() {
            crate::build_vault_state(app, dir).map_err(YeCryptError::InvalidKey)?;
            state.mark_ready();
        }
    }
    // The owner is here: push the heir's "last seen" date forward.
    crate::heir::checkin(app);
    Ok(())
}

/// Used by every confirmation dialog: proves the person at the keyboard knows the Master Lock
/// passphrase before a destructive action. With no Master Lock there is nothing to check. A typo
/// does not count as an unlock attempt (see `check_passphrase`).
#[tauri::command]
pub fn confirm_master_passphrase(
    app: AppHandle,
    paths: State<'_, ActiveVaultPaths>,
    lock: State<'_, MasterLockState>,
    passphrase: String,
) -> Result<()> {
    if lock.status().map(|s| s.enabled).unwrap_or(false) {
        if let Err(e) = lock.check_passphrase(&passphrase) {
            // Inside the decoy vault the passphrase that got the person in is the one to accept.
            if paths.mode == "profile:decoy" && lock.check_decoy(&passphrase) {
                return Ok(());
            }
            crate::access_log::record_failed_unlock(&app, "Confirmation prompt");
            return Err(e);
        }
    }
    Ok(())
}

#[tauri::command]
pub fn verify_master_lock(
    app: AppHandle,
    paths: State<'_, ActiveVaultPaths>,
    lock: State<'_, MasterLockState>,
    passphrase: String,
) -> Result<VerifyLockResult> {
    let mut res = match lock.verify_with_policy(&passphrase) {
        Ok(r) => r,
        Err(e) => {
            crate::access_log::record_failed_unlock(&app, "Passphrase");
            return Err(e);
        }
    };
    if !res.unlocked {
        crate::access_log::record_failed_unlock(&app, "Passphrase");
    }
    if res.self_destroyed {
        // The vault stores only exist in memory once unlocked.
        if let Some(vault) = app.try_state::<KeyVault>() {
            if let Ok(list) = vault.list() {
                for k in list {
                    let _ = vault.delete(&k.id);
                }
            }
        }
    } else if res.unlocked {
        // Encrypted at rest: the passphrase also (re)opens the vault key, on a cold start or after
        // the key was wiped from memory by the auto-lock.
        let in_decoy = paths.mode == "profile:decoy";
        if res.is_decoy && !in_decoy {
            // The real vault is never opened with the decoy passphrase (it could not be, when it is
            // encrypted at rest); the app restarts into the decoy vault instead.
            create_or_switch_profile_impl(&paths.app_data_dir, &paths.active_dir, crate::decoy_seed::PROFILE)?;
            res.restart = true;
        } else if !res.is_decoy && in_decoy {
            create_or_switch_profile_impl(&paths.app_data_dir, &paths.active_dir, "default")?;
            res.restart = true;
        } else {
            finish_vault_unlock(&app, &paths.active_dir, "passphrase", passphrase.as_bytes())?;
        }
    }
    Ok(res)
}

#[cfg(target_os = "windows")]
fn reg_query_exists(key: &str) -> bool {
    std::process::Command::new("reg")
        .args(["query", key])
        .output()
        .map(|o| o.status.success())
        .unwrap_or(false)
}

#[cfg(target_os = "windows")]
fn reg_add(key: &str, value_name: Option<&str>, data: &str) -> Result<()> {
    let mut cmd = std::process::Command::new("reg");
    cmd.args(["add", key]);
    match value_name {
        Some(n) => cmd.args(["/v", n]),
        None => cmd.args(["/ve"]),
    };
    cmd.args(["/t", "REG_SZ", "/d", data, "/f"]);
    let out = cmd.output()?;
    if !out.status.success() {
        return Err(YeCryptError::InvalidPath(format!(
            "Failed to write registry key {key}"
        )));
    }
    Ok(())
}

#[cfg(target_os = "windows")]
fn reg_delete(key: &str) {
    let _ = std::process::Command::new("reg")
        .args(["delete", key, "/f"])
        .output();
}

#[cfg(target_os = "windows")]
const YECRYPT_FILE_ASSOCS: &[(&str, &str, &str)] = &[
    (
        ".yec",
        "YeCrypt.EncryptedFile",
        "YeCrypt Post-Quantum Encrypted Binary",
    ),
    (
        ".yec-backup",
        "YeCrypt.VaultBackup",
        "YeCrypt Encrypted Vault Backup",
    ),
    (
        ".yec-manifest",
        "YeCrypt.FolderManifest",
        "YeCrypt Signed Folder Manifest",
    ),
    (
        ".yecrypt-key",
        "YeCrypt.Keypair",
        "YeCrypt Post-Quantum Keypair",
    ),
    (
        ".yecsig",
        "YeCrypt.Signature",
        "YeCrypt Detached Digital Signature",
    ),
    (
        ".yesig",
        "YeCrypt.Signature",
        "YeCrypt Detached Digital Signature",
    ),
    (
        ".part001",
        "YeCrypt.SplitShard",
        "YeCrypt Split Binary Shard",
    ),
    (
        ".yec-snapshot",
        "YeCrypt.LockedSnapshot",
        "YeCrypt Locked Vault Snapshot",
    ),
    (
        ".yec-share",
        "YeCrypt.SharedItem",
        "YeCrypt Shared Encrypted Item",
    ),
    (
        ".yecpolicy",
        "YeCrypt.AdminPolicy",
        "YeCrypt Signed Corporate Governance Policy",
    ),
    (
        ".yes",
        "YeCrypt.YeScript",
        "YeScript Declarative Encryption Recipe",
    ),
];

#[tauri::command]
pub fn get_windows_integration_status() -> Result<WindowsIntegrationStatus> {
    let exe = std::env::current_exe()
        .map(|p| p.display().to_string())
        .unwrap_or_default();

    #[cfg(target_os = "windows")]
    {
        let yec_associated = YECRYPT_FILE_ASSOCS.iter().all(|(_, prog_id, _)| {
            reg_query_exists(&format!(
                r"HKCU\Software\Classes\{prog_id}\shell\open\command"
            ))
        });
        let context_menu_installed =
            reg_query_exists(r"HKCU\Software\Classes\*\shell\YeCrypt")
                && reg_query_exists(r"HKCU\Software\Classes\Directory\shell\YeCrypt");
        return Ok(WindowsIntegrationStatus {
            supported: true,
            yec_associated,
            context_menu_installed,
            exe_path: exe,
        });
    }

    #[cfg(not(target_os = "windows"))]
    Ok(WindowsIntegrationStatus {
        supported: false,
        yec_associated: false,
        context_menu_installed: false,
        exe_path: exe,
    })
}

#[tauri::command]
pub fn set_windows_integration(enable: bool) -> Result<WindowsIntegrationStatus> {
    #[cfg(target_os = "windows")]
    {
        let exe = std::env::current_exe()?.display().to_string();
        if enable {
            // 1. All YeCrypt file associations
            for (ext, prog_id, desc) in YECRYPT_FILE_ASSOCS {
                reg_add(&format!(r"HKCU\Software\Classes\{ext}"), None, prog_id)?;
                reg_add(&format!(r"HKCU\Software\Classes\{prog_id}"), None, desc)?;
                reg_add(
                    &format!(r"HKCU\Software\Classes\{prog_id}\DefaultIcon"),
                    None,
                    &format!("\"{exe}\",0"),
                )?;
                reg_add(
                    &format!(r"HKCU\Software\Classes\{prog_id}\shell\open\command"),
                    None,
                    &format!("\"{exe}\" \"%1\""),
                )?;
            }

            // 2. Explorer cascading context menu ("YeCrypt") for files and folders
            reg_delete(r"HKCU\Software\Classes\*\shell\YeCryptEncrypt");
            reg_delete(r"HKCU\Software\Classes\Directory\shell\YeCryptEncrypt");

            let file_root = r"HKCU\Software\Classes\*\shell\YeCrypt";
            reg_add(file_root, Some("MUIVerb"), "YeCrypt")?;
            reg_add(file_root, Some("Icon"), &format!("\"{exe}\",0"))?;
            reg_add(file_root, Some("SubCommands"), "")?;
            for (sub, label, flag) in [
                ("01_Encrypt", "Encrypt with YeCrypt", "--encrypt"),
                ("02_Sign", "Sign (.yecsig)", "--sign"),
                ("03_Metadata", "Strip Metadata", "--metadata"),
                ("04_Shred", "Shred with YeCrypt", "--shred"),
            ] {
                let k = format!(r"{file_root}\shell\{sub}");
                reg_add(&k, Some("MUIVerb"), label)?;
                reg_add(&k, Some("Icon"), &format!("\"{exe}\",0"))?;
                reg_add(&format!(r"{k}\command"), None, &format!("\"{exe}\" {flag} \"%1\""))?;
            }

            let dir_root = r"HKCU\Software\Classes\Directory\shell\YeCrypt";
            reg_add(dir_root, Some("MUIVerb"), "YeCrypt")?;
            reg_add(dir_root, Some("Icon"), &format!("\"{exe}\",0"))?;
            reg_add(dir_root, Some("SubCommands"), "")?;
            for (sub, label, flag) in [
                ("01_Encrypt", "Encrypt with YeCrypt", "--encrypt"),
                ("04_Shred", "Shred with YeCrypt", "--shred"),
            ] {
                let k = format!(r"{dir_root}\shell\{sub}");
                reg_add(&k, Some("MUIVerb"), label)?;
                reg_add(&k, Some("Icon"), &format!("\"{exe}\",0"))?;
                reg_add(&format!(r"{k}\command"), None, &format!("\"{exe}\" {flag} \"%1\""))?;
            }
        } else {
            for (ext, prog_id, _) in YECRYPT_FILE_ASSOCS {
                reg_delete(&format!(r"HKCU\Software\Classes\{ext}"));
                reg_delete(&format!(r"HKCU\Software\Classes\{prog_id}"));
            }
            reg_delete(r"HKCU\Software\Classes\*\shell\YeCryptEncrypt");
            reg_delete(r"HKCU\Software\Classes\Directory\shell\YeCryptEncrypt");
            reg_delete(r"HKCU\Software\Classes\*\shell\YeCrypt");
            reg_delete(r"HKCU\Software\Classes\Directory\shell\YeCrypt");
        }
        let _ = std::process::Command::new("ie4uinit.exe")
            .arg("-show")
            .status();
    }
    get_windows_integration_status()
}

#[tauri::command]
pub async fn shred_target(
    history: State<'_, OperationHistory>,
    path: String,
    passes: u8,
) -> Result<u64> {
    let target_name = Path::new(&path)
        .file_name()
        .map(|n| n.to_string_lossy().to_string())
        .unwrap_or_else(|| path.clone());
    let wiped = tokio::task::spawn_blocking(move || shred_path(Path::new(&path), passes))
        .await
        .map_err(|e| YeCryptError::InvalidPath(e.to_string()))??;
    history.record(
        "Shredder",
        &target_name,
        None,
        &format!("{passes}-pass wipe · {wiped} file(s)"),
    );
    Ok(wiped)
}

#[tauri::command]
pub fn generate_secret(req: GenerateSecretRequest) -> Result<GeneratedSecret> {
    generate_secret_impl(&req)
}

#[tauri::command]
pub fn export_vault_backup(
    paths: State<'_, ActiveVaultPaths>,
    vault: State<'_, KeyVault>,
    signing: State<'_, SigningVault>,
    notes: State<'_, NotesVault>,
    auth: State<'_, AuthenticatorVault>,
    passwords: State<'_, PasswordVault>,
    envs: State<'_, EnvVault>,
    files: State<'_, crate::file_vault::FileVault>,
    dest_path: String,
    passphrase: String,
) -> Result<BackupExportResult> {
    let res = export_full_backup(
        &vault,
        &signing,
        &notes,
        &auth,
        &passwords,
        &envs,
        &files,
        &dest_path,
        &passphrase,
    )?;
    record_backup_timestamp(&paths.active_dir);
    Ok(res)
}

#[tauri::command]
pub fn import_vault_backup(
    vault: State<'_, KeyVault>,
    signing: State<'_, SigningVault>,
    notes: State<'_, NotesVault>,
    auth: State<'_, AuthenticatorVault>,
    passwords: State<'_, PasswordVault>,
    envs: State<'_, EnvVault>,
    files: State<'_, crate::file_vault::FileVault>,
    src_path: String,
    passphrase: String,
    merge: bool,
) -> Result<BackupImportResult> {
    import_full_backup(
        &vault,
        &signing,
        &notes,
        &auth,
        &passwords,
        &envs,
        &files,
        &src_path,
        &passphrase,
        merge,
    )
}

#[tauri::command]
pub fn list_otp_codes(auth: State<'_, AuthenticatorVault>) -> Result<Vec<OtpCodeView>> {
    auth.list_codes(None)
}

#[tauri::command]
pub fn add_otp_entry(
    auth: State<'_, AuthenticatorVault>,
    auto_sync: State<'_, AutoSyncManager>,
    req: AddOtpRequest,
) -> Result<OtpCodeView> {
    let res = auth.add_entry(req)?;
    auto_sync.notify_vault_changed();
    Ok(res)
}

#[tauri::command]
pub fn add_otp_uri(
    auth: State<'_, AuthenticatorVault>,
    auto_sync: State<'_, AutoSyncManager>,
    uri: String,
    category: Option<String>,
) -> Result<OtpCodeView> {
    let res = auth.add_from_uri(&uri, category)?;
    auto_sync.notify_vault_changed();
    Ok(res)
}

#[tauri::command]
pub fn import_otp_uri(
    auth: State<'_, AuthenticatorVault>,
    auto_sync: State<'_, AutoSyncManager>,
    uri: String,
    category: Option<String>,
) -> Result<OtpBatchImportResult> {
    let res = auth.import_uri_any(&uri, category)?;
    auto_sync.notify_vault_changed();
    Ok(res)
}

#[tauri::command]
pub fn import_otp_file(
    auth: State<'_, AuthenticatorVault>,
    auto_sync: State<'_, AutoSyncManager>,
    content: String,
    category: Option<String>,
) -> Result<OtpBatchImportResult> {
    let res = auth.import_file_content(&content, category)?;
    auto_sync.notify_vault_changed();
    Ok(res)
}

#[tauri::command]
pub fn increment_hotp(auth: State<'_, AuthenticatorVault>, id: String) -> Result<OtpCodeView> {
    auth.increment_hotp(&id)
}

#[tauri::command]
pub fn delete_otp_entry(
    auth: State<'_, AuthenticatorVault>,
    trash: State<'_, crate::trash::TrashStore>,
    auto_sync: State<'_, AutoSyncManager>,
    id: String,
) -> Result<()> {
    if let Some(rec) = auth.export_record(&id)? {
        trash.put("otp", rec)?;
    }
    auth.delete_entry(&id)?;
    auto_sync.notify_vault_changed();
    Ok(())
}

#[tauri::command]
pub fn clear_otp_entries(
    auth: State<'_, AuthenticatorVault>,
    auto_sync: State<'_, AutoSyncManager>,
) -> Result<usize> {
    let n = auth.clear_entries()?;
    auto_sync.notify_vault_changed();
    Ok(n)
}

#[tauri::command]
pub async fn stego_capacity(carrier_path: String) -> Result<StegoCapacityReport> {
    tokio::task::spawn_blocking(move || measure_stego_capacity(Path::new(&carrier_path)))
        .await
        .map_err(|e| YeCryptError::InvalidPath(e.to_string()))?
}

#[tauri::command]
pub async fn stego_embed(
    history: State<'_, OperationHistory>,
    carrier_path: String,
    payload_path: String,
    output_path: String,
) -> Result<StegoEmbedResult> {
    let target_name = Path::new(&payload_path)
        .file_name()
        .map(|n| n.to_string_lossy().to_string())
        .unwrap_or_else(|| payload_path.clone());
    let res = tokio::task::spawn_blocking(move || {
        embed_in_carrier(
            Path::new(&carrier_path),
            Path::new(&payload_path),
            Path::new(&output_path),
        )
    })
    .await
    .map_err(|e| YeCryptError::InvalidPath(e.to_string()))??;
    history.record(
        "Stego Embed",
        &target_name,
        Some(&res.output_path),
        &format!("{} · {} bytes hidden", res.carrier_kind, res.payload_size),
    );
    Ok(res)
}

#[tauri::command]
pub async fn stego_extract(
    history: State<'_, OperationHistory>,
    carrier_path: String,
    output_path: String,
) -> Result<StegoExtractResult> {
    let target_name = Path::new(&carrier_path)
        .file_name()
        .map(|n| n.to_string_lossy().to_string())
        .unwrap_or_else(|| carrier_path.clone());
    let res = tokio::task::spawn_blocking(move || {
        extract_from_carrier(Path::new(&carrier_path), Path::new(&output_path))
    })
    .await
    .map_err(|e| YeCryptError::InvalidPath(e.to_string()))??;
    history.record(
        "Stego Extract",
        &target_name,
        Some(&res.output_path),
        &format!("{} · {} bytes recovered", res.carrier_kind, res.payload_size),
    );
    Ok(res)
}

#[tauri::command]
pub async fn scan_metadata_paths(paths: Vec<String>) -> Result<Vec<String>> {
    tokio::task::spawn_blocking(move || collect_supported_metadata_files(&paths))
        .await
        .map_err(|e| YeCryptError::InvalidPath(e.to_string()))
}

#[tauri::command]
pub async fn inspect_metadata(path: String) -> Result<MetadataReport> {
    tokio::task::spawn_blocking(move || inspect_file_metadata(Path::new(&path)))
        .await
        .map_err(|e| YeCryptError::InvalidPath(e.to_string()))?
}

#[tauri::command]
pub async fn strip_metadata(
    history: State<'_, OperationHistory>,
    src_path: String,
    dest_path: String,
) -> Result<MetadataStripResult> {
    let target_name = Path::new(&src_path)
        .file_name()
        .map(|n| n.to_string_lossy().to_string())
        .unwrap_or_else(|| src_path.clone());
    let res = tokio::task::spawn_blocking(move || {
        strip_file_metadata(Path::new(&src_path), Path::new(&dest_path))
    })
    .await
    .map_err(|e| YeCryptError::InvalidPath(e.to_string()))??;
    history.record(
        "Strip Metadata",
        &target_name,
        Some(&res.output_path),
        &format!("{} · {} bytes removed", res.format, res.bytes_removed),
    );
    Ok(res)
}

#[tauri::command]
pub fn get_history_status(history: State<'_, OperationHistory>) -> Result<HistorySnapshot> {
    history.snapshot()
}

#[tauri::command]
pub fn set_history_enabled(
    history: State<'_, OperationHistory>,
    enabled: bool,
) -> Result<HistorySnapshot> {
    history.set_enabled(enabled)
}

#[tauri::command]
pub fn clear_history(history: State<'_, OperationHistory>) -> Result<HistorySnapshot> {
    history.clear()
}

#[tauri::command]
pub async fn verify_history_item(
    output_path: String,
    expected_sha3_256: String,
) -> Result<HistoryVerifyResult> {
    tokio::task::spawn_blocking(move || {
        verify_history_output(Path::new(&output_path), &expected_sha3_256)
    })
    .await
    .map_err(|e| YeCryptError::InvalidPath(e.to_string()))?
}

#[tauri::command]
pub fn get_portable_status(paths: State<'_, ActiveVaultPaths>) -> PortableStatus {
    get_portable_status_impl(&paths.app_data_dir, &paths.active_dir, &paths.mode)
}

#[tauri::command]
pub fn set_portable_vault_dir(
    paths: State<'_, ActiveVaultPaths>,
    custom_dir: Option<String>,
    migrate_existing: bool,
) -> Result<PortableStatus> {
    set_custom_vault_dir_impl(
        &paths.app_data_dir,
        &paths.active_dir,
        custom_dir,
        migrate_existing,
    )
}

#[tauri::command]
pub fn relaunch_app(app: AppHandle) {
    app.restart();
}

#[tauri::command]
pub fn get_watch_status(watcher: State<'_, WatchFolderState>) -> WatchStatus {
    watcher.status()
}

#[tauri::command]
pub fn start_watch_folder(
    watcher: State<'_, WatchFolderState>,
    req: StartWatchRequest,
) -> Result<WatchStatus> {
    watcher.start(req)
}

#[tauri::command]
pub fn suggest_smart_compression(
    path: String,
    preferred: Option<crate::crypto::types::CompressionAlgo>,
) -> (crate::crypto::types::CompressionAlgo, String) {
    crate::crypto::container::resolve_smart_compression(
        Path::new(&path),
        preferred.unwrap_or(crate::crypto::types::CompressionAlgo::Zstd),
    )
}

#[tauri::command]
pub fn stop_watch_folder(watcher: State<'_, WatchFolderState>) -> WatchStatus {
    watcher.stop()
}

#[tauri::command]
pub fn list_watch_rules(watcher: State<'_, WatchFolderState>) -> Vec<crate::watcher::WatchRuleStatus> {
    watcher.list_rules()
}

#[tauri::command]
pub fn start_watch_rule(
    watcher: State<'_, WatchFolderState>,
    id: Option<String>,
    req: StartWatchRequest,
) -> Result<Vec<crate::watcher::WatchRuleStatus>> {
    watcher.start_rule(id, req)
}

#[tauri::command]
pub fn stop_watch_rule(
    watcher: State<'_, WatchFolderState>,
    id: String,
) -> Vec<crate::watcher::WatchRuleStatus> {
    watcher.stop_rule(&id)
}

#[tauri::command]
pub fn remove_watch_rule(
    watcher: State<'_, WatchFolderState>,
    id: String,
) -> Vec<crate::watcher::WatchRuleStatus> {
    watcher.remove_rule(&id)
}

#[tauri::command]
pub fn get_security_audit(
    paths: State<'_, ActiveVaultPaths>,
    vault: State<'_, KeyVault>,
    signing: State<'_, SigningVault>,
    auth: State<'_, AuthenticatorVault>,
    lock: State<'_, MasterLockState>,
) -> Result<SecurityAuditReport> {
    run_security_audit(&paths.active_dir, &vault, &signing, &auth, &lock)
}

#[tauri::command]
pub async fn export_audit_report_cmd(
    paths: State<'_, ActiveVaultPaths>,
    vault: State<'_, KeyVault>,
    signing: State<'_, SigningVault>,
    auth: State<'_, AuthenticatorVault>,
    lock: State<'_, MasterLockState>,
    history: State<'_, OperationHistory>,
    output_path: String,
    format: String,
    signing_key_id: Option<String>,
    key_passphrase: Option<String>,
) -> Result<AuditExportResult> {
    let report = run_security_audit(&paths.active_dir, &vault, &signing, &auth, &lock)?;
    let hist_snapshot = history.snapshot()?;
    let signing_rec = match signing_key_id {
        Some(ref id) if !id.trim().is_empty() => Some(signing.get(id.trim())?),
        _ => None,
    };

    let out_clone = output_path.clone();
    let fmt_clone = format.clone();
    let res = tokio::task::spawn_blocking(move || {
        export_audit_report(
            &report,
            &hist_snapshot,
            &out_clone,
            &fmt_clone,
            signing_rec.as_ref(),
            key_passphrase.as_deref(),
        )
    })
    .await
    .map_err(|e| YeCryptError::PqcError(e.to_string()))??;

    let report_name = Path::new(&output_path)
        .file_name()
        .map(|n| n.to_string_lossy().to_string())
        .unwrap_or_else(|| output_path.clone());
    history.record(
        "Export Audit",
        &report_name,
        Some(&res.report_path),
        &format!(
            "{} · Score {}/100 · {}",
            res.format.to_uppercase(),
            res.score,
            if res.signed {
                "Signed (ML-DSA-87)"
            } else {
                "Unsigned"
            }
        ),
    );
    Ok(res)
}

#[tauri::command]
pub async fn create_folder_manifest_cmd(
    signing: State<'_, SigningVault>,
    history: State<'_, OperationHistory>,
    folder_path: String,
    manifest_path: String,
    key_id: String,
    key_passphrase: Option<String>,
) -> Result<ManifestCreateResult> {
    let rec = signing.get(&key_id)?;
    let folder_name = Path::new(&folder_path)
        .file_name()
        .map(|n| n.to_string_lossy().to_string())
        .unwrap_or_else(|| folder_path.clone());
    let res = tokio::task::spawn_blocking(move || {
        create_folder_manifest(
            &folder_path,
            &manifest_path,
            &rec,
            key_passphrase.as_deref(),
        )
    })
    .await
    .map_err(|e| YeCryptError::PqcError(e.to_string()))??;
    history.record(
        "Folder Snapshot",
        &folder_name,
        Some(&res.manifest_path),
        &format!("{} files · signed by {}", res.file_count, res.signer_label),
    );
    Ok(res)
}

#[tauri::command]
pub async fn verify_folder_manifest_cmd(
    folder_path: String,
    manifest_path: String,
) -> Result<ManifestVerifyReport> {
    tokio::task::spawn_blocking(move || verify_folder_manifest(&folder_path, &manifest_path))
        .await
        .map_err(|e| YeCryptError::PqcError(e.to_string()))?
}

#[tauri::command]
pub async fn encrypt_text_message(req: TextEncryptRequest) -> Result<String> {
    tokio::task::spawn_blocking(move || encrypt_text_impl(&req))
        .await
        .map_err(|e| YeCryptError::PqcError(e.to_string()))?
}

#[tauri::command]
pub fn inspect_text_message(armored: String) -> Result<TextInspectReport> {
    inspect_text_impl(&armored)
}

#[tauri::command]
pub async fn decrypt_text_message(
    vault: State<'_, KeyVault>,
    req: TextDecryptRequest,
) -> Result<TextDecryptResult> {
    let key_record = match &req.key_id {
        Some(id) if !id.is_empty() => Some(vault.get(id)?),
        _ => None,
    };
    tokio::task::spawn_blocking(move || decrypt_text_impl(&req, key_record.as_ref()))
        .await
        .map_err(|e| YeCryptError::PqcError(e.to_string()))?
}

pub struct EphemeralTracker(pub Mutex<Vec<PathBuf>>);

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct EphemeralOpenResult {
    pub restored_path: String,
    pub original_name: String,
    pub session_count: usize,
}

#[tauri::command]
pub fn check_password_strength(password: String) -> PasswordCheckReport {
    check_password_offline(&password)
}

#[tauri::command]
pub fn list_vault_profiles(paths: State<'_, ActiveVaultPaths>) -> Vec<VaultProfileInfo> {
    if paths.mode == "profile:decoy" {
        // The decoy session only sees itself, under the primary vault's name.
        return vec![VaultProfileInfo {
            id: "default".into(),
            name: "Primary Vault (Default)".into(),
            path: paths.app_data_dir.display().to_string(),
            is_active: true,
            is_decoy: false,
        }];
    }
    list_vault_profiles_impl(&paths.app_data_dir, &paths.active_dir)
}

#[tauri::command]
pub fn switch_vault_profile(
    paths: State<'_, ActiveVaultPaths>,
    profile_id: String,
) -> Result<PortableStatus> {
    create_or_switch_profile_impl(&paths.app_data_dir, &paths.active_dir, &profile_id)
}

#[tauri::command]
pub fn set_decoy_lock(
    paths: State<'_, ActiveVaultPaths>,
    lock: State<'_, MasterLockState>,
    decoy_passphrase: Option<String>,
) -> Result<LockConfigPublic> {
    if !lock.status()?.enabled {
        return Err(YeCryptError::InvalidKey(
            "Enable Master Lock first before setting a Decoy Passphrase.".into(),
        ));
    }
    match decoy_passphrase.as_deref().filter(|p| !p.is_empty()) {
        Some(pw) => {
            crate::passphrase_policy::check(pw, "Decoy passphrase")?;
            if lock.check_passphrase(pw).is_ok() {
                return Err(YeCryptError::InvalidKey(
                    "The decoy passphrase must be different from the Master Lock passphrase.".into(),
                ));
            }
            // With encryption at rest the decoy vault is encrypted too, so neither looks different.
            let encrypt = crate::at_rest::is_enabled(&paths.active_dir);
            // Build the decoy first: a failure must not leave a passphrase that opens nothing.
            crate::decoy_seed::rebuild(&paths.app_data_dir, pw, encrypt)?;
            lock.set_decoy_passphrase(Some(pw))
        }
        None => {
            let cfg = lock.set_decoy_passphrase(None)?;
            crate::decoy_seed::remove(&paths.app_data_dir);
            Ok(cfg)
        }
    }
}

#[tauri::command]
pub async fn ephemeral_open_yec(
    app: AppHandle,
    vault: State<'_, KeyVault>,
    tracker: State<'_, EphemeralTracker>,
    history: State<'_, OperationHistory>,
    mut req: DecryptRequest,
) -> Result<EphemeralOpenResult> {
    let key_record = match &req.key_id {
        Some(id) if !id.is_empty() => Some(vault.get(id)?),
        _ => None,
    };

    let mut rnd = [0u8; 6];
    {
        use rand::rngs::SysRng;
        use rand_core::{Rng as _, UnwrapErr};
        UnwrapErr(SysRng).fill_bytes(&mut rnd);
    }
    let sandbox_dir = std::env::temp_dir().join(format!("yecrypt_ephemeral_{}", hex::encode(rnd)));
    fs::create_dir_all(&sandbox_dir)?;
    req.output_dir = sandbox_dir.display().to_string();

    let res = tokio::task::spawn_blocking(move || {
        decrypt_from_binary(&req, key_record.as_ref(), |progress| {
            let _ = app.emit("crypto://progress", progress);
        })
    })
    .await
    .map_err(|e| YeCryptError::PqcError(e.to_string()))??;

    #[cfg(target_os = "windows")]
    {
        let _ = std::process::Command::new("cmd")
            .args(["/C", "start", "", &res.restored_path])
            .spawn();
    }

    let session_count = {
        let mut guard = tracker.0.lock().unwrap();
        guard.push(sandbox_dir);
        guard.len()
    };

    history.record(
        "Ephemeral View",
        &res.original_name,
        None,
        "Opened in temp sandbox (pending 3-pass wipe)",
    );

    Ok(EphemeralOpenResult {
        restored_path: res.restored_path,
        original_name: res.original_name,
        session_count,
    })
}

#[tauri::command]
pub async fn shred_ephemeral_sessions(tracker: State<'_, EphemeralTracker>) -> Result<u64> {
    let dirs = {
        let mut guard = tracker.0.lock().unwrap();
        std::mem::take(&mut *guard)
    };
    tokio::task::spawn_blocking(move || {
        let mut wiped = 0u64;
        for d in dirs {
            if d.exists() {
                wiped += shred_path(&d, 3).unwrap_or(0);
            }
        }
        Ok(wiped)
    })
    .await
    .map_err(|e| YeCryptError::InvalidPath(e.to_string()))?
}

#[tauri::command]
pub fn list_ephemeral_sessions(tracker: State<'_, EphemeralTracker>) -> Vec<String> {
    tracker
        .0
        .lock()
        .unwrap()
        .iter()
        .map(|p| p.display().to_string())
        .collect()
}

#[tauri::command]
pub fn save_base64_png(dest_path: String, data_url: String) -> Result<()> {
    use base64::{engine::general_purpose::STANDARD as B64, Engine as _};
    let b64 = data_url
        .split_once("base64,")
        .map(|(_, rest)| rest)
        .unwrap_or(&data_url);
    let bytes = B64
        .decode(b64.trim())
        .map_err(|e| YeCryptError::InvalidFormat(format!("Invalid PNG data: {e}")))?;
    fs::write(dest_path, bytes)?;
    Ok(())
}

#[tauri::command]
pub async fn scan_os_traces_cmd() -> Result<TraceScanReport> {
    tokio::task::spawn_blocking(scan_os_traces)
        .await
        .map_err(|e| YeCryptError::InvalidPath(e.to_string()))
}

#[tauri::command]
pub async fn clean_os_traces_cmd(
    history: State<'_, OperationHistory>,
    req: TraceCleanRequest,
) -> Result<TraceCleanResult> {
    let res = tokio::task::spawn_blocking(move || clean_os_traces(&req))
        .await
        .map_err(|e| YeCryptError::InvalidPath(e.to_string()))??;
    history.record(
        "OS Trace Clean",
        "Windows Traces",
        None,
        &format!(
            "{} files wiped · {} bytes freed ({} ms)",
            res.files_removed, res.bytes_freed, res.duration_ms
        ),
    );
    Ok(res)
}

#[tauri::command]
pub async fn scan_env_files_cmd(root_dir: String) -> Result<Vec<EnvScanItem>> {
    tokio::task::spawn_blocking(move || scan_env_files(&root_dir))
        .await
        .map_err(|e| YeCryptError::InvalidPath(e.to_string()))?
}

#[tauri::command]
pub async fn scan_hardcoded_secrets_cmd(root_dir: String) -> Result<Vec<HardcodedSecretFinding>> {
    tokio::task::spawn_blocking(move || scan_hardcoded_secrets(&root_dir))
        .await
        .map_err(|e| YeCryptError::InvalidPath(e.to_string()))?
}

#[tauri::command]
pub fn list_env_metadata(envs: State<'_, EnvVault>) -> Result<Vec<EnvEntryMetadata>> {
    envs.list_metadata()
}

#[tauri::command]
pub async fn save_env_entry(
    vault: State<'_, KeyVault>,
    envs: State<'_, EnvVault>,
    auto_sync: State<'_, AutoSyncManager>,
    key_id: String,
    entry_passphrase: String,
    entry_id: Option<String>,
    project_name: String,
    environment: String,
    source_path: String,
    content: String,
) -> Result<EnvEntryMetadata> {
    let key_record = vault.get(&key_id)?;
    let env_vault = (*envs).clone();
    let meta = tokio::task::spawn_blocking(move || {
        env_vault.save_entry(
            &key_record,
            &entry_passphrase,
            entry_id,
            &project_name,
            &environment,
            &source_path,
            &content,
        )
    })
    .await
    .map_err(|e| YeCryptError::PqcError(e.to_string()))??;
    auto_sync.notify_vault_changed();
    Ok(meta)
}

#[tauri::command]
pub async fn import_env_file_cmd(
    vault: State<'_, KeyVault>,
    envs: State<'_, EnvVault>,
    history: State<'_, OperationHistory>,
    auto_sync: State<'_, AutoSyncManager>,
    key_id: String,
    entry_passphrase: String,
    file_path: String,
    project_name: String,
    environment: String,
    shred_source: bool,
) -> Result<EnvEntryMetadata> {
    let key_record = vault.get(&key_id)?;
    let env_vault = (*envs).clone();
    let proj_clone = project_name.clone();
    let env_clone = environment.clone();
    let (meta, shredded) = tokio::task::spawn_blocking(move || {
        env_vault.import_file(
            &key_record,
            &entry_passphrase,
            &file_path,
            &project_name,
            &environment,
            shred_source,
        )
    })
    .await
    .map_err(|e| YeCryptError::PqcError(e.to_string()))??;
    history.record(
        "Import .env",
        &format!("{proj_clone} ({env_clone})"),
        None,
        if shredded {
            "Imported to Env Vault · original .env shredded"
        } else {
            "Imported to Env Vault"
        },
    );
    auto_sync.notify_vault_changed();
    Ok(meta)
}

#[tauri::command]
pub async fn decrypt_env_entry(
    vault: State<'_, KeyVault>,
    envs: State<'_, EnvVault>,
    access: State<'_, crate::access_log::AccessLog>,
    entry_id: String,
    key_id: String,
    key_passphrase: Option<String>,
    entry_passphrase: String,
    quiet: Option<bool>,
) -> Result<DecryptedEnvEntry> {
    let key_record = vault.get(&key_id)?;
    let env_vault = (*envs).clone();
    let entry = tokio::task::spawn_blocking(move || {
        env_vault.decrypt_entry(
            &entry_id,
            &key_record,
            key_passphrase.as_deref(),
            &entry_passphrase,
        )
    })
    .await
    .map_err(|e| YeCryptError::PqcError(e.to_string()))??;
    let label = if entry.environment.is_empty() {
        entry.project_name.clone()
    } else {
        format!("{} ({})", entry.project_name, entry.environment)
    };
    if !quiet.unwrap_or(false) {
        access.record("env", &entry.id, &label, "reveal");
    }
    Ok(entry)
}

#[tauri::command]
pub fn delete_env_entry(
    envs: State<'_, EnvVault>,
    trash: State<'_, crate::trash::TrashStore>,
    auto_sync: State<'_, AutoSyncManager>,
    entry_id: String,
) -> Result<()> {
    if let Some(rec) = envs.export_record(&entry_id)? {
        trash.put("env", rec)?;
    }
    envs.delete_entry(&entry_id)?;
    auto_sync.notify_vault_changed();
    Ok(())
}

#[tauri::command]
pub fn clear_env_vault(
    envs: State<'_, EnvVault>,
    auto_sync: State<'_, AutoSyncManager>,
) -> Result<usize> {
    let n = envs.clear_all()?;
    auto_sync.notify_vault_changed();
    Ok(n)
}

#[tauri::command]
pub fn list_hardware_keys(hw: State<'_, HardwareKeyVault>) -> Result<Vec<HardwareKeySummary>> {
    hw.list()
}

#[tauri::command]
pub async fn enroll_hardware_key(
    hw: State<'_, HardwareKeyVault>,
    history: State<'_, OperationHistory>,
    label: String,
) -> Result<HardwareKeySummary> {
    let label_clone = label.clone();
    let rec = tokio::task::spawn_blocking(move || enroll_hardware_key_native(&label_clone))
        .await
        .map_err(|e| YeCryptError::PqcError(e.to_string()))??;
    let summary = hw.add_record(rec)?;
    history.record(
        "Enroll Hardware Key",
        &summary.label,
        None,
        if summary.prf_supported {
            "FIDO2 / WebAuthn (hmac-secret PRF enabled)"
        } else {
            "FIDO2 / WebAuthn"
        },
    );
    Ok(summary)
}

#[tauri::command]
pub fn set_hardware_key_unlock(
    hw: State<'_, HardwareKeyVault>,
    key_id: String,
    enabled: bool,
) -> Result<()> {
    hw.set_unlock_master_lock(&key_id, enabled)
}

#[tauri::command]
pub fn delete_hardware_key(
    hw: State<'_, HardwareKeyVault>,
    paths: State<'_, ActiveVaultPaths>,
    key_id: String,
) -> Result<()> {
    // A removed key must stop opening the encrypted vault too.
    crate::at_rest::remove_fido_wrap(&paths.active_dir, &key_id)?;
    hw.delete(&key_id)
}

/// Lets a FIDO2 key open the vault that is encrypted at rest (hmac-secret). Needs two taps: the
/// first creates the wrap, the second proves the key returns the same secret again, so a broken
/// wrap is never left behind.
#[tauri::command]
pub async fn enable_hardware_key_vault_unlock(
    hw: State<'_, HardwareKeyVault>,
    paths: State<'_, ActiveVaultPaths>,
    lock: State<'_, MasterLockState>,
    key_id: String,
    passphrase: String,
) -> Result<crate::at_rest::AtRestStatus> {
    let dir = paths.active_dir.clone();
    if !crate::at_rest::is_enabled(&dir) || !crate::at_rest::is_unlocked(&dir) {
        return Err(YeCryptError::InvalidKey(
            "Turn on encryption at rest first, with the vault unlocked.".into(),
        ));
    }
    lock.check_passphrase(&passphrase)?;
    let rec = hw.get(&key_id)?;

    let rec1 = rec.clone();
    let first = tokio::task::spawn_blocking(move || verify_hardware_key_native(&[rec1], true))
        .await
        .map_err(|e| YeCryptError::PqcError(e.to_string()))??;
    let secret = first.1.ok_or_else(|| {
        YeCryptError::InvalidKey(
            "This key or Windows version did not return an hmac-secret, so it can't open the vault.".into(),
        )
    })?;
    let meta = crate::at_rest::FidoMeta {
        key_id: rec.id.clone(),
        label: rec.label.clone(),
        credential_id_b64: rec.credential_id_b64.clone(),
        rp_id: rec.rp_id.clone(),
        hmac_salt_b64: rec.hmac_salt_b64.clone(),
    };

    let rec2 = rec.clone();
    let again = tokio::task::spawn_blocking(move || verify_hardware_key_native(&[rec2], true))
        .await
        .map_err(|e| YeCryptError::PqcError(e.to_string()))??;
    match again.1 {
        Some(s2) if *s2 == *secret => {}
        _ => {
            return Err(YeCryptError::InvalidKey(
                "The key returned a different secret the second time, so it was not added.".into(),
            ))
        }
    }
    crate::at_rest::add_fido_wrap(&dir, meta, &*secret)?;
    let state = crate::at_rest::status_for(&dir, true);
    Ok(state)
}

#[tauri::command]
pub fn disable_hardware_key_vault_unlock(
    paths: State<'_, ActiveVaultPaths>,
    key_id: String,
) -> Result<crate::at_rest::AtRestStatus> {
    crate::at_rest::remove_fido_wrap(&paths.active_dir, &key_id)?;
    Ok(crate::at_rest::status_for(&paths.active_dir, true))
}

#[tauri::command]
pub async fn unlock_with_hardware_key(
    app: AppHandle,
    lock: State<'_, MasterLockState>,
) -> Result<VerifyLockResult> {
    let dir = app.state::<ActiveVaultPaths>().active_dir.clone();
    // Encrypted at rest and the key is not in memory (cold start, or wiped by the auto-lock): the
    // security key's hmac-secret opens the vault key.
    if crate::at_rest::is_enabled(&dir) && !crate::at_rest::is_unlocked(&dir) {
        if let Some(state) = app.try_state::<crate::at_rest::AtRestState>() {
            let candidates = crate::at_rest::fido_candidates(&dir);
            if candidates.is_empty() {
                return Err(YeCryptError::InvalidKey(
                    "No security key is set up to open the encrypted vault. Use your passphrase, then add one in Settings.".into(),
                ));
            }
            let checked =
                tokio::task::spawn_blocking(move || verify_hardware_key_native(&candidates, true))
                    .await
                    .map_err(|e| YeCryptError::PqcError(e.to_string()))?;
            let (matched, secret) = match checked {
                Ok(v) => v,
                Err(e) => {
                    crate::access_log::record_failed_unlock(&app, "Security key");
                    return Err(e);
                }
            };
            let secret = secret.ok_or_else(|| {
                YeCryptError::InvalidKey(
                    "The key did not return an hmac-secret. Use your passphrase instead.".into(),
                )
            })?;
            let kind = format!("{}{matched}", crate::at_rest::FIDO_PREFIX);
            finish_vault_unlock(&app, &dir, &kind, &*secret)?;
            let _ = &state;
            return lock.reset_failed_attempts();
        }
    }
    let Some(hw) = app.try_state::<HardwareKeyVault>() else {
        return Err(YeCryptError::InvalidKey("The vault is not loaded yet.".into()));
    };
    let candidates = hw.unlock_candidates()?;
    if candidates.is_empty() {
        return Err(YeCryptError::InvalidPath(
            "No hardware keys are enabled for Master Lock unlock.".into(),
        ));
    }
    let checked = tokio::task::spawn_blocking(move || verify_hardware_key_native(&candidates, false))
        .await
        .map_err(|e| YeCryptError::PqcError(e.to_string()))?;
    if let Err(e) = checked {
        crate::access_log::record_failed_unlock(&app, "Security key");
        return Err(e);
    }
    lock.reset_failed_attempts()
}

#[tauri::command]
pub fn get_context_lock(
    state: State<'_, crate::context_lock::ContextLockState>,
) -> crate::context_lock::ContextLockStatus {
    state.status()
}

#[tauri::command]
pub fn set_context_lock(
    state: State<'_, crate::context_lock::ContextLockState>,
    on_sleep: bool,
    on_session_lock: bool,
    on_network_loss: bool,
) -> Result<crate::context_lock::ContextLockStatus> {
    state.set(crate::context_lock::ContextLockConfig {
        on_sleep,
        on_session_lock,
        on_network_loss,
    })
}

#[tauri::command]
pub async fn biometric_availability() -> Result<crate::hello::HelloAvailability> {
    tokio::task::spawn_blocking(crate::hello::availability)
        .await
        .map_err(|e| YeCryptError::PqcError(e.to_string()))
}

/// Turns on Windows Hello unlock. Needs the real Master Lock passphrase and a Hello prompt, so
/// nobody can enrol their own biometrics on a session that is already open.
#[tauri::command]
pub async fn enable_biometric_unlock(
    window: tauri::WebviewWindow,
    paths: State<'_, ActiveVaultPaths>,
    lock: State<'_, MasterLockState>,
    passphrase: String,
) -> Result<LockConfigPublic> {
    lock.check_passphrase(&passphrase)?;
    let hwnd = window.hwnd().map(|h| h.0 as isize).unwrap_or(0);
    tokio::task::spawn_blocking(move || {
        crate::hello::verify(hwnd, "Confirm to enable Windows Hello unlock for YeCrypt")
    })
    .await
    .map_err(|e| YeCryptError::PqcError(e.to_string()))??;

    let mut token = [0u8; 32];
    rand_core::Rng::fill_bytes(&mut rand_core::UnwrapErr(rand::rngs::SysRng), &mut token);
    crate::hello::store_token(&token)?;
    // With encryption at rest the token also unlocks the vault key.
    if crate::at_rest::is_enabled(&paths.active_dir) {
        if let Err(e) = crate::at_rest::add_wrap(&paths.active_dir, "hello", &token) {
            crate::hello::delete_token();
            return Err(e);
        }
    }
    let hash = crate::hello::token_hash_b64(&token);
    match lock.set_biometric_hash(Some(hash)) {
        Ok(cfg) => Ok(cfg),
        Err(e) => {
            crate::hello::delete_token();
            let _ = crate::at_rest::remove_wrap(&paths.active_dir, "hello");
            Err(e)
        }
    }
}

#[tauri::command]
pub fn disable_biometric_unlock(
    paths: State<'_, ActiveVaultPaths>,
    lock: State<'_, MasterLockState>,
) -> Result<LockConfigPublic> {
    crate::hello::delete_token();
    if crate::at_rest::is_enabled(&paths.active_dir) {
        crate::at_rest::remove_wrap(&paths.active_dir, "hello")?;
    }
    lock.set_biometric_hash(None)
}

/// Unlock by Windows Hello. Wrong or cancelled prompts don't count as failed passphrase attempts.
#[tauri::command]
pub async fn unlock_with_biometric(
    app: AppHandle,
    window: tauri::WebviewWindow,
    paths: State<'_, ActiveVaultPaths>,
    lock: State<'_, MasterLockState>,
) -> Result<VerifyLockResult> {
    if !lock.status()?.has_biometric {
        return Err(YeCryptError::InvalidKey(
            "Windows Hello unlock is not enabled.".into(),
        ));
    }
    let hwnd = window.hwnd().map(|h| h.0 as isize).unwrap_or(0);
    let token = tokio::task::spawn_blocking(move || {
        crate::hello::verify(hwnd, "Unlock YeCrypt")?;
        crate::hello::read_token()
    })
    .await
    .map_err(|e| YeCryptError::PqcError(e.to_string()))?;
    let token = match token {
        Ok(t) => t,
        Err(e) => {
            crate::access_log::record_failed_unlock(&app, "Windows Hello");
            return Err(e);
        }
    };
    if !lock.biometric_matches(&crate::hello::token_hash_b64(&token)) {
        crate::access_log::record_failed_unlock(&app, "Windows Hello");
        return Err(YeCryptError::InvalidKey(
            "The saved Windows Hello credential no longer matches. Unlock with your passphrase and enable it again.".into(),
        ));
    }
    finish_vault_unlock(&app, &paths.active_dir, "hello", &token)?;
    lock.reset_failed_attempts()
}

#[tauri::command]
pub fn get_license_status(lic: State<'_, LicenseStore>) -> Result<LicenseStatus> {
    lic.status()
}

#[tauri::command]
pub async fn activate_license(
    app: AppHandle,
    lic: State<'_, LicenseStore>,
    history: State<'_, OperationHistory>,
    token: String,
    portal_url: Option<String>,
) -> Result<LicenseStatus> {
    let status = lic.activate(&token)?;
    let theme_url = portal_url
        .map(|s| s.trim().trim_end_matches('/').to_string())
        .filter(|s| !s.is_empty())
        .map(|base| {
            if base.ends_with(".zip") || base.ends_with(".json") {
                base
            } else if let Some(lid) = &status.license_id {
                format!("{base}/api/licenses/{lid}/theme.zip")
            } else {
                format!("{base}/api/theme.zip")
            }
        })
        .or_else(|| status.theme_bundle_url.clone())
        .or_else(|| {
            status.corporate_portal_url.as_ref().map(|base| {
                let b = base.trim_end_matches('/');
                if let Some(lid) = &status.license_id {
                    format!("{b}/api/licenses/{lid}/theme.zip")
                } else {
                    format!("{b}/api/theme.zip")
                }
            })
        });

    if let Some(url) = theme_url {
        let app_c = app.clone();
        let tok_c = token.clone();
        let _ = tokio::task::spawn_blocking(move || {
            crate::brand_bundle::download_and_install_theme_from_url(&app_c, &url, Some(&tok_c))
        })
        .await;
    }

    history.record(
        "Activate License",
        status.license_id.as_deref().unwrap_or("YeDawa License"),
        None,
        &format!(
            "{} · {} ({} seat(s))",
            status
                .tier
                .map(|t| t.to_string())
                .unwrap_or_else(|| "Licensed".into()),
            status.holder_name.as_deref().unwrap_or(""),
            status.seats
        ),
    );
    Ok(status)
}

#[tauri::command]
pub fn clear_license(app: AppHandle, lic: State<'_, LicenseStore>) -> Result<()> {
    let _ = crate::brand_bundle::clear_installed_theme_dir(&app);
    lic.clear()
}

#[tauri::command]
pub async fn create_hidden_disk_cmd(
    history: State<'_, OperationHistory>,
    container_path: String,
    size_mb: u64,
    outer_passphrase: String,
    hidden_passphrase: Option<String>,
    hidden_percent: u8,
    outer_label: Option<String>,
    hidden_label: Option<String>,
    cipher: Option<CipherSuite>,
) -> Result<HiddenDiskCreateResult> {
    let p_clone = container_path.clone();
    let res = tokio::task::spawn_blocking(move || {
        create_hidden_disk(
            Path::new(&p_clone),
            size_mb,
            &outer_passphrase,
            hidden_passphrase.as_deref().filter(|s| !s.is_empty()),
            hidden_percent,
            outer_label.as_deref(),
            hidden_label.as_deref(),
            cipher.unwrap_or(CipherSuite::XChaCha20Poly1305),
        )
    })
    .await
    .map_err(|e| YeCryptError::PqcError(e.to_string()))??;

    history.record(
        "Create Hidden Disk",
        &container_path,
        None,
        &format!(
            "{} MB{}",
            size_mb,
            if res.hidden_capacity_bytes.is_some() {
                " · Outer + Invisible Hidden Volume"
            } else {
                " · Outer Volume"
            }
        ),
    );
    Ok(res)
}

#[tauri::command]
pub async fn mount_hidden_disk(
    disks: State<'_, MountedDiskManager>,
    container_path: String,
    passphrase: String,
    protect_hidden_passphrase: Option<String>,
    drive_letter: Option<String>,
    auto_dismount_minutes: Option<u64>,
) -> Result<MountedDiskInfo> {
    let mgr = (*disks).clone();
    tokio::task::spawn_blocking(move || {
        mgr.mount(
            &container_path,
            &passphrase,
            protect_hidden_passphrase.as_deref().filter(|s| !s.is_empty()),
            drive_letter,
            auto_dismount_minutes,
        )
    })
    .await
    .map_err(|e| YeCryptError::PqcError(e.to_string()))?
}

#[tauri::command]
pub fn dismount_hidden_disk(disks: State<'_, MountedDiskManager>, mount_id: String) -> Result<()> {
    disks.dismount(&mount_id)
}

#[tauri::command]
pub fn dismount_all_hidden_disks(disks: State<'_, MountedDiskManager>) -> Result<usize> {
    disks.dismount_all()
}

#[tauri::command]
pub fn list_mounted_disks(disks: State<'_, MountedDiskManager>) -> Result<Vec<MountedDiskInfo>> {
    disks.list()
}

#[tauri::command]
pub fn disk_list_entries(
    disks: State<'_, MountedDiskManager>,
    mount_id: String,
    dir_path: String,
) -> Result<Vec<DiskEntryInfo>> {
    disks.list_entries(&mount_id, &dir_path)
}

#[tauri::command]
pub fn disk_create_dir(
    disks: State<'_, MountedDiskManager>,
    mount_id: String,
    dir_path: String,
) -> Result<()> {
    disks.create_dir(&mount_id, &dir_path)
}

#[tauri::command]
pub fn disk_import_file(
    disks: State<'_, MountedDiskManager>,
    mount_id: String,
    host_path: String,
    disk_dir: String,
) -> Result<DiskEntryInfo> {
    disks.import_file(&mount_id, &host_path, &disk_dir)
}

#[tauri::command]
pub fn disk_extract_file(
    disks: State<'_, MountedDiskManager>,
    mount_id: String,
    disk_path: String,
    host_dest: String,
) -> Result<()> {
    disks.extract_file(&mount_id, &disk_path, &host_dest)
}

#[tauri::command]
pub fn disk_delete_entry(
    disks: State<'_, MountedDiskManager>,
    mount_id: String,
    disk_path: String,
) -> Result<()> {
    disks.delete_entry(&mount_id, &disk_path)
}

#[tauri::command]
pub fn disk_rename_entry(
    disks: State<'_, MountedDiskManager>,
    mount_id: String,
    from_path: String,
    to_path: String,
) -> Result<()> {
    disks.rename_entry(&mount_id, &from_path, &to_path)
}

#[tauri::command]
pub async fn disk_import_folder(
    disks: State<'_, MountedDiskManager>,
    mount_id: String,
    host_dir: String,
    disk_dir: String,
) -> Result<usize> {
    let mgr = (*disks).clone();
    tokio::task::spawn_blocking(move || mgr.import_folder(&mount_id, &host_dir, &disk_dir))
        .await
        .map_err(|e| YeCryptError::PqcError(e.to_string()))?
}

#[tauri::command]
pub fn get_cloud_status(cloud: State<'_, CloudSyncStore>) -> Result<Vec<CloudProviderStatus>> {
    cloud.statuses()
}

#[tauri::command]
pub fn set_cloud_client_config(
    cloud: State<'_, CloudSyncStore>,
    provider: CloudProvider,
    client_id: String,
    client_secret: Option<String>,
) -> Result<Vec<CloudProviderStatus>> {
    cloud.set_client_config(provider, &client_id, client_secret.as_deref())?;
    cloud.statuses()
}

/// Saves the connection settings of an S3 / R2 / SFTP destination. Secrets left empty keep their
/// stored value, so the UI never needs to read them back.
#[tauri::command]
pub fn save_cloud_provider_settings(
    cloud: State<'_, CloudSyncStore>,
    provider: CloudProvider,
    client_id: String,
    client_secret: Option<String>,
    settings: std::collections::HashMap<String, String>,
) -> Result<Vec<CloudProviderStatus>> {
    if !provider.is_key_based() {
        return Err(YeCryptError::InvalidKey(format!(
            "{} signs in with OAuth; use its Client ID instead.",
            provider.label()
        )));
    }
    cloud.save_provider_settings(provider, &client_id, client_secret.as_deref(), settings)?;
    cloud.statuses()
}

#[tauri::command]
pub async fn connect_cloud_provider(
    cloud: State<'_, CloudSyncStore>,
    provider: CloudProvider,
) -> Result<Vec<CloudProviderStatus>> {
    let store = (*cloud).clone();
    tokio::task::spawn_blocking(move || connect_provider_oauth(&store, provider))
        .await
        .map_err(|e| YeCryptError::PqcError(e.to_string()))??;
    cloud.statuses()
}

#[tauri::command]
pub fn disconnect_cloud_provider(
    cloud: State<'_, CloudSyncStore>,
    provider: CloudProvider,
) -> Result<Vec<CloudProviderStatus>> {
    cloud.disconnect(provider)?;
    cloud.statuses()
}

#[tauri::command]
pub async fn list_cloud_files(
    cloud: State<'_, CloudSyncStore>,
    provider: CloudProvider,
) -> Result<Vec<CloudFileItem>> {
    let store = (*cloud).clone();
    tokio::task::spawn_blocking(move || list_remote_files(&store, provider))
        .await
        .map_err(|e| YeCryptError::PqcError(e.to_string()))?
}

#[tauri::command]
pub async fn sync_backup_to_cloud(
    paths: State<'_, ActiveVaultPaths>,
    cloud: State<'_, CloudSyncStore>,
    history: State<'_, OperationHistory>,
    vault: State<'_, KeyVault>,
    signing: State<'_, SigningVault>,
    notes: State<'_, NotesVault>,
    auth: State<'_, AuthenticatorVault>,
    passwords: State<'_, PasswordVault>,
    envs: State<'_, EnvVault>,
    files: State<'_, crate::file_vault::FileVault>,
    provider: CloudProvider,
    passphrase: String,
) -> Result<CloudFileItem> {
    let tmp = std::env::temp_dir().join(format!(
        "yecrypt_cloud_bk_{}.yec-backup",
        chrono::Utc::now().timestamp_millis()
    ));
    let tmp_str = tmp.display().to_string();
    export_full_backup(
        &vault,
        &signing,
        &notes,
        &auth,
        &passwords,
        &envs,
        &files,
        &tmp_str,
        &passphrase,
    )?;
    record_backup_timestamp(&paths.active_dir);

    let data = std::fs::read(&tmp);
    let _ = shred_path(&tmp, 1);
    let bytes = data?;

    let store = (*cloud).clone();
    let item = tokio::task::spawn_blocking(move || {
        upload_bytes_to_cloud(&store, provider, "yecrypt-vault-backup.yec-backup", bytes)
    })
    .await
    .map_err(|e| YeCryptError::PqcError(e.to_string()))??;

    if let Ok(payload) = crate::backup::build_payload(&vault, &signing, &notes, &auth, &passwords, &envs, &files) {
        crate::vault_diff::record_synced_state(&paths.active_dir, &payload);
    }
    history.record(
        "Cloud Backup Sync",
        &item.name,
        None,
        &format!("{} · {} bytes", provider.label(), item.size),
    );
    Ok(item)
}

#[tauri::command]
pub async fn restore_backup_from_cloud(
    cloud: State<'_, CloudSyncStore>,
    history: State<'_, OperationHistory>,
    vault: State<'_, KeyVault>,
    signing: State<'_, SigningVault>,
    notes: State<'_, NotesVault>,
    auth: State<'_, AuthenticatorVault>,
    passwords: State<'_, PasswordVault>,
    envs: State<'_, EnvVault>,
    files: State<'_, crate::file_vault::FileVault>,
    provider: CloudProvider,
    remote_id: String,
    passphrase: String,
    merge: bool,
) -> Result<BackupImportResult> {
    let store = (*cloud).clone();
    let rid = remote_id.clone();
    let bytes = tokio::task::spawn_blocking(move || download_bytes_from_cloud(&store, provider, &rid))
        .await
        .map_err(|e| YeCryptError::PqcError(e.to_string()))??;

    let tmp = std::env::temp_dir().join(format!(
        "yecrypt_cloud_restore_{}.yec-backup",
        chrono::Utc::now().timestamp_millis()
    ));
    std::fs::write(&tmp, &bytes)?;
    let tmp_str = tmp.display().to_string();
    let res = import_full_backup(
        &vault,
        &signing,
        &notes,
        &auth,
        &passwords,
        &envs,
        &files,
        &tmp_str,
        &passphrase,
        merge,
    );
    let _ = shred_path(&tmp, 1);
    let imported = res?;

    history.record(
        "Cloud Backup Restore",
        &remote_id,
        None,
        &format!(
            "{} · {} keys, {} pw, {} otp",
            provider.label(),
            imported.pqc_key_count,
            imported.password_count,
            imported.otp_count
        ),
    );
    Ok(imported)
}

#[tauri::command]
pub async fn upload_file_to_cloud(
    cloud: State<'_, CloudSyncStore>,
    history: State<'_, OperationHistory>,
    provider: CloudProvider,
    local_path: String,
) -> Result<CloudFileItem> {
    let p = PathBuf::from(&local_path);
    if !p.is_file() {
        return Err(YeCryptError::InvalidPath(format!("File not found: {local_path}")));
    }
    let name = p
        .file_name()
        .and_then(|n| n.to_str())
        .ok_or_else(|| YeCryptError::InvalidPath("Invalid filename".into()))?
        .to_string();
    let bytes = std::fs::read(&p)?;
    let store = (*cloud).clone();
    let item = tokio::task::spawn_blocking(move || upload_bytes_to_cloud(&store, provider, &name, bytes))
        .await
        .map_err(|e| YeCryptError::PqcError(e.to_string()))??;

    history.record(
        "Cloud Upload",
        &item.name,
        None,
        &format!("{} · {} bytes", provider.label(), item.size),
    );
    Ok(item)
}

#[tauri::command]
pub async fn download_file_from_cloud(
    cloud: State<'_, CloudSyncStore>,
    provider: CloudProvider,
    remote_id: String,
    dest_path: String,
) -> Result<()> {
    let store = (*cloud).clone();
    let bytes = tokio::task::spawn_blocking(move || {
        download_bytes_from_cloud(&store, provider, &remote_id)
    })
    .await
    .map_err(|e| YeCryptError::PqcError(e.to_string()))??;
    std::fs::write(&dest_path, &bytes)?;
    Ok(())
}

#[tauri::command]
pub async fn delete_cloud_file(
    cloud: State<'_, CloudSyncStore>,
    provider: CloudProvider,
    remote_id: String,
) -> Result<()> {
    let store = (*cloud).clone();
    tokio::task::spawn_blocking(move || delete_remote_file(&store, provider, &remote_id))
        .await
        .map_err(|e| YeCryptError::PqcError(e.to_string()))?
}

#[tauri::command]
pub fn get_auto_sync_status(auto_sync: State<'_, AutoSyncManager>) -> Result<AutoSyncStatus> {
    auto_sync.status()
}

#[tauri::command]
pub fn configure_auto_sync(
    cloud: State<'_, CloudSyncStore>,
    auto_sync: State<'_, AutoSyncManager>,
    enabled: bool,
    provider: CloudProvider,
    max_versions: usize,
    sync_watch_folder: bool,
    passphrase: Option<String>,
) -> Result<AutoSyncStatus> {
    cloud.set_auto_sync_config(AutoSyncConfig {
        enabled,
        provider,
        max_versions,
        sync_watch_folder,
    })?;
    if !enabled {
        auto_sync.clear_session();
    } else if passphrase.as_deref().map(|s| !s.is_empty()).unwrap_or(false) {
        auto_sync.arm_passphrase(passphrase);
        auto_sync.notify_vault_changed();
    }
    auto_sync.status()
}

#[tauri::command]
pub fn clear_auto_sync_session(auto_sync: State<'_, AutoSyncManager>) -> Result<()> {
    auto_sync.clear_session();
    Ok(())
}
