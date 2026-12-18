//! Guided repair for the Vault Integrity screen: take only the damaged vault files, bring their
//! contents back from a backup (merge mode, so nothing already in the vault is overwritten), and
//! keep a rollback so the repair can be undone.
//!
//! Flow: `preview` (read-only) → `apply` (snapshot, restore, re-check; undone automatically if a
//! repaired file still does not check out) → optionally `rollback` later.

use std::fs;
use std::path::Path;

use serde::{Deserialize, Serialize};
use serde_json::Value;
use tauri::State;

use crate::authenticator::AuthenticatorVault;
use crate::backup::{build_payload, decrypt_backup_bytes, VaultBackupPayload};
use crate::cloud_sync::AutoSyncManager;
use crate::crypto::signatures::SigningVault;
use crate::env_vault::EnvVault;
use crate::error::{Result, YeCryptError};
use crate::integrity::{check_vault, IntegrityReport};
use crate::notes::NotesVault;
use crate::passwords::PasswordVault;
use crate::vault::KeyVault;

const ROLLBACK_FILE: &str = "integrity_rollback.json";
const COPIES_DIR: &str = "integrity_rollback";
const PREVIEW_NAMES: usize = 8;

/// (vault file, field in the backup payload, label)
const CATEGORIES: &[(&str, &str, &str)] = &[
    ("vault_keys.json", "pqc_keys", "PQC keys"),
    ("signing_keys.json", "signing_keys", "Signing keys"),
    ("secure_notes.json", "secure_notes", "Secure notes"),
    ("passwords_vault.json", "password_entries", "Passwords"),
    ("env_vault.json", "env_entries", ".env entries"),
    ("authenticator_vault.json", "otp_entries", "2FA codes"),
];

pub struct Stores<'a> {
    pub vault: &'a KeyVault,
    pub signing: &'a SigningVault,
    pub notes: &'a NotesVault,
    pub auth: &'a AuthenticatorVault,
    pub passwords: &'a PasswordVault,
    pub envs: &'a EnvVault,
    pub files: &'a crate::file_vault::FileVault,
}

impl Stores<'_> {
    fn snapshot(&self) -> Result<VaultBackupPayload> {
        build_payload(self.vault, self.signing, self.notes, self.auth, self.passwords, self.envs, self.files)
    }

    /// Writes one category back. `merge` keeps what the vault already has and only adds.
    fn restore_one(&self, field: &str, p: &mut VaultBackupPayload, merge: bool) -> Result<()> {
        match field {
            "pqc_keys" => self.vault.restore(std::mem::take(&mut p.pqc_keys), merge).map(|_| ()),
            "signing_keys" => self.signing.restore(std::mem::take(&mut p.signing_keys), merge).map(|_| ()),
            "secure_notes" => self.notes.restore(std::mem::take(&mut p.secure_notes), merge).map(|_| ()),
            "otp_entries" => self.auth.restore(std::mem::take(&mut p.otp_entries), merge).map(|_| ()),
            "password_entries" => self.passwords.restore(std::mem::take(&mut p.password_entries), merge),
            "env_entries" => self.envs.restore(std::mem::take(&mut p.env_entries), merge),
            other => Err(YeCryptError::InvalidFormat(format!("Unknown category {other}"))),
        }
    }
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct RepairItem {
    pub file: String,
    pub category: String,
    /// What the integrity check found wrong with the file.
    pub damage: String,
    pub in_backup: usize,
    /// What the vault holds in memory for this category right now.
    pub in_vault: usize,
    /// Items the backup has that the vault does not.
    pub will_add: usize,
    pub names: Vec<String>,
    pub more: usize,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct RepairPreview {
    pub backup_exported_at: String,
    pub items: Vec<RepairItem>,
    /// True when no vault file is damaged: there is nothing to repair.
    pub nothing_to_repair: bool,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct RepairedCategory {
    pub file: String,
    pub category: String,
    pub added: usize,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct RepairOutcome {
    pub repaired: Vec<RepairedCategory>,
    pub report: IntegrityReport,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct RollbackInfo {
    pub created_at: String,
    pub backup_exported_at: String,
    pub categories: Vec<String>,
}

#[derive(Serialize, Deserialize)]
struct RollbackFile {
    created_at: String,
    backup_exported_at: String,
    fields: Vec<String>,
    /// The vault as it was before the repair, for the repaired categories only.
    before: VaultBackupPayload,
}

/// Files the integrity check calls corrupt that a backup can supply: (file, field, label, detail).
fn damaged(dir: &Path) -> Vec<(&'static str, &'static str, &'static str, String)> {
    let report = check_vault(dir);
    CATEGORIES
        .iter()
        .filter_map(|(file, field, label)| {
            report
                .files
                .iter()
                .find(|f| f.name == *file && f.status == "corrupt")
                .map(|f| (*file, *field, *label, f.detail.clone()))
        })
        .collect()
}

fn display_name(v: &Value) -> String {
    for key in ["label", "service", "title", "name", "project_name", "issuer", "account"] {
        if let Some(s) = v.get(key).and_then(Value::as_str) {
            if !s.is_empty() {
                return s.to_string();
            }
        }
    }
    // Most records keep their names inside the ciphertext, so say when the entry was saved.
    let when = ["updated_at", "created_at", "createdAt"]
        .iter()
        .find_map(|k| v.get(*k).and_then(Value::as_str))
        .map(|t| t.chars().take(10).collect::<String>());
    let short: String = v.get("id").and_then(Value::as_str).unwrap_or("").chars().take(8).collect();
    match when {
        Some(d) => format!("Entry from {d} ({short})"),
        None => format!("Entry {short}"),
    }
}

fn ids(v: &Value) -> Vec<String> {
    v.as_array()
        .map(|a| a.iter().filter_map(|x| x.get("id").and_then(Value::as_str).map(String::from)).collect())
        .unwrap_or_default()
}

pub fn preview(dir: &Path, backup: &VaultBackupPayload, current: &VaultBackupPayload) -> Result<RepairPreview> {
    let b = serde_json::to_value(backup).map_err(|e| YeCryptError::Serialization(e.to_string()))?;
    let c = serde_json::to_value(current).map_err(|e| YeCryptError::Serialization(e.to_string()))?;
    let mut items = Vec::new();
    for (file, field, label, detail) in damaged(dir) {
        let have = ids(&c[field]);
        let missing: Vec<&Value> = b[field]
            .as_array()
            .map(|a| {
                a.iter()
                    .filter(|x| x.get("id").and_then(Value::as_str).is_some_and(|id| !have.iter().any(|h| h == id)))
                    .collect()
            })
            .unwrap_or_default();
        let names: Vec<String> = missing.iter().take(PREVIEW_NAMES).map(|v| display_name(v)).collect();
        items.push(RepairItem {
            file: file.into(),
            category: label.into(),
            damage: detail,
            in_backup: ids(&b[field]).len(),
            in_vault: have.len(),
            will_add: missing.len(),
            more: missing.len().saturating_sub(names.len()),
            names,
        });
    }
    Ok(RepairPreview {
        backup_exported_at: backup.exported_at.clone(),
        nothing_to_repair: items.is_empty(),
        items,
    })
}

fn rollback_path(dir: &Path) -> std::path::PathBuf {
    dir.join(ROLLBACK_FILE)
}

/// Repairs every damaged category from `backup`. If a repaired file still fails its check, the
/// vault is put back as it was and an error is returned.
pub fn apply(dir: &Path, stores: &Stores, backup: VaultBackupPayload) -> Result<RepairOutcome> {
    let targets = damaged(dir);
    if targets.is_empty() {
        return Err(YeCryptError::InvalidKey("No damaged vault file was found; nothing to repair.".into()));
    }

    // 1. Snapshot the repaired categories (and keep the damaged bytes for forensics).
    let current = stores.snapshot()?;
    let mut before_val = serde_json::to_value(&current).map_err(|e| YeCryptError::Serialization(e.to_string()))?;
    for (_, field, _) in CATEGORIES {
        if !targets.iter().any(|t| t.1 == *field) {
            before_val[*field] = Value::Array(Vec::new());
        }
    }
    let before: VaultBackupPayload =
        serde_json::from_value(before_val).map_err(|e| YeCryptError::Serialization(e.to_string()))?;
    let stamp = chrono::Utc::now().format("%Y%m%d-%H%M%S").to_string();
    let copies = dir.join(COPIES_DIR);
    let _ = fs::create_dir_all(&copies);
    for (file, _, _, _) in &targets {
        let _ = fs::copy(dir.join(file), copies.join(format!("{file}.damaged-{stamp}")));
    }
    let rb = RollbackFile {
        created_at: chrono::Utc::now().to_rfc3339(),
        backup_exported_at: backup.exported_at.clone(),
        fields: targets.iter().map(|t| t.1.to_string()).collect(),
        before,
    };
    let json = serde_json::to_string(&rb).map_err(|e| YeCryptError::Serialization(e.to_string()))?;
    crate::at_rest::write(&rollback_path(dir), json)?;

    // 2. Restore only those categories, adding what is missing and never overwriting.
    let current_val = serde_json::to_value(&current).map_err(|e| YeCryptError::Serialization(e.to_string()))?;
    let mut payload = backup;
    let mut repaired = Vec::new();
    let mut failure: Option<YeCryptError> = None;
    for (file, field, label, _) in &targets {
        let backup_ids = serde_json::to_value(&payload).map(|v| ids(&v[*field])).unwrap_or_default();
        let have = ids(&current_val[*field]);
        let added = backup_ids.iter().filter(|id| !have.contains(id)).count();
        if let Err(e) = stores.restore_one(field, &mut payload, true) {
            failure = Some(e);
            break;
        }
        repaired.push(RepairedCategory { file: (*file).into(), category: (*label).into(), added });
    }

    // 3. Check the result; undo everything if it is not clean.
    let report = check_vault(dir);
    let still_bad: Vec<&str> = targets
        .iter()
        .filter(|(file, ..)| report.files.iter().any(|f| f.name == *file && f.status != "ok"))
        .map(|t| t.0)
        .collect();
    if failure.is_some() || !still_bad.is_empty() {
        let _ = rollback(dir, stores);
        return Err(failure.unwrap_or_else(|| {
            YeCryptError::InvalidKey(format!(
                "The repair did not leave {} healthy, so it was undone.",
                still_bad.join(", ")
            ))
        }));
    }
    Ok(RepairOutcome { repaired, report })
}

pub fn rollback_info(dir: &Path) -> Option<RollbackInfo> {
    let raw = crate::at_rest::read_to_string(&rollback_path(dir)).ok()?;
    let rb: RollbackFile = serde_json::from_str(&raw).ok()?;
    let categories = rb
        .fields
        .iter()
        .filter_map(|f| CATEGORIES.iter().find(|c| c.1 == f).map(|c| c.2.to_string()))
        .collect();
    Some(RollbackInfo { created_at: rb.created_at, backup_exported_at: rb.backup_exported_at, categories })
}

/// Puts the repaired categories back exactly as they were before the repair.
pub fn rollback(dir: &Path, stores: &Stores) -> Result<Vec<String>> {
    let raw = crate::at_rest::read_to_string(&rollback_path(dir))
        .map_err(|_| YeCryptError::InvalidKey("There is no repair to undo.".into()))?;
    let mut rb: RollbackFile =
        serde_json::from_str(&raw).map_err(|e| YeCryptError::Serialization(e.to_string()))?;
    let mut done = Vec::new();
    for field in rb.fields.clone() {
        stores.restore_one(&field, &mut rb.before, false)?;
        if let Some(c) = CATEGORIES.iter().find(|c| c.1 == field) {
            done.push(c.2.to_string());
        }
    }
    let _ = fs::remove_file(rollback_path(dir));
    Ok(done)
}

// ───────────────────────────── commands ─────────────────────────────

/// Where the backup to repair from lives: a file, or a file at a cloud destination.
async fn open_backup(
    cloud: &crate::cloud_sync::CloudSyncStore,
    src_path: String,
    provider: Option<crate::cloud_sync::CloudProvider>,
    remote_id: Option<String>,
    passphrase: String,
) -> Result<VaultBackupPayload> {
    let store = cloud.clone();
    tokio::task::spawn_blocking(move || {
        let raw = match (provider, remote_id) {
            (Some(p), Some(id)) => crate::cloud_sync::download_bytes_from_cloud(&store, p, &id)?,
            (Some(_), None) => {
                return Err(YeCryptError::InvalidPath("Choose a backup file at the cloud destination.".into()))
            }
            _ => fs::read(&src_path)?,
        };
        decrypt_backup_bytes(&raw, &passphrase)
    })
    .await
    .map_err(|e| YeCryptError::PqcError(e.to_string()))?
}

#[tauri::command]
pub async fn preview_integrity_repair(
    paths: State<'_, crate::ActiveVaultPaths>,
    vault: State<'_, KeyVault>,
    signing: State<'_, SigningVault>,
    notes: State<'_, NotesVault>,
    auth: State<'_, AuthenticatorVault>,
    passwords: State<'_, PasswordVault>,
    envs: State<'_, EnvVault>,
    files: State<'_, crate::file_vault::FileVault>,
    cloud: State<'_, crate::cloud_sync::CloudSyncStore>,
    src_path: String,
    provider: Option<crate::cloud_sync::CloudProvider>,
    remote_id: Option<String>,
    passphrase: String,
) -> Result<RepairPreview> {
    let backup = open_backup(&cloud, src_path, provider, remote_id, passphrase).await?;
    let stores = Stores { vault: &vault, signing: &signing, notes: &notes, auth: &auth, passwords: &passwords, envs: &envs, files: &files };
    let current = stores.snapshot()?;
    preview(&paths.active_dir, &backup, &current)
}

#[tauri::command]
pub async fn apply_integrity_repair(
    paths: State<'_, crate::ActiveVaultPaths>,
    vault: State<'_, KeyVault>,
    signing: State<'_, SigningVault>,
    notes: State<'_, NotesVault>,
    auth: State<'_, AuthenticatorVault>,
    passwords: State<'_, PasswordVault>,
    envs: State<'_, EnvVault>,
    files: State<'_, crate::file_vault::FileVault>,
    auto_sync: State<'_, AutoSyncManager>,
    cloud: State<'_, crate::cloud_sync::CloudSyncStore>,
    src_path: String,
    provider: Option<crate::cloud_sync::CloudProvider>,
    remote_id: Option<String>,
    passphrase: String,
) -> Result<RepairOutcome> {
    let backup = open_backup(&cloud, src_path, provider, remote_id, passphrase).await?;
    let stores = Stores { vault: &vault, signing: &signing, notes: &notes, auth: &auth, passwords: &passwords, envs: &envs, files: &files };
    let outcome = apply(&paths.active_dir, &stores, backup)?;
    auto_sync.notify_vault_changed();
    Ok(outcome)
}

#[tauri::command]
pub fn get_integrity_rollback(paths: State<'_, crate::ActiveVaultPaths>) -> Option<RollbackInfo> {
    rollback_info(&paths.active_dir)
}

#[tauri::command]
pub fn restore_integrity_rollback(
    paths: State<'_, crate::ActiveVaultPaths>,
    vault: State<'_, KeyVault>,
    signing: State<'_, SigningVault>,
    notes: State<'_, NotesVault>,
    auth: State<'_, AuthenticatorVault>,
    passwords: State<'_, PasswordVault>,
    envs: State<'_, EnvVault>,
    files: State<'_, crate::file_vault::FileVault>,
    auto_sync: State<'_, AutoSyncManager>,
) -> Result<Vec<String>> {
    let stores = Stores { vault: &vault, signing: &signing, notes: &notes, auth: &auth, passwords: &passwords, envs: &envs, files: &files };
    let done = rollback(&paths.active_dir, &stores)?;
    auto_sync.notify_vault_changed();
    Ok(done)
}

/// Forget the rollback point once the repair has been confirmed good.
#[tauri::command]
pub fn clear_integrity_rollback(paths: State<'_, crate::ActiveVaultPaths>) {
    let _ = fs::remove_file(rollback_path(&paths.active_dir));
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::crypto::pqc::generate_hybrid_keypair;

    struct Env {
        dir: std::path::PathBuf,
        vault: KeyVault,
        signing: SigningVault,
        notes: NotesVault,
        auth: AuthenticatorVault,
        passwords: PasswordVault,
        envs: EnvVault,
        files: crate::file_vault::FileVault,
    }

    impl Env {
        fn new(tag: &str) -> Self {
            let dir = std::env::temp_dir().join(format!("yec-repair-{tag}-{}", std::process::id()));
            let _ = fs::remove_dir_all(&dir);
            fs::create_dir_all(&dir).unwrap();
            Self {
                vault: KeyVault::load(dir.clone()).unwrap(),
                signing: SigningVault::load(dir.clone()).unwrap(),
                notes: NotesVault::load(dir.clone()).unwrap(),
                auth: AuthenticatorVault::load_or_init(dir.join("authenticator_vault.json")).unwrap(),
                passwords: PasswordVault::load(dir.clone()).unwrap(),
                envs: EnvVault::load(dir.clone()).unwrap(),
                files: crate::file_vault::FileVault::load(dir.clone()).unwrap(),
                dir,
            }
        }
        fn stores(&self) -> Stores<'_> {
            Stores {
                vault: &self.vault,
                signing: &self.signing,
                notes: &self.notes,
                auth: &self.auth,
                passwords: &self.passwords,
                envs: &self.envs,
                files: &self.files,
            }
        }
    }

    #[test]
    fn repairs_only_the_damaged_file_and_can_roll_back() {
        let e = Env::new("flow");
        let kp = generate_hybrid_keypair("K", None).unwrap();
        e.vault.add(kp.clone()).unwrap();
        for svc in ["GitHub", "Amazon", "Disqus"] {
            e.passwords.save_entry(&kp, "", None, svc, "u", "pw!", "", "", "").unwrap();
        }
        e.notes.save_note(&kp, "", None, "T", "Wifi", "secret").unwrap();
        let backup = e.stores().snapshot().unwrap();

        // The passwords file gets truncated on disk; the vault in memory started empty because of it.
        fs::write(e.dir.join("passwords_vault.json"), "[{\"id\":\"x\"").unwrap();
        let fresh = PasswordVault::load(e.dir.clone()).unwrap();
        assert_eq!(fresh.list_metadata().unwrap().len(), 0);
        let stores = Stores { passwords: &fresh, ..e.stores() };

        // Only the passwords file is damaged, and the preview names what comes back.
        let current = stores.snapshot().unwrap();
        let pre = preview(&e.dir, &backup, &current).unwrap();
        assert_eq!(pre.items.len(), 1);
        assert_eq!(pre.items[0].category, "Passwords");
        assert_eq!((pre.items[0].in_backup, pre.items[0].in_vault, pre.items[0].will_add), (3, 0, 3));
        assert_eq!(pre.items[0].names.len(), 3);
        assert!(pre.items[0].names[0].starts_with("Entry from "));

        let out = apply(&e.dir, &stores, backup).unwrap();
        assert_eq!(out.repaired.len(), 1);
        assert_eq!(out.repaired[0].added, 3);
        assert_eq!(fresh.list_metadata().unwrap().len(), 3);
        assert_eq!(check_vault(&e.dir).problems, 0, "file is healthy again");
        assert_eq!(e.notes.list_metadata().unwrap().len(), 1, "healthy categories were not touched");
        assert!(rollback_info(&e.dir).is_some());
        assert!(fs::read_dir(e.dir.join(COPIES_DIR)).unwrap().count() >= 1, "damaged bytes were kept");

        // Undo: back to the state before the repair.
        let undone = rollback(&e.dir, &stores).unwrap();
        assert_eq!(undone, vec!["Passwords".to_string()]);
        assert_eq!(fresh.list_metadata().unwrap().len(), 0);
        assert!(rollback_info(&e.dir).is_none());
        assert!(rollback(&e.dir, &stores).is_err(), "nothing left to undo");
        let _ = fs::remove_dir_all(&e.dir);
    }

    #[test]
    fn refuses_when_nothing_is_damaged() {
        let e = Env::new("clean");
        let backup = e.stores().snapshot().unwrap();
        let err = apply(&e.dir, &e.stores(), backup).unwrap_err();
        assert!(err.to_string().contains("nothing to repair"));
        assert!(rollback_info(&e.dir).is_none());
        let _ = fs::remove_dir_all(&e.dir);
    }
}
