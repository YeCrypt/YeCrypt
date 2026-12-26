//! Scheduled backups: every N hours the vault is exported (encrypted) to a folder and, optionally,
//! to a cloud destination. Each backup is opened again right after it is written, to prove it can
//! be restored, and old ones are pruned.
//!
//! The backup passphrase is kept in Windows Credential Manager, not in the vault folder, so a
//! copy of the folder doesn't carry the key to its own backups. The runner only works while the
//! vault is usable (unlocked, key in memory).

use std::collections::HashMap;
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::SystemTime;

use chrono::{DateTime, Duration, Utc};
use serde::{Deserialize, Serialize};
use sha3::{Digest, Sha3_256};
use tauri::{AppHandle, Manager, State};

use crate::authenticator::AuthenticatorVault;
use crate::backup::{decrypt_backup_bytes, export_full_backup, BackupExportResult};
use crate::cloud_sync::{
    download_bytes_from_cloud, upload_bytes_to_cloud, CloudProvider, CloudSyncStore,
};
use crate::crypto::signatures::SigningVault;
use crate::env_vault::EnvVault;
use crate::file_vault::FileVault;
use crate::error::{Result, YeCryptError};
use crate::history::OperationHistory;
use crate::notes::NotesVault;
use crate::passwords::PasswordVault;
use crate::vault::KeyVault;

const FILE: &str = "backup_schedule.json";
const CREDENTIAL_TARGET: &str = "YeCrypt/ScheduledBackup";
const NAME_PREFIX: &str = "yecrypt-backup-";
const NAME_SUFFIX: &str = ".yec-backup";
const LOCKED_PREFIX: &str = "yecrypt-locked-";
const LOCKED_SUFFIX: &str = ".yec-snapshot";
const SNAPSHOT_MAGIC: &[u8; 4] = b"YECS";
const CLOUD_NAME: &str = "yecrypt-vault-backup.yec-backup";
const CLOUD_LOCKED_NAME: &str = "yecrypt-vault-locked.yec-snapshot";
/// After a failed run, wait this long before trying again.
const RETRY_AFTER_FAILURE_MIN: i64 = 15;

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CloudReplicationStatus {
    pub provider: CloudProvider,
    pub ok: bool,
    pub blake3: Option<String>,
    pub diverged: bool,
    pub size: u64,
    pub uploaded_at: String,
    pub error: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct BackupSchedule {
    pub enabled: bool,
    pub interval_hours: u32,
    /// How many backup files to keep in the folder.
    pub keep: u32,
    pub folder: Option<String>,
    pub cloud_provider: Option<CloudProvider>,
    #[serde(default)]
    pub cloud_providers: Vec<CloudProvider>,
    #[serde(default)]
    pub last_cloud_blake3: Option<String>,
    #[serde(default)]
    pub last_cloud_name: Option<String>,
    #[serde(default)]
    pub cloud_replication: Vec<CloudReplicationStatus>,
    pub last_attempt_at: Option<String>,
    pub last_success_at: Option<String>,
    pub last_ok: Option<bool>,
    pub last_message: Option<String>,
    pub last_file: Option<String>,
    /// The monthly restore test: a real restore into a scratch vault.
    #[serde(default)]
    pub restore_test_at: Option<String>,
    #[serde(default)]
    pub restore_test_ok: Option<bool>,
    #[serde(default)]
    pub restore_test_message: Option<String>,
    /// "kind:id" -> hash of each stored record as of the last backup. Lets the next scheduled run
    /// see what changed, and skip itself when nothing did.
    #[serde(default, skip_serializing_if = "HashMap::is_empty")]
    pub backed_up: HashMap<String, String>,
}

/// How often the latest backup is restored for real.
const RESTORE_TEST_EVERY_DAYS: i64 = 30;

impl Default for BackupSchedule {
    fn default() -> Self {
        Self {
            enabled: false,
            interval_hours: 24,
            keep: 7,
            folder: None,
            cloud_provider: None,
            cloud_providers: Vec::new(),
            last_cloud_blake3: None,
            last_cloud_name: None,
            cloud_replication: Vec::new(),
            last_attempt_at: None,
            last_success_at: None,
            last_ok: None,
            last_message: None,
            last_file: None,
            restore_test_at: None,
            restore_test_ok: None,
            restore_test_message: None,
            backed_up: HashMap::new(),
        }
    }
}

fn parse(t: &Option<String>) -> Option<DateTime<Utc>> {
    t.as_deref()
        .and_then(|s| DateTime::parse_from_rfc3339(s).ok())
        .map(|d| d.with_timezone(&Utc))
}

impl BackupSchedule {
    /// Whether a backup should run now.
    pub fn is_due(&self, now: DateTime<Utc>) -> bool {
        if !self.enabled
            || (self.folder.is_none()
                && self.cloud_provider.is_none()
                && self.cloud_providers.is_empty())
        {
            return false;
        }
        if self.last_ok == Some(false) {
            if let Some(a) = parse(&self.last_attempt_at) {
                if now - a < Duration::minutes(RETRY_AFTER_FAILURE_MIN) {
                    return false;
                }
            }
        }
        match parse(&self.last_success_at) {
            None => true,
            Some(t) => now - t >= Duration::hours(i64::from(self.interval_hours.max(1))),
        }
    }

    /// Whether the monthly restore test should run now. A failed test is retried after a day.
    pub fn restore_test_due(&self, now: DateTime<Utc>) -> bool {
        if !self.enabled || self.folder.is_none() || self.last_success_at.is_none() {
            return false;
        }
        let wait = if self.restore_test_ok == Some(false) { Duration::days(1) } else { Duration::days(RESTORE_TEST_EVERY_DAYS) };
        match parse(&self.restore_test_at) {
            None => true,
            Some(t) => now - t >= wait,
        }
    }

    pub fn next_run_at(&self) -> Option<String> {
        if !self.enabled {
            return None;
        }
        parse(&self.last_success_at)
            .map(|t| (t + Duration::hours(i64::from(self.interval_hours.max(1)))).to_rfc3339())
    }
}

// ───────────────────────────── core (testable) ─────────────────────────────

pub struct Stores<'a> {
    pub vault: &'a KeyVault,
    pub signing: &'a SigningVault,
    pub notes: &'a NotesVault,
    pub auth: &'a AuthenticatorVault,
    pub passwords: &'a PasswordVault,
    pub envs: &'a EnvVault,
    pub files: &'a FileVault,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct BackupVerification {
    pub exported_at: String,
    pub items: usize,
}

fn total(r: &BackupExportResult) -> usize {
    r.pqc_key_count + r.signing_key_count + r.note_count + r.otp_count + r.password_count + r.env_count
}

/// Opens a backup like a restore would and, when given what was exported, checks every count.
pub fn verify_backup_bytes(
    raw: &[u8],
    passphrase: &str,
    expect: Option<&BackupExportResult>,
) -> Result<BackupVerification> {
    let p = decrypt_backup_bytes(raw, passphrase)?;
    if let Some(e) = expect {
        let same = p.pqc_keys.len() == e.pqc_key_count
            && p.signing_keys.len() == e.signing_key_count
            && p.secure_notes.len() == e.note_count
            && p.otp_entries.len() == e.otp_count
            && p.password_entries.len() == e.password_count
            && p.env_entries.len() == e.env_count
            && p.file_entries.len() == e.file_count;
        if !same {
            return Err(YeCryptError::InvalidFormat(
                "The backup opened but its contents don't match what was exported".into(),
            ));
        }
    }
    let items = p.pqc_keys.len()
        + p.signing_keys.len()
        + p.secure_notes.len()
        + p.otp_entries.len()
        + p.password_entries.len()
        + p.env_entries.len()
        + p.file_entries.len();
    Ok(BackupVerification { exported_at: p.exported_at, items })
}

// ───────────────────────────── change tracking ─────────────────────────────

/// What changed in the vault since the last backup.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Changes {
    pub added: usize,
    pub changed: usize,
    pub removed: usize,
}

impl Changes {
    pub fn none(&self) -> bool {
        self.added + self.changed + self.removed == 0
    }

    pub fn describe(&self) -> String {
        format!("{} added, {} changed, {} removed since the last backup", self.added, self.changed, self.removed)
    }
}

fn hash_of<T: Serialize>(record: &T) -> String {
    let bytes = serde_json::to_vec(record).unwrap_or_default();
    Sha3_256::digest(&bytes).iter().map(|b| format!("{b:02x}")).collect()
}

/// A hash per stored record ("kind:id"). The records are already encrypted, so the hashes reveal
/// nothing about their contents.
pub fn fingerprint(stores: &Stores) -> Result<HashMap<String, String>> {
    let p = crate::backup::build_payload(
        stores.vault, stores.signing, stores.notes, stores.auth, stores.passwords, stores.envs, stores.files,
    )?;
    let mut out = HashMap::new();
    macro_rules! add {
        ($kind:literal, $items:expr, $id:expr) => {
            for r in $items {
                out.insert(format!("{}:{}", $kind, $id(r)), hash_of(r));
            }
        };
    }
    add!("pqc", &p.pqc_keys, |r: &crate::crypto::pqc::StoredKeyRecord| r.id.clone());
    add!("sign", &p.signing_keys, |r: &crate::crypto::signatures::StoredSigningKeyRecord| r.id.clone());
    add!("note", &p.secure_notes, |r: &crate::notes::EncryptedNoteRecord| r.id.clone());
    add!("otp", &p.otp_entries, |r: &crate::authenticator::OtpEntry| r.id.clone());
    add!("pw", &p.password_entries, |r: &crate::passwords::EncryptedPasswordRecord| r.id.clone());
    add!("env", &p.env_entries, |r: &crate::env_vault::EncryptedEnvRecord| r.id.clone());
    add!("file", &p.file_entries, |r: &crate::file_vault::EncryptedFileRecord| r.id.clone());
    Ok(out)
}

pub fn diff_fingerprints(old: &HashMap<String, String>, new: &HashMap<String, String>) -> Changes {
    let mut c = Changes::default();
    for (k, h) in new {
        match old.get(k) {
            None => c.added += 1,
            Some(o) if o != h => c.changed += 1,
            _ => {}
        }
    }
    c.removed = old.keys().filter(|k| !new.contains_key(*k)).count();
    c
}

// ───────────────────────────── restore test ─────────────────────────────

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct RestoreTestReport {
    /// Items restored into the scratch vault.
    pub items: usize,
    /// PQC keys without a passphrase that did a real encapsulate/decapsulate round trip.
    pub keys_checked: usize,
    /// Keys with a passphrase: restored, but not exercised (it is not known here).
    pub keys_skipped: usize,
    /// Items in the live vault that this backup does not have yet.
    pub newer_in_vault: usize,
}

struct ScratchDir(PathBuf);
impl Drop for ScratchDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

/// Restores `raw` into brand-new, empty stores in a scratch folder and checks the result, the way
/// a disaster recovery would, then removes the folder. Only encrypted records are ever written.
pub fn restore_test(raw: &[u8], passphrase: &str, live: Option<&Stores>) -> Result<RestoreTestReport> {
    use crate::crypto::pqc::{hybrid_decapsulate, hybrid_encapsulate};
    use std::collections::HashSet;

    let payload = decrypt_backup_bytes(raw, passphrase)?;
    let want = (
        payload.pqc_keys.len(),
        payload.signing_keys.len(),
        payload.secure_notes.len(),
        payload.otp_entries.len(),
        payload.password_entries.len(),
        payload.env_entries.len(),
    );

    let live_ids: Option<[HashSet<String>; 5]> = match live {
        Some(l) => {
            let p = crate::backup::build_payload(l.vault, l.signing, l.notes, l.auth, l.passwords, l.envs, l.files)?;
            Some([
                p.pqc_keys.iter().map(|r| r.id.clone()).collect(),
                p.secure_notes.iter().map(|r| r.id.clone()).collect(),
                p.otp_entries.iter().map(|r| r.id.clone()).collect(),
                p.password_entries.iter().map(|r| r.id.clone()).collect(),
                p.env_entries.iter().map(|r| r.id.clone()).collect(),
            ])
        }
        None => None,
    };
    let backup_ids: [HashSet<String>; 5] = [
        payload.pqc_keys.iter().map(|r| r.id.clone()).collect(),
        payload.secure_notes.iter().map(|r| r.id.clone()).collect(),
        payload.otp_entries.iter().map(|r| r.id.clone()).collect(),
        payload.password_entries.iter().map(|r| r.id.clone()).collect(),
        payload.env_entries.iter().map(|r| r.id.clone()).collect(),
    ];
    let newer_in_vault = live_ids
        .map(|l| l.iter().zip(&backup_ids).map(|(a, b)| a.difference(b).count()).sum())
        .unwrap_or(0);

    let dir = ScratchDir(std::env::temp_dir().join(format!("yec-restore-test-{}", Utc::now().timestamp_millis())));
    fs::create_dir_all(&dir.0)?;
    let vault = KeyVault::load(dir.0.clone())?;
    let signing = SigningVault::load(dir.0.clone())?;
    let notes = NotesVault::load(dir.0.clone())?;
    let auth = AuthenticatorVault::load_or_init(dir.0.join("authenticator_vault.json"))?;
    let passwords = PasswordVault::load(dir.0.clone())?;
    let envs = EnvVault::load(dir.0.clone())?;
    let files = FileVault::load(dir.0.clone())?;

    vault.restore(payload.pqc_keys, false)?;
    signing.restore(payload.signing_keys, false)?;
    notes.restore(payload.secure_notes, false)?;
    auth.restore(payload.otp_entries, false)?;
    passwords.restore(payload.password_entries, false)?;
    let want_files = payload.file_entries.len();
    envs.restore(payload.env_entries, false)?;
    files.restore(payload.file_entries, false)?;

    let got = (
        vault.snapshot()?.len(),
        signing.snapshot()?.len(),
        notes.snapshot()?.len(),
        auth.snapshot()?.len(),
        passwords.snapshot()?.len(),
        envs.snapshot()?.len(),
    );
    if got != want || files.snapshot()?.len() != want_files {
        return Err(YeCryptError::InvalidFormat(format!(
            "The restored vault does not match the backup (expected {want:?} items, got {got:?})."
        )));
    }

    // The files written by the restore must load back, like a fresh start would.
    let again = (
        KeyVault::load(dir.0.clone())?.snapshot()?.len(),
        PasswordVault::load(dir.0.clone())?.snapshot()?.len(),
        NotesVault::load(dir.0.clone())?.snapshot()?.len(),
        EnvVault::load(dir.0.clone())?.snapshot()?.len(),
    );
    if again != (want.0, want.4, want.2, want.5) || FileVault::load(dir.0.clone())?.snapshot()?.len() != want_files {
        return Err(YeCryptError::InvalidFormat("The restored vault did not reload from disk.".into()));
    }

    let (mut checked, mut skipped) = (0usize, 0usize);
    for rec in vault.snapshot()? {
        if rec.has_passphrase {
            skipped += 1;
            continue;
        }
        let enc = hybrid_encapsulate(&rec.public_key_b64)?;
        let (ml, x) = hybrid_decapsulate(&rec, None, &enc.ml_kem_ct, &enc.ephemeral_x25519_pk)
            .map_err(|e| YeCryptError::InvalidKey(format!("A restored key could not decapsulate: {e}")))?;
        if *ml != *enc.ml_kem_ss || *x != *enc.x25519_ss {
            return Err(YeCryptError::InvalidKey("A restored key produced the wrong shared secret.".into()));
        }
        checked += 1;
    }

    Ok(RestoreTestReport {
        items: got.0 + got.1 + got.2 + got.3 + got.4 + got.5 + want_files,
        keys_checked: checked,
        keys_skipped: skipped,
        newer_in_vault,
    })
}

fn is_ours(name: &str) -> bool {
    (name.starts_with(NAME_PREFIX) && name.ends_with(NAME_SUFFIX))
        || (name.starts_with(LOCKED_PREFIX) && name.ends_with(LOCKED_SUFFIX))
}

fn is_locked_snapshot(name: &str) -> bool {
    name.starts_with(LOCKED_PREFIX) && name.ends_with(LOCKED_SUFFIX)
}

fn prune_locked_backups(folder: &Path, keep: u32) -> Result<usize> {
    let mut names: Vec<String> = fs::read_dir(folder)?
        .filter_map(|e| e.ok())
        .map(|e| e.file_name().to_string_lossy().into_owned())
        .filter(|n| is_locked_snapshot(n))
        .collect();
    names.sort();
    let excess = names.len().saturating_sub(keep.max(1) as usize);
    for n in &names[..excess] {
        fs::remove_file(folder.join(n))?;
    }
    Ok(excess)
}

fn locked_dir_fingerprint(dir: &Path) -> Result<(String, usize)> {
    let mut hasher = Sha3_256::new();
    let mut entries: Vec<PathBuf> = walkdir::WalkDir::new(dir)
        .follow_links(false)
        .into_iter()
        .filter_map(|e| e.ok())
        .filter(|e| e.file_type().is_file())
        .map(|e| e.into_path())
        .filter(|p| {
            let s = p.to_string_lossy();
            !s.ends_with(".tmp") && !s.contains("threat-feeds")
        })
        .collect();
    entries.sort();
    let count = entries.len();
    for p in entries {
        if let Ok(rel) = p.strip_prefix(dir) {
            hasher.update(rel.to_string_lossy().as_bytes());
        }
        if let Ok(bytes) = fs::read(&p) {
            hasher.update((bytes.len() as u64).to_le_bytes());
            hasher.update(&bytes);
        }
    }
    Ok((hex::encode(hasher.finalize()), count))
}

fn encrypt_snapshot_tar(tar_bytes: &[u8], passphrase: &str) -> Result<Vec<u8>> {
    use chacha20poly1305::{
        aead::{Aead, KeyInit, Payload},
        XChaCha20Poly1305, XNonce,
    };
    use rand::rngs::SysRng;
    use rand_core::{Rng as _, UnwrapErr};

    let mut salt = [0u8; 32];
    let mut nonce_bytes = [0u8; 24];
    let mut rng = UnwrapErr(SysRng);
    rng.fill_bytes(&mut salt);
    rng.fill_bytes(&mut nonce_bytes);

    let key = crate::crypto::kdf::derive_argon2id(passphrase, &salt, 65536, 3, 1)?;
    let cipher = XChaCha20Poly1305::new((&*key).into());
    let nonce = XNonce::try_from(&nonce_bytes[..])
        .map_err(|_| YeCryptError::InvalidFormat("Invalid nonce".into()))?;
    let mut aad = Vec::with_capacity(6 + 32);
    aad.extend_from_slice(SNAPSHOT_MAGIC);
    aad.extend_from_slice(&1u16.to_le_bytes());
    aad.extend_from_slice(&salt);
    let ct = cipher
        .encrypt(&nonce, Payload { msg: tar_bytes, aad: &aad })
        .map_err(|_| YeCryptError::InvalidKey("Failed to encrypt locked vault snapshot".into()))?;

    let mut out = Vec::with_capacity(4 + 2 + 32 + 24 + ct.len());
    out.extend_from_slice(SNAPSHOT_MAGIC);
    out.extend_from_slice(&1u16.to_le_bytes());
    out.extend_from_slice(&salt);
    out.extend_from_slice(&nonce_bytes);
    out.extend_from_slice(&ct);
    Ok(out)
}

fn decrypt_snapshot_tar(raw: &[u8], passphrase: &str) -> Result<Vec<u8>> {
    use chacha20poly1305::{
        aead::{Aead, KeyInit, Payload},
        XChaCha20Poly1305, XNonce,
    };

    let header_len = 4 + 2 + 32 + 24;
    if raw.len() < header_len + 16 || &raw[..4] != SNAPSHOT_MAGIC {
        return Err(YeCryptError::InvalidFormat("Invalid .yec-snapshot file".into()));
    }
    let mut salt = [0u8; 32];
    salt.copy_from_slice(&raw[6..38]);
    let nonce_bytes = &raw[38..62];
    let ct = &raw[62..];
    let key = crate::crypto::kdf::derive_argon2id(passphrase, &salt, 65536, 3, 1)?;
    let cipher = XChaCha20Poly1305::new((&*key).into());
    let nonce = XNonce::try_from(nonce_bytes)
        .map_err(|_| YeCryptError::InvalidFormat("Invalid nonce".into()))?;
    let pt = cipher
        .decrypt(&nonce, Payload { msg: ct, aad: &raw[..38] })
        .map_err(|_| YeCryptError::InvalidKey("Could not verify locked vault snapshot".into()))?;
    Ok(pt)
}

fn verify_snapshot_bytes(raw: &[u8], passphrase: &str) -> Result<usize> {
    let pt = decrypt_snapshot_tar(raw, passphrase)?;
    let mut ar = tar::Archive::new(pt.as_slice());
    let count = ar.entries().map_err(YeCryptError::from)?.count();
    Ok(count)
}

fn restore_snapshot_bytes(raw: &[u8], passphrase: &str, dest_dir: &Path, merge: bool) -> Result<usize> {
    use std::io::Read as _;
    let pt = decrypt_snapshot_tar(raw, passphrase)?;
    let mut ar = tar::Archive::new(pt.as_slice());
    let mut restored = 0usize;
    for entry in ar.entries().map_err(YeCryptError::from)? {
        let mut entry = entry.map_err(YeCryptError::from)?;
        let rel = entry.path().map_err(YeCryptError::from)?.into_owned();
        if rel.is_absolute()
            || rel.components().any(|c| matches!(c, std::path::Component::ParentDir))
        {
            continue;
        }
        let rel_str = rel.to_string_lossy();
        if rel_str == FILE || rel_str.ends_with(".tmp") || rel_str.contains("threat-feeds") {
            continue;
        }
        if !entry.header().entry_type().is_file() {
            continue;
        }
        let out_path = dest_dir.join(&rel);
        if merge && out_path.exists() {
            continue;
        }
        if let Some(parent) = out_path.parent() {
            fs::create_dir_all(parent)?;
        }
        let mut buf = Vec::new();
        entry.read_to_end(&mut buf)?;
        fs::write(&out_path, &buf)?;
        restored += 1;
    }
    Ok(restored)
}

fn run_locked_snapshot(
    dir: &Path,
    folder: Option<&Path>,
    keep: u32,
    passphrase: &str,
    now: DateTime<Utc>,
) -> Result<(Option<PathBuf>, Vec<u8>, usize, usize)> {
    let mut entries: Vec<PathBuf> = walkdir::WalkDir::new(dir)
        .follow_links(false)
        .into_iter()
        .filter_map(|e| e.ok())
        .filter(|e| e.file_type().is_file())
        .map(|e| e.into_path())
        .filter(|p| {
            let s = p.to_string_lossy();
            !s.ends_with(".tmp") && !s.contains("threat-feeds")
        })
        .collect();
    entries.sort();
    if entries.is_empty() {
        return Err(YeCryptError::InvalidKey("The vault directory is empty.".into()));
    }

    let mut builder = tar::Builder::new(Vec::new());
    for p in &entries {
        if let Ok(rel) = p.strip_prefix(dir) {
            let _ = builder.append_path_with_name(p, rel);
        }
    }
    let tar_bytes = builder.into_inner()?;
    let enc_bytes = encrypt_snapshot_tar(&tar_bytes, passphrase)?;
    let file_count = verify_snapshot_bytes(&enc_bytes, passphrase)?;

    let (dest, pruned) = match folder {
        Some(f) => {
            fs::create_dir_all(f)?;
            let name = format!("{LOCKED_PREFIX}{}{LOCKED_SUFFIX}", now.format("%Y%m%d-%H%M%S"));
            let path = f.join(name);
            fs::write(&path, &enc_bytes)?;
            let pruned = prune_locked_backups(f, keep)?;
            (Some(path), pruned)
        }
        None => (None, 0),
    };
    Ok((dest, enc_bytes, file_count, pruned))
}

/// Deletes the oldest backups of ours beyond `keep`. Files with other names are never touched.
pub fn prune_backups(folder: &Path, keep: u32) -> Result<usize> {
    let mut names: Vec<String> = fs::read_dir(folder)?
        .filter_map(|e| e.ok())
        .map(|e| e.file_name().to_string_lossy().into_owned())
        .filter(|n| is_ours(n))
        .collect();
    // The timestamp in the name sorts chronologically.
    names.sort();
    let excess = names.len().saturating_sub(keep.max(1) as usize);
    for n in &names[..excess] {
        fs::remove_file(folder.join(n))?;
    }
    Ok(excess)
}

pub struct RunOutput {
    pub file: Option<PathBuf>,
    pub bytes: Vec<u8>,
    pub exported: BackupExportResult,
    pub pruned: usize,
}

/// Exports, re-opens to verify, and prunes. When there is no folder the backup only exists in
/// memory (for a cloud-only schedule) and the temporary file is shredded.
pub fn run_core(
    stores: &Stores,
    folder: Option<&Path>,
    keep: u32,
    passphrase: &str,
    now: DateTime<Utc>,
) -> Result<RunOutput> {
    let name = format!("{NAME_PREFIX}{}{NAME_SUFFIX}", now.format("%Y%m%d-%H%M%S"));
    let (dest, temp) = match folder {
        Some(f) => {
            fs::create_dir_all(f)?;
            (f.join(&name), false)
        }
        None => (std::env::temp_dir().join(format!("yecrypt_sched_{}", now.timestamp_millis())), true),
    };
    let dest_str = dest.display().to_string();

    let exported = export_full_backup(
        stores.vault, stores.signing, stores.notes, stores.auth, stores.passwords, stores.envs, stores.files,
        &dest_str, passphrase,
    )?;
    let read = fs::read(&dest);
    let outcome = read
        .map_err(YeCryptError::from)
        .and_then(|bytes| verify_backup_bytes(&bytes, passphrase, Some(&exported)).map(|_| bytes));
    if temp {
        let _ = crate::crypto::shredder::shred_path(&dest, 1);
    }
    // An empty vault (wiped, or a fresh profile) must never push the good backups out of the
    // folder: after `keep` empty runs the last real one would be pruned.
    let outcome = outcome.and_then(|b| {
        if total(&exported) == 0 {
            Err(YeCryptError::InvalidKey(
                "The vault is empty, so no backup was made and the older backups were kept.".into(),
            ))
        } else {
            Ok(b)
        }
    });
    let bytes = match outcome {
        Ok(b) => b,
        Err(e) => {
            if !temp {
                // Never leave a backup that doesn't open looking like a good one.
                let _ = fs::remove_file(&dest);
            }
            return Err(e);
        }
    };
    let pruned = match folder {
        Some(f) => prune_backups(f, keep)?,
        None => 0,
    };
    Ok(RunOutput { file: (!temp).then_some(dest), bytes, exported, pruned })
}

// ───────────────────────────── state & runner ─────────────────────────────

#[derive(Clone)]
pub struct BackupScheduler {
    path: PathBuf,
    cfg: Arc<Mutex<BackupSchedule>>,
    running: Arc<AtomicBool>,
}

impl BackupScheduler {
    pub fn load(dir: PathBuf) -> Result<Self> {
        fs::create_dir_all(&dir)?;
        let path = dir.join(FILE);
        let cfg = if path.exists() {
            let raw = crate::at_rest::read_to_string(&path)?;
            serde_json::from_str(&raw).unwrap_or_default()
        } else {
            BackupSchedule::default()
        };
        Ok(Self { path, cfg: Arc::new(Mutex::new(cfg)), running: Arc::new(AtomicBool::new(false)) })
    }

    pub fn get(&self) -> BackupSchedule {
        self.cfg.lock().map(|g| g.clone()).unwrap_or_default()
    }

    fn update(&self, f: impl FnOnce(&mut BackupSchedule)) -> Result<BackupSchedule> {
        let mut g = self
            .cfg
            .lock()
            .map_err(|_| YeCryptError::PqcError("Backup schedule lock poisoned".into()))?;
        f(&mut g);
        let json = serde_json::to_string_pretty(&*g)
            .map_err(|e| YeCryptError::Serialization(e.to_string()))?;
        if self.path.parent().is_some_and(crate::at_rest::vault_available) {
            crate::at_rest::write(&self.path, json)?;
        }
        Ok(g.clone())
    }
}

/// The passphrase saved for scheduled backups, if one is saved.
pub(crate) fn stored_passphrase() -> Option<String> {
    crate::hello::read_named(CREDENTIAL_TARGET)
        .ok()
        .and_then(|b| String::from_utf8(b).ok())
        .filter(|s| !s.is_empty())
}

/// Runs one backup using the app's live stores. Returns a short human message.
pub fn run_now(app: &AppHandle) -> Result<String> {
    run_now_opts(app, true)
}

/// `force` is true for "Back up now". A scheduled run passes false and is skipped when nothing
/// changed, so an idle vault doesn't push its older, different backups out of the keep window.
pub fn run_now_opts(app: &AppHandle, force: bool) -> Result<String> {
    let sched = app
        .try_state::<BackupScheduler>()
        .ok_or_else(|| YeCryptError::InvalidKey("The vault is not loaded yet.".into()))?;
    if sched.running.swap(true, Ordering::SeqCst) {
        return Err(YeCryptError::InvalidKey("A backup is already running.".into()));
    }
    let result = run_now_inner(app, &sched, force);
    sched.running.store(false, Ordering::SeqCst);

    let now = Utc::now().to_rfc3339();
    match &result {
        Ok(msg) => {
            let msg = msg.clone();
            let _ = sched.update(|c| {
                c.last_attempt_at = Some(now.clone());
                c.last_success_at = Some(now.clone());
                c.last_ok = Some(true);
                c.last_message = Some(msg);
            });
        }
        Err(e) => {
            let msg = e.to_string();
            let _ = sched.update(|c| {
                c.last_attempt_at = Some(now.clone());
                c.last_ok = Some(false);
                c.last_message = Some(msg);
            });
            crate::notify::notify(
                app,
                crate::notify::Category::BackupFailed,
                &format!("backup:{now}"),
                "YeCrypt backup failed",
                "The last scheduled backup did not complete. Open Settings > Backup & Data.",
            );
        }
    }
    result
}

fn run_now_inner(app: &AppHandle, sched: &BackupScheduler, force: bool) -> Result<String> {
    let cfg = sched.get();
    let dir = app.state::<crate::ActiveVaultPaths>().active_dir.clone();
    let pass = stored_passphrase().ok_or_else(|| {
        YeCryptError::InvalidKey("No backup passphrase is saved. Set one in the schedule.".into())
    })?;

    // If the vault is locked at rest, back up the encrypted vault files as a verified snapshot
    // instead of failing.
    if !crate::at_rest::vault_available(&dir) {
        let (digest, _) = locked_dir_fingerprint(&dir)?;
        let prev_digest = cfg.backed_up.get("__locked_digest__");
        let have_previous = prev_digest.is_some()
            && cfg.last_success_at.is_some()
            && cfg.last_file.as_deref().map_or(cfg.folder.is_none(), |f| Path::new(f).is_file());
        if !force && have_previous && prev_digest == Some(&digest) {
            return Ok("No changes since the last backup, nothing to do".to_string());
        }

        let folder = cfg.folder.as_deref().map(Path::new);
        let (file, bytes, count, pruned) =
            run_locked_snapshot(&dir, folder, cfg.keep, &pass, Utc::now())?;
        let mut parts = vec![format!(
            "Locked vault snapshot ({count} encrypted files), verified by reopening it{}",
            if pruned > 0 { format!(", {pruned} old removed") } else { String::new() }
        )];
        let providers = effective_providers(&cfg);
        if !providers.is_empty() {
            let summary = replicate_to_clouds(app, &sched, &providers, CLOUD_LOCKED_NAME, &bytes)?;
            parts.push(summary);
        }
        let message = parts.join("; ");
        let _ = sched.update(|c| {
            c.backed_up.insert("__locked_digest__".into(), digest);
            if let Some(f) = &file {
                c.last_file = Some(f.display().to_string());
            }
        });
        if let Some(h) = app.try_state::<OperationHistory>() {
            let target = file
                .as_ref()
                .and_then(|p| p.file_name())
                .map(|n| n.to_string_lossy().into_owned())
                .unwrap_or_else(|| CLOUD_LOCKED_NAME.to_string());
            h.record("Scheduled Backup (Locked)", &target, file.as_ref().and_then(|p| p.to_str()), &message);
        }
        return Ok(message);
    }

    let missing = || YeCryptError::InvalidKey("The vault is not loaded yet.".into());
    let vault = app.try_state::<KeyVault>().ok_or_else(missing)?;
    let signing = app.try_state::<SigningVault>().ok_or_else(missing)?;
    let notes = app.try_state::<NotesVault>().ok_or_else(missing)?;
    let auth = app.try_state::<AuthenticatorVault>().ok_or_else(missing)?;
    let passwords = app.try_state::<PasswordVault>().ok_or_else(missing)?;
    let envs = app.try_state::<EnvVault>().ok_or_else(missing)?;
    let files = app.try_state::<FileVault>().ok_or_else(missing)?;
    let stores = Stores {
        vault: &vault, signing: &signing, notes: &notes, auth: &auth, passwords: &passwords, envs: &envs, files: &files,
    };

    let before = fingerprint(&stores)?;
    let changes = diff_fingerprints(&cfg.backed_up, &before);
    let have_previous = !cfg.backed_up.is_empty()
        && cfg.last_success_at.is_some()
        && cfg.last_file.as_deref().map_or(cfg.folder.is_none(), |f| Path::new(f).is_file());
    if !force && have_previous && changes.none() {
        return Ok("No changes since the last backup, nothing to do".to_string());
    }

    let folder = cfg.folder.as_deref().map(Path::new);
    let out = run_core(&stores, folder, cfg.keep, &pass, Utc::now())?;
    crate::audit::record_backup_timestamp(&dir);

    let state = before.clone();
    let _ = sched.update(|c| c.backed_up = state);

    let mut parts = vec![format!(
        "{} items{}, verified by reopening it{}",
        total(&out.exported),
        if have_previous { format!(" ({})", changes.describe()) } else { String::new() },
        if out.pruned > 0 { format!(", {} old removed", out.pruned) } else { String::new() }
    )];
    let providers = effective_providers(&cfg);
    if !providers.is_empty() {
        let summary = replicate_to_clouds(app, &sched, &providers, CLOUD_NAME, &out.bytes)?;
        parts.push(summary);
    }
    let message = parts.join("; ");
    if let Some(h) = app.try_state::<OperationHistory>() {
        let target = out
            .file
            .as_ref()
            .and_then(|p| p.file_name())
            .map(|n| n.to_string_lossy().into_owned())
            .unwrap_or_else(|| CLOUD_NAME.to_string());
        h.record("Scheduled Backup", &target, out.file.as_ref().and_then(|p| p.to_str()), &message);
    }
    if let Some(f) = &out.file {
        let name = f.display().to_string();
        let _ = sched.update(|c| c.last_file = Some(name));
    }
    Ok(message)
}

/// Restores the newest local backup into a scratch vault and records the outcome.
pub fn run_restore_test(app: &AppHandle) -> Result<String> {
    let sched = app
        .try_state::<BackupScheduler>()
        .ok_or_else(|| YeCryptError::InvalidKey("The vault is not loaded yet.".into()))?;
    let cfg = sched.get();
    let result = (|| -> Result<String> {
        let dir = app.state::<crate::ActiveVaultPaths>().active_dir.clone();
        if !crate::at_rest::vault_available(&dir) {
            return Err(YeCryptError::InvalidKey("The vault is locked; unlock it to run the test.".into()));
        }
        let folder = cfg
            .folder
            .as_deref()
            .ok_or_else(|| YeCryptError::InvalidKey("Choose a backup folder first; the test restores the newest file in it.".into()))?;
        let newest = list_backups(Path::new(folder))
            .into_iter()
            .next()
            .ok_or_else(|| YeCryptError::InvalidKey("There is no backup in the folder yet.".into()))?;
        let pass = stored_passphrase()
            .ok_or_else(|| YeCryptError::InvalidKey("No backup passphrase is saved.".into()))?;
        let missing = || YeCryptError::InvalidKey("The vault is not loaded yet.".into());
        let vault = app.try_state::<KeyVault>().ok_or_else(missing)?;
        let signing = app.try_state::<SigningVault>().ok_or_else(missing)?;
        let notes = app.try_state::<NotesVault>().ok_or_else(missing)?;
        let auth = app.try_state::<AuthenticatorVault>().ok_or_else(missing)?;
        let passwords = app.try_state::<PasswordVault>().ok_or_else(missing)?;
        let envs = app.try_state::<EnvVault>().ok_or_else(missing)?;
        let files = app.try_state::<FileVault>().ok_or_else(missing)?;
        let stores = Stores {
            vault: &vault, signing: &signing, notes: &notes, auth: &auth, passwords: &passwords, envs: &envs, files: &files,
        };
        let newest_bytes = fs::read(&newest.path)?;
        if newest_bytes.starts_with(SNAPSHOT_MAGIC) || is_locked_snapshot(&newest.name) {
            let file_count = verify_snapshot_bytes(&newest_bytes, &pass)?;
            return Ok(format!(
                "{file_count} encrypted vault file(s) verified in locked snapshot {}",
                newest.name
            ));
        }
        let rep = restore_test(&newest_bytes, &pass, Some(&stores))?;
        Ok(format!(
            "{} restored from {}; {} key(s) did a full round trip{}{}",
            rep.items,
            newest.name,
            rep.keys_checked,
            if rep.keys_skipped > 0 { format!(", {} passphrase-protected key(s) restored but not exercised", rep.keys_skipped) } else { String::new() },
            if rep.newer_in_vault > 0 { format!("; {} item(s) in the vault are newer than this backup", rep.newer_in_vault) } else { String::new() },
        ))
    })();
    let now = Utc::now().to_rfc3339();
    match &result {
        Ok(msg) => {
            let msg = msg.clone();
            let _ = sched.update(|c| {
                c.restore_test_at = Some(now.clone());
                c.restore_test_ok = Some(true);
                c.restore_test_message = Some(msg);
            });
        }
        Err(e) => {
            let msg = e.to_string();
            let _ = sched.update(|c| {
                c.restore_test_at = Some(now.clone());
                c.restore_test_ok = Some(false);
                c.restore_test_message = Some(msg);
            });
            crate::notify::notify(
                app,
                crate::notify::Category::BackupFailed,
                &format!("restore-test:{now}"),
                "YeCrypt restore test failed",
                "The latest backup could not be restored. Open Settings > Backup & Data.",
            );
        }
    }
    result
}

/// Background loop: checks every 30 s whether a backup is due.
pub fn spawn_runner(app: AppHandle) {
    std::thread::spawn(move || loop {
        std::thread::sleep(std::time::Duration::from_secs(30));
        let Some(sched) = app.try_state::<BackupScheduler>() else { continue };
        let cfg = sched.get();
        if cfg.is_due(Utc::now()) {
            let _ = run_now_opts(&app, false);
        } else if cfg.restore_test_due(Utc::now())
            && !sched.running.load(Ordering::SeqCst)
            && app
                .try_state::<crate::ActiveVaultPaths>()
                .is_some_and(|p| crate::at_rest::vault_available(&p.active_dir))
        {
            let _ = run_restore_test(&app);
        }
    });
}

// ───────────────────────────── commands ─────────────────────────────

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct BackupFileInfo {
    pub name: String,
    pub path: String,
    pub size: u64,
    pub modified_at: String,
}

pub fn list_backups(folder: &Path) -> Vec<BackupFileInfo> {
    let mut out: Vec<BackupFileInfo> = fs::read_dir(folder)
        .map(|rd| {
            rd.filter_map(|e| e.ok())
                .filter(|e| is_ours(&e.file_name().to_string_lossy()))
                .filter_map(|e| {
                    let md = e.metadata().ok()?;
                    let modified: DateTime<Utc> = md.modified().unwrap_or(SystemTime::UNIX_EPOCH).into();
                    Some(BackupFileInfo {
                        name: e.file_name().to_string_lossy().into_owned(),
                        path: e.path().display().to_string(),
                        size: md.len(),
                        modified_at: modified.to_rfc3339(),
                    })
                })
                .collect()
        })
        .unwrap_or_default();
    out.sort_by(|a, b| b.name.cmp(&a.name));
    out
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct BackupScheduleStatus {
    pub config: BackupSchedule,
    pub has_passphrase: bool,
    pub next_run_at: Option<String>,
    pub running: bool,
    pub backups: Vec<BackupFileInfo>,
}

fn status_of(s: &BackupScheduler) -> BackupScheduleStatus {
    let config = s.get();
    BackupScheduleStatus {
        has_passphrase: stored_passphrase().is_some(),
        next_run_at: config.next_run_at(),
        running: s.running.load(Ordering::SeqCst),
        backups: config.folder.as_deref().map(|f| list_backups(Path::new(f))).unwrap_or_default(),
        config,
    }
}

#[tauri::command]
pub fn get_backup_schedule(s: State<'_, BackupScheduler>) -> BackupScheduleStatus {
    status_of(&s)
}

#[allow(clippy::too_many_arguments)]
#[tauri::command]
pub fn set_backup_schedule(
    s: State<'_, BackupScheduler>,
    enabled: bool,
    interval_hours: u32,
    keep: u32,
    folder: Option<String>,
    cloud_provider: Option<CloudProvider>,
    cloud_providers: Option<Vec<CloudProvider>>,
    passphrase: Option<String>,
) -> Result<BackupScheduleStatus> {
    if !(1..=720).contains(&interval_hours) {
        return Err(YeCryptError::InvalidKey("Interval must be between 1 hour and 30 days.".into()));
    }
    if !(1..=100).contains(&keep) {
        return Err(YeCryptError::InvalidKey("Keep between 1 and 100 backups.".into()));
    }
    let folder = folder.map(|f| f.trim().to_string()).filter(|f| !f.is_empty());
    let mut providers = cloud_providers.unwrap_or_default();
    if providers.is_empty() {
        if let Some(p) = cloud_provider {
            providers.push(p);
        }
    }
    let mut dedup_providers: Vec<CloudProvider> = Vec::new();
    for p in providers {
        if !dedup_providers.contains(&p) {
            dedup_providers.push(p);
        }
    }
    if enabled && folder.is_none() && dedup_providers.is_empty() {
        return Err(YeCryptError::InvalidKey("Choose a folder or at least one cloud destination.".into()));
    }
    if let Some(f) = &folder {
        fs::create_dir_all(f)?;
    }
    if let Some(p) = passphrase.as_deref().filter(|p| !p.is_empty()) {
        if p.chars().count() < 8 {
            return Err(YeCryptError::InvalidKey("The backup passphrase needs at least 8 characters.".into()));
        }
        crate::hello::store_named(CREDENTIAL_TARGET, p.as_bytes())?;
    }
    if enabled && stored_passphrase().is_none() {
        return Err(YeCryptError::InvalidKey("Set a backup passphrase first.".into()));
    }
    s.update(|c| {
        c.enabled = enabled;
        c.interval_hours = interval_hours;
        c.keep = keep;
        c.folder = folder;
        c.cloud_provider = dedup_providers.first().copied();
        c.cloud_providers = dedup_providers;
    })?;
    Ok(status_of(&s))
}

fn effective_providers(cfg: &BackupSchedule) -> Vec<CloudProvider> {
    if !cfg.cloud_providers.is_empty() {
        return cfg.cloud_providers.clone();
    }
    cfg.cloud_provider.into_iter().collect()
}

fn replicate_to_clouds(
    app: &AppHandle,
    sched: &BackupScheduler,
    providers: &[CloudProvider],
    remote_name: &str,
    bytes: &[u8],
) -> Result<String> {
    let store = app
        .try_state::<CloudSyncStore>()
        .ok_or_else(|| YeCryptError::InvalidKey("Cloud Sync store is not initialized.".into()))?;
    let expected_b3 = blake3::hash(bytes).to_hex().to_string();
    let now_str = chrono::Local::now().format("%Y-%m-%d %H:%M:%S").to_string();

    let mut statuses = Vec::with_capacity(providers.len());
    let mut ok_count = 0usize;
    let mut first_err: Option<String> = None;

    for &provider in providers {
        match upload_bytes_to_cloud(&store, provider, remote_name, bytes.to_vec()) {
            Ok(item) => {
                ok_count += 1;
                statuses.push(CloudReplicationStatus {
                    provider,
                    ok: true,
                    blake3: Some(expected_b3.clone()),
                    diverged: false,
                    size: item.size,
                    uploaded_at: now_str.clone(),
                    error: None,
                });
            }
            Err(e) => {
                let msg = e.to_string();
                if first_err.is_none() {
                    first_err = Some(format!("{}: {msg}", provider.label()));
                }
                statuses.push(CloudReplicationStatus {
                    provider,
                    ok: false,
                    blake3: None,
                    diverged: false,
                    size: 0,
                    uploaded_at: now_str.clone(),
                    error: Some(msg),
                });
            }
        }
    }

    let _ = sched.update(|c| {
        c.last_cloud_blake3 = Some(expected_b3.clone());
        c.last_cloud_name = Some(remote_name.to_string());
        c.cloud_replication = statuses;
    });

    if let Some(err) = first_err {
        return Err(YeCryptError::InvalidKey(format!(
            "Replicated to {ok_count}/{} cloud(s), but failed on {err}",
            providers.len()
        )));
    }

    Ok(format!(
        "replicated to {ok_count}/{} cloud(s) (BLAKE3: {}…)",
        providers.len(),
        &expected_b3[..12]
    ))
}

#[tauri::command]
pub async fn verify_cloud_replication(app: AppHandle) -> Result<BackupScheduleStatus> {
    tokio::task::spawn_blocking(move || {
        let sched = app
            .try_state::<BackupScheduler>()
            .ok_or_else(|| YeCryptError::InvalidKey("Backup schedule state not loaded.".into()))?;
        let store = app
            .try_state::<CloudSyncStore>()
            .ok_or_else(|| YeCryptError::InvalidKey("Cloud Sync store not loaded.".into()))?;

        let cfg = sched.get();
        let providers = effective_providers(&cfg);
        let remote_name = cfg
            .last_cloud_name
            .clone()
            .unwrap_or_else(|| CLOUD_NAME.to_string());
        let expected_b3 = cfg.last_cloud_blake3.clone();
        let now_str = chrono::Local::now().format("%Y-%m-%d %H:%M:%S").to_string();

        let mut statuses = Vec::with_capacity(providers.len());
        let mut any_diverged = false;

        for provider in providers {
            match download_bytes_from_cloud(&store, provider, &remote_name) {
                Ok(bytes) => {
                    let actual_b3 = blake3::hash(&bytes).to_hex().to_string();
                    let diverged = expected_b3
                        .as_deref()
                        .map(|exp| exp != actual_b3)
                        .unwrap_or(false);
                    if diverged {
                        any_diverged = true;
                    }
                    statuses.push(CloudReplicationStatus {
                        provider,
                        ok: !diverged,
                        blake3: Some(actual_b3),
                        diverged,
                        size: bytes.len() as u64,
                        uploaded_at: now_str.clone(),
                        error: if diverged {
                            Some("BLAKE3 hash differs from latest local backup!".into())
                        } else {
                            None
                        },
                    });
                }
                Err(e) => {
                    any_diverged = true;
                    statuses.push(CloudReplicationStatus {
                        provider,
                        ok: false,
                        blake3: None,
                        diverged: true,
                        size: 0,
                        uploaded_at: now_str.clone(),
                        error: Some(e.to_string()),
                    });
                }
            }
        }

        if any_diverged {
            crate::notify::notify(
                &app,
                crate::notify::Category::UnusualAccess,
                &format!("cloud-diverge:{now_str}"),
                "Multi-Cloud Backup Divergence Detected",
                "One or more cloud backup copies differ in BLAKE3 hash or could not be verified.",
            );
        }

        let _ = sched.update(|c| c.cloud_replication = statuses);
        Ok(status_of(&sched))
    })
    .await
    .map_err(|e| YeCryptError::PqcError(e.to_string()))?
}

#[tauri::command]
pub async fn run_backup_now(app: AppHandle) -> Result<String> {
    tokio::task::spawn_blocking(move || run_now(&app))
        .await
        .map_err(|e| YeCryptError::PqcError(e.to_string()))?
}

/// Restores the newest local backup into a scratch vault, to prove a recovery would work.
#[tauri::command]
pub async fn run_restore_test_now(app: AppHandle) -> Result<String> {
    tokio::task::spawn_blocking(move || run_restore_test(&app))
        .await
        .map_err(|e| YeCryptError::PqcError(e.to_string()))?
}

/// Restores a backup from the folder into the live vault with the saved passphrase. `merge` keeps
/// what the vault already has and adds what is missing; otherwise the vault is replaced.
#[tauri::command]
pub async fn restore_backup_file(app: AppHandle, path: String, merge: bool) -> Result<crate::backup::BackupImportResult> {
    tokio::task::spawn_blocking(move || {
        let pass = stored_passphrase()
            .ok_or_else(|| YeCryptError::InvalidKey("No backup passphrase is saved.".into()))?;
        let raw = fs::read(&path)?;
        if raw.starts_with(SNAPSHOT_MAGIC) || path.ends_with(LOCKED_SUFFIX) {
            let dir = app.state::<crate::ActiveVaultPaths>().active_dir.clone();
            let restored = restore_snapshot_bytes(&raw, &pass, &dir, merge)?;
            return Ok(crate::backup::BackupImportResult {
                used_saved_schedule_passphrase: true,
                pqc_key_count: 0,
                signing_key_count: 0,
                note_count: 0,
                otp_count: 0,
                password_count: 0,
                env_count: 0,
                file_count: restored,
            });
        }
        let not_ready = || YeCryptError::InvalidPath("The vault is not ready.".into());
        let vault = app.try_state::<crate::vault::KeyVault>().ok_or_else(not_ready)?;
        let signing = app.try_state::<crate::crypto::signatures::SigningVault>().ok_or_else(not_ready)?;
        let notes = app.try_state::<crate::notes::NotesVault>().ok_or_else(not_ready)?;
        let auth = app.try_state::<crate::authenticator::AuthenticatorVault>().ok_or_else(not_ready)?;
        let passwords = app.try_state::<crate::passwords::PasswordVault>().ok_or_else(not_ready)?;
        let envs = app.try_state::<crate::env_vault::EnvVault>().ok_or_else(not_ready)?;
        let files = app.try_state::<crate::file_vault::FileVault>().ok_or_else(not_ready)?;
        let mut res = crate::backup::import_full_backup(
            &vault, &signing, &notes, &auth, &passwords, &envs, &files, &path, &pass, merge,
        )?;
        res.used_saved_schedule_passphrase = true;
        Ok(res)
    })
    .await
    .map_err(|e| YeCryptError::PqcError(e.to_string()))?
}

/// Opens a backup file with the saved passphrase, like a restore would, and reports what is in it.
#[tauri::command]
pub async fn verify_backup_file(path: String) -> Result<BackupVerification> {
    tokio::task::spawn_blocking(move || {
        let pass = stored_passphrase()
            .ok_or_else(|| YeCryptError::InvalidKey("No backup passphrase is saved.".into()))?;
        let raw = fs::read(&path)?;
        if raw.starts_with(SNAPSHOT_MAGIC) || path.ends_with(LOCKED_SUFFIX) {
            let count = verify_snapshot_bytes(&raw, &pass)?;
            return Ok(BackupVerification {
                exported_at: Utc::now().to_rfc3339(),
                items: count,
            });
        }
        verify_backup_bytes(&raw, &pass, None)
    })
    .await
    .map_err(|e| YeCryptError::PqcError(e.to_string()))?
}

/// Stops the schedule and forgets the saved passphrase. Existing backup files stay.
#[tauri::command]
pub fn clear_backup_schedule(s: State<'_, BackupScheduler>) -> Result<BackupScheduleStatus> {
    crate::hello::delete_named(CREDENTIAL_TARGET);
    s.update(|c| *c = BackupSchedule::default())?;
    Ok(status_of(&s))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::crypto::pqc::generate_hybrid_keypair;

    fn at(s: &str) -> DateTime<Utc> {
        DateTime::parse_from_rfc3339(s).unwrap().with_timezone(&Utc)
    }

    #[test]
    fn schedule_due_logic() {
        let now = at("2026-12-18T12:00:00Z");
        let mut c = BackupSchedule { enabled: true, folder: Some("x".into()), ..Default::default() };
        assert!(c.is_due(now), "never ran");

        c.last_success_at = Some("2026-12-18T00:00:00Z".into());
        c.last_ok = Some(true);
        assert!(!c.is_due(now), "12h ago, interval 24h");
        c.interval_hours = 6;
        assert!(c.is_due(now));

        // After a failure it waits a bit instead of hammering.
        c.last_ok = Some(false);
        c.last_attempt_at = Some("2026-12-18T11:55:00Z".into());
        assert!(!c.is_due(now));
        c.last_attempt_at = Some("2026-12-18T11:30:00Z".into());
        assert!(c.is_due(now));

        c.enabled = false;
        assert!(!c.is_due(now));
        c.enabled = true;
        c.folder = None;
        assert!(!c.is_due(now), "no destination");
        assert_eq!(c.next_run_at().unwrap(), "2026-12-18T06:00:00+00:00");
    }

    #[test]
    fn changes_are_counted_from_record_hashes() {
        let mut old = HashMap::new();
        old.insert("pw:a".to_string(), "1".to_string());
        old.insert("pw:b".to_string(), "2".to_string());
        old.insert("note:c".to_string(), "3".to_string());
        let mut new = old.clone();
        assert!(diff_fingerprints(&old, &new).none());
        new.insert("pw:d".to_string(), "9".to_string());
        new.insert("pw:a".to_string(), "changed".to_string());
        new.remove("note:c");
        assert_eq!(diff_fingerprints(&old, &new), Changes { added: 1, changed: 1, removed: 1 });
        assert_eq!(diff_fingerprints(&old, &new).describe(), "1 added, 1 changed, 1 removed since the last backup");
    }

    #[test]
    fn fingerprint_tracks_real_vault_changes() {
        let base = std::env::temp_dir().join(format!("yec-fp-{}", std::process::id()));
        let _ = fs::remove_dir_all(&base);
        fs::create_dir_all(&base).unwrap();
        let (v, s, n, a, p, e) = make_stores(&base);
        let stores = Stores { vault: &v, signing: &s, notes: &n, auth: &a, passwords: &p, envs: &e, files: &no_files() };
        let first = fingerprint(&stores).unwrap();
        assert_eq!(first.len(), 3);
        assert!(diff_fingerprints(&first, &fingerprint(&stores).unwrap()).none(), "stable when nothing changed");
        let key = generate_hybrid_keypair("K2", None).unwrap();
        n.save_note(&key, "", None, "T2", "C2", "b").unwrap();
        assert_eq!(diff_fingerprints(&first, &fingerprint(&stores).unwrap()).added, 1);
    }

    #[test]
    fn restore_test_is_due_monthly_and_retries_failures_daily() {
        let now = at("2026-12-18T12:00:00Z");
        let mut c = BackupSchedule {
            enabled: true,
            folder: Some("x".into()),
            last_success_at: Some("2026-12-18T00:00:00Z".into()),
            ..Default::default()
        };
        assert!(c.restore_test_due(now), "never tested");
        c.restore_test_at = Some("2026-12-01T00:00:00Z".into());
        c.restore_test_ok = Some(true);
        assert!(!c.restore_test_due(now), "17 days ago");
        c.restore_test_at = Some("2026-11-10T00:00:00Z".into());
        assert!(c.restore_test_due(now), "over 30 days");
        c.restore_test_at = Some("2026-12-17T20:00:00Z".into());
        c.restore_test_ok = Some(false);
        assert!(!c.restore_test_due(now), "failed 16h ago");
        c.restore_test_at = Some("2026-12-16T20:00:00Z".into());
        assert!(c.restore_test_due(now), "failed over a day ago");
        c.folder = None;
        assert!(!c.restore_test_due(now), "no local folder");
    }

    #[test]
    fn restore_test_restores_into_a_scratch_vault_and_cleans_up() {
        let base = std::env::temp_dir().join(format!("yec-rtest-{}", std::process::id()));
        let _ = fs::remove_dir_all(&base);
        let vault_dir = base.join("vault");
        let out_dir = base.join("backups");
        fs::create_dir_all(&vault_dir).unwrap();
        let (v, s, n, a, p, e) = make_stores(&vault_dir);
        let stores = Stores { vault: &v, signing: &s, notes: &n, auth: &a, passwords: &p, envs: &e, files: &no_files() };
        let out = run_core(&stores, Some(&out_dir), 3, "backup-pass-123", at("2026-12-01T10:00:00Z")).unwrap();

        let raw = fs::read(out.file.unwrap()).unwrap();
        let rep = restore_test(&raw, "backup-pass-123", Some(&stores)).unwrap();
        assert_eq!(rep.items, 3, "one key, one password, one note");
        assert_eq!(rep.keys_checked, 1);
        assert_eq!(rep.newer_in_vault, 0);

        // A note saved after the backup is reported as newer than it.
        let kp = generate_hybrid_keypair("K2", None).unwrap();
        n.save_note(&kp, "", None, "T2", "C2", "b").unwrap();
        assert_eq!(restore_test(&raw, "backup-pass-123", Some(&stores)).unwrap().newer_in_vault, 1);
        assert!(restore_test(&raw, "wrong-pass", Some(&stores)).is_err());
        let leftovers = fs::read_dir(std::env::temp_dir())
            .unwrap()
            .filter_map(|e| e.ok())
            .filter(|e| e.file_name().to_string_lossy().starts_with("yec-restore-test-"))
            .count();
        assert_eq!(leftovers, 0, "scratch folder is removed");
    }

    fn no_files() -> FileVault {
        FileVault::load(std::env::temp_dir().join(format!("yec-nofiles-{}", std::process::id()))).unwrap()
    }

    fn make_stores(dir: &Path) -> (KeyVault, SigningVault, NotesVault, AuthenticatorVault, PasswordVault, EnvVault) {
        let v = KeyVault::load(dir.to_path_buf()).unwrap();
        let s = SigningVault::load(dir.to_path_buf()).unwrap();
        let n = NotesVault::load(dir.to_path_buf()).unwrap();
        let a = AuthenticatorVault::load_or_init(dir.join("authenticator_vault.json")).unwrap();
        let p = PasswordVault::load(dir.to_path_buf()).unwrap();
        let e = EnvVault::load(dir.to_path_buf()).unwrap();
        let kp = generate_hybrid_keypair("Sched", None).unwrap();
        v.add(kp.clone()).unwrap();
        p.save_entry(&kp, "", None, "GitHub", "u", "pw-1-Aa!", "", "Dev", "").unwrap();
        n.save_note(&kp, "", None, "T", "C", "body").unwrap();
        (v, s, n, a, p, e)
    }

    #[test]
    fn run_verifies_the_backup_and_prunes_old_ones() {
        let base = std::env::temp_dir().join(format!("yec-sched-{}", std::process::id()));
        let _ = fs::remove_dir_all(&base);
        let vault_dir = base.join("vault");
        let out_dir = base.join("backups");
        fs::create_dir_all(&vault_dir).unwrap();
        let (v, s, n, a, p, e) = make_stores(&vault_dir);
        let stores = Stores { vault: &v, signing: &s, notes: &n, auth: &a, passwords: &p, envs: &e, files: &no_files() };

        // A file of someone else's in the same folder must survive pruning.
        fs::create_dir_all(&out_dir).unwrap();
        fs::write(out_dir.join("holiday.jpg"), b"x").unwrap();

        let pass = "SchedulePass99";
        for i in 0..3 {
            let t = at("2026-12-18T10:00:00Z") + Duration::hours(i);
            let out = run_core(&stores, Some(&out_dir), 2, pass, t).unwrap();
            assert_eq!(total(&out.exported), 3);
            assert!(out.file.unwrap().exists());
        }
        let names: Vec<_> = list_backups(&out_dir).into_iter().map(|b| b.name).collect();
        assert_eq!(names.len(), 2, "kept the newest two");
        assert!(names[0].contains("120000") && !names.iter().any(|n| n.contains("100000")));
        assert!(out_dir.join("holiday.jpg").exists());

        // The files really restore, and only with the right passphrase.
        let path = list_backups(&out_dir)[0].path.clone();
        let raw = fs::read(&path).unwrap();
        assert_eq!(verify_backup_bytes(&raw, pass, None).unwrap().items, 3);
        assert!(verify_backup_bytes(&raw, "WrongPass123", None).is_err());

        // A damaged backup is detected.
        let mut bad = raw.clone();
        let last = bad.len() - 1;
        bad[last] ^= 1;
        assert!(verify_backup_bytes(&bad, pass, None).is_err());
        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn an_empty_vault_never_replaces_or_prunes_real_backups() {
        let base = std::env::temp_dir().join(format!("yec-sched3-{}", std::process::id()));
        let _ = fs::remove_dir_all(&base);
        let out_dir = base.join("backups");
        fs::create_dir_all(&out_dir).unwrap();
        let good = out_dir.join(format!("{NAME_PREFIX}20261201-100000{NAME_SUFFIX}"));
        fs::write(&good, b"real backup").unwrap();
        let empty_dir = base.join("empty");
        fs::create_dir_all(&empty_dir).unwrap();
        let v = KeyVault::load(empty_dir.clone()).unwrap();
        let s = SigningVault::load(empty_dir.clone()).unwrap();
        let n = NotesVault::load(empty_dir.clone()).unwrap();
        let a = AuthenticatorVault::load_or_init(empty_dir.join("authenticator_vault.json")).unwrap();
        let p = PasswordVault::load(empty_dir.clone()).unwrap();
        let e = EnvVault::load(empty_dir.clone()).unwrap();
        let stores = Stores { vault: &v, signing: &s, notes: &n, auth: &a, passwords: &p, envs: &e, files: &no_files() };
        for i in 0..3 {
            let t = at("2026-12-18T10:00:00Z") + Duration::hours(i);
            assert!(run_core(&stores, Some(&out_dir), 1, "SchedulePass99", t).is_err());
        }
        assert!(good.exists(), "the real backup survives");
        assert_eq!(list_backups(&out_dir).len(), 1);
        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn cloud_only_run_keeps_no_file_behind() {
        let base = std::env::temp_dir().join(format!("yec-sched2-{}", std::process::id()));
        let _ = fs::remove_dir_all(&base);
        fs::create_dir_all(&base).unwrap();
        let (v, s, n, a, p, e) = make_stores(&base);
        let stores = Stores { vault: &v, signing: &s, notes: &n, auth: &a, passwords: &p, envs: &e, files: &no_files() };
        let out = run_core(&stores, None, 3, "SchedulePass99", Utc::now()).unwrap();
        assert!(out.file.is_none() && !out.bytes.is_empty());
        assert_eq!(verify_backup_bytes(&out.bytes, "SchedulePass99", Some(&out.exported)).unwrap().items, 3);
        let _ = fs::remove_dir_all(&base);
    }
}
