//! Scheduled backups: every N hours the vault is exported (encrypted) to a folder and, optionally,
//! to a cloud destination. Each backup is opened again right after it is written, to prove it can
//! be restored, and old ones are pruned.
//!
//! The backup passphrase is kept in Windows Credential Manager, not in the vault folder, so a
//! copy of the folder doesn't carry the key to its own backups. The runner only works while the
//! vault is usable (unlocked, key in memory).

use std::fs;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::SystemTime;

use chrono::{DateTime, Duration, Utc};
use serde::{Deserialize, Serialize};
use tauri::{AppHandle, Manager, State};

use crate::authenticator::AuthenticatorVault;
use crate::backup::{decrypt_backup_bytes, export_full_backup, BackupExportResult};
use crate::cloud_sync::{upload_bytes_to_cloud, CloudProvider, CloudSyncStore};
use crate::crypto::signatures::SigningVault;
use crate::env_vault::EnvVault;
use crate::error::{Result, YeCryptError};
use crate::history::OperationHistory;
use crate::notes::NotesVault;
use crate::passwords::PasswordVault;
use crate::vault::KeyVault;

const FILE: &str = "backup_schedule.json";
const CREDENTIAL_TARGET: &str = "YeCrypt/ScheduledBackup";
const NAME_PREFIX: &str = "yecrypt-backup-";
const NAME_SUFFIX: &str = ".yec-backup";
const CLOUD_NAME: &str = "yecrypt-vault-backup.yec-backup";
/// After a failed run, wait this long before trying again.
const RETRY_AFTER_FAILURE_MIN: i64 = 15;

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct BackupSchedule {
    pub enabled: bool,
    pub interval_hours: u32,
    /// How many backup files to keep in the folder.
    pub keep: u32,
    pub folder: Option<String>,
    pub cloud_provider: Option<CloudProvider>,
    pub last_attempt_at: Option<String>,
    pub last_success_at: Option<String>,
    pub last_ok: Option<bool>,
    pub last_message: Option<String>,
    pub last_file: Option<String>,
}

impl Default for BackupSchedule {
    fn default() -> Self {
        Self {
            enabled: false,
            interval_hours: 24,
            keep: 7,
            folder: None,
            cloud_provider: None,
            last_attempt_at: None,
            last_success_at: None,
            last_ok: None,
            last_message: None,
            last_file: None,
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
        if !self.enabled || (self.folder.is_none() && self.cloud_provider.is_none()) {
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
            && p.env_entries.len() == e.env_count;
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
        + p.env_entries.len();
    Ok(BackupVerification { exported_at: p.exported_at, items })
}

fn is_ours(name: &str) -> bool {
    name.starts_with(NAME_PREFIX) && name.ends_with(NAME_SUFFIX)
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
        stores.vault, stores.signing, stores.notes, stores.auth, stores.passwords, stores.envs,
        &dest_str, passphrase,
    )?;
    let read = fs::read(&dest);
    let outcome = read
        .map_err(YeCryptError::from)
        .and_then(|bytes| verify_backup_bytes(&bytes, passphrase, Some(&exported)).map(|_| bytes));
    if temp {
        let _ = crate::crypto::shredder::shred_path(&dest, 1);
    }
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
        crate::at_rest::write(&self.path, json)?;
        Ok(g.clone())
    }
}

fn stored_passphrase() -> Option<String> {
    crate::hello::read_named(CREDENTIAL_TARGET)
        .ok()
        .and_then(|b| String::from_utf8(b).ok())
        .filter(|s| !s.is_empty())
}

/// Runs one backup using the app's live stores. Returns a short human message.
pub fn run_now(app: &AppHandle) -> Result<String> {
    let sched = app
        .try_state::<BackupScheduler>()
        .ok_or_else(|| YeCryptError::InvalidKey("The vault is not loaded yet.".into()))?;
    if sched.running.swap(true, Ordering::SeqCst) {
        return Err(YeCryptError::InvalidKey("A backup is already running.".into()));
    }
    let result = run_now_inner(app, &sched);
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

fn run_now_inner(app: &AppHandle, sched: &BackupScheduler) -> Result<String> {
    let cfg = sched.get();
    let dir = app.state::<crate::ActiveVaultPaths>().active_dir.clone();
    if !crate::at_rest::vault_available(&dir) {
        return Err(YeCryptError::InvalidKey("The vault is locked; unlock it to run a backup.".into()));
    }
    let pass = stored_passphrase().ok_or_else(|| {
        YeCryptError::InvalidKey("No backup passphrase is saved. Set one in the schedule.".into())
    })?;

    let missing = || YeCryptError::InvalidKey("The vault is not loaded yet.".into());
    let vault = app.try_state::<KeyVault>().ok_or_else(missing)?;
    let signing = app.try_state::<SigningVault>().ok_or_else(missing)?;
    let notes = app.try_state::<NotesVault>().ok_or_else(missing)?;
    let auth = app.try_state::<AuthenticatorVault>().ok_or_else(missing)?;
    let passwords = app.try_state::<PasswordVault>().ok_or_else(missing)?;
    let envs = app.try_state::<EnvVault>().ok_or_else(missing)?;
    let stores = Stores {
        vault: &vault, signing: &signing, notes: &notes, auth: &auth, passwords: &passwords, envs: &envs,
    };

    let folder = cfg.folder.as_deref().map(Path::new);
    let out = run_core(&stores, folder, cfg.keep, &pass, Utc::now())?;
    crate::audit::record_backup_timestamp(&dir);

    let mut parts = vec![format!(
        "{} items, verified by reopening it{}",
        total(&out.exported),
        if out.pruned > 0 { format!(", {} old removed", out.pruned) } else { String::new() }
    )];
    if let (Some(provider), Some(cloud)) = (cfg.cloud_provider, app.try_state::<CloudSyncStore>()) {
        let store = (*cloud).clone();
        let item = upload_bytes_to_cloud(&store, provider, CLOUD_NAME, out.bytes.clone())
            .map_err(|e| YeCryptError::InvalidKey(format!("Saved locally, but the cloud upload failed: {e}")))?;
        parts.push(format!("uploaded to {} ({} bytes)", provider.label(), item.size));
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

/// Background loop: checks every 30 s whether a backup is due.
pub fn spawn_runner(app: AppHandle) {
    std::thread::spawn(move || loop {
        std::thread::sleep(std::time::Duration::from_secs(30));
        let Some(sched) = app.try_state::<BackupScheduler>() else { continue };
        if !sched.get().is_due(Utc::now()) {
            continue;
        }
        let _ = run_now(&app);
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
    passphrase: Option<String>,
) -> Result<BackupScheduleStatus> {
    if !(1..=720).contains(&interval_hours) {
        return Err(YeCryptError::InvalidKey("Interval must be between 1 hour and 30 days.".into()));
    }
    if !(1..=100).contains(&keep) {
        return Err(YeCryptError::InvalidKey("Keep between 1 and 100 backups.".into()));
    }
    let folder = folder.map(|f| f.trim().to_string()).filter(|f| !f.is_empty());
    if enabled && folder.is_none() && cloud_provider.is_none() {
        return Err(YeCryptError::InvalidKey("Choose a folder or a cloud destination.".into()));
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
        c.cloud_provider = cloud_provider;
    })?;
    Ok(status_of(&s))
}

#[tauri::command]
pub async fn run_backup_now(app: AppHandle) -> Result<String> {
    tokio::task::spawn_blocking(move || run_now(&app))
        .await
        .map_err(|e| YeCryptError::PqcError(e.to_string()))?
}

/// Opens a backup file with the saved passphrase, like a restore would, and reports what is in it.
#[tauri::command]
pub async fn verify_backup_file(path: String) -> Result<BackupVerification> {
    tokio::task::spawn_blocking(move || {
        let pass = stored_passphrase()
            .ok_or_else(|| YeCryptError::InvalidKey("No backup passphrase is saved.".into()))?;
        verify_backup_bytes(&fs::read(&path)?, &pass, None)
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
        let stores = Stores { vault: &v, signing: &s, notes: &n, auth: &a, passwords: &p, envs: &e };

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
    fn cloud_only_run_keeps_no_file_behind() {
        let base = std::env::temp_dir().join(format!("yec-sched2-{}", std::process::id()));
        let _ = fs::remove_dir_all(&base);
        fs::create_dir_all(&base).unwrap();
        let (v, s, n, a, p, e) = make_stores(&base);
        let stores = Stores { vault: &v, signing: &s, notes: &n, auth: &a, passwords: &p, envs: &e };
        let out = run_core(&stores, None, 3, "SchedulePass99", Utc::now()).unwrap();
        assert!(out.file.is_none() && !out.bytes.is_empty());
        assert_eq!(verify_backup_bytes(&out.bytes, "SchedulePass99", Some(&out.exported)).unwrap().items, 3);
        let _ = fs::remove_dir_all(&base);
    }
}
