//! Travel Mode (Privacy & Stealth):
//! Exports a full encrypted `.yec-backup` of sensitive vaults to a safe external
//! destination, securely shreds the local vault payloads, and leaves only a clean
//! travel profile active until `restore_from_travel_mode` is invoked.

use std::fs::{self, OpenOptions};
use std::io::{Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};
use std::sync::Mutex;

use rand::RngExt;
use serde::{Deserialize, Serialize};
use tauri::{AppHandle, Manager};

use crate::authenticator::AuthenticatorVault;
use crate::backup::{export_full_backup, import_full_backup};
use crate::crypto::signatures::SigningVault;
use crate::env_vault::EnvVault;
use crate::error::{Result, YeCryptError};
use crate::file_vault::FileVault;
use crate::history::OperationHistory;
use crate::notes::NotesVault;
use crate::passwords::PasswordVault;
use crate::vault::KeyVault;

const TRAVEL_FILE: &str = "travel_mode.json";

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct TravelModeStatus {
    pub active: bool,
    pub activated_at: Option<String>,
    pub backup_path: Option<String>,
    pub clean_profile_label: String,
    pub shredded_vaults: Vec<String>,
}

impl Default for TravelModeStatus {
    fn default() -> Self {
        Self {
            active: false,
            activated_at: None,
            backup_path: None,
            clean_profile_label: "Work / Travel Profile".into(),
            shredded_vaults: Vec::new(),
        }
    }
}

pub struct TravelModeState {
    dir: PathBuf,
    status: Mutex<TravelModeStatus>,
}

impl TravelModeState {
    pub fn load(dir: PathBuf) -> Self {
        let p = dir.join(TRAVEL_FILE);
        let status = fs::read_to_string(&p)
            .ok()
            .and_then(|s| serde_json::from_str(&s).ok())
            .unwrap_or_default();
        Self {
            dir,
            status: Mutex::new(status),
        }
    }

    fn save(&self, st: &TravelModeStatus) {
        if let Ok(json) = serde_json::to_string_pretty(st) {
            let _ = fs::write(self.dir.join(TRAVEL_FILE), json);
        }
    }

    pub fn get(&self) -> TravelModeStatus {
        self.status.lock().unwrap().clone()
    }
}

fn shred_file_if_exists(path: &Path, passes: u8) {
    let Ok(meta) = fs::metadata(path) else {
        return;
    };
    if !meta.is_file() {
        return;
    }
    let len = meta.len();
    if let Ok(mut f) = OpenOptions::new().write(true).open(path) {
        let mut buf = vec![0u8; 32_768];
        for _ in 0..passes.clamp(1, 3) {
            let _ = f.seek(SeekFrom::Start(0));
            let mut rem = len;
            while rem > 0 {
                let n = (rem as usize).min(buf.len());
                rand::rng().fill(&mut buf[..n]);
                let _ = f.write_all(&buf[..n]);
                rem -= n as u64;
            }
            let _ = f.sync_all();
        }
    }
    let _ = fs::remove_file(path);
}

#[tauri::command]
pub fn get_travel_mode_status(state: tauri::State<'_, TravelModeState>) -> TravelModeStatus {
    state.get()
}

#[tauri::command]
pub async fn activate_travel_mode(
    app: AppHandle,
    backup_path: String,
    passphrase: String,
    shred_passes: Option<u8>,
    clean_profile_label: Option<String>,
) -> Result<TravelModeStatus> {
    if passphrase.len() < 8 {
        return Err(YeCryptError::InvalidKey(
            "Travel backup passphrase must be at least 8 characters.".into(),
        ));
    }

    let key_vault = app.state::<KeyVault>();
    let sig_vault = app.state::<SigningVault>();
    let notes = app.state::<NotesVault>();
    let auth = app.state::<AuthenticatorVault>();
    let passwords = app.state::<PasswordVault>();
    let envs = app.state::<EnvVault>();
    let files = app.state::<FileVault>();
    let travel = app.state::<TravelModeState>();
    let history = app.state::<OperationHistory>();

    // 1. Export encrypted full .yec-backup to the user's safe travel backup path
    export_full_backup(
        &key_vault,
        &sig_vault,
        &notes,
        &auth,
        &passwords,
        &envs,
        &files,
        backup_path.trim(),
        &passphrase,
    )?;

    // 2. Clear sensitive vault contents in memory & shred auxiliary files on disk
    let mut cleared = Vec::new();
    if passwords.clear_all().is_ok() {
        cleared.push("Password Vault".into());
    }
    if envs.clear_all().is_ok() {
        cleared.push("Env Vault".into());
    }
    if notes.clear_all().is_ok() {
        cleared.push("Secure Notes".into());
    }
    if auth.clear_entries().is_ok() {
        cleared.push("Authenticator (2FA)".into());
    }

    let passes = shred_passes.unwrap_or(3);
    for fname in ["vault_items.json", "contacts.json", "canary_tokens.json"] {
        let fp = travel.dir.join(fname);
        if fp.exists() {
            shred_file_if_exists(&fp, passes);
            cleared.push(fname.into());
        }
    }

    let label = clean_profile_label
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| "Work / Travel Profile".into());

    let next = TravelModeStatus {
        active: true,
        activated_at: Some(chrono::Local::now().format("%Y-%m-%d %H:%M:%S").to_string()),
        backup_path: Some(backup_path.trim().to_string()),
        clean_profile_label: label,
        shredded_vaults: cleared,
    };

    {
        let mut guard = travel.status.lock().unwrap();
        *guard = next.clone();
        travel.save(&guard);
    }

    history.record(
        "Travel Mode",
        "Activated",
        Some(backup_path.trim()),
        "Sensitive vaults backed up & shredded; clean travel profile active",
    );

    Ok(next)
}

#[tauri::command]
pub async fn restore_from_travel_mode(
    app: AppHandle,
    backup_path: String,
    passphrase: String,
) -> Result<TravelModeStatus> {
    let key_vault = app.state::<KeyVault>();
    let sig_vault = app.state::<SigningVault>();
    let notes = app.state::<NotesVault>();
    let auth = app.state::<AuthenticatorVault>();
    let passwords = app.state::<PasswordVault>();
    let envs = app.state::<EnvVault>();
    let files = app.state::<FileVault>();
    let travel = app.state::<TravelModeState>();
    let history = app.state::<OperationHistory>();

    import_full_backup(
        &key_vault,
        &sig_vault,
        &notes,
        &auth,
        &passwords,
        &envs,
        &files,
        backup_path.trim(),
        &passphrase,
        true,
    )?;

    let next = TravelModeStatus {
        active: false,
        activated_at: None,
        backup_path: None,
        clean_profile_label: "Primary Vault Restored".into(),
        shredded_vaults: Vec::new(),
    };

    {
        let mut guard = travel.status.lock().unwrap();
        *guard = next.clone();
        travel.save(&guard);
    }

    history.record(
        "Travel Mode",
        "Restored",
        Some(backup_path.trim()),
        "Full encrypted vaults restored from travel backup",
    );

    Ok(next)
}
