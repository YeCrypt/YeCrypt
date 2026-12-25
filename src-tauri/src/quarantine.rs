//! Encrypted Quarantine Vault for suspicious binaries & files.
//!
//! Isolates suspicious files from Process & Socket Guard, Startup & Persistence,
//! FIM, or manual selection into `.yec` containers (XChaCha20-Poly1305 + Zstd)
//! inside `<app_data_dir>/quarantine/`, shredding the original file on disk and
//! preserving BLAKE3 hash, original path, source, reason, and timestamp for
//! 1-click restoration or permanent deletion.

use std::fs;
use std::path::{Path, PathBuf};
use std::sync::Mutex;

use rand::{Rng, RngExt};
use serde::{Deserialize, Serialize};
use tauri::{AppHandle, Manager, State};

use crate::crypto::container::{decrypt_from_binary, encrypt_to_binary};
use crate::crypto::shredder::shred_file;
use crate::crypto::types::{
    CipherSuite, CompressionAlgo, DecryptRequest, EncryptRequest, KdfPreset, KeyMode, ZstdLevel,
};
use crate::error::{Result, YeCryptError};
use crate::startup_audit::hash_blake3;

const INDEX_FILE: &str = "quarantine-index.json";
const QUARANTINE_DIR: &str = "quarantine";

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
struct QuarantineRecord {
    id: String,
    quarantined_at: String,
    original_path: String,
    file_name: String,
    file_size: u64,
    blake3: Option<String>,
    source: String,
    reason: String,
    yec_path: String,
    passphrase: String,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct QuarantineEntry {
    pub id: String,
    pub quarantined_at: String,
    pub original_path: String,
    pub file_name: String,
    pub file_size: u64,
    pub blake3: Option<String>,
    pub source: String,
    pub reason: String,
    pub yec_exists: bool,
}

impl From<&QuarantineRecord> for QuarantineEntry {
    fn from(r: &QuarantineRecord) -> Self {
        Self {
            id: r.id.clone(),
            quarantined_at: r.quarantined_at.clone(),
            original_path: r.original_path.clone(),
            file_name: r.file_name.clone(),
            file_size: r.file_size,
            blake3: r.blake3.clone(),
            source: r.source.clone(),
            reason: r.reason.clone(),
            yec_exists: Path::new(&r.yec_path).exists(),
        }
    }
}

pub struct QuarantineState {
    quarantine_dir: PathBuf,
    index_path: PathBuf,
    records: Mutex<Vec<QuarantineRecord>>,
}

impl QuarantineState {
    pub fn load(app_data_dir: PathBuf) -> Self {
        let quarantine_dir = app_data_dir.join(QUARANTINE_DIR);
        let index_path = app_data_dir.join(INDEX_FILE);
        let records: Vec<QuarantineRecord> = fs::read_to_string(&index_path)
            .ok()
            .and_then(|s| serde_json::from_str(&s).ok())
            .unwrap_or_default();
        Self {
            quarantine_dir,
            index_path,
            records: Mutex::new(records),
        }
    }

    fn save_locked(&self, records: &[QuarantineRecord]) {
        if let Some(parent) = self.index_path.parent() {
            let _ = fs::create_dir_all(parent);
        }
        if let Ok(json) = serde_json::to_string_pretty(records) {
            let _ = fs::write(&self.index_path, json);
        }
    }

    fn list_entries(&self) -> Vec<QuarantineEntry> {
        self.records
            .lock()
            .map(|r| r.iter().map(QuarantineEntry::from).collect())
            .unwrap_or_default()
    }
}

fn generate_random_passphrase() -> String {
    let mut bytes = [0u8; 32];
    rand::rng().fill_bytes(&mut bytes);
    hex::encode(bytes)
}

#[cfg(windows)]
fn terminate_pid_if_needed(pid: u32) {
    use std::os::windows::process::CommandExt;
    const CREATE_NO_WINDOW: u32 = 0x08000000;
    let _ = std::process::Command::new("taskkill")
        .args(["/PID", &pid.to_string(), "/F"])
        .creation_flags(CREATE_NO_WINDOW)
        .output();
    std::thread::sleep(std::time::Duration::from_millis(250));
}

#[cfg(not(windows))]
fn terminate_pid_if_needed(_pid: u32) {}

fn quarantine_file_internal(
    state: &QuarantineState,
    app: Option<&AppHandle>,
    file_path: String,
    source: String,
    reason: String,
    pid: Option<u32>,
) -> Result<QuarantineEntry> {
    let src = Path::new(&file_path);
    if !src.exists() || !src.is_file() {
        return Err(YeCryptError::InvalidPath(format!(
            "Target file not found: {file_path}"
        )));
    }

    if let Some(p) = pid {
        terminate_pid_if_needed(p);
    }

    let meta = fs::metadata(src)?;
    let file_size = meta.len();
    let file_name = src
        .file_name()
        .map(|n| n.to_string_lossy().to_string())
        .unwrap_or_else(|| "unknown.bin".into());
    let blake3 = hash_blake3(&file_path);
    let id = format!("q-{}-{}", chrono::Utc::now().timestamp_millis(), rand::rng().random::<u16>());

    fs::create_dir_all(&state.quarantine_dir)?;
    let yec_path = state.quarantine_dir.join(format!("{id}.yec"));
    let passphrase = generate_random_passphrase();

    let req = EncryptRequest {
        input_path: file_path.clone(),
        output_path: yec_path.to_string_lossy().to_string(),
        cipher: CipherSuite::XChaCha20Poly1305,
        key_mode: KeyMode::Passphrase,
        kdf_preset: KdfPreset::Standard,
        compress: true,
        compression_algo: Some(CompressionAlgo::Zstd),
        zstd_level: Some(ZstdLevel::Fast),
        passphrase: Some(passphrase.clone()),
        recipient_public_keys_b64: Vec::new(),
        keyfile_path: None,
        shred_original: true,
        shred_passes: 3,
        max_failed_attempts: 0,
        expires_at_unix: 0,
        shred_on_expiry: false,
        anonymize_metadata: false,
    };

    encrypt_to_binary(&req, |_| {})?;

    let now_str = chrono::Local::now().format("%Y-%m-%d %H:%M:%S").to_string();
    let record = QuarantineRecord {
        id,
        quarantined_at: now_str,
        original_path: file_path,
        file_name: file_name.clone(),
        file_size,
        blake3,
        source: source.clone(),
        reason: reason.clone(),
        yec_path: yec_path.to_string_lossy().to_string(),
        passphrase,
    };
    let entry = QuarantineEntry::from(&record);

    {
        let mut g = state
            .records
            .lock()
            .map_err(|_| YeCryptError::PqcError("Quarantine lock poisoned".into()))?;
        g.insert(0, record);
        state.save_locked(&g);
    }

    if let Some(app_handle) = app {
        crate::notify::notify(
            app_handle,
            crate::notify::Category::UnusualAccess,
            &format!("quarantine:{}", entry.id),
            "File Isolated in Quarantine",
            &format!("'{file_name}' ({source}) encrypted to .yec quarantine and original shredded."),
        );
    }

    Ok(entry)
}

#[tauri::command]
pub fn list_quarantine(state: State<'_, QuarantineState>) -> Vec<QuarantineEntry> {
    state.list_entries()
}

#[tauri::command]
pub async fn quarantine_file(
    app: AppHandle,
    file_path: String,
    source: String,
    reason: String,
    pid: Option<u32>,
) -> Result<QuarantineEntry> {
    tauri::async_runtime::spawn_blocking(move || {
        let state = app
            .try_state::<QuarantineState>()
            .ok_or_else(|| YeCryptError::InvalidPath("Quarantine state not initialized.".into()))?;
        quarantine_file_internal(&state, Some(&app), file_path, source, reason, pid)
    })
    .await
    .map_err(|e| YeCryptError::InvalidPath(e.to_string()))?
}

#[tauri::command]
pub async fn restore_quarantined_file(
    app: AppHandle,
    id: String,
    target_dir: Option<String>,
) -> Result<Vec<QuarantineEntry>> {
    tauri::async_runtime::spawn_blocking(move || {
        let state = app
            .try_state::<QuarantineState>()
            .ok_or_else(|| YeCryptError::InvalidPath("Quarantine state not initialized.".into()))?;

        let record = {
            let g = state
                .records
                .lock()
                .map_err(|_| YeCryptError::PqcError("Quarantine lock poisoned".into()))?;
            g.iter()
                .find(|r| r.id == id)
                .cloned()
                .ok_or_else(|| YeCryptError::InvalidPath("Quarantine entry not found.".into()))?
        };

        let out_dir = match target_dir {
            Some(d) if !d.trim().is_empty() => PathBuf::from(d),
            _ => Path::new(&record.original_path)
                .parent()
                .map(|p| p.to_path_buf())
                .ok_or_else(|| YeCryptError::InvalidPath("Cannot determine original directory.".into()))?,
        };
        fs::create_dir_all(&out_dir)?;

        let req = DecryptRequest {
            input_path: record.yec_path.clone(),
            output_dir: out_dir.to_string_lossy().to_string(),
            passphrase: Some(record.passphrase.clone()),
            key_id: None,
            key_passphrase: None,
            keyfile_path: None,
            selected_paths: None,
            allow_extreme_ratio: true,
        };
        decrypt_from_binary(&req, None, |_| {})?;

        let _ = fs::remove_file(&record.yec_path);

        let mut g = state
            .records
            .lock()
            .map_err(|_| YeCryptError::PqcError("Quarantine lock poisoned".into()))?;
        g.retain(|r| r.id != id);
        state.save_locked(&g);
        Ok(g.iter().map(QuarantineEntry::from).collect())
    })
    .await
    .map_err(|e| YeCryptError::InvalidPath(e.to_string()))?
}

#[tauri::command]
pub async fn delete_quarantined_file(app: AppHandle, id: String) -> Result<Vec<QuarantineEntry>> {
    tauri::async_runtime::spawn_blocking(move || {
        let state = app
            .try_state::<QuarantineState>()
            .ok_or_else(|| YeCryptError::InvalidPath("Quarantine state not initialized.".into()))?;

        let yec_path = {
            let g = state
                .records
                .lock()
                .map_err(|_| YeCryptError::PqcError("Quarantine lock poisoned".into()))?;
            g.iter()
                .find(|r| r.id == id)
                .map(|r| r.yec_path.clone())
        };

        if let Some(p) = yec_path {
            let path = Path::new(&p);
            if path.exists() {
                let _ = shred_file(path, 3);
            }
        }

        let mut g = state
            .records
            .lock()
            .map_err(|_| YeCryptError::PqcError("Quarantine lock poisoned".into()))?;
        g.retain(|r| r.id != id);
        state.save_locked(&g);
        Ok(g.iter().map(QuarantineEntry::from).collect())
    })
    .await
    .map_err(|e| YeCryptError::InvalidPath(e.to_string()))?
}
