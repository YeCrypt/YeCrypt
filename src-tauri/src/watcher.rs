use std::collections::{HashMap, HashSet};
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::{Duration, UNIX_EPOCH};

use serde::{Deserialize, Serialize};
use zeroize::Zeroizing;

use crate::cloud_sync::{upload_bytes_to_cloud, CloudSyncStore};
use crate::crypto::container::encrypt_to_binary;
use crate::crypto::types::{CipherSuite, EncryptRequest, KdfPreset, KeyMode};
use crate::error::{Result, YeCryptError};
use crate::history::OperationHistory;

#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct StartWatchRequest {
    pub watch_dir: String,
    pub output_dir: Option<String>,
    pub extension: String,
    pub cipher: CipherSuite,
    pub key_mode: KeyMode,
    pub kdf_preset: KdfPreset,
    pub passphrase: Option<String>,
    pub recipient_public_keys: Vec<String>,
    pub compress: bool,
    pub shred_original: bool,
    pub shred_passes: u8,
    pub max_failed_attempts: u8,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct WatchEvent {
    pub timestamp: String,
    pub source_name: String,
    pub output_path: String,
    pub encrypted_size: u64,
    pub shredded: bool,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct WatchStatus {
    pub active: bool,
    pub watch_dir: Option<String>,
    pub output_dir: Option<String>,
    pub processed_count: u64,
    pub last_error: Option<String>,
    pub recent_events: Vec<WatchEvent>,
}

#[derive(Default)]
struct WatchRuntime {
    active: bool,
    config: Option<StartWatchRequest>,
    passphrase_zeroized: Option<Zeroizing<String>>,
    processed: HashSet<String>,
    pending_sizes: HashMap<String, u64>,
    processed_count: u64,
    last_error: Option<String>,
    recent_events: Vec<WatchEvent>,
}

pub struct WatchFolderState {
    runtime: Arc<Mutex<WatchRuntime>>,
}

impl WatchFolderState {
    pub fn new_and_spawn(history: OperationHistory, cloud: CloudSyncStore) -> Self {
        let runtime = Arc::new(Mutex::new(WatchRuntime::default()));
        let rt_clone = Arc::clone(&runtime);
        std::thread::spawn(move || loop {
            std::thread::sleep(Duration::from_secs(2));
            let _ = process_watch_cycle(&rt_clone, Some(&history), Some(&cloud));
        });
        Self { runtime }
    }

    pub fn status(&self) -> WatchStatus {
        let guard = self.runtime.lock().unwrap();
        WatchStatus {
            active: guard.active,
            watch_dir: guard.config.as_ref().map(|c| c.watch_dir.clone()),
            output_dir: guard
                .config
                .as_ref()
                .and_then(|c| c.output_dir.clone()),
            processed_count: guard.processed_count,
            last_error: guard.last_error.clone(),
            recent_events: guard.recent_events.clone(),
        }
    }

    pub fn start(&self, mut req: StartWatchRequest) -> Result<WatchStatus> {
        let watch_path = Path::new(&req.watch_dir);
        if !watch_path.is_dir() {
            return Err(YeCryptError::InvalidPath(
                "Watch folder does not exist or is not a directory.".into(),
            ));
        }
        if let Some(ref out) = req.output_dir {
            if !out.trim().is_empty() {
                fs::create_dir_all(out)?;
            } else {
                req.output_dir = None;
            }
        }
        if req.key_mode == KeyMode::PqcHybrid && req.recipient_public_keys.is_empty() {
            return Err(YeCryptError::InvalidKey(
                "Select at least one ML-KEM-1024 recipient key for PqcHybrid mode.".into(),
            ));
        }
        if matches!(req.key_mode, KeyMode::Passphrase | KeyMode::DualFactor)
            && req
                .passphrase
                .as_deref()
                .map(|p| p.len() < 4)
                .unwrap_or(true)
        {
            return Err(YeCryptError::InvalidKey(
                "Passphrase must be at least 4 characters for the selected key mode.".into(),
            ));
        }

        let pass = req.passphrase.take().map(Zeroizing::new);
        {
            let mut guard = self
                .runtime
                .lock()
                .map_err(|_| YeCryptError::PqcError("Watch lock poisoned".into()))?;
            guard.active = true;
            guard.config = Some(req);
            guard.passphrase_zeroized = pass;
            guard.processed.clear();
            guard.pending_sizes.clear();
            guard.last_error = None;
        }
        Ok(self.status())
    }

    pub fn stop(&self) -> WatchStatus {
        if let Ok(mut guard) = self.runtime.lock() {
            guard.active = false;
            guard.passphrase_zeroized = None;
        }
        self.status()
    }
}

fn should_ignore_file(path: &Path) -> bool {
    let Some(name) = path.file_name().and_then(|n| n.to_str()) else {
        return true;
    };
    let lower = name.to_ascii_lowercase();
    if name.starts_with('.') || name.starts_with('~') {
        return true;
    }
    lower.ends_with(".yec")
        || lower.ends_with(".bin")
        || lower.ends_with(".yesig")
        || lower.ends_with(".yec-backup")
        || lower.ends_with(".tmp")
        || lower.ends_with(".crdownload")
        || lower.ends_with(".part")
        || lower.contains(".yec.part")
}

fn process_watch_cycle(
    runtime: &Arc<Mutex<WatchRuntime>>,
    history: Option<&OperationHistory>,
    cloud: Option<&CloudSyncStore>,
) -> Result<()> {
    let (cfg, pass, processed_snap, prev_sizes) = {
        let guard = runtime
            .lock()
            .map_err(|_| YeCryptError::PqcError("Watch lock poisoned".into()))?;
        if !guard.active {
            return Ok(());
        }
        let Some(cfg) = guard.config.clone() else {
            return Ok(());
        };
        (
            cfg,
            guard.passphrase_zeroized.as_ref().map(|z| z.to_string()),
            guard.processed.clone(),
            guard.pending_sizes.clone(),
        )
    };

    let watch_dir = PathBuf::from(&cfg.watch_dir);
    let out_dir = cfg
        .output_dir
        .as_deref()
        .map(PathBuf::from)
        .unwrap_or_else(|| watch_dir.clone());

    let read_dir = match fs::read_dir(&watch_dir) {
        Ok(rd) => rd,
        Err(e) => {
            if let Ok(mut guard) = runtime.lock() {
                guard.last_error = Some(e.to_string());
            }
            return Ok(());
        }
    };

    let mut next_sizes: HashMap<String, u64> = HashMap::new();
    for entry in read_dir.flatten() {
        let path = entry.path();
        if !path.is_file() || should_ignore_file(&path) {
            continue;
        }
        let Ok(meta) = entry.metadata() else {
            continue;
        };
        let size = meta.len();
        let mod_ns = meta
            .modified()
            .ok()
            .and_then(|t| t.duration_since(UNIX_EPOCH).ok())
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        let key = format!("{}|{mod_ns}|{size}", path.display());
        if processed_snap.contains(&key) {
            continue;
        }

        // Wait one cycle for newly copied files so size stabilizes
        let path_str = path.display().to_string();
        if prev_sizes.get(&path_str).copied() != Some(size) {
            next_sizes.insert(path_str, size);
            continue;
        }

        let file_name = path
            .file_name()
            .and_then(|n| n.to_str())
            .unwrap_or("file");
        let ext = if cfg.extension == ".bin" {
            ".bin"
        } else {
            ".yec"
        };
        let mut out_path = out_dir.join(format!("{file_name}{ext}"));
        if out_path.exists() {
            let stamp = chrono::Utc::now().timestamp_millis();
            out_path = out_dir.join(format!("{file_name}_{stamp}{ext}"));
        }

        let enc_req = EncryptRequest {
            input_path: path_str.clone(),
            output_path: out_path.display().to_string(),
            cipher: cfg.cipher,
            key_mode: cfg.key_mode,
            kdf_preset: cfg.kdf_preset,
            passphrase: pass.clone(),
            recipient_public_keys_b64: cfg.recipient_public_keys.clone(),
            keyfile_path: None,
            compress: cfg.compress,
            shred_original: cfg.shred_original,
            shred_passes: cfg.shred_passes,
            max_failed_attempts: cfg.max_failed_attempts,
            expires_at_unix: 0,
            shred_on_expiry: false,
            compression_algo: None,
            zstd_level: None,
            anonymize_metadata: false,
        };

        match encrypt_to_binary(&enc_req, |_| {}) {
            Ok(res) => {
                if let Some(hist) = history {
                    hist.record(
                        "Watch Folder",
                        file_name,
                        Some(&res.output_path),
                        &format!("{:?} · {} bytes", cfg.cipher, res.output_size),
                    );
                }
                if let Some(store) = cloud {
                    if let Ok(auto_cfg) = store.get_auto_sync_config() {
                        if auto_cfg.enabled && auto_cfg.sync_watch_folder {
                            if let Ok(bytes) = fs::read(&res.output_path) {
                                let remote_name = Path::new(&res.output_path)
                                    .file_name()
                                    .and_then(|n| n.to_str())
                                    .unwrap_or("watched.yec")
                                    .to_string();
                                match upload_bytes_to_cloud(
                                    store,
                                    auto_cfg.provider,
                                    &remote_name,
                                    bytes,
                                ) {
                                    Ok(item) => {
                                        if let Some(hist) = history {
                                            hist.record(
                                                "Watch Folder Cloud Sync",
                                                &item.name,
                                                None,
                                                &format!(
                                                    "{} · {} bytes",
                                                    auto_cfg.provider.label(),
                                                    item.size
                                                ),
                                            );
                                        }
                                    }
                                    Err(e) => {
                                        if let Ok(mut guard) = runtime.lock() {
                                            guard.last_error = Some(format!("Cloud upload failed: {e}"));
                                        }
                                    }
                                }
                            }
                        }
                    }
                }
                if let Ok(mut guard) = runtime.lock() {
                    if !cfg.shred_original {
                        guard.processed.insert(key);
                    }
                    guard.processed_count += 1;
                    guard.last_error = None;
                    guard.recent_events.insert(
                        0,
                        WatchEvent {
                            timestamp: chrono::Utc::now().to_rfc3339(),
                            source_name: file_name.to_string(),
                            output_path: res.output_path,
                            encrypted_size: res.output_size,
                            shredded: cfg.shred_original,
                        },
                    );
                    if guard.recent_events.len() > 25 {
                        guard.recent_events.truncate(25);
                    }
                }
            }
            Err(e) => {
                if let Ok(mut guard) = runtime.lock() {
                    guard.last_error = Some(format!("{file_name}: {e}"));
                }
            }
        }
    }

    if let Ok(mut guard) = runtime.lock() {
        guard.pending_sizes = next_sizes;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn watch_folder_auto_encrypts_and_shreds_file() {
        let dir = std::env::temp_dir().join(format!(
            "yecrypt_watch_test_{}",
            std::time::SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        fs::create_dir_all(&dir).unwrap();

        let runtime = Arc::new(Mutex::new(WatchRuntime::default()));
        {
            let mut guard = runtime.lock().unwrap();
            guard.active = true;
            guard.passphrase_zeroized = Some(Zeroizing::new("watch-pass-123".into()));
            guard.config = Some(StartWatchRequest {
                watch_dir: dir.display().to_string(),
                output_dir: None,
                extension: ".yec".into(),
                cipher: CipherSuite::XChaCha20Poly1305,
                key_mode: KeyMode::Passphrase,
                kdf_preset: KdfPreset::Standard,
                passphrase: None,
                recipient_public_keys: vec![],
                compress: true,
                shred_original: true,
                shred_passes: 1,
                max_failed_attempts: 0,
            });
        }

        let target = dir.join("invoice.txt");
        fs::write(&target, b"confidential invoice data").unwrap();

        // Cycle 1 records size stability; Cycle 2 encrypts + shreds
        process_watch_cycle(&runtime, None, None).unwrap();
        assert!(target.exists());
        process_watch_cycle(&runtime, None, None).unwrap();

        assert!(!target.exists());
        assert!(dir.join("invoice.txt.yec").exists());
        assert_eq!(runtime.lock().unwrap().processed_count, 1);

        let _ = fs::remove_dir_all(&dir);
    }
}
