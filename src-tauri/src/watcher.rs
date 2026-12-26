use std::collections::{HashMap, HashSet};
use std::fs;
use std::io::Read;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::{Duration, UNIX_EPOCH};

use serde::{Deserialize, Serialize};
use zeroize::Zeroizing;

use crate::cloud_sync::{upload_bytes_to_cloud, CloudProvider, CloudSyncStore};
use crate::crypto::container::encrypt_to_binary;
use crate::crypto::types::{CipherSuite, CompressionAlgo, EncryptRequest, KdfPreset, KeyMode};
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
    #[serde(default)]
    pub profile_name: Option<String>,
    #[serde(default)]
    pub ignore_extensions: Vec<String>,
    #[serde(default)]
    pub cloud_provider: Option<CloudProvider>,
    #[serde(default)]
    pub cloud_folder: Option<String>,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct WatchEvent {
    pub timestamp: String,
    pub source_name: String,
    pub output_path: String,
    pub encrypted_size: u64,
    pub shredded: bool,
    pub cloud_provider: Option<CloudProvider>,
    pub cloud_remote_name: Option<String>,
    pub blake3: String,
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

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct WatchRuleStatus {
    pub id: String,
    pub profile_name: Option<String>,
    pub active: bool,
    pub watch_dir: String,
    pub output_dir: Option<String>,
    pub key_mode: KeyMode,
    pub cipher: CipherSuite,
    pub recipient_count: usize,
    pub ignore_extensions: Vec<String>,
    pub shred_original: bool,
    pub cloud_provider: Option<CloudProvider>,
    pub cloud_folder: Option<String>,
    pub skipped_unchanged_count: u64,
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
    blake3_cache: HashMap<String, String>,
    pending_sizes: HashMap<String, u64>,
    skipped_unchanged_count: u64,
    processed_count: u64,
    last_error: Option<String>,
    recent_events: Vec<WatchEvent>,
}

pub struct WatchFolderState {
    watchers: Arc<Mutex<HashMap<String, Arc<Mutex<WatchRuntime>>>>>,
}

impl WatchFolderState {
    pub fn new_and_spawn(history: OperationHistory, cloud: CloudSyncStore) -> Self {
        let watchers: Arc<Mutex<HashMap<String, Arc<Mutex<WatchRuntime>>>>> =
            Arc::new(Mutex::new(HashMap::new()));
        let w_clone = Arc::clone(&watchers);
        std::thread::spawn(move || loop {
            std::thread::sleep(Duration::from_secs(2));
            let runtimes: Vec<Arc<Mutex<WatchRuntime>>> = {
                let Ok(guard) = w_clone.lock() else {
                    continue;
                };
                guard.values().map(Arc::clone).collect()
            };
            for rt in runtimes {
                let _ = process_watch_cycle(&rt, Some(&history), Some(&cloud));
            }
        });
        Self { watchers }
    }

    pub fn list_rules(&self) -> Vec<WatchRuleStatus> {
        let Ok(guard) = self.watchers.lock() else {
            return Vec::new();
        };
        let mut out = Vec::new();
        for (id, rt_arc) in guard.iter() {
            let Ok(rt) = rt_arc.lock() else {
                continue;
            };
            let Some(ref cfg) = rt.config else {
                continue;
            };
            out.push(WatchRuleStatus {
                id: id.clone(),
                profile_name: cfg.profile_name.clone(),
                active: rt.active,
                watch_dir: cfg.watch_dir.clone(),
                output_dir: cfg.output_dir.clone(),
                key_mode: cfg.key_mode,
                cipher: cfg.cipher,
                recipient_count: cfg.recipient_public_keys.len(),
                ignore_extensions: cfg.ignore_extensions.clone(),
                shred_original: cfg.shred_original,
                cloud_provider: cfg.cloud_provider,
                cloud_folder: cfg.cloud_folder.clone(),
                skipped_unchanged_count: rt.skipped_unchanged_count,
                processed_count: rt.processed_count,
                last_error: rt.last_error.clone(),
                recent_events: rt.recent_events.clone(),
            });
        }
        out.sort_by(|a, b| a.id.cmp(&b.id));
        out
    }

    pub fn status(&self) -> WatchStatus {
        let rules = self.list_rules();
        if rules.is_empty() {
            return WatchStatus {
                active: false,
                watch_dir: None,
                output_dir: None,
                processed_count: 0,
                last_error: None,
                recent_events: Vec::new(),
            };
        }
        let active = rules.iter().any(|r| r.active);
        let first = rules.iter().find(|r| r.active).unwrap_or(&rules[0]);
        let mut events: Vec<WatchEvent> = rules.iter().flat_map(|r| r.recent_events.clone()).collect();
        events.sort_by(|a, b| b.timestamp.cmp(&a.timestamp));
        events.truncate(25);
        WatchStatus {
            active,
            watch_dir: Some(first.watch_dir.clone()),
            output_dir: first.output_dir.clone(),
            processed_count: rules.iter().map(|r| r.processed_count).sum(),
            last_error: rules.iter().find_map(|r| r.last_error.clone()),
            recent_events: events,
        }
    }

    pub fn start_rule(&self, id: Option<String>, mut req: StartWatchRequest) -> Result<Vec<WatchRuleStatus>> {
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

        req.ignore_extensions = req
            .ignore_extensions
            .into_iter()
            .map(|e| e.trim().trim_start_matches('.').to_ascii_lowercase())
            .filter(|e| !e.is_empty())
            .collect();

        let rule_id = id
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty())
            .unwrap_or_else(|| format!("watch_{}", chrono::Utc::now().timestamp_millis()));

        let pass = req.passphrase.take().map(Zeroizing::new);
        let rt_arc = {
            let mut guard = self
                .watchers
                .lock()
                .map_err(|_| YeCryptError::PqcError("Watch lock poisoned".into()))?;
            Arc::clone(
                guard
                    .entry(rule_id)
                    .or_insert_with(|| Arc::new(Mutex::new(WatchRuntime::default()))),
            )
        };
        {
            let mut rt = rt_arc
                .lock()
                .map_err(|_| YeCryptError::PqcError("Watch rule lock poisoned".into()))?;
            rt.active = true;
            rt.config = Some(req);
            rt.passphrase_zeroized = pass;
            rt.processed.clear();
            rt.pending_sizes.clear();
            rt.last_error = None;
        }
        Ok(self.list_rules())
    }

    pub fn stop_rule(&self, id: &str) -> Vec<WatchRuleStatus> {
        if let Ok(guard) = self.watchers.lock() {
            if let Some(rt_arc) = guard.get(id) {
                if let Ok(mut rt) = rt_arc.lock() {
                    rt.active = false;
                    rt.passphrase_zeroized = None;
                }
            }
        }
        self.list_rules()
    }

    pub fn remove_rule(&self, id: &str) -> Vec<WatchRuleStatus> {
        if let Ok(mut guard) = self.watchers.lock() {
            if let Some(rt_arc) = guard.remove(id) {
                if let Ok(mut rt) = rt_arc.lock() {
                    rt.active = false;
                    rt.passphrase_zeroized = None;
                }
            }
        }
        self.list_rules()
    }

    pub fn start(&self, req: StartWatchRequest) -> Result<WatchStatus> {
        self.start_rule(Some("default".into()), req)?;
        Ok(self.status())
    }

    pub fn stop(&self) -> WatchStatus {
        if let Ok(guard) = self.watchers.lock() {
            for rt_arc in guard.values() {
                if let Ok(mut rt) = rt_arc.lock() {
                    rt.active = false;
                    rt.passphrase_zeroized = None;
                }
            }
        }
        self.status()
    }
}

fn should_ignore_file(path: &Path, custom_ignore_exts: &[String]) -> bool {
    let Some(name) = path.file_name().and_then(|n| n.to_str()) else {
        return true;
    };
    let lower = name.to_ascii_lowercase();
    if name.starts_with('.') || name.starts_with('~') {
        return true;
    }
    if lower.ends_with(".yec")
        || lower.ends_with(".bin")
        || lower.ends_with(".yesig")
        || lower.ends_with(".yec-backup")
        || lower.ends_with(".tmp")
        || lower.ends_with(".crdownload")
        || lower.ends_with(".part")
        || lower.contains(".yec.part")
    {
        return true;
    }
    custom_ignore_exts
        .iter()
        .any(|ext| lower.ends_with(&format!(".{ext}")))
}

fn compute_file_blake3(path: &Path) -> Result<String> {
    let mut file = fs::File::open(path)?;
    let mut hasher = blake3::Hasher::new();
    let mut buf = [0u8; 65_536];
    loop {
        let n = file.read(&mut buf)?;
        if n == 0 {
            break;
        }
        hasher.update(&buf[..n]);
    }
    Ok(hasher.finalize().to_hex().to_string())
}

fn process_watch_cycle(
    runtime: &Arc<Mutex<WatchRuntime>>,
    history: Option<&OperationHistory>,
    cloud: Option<&CloudSyncStore>,
) -> Result<()> {
    let (cfg, pass, processed_snap, b3_cache_snap, prev_sizes) = {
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
            guard.blake3_cache.clone(),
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
        if !path.is_file() || should_ignore_file(&path, &cfg.ignore_extensions) {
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

        // Skip unchanged content via BLAKE3 cache (prevents redundant re-encrypt/re-upload)
        let source_b3 = match compute_file_blake3(&path) {
            Ok(h) => h,
            Err(_) => continue,
        };
        if !cfg.shred_original && b3_cache_snap.get(&path_str).map(|s| s == &source_b3).unwrap_or(false) {
            if let Ok(mut guard) = runtime.lock() {
                guard.processed.insert(key);
                guard.skipped_unchanged_count += 1;
            }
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
        if out_path.exists() && cfg.cloud_provider.is_none() {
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
            compression_algo: if cfg.compress { Some(CompressionAlgo::Zstd) } else { None },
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
                let mut synced_provider: Option<CloudProvider> = None;
                let mut synced_remote: Option<String> = None;

                if let Some(store) = cloud {
                    let target_provider = cfg.cloud_provider.or_else(|| {
                        store.get_auto_sync_config().ok().and_then(|auto_cfg| {
                            if auto_cfg.enabled && auto_cfg.sync_watch_folder {
                                Some(auto_cfg.provider)
                            } else {
                                None
                            }
                        })
                    });
                    if let Some(provider) = target_provider {
                        if let Ok(bytes) = fs::read(&res.output_path) {
                            let base_name = Path::new(&res.output_path)
                                .file_name()
                                .and_then(|n| n.to_str())
                                .unwrap_or("watched.yec");
                            let folder = cfg
                                .cloud_folder
                                .as_deref()
                                .map(|s| s.trim_matches('/').trim())
                                .filter(|s| !s.is_empty());
                            let remote_name = match folder {
                                Some(f) => format!("{f}/{base_name}"),
                                None => base_name.to_string(),
                            };
                            match upload_bytes_to_cloud(store, provider, &remote_name, bytes) {
                                Ok(item) => {
                                    synced_provider = Some(provider);
                                    synced_remote = Some(remote_name.clone());
                                    if let Some(hist) = history {
                                        hist.record(
                                            "Watch Folder Cloud Sync",
                                            &item.name,
                                            None,
                                            &format!(
                                                "{} · {} bytes (BLAKE3: {}…)",
                                                provider.label(),
                                                item.size,
                                                &source_b3[..12]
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
                if let Ok(mut guard) = runtime.lock() {
                    if !cfg.shred_original {
                        guard.processed.insert(key);
                        guard.blake3_cache.insert(path_str, source_b3.clone());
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
                            cloud_provider: synced_provider,
                            cloud_remote_name: synced_remote,
                            blake3: source_b3,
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
                profile_name: None,
                ignore_extensions: vec![],
                cloud_provider: None,
                cloud_folder: None,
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
