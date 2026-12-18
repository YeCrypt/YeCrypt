use std::fs::{self, File};
use std::io::Read;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};

use rand::rngs::SysRng;
use rand_core::{Rng as _, UnwrapErr};
use serde::{Deserialize, Serialize};
use sha3::{Digest, Sha3_256};

use crate::error::{Result, YeCryptError};

const MAX_HISTORY_ENTRIES: usize = 200;

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct HistoryEntry {
    pub id: String,
    pub timestamp: String,
    pub operation: String,
    pub target_name: String,
    pub output_path: Option<String>,
    pub sha3_256: Option<String>,
    pub details: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
struct HistoryDiskState {
    enabled: bool,
    entries: Vec<HistoryEntry>,
}

impl Default for HistoryDiskState {
    fn default() -> Self {
        Self {
            enabled: true,
            entries: Vec::new(),
        }
    }
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct HistorySnapshot {
    pub enabled: bool,
    pub entries: Vec<HistoryEntry>,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct HistoryVerifyResult {
    pub exists: bool,
    pub matches: bool,
    pub current_sha3_256: Option<String>,
    pub current_size: Option<u64>,
}

#[derive(Clone)]
pub struct OperationHistory {
    path: PathBuf,
    state: Arc<Mutex<HistoryDiskState>>,
}

impl OperationHistory {
    pub fn load_or_init(path: PathBuf) -> Result<Self> {
        if let Some(parent) = path.parent() {
            fs::create_dir_all(parent)?;
        }
        let state = if path.exists() {
            let raw = crate::at_rest::read_to_string(&path)?;
            serde_json::from_str::<HistoryDiskState>(&raw).unwrap_or_default()
        } else {
            HistoryDiskState::default()
        };
        Ok(Self {
            path,
            state: Arc::new(Mutex::new(state)),
        })
    }

    fn persist(&self, state: &HistoryDiskState) -> Result<()> {
        let json = serde_json::to_string_pretty(state)
            .map_err(|e| YeCryptError::Serialization(e.to_string()))?;
        crate::at_rest::write(&self.path, json)?;
        Ok(())
    }

    pub fn snapshot(&self) -> Result<HistorySnapshot> {
        let guard = self
            .state
            .lock()
            .map_err(|_| YeCryptError::PqcError("History lock poisoned".into()))?;
        Ok(HistorySnapshot {
            enabled: guard.enabled,
            entries: guard.entries.clone(),
        })
    }

    pub fn set_enabled(&self, enabled: bool) -> Result<HistorySnapshot> {
        let mut guard = self
            .state
            .lock()
            .map_err(|_| YeCryptError::PqcError("History lock poisoned".into()))?;
        guard.enabled = enabled;
        self.persist(&guard)?;
        Ok(HistorySnapshot {
            enabled: guard.enabled,
            entries: guard.entries.clone(),
        })
    }

    pub fn clear(&self) -> Result<HistorySnapshot> {
        let mut guard = self
            .state
            .lock()
            .map_err(|_| YeCryptError::PqcError("History lock poisoned".into()))?;
        guard.entries.clear();
        self.persist(&guard)?;
        Ok(HistorySnapshot {
            enabled: guard.enabled,
            entries: Vec::new(),
        })
    }

    pub fn record(
        &self,
        operation: &str,
        target_name: &str,
        output_path: Option<&str>,
        details: &str,
    ) {
        let Ok(mut guard) = self.state.lock() else {
            return;
        };
        if !guard.enabled {
            return;
        }
        let sha3_256 = output_path.and_then(|p| compute_sha3_256_file(Path::new(p)).ok());
        let mut id_bytes = [0u8; 8];
        UnwrapErr(SysRng).fill_bytes(&mut id_bytes);
        let entry = HistoryEntry {
            id: hex::encode(id_bytes),
            timestamp: chrono::Utc::now().to_rfc3339(),
            operation: operation.to_string(),
            target_name: target_name.to_string(),
            output_path: output_path.map(|s| s.to_string()),
            sha3_256,
            details: details.to_string(),
        };
        guard.entries.insert(0, entry);
        if guard.entries.len() > MAX_HISTORY_ENTRIES {
            guard.entries.truncate(MAX_HISTORY_ENTRIES);
        }
        let _ = self.persist(&guard);
    }
}

pub fn compute_sha3_256_file(path: &Path) -> Result<String> {
    let mut file = File::open(path)?;
    let mut hasher = Sha3_256::new();
    let mut buf = [0u8; 64 * 1024];
    loop {
        let n = file.read(&mut buf)?;
        if n == 0 {
            break;
        }
        hasher.update(&buf[..n]);
    }
    Ok(hex::encode(hasher.finalize()))
}

pub fn verify_history_output(
    output_path: &Path,
    expected_sha3_256: &str,
) -> Result<HistoryVerifyResult> {
    if !output_path.exists() {
        return Ok(HistoryVerifyResult {
            exists: false,
            matches: false,
            current_sha3_256: None,
            current_size: None,
        });
    }
    let meta = fs::metadata(output_path)?;
    let actual = compute_sha3_256_file(output_path)?;
    let matches = actual.eq_ignore_ascii_case(expected_sha3_256.trim());
    Ok(HistoryVerifyResult {
        exists: true,
        matches,
        current_sha3_256: Some(actual),
        current_size: Some(meta.len()),
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::UNIX_EPOCH;

    #[test]
    fn history_record_verify_toggle_and_clear() {
        let dir = std::env::temp_dir().join(format!(
            "yecrypt_hist_test_{}",
            std::time::SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        fs::create_dir_all(&dir).unwrap();
        let out_file = dir.join("sample.yec");
        fs::write(&out_file, b"encrypted-bytes-abc").unwrap();

        let hist = OperationHistory::load_or_init(dir.join("operation_history.json")).unwrap();
        hist.record(
            "Encrypt",
            "secret.txt",
            Some(&out_file.display().to_string()),
            "ML-KEM-1024",
        );

        let snap = hist.snapshot().unwrap();
        assert!(snap.enabled);
        assert_eq!(snap.entries.len(), 1);
        let hash = snap.entries[0].sha3_256.clone().expect("sha3_256 computed");

        let ok = verify_history_output(&out_file, &hash).unwrap();
        assert!(ok.exists && ok.matches);

        // Tamper file -> verify detects mismatch
        fs::write(&out_file, b"tampered-bytes").unwrap();
        let bad = verify_history_output(&out_file, &hash).unwrap();
        assert!(bad.exists && !bad.matches);

        // Disable recording -> new record ignored
        hist.set_enabled(false).unwrap();
        hist.record("Decrypt", "x", None, "ignored");
        assert_eq!(hist.snapshot().unwrap().entries.len(), 1);

        // Clear
        let cleared = hist.clear().unwrap();
        assert_eq!(cleared.entries.len(), 0);

        let _ = fs::remove_dir_all(&dir);
    }
}
