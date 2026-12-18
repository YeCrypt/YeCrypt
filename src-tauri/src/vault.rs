use std::fs;
use std::path::PathBuf;
use std::sync::Mutex;

use crate::crypto::pqc::StoredKeyRecord;
use crate::crypto::types::KeyPairSummary;
use crate::error::{Result, YeCryptError};

pub struct KeyVault {
    file_path: PathBuf,
    records: Mutex<Vec<StoredKeyRecord>>,
}

impl KeyVault {
    pub fn load(app_data_dir: PathBuf) -> Result<Self> {
        fs::create_dir_all(&app_data_dir)?;
        let file_path = app_data_dir.join("vault_keys.json");
        let records = if file_path.exists() {
            let data = crate::at_rest::read_to_string(&file_path)?;
            serde_json::from_str::<Vec<StoredKeyRecord>>(&data).unwrap_or_default()
        } else {
            Vec::new()
        };

        Ok(Self {
            file_path,
            records: Mutex::new(records),
        })
    }

    fn save_locked(&self, records: &[StoredKeyRecord]) -> Result<()> {
        let json = serde_json::to_string_pretty(records)
            .map_err(|e| YeCryptError::Serialization(e.to_string()))?;
        crate::at_rest::write(&self.file_path, json)?;
        Ok(())
    }

    pub fn list(&self) -> Result<Vec<KeyPairSummary>> {
        let guard = self
            .records
            .lock()
            .map_err(|_| YeCryptError::InvalidKey("Failed to access key vault".into()))?;
        Ok(guard.iter().map(StoredKeyRecord::to_summary).collect())
    }

    pub fn add(&self, record: StoredKeyRecord) -> Result<KeyPairSummary> {
        let mut guard = self
            .records
            .lock()
            .map_err(|_| YeCryptError::InvalidKey("Failed to access key vault".into()))?;
        let summary = record.to_summary();
        guard.push(record);
        self.save_locked(&guard)?;
        Ok(summary)
    }

    pub fn get(&self, id: &str) -> Result<StoredKeyRecord> {
        let guard = self
            .records
            .lock()
            .map_err(|_| YeCryptError::InvalidKey("Failed to access key vault".into()))?;
        guard
            .iter()
            .find(|r| r.id == id)
            .cloned()
            .ok_or_else(|| YeCryptError::InvalidKey("Key not found in vault".into()))
    }

    pub fn delete(&self, id: &str) -> Result<()> {
        let mut guard = self
            .records
            .lock()
            .map_err(|_| YeCryptError::InvalidKey("Failed to access key vault".into()))?;
        let before = guard.len();
        guard.retain(|r| r.id != id);
        if guard.len() == before {
            return Err(YeCryptError::InvalidKey("Key not found".into()));
        }
        self.save_locked(&guard)?;
        Ok(())
    }

    pub fn clear_all(&self) -> Result<usize> {
        let mut guard = self
            .records
            .lock()
            .map_err(|_| YeCryptError::InvalidKey("Failed to access key vault".into()))?;
        let count = guard.len();
        guard.clear();
        self.save_locked(&guard)?;
        Ok(count)
    }

    pub fn snapshot(&self) -> Result<Vec<StoredKeyRecord>> {
        let guard = self
            .records
            .lock()
            .map_err(|_| YeCryptError::InvalidKey("Failed to access key vault".into()))?;
        Ok(guard.clone())
    }

    pub fn restore(&self, incoming: Vec<StoredKeyRecord>, merge: bool) -> Result<usize> {
        let mut guard = self
            .records
            .lock()
            .map_err(|_| YeCryptError::InvalidKey("Failed to access key vault".into()))?;
        if !merge {
            *guard = incoming;
        } else {
            for rec in incoming {
                if !guard.iter().any(|r| r.id == rec.id) {
                    guard.push(rec);
                }
            }
        }
        self.save_locked(&guard)?;
        Ok(guard.len())
    }
}
