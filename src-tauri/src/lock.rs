use std::fs;
use std::path::PathBuf;
use std::sync::Mutex;

use base64::{engine::general_purpose::STANDARD as B64, Engine as _};
use rand::rngs::SysRng;
use rand_core::{Rng as _, UnwrapErr};
use serde::{Deserialize, Serialize};

use crate::crypto::kdf::derive_argon2id;
use crate::error::{Result, YeCryptError};

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct LockConfigPublic {
    pub enabled: bool,
    pub timeout_minutes: u32,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct LockConfigStored {
    enabled: bool,
    timeout_minutes: u32,
    salt_b64: String,
    hash_b64: String,
}

pub struct MasterLockState {
    file_path: PathBuf,
    config: Mutex<Option<LockConfigStored>>,
}

impl MasterLockState {
    pub fn load(app_data_dir: PathBuf) -> Result<Self> {
        fs::create_dir_all(&app_data_dir)?;
        let file_path = app_data_dir.join("master_lock.json");
        let config = if file_path.exists() {
            let raw = fs::read_to_string(&file_path)?;
            serde_json::from_str::<LockConfigStored>(&raw).ok()
        } else {
            None
        };
        Ok(Self {
            file_path,
            config: Mutex::new(config),
        })
    }

    pub fn status(&self) -> Result<LockConfigPublic> {
        let guard = self
            .config
            .lock()
            .map_err(|_| YeCryptError::InvalidKey("Failed to read lock state".into()))?;
        match &*guard {
            Some(c) => Ok(LockConfigPublic {
                enabled: c.enabled,
                timeout_minutes: c.timeout_minutes,
            }),
            None => Ok(LockConfigPublic {
                enabled: false,
                timeout_minutes: 5,
            }),
        }
    }

    pub fn set_lock(&self, passphrase: &str, timeout_minutes: u32) -> Result<LockConfigPublic> {
        if passphrase.len() < 4 {
            return Err(YeCryptError::InvalidKey(
                "Master lock passphrase must be at least 4 characters".into(),
            ));
        }

        let mut salt = [0u8; 32];
        UnwrapErr(SysRng).fill_bytes(&mut salt);
        let derived = derive_argon2id(passphrase, &salt, 65_536, 3, 4)?;

        let stored = LockConfigStored {
            enabled: true,
            timeout_minutes: timeout_minutes.max(1),
            salt_b64: B64.encode(salt),
            hash_b64: B64.encode(*derived),
        };
        let json = serde_json::to_string_pretty(&stored)
            .map_err(|e| YeCryptError::Serialization(e.to_string()))?;
        fs::write(&self.file_path, json)?;

        let mut guard = self
            .config
            .lock()
            .map_err(|_| YeCryptError::InvalidKey("Failed to save lock state".into()))?;
        *guard = Some(stored.clone());

        Ok(LockConfigPublic {
            enabled: true,
            timeout_minutes: stored.timeout_minutes,
        })
    }

    pub fn update_timeout(&self, timeout_minutes: u32) -> Result<LockConfigPublic> {
        let mut guard = self
            .config
            .lock()
            .map_err(|_| YeCryptError::InvalidKey("Failed to update lock state".into()))?;
        if let Some(cfg) = guard.as_mut() {
            cfg.timeout_minutes = timeout_minutes.max(1);
            let json = serde_json::to_string_pretty(cfg)
                .map_err(|e| YeCryptError::Serialization(e.to_string()))?;
            fs::write(&self.file_path, json)?;
            return Ok(LockConfigPublic {
                enabled: cfg.enabled,
                timeout_minutes: cfg.timeout_minutes,
            });
        }
        Ok(LockConfigPublic {
            enabled: false,
            timeout_minutes: timeout_minutes.max(1),
        })
    }

    pub fn disable(&self, passphrase: &str) -> Result<LockConfigPublic> {
        if !self.verify(passphrase)? {
            return Err(YeCryptError::AuthenticationFailed);
        }
        let mut guard = self
            .config
            .lock()
            .map_err(|_| YeCryptError::InvalidKey("Failed to disable lock".into()))?;
        *guard = None;
        if self.file_path.exists() {
            let _ = fs::remove_file(&self.file_path);
        }
        Ok(LockConfigPublic {
            enabled: false,
            timeout_minutes: 5,
        })
    }

    pub fn verify(&self, passphrase: &str) -> Result<bool> {
        let guard = self
            .config
            .lock()
            .map_err(|_| YeCryptError::InvalidKey("Failed to verify lock".into()))?;
        let Some(cfg) = &*guard else {
            return Ok(true);
        };
        let salt_vec = B64
            .decode(&cfg.salt_b64)
            .map_err(|e| YeCryptError::InvalidKey(e.to_string()))?;
        let expected = B64
            .decode(&cfg.hash_b64)
            .map_err(|e| YeCryptError::InvalidKey(e.to_string()))?;
        if salt_vec.len() != 32 || expected.len() != 32 {
            return Ok(false);
        }
        let mut salt = [0u8; 32];
        salt.copy_from_slice(&salt_vec);

        let actual = derive_argon2id(passphrase, &salt, 65_536, 3, 4)?;
        let mut diff = 0u8;
        for (a, b) in actual.iter().zip(expected.iter()) {
            diff |= a ^ b;
        }
        Ok(diff == 0)
    }
}
