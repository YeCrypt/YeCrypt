use std::fs;
use std::path::PathBuf;
use std::sync::Mutex;

use base64::{engine::general_purpose::STANDARD as B64, Engine as _};
use rand::rngs::SysRng;
use rand_core::{Rng as _, UnwrapErr};
use serde::{Deserialize, Serialize};

use crate::crypto::kdf::derive_argon2id;
use crate::crypto::shredder::shred_file;
use crate::error::{Result, YeCryptError};

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct LockConfigPublic {
    pub enabled: bool,
    pub timeout_minutes: u32,
    pub self_destroy_enabled: bool,
    pub max_attempts: u32,
    pub failed_attempts: u32,
    pub has_decoy: bool,
    #[serde(default)]
    pub has_recovery: bool,
    #[serde(default)]
    pub recovery_created_at: Option<String>,
    #[serde(default)]
    pub has_biometric: bool,
    #[serde(default)]
    pub duress_webhook_url: Option<String>,
    #[serde(default)]
    pub duress_wipe_on_unlock: bool,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct VerifyLockResult {
    pub unlocked: bool,
    pub failed_attempts: u32,
    pub max_attempts: u32,
    pub self_destroyed: bool,
    pub is_decoy: bool,
    /// The profile changed (decoy <-> primary): the app has to restart to load the other vault.
    #[serde(default)]
    pub restart: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct LockConfigStored {
    enabled: bool,
    timeout_minutes: u32,
    #[serde(default)]
    self_destroy_enabled: bool,
    #[serde(default = "default_max_attempts")]
    max_attempts: u32,
    #[serde(default)]
    failed_attempts: u32,
    salt_b64: String,
    hash_b64: String,
    #[serde(default)]
    decoy_salt_b64: Option<String>,
    #[serde(default)]
    decoy_hash_b64: Option<String>,
    #[serde(default)]
    duress_webhook_url: Option<String>,
    #[serde(default)]
    duress_wipe_on_unlock: bool,
    /// Argon2id hash of the vault recovery key (the key itself is never stored).
    #[serde(default)]
    recovery_salt_b64: Option<String>,
    #[serde(default)]
    recovery_hash_b64: Option<String>,
    #[serde(default)]
    recovery_created_at: Option<String>,
    /// SHA-256 of the Windows Hello unlock token kept in Credential Manager.
    #[serde(default)]
    biometric_hash_b64: Option<String>,
}

fn default_max_attempts() -> u32 {
    5
}

pub struct MasterLockState {
    file_path: PathBuf,
    vault_path: PathBuf,
    config: Mutex<Option<LockConfigStored>>,
}

impl MasterLockState {
    pub fn load(app_data_dir: PathBuf) -> Result<Self> {
        fs::create_dir_all(&app_data_dir)?;
        let file_path = app_data_dir.join("master_lock.json");
        let vault_path = app_data_dir.join("vault_keys.json");
        let config = if file_path.exists() {
            let raw = fs::read_to_string(&file_path)?;
            serde_json::from_str::<LockConfigStored>(&raw).ok()
        } else {
            None
        };
        Ok(Self {
            file_path,
            vault_path,
            config: Mutex::new(config),
        })
    }

    fn to_public(cfg: &LockConfigStored) -> LockConfigPublic {
        LockConfigPublic {
            enabled: cfg.enabled,
            timeout_minutes: cfg.timeout_minutes,
            self_destroy_enabled: cfg.self_destroy_enabled,
            max_attempts: cfg.max_attempts,
            failed_attempts: cfg.failed_attempts,
            has_decoy: cfg.decoy_hash_b64.is_some(),
            has_recovery: cfg.recovery_hash_b64.is_some(),
            recovery_created_at: cfg.recovery_created_at.clone(),
            has_biometric: cfg.biometric_hash_b64.is_some(),
            duress_webhook_url: cfg.duress_webhook_url.clone(),
            duress_wipe_on_unlock: cfg.duress_wipe_on_unlock,
        }
    }

    pub fn status(&self) -> Result<LockConfigPublic> {
        let guard = self
            .config
            .lock()
            .map_err(|_| YeCryptError::InvalidKey("Failed to read lock state".into()))?;
        match &*guard {
            Some(c) => Ok(Self::to_public(c)),
            None => Ok(LockConfigPublic {
                enabled: false,
                timeout_minutes: 5,
                self_destroy_enabled: false,
                max_attempts: 5,
                failed_attempts: 0,
                has_decoy: false,
                has_recovery: false,
                recovery_created_at: None,
                has_biometric: false,
                duress_webhook_url: None,
                duress_wipe_on_unlock: false,
            }),
        }
    }

    pub fn set_lock(
        &self,
        passphrase: &str,
        timeout_minutes: u32,
        self_destroy_enabled: bool,
        max_attempts: u32,
    ) -> Result<LockConfigPublic> {
        crate::passphrase_policy::check(passphrase, "Master Lock passphrase")?;

        let mut salt = [0u8; 32];
        UnwrapErr(SysRng).fill_bytes(&mut salt);
        let derived = derive_argon2id(passphrase, &salt, 65_536, 3, 4)?;

        let prev = self
            .config
            .lock()
            .map_err(|_| YeCryptError::InvalidKey("Failed to read lock state".into()))?
            .clone();
        let (decoy_salt_b64, decoy_hash_b64) = prev
            .as_ref()
            .map(|p| (p.decoy_salt_b64.clone(), p.decoy_hash_b64.clone()))
            .unwrap_or((None, None));

        let stored = LockConfigStored {
            enabled: true,
            timeout_minutes: timeout_minutes.max(1),
            self_destroy_enabled,
            max_attempts: max_attempts.clamp(2, 20),
            failed_attempts: 0,
            salt_b64: B64.encode(salt),
            hash_b64: B64.encode(*derived),
            decoy_salt_b64,
            decoy_hash_b64,
            duress_webhook_url: prev.as_ref().and_then(|p| p.duress_webhook_url.clone()),
            duress_wipe_on_unlock: prev.as_ref().map(|p| p.duress_wipe_on_unlock).unwrap_or(false),
            recovery_salt_b64: prev.as_ref().and_then(|p| p.recovery_salt_b64.clone()),
            recovery_hash_b64: prev.as_ref().and_then(|p| p.recovery_hash_b64.clone()),
            recovery_created_at: prev.as_ref().and_then(|p| p.recovery_created_at.clone()),
            // A new passphrase invalidates the biometric shortcut; it must be enabled again.
            biometric_hash_b64: None,
        };
        let json = serde_json::to_string_pretty(&stored)
            .map_err(|e| YeCryptError::Serialization(e.to_string()))?;
        fs::write(&self.file_path, json)?;

        let mut guard = self
            .config
            .lock()
            .map_err(|_| YeCryptError::InvalidKey("Failed to save lock state".into()))?;
        *guard = Some(stored.clone());

        Ok(Self::to_public(&stored))
    }

    pub fn update_policy(
        &self,
        timeout_minutes: u32,
        self_destroy_enabled: bool,
        max_attempts: u32,
    ) -> Result<LockConfigPublic> {
        let mut guard = self
            .config
            .lock()
            .map_err(|_| YeCryptError::InvalidKey("Failed to update lock state".into()))?;
        if let Some(cfg) = guard.as_mut() {
            cfg.timeout_minutes = timeout_minutes.max(1);
            cfg.self_destroy_enabled = self_destroy_enabled;
            cfg.max_attempts = max_attempts.clamp(2, 20);
            let json = serde_json::to_string_pretty(cfg)
                .map_err(|e| YeCryptError::Serialization(e.to_string()))?;
            fs::write(&self.file_path, json)?;
            return Ok(Self::to_public(cfg));
        }
        Ok(LockConfigPublic {
            enabled: false,
            timeout_minutes: timeout_minutes.max(1),
            self_destroy_enabled,
            max_attempts: max_attempts.clamp(2, 20),
            failed_attempts: 0,
            has_decoy: false,
            has_recovery: false,
            recovery_created_at: None,
            has_biometric: false,
            duress_webhook_url: None,
            duress_wipe_on_unlock: false,
        })
    }

    pub fn set_duress_config(
        &self,
        webhook_url: Option<String>,
        wipe_on_unlock: bool,
    ) -> Result<LockConfigPublic> {
        let mut guard = self
            .config
            .lock()
            .map_err(|_| YeCryptError::InvalidKey("Failed to update duress config".into()))?;
        let Some(cfg) = guard.as_mut() else {
            return Err(YeCryptError::InvalidKey(
                "Enable Master Lock first before configuring Duress Unlock.".into(),
            ));
        };
        cfg.duress_webhook_url = webhook_url
            .map(|u| u.trim().to_string())
            .filter(|u| !u.is_empty());
        cfg.duress_wipe_on_unlock = wipe_on_unlock;
        self.persist(cfg)?;
        Ok(Self::to_public(cfg))
    }

    pub fn set_decoy_passphrase(&self, decoy_passphrase: Option<&str>) -> Result<LockConfigPublic> {
        let mut guard = self
            .config
            .lock()
            .map_err(|_| YeCryptError::InvalidKey("Failed to update decoy lock".into()))?;
        let Some(cfg) = guard.as_mut() else {
            return Err(YeCryptError::InvalidKey(
                "Enable Master Lock first before setting a Decoy Passphrase.".into(),
            ));
        };
        match decoy_passphrase {
            Some(pw) if !pw.is_empty() => {
                crate::passphrase_policy::check(pw, "Decoy passphrase")?;
                let mut salt = [0u8; 32];
                UnwrapErr(SysRng).fill_bytes(&mut salt);
                let derived = derive_argon2id(pw, &salt, 65_536, 3, 4)?;
                cfg.decoy_salt_b64 = Some(B64.encode(salt));
                cfg.decoy_hash_b64 = Some(B64.encode(*derived));
                // Biometrics would always open the real vault, which defeats a decoy.
                cfg.biometric_hash_b64 = None;
            }
            _ => {
                cfg.decoy_salt_b64 = None;
                cfg.decoy_hash_b64 = None;
            }
        }
        let json = serde_json::to_string_pretty(cfg)
            .map_err(|e| YeCryptError::Serialization(e.to_string()))?;
        fs::write(&self.file_path, json)?;
        Ok(Self::to_public(cfg))
    }

    pub fn reset_failed_attempts(&self) -> Result<VerifyLockResult> {
        let mut guard = self
            .config
            .lock()
            .map_err(|_| YeCryptError::InvalidKey("Failed to reset lock counter".into()))?;
        let Some(cfg) = guard.as_mut() else {
            return Ok(VerifyLockResult {
                unlocked: true,
                failed_attempts: 0,
                max_attempts: 5,
                self_destroyed: false,
                is_decoy: false,
                restart: false,
            });
        };
        if cfg.failed_attempts > 0 {
            cfg.failed_attempts = 0;
            let json = serde_json::to_string_pretty(cfg)
                .map_err(|e| YeCryptError::Serialization(e.to_string()))?;
            fs::write(&self.file_path, json)?;
        }
        Ok(VerifyLockResult {
            unlocked: true,
            failed_attempts: 0,
            max_attempts: cfg.max_attempts,
            self_destroyed: false,
            is_decoy: false,
                restart: false,
        })
    }

    /// Confirms the real passphrase for a sensitive action in a session that is already open
    /// (turning something on or off in Settings). Unlike [`Self::verify_with_policy`] a typo here is
    /// not an unlock attempt: it does not raise the failed-attempt counter and can never trigger
    /// self-destruct. The decoy passphrase does not pass.
    pub fn check_passphrase(&self, passphrase: &str) -> Result<()> {
        let wrong = || YeCryptError::InvalidKey("Incorrect Master Lock passphrase. Nothing was changed and this did not count as an unlock attempt.".into());
        let guard = self
            .config
            .lock()
            .map_err(|_| YeCryptError::InvalidKey("Failed to read lock state".into()))?;
        let Some(cfg) = guard.as_ref() else {
            return Err(YeCryptError::InvalidKey("Master Lock is not enabled.".into()));
        };
        let salt_vec = B64.decode(&cfg.salt_b64).map_err(|e| YeCryptError::InvalidKey(e.to_string()))?;
        let expected = B64.decode(&cfg.hash_b64).map_err(|e| YeCryptError::InvalidKey(e.to_string()))?;
        if salt_vec.len() != 32 || expected.len() != 32 {
            return Err(wrong());
        }
        let mut salt = [0u8; 32];
        salt.copy_from_slice(&salt_vec);
        let actual = derive_argon2id(passphrase, &salt, 65_536, 3, 4)?;
        let diff = actual.iter().zip(expected.iter()).fold(0u8, |d, (a, b)| d | (a ^ b));
        if diff == 0 { Ok(()) } else { Err(wrong()) }
    }

    /// True when `passphrase` is the decoy passphrase. Only used inside a decoy session, so that the
    /// confirmation dialogs there accept the passphrase the person actually typed to get in.
    pub fn check_decoy(&self, passphrase: &str) -> bool {
        let Ok(guard) = self.config.lock() else { return false };
        let Some(cfg) = guard.as_ref() else { return false };
        let (Some(s), Some(h)) = (&cfg.decoy_salt_b64, &cfg.decoy_hash_b64) else { return false };
        let (Ok(s), Ok(h)) = (B64.decode(s), B64.decode(h)) else { return false };
        if s.len() != 32 || h.len() != 32 {
            return false;
        }
        let mut salt = [0u8; 32];
        salt.copy_from_slice(&s);
        match derive_argon2id(passphrase, &salt, 65_536, 3, 4) {
            Ok(a) => a.iter().zip(h.iter()).fold(0u8, |d, (x, y)| d | (x ^ y)) == 0,
            Err(_) => false,
        }
    }

    pub fn disable(&self, passphrase: &str) -> Result<LockConfigPublic> {
        self.check_passphrase(passphrase)?;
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
            self_destroy_enabled: false,
            max_attempts: 5,
            failed_attempts: 0,
            has_decoy: false,
            has_recovery: false,
            recovery_created_at: None,
            has_biometric: false,
            duress_webhook_url: None,
            duress_wipe_on_unlock: false,
        })
    }

    fn persist(&self, cfg: &LockConfigStored) -> Result<()> {
        let json = serde_json::to_string_pretty(cfg)
            .map_err(|e| YeCryptError::Serialization(e.to_string()))?;
        fs::write(&self.file_path, json)?;
        Ok(())
    }

    /// Stores (only) the Argon2id hash of a freshly generated recovery key, replacing any old one.
    pub fn set_recovery_secret(&self, secret: &str, created_at: String) -> Result<LockConfigPublic> {
        let mut guard = self
            .config
            .lock()
            .map_err(|_| YeCryptError::InvalidKey("Failed to update recovery key".into()))?;
        let Some(cfg) = guard.as_mut() else {
            return Err(YeCryptError::InvalidKey(
                "Enable Master Lock first: a recovery key resets its passphrase.".into(),
            ));
        };
        let mut salt = [0u8; 32];
        UnwrapErr(SysRng).fill_bytes(&mut salt);
        let derived = derive_argon2id(secret, &salt, 65_536, 3, 4)?;
        cfg.recovery_salt_b64 = Some(B64.encode(salt));
        cfg.recovery_hash_b64 = Some(B64.encode(*derived));
        cfg.recovery_created_at = Some(created_at);
        self.persist(cfg)?;
        Ok(Self::to_public(cfg))
    }

    pub fn clear_recovery(&self) -> Result<LockConfigPublic> {
        let mut guard = self
            .config
            .lock()
            .map_err(|_| YeCryptError::InvalidKey("Failed to update recovery key".into()))?;
        let Some(cfg) = guard.as_mut() else {
            return Err(YeCryptError::InvalidKey("Master Lock is not enabled.".into()));
        };
        cfg.recovery_salt_b64 = None;
        cfg.recovery_hash_b64 = None;
        cfg.recovery_created_at = None;
        self.persist(cfg)?;
        Ok(Self::to_public(cfg))
    }

    /// Replaces the Master Lock passphrase when `secret` matches the stored recovery key hash.
    /// The recovery key is single-use: it is consumed, and failed tries never count towards
    /// self-destruct (a 256-bit key cannot be guessed, and Argon2id makes each try costly).
    pub fn recover_with_secret(&self, secret: &str, new_passphrase: &str) -> Result<LockConfigPublic> {
        crate::passphrase_policy::check(new_passphrase, "New Master Lock passphrase")?;
        let mut guard = self
            .config
            .lock()
            .map_err(|_| YeCryptError::InvalidKey("Failed to recover lock".into()))?;
        let Some(cfg) = guard.as_mut() else {
            return Err(YeCryptError::InvalidKey("Master Lock is not enabled.".into()));
        };
        let (Some(salt_b64), Some(hash_b64)) = (&cfg.recovery_salt_b64, &cfg.recovery_hash_b64) else {
            return Err(YeCryptError::InvalidKey(
                "No recovery key was ever created for this vault.".into(),
            ));
        };
        let salt = B64.decode(salt_b64).map_err(|e| YeCryptError::InvalidKey(e.to_string()))?;
        let expected = B64.decode(hash_b64).map_err(|e| YeCryptError::InvalidKey(e.to_string()))?;
        if salt.len() != 32 || expected.len() != 32 {
            return Err(YeCryptError::AuthenticationFailed);
        }
        let mut salt_arr = [0u8; 32];
        salt_arr.copy_from_slice(&salt);
        let actual = derive_argon2id(secret, &salt_arr, 65_536, 3, 4)?;
        let diff = actual.iter().zip(expected.iter()).fold(0u8, |d, (a, b)| d | (a ^ b));
        if diff != 0 {
            return Err(YeCryptError::AuthenticationFailed);
        }

        let mut new_salt = [0u8; 32];
        UnwrapErr(SysRng).fill_bytes(&mut new_salt);
        let derived = derive_argon2id(new_passphrase, &new_salt, 65_536, 3, 4)?;
        cfg.salt_b64 = B64.encode(new_salt);
        cfg.hash_b64 = B64.encode(*derived);
        cfg.failed_attempts = 0;
        cfg.recovery_salt_b64 = None;
        cfg.recovery_hash_b64 = None;
        cfg.recovery_created_at = None;
        cfg.biometric_hash_b64 = None;
        self.persist(cfg)?;
        Ok(Self::to_public(cfg))
    }

    /// Stores (`Some`) or clears (`None`) the hash of the Windows Hello unlock token.
    pub fn set_biometric_hash(&self, hash_b64: Option<String>) -> Result<LockConfigPublic> {
        let mut guard = self
            .config
            .lock()
            .map_err(|_| YeCryptError::InvalidKey("Failed to update lock state".into()))?;
        let Some(cfg) = guard.as_mut() else {
            return Err(YeCryptError::InvalidKey("Enable Master Lock first.".into()));
        };
        if hash_b64.is_some() && cfg.decoy_hash_b64.is_some() {
            return Err(YeCryptError::InvalidKey(
                "Windows Hello always opens the real vault, so it can't be combined with a decoy passphrase. Remove the decoy first.".into(),
            ));
        }
        cfg.biometric_hash_b64 = hash_b64;
        self.persist(cfg)?;
        Ok(Self::to_public(cfg))
    }

    /// True when `token_hash_b64` matches the enrolled Windows Hello token.
    pub fn biometric_matches(&self, token_hash_b64: &str) -> bool {
        let Ok(guard) = self.config.lock() else {
            return false;
        };
        let Some(expected) = guard.as_ref().and_then(|c| c.biometric_hash_b64.as_deref()) else {
            return false;
        };
        let (a, b) = (expected.as_bytes(), token_hash_b64.as_bytes());
        a.len() == b.len() && a.iter().zip(b).fold(0u8, |d, (x, y)| d | (x ^ y)) == 0
    }

    pub fn verify_with_policy(&self, passphrase: &str) -> Result<VerifyLockResult> {
        let mut guard = self
            .config
            .lock()
            .map_err(|_| YeCryptError::InvalidKey("Failed to verify lock".into()))?;
        let Some(cfg) = guard.as_mut() else {
            return Ok(VerifyLockResult {
                unlocked: true,
                failed_attempts: 0,
                max_attempts: 5,
                self_destroyed: false,
                is_decoy: false,
                restart: false,
            });
        };

        let salt_vec = B64
            .decode(&cfg.salt_b64)
            .map_err(|e| YeCryptError::InvalidKey(e.to_string()))?;
        let expected = B64
            .decode(&cfg.hash_b64)
            .map_err(|e| YeCryptError::InvalidKey(e.to_string()))?;
        if salt_vec.len() != 32 || expected.len() != 32 {
            return Ok(VerifyLockResult {
                unlocked: false,
                failed_attempts: cfg.failed_attempts,
                max_attempts: cfg.max_attempts,
                self_destroyed: false,
                is_decoy: false,
                restart: false,
            });
        }
        let mut salt = [0u8; 32];
        salt.copy_from_slice(&salt_vec);

        let actual = derive_argon2id(passphrase, &salt, 65_536, 3, 4)?;
        let mut diff = 0u8;
        for (a, b) in actual.iter().zip(expected.iter()) {
            diff |= a ^ b;
        }

        if diff == 0 {
            cfg.failed_attempts = 0;
            let json = serde_json::to_string_pretty(cfg)
                .map_err(|e| YeCryptError::Serialization(e.to_string()))?;
            fs::write(&self.file_path, json)?;
            return Ok(VerifyLockResult {
                unlocked: true,
                failed_attempts: 0,
                max_attempts: cfg.max_attempts,
                self_destroyed: false,
                is_decoy: false,
                restart: false,
            });
        }

        // Check optional Decoy Passphrase (Plausible Deniability)
        if let (Some(ds_b64), Some(dh_b64)) = (&cfg.decoy_salt_b64, &cfg.decoy_hash_b64) {
            if let (Ok(ds), Ok(dh)) = (B64.decode(ds_b64), B64.decode(dh_b64)) {
                if ds.len() == 32 && dh.len() == 32 {
                    let mut d_salt = [0u8; 32];
                    d_salt.copy_from_slice(&ds);
                    let d_actual = derive_argon2id(passphrase, &d_salt, 65_536, 3, 4)?;
                    let mut d_diff = 0u8;
                    for (a, b) in d_actual.iter().zip(dh.iter()) {
                        d_diff |= a ^ b;
                    }
                    if d_diff == 0 {
                        cfg.failed_attempts = 0;
                        let json = serde_json::to_string_pretty(cfg)
                            .map_err(|e| YeCryptError::Serialization(e.to_string()))?;
                        fs::write(&self.file_path, json)?;

                        if let Some(url) = cfg.duress_webhook_url.clone().filter(|u| !u.is_empty()) {
                            std::thread::spawn(move || {
                                if let Ok(client) = reqwest::blocking::Client::builder()
                                    .timeout(std::time::Duration::from_secs(6))
                                    .build()
                                {
                                    let payload = serde_json::json!({
                                        "event": "duress_unlock",
                                        "source": "YeCrypt",
                                        "timestamp": chrono::Utc::now().to_rfc3339(),
                                    });
                                    let _ = client.post(&url).json(&payload).send();
                                }
                            });
                        }
                        if cfg.duress_wipe_on_unlock {
                            if let Some(dir) = self.file_path.parent() {
                                for name in ["history.json", "recent_files.json", "access_log.json"] {
                                    let p = dir.join(name);
                                    if p.exists() {
                                        let _ = fs::remove_file(p);
                                    }
                                }
                            }
                        }

                        return Ok(VerifyLockResult {
                            unlocked: true,
                            failed_attempts: 0,
                            max_attempts: cfg.max_attempts,
                            self_destroyed: false,
                            is_decoy: true,
                            restart: false,
                        });
                    }
                }
            }
        }

        cfg.failed_attempts += 1;
        let attempts = cfg.failed_attempts;
        let max = cfg.max_attempts;

        if cfg.self_destroy_enabled && attempts >= max {
            if self.vault_path.is_file() {
                let _ = shred_file(&self.vault_path, 3);
            }
            if self.file_path.is_file() {
                let _ = shred_file(&self.file_path, 3);
            }
            *guard = None;
            return Ok(VerifyLockResult {
                unlocked: false,
                failed_attempts: attempts,
                max_attempts: max,
                self_destroyed: true,
                is_decoy: false,
                restart: false,
            });
        }

        let json = serde_json::to_string_pretty(cfg)
            .map_err(|e| YeCryptError::Serialization(e.to_string()))?;
        fs::write(&self.file_path, json)?;

        Ok(VerifyLockResult {
            unlocked: false,
            failed_attempts: attempts,
            max_attempts: max,
            self_destroyed: false,
            is_decoy: false,
                restart: false,
        })
    }
}

/// Persists per-binary failed decryption attempt counters keyed by header SHA3-256 hash.
pub struct BinaryAttemptTracker {
    file_path: PathBuf,
    counts: Mutex<std::collections::HashMap<String, u8>>,
}

impl BinaryAttemptTracker {
    pub fn load(app_data_dir: PathBuf) -> Result<Self> {
        fs::create_dir_all(&app_data_dir)?;
        let file_path = app_data_dir.join("binary_attempts.json");
        let counts = if file_path.exists() {
            let raw = fs::read_to_string(&file_path)?;
            serde_json::from_str(&raw).unwrap_or_default()
        } else {
            std::collections::HashMap::new()
        };
        Ok(Self {
            file_path,
            counts: Mutex::new(counts),
        })
    }

    fn save(&self, map: &std::collections::HashMap<String, u8>) {
        if let Ok(json) = serde_json::to_string_pretty(map) {
            let _ = fs::write(&self.file_path, json);
        }
    }

    pub fn record_failure(&self, header_hash: &str) -> u8 {
        if let Ok(mut guard) = self.counts.lock() {
            let next = guard.get(header_hash).copied().unwrap_or(0).saturating_add(1);
            guard.insert(header_hash.to_string(), next);
            self.save(&guard);
            return next;
        }
        1
    }

    pub fn clear(&self, header_hash: &str) {
        if let Ok(mut guard) = self.counts.lock() {
            if guard.remove(header_hash).is_some() {
                self.save(&guard);
            }
        }
    }
}

#[tauri::command]
pub fn set_duress_config(
    lock: tauri::State<'_, MasterLockState>,
    webhook_url: Option<String>,
    wipe_on_unlock: bool,
) -> Result<LockConfigPublic> {
    lock.set_duress_config(webhook_url, wipe_on_unlock)
}

#[cfg(test)]
mod tests {
    use super::MasterLockState;
    use std::fs;

    #[test]
    fn confirmations_never_count_as_unlock_attempts() {
        let dir = std::env::temp_dir().join(format!("yecrypt_confirm_{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        let vault_file = dir.join("vault_keys.json");
        fs::write(&vault_file, b"[]").unwrap();
        let lock = MasterLockState::load(dir.clone()).unwrap();
        lock.set_lock("Master-Key-2026!", 5, true, 3).unwrap();

        for _ in 0..10 {
            assert!(lock.check_passphrase("wrong").is_err());
        }
        assert_eq!(lock.status().unwrap().failed_attempts, 0);
        assert!(vault_file.exists(), "typos in Settings must never self-destruct the vault");
        lock.check_passphrase("Master-Key-2026!").unwrap();

        // The real unlock path still counts.
        assert_eq!(lock.verify_with_policy("wrong").unwrap().failed_attempts, 1);
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn biometric_token_hash_lifecycle() {
        let dir = std::env::temp_dir().join(format!("yecrypt_bio_{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        let lock = MasterLockState::load(dir.clone()).unwrap();
        assert!(lock.set_biometric_hash(Some("h".into())).is_err(), "needs Master Lock");

        lock.set_lock("Master-Key-2026!", 5, false, 5).unwrap();
        assert!(!lock.biometric_matches("h"));
        assert!(lock.set_biometric_hash(Some("h".into())).unwrap().has_biometric);
        assert!(lock.biometric_matches("h"));
        assert!(!lock.biometric_matches("x"));

        // Survives a reload from disk.
        let reloaded = MasterLockState::load(dir.clone()).unwrap();
        assert!(reloaded.biometric_matches("h"));

        // Changing the passphrase turns it off.
        lock.set_lock("Another-Key-2026", 5, false, 5).unwrap();
        assert!(!lock.status().unwrap().has_biometric);
        assert!(!lock.biometric_matches("h"));

        // Not allowed together with a decoy; a decoy added later removes it.
        lock.set_decoy_passphrase(Some("decoy-passphrase")).unwrap();
        assert!(lock.set_biometric_hash(Some("h".into())).is_err());
        lock.set_decoy_passphrase(None).unwrap();
        lock.set_biometric_hash(Some("h".into())).unwrap();
        lock.set_decoy_passphrase(Some("decoy-passphrase")).unwrap();
        assert!(!lock.status().unwrap().has_biometric);

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn master_lock_self_destroy_wipes_vault() {
        let dir = std::env::temp_dir().join(format!("yecrypt_selfdestroy_{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();

        let vault_file = dir.join("vault_keys.json");
        fs::write(&vault_file, b"[{\"secret\":\"keys\"}]").unwrap();

        let lock = MasterLockState::load(dir.clone()).unwrap();
        lock.set_lock("Master-Key-2026!", 5, true, 3).unwrap();

        let r1 = lock.verify_with_policy("wrong1").unwrap();
        assert!(!r1.unlocked && !r1.self_destroyed && r1.failed_attempts == 1);
        assert!(vault_file.exists());

        let r2 = lock.verify_with_policy("wrong2").unwrap();
        assert!(!r2.unlocked && !r2.self_destroyed && r2.failed_attempts == 2);
        assert!(vault_file.exists());

        let r3 = lock.verify_with_policy("wrong3").unwrap();
        assert!(!r3.unlocked && r3.self_destroyed && r3.failed_attempts == 3);
        assert!(!vault_file.exists());

        let _ = fs::remove_dir_all(&dir);
    }
}
