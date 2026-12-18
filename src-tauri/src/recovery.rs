//! Vault recovery key: a printable / QR code that resets the Master Lock passphrase if it is
//! forgotten, optionally split with Shamir so no single person or paper can recover alone.
//!
//! The Master Lock only gates the interface, so the recovery key does not decrypt anything: it
//! lets its holder set a new lock passphrase. Only an Argon2id hash of the key is stored.

use chrono::Utc;
use rand::rngs::SysRng;
use rand_core::{Rng as _, UnwrapErr};
use serde::Serialize;
use sha3::{Digest, Sha3_256};
use tauri::State;

use crate::authenticator::{decode_base32, encode_base32};
use crate::crypto::shamir::{combine_shares, split_secret};
use crate::error::{Result, YeCryptError};
use crate::history::OperationHistory;
use crate::lock::{LockConfigPublic, MasterLockState};

const KEY_BYTES: usize = 32;
const CHECK_BYTES: usize = 5;
/// Base32 characters of a complete key (37 bytes -> 60 chars).
const KEY_CHARS: usize = 60;
const QR_PREFIX: &str = "yecrypt-recovery:v1:";

fn checksum(payload: &[u8]) -> [u8; CHECK_BYTES] {
    let mut h = Sha3_256::new();
    h.update(b"YECRYPT-RECOVERY-V1");
    h.update(payload);
    let d = h.finalize();
    let mut out = [0u8; CHECK_BYTES];
    out.copy_from_slice(&d[..CHECK_BYTES]);
    out
}

/// 256 random bits + a 40-bit checksum, as 60 base32 characters (no separators).
pub(crate) fn generate_canonical_key() -> String {
    let mut payload = [0u8; KEY_BYTES];
    UnwrapErr(SysRng).fill_bytes(&mut payload);
    let mut full = payload.to_vec();
    full.extend_from_slice(&checksum(&payload));
    let mut s = encode_base32(&full);
    s.truncate(KEY_CHARS);
    s
}

/// Groups of five for reading aloud or typing from paper.
pub fn format_key(canonical: &str) -> String {
    canonical
        .as_bytes()
        .chunks(5)
        .map(|c| String::from_utf8_lossy(c).into_owned())
        .collect::<Vec<_>>()
        .join("-")
}

/// Accepts the key in any layout a human might type (case, dashes, spaces, QR prefix) and
/// returns the canonical form, or an error that distinguishes a typo from a wrong format.
pub fn normalize_key(input: &str) -> Result<String> {
    let trimmed = input.trim();
    let body = if trimmed.len() >= QR_PREFIX.len()
        && trimmed[..QR_PREFIX.len()].eq_ignore_ascii_case(QR_PREFIX)
    {
        &trimmed[QR_PREFIX.len()..]
    } else {
        trimmed
    };
    let canonical: String = body
        .chars()
        .filter(|c| c.is_ascii_alphanumeric())
        .map(|c| c.to_ascii_uppercase())
        .collect();
    let bad = || YeCryptError::InvalidKey("That is not a valid recovery key.".into());
    if canonical.len() != KEY_CHARS {
        return Err(bad());
    }
    let bytes = decode_base32(&canonical).map_err(|_| bad())?;
    if bytes.len() < KEY_BYTES + CHECK_BYTES {
        return Err(bad());
    }
    let (payload, check) = bytes.split_at(KEY_BYTES);
    if check[..CHECK_BYTES] != checksum(payload) {
        return Err(YeCryptError::InvalidKey(
            "The recovery key has a typo (checksum mismatch). Check it against the paper copy.".into(),
        ));
    }
    Ok(canonical)
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct RecoveryBundle {
    /// The key in groups of five characters. Shown once; only its hash is kept.
    pub key: String,
    /// Text to encode in a QR code.
    pub qr_payload: String,
    /// Shamir shares of the key when a split was requested, otherwise empty.
    pub shares: Vec<String>,
    pub threshold: u8,
    pub created_at: String,
    pub lock: LockConfigPublic,
}

/// Creates a new recovery key (replacing any previous one). Requires the current passphrase.
#[tauri::command]
pub fn generate_recovery_key(
    paths: State<'_, crate::ActiveVaultPaths>,
    lock: State<'_, MasterLockState>,
    history: State<'_, OperationHistory>,
    passphrase: String,
    share_threshold: Option<u8>,
    share_total: Option<u8>,
) -> Result<RecoveryBundle> {
    if !lock.status()?.enabled {
        return Err(YeCryptError::InvalidKey(
            "Enable the Master Lock first: a recovery key resets its passphrase.".into(),
        ));
    }
    // The decoy passphrase does not pass, so a decoy session can't mint a key for the real vault.
    lock.check_passphrase(&passphrase)?;

    let canonical = generate_canonical_key();
    let formatted = format_key(&canonical);
    let (shares, threshold) = match (share_threshold, share_total) {
        (Some(k), Some(n)) => (split_secret(&formatted, k, n)?, k),
        (None, None) => (Vec::new(), 0),
        _ => {
            return Err(YeCryptError::InvalidKey(
                "Give both the share threshold and the number of shares, or neither.".into(),
            ))
        }
    };

    let created_at = Utc::now().to_rfc3339();
    // With encryption at rest the key must also be able to open the vault key.
    if crate::at_rest::is_enabled(&paths.active_dir) {
        crate::at_rest::add_wrap(&paths.active_dir, "recovery", canonical.as_bytes())?;
    }
    let public = lock.set_recovery_secret(&canonical, created_at.clone())?;
    history.record(
        "Recovery Key",
        "Generated",
        None,
        if shares.is_empty() { "single key" } else { "split with Shamir" },
    );
    Ok(RecoveryBundle {
        qr_payload: format!("{QR_PREFIX}{formatted}"),
        key: formatted,
        shares,
        threshold,
        created_at,
        lock: public,
    })
}

/// Resolves what the user supplied (one key, or at least K Shamir shares) to a canonical key.
pub fn resolve_key(entries: &[String]) -> Result<String> {
    let entries: Vec<String> = entries
        .iter()
        .map(|e| e.trim().to_string())
        .filter(|e| !e.is_empty())
        .collect();
    match entries.as_slice() {
        [] => Err(YeCryptError::InvalidKey("Enter the recovery key or your Shamir shares.".into())),
        [single] => match normalize_key(single) {
            Ok(k) => Ok(k),
            // A lone share is not a key: say so instead of "invalid key".
            Err(e) if single.to_ascii_lowercase().starts_with("yecrypt-share") => {
                let _ = e;
                Err(YeCryptError::InvalidKey("One share is not enough; provide at least K shares.".into()))
            }
            Err(e) => Err(e),
        },
        many => normalize_key(&combine_shares(many)?),
    }
}

/// Sets a new Master Lock passphrase from a recovery key or Shamir shares. Usable while locked.
#[tauri::command]
pub fn recover_master_lock(
    app: tauri::AppHandle,
    lock: State<'_, MasterLockState>,
    entries: Vec<String>,
    new_passphrase: String,
) -> Result<LockConfigPublic> {
    use tauri::Manager;
    let canonical = resolve_key(&entries)?;
    let dir = app.state::<crate::ActiveVaultPaths>().active_dir.clone();
    let encrypted = crate::at_rest::is_enabled(&dir);
    if encrypted {
        // Prove the key opens the vault before anything changes, then re-wrap it afterwards.
        if new_passphrase.chars().count() < 8 {
            return Err(YeCryptError::InvalidKey(
                "With encryption at rest the Master Lock passphrase must be at least 8 characters.".into(),
            ));
        }
        crate::at_rest::unlock(&dir, "recovery", canonical.as_bytes())?;
    }
    let public = match lock.recover_with_secret(&canonical, &new_passphrase) {
        Ok(p) => p,
        Err(e) => {
            if encrypted {
                crate::at_rest::lock_memory(&dir);
            }
            return Err(e);
        }
    };
    if encrypted {
        crate::at_rest::add_wrap(&dir, "passphrase", new_passphrase.as_bytes())?;
        // The key is single-use and Windows Hello was switched off with the old passphrase.
        crate::at_rest::remove_wrap(&dir, "recovery")?;
        crate::at_rest::remove_wrap(&dir, "hello")?;
        crate::hello::delete_token();
        // Make the caller sign in with the new passphrase to load the vault.
        crate::at_rest::lock_memory(&dir);
    }
    if let Some(history) = app.try_state::<OperationHistory>() {
        history.record("Recovery Key", "Master Lock reset", None, "recovery key consumed");
    }
    Ok(public)
}

/// Deletes the stored recovery hash; any printed key stops working. Requires the passphrase.
#[tauri::command]
pub fn revoke_recovery_key(
    paths: State<'_, crate::ActiveVaultPaths>,
    lock: State<'_, MasterLockState>,
    history: State<'_, OperationHistory>,
    passphrase: String,
) -> Result<LockConfigPublic> {
    lock.check_passphrase(&passphrase)?;
    let public = lock.clear_recovery()?;
    if crate::at_rest::is_enabled(&paths.active_dir) {
        crate::at_rest::remove_wrap(&paths.active_dir, "recovery")?;
    }
    history.record("Recovery Key", "Revoked", None, "stored hash removed");
    Ok(public)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn temp_lock(tag: &str) -> (MasterLockState, std::path::PathBuf) {
        let dir = std::env::temp_dir().join(format!("yec-recovery-{tag}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        (MasterLockState::load(dir.clone()).unwrap(), dir)
    }

    #[test]
    fn key_format_round_trips_and_detects_typos() {
        let canonical = generate_canonical_key();
        assert_eq!(canonical.len(), KEY_CHARS);
        let formatted = format_key(&canonical);
        assert_eq!(formatted.split('-').count(), 12);

        assert_eq!(normalize_key(&formatted).unwrap(), canonical);
        assert_eq!(normalize_key(&formatted.to_lowercase().replace('-', " ")).unwrap(), canonical);
        assert_eq!(normalize_key(&format!("{QR_PREFIX}{formatted}")).unwrap(), canonical);

        // Flip one character: the checksum must catch it.
        let mut chars: Vec<char> = canonical.chars().collect();
        chars[10] = if chars[10] == 'A' { 'B' } else { 'A' };
        let typo: String = chars.into_iter().collect();
        assert!(normalize_key(&typo).unwrap_err().to_string().contains("typo"));
        assert!(normalize_key("ABCDE").is_err());
        assert_ne!(generate_canonical_key(), canonical, "keys are random");
    }

    #[test]
    fn recovery_resets_the_lock_and_is_single_use() {
        let (lock, dir) = temp_lock("reset");
        lock.set_lock("old-pass", 5, false, 5).unwrap();
        assert!(!lock.status().unwrap().has_recovery);

        let key = generate_canonical_key();
        let public = lock.set_recovery_secret(&key, "2026-12-18T00:00:00Z".into()).unwrap();
        assert!(public.has_recovery);

        // Wrong key: rejected, old passphrase still works, no self-destruct bookkeeping.
        let wrong = generate_canonical_key();
        assert!(lock.recover_with_secret(&wrong, "new-pass").is_err());
        assert!(lock.verify_with_policy("old-pass").unwrap().unlocked);
        assert!(lock.recover_with_secret(&key, "abc").is_err(), "short passphrase refused");

        lock.recover_with_secret(&key, "new-pass").unwrap();
        assert!(!lock.verify_with_policy("old-pass").unwrap().unlocked);
        assert!(lock.verify_with_policy("new-pass").unwrap().unlocked);

        // Consumed: the same key cannot be reused.
        assert!(!lock.status().unwrap().has_recovery);
        assert!(lock.recover_with_secret(&key, "third-pass").is_err());

        // The hash (never the key) is what survives a restart.
        let reloaded = MasterLockState::load(dir.clone()).unwrap();
        assert!(reloaded.verify_with_policy("new-pass").unwrap().unlocked);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn stored_file_never_contains_the_key_and_set_lock_keeps_the_hash() {
        let (lock, dir) = temp_lock("stored");
        lock.set_lock("pass1234", 5, false, 5).unwrap();
        let key = generate_canonical_key();
        lock.set_recovery_secret(&key, "t".into()).unwrap();
        let raw = std::fs::read_to_string(dir.join("master_lock.json")).unwrap();
        assert!(!raw.contains(&key));
        assert!(raw.contains("recovery_hash_b64"));

        // Changing the passphrase normally must not drop the recovery key.
        lock.set_lock("pass5678", 5, false, 5).unwrap();
        assert!(lock.status().unwrap().has_recovery);
        lock.recover_with_secret(&key, "pass9999").unwrap();

        lock.set_recovery_secret(&generate_canonical_key(), "t".into()).unwrap();
        assert!(lock.clear_recovery().unwrap().has_recovery == false);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn shamir_shares_recover_the_key() {
        let canonical = generate_canonical_key();
        let formatted = format_key(&canonical);
        let shares = split_secret(&formatted, 2, 3).unwrap();

        // Any two shares work, in any order.
        assert_eq!(resolve_key(&[shares[2].clone(), shares[0].clone()]).unwrap(), canonical);
        assert_eq!(resolve_key(&[formatted.clone()]).unwrap(), canonical);
        // One share alone is not enough.
        assert!(resolve_key(&[shares[1].clone()]).is_err());
        assert!(resolve_key(&[]).is_err());
    }

    #[test]
    fn recovery_needs_an_enabled_lock() {
        let (lock, dir) = temp_lock("disabled");
        assert!(lock.set_recovery_secret("X", "t".into()).is_err());
        assert!(lock.recover_with_secret("X", "new-pass").is_err());
        let _ = std::fs::remove_dir_all(&dir);
    }
}
