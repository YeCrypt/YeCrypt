//! The decoy vault: what opens when the decoy passphrase is typed on the lock screen.
//!
//! It is an ordinary vault in its own folder, filled with believable made-up logins, a note, a
//! 2FA account and a `.env` file, so that someone watching over your shoulder, or demanding you
//! unlock the app, sees a vault that looks lived in. Nothing in it comes from the real vault.
//! When encryption at rest is on for the real vault the decoy is encrypted the same way, with the
//! decoy passphrase, so neither folder looks more protected than the other.

use std::fs;

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use tauri::State;
use std::path::{Path, PathBuf};

use rand::rngs::SysRng;
use rand_core::{Rng as _, UnwrapErr};

use crate::authenticator::AuthenticatorVault;
use crate::crypto::pqc::generate_hybrid_keypair;
use crate::env_vault::EnvVault;
use crate::error::Result;
use crate::notes::NotesVault;
use crate::passwords::PasswordVault;
use crate::vault::KeyVault;

pub const PROFILE: &str = "decoy";

pub fn decoy_dir(app_data_dir: &Path) -> PathBuf {
    app_data_dir.join("vaults").join(PROFILE)
}

fn random_chars(alphabet: &[u8], n: usize) -> String {
    let mut rng = UnwrapErr(SysRng);
    let mut out = String::with_capacity(n);
    let mut buf = [0u8; 1];
    while out.len() < n {
        rng.fill_bytes(&mut buf);
        // Rejection sampling keeps every character equally likely.
        let limit = 256 - (256 % alphabet.len());
        if (buf[0] as usize) < limit {
            out.push(alphabet[buf[0] as usize % alphabet.len()] as char);
        }
    }
    out
}

fn fake_password() -> String {
    random_chars(b"abcdefghjkmnpqrstuvwxyzABCDEFGHJKLMNPQRSTUVWXYZ23456789!#$%", 16)
}

fn fake_base32_secret() -> String {
    random_chars(b"ABCDEFGHIJKLMNOPQRSTUVWXYZ234567", 16)
}

/// Fills `dir` with made-up data. The folder must not hold a vault already.
pub fn seed(dir: &Path) -> Result<()> {
    let key = generate_hybrid_keypair("Personal", None)?;
    KeyVault::load(dir.to_path_buf())?.add(key.clone())?;

    let passwords = PasswordVault::load(dir.to_path_buf())?;
    for (service, user, url, category) in [
        ("Gmail", "alex.martin84@gmail.com", "https://mail.google.com", "Email"),
        ("Netflix", "alex.martin84@gmail.com", "https://www.netflix.com", "Streaming"),
        ("Spotify", "alexmartin84", "https://open.spotify.com", "Streaming"),
        ("Amazon", "alex.martin84@gmail.com", "https://www.amazon.com", "Shopping"),
        ("Steam", "amartin84", "https://store.steampowered.com", "Games"),
        ("Dropbox", "alex.martin84@gmail.com", "https://www.dropbox.com", "Cloud"),
        ("Reddit", "alex_m84", "https://www.reddit.com", "Social"),
    ] {
        passwords.save_entry(&key, "", None, service, user, &fake_password(), url, category, "")?;
    }

    NotesVault::load(dir.to_path_buf())?.save_note(
        &key,
        "",
        None,
        "Home Wi-Fi",
        "Home",
        &format!("Network: MartinHome-5G\nPassword: {}\nRouter admin: 192.168.1.1", fake_password()),
    )?;

    AuthenticatorVault::load_or_init(dir.join("authenticator_vault.json"))?.add_from_uri(
        &format!(
            "otpauth://totp/Google:alex.martin84@gmail.com?secret={}&issuer=Google",
            fake_base32_secret()
        ),
        None,
    )?;

    EnvVault::load(dir.to_path_buf())?.save_entry(
        &key,
        "",
        None,
        "personal-site",
        "Development",
        "",
        &format!("PORT=3000\nDATABASE_URL=postgres://dev:{}@localhost:5432/site\n", fake_password()),
    )?;
    Ok(())
}

/// Throws away any previous decoy vault and builds a new one. When `encrypt` is true the folder
/// is encrypted at rest with `passphrase`, like the real vault.
pub fn rebuild(app_data_dir: &Path, passphrase: &str, encrypt: bool) -> Result<()> {
    let dir = decoy_dir(app_data_dir);
    if dir.exists() {
        fs::remove_dir_all(&dir)?;
    }
    fs::create_dir_all(&dir)?;
    seed(&dir)?;
    if encrypt {
        crate::at_rest::enroll(&dir, passphrase)?;
        // Nothing here should stay unlocked in memory after the settings change.
        crate::at_rest::lock_memory(&dir);
    }
    write_meta(app_data_dir, encrypt)?;
    Ok(())
}

pub fn remove(app_data_dir: &Path) {
    let _ = fs::remove_dir_all(decoy_dir(app_data_dir));
    let _ = fs::remove_file(meta_path(app_data_dir));
}

// ───────────────────────────── health ─────────────────────────────

/// A decoy that never changes starts to look abandoned.
pub const STALE_AFTER_DAYS: i64 = 90;

/// What was built and when. Kept outside the decoy folder, which is wiped on every rebuild, and
/// holds nothing secret.
#[derive(Debug, Serialize, Deserialize)]
struct Meta {
    seeded_at: String,
    encrypted: bool,
}

fn meta_path(app_data_dir: &Path) -> PathBuf {
    app_data_dir.join("vaults").join("decoy_meta.json")
}

fn write_meta(app_data_dir: &Path, encrypted: bool) -> Result<()> {
    let meta = Meta { seeded_at: Utc::now().to_rfc3339(), encrypted };
    let json = serde_json::to_string(&meta).map_err(|e| crate::error::YeCryptError::Serialization(e.to_string()))?;
    fs::write(meta_path(app_data_dir), json)?;
    Ok(())
}

#[derive(Debug, Clone, Default, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct DecoyCounts {
    pub keys: usize,
    pub passwords: usize,
    pub notes: usize,
    pub otp: usize,
    pub env: usize,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct DecoyHealth {
    pub exists: bool,
    pub seeded_at: Option<String>,
    pub age_days: Option<i64>,
    pub encrypted: bool,
    pub stale: bool,
    /// Present only after a self-test, which needs the decoy passphrase.
    pub tested: bool,
    pub counts: Option<DecoyCounts>,
    pub issues: Vec<String>,
}

/// Looks at the decoy without opening it: does it exist, and is it getting old.
pub fn health(app_data_dir: &Path, now: DateTime<Utc>) -> DecoyHealth {
    let dir = decoy_dir(app_data_dir);
    let meta: Option<Meta> = fs::read_to_string(meta_path(app_data_dir))
        .ok()
        .and_then(|t| serde_json::from_str(&t).ok());
    let exists = dir.exists();
    let age_days = meta
        .as_ref()
        .and_then(|m| DateTime::parse_from_rfc3339(&m.seeded_at).ok())
        .map(|d| (now - d.with_timezone(&Utc)).num_days());
    let mut issues = Vec::new();
    if !exists {
        issues.push("The decoy vault has not been built. Save the decoy passphrase to create it.".into());
    }
    let stale = exists && age_days.is_none_or(|d| d >= STALE_AFTER_DAYS);
    if stale {
        issues.push(match age_days {
            Some(d) => format!("The decoy is {d} days old and nothing in it has changed. Refresh it so it does not look abandoned."),
            None => "The decoy has no build date. Refresh it.".into(),
        });
    }
    DecoyHealth {
        exists,
        seeded_at: meta.as_ref().map(|m| m.seeded_at.clone()),
        age_days,
        encrypted: crate::at_rest::is_enabled(&dir),
        stale,
        tested: false,
        counts: None,
        issues,
    }
}

/// Opens the decoy the way the lock screen would and checks it holds believable data.
pub fn self_test(app_data_dir: &Path, passphrase: &str, now: DateTime<Utc>) -> Result<DecoyHealth> {
    let dir = decoy_dir(app_data_dir);
    let mut h = health(app_data_dir, now);
    if !h.exists {
        return Ok(h);
    }
    let opened_here = crate::at_rest::is_enabled(&dir) && !crate::at_rest::is_unlocked(&dir);
    if opened_here {
        crate::at_rest::unlock(&dir, "passphrase", passphrase.as_bytes())?;
    }
    let counted = (|| -> Result<DecoyCounts> {
        Ok(DecoyCounts {
            keys: KeyVault::load(dir.clone())?.list()?.len(),
            passwords: PasswordVault::load(dir.clone())?.list_metadata()?.len(),
            notes: NotesVault::load(dir.clone())?.list_metadata()?.len(),
            otp: AuthenticatorVault::load_or_init(dir.join("authenticator_vault.json"))?.list_codes(None)?.len(),
            env: EnvVault::load(dir.clone())?.list_metadata()?.len(),
        })
    })();
    if opened_here {
        crate::at_rest::lock_memory(&dir);
    }
    let counts = counted?;
    if counts.keys == 0 {
        h.issues.push("The decoy has no key, so its items could not be opened.".into());
    }
    for (n, label) in [(counts.passwords, "passwords"), (counts.notes, "notes"), (counts.otp, "2FA accounts"), (counts.env, ".env projects")] {
        if n == 0 {
            h.issues.push(format!("The decoy has no {label}, which looks odd next to the others."));
        }
    }
    h.tested = true;
    h.counts = Some(counts);
    Ok(h)
}

#[tauri::command]
pub fn get_decoy_health(
    paths: State<'_, crate::ActiveVaultPaths>,
    lock: State<'_, crate::lock::MasterLockState>,
) -> Result<Option<DecoyHealth>> {
    if !lock.status()?.has_decoy {
        return Ok(None);
    }
    Ok(Some(health(&paths.app_data_dir, Utc::now())))
}

/// Opens the decoy with its passphrase to check it, without switching to it.
#[tauri::command]
pub async fn test_decoy_vault(
    paths: State<'_, crate::ActiveVaultPaths>,
    lock: State<'_, crate::lock::MasterLockState>,
    passphrase: String,
) -> Result<DecoyHealth> {
    if !lock.check_decoy(&passphrase) {
        return Err(crate::error::YeCryptError::InvalidKey(
            "That is not the decoy passphrase. Nothing was opened.".into(),
        ));
    }
    let dir = paths.app_data_dir.clone();
    tokio::task::spawn_blocking(move || self_test(&dir, &passphrase, Utc::now()))
        .await
        .map_err(|e| crate::error::YeCryptError::PqcError(e.to_string()))?
}

/// Replaces the decoy's contents with new made-up data.
#[tauri::command]
pub async fn refresh_decoy_vault(
    paths: State<'_, crate::ActiveVaultPaths>,
    lock: State<'_, crate::lock::MasterLockState>,
    passphrase: String,
) -> Result<DecoyHealth> {
    if !lock.check_decoy(&passphrase) {
        return Err(crate::error::YeCryptError::InvalidKey(
            "That is not the decoy passphrase. Nothing was changed.".into(),
        ));
    }
    let dir = paths.app_data_dir.clone();
    let encrypt = crate::at_rest::is_enabled(&paths.active_dir);
    tokio::task::spawn_blocking(move || {
        rebuild(&dir, &passphrase, encrypt)?;
        self_test(&dir, &passphrase, Utc::now())
    })
    .await
    .map_err(|e| crate::error::YeCryptError::PqcError(e.to_string()))?
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn seeds_a_vault_that_looks_used_and_rebuilds_cleanly() {
        let base = std::env::temp_dir().join(format!("yec-decoyseed-{}", std::process::id()));
        let _ = fs::remove_dir_all(&base);
        rebuild(&base, "decoy-pass-1", false).unwrap();
        let dir = decoy_dir(&base);
        assert_eq!(KeyVault::load(dir.clone()).unwrap().list().unwrap().len(), 1);
        assert_eq!(PasswordVault::load(dir.clone()).unwrap().list_metadata().unwrap().len(), 7);
        assert_eq!(NotesVault::load(dir.clone()).unwrap().list_metadata().unwrap().len(), 1);
        assert_eq!(EnvVault::load(dir.clone()).unwrap().list_metadata().unwrap().len(), 1);
        assert_eq!(
            AuthenticatorVault::load_or_init(dir.join("authenticator_vault.json")).unwrap().list_codes(None).unwrap().len(),
            1
        );
        let h = health(&base, Utc::now());
        assert!(h.exists && !h.stale && h.age_days == Some(0) && h.issues.is_empty());
        let t = self_test(&base, "decoy-pass-1", Utc::now()).unwrap();
        assert!(t.tested && t.issues.is_empty());
        assert_eq!(t.counts.unwrap().passwords, 7);
        // Three months later it is flagged.
        let old = health(&base, Utc::now() + chrono::Duration::days(100));
        assert!(old.stale && !old.issues.is_empty());
        // Rebuilding replaces the contents instead of piling up.
        rebuild(&base, "decoy-pass-2", false).unwrap();
        assert_eq!(PasswordVault::load(dir.clone()).unwrap().list_metadata().unwrap().len(), 7);
        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn encrypted_decoy_opens_only_with_the_decoy_passphrase() {
        let base = std::env::temp_dir().join(format!("yec-decoyenc-{}", std::process::id()));
        let _ = fs::remove_dir_all(&base);
        rebuild(&base, "decoy-pass-1", true).unwrap();
        let dir = decoy_dir(&base);
        assert!(crate::at_rest::is_enabled(&dir));
        assert!(!crate::at_rest::is_unlocked(&dir));
        assert!(crate::at_rest::unlock(&dir, "passphrase", b"not-the-decoy-pass").is_err());
        crate::at_rest::unlock(&dir, "passphrase", b"decoy-pass-1").unwrap();
        assert_eq!(PasswordVault::load(dir.clone()).unwrap().list_metadata().unwrap().len(), 7);
        crate::at_rest::lock_memory(&dir);
        // The self-test opens and closes it again with the right passphrase only.
        assert!(self_test(&base, "wrong-pass-123", Utc::now()).is_err());
        let t = self_test(&base, "decoy-pass-1", Utc::now()).unwrap();
        assert!(t.encrypted && t.tested && !crate::at_rest::is_unlocked(&dir));
        let _ = fs::remove_dir_all(&base);
    }
}
