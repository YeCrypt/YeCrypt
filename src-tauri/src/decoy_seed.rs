//! The decoy vault: what opens when the decoy passphrase is typed on the lock screen.
//!
//! It is an ordinary vault in its own folder, filled with believable made-up logins, a note, a
//! 2FA account and a `.env` file, so that someone watching over your shoulder, or demanding you
//! unlock the app, sees a vault that looks lived in. Nothing in it comes from the real vault.
//! When encryption at rest is on for the real vault the decoy is encrypted the same way, with the
//! decoy passphrase, so neither folder looks more protected than the other.

use std::fs;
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
    Ok(())
}

pub fn remove(app_data_dir: &Path) {
    let _ = fs::remove_dir_all(decoy_dir(app_data_dir));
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
        let _ = fs::remove_dir_all(&base);
    }
}
