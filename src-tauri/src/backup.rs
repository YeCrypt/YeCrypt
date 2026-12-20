use std::fs;
use std::path::Path;

use chacha20poly1305::{
    aead::{Aead, KeyInit, Payload},
    XChaCha20Poly1305, XNonce,
};
use hkdf::SimpleHkdf;
use rand::rngs::SysRng;
use rand_core::{Rng as _, UnwrapErr};
use serde::{Deserialize, Serialize};
use sha3::Sha3_512;
use zeroize::Zeroizing;

use crate::authenticator::{AuthenticatorVault, OtpEntry};
use crate::crypto::kdf::derive_argon2id;
use crate::crypto::pqc::StoredKeyRecord;
use crate::crypto::signatures::{SigningVault, StoredSigningKeyRecord};
use crate::env_vault::{EncryptedEnvRecord, EnvVault};
use crate::file_vault::{EncryptedFileRecord, FileVault};
use crate::error::{Result, YeCryptError};
use crate::notes::{EncryptedNoteRecord, NotesVault};
use crate::passwords::{EncryptedPasswordRecord, PasswordVault};
use crate::vault::KeyVault;

const BACKUP_MAGIC: &[u8; 4] = b"YECB";
const BACKUP_VERSION: u16 = 1;

#[derive(Debug, Serialize, Deserialize)]
pub struct VaultBackupPayload {
    pub version: u16,
    pub exported_at: String,
    pub pqc_keys: Vec<StoredKeyRecord>,
    pub signing_keys: Vec<StoredSigningKeyRecord>,
    pub secure_notes: Vec<EncryptedNoteRecord>,
    #[serde(default)]
    pub otp_entries: Vec<OtpEntry>,
    #[serde(default)]
    pub password_entries: Vec<EncryptedPasswordRecord>,
    #[serde(default)]
    pub env_entries: Vec<EncryptedEnvRecord>,
    /// Attachments and SSH keys (absent in older backups).
    #[serde(default)]
    pub file_entries: Vec<EncryptedFileRecord>,
}

/// Snapshot of everything the vaults currently hold, in backup form.
pub fn build_payload(
    vault: &KeyVault,
    signing: &SigningVault,
    notes: &NotesVault,
    auth: &AuthenticatorVault,
    passwords: &PasswordVault,
    envs: &EnvVault,
    files: &FileVault,
) -> Result<VaultBackupPayload> {
    Ok(VaultBackupPayload {
        version: BACKUP_VERSION,
        exported_at: chrono::Utc::now().to_rfc3339(),
        pqc_keys: vault.snapshot()?,
        signing_keys: signing.snapshot()?,
        secure_notes: notes.snapshot()?,
        otp_entries: auth.snapshot()?,
        password_entries: passwords.snapshot()?,
        env_entries: envs.snapshot()?,
        file_entries: files.snapshot()?,
    })
}

/// Decrypts the bytes of a `.yec-backup` file without touching any vault.
pub fn decrypt_backup_bytes(raw: &[u8], passphrase: &str) -> Result<VaultBackupPayload> {
    let header_len = 4 + 2 + 32 + 24;
    if raw.len() < header_len + 16 || &raw[..4] != BACKUP_MAGIC {
        return Err(YeCryptError::InvalidFormat("Invalid .yec-backup file".into()));
    }
    let version = u16::from_le_bytes([raw[4], raw[5]]);
    if version != BACKUP_VERSION {
        return Err(YeCryptError::InvalidFormat(format!(
            "Unsupported backup version: {version}"
        )));
    }
    let mut salt = [0u8; 32];
    salt.copy_from_slice(&raw[6..38]);
    let nonce_bytes = &raw[38..62];
    let aad = &raw[..header_len];
    let ct = &raw[header_len..];

    let key = derive_backup_key(passphrase, &salt)?;
    let cipher = XChaCha20Poly1305::new((&*key).into());
    let nonce = XNonce::try_from(nonce_bytes)
        .map_err(|_| YeCryptError::InvalidFormat("Invalid nonce".into()))?;
    let plain = Zeroizing::new(
        cipher
            .decrypt(&nonce, Payload { msg: ct, aad })
            .map_err(|_| YeCryptError::AuthenticationFailed)?,
    );
    serde_json::from_slice(&plain).map_err(|e| YeCryptError::Serialization(e.to_string()))
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct BackupExportResult {
    pub output_path: String,
    pub pqc_key_count: usize,
    pub signing_key_count: usize,
    pub note_count: usize,
    pub otp_count: usize,
    pub password_count: usize,
    pub env_count: usize,
    pub file_count: usize,
    pub file_size: u64,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct BackupImportResult {
    /// True when the typed passphrase failed and the one saved for scheduled backups opened it.
    #[serde(default)]
    pub used_saved_schedule_passphrase: bool,
    pub pqc_key_count: usize,
    pub signing_key_count: usize,
    pub note_count: usize,
    pub otp_count: usize,
    pub password_count: usize,
    pub env_count: usize,
    pub file_count: usize,
}

fn derive_backup_key(passphrase: &str, salt: &[u8; 32]) -> Result<Zeroizing<[u8; 32]>> {
    // High Argon2id cost (128 MiB, t=4, p=4)
    let base = derive_argon2id(passphrase, salt, 131_072, 4, 4)?;
    let hk = SimpleHkdf::<Sha3_512>::new(Some(b"YeCrypt-VaultBackup-v1"), &*base);
    let mut key = Zeroizing::new([0u8; 32]);
    hk.expand(b"master-backup-key", &mut *key)
        .map_err(|e| YeCryptError::KdfError(e.to_string()))?;
    Ok(key)
}

pub fn export_full_backup(
    vault: &KeyVault,
    signing: &SigningVault,
    notes: &NotesVault,
    auth: &AuthenticatorVault,
    passwords: &PasswordVault,
    envs: &EnvVault,
    files: &FileVault,
    dest_path: &str,
    passphrase: &str,
) -> Result<BackupExportResult> {
    if passphrase.len() < 8 {
        return Err(YeCryptError::InvalidKey(
            "Backup passphrase must be at least 8 characters".into(),
        ));
    }

    let pqc_keys = vault.snapshot()?;
    let signing_keys = signing.snapshot()?;
    let secure_notes = notes.snapshot()?;
    let otp_entries = auth.snapshot()?;
    let password_entries = passwords.snapshot()?;
    let env_entries = envs.snapshot()?;
    let file_entries = files.snapshot()?;

    let pqc_key_count = pqc_keys.len();
    let signing_key_count = signing_keys.len();
    let note_count = secure_notes.len();
    let otp_count = otp_entries.len();
    let password_count = password_entries.len();
    let env_count = env_entries.len();
    let file_count = file_entries.len();

    let payload = VaultBackupPayload {
        version: BACKUP_VERSION,
        exported_at: chrono::Utc::now().to_rfc3339(),
        pqc_keys,
        signing_keys,
        secure_notes,
        otp_entries,
        password_entries,
        env_entries,
        file_entries,
    };
    let plain = Zeroizing::new(
        serde_json::to_vec(&payload).map_err(|e| YeCryptError::Serialization(e.to_string()))?,
    );

    let mut rng = UnwrapErr(SysRng);
    let mut salt = [0u8; 32];
    let mut nonce_bytes = [0u8; 24];
    rng.fill_bytes(&mut salt);
    rng.fill_bytes(&mut nonce_bytes);

    let key = derive_backup_key(passphrase, &salt)?;
    let cipher = XChaCha20Poly1305::new((&*key).into());
    let nonce = XNonce::try_from(nonce_bytes.as_slice())
        .map_err(|_| YeCryptError::PqcError("Invalid nonce".into()))?;

    let mut aad = Vec::with_capacity(6 + 32 + 24);
    aad.extend_from_slice(BACKUP_MAGIC);
    aad.extend_from_slice(&BACKUP_VERSION.to_le_bytes());
    aad.extend_from_slice(&salt);
    aad.extend_from_slice(&nonce_bytes);

    let ct = cipher
        .encrypt(
            &nonce,
            Payload {
                msg: plain.as_slice(),
                aad: &aad,
            },
        )
        .map_err(|_| YeCryptError::AuthenticationFailed)?;

    let mut out = Vec::with_capacity(aad.len() + ct.len());
    out.extend_from_slice(&aad);
    out.extend_from_slice(&ct);
    fs::write(Path::new(dest_path), &out)?;

    Ok(BackupExportResult {
        output_path: dest_path.to_string(),
        pqc_key_count,
        signing_key_count,
        note_count,
        otp_count,
        password_count,
        env_count,
        file_count,
        file_size: out.len() as u64,
    })
}

pub fn import_full_backup(
    vault: &KeyVault,
    signing: &SigningVault,
    notes: &NotesVault,
    auth: &AuthenticatorVault,
    passwords: &PasswordVault,
    envs: &EnvVault,
    files: &FileVault,
    src_path: &str,
    passphrase: &str,
    merge: bool,
) -> Result<BackupImportResult> {
    let raw = fs::read(Path::new(src_path))?;
    // Scheduled backups are encrypted with the passphrase saved for them, which is easy to confuse
    // with the one typed in Settings. When the typed one fails, try the saved one before giving up.
    let mut used_saved_schedule_passphrase = false;
    let payload = match decrypt_backup_bytes(&raw, passphrase) {
        Ok(p) => p,
        Err(YeCryptError::AuthenticationFailed) => {
            match crate::scheduled_backup::stored_passphrase().filter(|s| s != passphrase) {
                Some(saved) => match decrypt_backup_bytes(&raw, &saved) {
                    Ok(p) => {
                        used_saved_schedule_passphrase = true;
                        p
                    }
                    Err(_) => return Err(YeCryptError::AuthenticationFailed),
                },
                None => return Err(YeCryptError::AuthenticationFailed),
            }
        }
        Err(e) => return Err(e),
    };

    let pqc_key_count = payload.pqc_keys.len();
    let signing_key_count = payload.signing_keys.len();
    let note_count = payload.secure_notes.len();
    let otp_count = payload.otp_entries.len();
    let password_count = payload.password_entries.len();
    let env_count = payload.env_entries.len();
    let file_count = payload.file_entries.len();

    vault.restore(payload.pqc_keys, merge)?;
    signing.restore(payload.signing_keys, merge)?;
    notes.restore(payload.secure_notes, merge)?;
    auth.restore(payload.otp_entries, merge)?;
    passwords.restore(payload.password_entries, merge)?;
    envs.restore(payload.env_entries, merge)?;
    files.restore(payload.file_entries, merge)?;

    Ok(BackupImportResult {
        used_saved_schedule_passphrase,
        pqc_key_count,
        signing_key_count,
        note_count,
        otp_count,
        password_count,
        env_count,
        file_count,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::crypto::pqc::generate_hybrid_keypair;
    use crate::crypto::signatures::generate_signing_keypair;

    #[test]
    fn roundtrip_vault_backup_export_and_import() {
        let dir1 = std::env::temp_dir().join(format!("yecrypt_bk1_{}", std::process::id()));
        let dir2 = std::env::temp_dir().join(format!("yecrypt_bk2_{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir1);
        let _ = fs::remove_dir_all(&dir2);

        let v1 = KeyVault::load(dir1.clone()).unwrap();
        let s1 = SigningVault::load(dir1.clone()).unwrap();
        let n1 = NotesVault::load(dir1.clone()).unwrap();
        let a1 = AuthenticatorVault::load_or_init(dir1.join("authenticator_vault.json")).unwrap();
        let p1 = PasswordVault::load(dir1.clone()).unwrap();
        let e1 = EnvVault::load(dir1.clone()).unwrap();
        let f1 = FileVault::load(dir1.clone()).unwrap();

        let kp = generate_hybrid_keypair("Backup PQC", None).unwrap();
        v1.add(kp.clone()).unwrap();
        s1.add(generate_signing_keypair("Backup Sig", None).unwrap())
            .unwrap();
        n1.save_note(&kp, "", None, "Title", "Recovery", "Secret seed")
            .unwrap();
        a1.add_from_uri(
            "otpauth://totp/GitHub:test?secret=JBSWY3DPEHPK3PXP&issuer=GitHub",
            None,
        )
        .unwrap();
        p1.save_entry(&kp, "", None, "GitHub", "user@example.com", "pw123!", "https://github.com", "Dev", "")
            .unwrap();
        e1.save_entry(&kp, "", None, "API", "Production", "", "API_KEY=123")
            .unwrap();
        f1.save(
            &kp,
            "",
            crate::file_vault::NewEntry {
                kind: "file",
                label: "Passport",
                expires_at: None,
                name: "p.pdf",
                data: b"pdf",
                public_key: None,
                fingerprint: None,
                algorithm: None,
            },
        )
        .unwrap();

        let bk_path = dir1.join("full.yec-backup");
        let exp = export_full_backup(
            &v1,
            &s1,
            &n1,
            &a1,
            &p1,
            &e1,
            &f1,
            &bk_path.display().to_string(),
            "SuperSecretBackup99",
        )
        .unwrap();
        assert_eq!(exp.pqc_key_count, 1);
        assert_eq!(exp.signing_key_count, 1);
        assert_eq!(exp.note_count, 1);
        assert_eq!(exp.otp_count, 1);
        assert_eq!(exp.password_count, 1);
        assert_eq!(exp.env_count, 1);
        assert_eq!(exp.file_count, 1);

        let v2 = KeyVault::load(dir2.clone()).unwrap();
        let s2 = SigningVault::load(dir2.clone()).unwrap();
        let n2 = NotesVault::load(dir2.clone()).unwrap();
        let a2 = AuthenticatorVault::load_or_init(dir2.join("authenticator_vault.json")).unwrap();
        let p2 = PasswordVault::load(dir2.clone()).unwrap();
        let e2 = EnvVault::load(dir2.clone()).unwrap();
        let f2 = FileVault::load(dir2.clone()).unwrap();

        // Wrong password fails
        assert!(import_full_backup(
            &v2,
            &s2,
            &n2,
            &a2,
            &p2,
            &e2,
            &f2,
            &bk_path.display().to_string(),
            "WrongPass123",
            true
        )
        .is_err());

        let imp = import_full_backup(
            &v2,
            &s2,
            &n2,
            &a2,
            &p2,
            &e2,
            &f2,
            &bk_path.display().to_string(),
            "SuperSecretBackup99",
            true,
        )
        .unwrap();
        assert_eq!(imp.pqc_key_count, 1);
        assert_eq!(imp.signing_key_count, 1);
        assert_eq!(imp.note_count, 1);
        assert_eq!(imp.otp_count, 1);
        assert_eq!(imp.password_count, 1);
        assert_eq!(imp.env_count, 1);
        assert_eq!(imp.file_count, 1);
        assert_eq!(v2.list().unwrap().len(), 1);
        assert_eq!(s2.list().unwrap().len(), 1);
        assert_eq!(n2.list_metadata().unwrap().len(), 1);
        assert_eq!(a2.list_codes(None).unwrap().len(), 1);
        assert_eq!(p2.list_metadata().unwrap().len(), 1);
        assert_eq!(e2.list_metadata().unwrap().len(), 1);
        assert_eq!(f2.list_metadata().unwrap().len(), 1);

        let _ = fs::remove_dir_all(&dir1);
        let _ = fs::remove_dir_all(&dir2);
    }
}
