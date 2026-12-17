use std::fs;
use std::path::PathBuf;
use std::sync::{Arc, Mutex};

use base64::{engine::general_purpose::STANDARD as B64, Engine as _};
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

use crate::crypto::kdf::derive_argon2id;
use crate::crypto::pqc::{hybrid_decapsulate, hybrid_encapsulate, StoredKeyRecord};
use crate::error::{Result, YeCryptError};

#[derive(Debug, Clone, Serialize, Deserialize)]
struct PlainPasswordPayload {
    service: String,
    username: String,
    password: String,
    url: String,
    category: String,
    notes: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct EncryptedPasswordRecord {
    pub id: String,
    pub key_id: String,
    pub created_at: String,
    pub updated_at: String,
    pub ml_kem_ct_b64: String,
    pub ephemeral_x25519_pk_b64: String,
    pub salt_b64: String,
    pub nonce_b64: String,
    pub ciphertext_b64: String,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct PasswordEntryMetadata {
    pub id: String,
    pub key_id: String,
    pub created_at: String,
    pub updated_at: String,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct DecryptedPasswordEntry {
    pub id: String,
    pub key_id: String,
    pub service: String,
    pub username: String,
    pub password: String,
    pub url: String,
    pub category: String,
    pub notes: String,
    pub created_at: String,
    pub updated_at: String,
}

#[derive(Clone)]
pub struct PasswordVault {
    file_path: PathBuf,
    records: Arc<Mutex<Vec<EncryptedPasswordRecord>>>,
}

fn derive_password_entry_key(
    ml_kem_ss: &[u8; 32],
    x25519_ss: &[u8; 32],
    passphrase_key: Option<&[u8; 32]>,
    entry_id: &str,
) -> Result<Zeroizing<[u8; 32]>> {
    let mut ikm = Zeroizing::new(Vec::with_capacity(96));
    ikm.extend_from_slice(ml_kem_ss);
    ikm.extend_from_slice(x25519_ss);
    if let Some(pk) = passphrase_key {
        ikm.extend_from_slice(pk);
    }

    let hk = SimpleHkdf::<Sha3_512>::new(Some(b"YeCrypt-PasswordVault-v1"), &ikm);
    let mut key = Zeroizing::new([0u8; 32]);
    hk.expand(entry_id.as_bytes(), &mut *key)
        .map_err(|e| YeCryptError::KdfError(e.to_string()))?;
    Ok(key)
}

impl PasswordVault {
    pub fn load(app_data_dir: PathBuf) -> Result<Self> {
        fs::create_dir_all(&app_data_dir)?;
        let file_path = app_data_dir.join("passwords_vault.json");
        let records = if file_path.exists() {
            let raw = fs::read_to_string(&file_path)?;
            serde_json::from_str(&raw).unwrap_or_default()
        } else {
            Vec::new()
        };
        Ok(Self {
            file_path,
            records: Arc::new(Mutex::new(records)),
        })
    }

    fn persist(&self, records: &[EncryptedPasswordRecord]) -> Result<()> {
        let json = serde_json::to_string_pretty(records)
            .map_err(|e| YeCryptError::Serialization(e.to_string()))?;
        fs::write(&self.file_path, json)?;
        Ok(())
    }

    pub fn list_metadata(&self) -> Result<Vec<PasswordEntryMetadata>> {
        let guard = self
            .records
            .lock()
            .map_err(|_| YeCryptError::PqcError("Password vault lock poisoned".into()))?;
        Ok(guard
            .iter()
            .map(|r| PasswordEntryMetadata {
                id: r.id.clone(),
                key_id: r.key_id.clone(),
                created_at: r.created_at.clone(),
                updated_at: r.updated_at.clone(),
            })
            .collect())
    }

    pub fn save_entry(
        &self,
        key_record: &StoredKeyRecord,
        entry_passphrase: &str,
        id_opt: Option<String>,
        service: &str,
        username: &str,
        password: &str,
        url: &str,
        category: &str,
        notes: &str,
    ) -> Result<PasswordEntryMetadata> {
        if service.trim().is_empty() || password.is_empty() {
            return Err(YeCryptError::InvalidPath(
                "Service name and password are required".into(),
            ));
        }

        let mut rng = UnwrapErr(SysRng);
        let now = chrono::Utc::now().to_rfc3339();
        let entry_id = id_opt.filter(|s| !s.trim().is_empty()).unwrap_or_else(|| {
            let mut id_bytes = [0u8; 8];
            rng.fill_bytes(&mut id_bytes);
            hex::encode(id_bytes)
        });

        let encap = hybrid_encapsulate(&key_record.public_key_b64)?;

        let mut salt = [0u8; 32];
        rng.fill_bytes(&mut salt);
        let pw_key = if entry_passphrase.is_empty() {
            None
        } else {
            Some(derive_argon2id(entry_passphrase, &salt, 65_536, 3, 4)?)
        };

        let aead_key = derive_password_entry_key(
            &encap.ml_kem_ss,
            &encap.x25519_ss,
            pw_key.as_deref(),
            &entry_id,
        )?;
        let cipher = XChaCha20Poly1305::new((&*aead_key).into());

        let mut nonce_bytes = [0u8; 24];
        rng.fill_bytes(&mut nonce_bytes);
        let nonce = XNonce::try_from(nonce_bytes.as_slice())
            .map_err(|_| YeCryptError::PqcError("Invalid nonce".into()))?;

        let payload = PlainPasswordPayload {
            service: service.trim().to_string(),
            username: username.trim().to_string(),
            password: password.to_string(),
            url: url.trim().to_string(),
            category: category.trim().to_string(),
            notes: notes.to_string(),
        };
        let plain_bytes = Zeroizing::new(
            serde_json::to_vec(&payload).map_err(|e| YeCryptError::Serialization(e.to_string()))?,
        );

        let ct = cipher
            .encrypt(
                &nonce,
                Payload {
                    msg: plain_bytes.as_slice(),
                    aad: entry_id.as_bytes(),
                },
            )
            .map_err(|_| YeCryptError::AuthenticationFailed)?;

        let mut guard = self
            .records
            .lock()
            .map_err(|_| YeCryptError::PqcError("Password vault lock poisoned".into()))?;

        let created_at = guard
            .iter()
            .find(|r| r.id == entry_id)
            .map(|r| r.created_at.clone())
            .unwrap_or_else(|| now.clone());

        let record = EncryptedPasswordRecord {
            id: entry_id.clone(),
            key_id: key_record.id.clone(),
            created_at: created_at.clone(),
            updated_at: now.clone(),
            ml_kem_ct_b64: B64.encode(&encap.ml_kem_ct),
            ephemeral_x25519_pk_b64: B64.encode(encap.ephemeral_x25519_pk),
            salt_b64: B64.encode(salt),
            nonce_b64: B64.encode(nonce_bytes),
            ciphertext_b64: B64.encode(ct),
        };

        if let Some(pos) = guard.iter().position(|r| r.id == entry_id) {
            guard[pos] = record;
        } else {
            guard.insert(0, record);
        }
        self.persist(&guard)?;

        Ok(PasswordEntryMetadata {
            id: entry_id,
            key_id: key_record.id.clone(),
            created_at,
            updated_at: now,
        })
    }

    pub fn decrypt_entry(
        &self,
        entry_id: &str,
        key_record: &StoredKeyRecord,
        key_passphrase: Option<&str>,
        entry_passphrase: &str,
    ) -> Result<DecryptedPasswordEntry> {
        let rec = {
            let guard = self
                .records
                .lock()
                .map_err(|_| YeCryptError::PqcError("Password vault lock poisoned".into()))?;
            guard
                .iter()
                .find(|r| r.id == entry_id)
                .cloned()
                .ok_or_else(|| YeCryptError::InvalidPath("Password entry not found".into()))?
        };

        let ml_kem_ct = B64
            .decode(&rec.ml_kem_ct_b64)
            .map_err(|e| YeCryptError::InvalidFormat(e.to_string()))?;
        let eph_pk_vec = B64
            .decode(&rec.ephemeral_x25519_pk_b64)
            .map_err(|e| YeCryptError::InvalidFormat(e.to_string()))?;
        let salt_vec = B64
            .decode(&rec.salt_b64)
            .map_err(|e| YeCryptError::InvalidFormat(e.to_string()))?;
        let nonce_vec = B64
            .decode(&rec.nonce_b64)
            .map_err(|e| YeCryptError::InvalidFormat(e.to_string()))?;
        let ct = B64
            .decode(&rec.ciphertext_b64)
            .map_err(|e| YeCryptError::InvalidFormat(e.to_string()))?;

        if eph_pk_vec.len() != 32 || salt_vec.len() != 32 || nonce_vec.len() != 24 {
            return Err(YeCryptError::InvalidFormat(
                "Corrupted password entry header".into(),
            ));
        }

        let mut eph_pk = [0u8; 32];
        eph_pk.copy_from_slice(&eph_pk_vec);
        let mut salt = [0u8; 32];
        salt.copy_from_slice(&salt_vec);

        let (ml_ss, x_ss) = hybrid_decapsulate(key_record, key_passphrase, &ml_kem_ct, &eph_pk)?;
        let pw_key = if entry_passphrase.is_empty() {
            None
        } else {
            Some(derive_argon2id(entry_passphrase, &salt, 65_536, 3, 4)?)
        };

        let aead_key =
            derive_password_entry_key(&ml_ss, &x_ss, pw_key.as_deref(), &rec.id)?;
        let cipher = XChaCha20Poly1305::new((&*aead_key).into());
        let nonce = XNonce::try_from(nonce_vec.as_slice())
            .map_err(|_| YeCryptError::InvalidFormat("Invalid nonce".into()))?;

        let plain = Zeroizing::new(
            cipher
                .decrypt(
                    &nonce,
                    Payload {
                        msg: ct.as_slice(),
                        aad: rec.id.as_bytes(),
                    },
                )
                .map_err(|_| YeCryptError::AuthenticationFailed)?,
        );

        let payload: PlainPasswordPayload = serde_json::from_slice(&plain)
            .map_err(|e| YeCryptError::Serialization(e.to_string()))?;

        Ok(DecryptedPasswordEntry {
            id: rec.id,
            key_id: rec.key_id,
            service: payload.service,
            username: payload.username,
            password: payload.password,
            url: payload.url,
            category: payload.category,
            notes: payload.notes,
            created_at: rec.created_at,
            updated_at: rec.updated_at,
        })
    }

    pub fn delete_entry(&self, entry_id: &str) -> Result<()> {
        let mut guard = self
            .records
            .lock()
            .map_err(|_| YeCryptError::PqcError("Password vault lock poisoned".into()))?;
        guard.retain(|r| r.id != entry_id);
        self.persist(&guard)
    }

    pub fn snapshot(&self) -> Result<Vec<EncryptedPasswordRecord>> {
        let guard = self
            .records
            .lock()
            .map_err(|_| YeCryptError::PqcError("Password vault lock poisoned".into()))?;
        Ok(guard.clone())
    }

    pub fn restore(&self, incoming: Vec<EncryptedPasswordRecord>, merge: bool) -> Result<()> {
        let mut guard = self
            .records
            .lock()
            .map_err(|_| YeCryptError::PqcError("Password vault lock poisoned".into()))?;
        if merge {
            for rec in incoming {
                if !guard.iter().any(|existing| existing.id == rec.id) {
                    guard.push(rec);
                }
            }
        } else {
            *guard = incoming;
        }
        self.persist(&guard)
    }
}

#[cfg(test)]
mod tests {
    use super::PasswordVault;
    use crate::crypto::pqc::generate_hybrid_keypair;
    use std::fs;

    #[test]
    fn roundtrip_encrypted_password_vault() {
        let dir = std::env::temp_dir().join(format!("yecrypt_pw_{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);

        let kp = generate_hybrid_keypair("Vault Key", Some("kp-pass")).unwrap();
        let vault = PasswordVault::load(dir.clone()).unwrap();

        let meta = vault
            .save_entry(
                &kp,
                "entry-secret",
                None,
                "Proton Mail",
                "alice@proton.me",
                "Tr0ub4dor&3!Quantum",
                "https://mail.proton.me",
                "Email",
                "Recovery email enabled",
            )
            .unwrap();

        let disk_raw = fs::read_to_string(dir.join("passwords_vault.json")).unwrap();
        assert!(!disk_raw.contains("Proton Mail"));
        assert!(!disk_raw.contains("Tr0ub4dor&3!Quantum"));

        let dec = vault
            .decrypt_entry(&meta.id, &kp, Some("kp-pass"), "entry-secret")
            .unwrap();
        assert_eq!(dec.service, "Proton Mail");
        assert_eq!(dec.username, "alice@proton.me");
        assert_eq!(dec.password, "Tr0ub4dor&3!Quantum");
        assert_eq!(dec.url, "https://mail.proton.me");

        assert!(vault
            .decrypt_entry(&meta.id, &kp, Some("kp-pass"), "wrong")
            .is_err());

        vault.delete_entry(&meta.id).unwrap();
        assert!(vault.list_metadata().unwrap().is_empty());

        let _ = fs::remove_dir_all(&dir);
    }
}
