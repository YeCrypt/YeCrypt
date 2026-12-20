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

pub const MAX_ATTACHMENT_BYTES: usize = 2 * 1024 * 1024;
pub const MAX_ATTACHMENTS_PER_ITEM: usize = 5;

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ItemAttachment {
    pub id: String,
    pub name: String,
    pub mime_type: String,
    pub size: usize,
    pub data_b64: String,
}

pub fn validate_attachments(attachments: &[ItemAttachment]) -> Result<()> {
    if attachments.len() > MAX_ATTACHMENTS_PER_ITEM {
        return Err(YeCryptError::InvalidPath(format!(
            "At most {MAX_ATTACHMENTS_PER_ITEM} attachments per item are allowed."
        )));
    }
    for att in attachments {
        if att.size > MAX_ATTACHMENT_BYTES || att.data_b64.len() > MAX_ATTACHMENT_BYTES * 4 / 3 + 16 {
            return Err(YeCryptError::InvalidPath(format!(
                "Attachment \"{}\" exceeds the 2 MiB limit.",
                att.name
            )));
        }
    }
    Ok(())
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct PlainNotePayload {
    title: String,
    category: String,
    content: String,
    #[serde(default)]
    attachments: Vec<ItemAttachment>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct EncryptedNoteRecord {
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
pub struct NoteMetadata {
    pub id: String,
    pub key_id: String,
    pub created_at: String,
    pub updated_at: String,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct DecryptedNote {
    pub id: String,
    pub key_id: String,
    pub title: String,
    pub category: String,
    pub content: String,
    pub attachments: Vec<ItemAttachment>,
    pub created_at: String,
    pub updated_at: String,
}

#[derive(Clone)]
pub struct NotesVault {
    file_path: PathBuf,
    records: Arc<Mutex<Vec<EncryptedNoteRecord>>>,
}

pub fn derive_note_key(
    ml_kem_ss: &[u8; 32],
    x25519_ss: &[u8; 32],
    passphrase_key: Option<&[u8; 32]>,
    note_id: &str,
) -> Result<Zeroizing<[u8; 32]>> {
    let mut ikm = Zeroizing::new(Vec::with_capacity(96));
    ikm.extend_from_slice(ml_kem_ss);
    ikm.extend_from_slice(x25519_ss);
    if let Some(pk) = passphrase_key {
        ikm.extend_from_slice(pk);
    }

    let hk = SimpleHkdf::<Sha3_512>::new(Some(b"YeCrypt-SecureNote-v1"), &ikm);
    let mut key = Zeroizing::new([0u8; 32]);
    hk.expand(note_id.as_bytes(), &mut *key)
        .map_err(|e| YeCryptError::KdfError(e.to_string()))?;
    Ok(key)
}

impl NotesVault {
    pub fn load(app_data_dir: PathBuf) -> Result<Self> {
        fs::create_dir_all(&app_data_dir)?;
        let file_path = app_data_dir.join("secure_notes.json");
        let records = if file_path.exists() {
            let raw = crate::at_rest::read_to_string(&file_path)?;
            serde_json::from_str::<Vec<EncryptedNoteRecord>>(&raw).unwrap_or_default()
        } else {
            Vec::new()
        };
        Ok(Self {
            file_path,
            records: Arc::new(Mutex::new(records)),
        })
    }

    fn save_locked(&self, records: &[EncryptedNoteRecord]) -> Result<()> {
        let json = serde_json::to_string_pretty(records)
            .map_err(|e| YeCryptError::Serialization(e.to_string()))?;
        crate::at_rest::write(&self.file_path, json)?;
        Ok(())
    }

    pub fn list_metadata(&self) -> Result<Vec<NoteMetadata>> {
        let guard = self
            .records
            .lock()
            .map_err(|_| YeCryptError::InvalidKey("Failed to access notes vault".into()))?;
        Ok(guard
            .iter()
            .map(|r| NoteMetadata {
                id: r.id.clone(),
                key_id: r.key_id.clone(),
                created_at: r.created_at.clone(),
                updated_at: r.updated_at.clone(),
            })
            .collect())
    }

    pub fn save_note(
        &self,
        key_record: &StoredKeyRecord,
        note_passphrase: &str,
        note_id: Option<&str>,
        title: &str,
        category: &str,
        content: &str,
    ) -> Result<DecryptedNote> {
        self.save_note_with_attachments(
            key_record,
            note_passphrase,
            note_id,
            title,
            category,
            content,
            Vec::new(),
        )
    }

    pub fn save_note_with_attachments(
        &self,
        key_record: &StoredKeyRecord,
        note_passphrase: &str,
        note_id: Option<&str>,
        title: &str,
        category: &str,
        content: &str,
        attachments: Vec<ItemAttachment>,
    ) -> Result<DecryptedNote> {
        validate_attachments(&attachments)?;
        let mut rng = UnwrapErr(SysRng);
        let id = match note_id {
            Some(existing) if !existing.is_empty() => existing.to_string(),
            _ => {
                let mut id_bytes = [0u8; 8];
                rng.fill_bytes(&mut id_bytes);
                hex::encode(id_bytes)
            }
        };

        let encap = hybrid_encapsulate(&key_record.public_key_b64)?;
        let mut salt = [0u8; 32];
        let mut nonce_bytes = [0u8; 24];
        rng.fill_bytes(&mut salt);
        rng.fill_bytes(&mut nonce_bytes);

        let pw_key = if note_passphrase.is_empty() {
            None
        } else {
            Some(derive_argon2id(note_passphrase, &salt, 65_536, 3, 4)?)
        };
        let note_key = derive_note_key(
            &encap.ml_kem_ss,
            &encap.x25519_ss,
            pw_key.as_deref(),
            &id,
        )?;

        let payload = PlainNotePayload {
            title: title.to_string(),
            category: category.to_string(),
            content: content.to_string(),
            attachments: attachments.clone(),
        };
        let plain = serde_json::to_vec(&payload)
            .map_err(|e| YeCryptError::Serialization(e.to_string()))?;

        let cipher = XChaCha20Poly1305::new((&*note_key).into());
        let nonce = XNonce::try_from(nonce_bytes.as_slice())
            .map_err(|_| YeCryptError::PqcError("Invalid nonce".into()))?;
        let aad = format!("{id}:{}", key_record.id);
        let ct = cipher
            .encrypt(
                &nonce,
                Payload {
                    msg: &plain,
                    aad: aad.as_bytes(),
                },
            )
            .map_err(|_| YeCryptError::AuthenticationFailed)?;

        let now = chrono::Utc::now().to_rfc3339();
        let mut guard = self
            .records
            .lock()
            .map_err(|_| YeCryptError::InvalidKey("Failed to access notes vault".into()))?;

        let created_at = guard
            .iter()
            .find(|r| r.id == id)
            .map(|r| r.created_at.clone())
            .unwrap_or_else(|| now.clone());

        let record = EncryptedNoteRecord {
            id: id.clone(),
            key_id: key_record.id.clone(),
            created_at: created_at.clone(),
            updated_at: now.clone(),
            ml_kem_ct_b64: B64.encode(&encap.ml_kem_ct),
            ephemeral_x25519_pk_b64: B64.encode(encap.ephemeral_x25519_pk),
            salt_b64: B64.encode(salt),
            nonce_b64: B64.encode(nonce_bytes),
            ciphertext_b64: B64.encode(ct),
        };

        if let Some(pos) = guard.iter().position(|r| r.id == id) {
            guard[pos] = record;
        } else {
            guard.push(record);
        }
        self.save_locked(&guard)?;

        Ok(DecryptedNote {
            id,
            key_id: key_record.id.clone(),
            title: title.to_string(),
            category: category.to_string(),
            content: content.to_string(),
            attachments,
            created_at,
            updated_at: now,
        })
    }

    pub fn decrypt_note(
        &self,
        note_id: &str,
        key_record: &StoredKeyRecord,
        key_passphrase: Option<&str>,
        note_passphrase: &str,
    ) -> Result<DecryptedNote> {
        let record = {
            let guard = self
                .records
                .lock()
                .map_err(|_| YeCryptError::InvalidKey("Failed to access notes vault".into()))?;
            guard
                .iter()
                .find(|r| r.id == note_id)
                .cloned()
                .ok_or_else(|| YeCryptError::InvalidPath("Secure note not found".into()))?
        };

        if record.key_id != key_record.id {
            return Err(YeCryptError::InvalidKey(
                "Selected PQC key does not match this note".into(),
            ));
        }

        let ml_ct = B64
            .decode(&record.ml_kem_ct_b64)
            .map_err(|e| YeCryptError::InvalidFormat(e.to_string()))?;
        let eph_vec = B64
            .decode(&record.ephemeral_x25519_pk_b64)
            .map_err(|e| YeCryptError::InvalidFormat(e.to_string()))?;
        let salt_vec = B64
            .decode(&record.salt_b64)
            .map_err(|e| YeCryptError::InvalidFormat(e.to_string()))?;
        let nonce_vec = B64
            .decode(&record.nonce_b64)
            .map_err(|e| YeCryptError::InvalidFormat(e.to_string()))?;
        let ct = B64
            .decode(&record.ciphertext_b64)
            .map_err(|e| YeCryptError::InvalidFormat(e.to_string()))?;

        if eph_vec.len() != 32 || salt_vec.len() != 32 {
            return Err(YeCryptError::InvalidFormat("Corrupted note record".into()));
        }
        let mut eph_pk = [0u8; 32];
        eph_pk.copy_from_slice(&eph_vec);
        let mut salt = [0u8; 32];
        salt.copy_from_slice(&salt_vec);

        let (ml_ss, x_ss) =
            hybrid_decapsulate(key_record, key_passphrase, &ml_ct, &eph_pk)?;
        let pw_key = if note_passphrase.is_empty() {
            None
        } else {
            Some(derive_argon2id(note_passphrase, &salt, 65_536, 3, 4)?)
        };
        let note_key = derive_note_key(&ml_ss, &x_ss, pw_key.as_deref(), &record.id)?;

        let cipher = XChaCha20Poly1305::new((&*note_key).into());
        let nonce = XNonce::try_from(nonce_vec.as_slice())
            .map_err(|_| YeCryptError::InvalidFormat("Invalid nonce".into()))?;
        let aad = format!("{}:{}", record.id, record.key_id);
        let plain = cipher
            .decrypt(
                &nonce,
                Payload {
                    msg: &ct,
                    aad: aad.as_bytes(),
                },
            )
            .map_err(|_| YeCryptError::AuthenticationFailed)?;

        let payload: PlainNotePayload = serde_json::from_slice(&plain)
            .map_err(|e| YeCryptError::Serialization(e.to_string()))?;

        Ok(DecryptedNote {
            id: record.id,
            key_id: record.key_id,
            title: payload.title,
            category: payload.category,
            content: payload.content,
            attachments: payload.attachments,
            created_at: record.created_at,
            updated_at: record.updated_at,
        })
    }

    /// The stored (still encrypted) record, for the trash.
    pub fn export_record(&self, id: &str) -> Result<Option<serde_json::Value>> {
        let guard = self.records.lock().map_err(|_| YeCryptError::PqcError("Vault lock poisoned".into()))?;
        guard
            .iter()
            .find(|r| r.id == id)
            .map(|r| serde_json::to_value(r).map_err(|e| YeCryptError::Serialization(e.to_string())))
            .transpose()
    }

    /// Puts a record back (from the trash). Refuses if the id is already in use.
    pub fn import_record(&self, value: serde_json::Value) -> Result<()> {
        let rec: EncryptedNoteRecord =
            serde_json::from_value(value).map_err(|e| YeCryptError::Serialization(e.to_string()))?;
        let mut guard = self.records.lock().map_err(|_| YeCryptError::PqcError("Vault lock poisoned".into()))?;
        if guard.iter().any(|r| r.id == rec.id) {
            return Err(YeCryptError::InvalidPath("An entry with this id already exists.".into()));
        }
        guard.push(rec);
        self.save_locked(&guard)
    }

    pub fn delete_note(&self, note_id: &str) -> Result<()> {
        let mut guard = self
            .records
            .lock()
            .map_err(|_| YeCryptError::InvalidKey("Failed to access notes vault".into()))?;
        guard.retain(|r| r.id != note_id);
        self.save_locked(&guard)?;
        Ok(())
    }

    pub fn clear_all(&self) -> Result<usize> {
        let mut guard = self
            .records
            .lock()
            .map_err(|_| YeCryptError::InvalidKey("Failed to access notes vault".into()))?;
        let count = guard.len();
        guard.clear();
        self.save_locked(&guard)?;
        Ok(count)
    }

    pub fn snapshot(&self) -> Result<Vec<EncryptedNoteRecord>> {
        let guard = self
            .records
            .lock()
            .map_err(|_| YeCryptError::InvalidKey("Failed to access notes vault".into()))?;
        Ok(guard.clone())
    }

    pub fn restore(&self, incoming: Vec<EncryptedNoteRecord>, merge: bool) -> Result<usize> {
        let mut guard = self
            .records
            .lock()
            .map_err(|_| YeCryptError::InvalidKey("Failed to access notes vault".into()))?;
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

#[cfg(test)]
mod tests {
    use super::NotesVault;
    use crate::crypto::pqc::generate_hybrid_keypair;
    use std::fs;

    #[test]
    fn roundtrip_encrypted_secure_notes() {
        let dir = std::env::temp_dir().join(format!("yecrypt_notes_{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();

        let kp = generate_hybrid_keypair("Notes Key", Some("kp-pass")).unwrap();
        let vault = NotesVault::load(dir.clone()).unwrap();

        let saved = vault
            .save_note(
                &kp,
                "note-secret-123",
                None,
                "Seed Phrase",
                "Recovery",
                "abandon ability able about above absent",
            )
            .unwrap();

        let disk_raw = fs::read_to_string(dir.join("secure_notes.json")).unwrap();
        assert!(!disk_raw.contains("Seed Phrase"));
        assert!(!disk_raw.contains("abandon"));

        let dec = vault
            .decrypt_note(&saved.id, &kp, Some("kp-pass"), "note-secret-123")
            .unwrap();
        assert_eq!(dec.title, "Seed Phrase");
        assert_eq!(dec.content, "abandon ability able about above absent");

        assert!(vault
            .decrypt_note(&saved.id, &kp, Some("kp-pass"), "wrong-note-pass")
            .is_err());

        let _ = fs::remove_dir_all(&dir);
    }
}
