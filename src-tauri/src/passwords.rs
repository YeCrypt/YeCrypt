use std::collections::HashMap;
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
use crate::crypto::shredder::shred_path;
use crate::error::{Result, YeCryptError};
use crate::notes::{validate_attachments, ItemAttachment};

#[derive(Debug, Clone, Serialize, Deserialize)]
struct PlainPasswordPayload {
    service: String,
    username: String,
    password: String,
    url: String,
    category: String,
    notes: String,
    #[serde(default)]
    attachments: Vec<ItemAttachment>,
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
    /// Earlier saved versions of this entry, oldest first. Each one is still encrypted with the
    /// key it was saved under; nothing about old passwords is ever stored in the clear.
    #[serde(default)]
    pub history: Vec<PasswordVersion>,
}

/// How many earlier versions of an entry are kept.
pub const MAX_HISTORY: usize = 25;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PasswordVersion {
    /// When this version stopped being the current one.
    pub replaced_at: String,
    /// When this version was saved.
    pub saved_at: String,
    pub key_id: String,
    pub ml_kem_ct_b64: String,
    pub ephemeral_x25519_pk_b64: String,
    pub salt_b64: String,
    pub nonce_b64: String,
    pub ciphertext_b64: String,
}

/// One version of an entry as shown in the history screen.
#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct PasswordVersionView {
    /// 0 is the current version, 1 the one before it, and so on.
    pub index: usize,
    pub is_current: bool,
    pub saved_at: String,
    pub replaced_at: Option<String>,
    pub service: String,
    pub username: String,
    pub password: String,
    pub url: String,
    pub category: String,
    pub notes: String,
    /// Which fields differ from the version before this one (empty for the oldest).
    pub changed_fields: Vec<String>,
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
    pub attachments: Vec<ItemAttachment>,
    pub created_at: String,
    pub updated_at: String,
}

#[derive(Clone)]
pub struct PasswordVault {
    file_path: PathBuf,
    records: Arc<Mutex<Vec<EncryptedPasswordRecord>>>,
    /// Modified time of the file when it was last read or written here. Another process (the browser
    /// extension host) may save to the same file, so a change is picked up before each use.
    seen: Arc<Mutex<Option<std::time::SystemTime>>>,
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

#[allow(clippy::too_many_arguments)]
fn decrypt_payload(
    entry_id: &str,
    ml_kem_ct_b64: &str,
    ephemeral_x25519_pk_b64: &str,
    salt_b64: &str,
    nonce_b64: &str,
    ciphertext_b64: &str,
    key_record: &StoredKeyRecord,
    key_passphrase: Option<&str>,
    entry_passphrase: &str,
) -> Result<PlainPasswordPayload> {
        let ml_kem_ct = B64
            .decode(&ml_kem_ct_b64)
            .map_err(|e| YeCryptError::InvalidFormat(e.to_string()))?;
        let eph_pk_vec = B64
            .decode(&ephemeral_x25519_pk_b64)
            .map_err(|e| YeCryptError::InvalidFormat(e.to_string()))?;
        let salt_vec = B64
            .decode(&salt_b64)
            .map_err(|e| YeCryptError::InvalidFormat(e.to_string()))?;
        let nonce_vec = B64
            .decode(&nonce_b64)
            .map_err(|e| YeCryptError::InvalidFormat(e.to_string()))?;
        let ct = B64
            .decode(&ciphertext_b64)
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
            derive_password_entry_key(&ml_ss, &x_ss, pw_key.as_deref(), entry_id)?;
        let cipher = XChaCha20Poly1305::new((&*aead_key).into());
        let nonce = XNonce::try_from(nonce_vec.as_slice())
            .map_err(|_| YeCryptError::InvalidFormat("Invalid nonce".into()))?;

        let plain = Zeroizing::new(
            cipher
                .decrypt(
                    &nonce,
                    Payload {
                        msg: ct.as_slice(),
                        aad: entry_id.as_bytes(),
                    },
                )
                .map_err(|_| YeCryptError::AuthenticationFailed)?,
        );

        let payload: PlainPasswordPayload = serde_json::from_slice(&plain)
            .map_err(|e| YeCryptError::Serialization(e.to_string()))?;

    Ok(payload)
}

impl PasswordVault {
    pub fn load(app_data_dir: PathBuf) -> Result<Self> {
        fs::create_dir_all(&app_data_dir)?;
        let file_path = app_data_dir.join("passwords_vault.json");
        let records = if file_path.exists() {
            let raw = crate::at_rest::read_to_string(&file_path)?;
            serde_json::from_str(&raw).unwrap_or_default()
        } else {
            Vec::new()
        };
        let seen = Arc::new(Mutex::new(fs::metadata(&file_path).and_then(|m| m.modified()).ok()));
        Ok(Self {
            file_path,
            records: Arc::new(Mutex::new(records)),
            seen,
        })
    }

    fn file_mtime(&self) -> Option<std::time::SystemTime> {
        fs::metadata(&self.file_path).and_then(|m| m.modified()).ok()
    }

    /// Locks the records after reloading them if another process changed the file.
    fn lock_records(&self) -> std::sync::LockResult<std::sync::MutexGuard<'_, Vec<EncryptedPasswordRecord>>> {
        let now = self.file_mtime();
        let seen = self.seen.lock().map(|g| *g).unwrap_or(now);
        if seen != now {
            if let Some(fresh) = crate::at_rest::read_to_string(&self.file_path)
                .ok()
                .and_then(|raw| serde_json::from_str::<Vec<EncryptedPasswordRecord>>(&raw).ok())
            {
                if let Ok(mut g) = self.records.lock() {
                    *g = fresh;
                    if let Ok(mut s) = self.seen.lock() {
                        *s = now;
                    }
                }
            }
        }
        self.records.lock()
    }

    fn persist(&self, records: &[EncryptedPasswordRecord]) -> Result<()> {
        let json = serde_json::to_string_pretty(records)
            .map_err(|e| YeCryptError::Serialization(e.to_string()))?;
        crate::at_rest::write(&self.file_path, json)?;
        if let Ok(mut s) = self.seen.lock() {
            *s = self.file_mtime();
        }
        Ok(())
    }

    pub fn list_metadata(&self) -> Result<Vec<PasswordEntryMetadata>> {
        let guard = self.lock_records()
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
        self.save_entry_with_attachments(
            key_record,
            entry_passphrase,
            id_opt,
            service,
            username,
            password,
            url,
            category,
            notes,
            Vec::new(),
        )
    }

    pub fn save_entry_with_attachments(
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
        attachments: Vec<ItemAttachment>,
    ) -> Result<PasswordEntryMetadata> {
        validate_attachments(&attachments)?;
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
            attachments,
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

        let mut guard = self.lock_records()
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
            history: Vec::new(),
        };

        if let Some(pos) = guard.iter().position(|r| r.id == entry_id) {
            let mut record = record;
            // Keep what is being replaced, so a mistaken change can be undone.
            let old = &guard[pos];
            record.history = old.history.clone();
            record.history.push(PasswordVersion {
                replaced_at: now.clone(),
                saved_at: old.updated_at.clone(),
                key_id: old.key_id.clone(),
                ml_kem_ct_b64: old.ml_kem_ct_b64.clone(),
                ephemeral_x25519_pk_b64: old.ephemeral_x25519_pk_b64.clone(),
                salt_b64: old.salt_b64.clone(),
                nonce_b64: old.nonce_b64.clone(),
                ciphertext_b64: old.ciphertext_b64.clone(),
            });
            let excess = record.history.len().saturating_sub(MAX_HISTORY);
            record.history.drain(..excess);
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
            let guard = self.lock_records()
                .map_err(|_| YeCryptError::PqcError("Password vault lock poisoned".into()))?;
            guard
                .iter()
                .find(|r| r.id == entry_id)
                .cloned()
                .ok_or_else(|| YeCryptError::InvalidPath("Password entry not found".into()))?
        };

        let payload = decrypt_payload(
            &rec.id,
            &rec.ml_kem_ct_b64,
            &rec.ephemeral_x25519_pk_b64,
            &rec.salt_b64,
            &rec.nonce_b64,
            &rec.ciphertext_b64,
            key_record,
            key_passphrase,
            entry_passphrase,
        )?;

        Ok(DecryptedPasswordEntry {
            id: rec.id,
            key_id: rec.key_id,
            service: payload.service,
            username: payload.username,
            password: payload.password,
            url: payload.url,
            category: payload.category,
            notes: payload.notes,
            attachments: payload.attachments,
            created_at: rec.created_at,
            updated_at: rec.updated_at,
        })
    }

    /// Every version of an entry, newest first, decrypted. `key_for` resolves the PQC key a given
    /// version was saved under.
    pub fn history_views(
        &self,
        entry_id: &str,
        key_for: &dyn Fn(&str) -> Result<StoredKeyRecord>,
        key_passphrase: Option<&str>,
        entry_passphrase: &str,
    ) -> Result<Vec<PasswordVersionView>> {
        let rec = {
            let guard = self.lock_records()
                .map_err(|_| YeCryptError::PqcError("Password vault lock poisoned".into()))?;
            guard
                .iter()
                .find(|r| r.id == entry_id)
                .cloned()
                .ok_or_else(|| YeCryptError::InvalidPath("Password entry not found".into()))?
        };

        // Oldest first while decrypting, so each version can be compared with the one before it.
        let mut chain: Vec<(String, Option<String>, PlainPasswordPayload)> = Vec::new();
        for v in &rec.history {
            let key = key_for(&v.key_id)?;
            let payload = decrypt_payload(
                &rec.id, &v.ml_kem_ct_b64, &v.ephemeral_x25519_pk_b64, &v.salt_b64,
                &v.nonce_b64, &v.ciphertext_b64, &key, key_passphrase, entry_passphrase,
            )?;
            chain.push((v.saved_at.clone(), Some(v.replaced_at.clone()), payload));
        }
        let key = key_for(&rec.key_id)?;
        let current = decrypt_payload(
            &rec.id, &rec.ml_kem_ct_b64, &rec.ephemeral_x25519_pk_b64, &rec.salt_b64,
            &rec.nonce_b64, &rec.ciphertext_b64, &key, key_passphrase, entry_passphrase,
        )?;
        chain.push((rec.updated_at.clone(), None, current));

        let mut views = Vec::with_capacity(chain.len());
        for (i, (saved_at, replaced_at, p)) in chain.iter().enumerate() {
            let mut changed = Vec::new();
            if i > 0 {
                let prev = &chain[i - 1].2;
                for (name, a, b) in [
                    ("service", &prev.service, &p.service),
                    ("username", &prev.username, &p.username),
                    ("password", &prev.password, &p.password),
                    ("url", &prev.url, &p.url),
                    ("category", &prev.category, &p.category),
                    ("notes", &prev.notes, &p.notes),
                ] {
                    if a != b {
                        changed.push(name.to_string());
                    }
                }
            }
            views.push(PasswordVersionView {
                index: chain.len() - 1 - i,
                is_current: replaced_at.is_none(),
                saved_at: saved_at.clone(),
                replaced_at: replaced_at.clone(),
                service: p.service.clone(),
                username: p.username.clone(),
                password: p.password.clone(),
                url: p.url.clone(),
                category: p.category.clone(),
                notes: p.notes.clone(),
                changed_fields: changed,
            });
        }
        views.reverse();
        Ok(views)
    }

    /// Forgets the old versions of an entry (the current one is untouched).
    pub fn clear_history(&self, entry_id: &str) -> Result<usize> {
        let mut guard = self.lock_records()
            .map_err(|_| YeCryptError::PqcError("Password vault lock poisoned".into()))?;
        let rec = guard
            .iter_mut()
            .find(|r| r.id == entry_id)
            .ok_or_else(|| YeCryptError::InvalidPath("Password entry not found".into()))?;
        let n = rec.history.len();
        rec.history.clear();
        self.persist(&guard)?;
        Ok(n)
    }

    /// The stored (still encrypted) record, for the trash.
    pub fn export_record(&self, id: &str) -> Result<Option<serde_json::Value>> {
        let guard = self.lock_records().map_err(|_| YeCryptError::PqcError("Vault lock poisoned".into()))?;
        guard
            .iter()
            .find(|r| r.id == id)
            .map(|r| serde_json::to_value(r).map_err(|e| YeCryptError::Serialization(e.to_string())))
            .transpose()
    }

    /// Puts a record back (from the trash). Refuses if the id is already in use.
    pub fn import_record(&self, value: serde_json::Value) -> Result<()> {
        let rec: EncryptedPasswordRecord =
            serde_json::from_value(value).map_err(|e| YeCryptError::Serialization(e.to_string()))?;
        let mut guard = self.lock_records().map_err(|_| YeCryptError::PqcError("Vault lock poisoned".into()))?;
        if guard.iter().any(|r| r.id == rec.id) {
            return Err(YeCryptError::InvalidPath("An entry with this id already exists.".into()));
        }
        guard.push(rec);
        self.persist(&guard)
    }

    pub fn delete_entry(&self, entry_id: &str) -> Result<()> {
        let mut guard = self.lock_records()
            .map_err(|_| YeCryptError::PqcError("Password vault lock poisoned".into()))?;
        guard.retain(|r| r.id != entry_id);
        self.persist(&guard)
    }

    pub fn clear_all(&self) -> Result<usize> {
        let mut guard = self.lock_records()
            .map_err(|_| YeCryptError::PqcError("Password vault lock poisoned".into()))?;
        let count = guard.len();
        guard.clear();
        self.persist(&guard)?;
        Ok(count)
    }

    pub fn snapshot(&self) -> Result<Vec<EncryptedPasswordRecord>> {
        let guard = self.lock_records()
            .map_err(|_| YeCryptError::PqcError("Password vault lock poisoned".into()))?;
        Ok(guard.clone())
    }

    pub fn restore(&self, incoming: Vec<EncryptedPasswordRecord>, merge: bool) -> Result<()> {
        let mut guard = self.lock_records()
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

    /// Imports logins from a password-manager export: Chrome / Bitwarden / 1Password / Proton Pass /
    /// KeePass CSV, or a KeePass 2.x XML export. The format is detected from the content.
    pub fn import_csv(
        &self,
        key_record: &StoredKeyRecord,
        entry_passphrase: &str,
        csv_path: &str,
        shred_source: bool,
    ) -> Result<PasswordCsvImportResult> {
        let raw_bytes = fs::read(csv_path)?;
        let raw_str = String::from_utf8_lossy(&raw_bytes);
        let text = raw_str.trim_start_matches('\u{feff}');

        let parsed = if text.trim_start().starts_with('<') {
            parse_keepass_xml(text)?
        } else {
            parse_logins_csv(text)?
        };

        let mut imported_count = 0usize;
        for login in &parsed.logins {
            self.save_entry(
                key_record,
                entry_passphrase,
                None,
                &login.service,
                &login.username,
                &login.password,
                &login.url,
                &login.category,
                &login.notes,
            )?;
            imported_count += 1;
        }

        let shredded = if shred_source && imported_count > 0 {
            shred_path(std::path::Path::new(csv_path), 3).is_ok()
        } else {
            false
        };

        Ok(PasswordCsvImportResult {
            imported_count,
            skipped_count: parsed.skipped,
            shredded,
            detected_format: parsed.format,
        })
    }
}

/// One login read from a foreign export, before it is encrypted into the vault.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ImportedLogin {
    pub service: String,
    pub username: String,
    pub password: String,
    pub url: String,
    pub category: String,
    pub notes: String,
}

pub(crate) struct ParsedLogins {
    pub(crate) logins: Vec<ImportedLogin>,
    pub(crate) skipped: usize,
    pub(crate) format: String,
}

/// KeePassXC writes the group as a path ("Root/Email"); the leading "Root" is noise.
fn category_from_group_path(path: &str) -> String {
    let trimmed = path.trim().trim_matches('/');
    let without_root = match trimmed.split_once('/') {
        Some((first, rest)) if first.eq_ignore_ascii_case("root") => rest,
        None if trimmed.eq_ignore_ascii_case("root") => "",
        _ => trimmed,
    };
    if without_root.is_empty() {
        "Imported".to_string()
    } else {
        without_root.to_string()
    }
}

pub(crate) fn parse_logins_csv(text: &str) -> Result<ParsedLogins> {
    let rows = parse_csv_records(text);
    if rows.len() < 2 {
        return Err(YeCryptError::InvalidFormat(
            "CSV file is empty or has no data rows".into(),
        ));
    }

    let headers: Vec<String> = rows[0]
        .iter()
        .map(|h| h.trim().to_ascii_lowercase())
        .collect();
    let has = |name: &str| headers.iter().any(|h| h == name);

    let find_col = |candidates: &[&str]| -> Option<usize> {
        candidates
            .iter()
            .find_map(|c| headers.iter().position(|h| h == c))
    };

    let col_name = find_col(&["name", "title", "service", "app", "account"]);
    let col_url = find_col(&["url", "login_uri", "website", "web site", "origin"]);
    let col_user = find_col(&["username", "login_username", "login name", "email", "user"]);
    let col_email = find_col(&["email"]);
    let col_pass = find_col(&["password", "login_password", "pass"]);
    let col_notes = find_col(&["note", "notes", "comments"]);
    let col_cat = find_col(&["folder", "vault", "category", "tags", "group"]);
    let col_type = find_col(&["type"]);

    // KeePass is checked before Proton Pass: KeePassXC also has a "TOTP" column.
    let is_keepass = has("login name") || (has("group") && has("title"));
    let format = if has("login_password") {
        "Bitwarden CSV"
    } else if is_keepass {
        "KeePass CSV"
    } else if has("vault") || has("totp") {
        "Proton Pass CSV"
    } else if has("otpauth") || (has("title") && (has("tags") || has("archived") || has("website")))
    {
        "1Password CSV"
    } else {
        "Chrome / Browser CSV"
    }
    .to_string();

    let pass_idx = col_pass.ok_or_else(|| {
        YeCryptError::InvalidFormat("CSV missing a password / login_password column".into())
    })?;
    let group_is_path = has("group");

    let cell = |row: &Vec<String>, idx: Option<usize>| -> String {
        idx.and_then(|i| row.get(i))
            .map(|s| s.trim().to_string())
            .unwrap_or_default()
    };

    let mut logins = Vec::new();
    let mut skipped = 0usize;

    for row in rows.iter().skip(1) {
        if let Some(ti) = col_type {
            let row_type = row.get(ti).map(|s| s.trim().to_ascii_lowercase()).unwrap_or_default();
            if !row_type.is_empty() && row_type != "login" {
                skipped += 1;
                continue;
            }
        }

        let password = row.get(pass_idx).cloned().unwrap_or_default();
        if password.is_empty() {
            skipped += 1;
            continue;
        }

        let url = cell(row, col_url);
        let mut service = cell(row, col_name);
        if service.is_empty() {
            service = if !url.is_empty() {
                url.clone()
            } else {
                "Imported Login".to_string()
            };
        }

        let mut username = cell(row, col_user);
        if username.is_empty() {
            username = cell(row, col_email);
        }

        let raw_cat = cell(row, col_cat);
        let category = if group_is_path {
            category_from_group_path(&raw_cat)
        } else if raw_cat.is_empty() {
            "Imported".to_string()
        } else {
            raw_cat
        };

        logins.push(ImportedLogin {
            service,
            username,
            password,
            url,
            category,
            notes: cell(row, col_notes),
        });
    }

    Ok(ParsedLogins {
        logins,
        skipped,
        format,
    })
}

// ───────────────────────── KeePass 2.x XML export ─────────────────────────

enum XmlToken {
    Start(String),
    End(String),
    Text(String),
}

fn decode_xml_entities(s: &str) -> String {
    if !s.contains('&') {
        return s.to_string();
    }
    let mut out = String::with_capacity(s.len());
    let mut rest = s;
    while let Some(i) = rest.find('&') {
        out.push_str(&rest[..i]);
        rest = &rest[i..];
        match rest.find(';') {
            Some(end) if end <= 10 => {
                let entity = &rest[1..end];
                let decoded = match entity {
                    "amp" => Some('&'),
                    "lt" => Some('<'),
                    "gt" => Some('>'),
                    "quot" => Some('"'),
                    "apos" => Some('\''),
                    _ => entity
                        .strip_prefix("#x")
                        .or_else(|| entity.strip_prefix("#X"))
                        .and_then(|h| u32::from_str_radix(h, 16).ok())
                        .or_else(|| entity.strip_prefix('#').and_then(|d| d.parse().ok()))
                        .and_then(char::from_u32),
                };
                match decoded {
                    Some(c) => {
                        out.push(c);
                        rest = &rest[end + 1..];
                    }
                    None => {
                        out.push('&');
                        rest = &rest[1..];
                    }
                }
            }
            _ => {
                out.push('&');
                rest = &rest[1..];
            }
        }
    }
    out.push_str(rest);
    out
}

/// Minimal XML tokenizer: enough for KeePass exports (elements, text, CDATA, comments, PIs).
fn tokenize_xml(input: &str) -> Result<Vec<XmlToken>> {
    let mut tokens = Vec::new();
    let mut rest = input;
    while !rest.is_empty() {
        match rest.find('<') {
            None => {
                tokens.push(XmlToken::Text(decode_xml_entities(rest)));
                break;
            }
            Some(0) => {}
            Some(i) => {
                tokens.push(XmlToken::Text(decode_xml_entities(&rest[..i])));
                rest = &rest[i..];
            }
        }
        let bad = || YeCryptError::InvalidFormat("Malformed XML in KeePass export".into());
        if let Some(r) = rest.strip_prefix("<!--") {
            rest = &r[r.find("-->").ok_or_else(bad)? + 3..];
        } else if let Some(r) = rest.strip_prefix("<![CDATA[") {
            let end = r.find("]]>").ok_or_else(bad)?;
            tokens.push(XmlToken::Text(r[..end].to_string()));
            rest = &r[end + 3..];
        } else if rest.starts_with("<?") || rest.starts_with("<!") {
            rest = &rest[rest.find('>').ok_or_else(bad)? + 1..];
        } else {
            let end = rest.find('>').ok_or_else(bad)?;
            let inner = &rest[1..end];
            rest = &rest[end + 1..];
            if let Some(name) = inner.strip_prefix('/') {
                tokens.push(XmlToken::End(name.trim().to_string()));
            } else {
                let self_closing = inner.ends_with('/');
                let inner = inner.trim_end_matches('/');
                let name = inner
                    .split(|c: char| c.is_whitespace())
                    .next()
                    .unwrap_or("")
                    .to_string();
                tokens.push(XmlToken::Start(name.clone()));
                if self_closing {
                    tokens.push(XmlToken::End(name));
                }
            }
        }
    }
    Ok(tokens)
}

fn parse_keepass_xml(text: &str) -> Result<ParsedLogins> {
    if !text.contains("<KeePassFile") {
        return Err(YeCryptError::InvalidFormat(
            "XML file is not a KeePass export (missing <KeePassFile>). KeePass .kdbx databases are not supported: export to XML or CSV first.".into(),
        ));
    }

    let mut logins = Vec::new();
    let mut skipped = 0usize;

    let mut path: Vec<String> = Vec::new(); // open element names
    let mut groups: Vec<String> = Vec::new(); // names of the enclosing groups
    let mut history_depth = 0usize;
    let mut fields: HashMap<String, String> = HashMap::new();
    let mut in_entry = false;
    let mut key = String::new();
    let mut value = String::new();
    let mut text_buf = String::new();

    for tok in tokenize_xml(text)? {
        match tok {
            XmlToken::Start(name) => {
                text_buf.clear();
                match name.as_str() {
                    "Group" => groups.push(String::new()),
                    "History" if in_entry => history_depth += 1,
                    "Entry" if history_depth == 0 => {
                        in_entry = true;
                        fields.clear();
                    }
                    "String" if in_entry && history_depth == 0 => {
                        key.clear();
                        value.clear();
                    }
                    _ => {}
                }
                path.push(name);
            }
            XmlToken::Text(t) => text_buf.push_str(&t),
            XmlToken::End(name) => {
                path.pop();
                let parent = path.last().map(String::as_str).unwrap_or("");
                match name.as_str() {
                    "Name" if parent == "Group" && !in_entry => {
                        if let Some(g) = groups.last_mut() {
                            *g = text_buf.trim().to_string();
                        }
                    }
                    "Key" if in_entry && history_depth == 0 => key = text_buf.clone(),
                    "Value" if in_entry && history_depth == 0 => value = text_buf.clone(),
                    "String" if in_entry && history_depth == 0 => {
                        fields.insert(std::mem::take(&mut key), std::mem::take(&mut value));
                    }
                    "History" if history_depth > 0 => history_depth -= 1,
                    "Group" => {
                        groups.pop();
                    }
                    "Entry" if history_depth == 0 && in_entry => {
                        in_entry = false;
                        let in_trash = groups.iter().any(|g| {
                            g.eq_ignore_ascii_case("recycle bin") || g.eq_ignore_ascii_case("trash")
                        });
                        let get = |k: &str| fields.get(k).cloned().unwrap_or_default();
                        let password = get("Password");
                        if in_trash || password.is_empty() {
                            skipped += 1;
                        } else {
                            let url = get("URL");
                            let mut service = get("Title");
                            if service.trim().is_empty() {
                                service = if url.is_empty() {
                                    "Imported Login".to_string()
                                } else {
                                    url.clone()
                                };
                            }
                            // The first group is the database root; the rest form the category.
                            let category = category_from_group_path(
                                &groups
                                    .iter()
                                    .skip(1)
                                    .filter(|g| !g.is_empty())
                                    .cloned()
                                    .collect::<Vec<_>>()
                                    .join("/"),
                            );
                            logins.push(ImportedLogin {
                                service: service.trim().to_string(),
                                username: get("UserName").trim().to_string(),
                                password,
                                url: url.trim().to_string(),
                                category,
                                notes: get("Notes").trim().to_string(),
                            });
                        }
                    }
                    _ => {}
                }
                text_buf.clear();
            }
        }
    }

    Ok(ParsedLogins {
        logins,
        skipped,
        format: "KeePass XML".to_string(),
    })
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct PasswordCsvImportResult {
    pub imported_count: usize,
    pub skipped_count: usize,
    pub shredded: bool,
    pub detected_format: String,
}

fn parse_csv_records(input: &str) -> Vec<Vec<String>> {
    let mut rows: Vec<Vec<String>> = Vec::new();
    let mut current_row: Vec<String> = Vec::new();
    let mut field = String::new();
    let mut in_quotes = false;
    let mut chars = input.chars().peekable();

    while let Some(c) = chars.next() {
        if in_quotes {
            if c == '"' {
                if chars.peek() == Some(&'"') {
                    chars.next();
                    field.push('"');
                } else {
                    in_quotes = false;
                }
            } else {
                field.push(c);
            }
        } else {
            match c {
                '"' => in_quotes = true,
                ',' => {
                    current_row.push(std::mem::take(&mut field));
                }
                '\r' => {
                    if chars.peek() == Some(&'\n') {
                        chars.next();
                    }
                    current_row.push(std::mem::take(&mut field));
                    if current_row.iter().any(|s| !s.is_empty()) {
                        rows.push(std::mem::take(&mut current_row));
                    } else {
                        current_row.clear();
                    }
                }
                '\n' => {
                    current_row.push(std::mem::take(&mut field));
                    if current_row.iter().any(|s| !s.is_empty()) {
                        rows.push(std::mem::take(&mut current_row));
                    } else {
                        current_row.clear();
                    }
                }
                _ => field.push(c),
            }
        }
    }

    if !field.is_empty() || !current_row.is_empty() {
        current_row.push(field);
        if current_row.iter().any(|s| !s.is_empty()) {
            rows.push(current_row);
        }
    }
    rows
}

#[cfg(test)]
mod tests {
    use super::PasswordVault;
    use crate::crypto::pqc::generate_hybrid_keypair;
    use std::fs;

    #[test]
    fn keeps_earlier_versions_and_can_restore_one() {
        let dir = std::env::temp_dir().join(format!("yecrypt_pwhist_{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        let kp = generate_hybrid_keypair("Vault Key", Some("kp-pass")).unwrap();
        let key_for = |_: &str| Ok(kp.clone());
        let vault = PasswordVault::load(dir.clone()).unwrap();

        let id = vault
            .save_entry(&kp, "", None, "GitHub", "alice", "first-Pass-1", "", "Dev", "")
            .unwrap()
            .id;
        vault.save_entry(&kp, "", Some(id.clone()), "GitHub", "alice", "second-Pass-2", "", "Dev", "").unwrap();
        vault.save_entry(&kp, "", Some(id.clone()), "GitHub", "alice.w", "second-Pass-2", "", "Dev", "").unwrap();

        let views = vault.history_views(&id, &key_for, Some("kp-pass"), "").unwrap();
        assert_eq!(views.len(), 3);
        assert!(views[0].is_current && views[0].index == 0);
        assert_eq!(views[0].username, "alice.w");
        assert_eq!(views[0].changed_fields, vec!["username"]);
        assert_eq!(views[1].password, "second-Pass-2");
        assert_eq!(views[1].changed_fields, vec!["password"]);
        assert_eq!(views[2].password, "first-Pass-1");
        assert!(views[2].changed_fields.is_empty(), "the oldest has nothing to compare with");

        // Old passwords are stored encrypted like everything else.
        let raw = fs::read_to_string(dir.join("passwords_vault.json")).unwrap();
        assert!(!raw.contains("first-Pass-1") && !raw.contains("second-Pass-2"));

        // Restoring version 2 (the first password) makes it current and keeps what it replaced.
        let v = views.iter().find(|v| v.index == 2).unwrap();
        vault.save_entry(&kp, "", Some(id.clone()), &v.service, &v.username, &v.password, &v.url, &v.category, &v.notes).unwrap();
        let after = vault.history_views(&id, &key_for, Some("kp-pass"), "").unwrap();
        assert_eq!(after.len(), 4);
        assert_eq!(after[0].password, "first-Pass-1");

        // The history is capped and can be forgotten.
        for i in 0..(super::MAX_HISTORY + 5) {
            vault.save_entry(&kp, "", Some(id.clone()), "GitHub", "alice", &format!("pw-{i}-Aa1"), "", "Dev", "").unwrap();
        }
        assert_eq!(vault.snapshot().unwrap()[0].history.len(), super::MAX_HISTORY);
        assert_eq!(vault.clear_history(&id).unwrap(), super::MAX_HISTORY);
        assert_eq!(vault.history_views(&id, &key_for, Some("kp-pass"), "").unwrap().len(), 1);
        let _ = fs::remove_dir_all(&dir);
    }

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

    #[test]
    fn import_chrome_bitwarden_proton_csv_and_shred() {
        let dir = std::env::temp_dir().join(format!("yecrypt_pw_csv_{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();

        let kp = generate_hybrid_keypair("CSV Key", None).unwrap();
        let vault = PasswordVault::load(dir.clone()).unwrap();

        // Chrome CSV
        let chrome_csv = dir.join("chrome.csv");
        fs::write(
            &chrome_csv,
            "name,url,username,password,note\nGitHub,https://github.com,alice,S3cret!1,\"Main \"\"dev\"\" account\"\n",
        )
        .unwrap();
        let r1 = vault
            .import_csv(&kp, "", &chrome_csv.display().to_string(), true)
            .unwrap();
        assert_eq!(r1.imported_count, 1);
        assert!(r1.shredded);
        assert!(!chrome_csv.exists());

        // Bitwarden CSV (skips note type, imports login type)
        let bw_csv = dir.join("bitwarden.csv");
        fs::write(
            &bw_csv,
            "folder,favorite,type,name,notes,fields,reprompt,login_uri,login_username,login_password,login_totp\nWork,0,login,Jira,Work tracker,,0,https://jira.local,bob,BwPass#99,\nWork,0,note,WiFi,1234,,0,,,,\n",
        )
        .unwrap();
        let r2 = vault
            .import_csv(&kp, "", &bw_csv.display().to_string(), false)
            .unwrap();
        assert_eq!(r2.imported_count, 1);
        assert_eq!(r2.skipped_count, 1);
        assert_eq!(r2.detected_format, "Bitwarden CSV");
        assert_eq!(vault.list_metadata().unwrap().len(), 2);

        // 1Password CSV
        let op_csv = dir.join("1password.csv");
        fs::write(
            &op_csv,
            "Title,Url,Username,Password,OTPAuth,Favorite,Archived,Tags,Notes\nAWS Root,https://aws.amazon.com,ops@corp.io,OnePass#2026,,false,false,Cloud,Production root\n",
        )
        .unwrap();
        let r3 = vault
            .import_csv(&kp, "", &op_csv.display().to_string(), false)
            .unwrap();
        assert_eq!(r3.imported_count, 1);
        assert_eq!(r3.detected_format, "1Password CSV");
        assert_eq!(vault.list_metadata().unwrap().len(), 3);

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn parses_keepass_csv_flavours() {
        // KeePassXC: group path, TOTP column must not be mistaken for Proton Pass.
        let xc = super::parse_logins_csv(
            "\"Group\",\"Title\",\"Username\",\"Password\",\"URL\",\"Notes\",\"TOTP\"\n\"Root/Email\",\"Proton\",\"me\",\"pw1\",\"https://p.me\",\"n\",\"\"\n\"Root\",\"Top\",\"u\",\"pw2\",\"\",\"\",\"\"\n",
        )
        .unwrap();
        assert_eq!(xc.format, "KeePass CSV");
        assert_eq!(xc.logins[0].category, "Email");
        assert_eq!(xc.logins[0].service, "Proton");
        assert_eq!(xc.logins[1].category, "Imported");

        // KeePass 1.x / 2.x built-in CSV.
        let old = super::parse_logins_csv(
            "\"Account\",\"Login Name\",\"Password\",\"Web Site\",\"Comments\"\n\"Bank\",\"alice\",\"s3\",\"https://bank.test\",\"note\"\n",
        )
        .unwrap();
        assert_eq!(old.format, "KeePass CSV");
        let l = &old.logins[0];
        assert_eq!(
            (l.service.as_str(), l.username.as_str(), l.url.as_str(), l.notes.as_str()),
            ("Bank", "alice", "https://bank.test", "note")
        );
    }

    #[test]
    fn parses_keepass_xml_export() {
        let xml = r#"<?xml version="1.0" encoding="utf-8" standalone="yes"?>
<KeePassFile><Meta><DatabaseName>Test</DatabaseName></Meta><Root>
<Group><Name>Database</Name>
  <Entry><String><Key>Title</Key><Value>Root entry</Value></String>
    <String><Key>UserName</Key><Value>root</Value></String>
    <String><Key>Password</Key><Value>rootpw</Value></String></Entry>
  <Group><Name>Email</Name>
    <Entry>
      <String><Key>Title</Key><Value>Fast &amp; Mail</Value></String>
      <String><Key>UserName</Key><Value>me@x.io</Value></String>
      <String><Key>Password</Key><Value>p&lt;w&gt;&#33;</Value></String>
      <String><Key>URL</Key><Value>https://mail.test</Value></String>
      <String><Key>Notes</Key><Value><![CDATA[multi
line]]></Value></String>
      <History><Entry>
        <String><Key>Title</Key><Value>Fast &amp; Mail</Value></String>
        <String><Key>Password</Key><Value>OLDPASSWORD</Value></String>
      </Entry></History>
    </Entry>
  </Group>
  <Group><Name>Recycle Bin</Name>
    <Entry><String><Key>Title</Key><Value>Deleted</Value></String>
      <String><Key>Password</Key><Value>gone</Value></String></Entry>
  </Group>
</Group></Root></KeePassFile>"#;
        let parsed = super::parse_keepass_xml(xml).unwrap();
        assert_eq!(parsed.format, "KeePass XML");
        assert_eq!(parsed.skipped, 1, "recycle bin entry is skipped");
        assert_eq!(parsed.logins.len(), 2);

        let root = &parsed.logins[0];
        assert_eq!((root.service.as_str(), root.category.as_str()), ("Root entry", "Imported"));

        let mail = &parsed.logins[1];
        assert_eq!(mail.service, "Fast & Mail");
        assert_eq!(mail.password, "p<w>!");
        assert_eq!(mail.category, "Email");
        assert_eq!(mail.url, "https://mail.test");
        assert_eq!(mail.notes, "multi\nline");
        assert!(parsed.logins.iter().all(|l| l.password != "OLDPASSWORD"), "history is ignored");

        assert!(super::parse_keepass_xml("<html></html>").is_err());
    }
}
