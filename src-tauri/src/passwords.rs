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

    pub fn clear_all(&self) -> Result<usize> {
        let mut guard = self
            .records
            .lock()
            .map_err(|_| YeCryptError::PqcError("Password vault lock poisoned".into()))?;
        let count = guard.len();
        guard.clear();
        self.persist(&guard)?;
        Ok(count)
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

        let find_col = |candidates: &[&str]| -> Option<usize> {
            candidates
                .iter()
                .find_map(|c| headers.iter().position(|h| h == c))
        };

        let col_name = find_col(&["name", "title", "service", "app"]);
        let col_url = find_col(&["url", "login_uri", "website", "origin"]);
        let col_user = find_col(&["username", "login_username", "email", "user"]);
        let col_email = find_col(&["email"]);
        let col_pass = find_col(&["password", "login_password", "pass"]);
        let col_notes = find_col(&["note", "notes", "comments"]);
        let col_cat = find_col(&["folder", "vault", "category", "tags"]);
        let col_type = find_col(&["type"]);

        let detected_format = if headers.iter().any(|h| h == "login_password") {
            "Bitwarden CSV"
        } else if headers.iter().any(|h| h == "vault" || h == "totp") {
            "Proton Pass CSV"
        } else if headers.iter().any(|h| h == "otpauth")
            || (headers.iter().any(|h| h == "title")
                && headers
                    .iter()
                    .any(|h| h == "tags" || h == "archived" || h == "website"))
        {
            "1Password CSV"
        } else {
            "Chrome / Browser CSV"
        }
        .to_string();

        let pass_idx = col_pass.ok_or_else(|| {
            YeCryptError::InvalidFormat(
                "CSV missing a password / login_password column".into(),
            )
        })?;

        let mut imported_count = 0usize;
        let mut skipped_count = 0usize;

        for row in rows.iter().skip(1) {
            if let Some(ti) = col_type {
                let row_type = row.get(ti).map(|s| s.trim().to_ascii_lowercase()).unwrap_or_default();
                if !row_type.is_empty() && row_type != "login" {
                    skipped_count += 1;
                    continue;
                }
            }

            let pw = row.get(pass_idx).cloned().unwrap_or_default();
            if pw.is_empty() {
                skipped_count += 1;
                continue;
            }

            let url_val = col_url
                .and_then(|i| row.get(i))
                .map(|s| s.trim().to_string())
                .unwrap_or_default();

            let mut service_val = col_name
                .and_then(|i| row.get(i))
                .map(|s| s.trim().to_string())
                .unwrap_or_default();
            if service_val.is_empty() {
                service_val = if !url_val.is_empty() {
                    url_val.clone()
                } else {
                    "Imported Login".to_string()
                };
            }

            let mut user_val = col_user
                .and_then(|i| row.get(i))
                .map(|s| s.trim().to_string())
                .unwrap_or_default();
            if user_val.is_empty() {
                user_val = col_email
                    .and_then(|i| row.get(i))
                    .map(|s| s.trim().to_string())
                    .unwrap_or_default();
            }

            let notes_val = col_notes
                .and_then(|i| row.get(i))
                .map(|s| s.trim().to_string())
                .unwrap_or_default();

            let cat_val = col_cat
                .and_then(|i| row.get(i))
                .map(|s| s.trim().to_string())
                .filter(|s| !s.is_empty())
                .unwrap_or_else(|| "Imported".to_string());

            self.save_entry(
                key_record,
                entry_passphrase,
                None,
                &service_val,
                &user_val,
                &pw,
                &url_val,
                &cat_val,
                &notes_val,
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
            skipped_count,
            shredded,
            detected_format,
        })
    }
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
}
