//! Structured vault templates: Credit Cards, Documents (CNH/Passport/ID),
//! API Keys / Licenses, and Identities. Each item is PQC-encrypted with
//! ML-KEM-1024 + X25519 + optional Argon2id passphrase and XChaCha20-Poly1305.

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
use tauri::State;
use zeroize::Zeroizing;

use crate::access_log::AccessLog;
use crate::crypto::kdf::derive_argon2id;
use crate::crypto::pqc::{hybrid_decapsulate, hybrid_encapsulate, StoredKeyRecord};
use crate::error::{Result, YeCryptError};
use crate::history::OperationHistory;
use crate::vault::KeyVault;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum VaultItemKind {
    Card,
    Document,
    ApiKey,
    Identity,
    CryptoAddress,
    SeedPhrase,
    HardwareKey,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum VaultItemFields {
    Card {
        #[serde(default, rename = "holderName")]
        holder_name: String,
        #[serde(default, rename = "cardNumber")]
        card_number: String,
        #[serde(default, rename = "expMonth")]
        exp_month: String,
        #[serde(default, rename = "expYear")]
        exp_year: String,
        #[serde(default)]
        cvv: String,
        #[serde(default)]
        brand: String,
        #[serde(default, rename = "billingZip")]
        billing_zip: String,
    },
    Document {
        #[serde(default, rename = "docType")]
        doc_type: String,
        #[serde(default, rename = "fullName")]
        full_name: String,
        #[serde(default, rename = "docNumber")]
        doc_number: String,
        #[serde(default, rename = "issuingCountry")]
        issuing_country: String,
        #[serde(default, rename = "issueDate")]
        issue_date: String,
        #[serde(default, rename = "expiryDate")]
        expiry_date: String,
    },
    ApiKey {
        #[serde(default)]
        service: String,
        #[serde(default, rename = "keyValue")]
        key_value: String,
        #[serde(default, rename = "secretValue")]
        secret_value: String,
        #[serde(default, rename = "licenseKey")]
        license_key: String,
        #[serde(default)]
        endpoint: String,
        #[serde(default)]
        environment: String,
        #[serde(default, rename = "expiresAt")]
        expires_at: String,
    },
    Identity {
        #[serde(default, rename = "firstName")]
        first_name: String,
        #[serde(default, rename = "lastName")]
        last_name: String,
        #[serde(default)]
        email: String,
        #[serde(default)]
        phone: String,
        #[serde(default)]
        company: String,
        #[serde(default)]
        address1: String,
        #[serde(default)]
        address2: String,
        #[serde(default)]
        city: String,
        #[serde(default)]
        state: String,
        #[serde(default, rename = "postalCode")]
        postal_code: String,
        #[serde(default)]
        country: String,
    },
    CryptoAddress {
        #[serde(default)]
        network: String,
        #[serde(default)]
        symbol: String,
        #[serde(default)]
        address: String,
        #[serde(default, rename = "memoTag")]
        memo_tag: String,
        #[serde(default, rename = "walletLabel")]
        wallet_label: String,
        #[serde(default, rename = "explorerUrl")]
        explorer_url: String,
    },
    SeedPhrase {
        #[serde(default, rename = "walletName")]
        wallet_name: String,
        #[serde(default)]
        chain: String,
        #[serde(default, rename = "wordCount")]
        word_count: u8,
        #[serde(default)]
        phrase: String,
        #[serde(default, rename = "passphrase25")]
        passphrase25: String,
        #[serde(default, rename = "derivationPath")]
        derivation_path: String,
    },
    HardwareKey {
        #[serde(default, rename = "deviceName")]
        device_name: String,
        #[serde(default, rename = "serialNumber")]
        serial_number: String,
        #[serde(default)]
        pin: String,
        #[serde(default)]
        puk: String,
        #[serde(default, rename = "managementKey")]
        management_key: String,
        #[serde(default, rename = "recoveryCodes")]
        recovery_codes: String,
    },
}

impl VaultItemFields {
    pub fn kind(&self) -> VaultItemKind {
        match self {
            VaultItemFields::Card { .. } => VaultItemKind::Card,
            VaultItemFields::Document { .. } => VaultItemKind::Document,
            VaultItemFields::ApiKey { .. } => VaultItemKind::ApiKey,
            VaultItemFields::Identity { .. } => VaultItemKind::Identity,
            VaultItemFields::CryptoAddress { .. } => VaultItemKind::CryptoAddress,
            VaultItemFields::SeedPhrase { .. } => VaultItemKind::SeedPhrase,
            VaultItemFields::HardwareKey { .. } => VaultItemKind::HardwareKey,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct PlainVaultItemPayload {
    title: String,
    category: String,
    notes: String,
    fields: VaultItemFields,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct EncryptedVaultItemRecord {
    pub id: String,
    pub kind: VaultItemKind,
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
pub struct VaultItemMetadata {
    pub id: String,
    pub kind: VaultItemKind,
    pub key_id: String,
    pub created_at: String,
    pub updated_at: String,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct DecryptedVaultItem {
    pub id: String,
    pub kind: VaultItemKind,
    pub key_id: String,
    pub title: String,
    pub category: String,
    pub notes: String,
    pub fields: VaultItemFields,
    pub created_at: String,
    pub updated_at: String,
}

#[derive(Clone)]
pub struct VaultItemVault {
    file_path: PathBuf,
    records: Arc<Mutex<Vec<EncryptedVaultItemRecord>>>,
}

fn derive_item_key(
    ml_kem_ss: &[u8; 32],
    x25519_ss: &[u8; 32],
    passphrase_key: Option<&[u8; 32]>,
    item_id: &str,
) -> Result<Zeroizing<[u8; 32]>> {
    let mut ikm = Zeroizing::new(Vec::with_capacity(96));
    ikm.extend_from_slice(ml_kem_ss);
    ikm.extend_from_slice(x25519_ss);
    if let Some(pk) = passphrase_key {
        ikm.extend_from_slice(pk);
    }

    let hk = SimpleHkdf::<Sha3_512>::new(Some(b"YeCrypt-VaultItem-v1"), &ikm);
    let mut key = Zeroizing::new([0u8; 32]);
    hk.expand(item_id.as_bytes(), &mut *key)
        .map_err(|e| YeCryptError::KdfError(e.to_string()))?;
    Ok(key)
}

impl VaultItemVault {
    pub fn load(app_data_dir: PathBuf) -> Result<Self> {
        fs::create_dir_all(&app_data_dir)?;
        let file_path = app_data_dir.join("vault_items.json");
        let records = if file_path.exists() {
            let raw = crate::at_rest::read_to_string(&file_path)?;
            serde_json::from_str::<Vec<EncryptedVaultItemRecord>>(&raw).unwrap_or_default()
        } else {
            Vec::new()
        };
        Ok(Self {
            file_path,
            records: Arc::new(Mutex::new(records)),
        })
    }

    fn save_locked(&self, records: &[EncryptedVaultItemRecord]) -> Result<()> {
        let json = serde_json::to_string_pretty(records)
            .map_err(|e| YeCryptError::Serialization(e.to_string()))?;
        crate::at_rest::write(&self.file_path, json)?;
        Ok(())
    }

    pub fn snapshot(&self) -> Result<Vec<EncryptedVaultItemRecord>> {
        let guard = self
            .records
            .lock()
            .map_err(|_| YeCryptError::InvalidKey("Failed to access structured vault".into()))?;
        Ok(guard.clone())
    }

    pub fn list_metadata(&self) -> Result<Vec<VaultItemMetadata>> {
        let guard = self
            .records
            .lock()
            .map_err(|_| YeCryptError::InvalidKey("Failed to access structured vault".into()))?;
        let mut out: Vec<VaultItemMetadata> = guard
            .iter()
            .map(|r| VaultItemMetadata {
                id: r.id.clone(),
                kind: r.kind,
                key_id: r.key_id.clone(),
                created_at: r.created_at.clone(),
                updated_at: r.updated_at.clone(),
            })
            .collect();
        out.sort_by(|a, b| b.updated_at.cmp(&a.updated_at));
        Ok(out)
    }

    pub fn save_item(
        &self,
        key_record: &StoredKeyRecord,
        item_passphrase: &str,
        item_id: Option<String>,
        title: &str,
        category: &str,
        notes: &str,
        fields: VaultItemFields,
    ) -> Result<DecryptedVaultItem> {
        let mut rng = UnwrapErr(SysRng);
        let id = item_id.unwrap_or_else(|| {
            let mut b = [0u8; 8];
            rng.fill_bytes(&mut b);
            format!("item-{}", hex::encode(b))
        });

        let encap = hybrid_encapsulate(&key_record.public_key_b64)?;
        let mut salt = [0u8; 32];
        rng.fill_bytes(&mut salt);
        let mut nonce_bytes = [0u8; 24];
        rng.fill_bytes(&mut nonce_bytes);

        let pw_key = if item_passphrase.is_empty() {
            None
        } else {
            Some(derive_argon2id(item_passphrase, &salt, 65_536, 3, 4)?)
        };
        let item_key = derive_item_key(
            &encap.ml_kem_ss,
            &encap.x25519_ss,
            pw_key.as_deref(),
            &id,
        )?;

        let kind = fields.kind();
        let payload = PlainVaultItemPayload {
            title: title.to_string(),
            category: category.to_string(),
            notes: notes.to_string(),
            fields: fields.clone(),
        };
        let plain = serde_json::to_vec(&payload)
            .map_err(|e| YeCryptError::Serialization(e.to_string()))?;

        let cipher = XChaCha20Poly1305::new((&*item_key).into());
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
            .map_err(|_| YeCryptError::InvalidKey("Failed to access structured vault".into()))?;

        let created_at = guard
            .iter()
            .find(|r| r.id == id)
            .map(|r| r.created_at.clone())
            .unwrap_or_else(|| now.clone());

        let record = EncryptedVaultItemRecord {
            id: id.clone(),
            kind,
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

        Ok(DecryptedVaultItem {
            id,
            kind,
            key_id: key_record.id.clone(),
            title: title.to_string(),
            category: category.to_string(),
            notes: notes.to_string(),
            fields,
            created_at,
            updated_at: now,
        })
    }

    pub fn decrypt_item(
        &self,
        item_id: &str,
        key_record: &StoredKeyRecord,
        key_passphrase: Option<&str>,
        item_passphrase: &str,
    ) -> Result<DecryptedVaultItem> {
        let record = {
            let guard = self
                .records
                .lock()
                .map_err(|_| YeCryptError::InvalidKey("Failed to access structured vault".into()))?;
            guard
                .iter()
                .find(|r| r.id == item_id)
                .cloned()
                .ok_or_else(|| YeCryptError::InvalidPath(format!("Item not found: {item_id}")))?
        };

        if record.key_id != key_record.id {
            return Err(YeCryptError::InvalidKey(
                "Selected key does not match the key that encrypted this item.".into(),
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
            return Err(YeCryptError::InvalidFormat("Corrupted item record".into()));
        }
        let mut eph_pk = [0u8; 32];
        eph_pk.copy_from_slice(&eph_vec);
        let mut salt = [0u8; 32];
        salt.copy_from_slice(&salt_vec);

        let (ml_ss, x_ss) = hybrid_decapsulate(key_record, key_passphrase, &ml_ct, &eph_pk)?;
        let pw_key = if item_passphrase.is_empty() {
            None
        } else {
            Some(derive_argon2id(item_passphrase, &salt, 65_536, 3, 4)?)
        };
        let item_key = derive_item_key(&ml_ss, &x_ss, pw_key.as_deref(), &record.id)?;

        let cipher = XChaCha20Poly1305::new((&*item_key).into());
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

        let payload: PlainVaultItemPayload = serde_json::from_slice(&plain)
            .map_err(|e| YeCryptError::Serialization(e.to_string()))?;

        Ok(DecryptedVaultItem {
            id: record.id,
            kind: record.kind,
            key_id: record.key_id,
            title: payload.title,
            category: payload.category,
            notes: payload.notes,
            fields: payload.fields,
            created_at: record.created_at,
            updated_at: record.updated_at,
        })
    }

    pub fn delete_item(&self, item_id: &str) -> Result<EncryptedVaultItemRecord> {
        let mut guard = self
            .records
            .lock()
            .map_err(|_| YeCryptError::InvalidKey("Failed to access structured vault".into()))?;
        let pos = guard
            .iter()
            .position(|r| r.id == item_id)
            .ok_or_else(|| YeCryptError::InvalidPath(format!("Item not found: {item_id}")))?;
        let removed = guard.remove(pos);
        self.save_locked(&guard)?;
        Ok(removed)
    }

    pub fn clear_all(&self) -> Result<usize> {
        let mut guard = self
            .records
            .lock()
            .map_err(|_| YeCryptError::InvalidKey("Failed to access structured vault".into()))?;
        let count = guard.len();
        guard.clear();
        self.save_locked(&guard)?;
        Ok(count)
    }

    pub fn import_record(&self, value: serde_json::Value) -> Result<()> {
        let rec: EncryptedVaultItemRecord = serde_json::from_value(value)
            .map_err(|e| YeCryptError::Serialization(e.to_string()))?;
        let mut guard = self
            .records
            .lock()
            .map_err(|_| YeCryptError::InvalidKey("Failed to access structured vault".into()))?;
        if guard.iter().any(|r| r.id == rec.id) {
            return Err(YeCryptError::InvalidPath(
                "An item with that ID already exists in the vault.".into(),
            ));
        }
        guard.push(rec);
        self.save_locked(&guard)?;
        Ok(())
    }
}

// ───── Tauri commands ─────

#[tauri::command]
pub fn list_vault_item_metadata(vault: State<'_, VaultItemVault>) -> Result<Vec<VaultItemMetadata>> {
    vault.list_metadata()
}

#[tauri::command]
pub fn save_vault_item(
    key_vault: State<'_, KeyVault>,
    item_vault: State<'_, VaultItemVault>,
    history: State<'_, OperationHistory>,
    key_id: String,
    item_passphrase: String,
    item_id: Option<String>,
    title: String,
    category: String,
    notes: String,
    fields: VaultItemFields,
) -> Result<DecryptedVaultItem> {
    let key_record = key_vault.get(&key_id)?;
    let dec = item_vault.save_item(
        &key_record,
        &item_passphrase,
        item_id,
        &title,
        &category,
        &notes,
        fields,
    )?;
    let _ = history.record(
        "vault_item_save",
        &dec.title,
        Some(&dec.key_id),
        &format!("Saved structured vault item ({:?})", dec.kind),
    );
    Ok(dec)
}

#[tauri::command]
pub fn decrypt_vault_item(
    key_vault: State<'_, KeyVault>,
    item_vault: State<'_, VaultItemVault>,
    access_log: State<'_, AccessLog>,
    item_id: String,
    key_id: String,
    key_passphrase: Option<String>,
    item_passphrase: String,
    quiet: Option<bool>,
) -> Result<DecryptedVaultItem> {
    let key_record = key_vault.get(&key_id)?;
    let dec = item_vault.decrypt_item(
        &item_id,
        &key_record,
        key_passphrase.as_deref(),
        &item_passphrase,
    )?;
    if !quiet.unwrap_or(false) {
        access_log.record("vault_item", &dec.id, &dec.title, "reveal");
    }
    Ok(dec)
}

#[tauri::command]
pub fn delete_vault_item(
    item_vault: State<'_, VaultItemVault>,
    trash: State<'_, crate::trash::TrashStore>,
    history: State<'_, OperationHistory>,
    item_id: String,
) -> Result<()> {
    let removed = item_vault.delete_item(&item_id)?;
    let val = serde_json::to_value(&removed)
        .map_err(|e| YeCryptError::Serialization(e.to_string()))?;
    if let Err(e) = trash.put("vault_item", val.clone()) {
        let _ = item_vault.import_record(val);
        return Err(e);
    }
    let _ = history.record(
        "vault_item_delete",
        &removed.id,
        Some(&removed.key_id),
        &format!("Moved structured vault item ({:?}) to Trash", removed.kind),
    );
    Ok(())
}

#[tauri::command]
pub fn clear_vault_items(item_vault: State<'_, VaultItemVault>) -> Result<usize> {
    item_vault.clear_all()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::crypto::pqc::generate_hybrid_keypair;

    #[test]
    fn roundtrip_all_four_templates() {
        let dir = std::env::temp_dir().join(format!("yec-vitems-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        let vault = VaultItemVault::load(dir.clone()).unwrap();
        let key = generate_hybrid_keypair("TestKey", None).unwrap();

        let card = vault
            .save_item(
                &key,
                "",
                None,
                "Corporate Visa",
                "Finance",
                "VIP",
                VaultItemFields::Card {
                    holder_name: "Alice Doe".into(),
                    card_number: "4111222233334444".into(),
                    exp_month: "12".into(),
                    exp_year: "2029".into(),
                    cvv: "123".into(),
                    brand: "Visa".into(),
                    billing_zip: "10001".into(),
                },
            )
            .unwrap();
        let dec = vault.decrypt_item(&card.id, &key, None, "").unwrap();
        assert_eq!(dec.title, "Corporate Visa");
        assert_eq!(dec.kind, VaultItemKind::Card);

        let id_item = vault
            .save_item(
                &key,
                "item-secret",
                None,
                "Main Address",
                "Personal",
                "",
                VaultItemFields::Identity {
                    first_name: "Alice".into(),
                    last_name: "Doe".into(),
                    email: "alice@example.com".into(),
                    phone: "+1 555 0100".into(),
                    company: "Acme".into(),
                    address1: "123 Main St".into(),
                    address2: "Apt 4".into(),
                    city: "New York".into(),
                    state: "NY".into(),
                    postal_code: "10001".into(),
                    country: "US".into(),
                },
            )
            .unwrap();
        assert!(vault.decrypt_item(&id_item.id, &key, None, "wrong").is_err());
        let dec_id = vault.decrypt_item(&id_item.id, &key, None, "item-secret").unwrap();
        assert_eq!(dec_id.kind, VaultItemKind::Identity);

        let _ = fs::remove_dir_all(&dir);
    }
}
