//! Post-quantum encrypted vault for Kubernetes (`kubeconfig`) and Docker
//! registry (`config.json`) contexts.
//!
//! Contexts are encrypted with ML-KEM-1024 + X25519 + Argon2id + XChaCha20-Poly1305
//! and injected on demand via `KUBECONFIG` / `DOCKER_CONFIG` or Windows Named Pipes
//! inside `yec shell` and `yec env run`, avoiding plaintext cluster tokens in
//! `%USERPROFILE%\.kube`.

use std::fs;
use std::path::{Path, PathBuf};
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
use crate::cloud_sync::AutoSyncManager;
use crate::crypto::kdf::derive_argon2id;
use crate::crypto::pqc::{hybrid_decapsulate, hybrid_encapsulate, StoredKeyRecord};
use crate::crypto::shredder::shred_path;
use crate::error::{Result, YeCryptError};
use crate::trash::TrashStore;
use crate::vault::KeyVault;

const FILE: &str = "kube_vault.json";
const AAD: &[u8] = b"yecrypt-kube-vault-v1";

#[derive(Debug, Clone, Serialize, Deserialize)]
struct PlainKubePayload {
    name: String,
    kind: String, // "kubeconfig" | "docker"
    target: String,
    source_path: String,
    content: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct EncryptedKubeRecord {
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
pub struct KubeEntryMetadata {
    pub id: String,
    pub key_id: String,
    pub created_at: String,
    pub updated_at: String,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct DecryptedKubeEntry {
    pub id: String,
    pub key_id: String,
    pub name: String,
    pub kind: String,
    pub target: String,
    pub source_path: String,
    pub content: String,
    pub created_at: String,
    pub updated_at: String,
}

#[derive(Clone)]
pub struct KubeVault {
    file_path: PathBuf,
    records: Arc<Mutex<Vec<EncryptedKubeRecord>>>,
}

impl KubeVault {
    pub fn load(vault_dir: PathBuf) -> Result<Self> {
        fs::create_dir_all(&vault_dir)?;
        let file_path = vault_dir.join(FILE);
        let records = if file_path.exists() {
            let raw = crate::at_rest::read_to_string(&file_path)?;
            serde_json::from_str::<Vec<EncryptedKubeRecord>>(&raw)
                .map_err(|e| YeCryptError::Serialization(e.to_string()))?
        } else {
            Vec::new()
        };
        Ok(Self {
            file_path,
            records: Arc::new(Mutex::new(records)),
        })
    }

    fn persist_locked(&self, records: &[EncryptedKubeRecord]) -> Result<()> {
        let json = serde_json::to_string_pretty(records)
            .map_err(|e| YeCryptError::Serialization(e.to_string()))?;
        crate::at_rest::write(&self.file_path, json)?;
        Ok(())
    }

    pub fn list_metadata(&self) -> Result<Vec<KubeEntryMetadata>> {
        let guard = self
            .records
            .lock()
            .map_err(|_| YeCryptError::PqcError("KubeVault lock poisoned".into()))?;
        Ok(guard
            .iter()
            .map(|r| KubeEntryMetadata {
                id: r.id.clone(),
                key_id: r.key_id.clone(),
                created_at: r.created_at.clone(),
                updated_at: r.updated_at.clone(),
            })
            .collect())
    }

    pub fn save_entry(
        &self,
        key: &StoredKeyRecord,
        entry_passphrase: &str,
        id: Option<String>,
        name: &str,
        kind: &str,
        target: &str,
        source_path: &str,
        content: &str,
        shred_source: bool,
    ) -> Result<KubeEntryMetadata> {
        if entry_passphrase.len() < 4 {
            return Err(YeCryptError::InvalidKey(
                "Entry passphrase must be at least 4 characters.".into(),
            ));
        }
        let norm_kind = if kind.eq_ignore_ascii_case("docker") {
            "docker"
        } else {
            "kubeconfig"
        };
        let payload = PlainKubePayload {
            name: name.trim().to_string(),
            kind: norm_kind.to_string(),
            target: target.trim().to_string(),
            source_path: source_path.to_string(),
            content: content.to_string(),
        };
        let plaintext = Zeroizing::new(
            serde_json::to_vec(&payload)
                .map_err(|e| YeCryptError::Serialization(e.to_string()))?,
        );

        let mut rng = UnwrapErr(SysRng);
        let mut salt = [0u8; 32];
        let mut nonce = [0u8; 24];
        rng.fill_bytes(&mut salt);
        rng.fill_bytes(&mut nonce);

        let encap = hybrid_encapsulate(&key.public_key_b64)?;
        let argon = derive_argon2id(entry_passphrase, &salt, 65_536, 3, 4)?;

        let mut ikm = Zeroizing::new(Vec::with_capacity(96));
        ikm.extend_from_slice(&*encap.ml_kem_ss);
        ikm.extend_from_slice(&*encap.x25519_ss);
        ikm.extend_from_slice(&*argon);
        let hk = SimpleHkdf::<Sha3_512>::new(Some(&salt), &ikm);
        let mut sym_key = Zeroizing::new([0u8; 32]);
        hk.expand(AAD, &mut *sym_key)
            .map_err(|e| YeCryptError::PqcError(format!("HKDF expand failed: {e}")))?;

        let cipher = XChaCha20Poly1305::new((&*sym_key).into());
        let xnonce = XNonce::try_from(nonce.as_slice())
            .map_err(|_| YeCryptError::PqcError("Invalid nonce".into()))?;
        let ciphertext = cipher
            .encrypt(
                &xnonce,
                Payload {
                    msg: &plaintext,
                    aad: AAD,
                },
            )
            .map_err(|e| YeCryptError::PqcError(format!("Kube context encrypt failed: {e}")))?;

        let now = chrono::Utc::now().to_rfc3339();
        let entry_id = id.unwrap_or_else(|| format!("kube_{}", chrono::Utc::now().timestamp_millis()));

        let mut guard = self
            .records
            .lock()
            .map_err(|_| YeCryptError::PqcError("KubeVault lock poisoned".into()))?;
        let created_at = guard
            .iter()
            .find(|r| r.id == entry_id)
            .map(|r| r.created_at.clone())
            .unwrap_or_else(|| now.clone());

        let record = EncryptedKubeRecord {
            id: entry_id.clone(),
            key_id: key.id.clone(),
            created_at: created_at.clone(),
            updated_at: now.clone(),
            ml_kem_ct_b64: B64.encode(&encap.ml_kem_ct),
            ephemeral_x25519_pk_b64: B64.encode(encap.ephemeral_x25519_pk),
            salt_b64: B64.encode(salt),
            nonce_b64: B64.encode(nonce),
            ciphertext_b64: B64.encode(ciphertext),
        };
        guard.retain(|r| r.id != entry_id);
        guard.insert(0, record);
        self.persist_locked(&guard)?;

        if shred_source && !source_path.trim().is_empty() && Path::new(source_path).is_file() {
            let _ = shred_path(Path::new(source_path), 3);
        }

        Ok(KubeEntryMetadata {
            id: entry_id,
            key_id: key.id.clone(),
            created_at,
            updated_at: now,
        })
    }

    pub fn decrypt_entry(
        &self,
        id: &str,
        key: &StoredKeyRecord,
        key_passphrase: Option<&str>,
        entry_passphrase: &str,
    ) -> Result<DecryptedKubeEntry> {
        let record = {
            let guard = self
                .records
                .lock()
                .map_err(|_| YeCryptError::PqcError("KubeVault lock poisoned".into()))?;
            guard
                .iter()
                .find(|r| r.id == id)
                .cloned()
                .ok_or_else(|| YeCryptError::InvalidPath("Kube/Docker context not found".into()))?
        };
        let salt_vec = B64
            .decode(&record.salt_b64)
            .map_err(|e| YeCryptError::InvalidFormat(e.to_string()))?;
        let salt: [u8; 32] = salt_vec
            .try_into()
            .map_err(|_| YeCryptError::InvalidFormat("Invalid salt length".into()))?;
        let nonce = B64
            .decode(&record.nonce_b64)
            .map_err(|e| YeCryptError::InvalidFormat(e.to_string()))?;
        let ciphertext = B64
            .decode(&record.ciphertext_b64)
            .map_err(|e| YeCryptError::InvalidFormat(e.to_string()))?;
        let ml_kem_ct = B64
            .decode(&record.ml_kem_ct_b64)
            .map_err(|e| YeCryptError::InvalidFormat(e.to_string()))?;
        let eph_pk_vec = B64
            .decode(&record.ephemeral_x25519_pk_b64)
            .map_err(|e| YeCryptError::InvalidFormat(e.to_string()))?;
        let eph_pk: [u8; 32] = eph_pk_vec
            .try_into()
            .map_err(|_| YeCryptError::InvalidFormat("Invalid ephemeral public key".into()))?;

        let (ml_ss, x_ss) = hybrid_decapsulate(key, key_passphrase, &ml_kem_ct, &eph_pk)?;
        let argon = derive_argon2id(entry_passphrase, &salt, 65_536, 3, 4)?;

        let mut ikm = Zeroizing::new(Vec::with_capacity(96));
        ikm.extend_from_slice(&*ml_ss);
        ikm.extend_from_slice(&*x_ss);
        ikm.extend_from_slice(&*argon);
        let hk = SimpleHkdf::<Sha3_512>::new(Some(&salt), &ikm);
        let mut sym_key = Zeroizing::new([0u8; 32]);
        hk.expand(AAD, &mut *sym_key)
            .map_err(|e| YeCryptError::PqcError(format!("HKDF expand failed: {e}")))?;

        let cipher = XChaCha20Poly1305::new((&*sym_key).into());
        let xnonce = XNonce::try_from(nonce.as_slice())
            .map_err(|_| YeCryptError::InvalidFormat("Invalid nonce".into()))?;
        let plaintext = Zeroizing::new(
            cipher
                .decrypt(
                    &xnonce,
                    Payload {
                        msg: &ciphertext,
                        aad: AAD,
                    },
                )
                .map_err(|_| {
                    YeCryptError::InvalidKey("Invalid entry passphrase or wrong PQC key.".into())
                })?,
        );
        let payload: PlainKubePayload = serde_json::from_slice(&plaintext)
            .map_err(|e| YeCryptError::Serialization(e.to_string()))?;

        Ok(DecryptedKubeEntry {
            id: record.id,
            key_id: record.key_id,
            name: payload.name,
            kind: payload.kind,
            target: payload.target,
            source_path: payload.source_path,
            content: payload.content,
            created_at: record.created_at,
            updated_at: record.updated_at,
        })
    }

    pub fn delete_entry(&self, id: &str) -> Result<()> {
        let mut guard = self
            .records
            .lock()
            .map_err(|_| YeCryptError::PqcError("KubeVault lock poisoned".into()))?;
        guard.retain(|r| r.id != id);
        self.persist_locked(&guard)
    }

    pub fn export_record(&self, id: &str) -> Result<Option<serde_json::Value>> {
        let guard = self
            .records
            .lock()
            .map_err(|_| YeCryptError::PqcError("KubeVault lock poisoned".into()))?;
        Ok(guard
            .iter()
            .find(|r| r.id == id)
            .and_then(|r| serde_json::to_value(r).ok()))
    }
}

#[tauri::command]
pub fn list_kube_metadata(vault: State<'_, KubeVault>) -> Result<Vec<KubeEntryMetadata>> {
    vault.list_metadata()
}

#[tauri::command]
pub fn save_kube_entry(
    key_vault: State<'_, KeyVault>,
    kube_vault: State<'_, KubeVault>,
    auto_sync: State<'_, AutoSyncManager>,
    key_id: String,
    entry_passphrase: String,
    id: Option<String>,
    name: String,
    kind: String,
    target: String,
    source_path: String,
    content: String,
    shred_source: Option<bool>,
) -> Result<KubeEntryMetadata> {
    let key = key_vault.get(&key_id)?;
    let meta = kube_vault.save_entry(
        &key,
        &entry_passphrase,
        id,
        &name,
        &kind,
        &target,
        &source_path,
        &content,
        shred_source.unwrap_or(false),
    )?;
    auto_sync.notify_vault_changed();
    Ok(meta)
}

#[tauri::command]
pub fn decrypt_kube_entry(
    key_vault: State<'_, KeyVault>,
    kube_vault: State<'_, KubeVault>,
    access: State<'_, AccessLog>,
    id: String,
    key_id: String,
    key_passphrase: Option<String>,
    entry_passphrase: String,
) -> Result<DecryptedKubeEntry> {
    let key = key_vault.get(&key_id)?;
    let out = kube_vault.decrypt_entry(&id, &key, key_passphrase.as_deref(), &entry_passphrase)?;
    access.record("kube", &out.id, &out.name, "decrypt");
    Ok(out)
}

#[tauri::command]
pub fn delete_kube_entry(
    kube_vault: State<'_, KubeVault>,
    trash: State<'_, TrashStore>,
    auto_sync: State<'_, AutoSyncManager>,
    id: String,
) -> Result<()> {
    if let Some(rec) = kube_vault.export_record(&id)? {
        let _ = trash.put("kube", rec);
    }
    kube_vault.delete_entry(&id)?;
    auto_sync.notify_vault_changed();
    Ok(())
}

#[tauri::command]
pub fn read_default_kube_or_docker(kind: String) -> Result<(String, String)> {
    let home = std::env::var_os("USERPROFILE")
        .or_else(|| std::env::var_os("HOME"))
        .map(PathBuf::from)
        .ok_or_else(|| YeCryptError::InvalidPath("Home directory not found".into()))?;
    let path = if kind.eq_ignore_ascii_case("docker") {
        home.join(".docker").join("config.json")
    } else {
        home.join(".kube").join("config")
    };
    if !path.is_file() {
        return Err(YeCryptError::InvalidPath(format!(
            "File not found: {}",
            path.display()
        )));
    }
    let content = fs::read_to_string(&path)?;
    Ok((path.display().to_string(), content))
}
