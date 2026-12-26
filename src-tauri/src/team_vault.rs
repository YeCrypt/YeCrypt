//! Multi-Member Post-Quantum Team Vault (S3 / R2 / Google Drive).
//!
//! Creates shared team vaults where every secret is encrypted simultaneously
//! for all authorized members' ML-KEM-1024 + X25519 public keys, and supports
//! automatic re-encryption (key rotation) of all remaining secrets whenever a
//! member's access is revoked.

use std::fs;
use std::path::PathBuf;
use std::sync::Mutex;

use serde::{Deserialize, Serialize};

use crate::cloud_sync::{
    download_bytes_from_cloud, upload_bytes_to_cloud, CloudProvider, CloudSyncStore,
};
use crate::crypto::text_armor::{
    decrypt_text_impl, encrypt_text_impl, TextDecryptRequest, TextEncryptRequest,
};
use crate::crypto::types::{CipherSuite, KdfPreset, KeyMode};
use crate::error::{Result, YeCryptError};
use crate::history::OperationHistory;
use crate::vault::KeyVault;

const TEAM_FILE: &str = "team_vaults.json";

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct TeamMember {
    pub id: String,
    pub name: String,
    pub public_key_b64: String,
    pub added_at: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct TeamSecretEntry {
    pub id: String,
    pub title: String,
    pub username: String,
    pub category: String,
    pub armored_payload: String,
    pub epoch: u64,
    pub updated_at: String,
    pub blake3: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct TeamVaultRecord {
    pub id: String,
    pub name: String,
    pub cloud_provider: Option<CloudProvider>,
    pub remote_name: String,
    pub epoch: u64,
    pub members: Vec<TeamMember>,
    pub secrets: Vec<TeamSecretEntry>,
    pub last_synced_at: Option<String>,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct TeamRotateReport {
    pub vault: TeamVaultRecord,
    pub rotated_secrets: usize,
    pub cloud_synced: bool,
}

pub struct TeamVaultState {
    dir: PathBuf,
    vaults: Mutex<Vec<TeamVaultRecord>>,
}

impl TeamVaultState {
    pub fn load(dir: PathBuf) -> Self {
        let p = dir.join(TEAM_FILE);
        let vaults = fs::read_to_string(&p)
            .ok()
            .and_then(|s| serde_json::from_str(&s).ok())
            .unwrap_or_default();
        Self {
            dir,
            vaults: Mutex::new(vaults),
        }
    }

    fn save(&self, list: &[TeamVaultRecord]) {
        if let Ok(json) = serde_json::to_string_pretty(list) {
            let _ = fs::write(self.dir.join(TEAM_FILE), json);
        }
    }

    pub fn list(&self) -> Vec<TeamVaultRecord> {
        self.vaults.lock().unwrap().clone()
    }
}

#[tauri::command]
pub fn list_team_vaults(state: tauri::State<'_, TeamVaultState>) -> Vec<TeamVaultRecord> {
    state.list()
}

#[tauri::command]
pub fn create_team_vault(
    state: tauri::State<'_, TeamVaultState>,
    name: String,
    cloud_provider: Option<CloudProvider>,
    initial_members: Vec<(String, String)>,
) -> Result<TeamVaultRecord> {
    let clean_name = name.trim();
    if clean_name.is_empty() {
        return Err(YeCryptError::InvalidFormat("Team vault name cannot be empty.".into()));
    }
    if initial_members.is_empty() {
        return Err(YeCryptError::InvalidKey("Add at least one member with a PQC public key.".into()));
    }

    let now = chrono::Local::now().format("%Y-%m-%d %H:%M:%S").to_string();
    let id = format!("tv_{}", chrono::Utc::now().timestamp_millis());
    let slug: String = clean_name
        .to_ascii_lowercase()
        .chars()
        .map(|c| if c.is_ascii_alphanumeric() { c } else { '-' })
        .collect();
    let remote_name = format!("yecrypt-team-{slug}.json");

    let members: Vec<TeamMember> = initial_members
        .into_iter()
        .enumerate()
        .filter(|(_, (_, pk))| !pk.trim().is_empty())
        .map(|(i, (m_name, pk))| TeamMember {
            id: format!("tm_{}_{i}", chrono::Utc::now().timestamp_millis()),
            name: if m_name.trim().is_empty() {
                format!("Member {}", i + 1)
            } else {
                m_name.trim().to_string()
            },
            public_key_b64: pk.trim().to_string(),
            added_at: now.clone(),
        })
        .collect();

    if members.is_empty() {
        return Err(YeCryptError::InvalidKey("No valid PQC public keys provided.".into()));
    }

    let record = TeamVaultRecord {
        id,
        name: clean_name.to_string(),
        cloud_provider,
        remote_name,
        epoch: 1,
        members,
        secrets: Vec::new(),
        last_synced_at: None,
    };

    let mut guard = state.vaults.lock().unwrap();
    guard.insert(0, record.clone());
    state.save(&guard);
    Ok(record)
}

#[tauri::command]
pub fn add_team_member(
    state: tauri::State<'_, TeamVaultState>,
    vault_id: String,
    member_name: String,
    public_key_b64: String,
) -> Result<TeamVaultRecord> {
    if public_key_b64.trim().is_empty() {
        return Err(YeCryptError::InvalidKey("Public key cannot be empty.".into()));
    }
    let mut guard = state.vaults.lock().unwrap();
    let tv = guard
        .iter_mut()
        .find(|v| v.id == vault_id)
        .ok_or_else(|| YeCryptError::InvalidKey("Team vault not found.".into()))?;
    tv.members.push(TeamMember {
        id: format!("tm_{}", chrono::Utc::now().timestamp_millis()),
        name: if member_name.trim().is_empty() {
            "Member".into()
        } else {
            member_name.trim().to_string()
        },
        public_key_b64: public_key_b64.trim().to_string(),
        added_at: chrono::Local::now().format("%Y-%m-%d %H:%M:%S").to_string(),
    });
    let out = tv.clone();
    state.save(&guard);
    Ok(out)
}

#[tauri::command]
#[allow(clippy::too_many_arguments)]
pub fn add_team_secret(
    state: tauri::State<'_, TeamVaultState>,
    vault_id: String,
    title: String,
    username: String,
    category: String,
    secret_value: String,
) -> Result<TeamVaultRecord> {
    if title.trim().is_empty() || secret_value.trim().is_empty() {
        return Err(YeCryptError::InvalidFormat("Title and secret value are required.".into()));
    }

    let mut guard = state.vaults.lock().unwrap();
    let tv = guard
        .iter_mut()
        .find(|v| v.id == vault_id)
        .ok_or_else(|| YeCryptError::InvalidKey("Team vault not found.".into()))?;

    let recipients: Vec<String> = tv.members.iter().map(|m| m.public_key_b64.clone()).collect();
    if recipients.is_empty() {
        return Err(YeCryptError::InvalidKey("Team vault has no authorized members.".into()));
    }

    let armored = encrypt_text_impl(&TextEncryptRequest {
        plaintext: secret_value,
        cipher: CipherSuite::XChaCha20Poly1305,
        key_mode: KeyMode::PqcHybrid,
        kdf_preset: KdfPreset::Standard,
        passphrase: None,
        recipient_public_keys_b64: recipients,
    })?;

    let blake3 = blake3::hash(armored.as_bytes()).to_hex().to_string();
    tv.secrets.insert(
        0,
        TeamSecretEntry {
            id: format!("ts_{}", chrono::Utc::now().timestamp_millis()),
            title: title.trim().to_string(),
            username: username.trim().to_string(),
            category: if category.trim().is_empty() {
                "General".into()
            } else {
                category.trim().to_string()
            },
            armored_payload: armored,
            epoch: tv.epoch,
            updated_at: chrono::Local::now().format("%Y-%m-%d %H:%M:%S").to_string(),
            blake3,
        },
    );

    let out = tv.clone();
    state.save(&guard);
    Ok(out)
}

#[tauri::command]
pub fn decrypt_team_secret(
    state: tauri::State<'_, TeamVaultState>,
    key_vault: tauri::State<'_, KeyVault>,
    vault_id: String,
    secret_id: String,
    my_key_id: String,
    my_key_passphrase: Option<String>,
) -> Result<String> {
    let armored = {
        let guard = state.vaults.lock().unwrap();
        let tv = guard
            .iter()
            .find(|v| v.id == vault_id)
            .ok_or_else(|| YeCryptError::InvalidKey("Team vault not found.".into()))?;
        tv.secrets
            .iter()
            .find(|s| s.id == secret_id)
            .map(|s| s.armored_payload.clone())
            .ok_or_else(|| YeCryptError::InvalidKey("Team secret not found.".into()))?
    };

    let record = key_vault.get(&my_key_id)?;
    let dec = decrypt_text_impl(
        &TextDecryptRequest {
            armored_message: armored,
            passphrase: None,
            key_id: Some(my_key_id),
            key_passphrase: my_key_passphrase,
        },
        Some(&record),
    )?;
    Ok(dec.plaintext)
}

#[tauri::command]
#[allow(clippy::too_many_arguments)]
pub async fn revoke_team_member_and_rotate(
    state: tauri::State<'_, TeamVaultState>,
    key_vault: tauri::State<'_, KeyVault>,
    cloud: tauri::State<'_, CloudSyncStore>,
    history: tauri::State<'_, OperationHistory>,
    vault_id: String,
    member_id: String,
    my_key_id: String,
    my_key_passphrase: Option<String>,
) -> Result<TeamRotateReport> {
    let record = key_vault.get(&my_key_id)?;

    let (mut tv_clone, revoked_name) = {
        let guard = state.vaults.lock().unwrap();
        let tv = guard
            .iter()
            .find(|v| v.id == vault_id)
            .ok_or_else(|| YeCryptError::InvalidKey("Team vault not found.".into()))?
            .clone();
        let revoked_name = tv
            .members
            .iter()
            .find(|m| m.id == member_id)
            .map(|m| m.name.clone())
            .unwrap_or_else(|| "Member".into());
        (tv, revoked_name)
    };

    tv_clone.members.retain(|m| m.id != member_id);
    if tv_clone.members.is_empty() {
        return Err(YeCryptError::InvalidKey(
            "Cannot revoke the last remaining member from a Team Vault.".into(),
        ));
    }

    tv_clone.epoch += 1;
    let remaining_pks: Vec<String> = tv_clone
        .members
        .iter()
        .map(|m| m.public_key_b64.clone())
        .collect();
    let now = chrono::Local::now().format("%Y-%m-%d %H:%M:%S").to_string();
    let mut rotated_secrets = 0usize;

    for sec in &mut tv_clone.secrets {
        let dec = decrypt_text_impl(
            &TextDecryptRequest {
                armored_message: sec.armored_payload.clone(),
                passphrase: None,
                key_id: Some(my_key_id.clone()),
                key_passphrase: my_key_passphrase.clone(),
            },
            Some(&record),
        )?;
        let re_armored = encrypt_text_impl(&TextEncryptRequest {
            plaintext: dec.plaintext,
            cipher: CipherSuite::XChaCha20Poly1305,
            key_mode: KeyMode::PqcHybrid,
            kdf_preset: KdfPreset::Standard,
            passphrase: None,
            recipient_public_keys_b64: remaining_pks.clone(),
        })?;
        sec.blake3 = blake3::hash(re_armored.as_bytes()).to_hex().to_string();
        sec.armored_payload = re_armored;
        sec.epoch = tv_clone.epoch;
        sec.updated_at = now.clone();
        rotated_secrets += 1;
    }

    let mut cloud_synced = false;
    if let Some(provider) = tv_clone.cloud_provider {
        tv_clone.last_synced_at = Some(now);
        let bytes = serde_json::to_vec_pretty(&tv_clone)
            .map_err(|e| YeCryptError::InvalidFormat(e.to_string()))?;
        let remote = tv_clone.remote_name.clone();
        let store = cloud.inner();
        upload_bytes_to_cloud(store, provider, &remote, bytes)?;
        cloud_synced = true;
    }

    {
        let mut guard = state.vaults.lock().unwrap();
        if let Some(slot) = guard.iter_mut().find(|v| v.id == vault_id) {
            *slot = tv_clone.clone();
        }
        state.save(&guard);
    }

    history.record(
        "Team Vault Rotation",
        &tv_clone.name,
        None,
        &format!("Revoked {revoked_name}; rotated {rotated_secrets} secret(s) to epoch {}", tv_clone.epoch),
    );

    Ok(TeamRotateReport {
        vault: tv_clone,
        rotated_secrets,
        cloud_synced,
    })
}

#[tauri::command]
pub async fn sync_team_vault_to_cloud(
    state: tauri::State<'_, TeamVaultState>,
    cloud: tauri::State<'_, CloudSyncStore>,
    history: tauri::State<'_, OperationHistory>,
    vault_id: String,
) -> Result<TeamVaultRecord> {
    let mut tv = {
        let guard = state.vaults.lock().unwrap();
        guard
            .iter()
            .find(|v| v.id == vault_id)
            .cloned()
            .ok_or_else(|| YeCryptError::InvalidKey("Team vault not found.".into()))?
    };
    let provider = tv.cloud_provider.ok_or_else(|| {
        YeCryptError::InvalidKey("No cloud provider configured on this Team Vault.".into())
    })?;

    tv.last_synced_at = Some(chrono::Local::now().format("%Y-%m-%d %H:%M:%S").to_string());
    let bytes = serde_json::to_vec_pretty(&tv)
        .map_err(|e| YeCryptError::InvalidFormat(e.to_string()))?;
    let remote = tv.remote_name.clone();
    upload_bytes_to_cloud(cloud.inner(), provider, &remote, bytes)?;

    {
        let mut guard = state.vaults.lock().unwrap();
        if let Some(slot) = guard.iter_mut().find(|v| v.id == vault_id) {
            *slot = tv.clone();
        }
        state.save(&guard);
    }

    history.record("Team Vault Sync", &tv.name, None, &format!("Uploaded to {}", provider.label()));
    Ok(tv)
}

#[tauri::command]
pub async fn pull_team_vault_from_cloud(
    state: tauri::State<'_, TeamVaultState>,
    cloud: tauri::State<'_, CloudSyncStore>,
    provider: CloudProvider,
    remote_name: String,
) -> Result<TeamVaultRecord> {
    let bytes = download_bytes_from_cloud(cloud.inner(), provider, remote_name.trim())?;
    let mut tv: TeamVaultRecord = serde_json::from_slice(&bytes)
        .map_err(|e| YeCryptError::InvalidFormat(format!("Invalid Team Vault JSON: {e}")))?;
    tv.cloud_provider = Some(provider);

    let mut guard = state.vaults.lock().unwrap();
    if let Some(slot) = guard.iter_mut().find(|v| v.id == tv.id) {
        *slot = tv.clone();
    } else {
        guard.insert(0, tv.clone());
    }
    state.save(&guard);
    Ok(tv)
}
