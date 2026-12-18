use std::fs::{self, File};
use std::io::{BufReader, Read};
use std::path::Path;
use std::sync::Mutex;

use base64::{engine::general_purpose::STANDARD as B64, Engine as _};
use chacha20poly1305::{
    aead::{Aead, KeyInit as _},
    XChaCha20Poly1305, XNonce,
};
use ed25519_dalek::{
    Signature as EdSignature, Signer as _, SigningKey as EdSigningKey, Verifier as _,
    VerifyingKey as EdVerifyingKey,
};
use ml_dsa::{
    B32, EncodedSignature, EncodedVerifyingKey, Keypair as _, MlDsa87,
    Signature as MlSignature, SigningKey as MlSigningKey, VerifyingKey as MlVerifyingKey,
};
use rand::rngs::SysRng;
use rand_core::{Rng as _, UnwrapErr};
use serde::{Deserialize, Serialize};
use sha3::{Digest, Sha3_256, Sha3_512};
use zeroize::Zeroizing;

use crate::crypto::kdf::derive_argon2id;
use crate::error::{Result, YeCryptError};

const SIGNING_PK_MAGIC: &[u8; 4] = b"YEDK";
const ML_DSA_VK_LEN: usize = 2592; // ML-DSA-87 verifying key size
const ED25519_VK_LEN: usize = 32;

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SigningKeySummary {
    pub id: String,
    pub label: String,
    pub algorithm: String,
    pub fingerprint_hex: String,
    pub public_key_b64: String,
    pub created_at: String,
    pub has_passphrase: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct StoredSigningKeyRecord {
    pub id: String,
    pub label: String,
    pub created_at: String,
    pub fingerprint_hex: String,
    pub public_key_b64: String,
    pub has_passphrase: bool,
    pub salt_b64: String,
    pub nonce_b64: String,
    /// `ml_dsa_seed (32) || ed25519_seed (32)`
    pub encrypted_private_b64: String,
}

impl StoredSigningKeyRecord {
    pub fn to_summary(&self) -> SigningKeySummary {
        SigningKeySummary {
            id: self.id.clone(),
            label: self.label.clone(),
            algorithm: "ML-DSA-87 (FIPS 204) + Ed25519 Hybrid".into(),
            fingerprint_hex: self.fingerprint_hex.clone(),
            public_key_b64: self.public_key_b64.clone(),
            created_at: self.created_at.clone(),
            has_passphrase: self.has_passphrase,
        }
    }
}

pub struct SigningVault {
    file_path: std::path::PathBuf,
    records: Mutex<Vec<StoredSigningKeyRecord>>,
}

impl SigningVault {
    pub fn load(app_data_dir: std::path::PathBuf) -> Result<Self> {
        fs::create_dir_all(&app_data_dir)?;
        let file_path = app_data_dir.join("signing_keys.json");
        let records = if file_path.exists() {
            let data = crate::at_rest::read_to_string(&file_path)?;
            serde_json::from_str::<Vec<StoredSigningKeyRecord>>(&data).unwrap_or_default()
        } else {
            Vec::new()
        };
        Ok(Self {
            file_path,
            records: Mutex::new(records),
        })
    }

    fn save_locked(&self, records: &[StoredSigningKeyRecord]) -> Result<()> {
        let json = serde_json::to_string_pretty(records)
            .map_err(|e| YeCryptError::Serialization(e.to_string()))?;
        crate::at_rest::write(&self.file_path, json)?;
        Ok(())
    }

    pub fn list(&self) -> Result<Vec<SigningKeySummary>> {
        let guard = self
            .records
            .lock()
            .map_err(|_| YeCryptError::InvalidKey("Failed to access signing vault".into()))?;
        Ok(guard.iter().map(StoredSigningKeyRecord::to_summary).collect())
    }

    pub fn add(&self, record: StoredSigningKeyRecord) -> Result<SigningKeySummary> {
        let mut guard = self
            .records
            .lock()
            .map_err(|_| YeCryptError::InvalidKey("Failed to access signing vault".into()))?;
        let summary = record.to_summary();
        guard.push(record);
        self.save_locked(&guard)?;
        Ok(summary)
    }

    pub fn get(&self, id: &str) -> Result<StoredSigningKeyRecord> {
        let guard = self
            .records
            .lock()
            .map_err(|_| YeCryptError::InvalidKey("Failed to access signing vault".into()))?;
        guard
            .iter()
            .find(|r| r.id == id)
            .cloned()
            .ok_or_else(|| YeCryptError::InvalidKey("Signing key not found".into()))
    }

    pub fn delete(&self, id: &str) -> Result<()> {
        let mut guard = self
            .records
            .lock()
            .map_err(|_| YeCryptError::InvalidKey("Failed to access signing vault".into()))?;
        let before = guard.len();
        guard.retain(|r| r.id != id);
        if guard.len() == before {
            return Err(YeCryptError::InvalidKey("Signing key not found".into()));
        }
        self.save_locked(&guard)?;
        Ok(())
    }

    pub fn snapshot(&self) -> Result<Vec<StoredSigningKeyRecord>> {
        let guard = self
            .records
            .lock()
            .map_err(|_| YeCryptError::InvalidKey("Failed to access signing vault".into()))?;
        Ok(guard.clone())
    }

    pub fn restore(&self, incoming: Vec<StoredSigningKeyRecord>, merge: bool) -> Result<usize> {
        let mut guard = self
            .records
            .lock()
            .map_err(|_| YeCryptError::InvalidKey("Failed to access signing vault".into()))?;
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

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct DetachedSignatureFile {
    pub magic: String,
    pub algorithm: String,
    pub file_name: String,
    pub file_size: u64,
    pub file_sha3_512_hex: String,
    pub signer_label: String,
    pub signer_fingerprint_hex: String,
    pub signer_public_key_b64: String,
    pub ml_dsa_sig_b64: String,
    pub ed25519_sig_b64: String,
    pub signed_at: String,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct SignResult {
    pub signature_path: String,
    pub file_name: String,
    pub file_size: u64,
    pub signer_label: String,
    pub signer_fingerprint_hex: String,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct VerifySignatureReport {
    pub valid: bool,
    pub file_matches: bool,
    pub ml_dsa_valid: bool,
    pub ed25519_valid: bool,
    pub file_name: String,
    pub signer_label: String,
    pub signer_fingerprint_hex: String,
    pub signed_at: String,
    pub algorithm: String,
}

fn sha3_512_file(path: &Path) -> Result<(u64, [u8; 64])> {
    if !path.is_file() {
        return Err(YeCryptError::InvalidPath(path.display().to_string()));
    }
    let size = fs::metadata(path)?.len();
    let mut reader = BufReader::new(File::open(path)?);
    let mut hasher = Sha3_512::new();
    let mut buf = [0u8; 64 * 1024];
    loop {
        let n = reader.read(&mut buf)?;
        if n == 0 {
            break;
        }
        hasher.update(&buf[..n]);
    }
    let digest = hasher.finalize();
    let mut out = [0u8; 64];
    out.copy_from_slice(&digest);
    Ok((size, out))
}

fn canonical_sign_message(sha3_512: &[u8; 64], file_size: u64) -> Vec<u8> {
    let mut msg = Vec::with_capacity(16 + 64 + 8);
    msg.extend_from_slice(b"YeCrypt-YESIG-v1");
    msg.extend_from_slice(sha3_512);
    msg.extend_from_slice(&file_size.to_le_bytes());
    msg
}

pub fn generate_signing_keypair(
    label: &str,
    passphrase: Option<&str>,
) -> Result<StoredSigningKeyRecord> {
    let mut rng = UnwrapErr(SysRng);

    let mut ml_seed_bytes = Zeroizing::new([0u8; 32]);
    let mut ed_seed_bytes = Zeroizing::new([0u8; 32]);
    rng.fill_bytes(&mut *ml_seed_bytes);
    rng.fill_bytes(&mut *ed_seed_bytes);

    let ml_seed = B32::try_from(ml_seed_bytes.as_slice())
        .map_err(|_| YeCryptError::PqcError("Invalid ML-DSA-87 seed".into()))?;
    let ml_sk = MlSigningKey::<MlDsa87>::from_seed(&ml_seed);
    let ml_vk = ml_sk.verifying_key().encode();

    let ed_sk = EdSigningKey::from_bytes(&ed_seed_bytes);
    let ed_vk = ed_sk.verifying_key();

    let mut raw_pk = Vec::with_capacity(4 + ML_DSA_VK_LEN + ED25519_VK_LEN);
    raw_pk.extend_from_slice(SIGNING_PK_MAGIC);
    raw_pk.extend_from_slice(ml_vk.as_slice());
    raw_pk.extend_from_slice(ed_vk.as_bytes());

    let fp = Sha3_256::digest(&raw_pk);
    let fingerprint_hex = hex::encode(fp);
    let public_key_b64 = B64.encode(&raw_pk);

    let mut priv_blob = Zeroizing::new(Vec::with_capacity(64));
    priv_blob.extend_from_slice(&*ml_seed_bytes);
    priv_blob.extend_from_slice(&*ed_seed_bytes);

    let mut salt = [0u8; 32];
    let mut nonce_bytes = [0u8; 24];
    rng.fill_bytes(&mut salt);
    rng.fill_bytes(&mut nonce_bytes);

    let (has_passphrase, encrypted_private_b64) = match passphrase {
        Some(pw) if !pw.is_empty() => {
            let wrap_key = derive_argon2id(pw, &salt, 65_536, 3, 4)?;
            let cipher = XChaCha20Poly1305::new((&*wrap_key).into());
            let nonce = XNonce::try_from(nonce_bytes.as_slice())
                .map_err(|_| YeCryptError::PqcError("Invalid nonce".into()))?;
            let ct = cipher
                .encrypt(&nonce, priv_blob.as_slice())
                .map_err(|_| YeCryptError::PqcError("Failed to wrap signing key".into()))?;
            (true, B64.encode(ct))
        }
        _ => (false, B64.encode(priv_blob.as_slice())),
    };

    let mut id_bytes = [0u8; 8];
    rng.fill_bytes(&mut id_bytes);

    Ok(StoredSigningKeyRecord {
        id: hex::encode(id_bytes),
        label: label.trim().to_string(),
        created_at: chrono::Utc::now().to_rfc3339(),
        fingerprint_hex,
        public_key_b64,
        has_passphrase,
        salt_b64: B64.encode(salt),
        nonce_b64: B64.encode(nonce_bytes),
        encrypted_private_b64,
    })
}

pub fn sign_file_hybrid(
    file_path: &str,
    signature_path: &str,
    record: &StoredSigningKeyRecord,
    key_passphrase: Option<&str>,
) -> Result<SignResult> {
    let raw_priv_or_ct = B64
        .decode(&record.encrypted_private_b64)
        .map_err(|e| YeCryptError::InvalidKey(e.to_string()))?;

    let priv_blob = if record.has_passphrase {
        let pw = key_passphrase.ok_or_else(|| {
            YeCryptError::InvalidKey("This signing key requires an unlock passphrase".into())
        })?;
        let salt_vec = B64
            .decode(&record.salt_b64)
            .map_err(|e| YeCryptError::InvalidKey(e.to_string()))?;
        let nonce_vec = B64
            .decode(&record.nonce_b64)
            .map_err(|e| YeCryptError::InvalidKey(e.to_string()))?;
        let mut salt = [0u8; 32];
        salt.copy_from_slice(&salt_vec);

        let wrap_key = derive_argon2id(pw, &salt, 65_536, 3, 4)?;
        let cipher = XChaCha20Poly1305::new((&*wrap_key).into());
        let nonce = XNonce::try_from(nonce_vec.as_slice())
            .map_err(|_| YeCryptError::InvalidKey("Invalid nonce".into()))?;
        let plain = cipher
            .decrypt(&nonce, raw_priv_or_ct.as_slice())
            .map_err(|_| YeCryptError::AuthenticationFailed)?;
        Zeroizing::new(plain)
    } else {
        Zeroizing::new(raw_priv_or_ct)
    };

    if priv_blob.len() != 64 {
        return Err(YeCryptError::InvalidKey("Corrupted signing key".into()));
    }

    let ml_seed = B32::try_from(&priv_blob[..32])
        .map_err(|_| YeCryptError::InvalidKey("Invalid ML-DSA-87 seed".into()))?;
    let ml_sk = MlSigningKey::<MlDsa87>::from_seed(&ml_seed);

    let mut ed_seed = Zeroizing::new([0u8; 32]);
    ed_seed.copy_from_slice(&priv_blob[32..64]);
    let ed_sk = EdSigningKey::from_bytes(&ed_seed);

    let target = Path::new(file_path);
    let (file_size, sha3_512) = sha3_512_file(target)?;
    let msg = canonical_sign_message(&sha3_512, file_size);

    let ml_sig = ml_sk.sign(&msg);
    let ed_sig = ed_sk.sign(&msg);

    let file_name = target
        .file_name()
        .map(|n| n.to_string_lossy().to_string())
        .unwrap_or_else(|| file_path.to_string());

    let detached = DetachedSignatureFile {
        magic: "YESIG-v1".into(),
        algorithm: "ML-DSA-87 (FIPS 204) + Ed25519 Hybrid".into(),
        file_name: file_name.clone(),
        file_size,
        file_sha3_512_hex: hex::encode(sha3_512),
        signer_label: record.label.clone(),
        signer_fingerprint_hex: record.fingerprint_hex.clone(),
        signer_public_key_b64: record.public_key_b64.clone(),
        ml_dsa_sig_b64: B64.encode(ml_sig.encode().as_slice()),
        ed25519_sig_b64: B64.encode(ed_sig.to_bytes()),
        signed_at: chrono::Utc::now().to_rfc3339(),
    };

    let json = serde_json::to_string_pretty(&detached)
        .map_err(|e| YeCryptError::Serialization(e.to_string()))?;
    fs::write(signature_path, json)?;

    Ok(SignResult {
        signature_path: signature_path.to_string(),
        file_name,
        file_size,
        signer_label: record.label.clone(),
        signer_fingerprint_hex: record.fingerprint_hex.clone(),
    })
}

pub fn verify_file_hybrid(
    file_path: &str,
    signature_path: &str,
) -> Result<VerifySignatureReport> {
    let raw_sig = fs::read_to_string(signature_path)?;
    let sig_doc: DetachedSignatureFile = serde_json::from_str(&raw_sig)
        .map_err(|e| YeCryptError::InvalidFormat(format!("Invalid .yesig file: {e}")))?;

    if sig_doc.magic != "YESIG-v1" {
        return Err(YeCryptError::InvalidFormat("Invalid YESIG signature magic".into()));
    }

    let raw_pk = B64
        .decode(sig_doc.signer_public_key_b64.trim())
        .map_err(|e| YeCryptError::InvalidKey(e.to_string()))?;
    if raw_pk.len() != 4 + ML_DSA_VK_LEN + ED25519_VK_LEN || &raw_pk[..4] != SIGNING_PK_MAGIC {
        return Err(YeCryptError::InvalidKey("Invalid hybrid signing public key".into()));
    }

    let enc_ml_vk = EncodedVerifyingKey::<MlDsa87>::try_from(&raw_pk[4..4 + ML_DSA_VK_LEN])
        .map_err(|_| YeCryptError::InvalidKey("Invalid ML-DSA-87 public key".into()))?;
    let ml_vk = MlVerifyingKey::<MlDsa87>::decode(&enc_ml_vk);

    let mut ed_vk_bytes = [0u8; 32];
    ed_vk_bytes.copy_from_slice(&raw_pk[4 + ML_DSA_VK_LEN..]);
    let ed_vk = EdVerifyingKey::from_bytes(&ed_vk_bytes)
        .map_err(|_| YeCryptError::InvalidKey("Invalid Ed25519 public key".into()))?;

    let ml_sig_raw = B64
        .decode(sig_doc.ml_dsa_sig_b64.trim())
        .map_err(|e| YeCryptError::InvalidFormat(e.to_string()))?;
    let enc_ml_sig = EncodedSignature::<MlDsa87>::try_from(ml_sig_raw.as_slice())
        .map_err(|_| YeCryptError::InvalidFormat("Invalid ML-DSA-87 signature length".into()))?;
    let ml_sig = MlSignature::<MlDsa87>::decode(&enc_ml_sig)
        .ok_or_else(|| YeCryptError::InvalidFormat("Malformed ML-DSA-87 signature".into()))?;

    let ed_sig_raw = B64
        .decode(sig_doc.ed25519_sig_b64.trim())
        .map_err(|e| YeCryptError::InvalidFormat(e.to_string()))?;
    let ed_sig = EdSignature::from_slice(&ed_sig_raw)
        .map_err(|_| YeCryptError::InvalidFormat("Invalid Ed25519 signature".into()))?;

    let (actual_size, actual_sha3) = sha3_512_file(Path::new(file_path))?;
    let file_matches = actual_size == sig_doc.file_size
        && hex::encode(actual_sha3) == sig_doc.file_sha3_512_hex;

    let msg = canonical_sign_message(&actual_sha3, actual_size);
    let ml_dsa_valid = ml_vk.verify(&msg, &ml_sig).is_ok();
    let ed25519_valid = ed_vk.verify_strict(&msg, &ed_sig).is_ok();

    Ok(VerifySignatureReport {
        valid: file_matches && ml_dsa_valid && ed25519_valid,
        file_matches,
        ml_dsa_valid,
        ed25519_valid,
        file_name: sig_doc.file_name,
        signer_label: sig_doc.signer_label,
        signer_fingerprint_hex: sig_doc.signer_fingerprint_hex,
        signed_at: sig_doc.signed_at,
        algorithm: sig_doc.algorithm,
    })
}

pub fn sign_raw_message_hybrid(
    record: &StoredSigningKeyRecord,
    key_passphrase: Option<&str>,
    msg: &[u8],
) -> Result<(String, String)> {
    let raw_priv_or_ct = B64
        .decode(&record.encrypted_private_b64)
        .map_err(|e| YeCryptError::InvalidKey(e.to_string()))?;

    let priv_blob = if record.has_passphrase {
        let pw = key_passphrase.ok_or_else(|| {
            YeCryptError::InvalidKey("This signing key requires an unlock passphrase".into())
        })?;
        let salt_vec = B64
            .decode(&record.salt_b64)
            .map_err(|e| YeCryptError::InvalidKey(e.to_string()))?;
        let nonce_vec = B64
            .decode(&record.nonce_b64)
            .map_err(|e| YeCryptError::InvalidKey(e.to_string()))?;
        let mut salt = [0u8; 32];
        salt.copy_from_slice(&salt_vec);

        let wrap_key = derive_argon2id(pw, &salt, 65_536, 3, 4)?;
        let cipher = XChaCha20Poly1305::new((&*wrap_key).into());
        let nonce = XNonce::try_from(nonce_vec.as_slice())
            .map_err(|_| YeCryptError::InvalidKey("Invalid nonce".into()))?;
        let plain = cipher
            .decrypt(&nonce, raw_priv_or_ct.as_slice())
            .map_err(|_| YeCryptError::AuthenticationFailed)?;
        Zeroizing::new(plain)
    } else {
        Zeroizing::new(raw_priv_or_ct)
    };

    if priv_blob.len() != 64 {
        return Err(YeCryptError::InvalidKey("Corrupted signing key".into()));
    }

    let ml_seed = B32::try_from(&priv_blob[..32])
        .map_err(|_| YeCryptError::InvalidKey("Invalid ML-DSA-87 seed".into()))?;
    let ml_sk = MlSigningKey::<MlDsa87>::from_seed(&ml_seed);

    let mut ed_seed = Zeroizing::new([0u8; 32]);
    ed_seed.copy_from_slice(&priv_blob[32..64]);
    let ed_sk = EdSigningKey::from_bytes(&ed_seed);

    let ml_sig = ml_sk.sign(msg);
    let ed_sig = ed_sk.sign(msg);
    Ok((
        B64.encode(ml_sig.encode().as_slice()),
        B64.encode(ed_sig.to_bytes()),
    ))
}

pub fn verify_raw_message_hybrid(
    public_key_b64: &str,
    ml_dsa_sig_b64: &str,
    ed25519_sig_b64: &str,
    msg: &[u8],
) -> Result<(bool, bool)> {
    let raw_pk = B64
        .decode(public_key_b64.trim())
        .map_err(|e| YeCryptError::InvalidKey(e.to_string()))?;
    if raw_pk.len() != 4 + ML_DSA_VK_LEN + ED25519_VK_LEN || &raw_pk[..4] != SIGNING_PK_MAGIC {
        return Err(YeCryptError::InvalidKey("Invalid hybrid signing public key".into()));
    }

    let enc_ml_vk = EncodedVerifyingKey::<MlDsa87>::try_from(&raw_pk[4..4 + ML_DSA_VK_LEN])
        .map_err(|_| YeCryptError::InvalidKey("Invalid ML-DSA-87 public key".into()))?;
    let ml_vk = MlVerifyingKey::<MlDsa87>::decode(&enc_ml_vk);

    let mut ed_vk_bytes = [0u8; 32];
    ed_vk_bytes.copy_from_slice(&raw_pk[4 + ML_DSA_VK_LEN..]);
    let ed_vk = EdVerifyingKey::from_bytes(&ed_vk_bytes)
        .map_err(|_| YeCryptError::InvalidKey("Invalid Ed25519 public key".into()))?;

    let ml_sig_raw = B64
        .decode(ml_dsa_sig_b64.trim())
        .map_err(|e| YeCryptError::InvalidFormat(e.to_string()))?;
    let enc_ml_sig = EncodedSignature::<MlDsa87>::try_from(ml_sig_raw.as_slice())
        .map_err(|_| YeCryptError::InvalidFormat("Invalid ML-DSA-87 signature length".into()))?;
    let ml_sig = MlSignature::<MlDsa87>::decode(&enc_ml_sig)
        .ok_or_else(|| YeCryptError::InvalidFormat("Malformed ML-DSA-87 signature".into()))?;

    let ed_sig_raw = B64
        .decode(ed25519_sig_b64.trim())
        .map_err(|e| YeCryptError::InvalidFormat(e.to_string()))?;
    let ed_sig = EdSignature::from_slice(&ed_sig_raw)
        .map_err(|_| YeCryptError::InvalidFormat("Invalid Ed25519 signature".into()))?;

    Ok((
        ml_vk.verify(msg, &ml_sig).is_ok(),
        ed_vk.verify_strict(msg, &ed_sig).is_ok(),
    ))
}
