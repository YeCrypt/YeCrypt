use base64::{engine::general_purpose::STANDARD as B64, Engine as _};
use chacha20poly1305::{
    aead::{Aead, KeyInit},
    XChaCha20Poly1305, XNonce,
};
use ml_kem::{
    kem::{Decapsulate, Encapsulate, Key, KeyExport},
    Ciphertext, DecapsulationKey, EncapsulationKey, MlKem1024, Seed,
};
use rand::rngs::SysRng;
use rand_core::{Rng as _, UnwrapErr};
use serde::{Deserialize, Serialize};
use sha3::{Digest, Sha3_256};
use x25519_dalek::{PublicKey as X25519PublicKey, StaticSecret as X25519StaticSecret};
use zeroize::Zeroizing;

use crate::crypto::kdf::derive_argon2id;
use crate::crypto::types::KeyPairSummary;
use crate::error::{Result, YeCryptError};

const PUBLIC_KEY_MAGIC: &[u8; 4] = b"YEPK";
const ML_KEM_EK_LEN: usize = 1568;
const ML_KEM_SEED_LEN: usize = 64;
const ML_KEM_CT_LEN: usize = 1568;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct StoredKeyRecord {
    pub id: String,
    pub label: String,
    pub created_at: String,
    pub fingerprint_hex: String,
    pub public_key_b64: String,
    pub has_passphrase: bool,
    pub salt_b64: String,
    pub nonce_b64: String,
    /// Encrypted (or plaintext if no passphrase, still tagged) `ml_kem_seed (64) || x25519_sk (32)`
    pub encrypted_private_b64: String,
}

impl StoredKeyRecord {
    pub fn to_summary(&self) -> KeyPairSummary {
        KeyPairSummary {
            id: self.id.clone(),
            label: self.label.clone(),
            algorithm: "ML-KEM-1024 (FIPS 203) + X25519 Hybrid".to_string(),
            fingerprint_hex: self.fingerprint_hex.clone(),
            public_key_b64: self.public_key_b64.clone(),
            created_at: self.created_at.clone(),
            has_passphrase: self.has_passphrase,
        }
    }
}

pub struct HybridEncapsulation {
    pub ml_kem_ct: Vec<u8>,
    pub ephemeral_x25519_pk: [u8; 32],
    pub recipient_fingerprint: [u8; 32],
    pub ml_kem_ss: Zeroizing<[u8; 32]>,
    pub x25519_ss: Zeroizing<[u8; 32]>,
}

/// Computes SHA3-256 fingerprint of the encoded hybrid public key.
pub fn compute_fingerprint(public_key_bytes: &[u8]) -> [u8; 32] {
    let mut hasher = Sha3_256::new();
    hasher.update(public_key_bytes);
    let result = hasher.finalize();
    let mut fp = [0u8; 32];
    fp.copy_from_slice(&result);
    fp
}

/// Encodes ML-KEM-1024 + X25519 public key into a portable base64 string.
pub fn encode_public_key(ml_kem_ek: &[u8], x25519_pk: &[u8; 32]) -> String {
    let mut buf = Vec::with_capacity(4 + ML_KEM_EK_LEN + 32);
    buf.extend_from_slice(PUBLIC_KEY_MAGIC);
    buf.extend_from_slice(ml_kem_ek);
    buf.extend_from_slice(x25519_pk);
    B64.encode(buf)
}

/// Decodes a base64 hybrid public key into (ml_kem_ek_bytes, x25519_pk, fingerprint).
pub fn decode_public_key(b64: &str) -> Result<(Vec<u8>, [u8; 32], [u8; 32])> {
    let raw = B64
        .decode(b64.trim())
        .map_err(|e| YeCryptError::InvalidKey(format!("Invalid Base64: {e}")))?;

    if raw.len() != 4 + ML_KEM_EK_LEN + 32 || &raw[..4] != PUBLIC_KEY_MAGIC {
        return Err(YeCryptError::InvalidKey(
            "Invalid ML-KEM-1024 + X25519 hybrid public key format".into(),
        ));
    }

    let ml_kem_ek = raw[4..4 + ML_KEM_EK_LEN].to_vec();
    let mut x25519_pk = [0u8; 32];
    x25519_pk.copy_from_slice(&raw[4 + ML_KEM_EK_LEN..]);
    let fp = compute_fingerprint(&raw);
    Ok((ml_kem_ek, x25519_pk, fp))
}

/// Generates a new ML-KEM-1024 + X25519 hybrid keypair and wraps the private key.
pub fn generate_hybrid_keypair(label: &str, passphrase: Option<&str>) -> Result<StoredKeyRecord> {
    let mut rng = UnwrapErr(SysRng);

    let mut seed_bytes = Zeroizing::new([0u8; ML_KEM_SEED_LEN]);
    rng.fill_bytes(&mut *seed_bytes);
    let seed = Seed::try_from(seed_bytes.as_slice())
        .map_err(|_| YeCryptError::PqcError("Invalid ML-KEM-1024 seed length".into()))?;
    let dk = DecapsulationKey::<MlKem1024>::from_seed(seed);
    let ek = dk.encapsulation_key();

    let x25519_sk = X25519StaticSecret::random_from_rng(&mut rng);
    let x25519_pk = X25519PublicKey::from(&x25519_sk);

    let ek_bytes = ek.to_bytes();
    let public_key_b64 = encode_public_key(ek_bytes.as_slice(), x25519_pk.as_bytes());
    let raw_pk = B64
        .decode(&public_key_b64)
        .map_err(|e| YeCryptError::InvalidKey(e.to_string()))?;
    let fp = compute_fingerprint(&raw_pk);
    let fingerprint_hex = hex::encode(fp);

    let mut priv_blob = Zeroizing::new(Vec::with_capacity(ML_KEM_SEED_LEN + 32));
    priv_blob.extend_from_slice(seed_bytes.as_slice());
    priv_blob.extend_from_slice(&x25519_sk.to_bytes());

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
                .map_err(|_| YeCryptError::PqcError("Failed to wrap private key".into()))?;
            (true, B64.encode(ct))
        }
        _ => (false, B64.encode(priv_blob.as_slice())),
    };

    let mut id_bytes = [0u8; 8];
    rng.fill_bytes(&mut id_bytes);

    Ok(StoredKeyRecord {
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

/// Encapsulates fresh shared secrets against a recipient's hybrid public key.
pub fn hybrid_encapsulate(recipient_public_key_b64: &str) -> Result<HybridEncapsulation> {
    let (ek_bytes, recipient_x25519_bytes, recipient_fingerprint) =
        decode_public_key(recipient_public_key_b64)?;

    let encoded_ek = Key::<EncapsulationKey<MlKem1024>>::try_from(ek_bytes.as_slice())
        .map_err(|_| YeCryptError::InvalidKey("Invalid ML-KEM-1024 key length".into()))?;
    let ek = EncapsulationKey::<MlKem1024>::new(&encoded_ek)
        .map_err(|_| YeCryptError::InvalidKey("Invalid ML-KEM-1024 encapsulation key".into()))?;

    let mut rng = UnwrapErr(SysRng);
    let (ct, ml_kem_shared) = ek.encapsulate_with_rng(&mut rng);

    let eph_sk = X25519StaticSecret::random_from_rng(&mut rng);
    let eph_pk = X25519PublicKey::from(&eph_sk);
    let recipient_x25519_pk = X25519PublicKey::from(recipient_x25519_bytes);
    let x25519_shared = eph_sk.diffie_hellman(&recipient_x25519_pk);

    let mut ml_kem_ss = Zeroizing::new([0u8; 32]);
    ml_kem_ss.copy_from_slice(ml_kem_shared.as_slice());

    let mut x25519_ss = Zeroizing::new([0u8; 32]);
    x25519_ss.copy_from_slice(x25519_shared.as_bytes());

    Ok(HybridEncapsulation {
        ml_kem_ct: ct.as_slice().to_vec(),
        ephemeral_x25519_pk: *eph_pk.as_bytes(),
        recipient_fingerprint,
        ml_kem_ss,
        x25519_ss,
    })
}

/// Decapsulates shared secrets using a stored hybrid keypair record.
/// A copy of `record` whose private key is already unwrapped (`has_passphrase == false`), so
/// opening many entries pays the key's Argon2 once instead of once per entry. The caller must
/// zeroize `encrypted_private_b64` when it is done.
pub fn unwrapped_copy(record: &StoredKeyRecord, key_passphrase: Option<&str>) -> Result<StoredKeyRecord> {
    if !record.has_passphrase {
        return Ok(record.clone());
    }
    let pw = key_passphrase
        .ok_or_else(|| YeCryptError::InvalidKey("This private key requires an unlock passphrase".into()))?;
    let raw = B64
        .decode(&record.encrypted_private_b64)
        .map_err(|e| YeCryptError::InvalidKey(e.to_string()))?;
    let salt_vec = B64.decode(&record.salt_b64).map_err(|e| YeCryptError::InvalidKey(e.to_string()))?;
    let nonce_vec = B64.decode(&record.nonce_b64).map_err(|e| YeCryptError::InvalidKey(e.to_string()))?;
    let salt: [u8; 32] = salt_vec
        .as_slice()
        .try_into()
        .map_err(|_| YeCryptError::InvalidKey("Corrupted key salt".into()))?;
    let wrap_key = derive_argon2id(pw, &salt, 65_536, 3, 4)?;
    let cipher = XChaCha20Poly1305::new((&*wrap_key).into());
    let nonce = XNonce::try_from(nonce_vec.as_slice())
        .map_err(|_| YeCryptError::InvalidKey("Invalid nonce".into()))?;
    let plain = Zeroizing::new(
        cipher.decrypt(&nonce, raw.as_slice()).map_err(|_| YeCryptError::AuthenticationFailed)?,
    );
    let mut out = record.clone();
    out.has_passphrase = false;
    out.encrypted_private_b64 = B64.encode(plain.as_slice());
    Ok(out)
}

pub fn hybrid_decapsulate(
    record: &StoredKeyRecord,
    key_passphrase: Option<&str>,
    ml_kem_ct_bytes: &[u8],
    ephemeral_x25519_pk_bytes: &[u8; 32],
) -> Result<(Zeroizing<[u8; 32]>, Zeroizing<[u8; 32]>)> {
    if ml_kem_ct_bytes.len() != ML_KEM_CT_LEN {
        return Err(YeCryptError::PqcError(
            "Invalid ML-KEM-1024 ciphertext length".into(),
        ));
    }

    let raw_priv_or_ct = B64
        .decode(&record.encrypted_private_b64)
        .map_err(|e| YeCryptError::InvalidKey(e.to_string()))?;

    let priv_blob = if record.has_passphrase {
        let pw = key_passphrase.ok_or_else(|| {
            YeCryptError::InvalidKey("This private key requires an unlock passphrase".into())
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

    if priv_blob.len() != ML_KEM_SEED_LEN + 32 {
        return Err(YeCryptError::InvalidKey(
            "Corrupted private key or incompatible length".into(),
        ));
    }

    let seed = Seed::try_from(&priv_blob[..ML_KEM_SEED_LEN])
        .map_err(|_| YeCryptError::InvalidKey("Failed to decode ML-KEM-1024 seed".into()))?;
    let dk = DecapsulationKey::<MlKem1024>::from_seed(seed);

    let ct = Ciphertext::<MlKem1024>::try_from(ml_kem_ct_bytes)
        .map_err(|_| YeCryptError::PqcError("Invalid ML-KEM-1024 ciphertext".into()))?;
    let ml_kem_shared = dk.decapsulate(&ct);

    let mut x25519_sk_bytes = Zeroizing::new([0u8; 32]);
    x25519_sk_bytes.copy_from_slice(&priv_blob[ML_KEM_SEED_LEN..]);
    let x25519_sk = X25519StaticSecret::from(*x25519_sk_bytes);
    let eph_pk = X25519PublicKey::from(*ephemeral_x25519_pk_bytes);
    let x25519_shared = x25519_sk.diffie_hellman(&eph_pk);

    let mut ml_kem_ss = Zeroizing::new([0u8; 32]);
    ml_kem_ss.copy_from_slice(ml_kem_shared.as_slice());

    let mut x25519_ss = Zeroizing::new([0u8; 32]);
    x25519_ss.copy_from_slice(x25519_shared.as_bytes());

    Ok((ml_kem_ss, x25519_ss))
}
