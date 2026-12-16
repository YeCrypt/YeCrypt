use std::fs::File;
use std::io::{BufReader, Read};
use std::path::Path;

use argon2::{Algorithm, Argon2, Params, Version};
use hkdf::SimpleHkdf;
use sha3::{Digest, Sha3_256, Sha3_512};
use zeroize::{Zeroize, Zeroizing};

use crate::error::{Result, YeCryptError};

pub struct DerivedKeys {
    pub data_key: Zeroizing<[u8; 32]>,
    pub meta_key: Zeroizing<[u8; 32]>,
}

/// Derives a 32-byte key from a passphrase using Argon2id with the specified parameters.
pub fn derive_argon2id(
    passphrase: &str,
    salt: &[u8; 32],
    m_cost_kib: u32,
    t_cost: u32,
    p_cost: u32,
) -> Result<Zeroizing<[u8; 32]>> {
    let params = Params::new(m_cost_kib, t_cost, p_cost, Some(32))
        .map_err(|e| YeCryptError::KdfError(e.to_string()))?;
    let argon2 = Argon2::new(Algorithm::Argon2id, Version::V0x13, params);

    let mut out = Zeroizing::new([0u8; 32]);
    argon2
        .hash_password_into(passphrase.as_bytes(), salt, &mut *out)
        .map_err(|e| YeCryptError::KdfError(e.to_string()))?;
    Ok(out)
}

/// Streams any arbitrary file (keyfile / photo / USB token) and returns its 32-byte SHA3-256 digest.
pub fn hash_keyfile(path: &str) -> Result<Zeroizing<[u8; 32]>> {
    let p = Path::new(path);
    if !p.is_file() {
        return Err(YeCryptError::InvalidPath(format!("Keyfile not found: {path}")));
    }
    let mut reader = BufReader::new(File::open(p)?);
    let mut hasher = Sha3_256::new();
    let mut buf = [0u8; 64 * 1024];
    loop {
        let n = reader.read(&mut buf)?;
        if n == 0 {
            break;
        }
        hasher.update(&buf[..n]);
    }
    let digest = hasher.finalize();
    let mut out = Zeroizing::new([0u8; 32]);
    out.copy_from_slice(&digest);
    Ok(out)
}

/// Derives a 32-byte per-recipient wrap key from ML-KEM-1024 + X25519 shared secrets.
pub fn derive_recipient_wrap_key(
    ml_kem_ss: &[u8; 32],
    x25519_ss: &[u8; 32],
    recipient_fingerprint: &[u8; 32],
) -> Result<Zeroizing<[u8; 32]>> {
    let mut ikm = Zeroizing::new(Vec::with_capacity(64));
    ikm.extend_from_slice(ml_kem_ss);
    ikm.extend_from_slice(x25519_ss);

    let hk = SimpleHkdf::<Sha3_512>::new(Some(b"YeCrypt-v2-Recipient-Wrap"), &ikm);
    let mut wrap_key = Zeroizing::new([0u8; 32]);
    hk.expand(recipient_fingerprint, &mut *wrap_key)
        .map_err(|e| YeCryptError::KdfError(format!("HKDF wrap expand failed: {e}")))?;
    Ok(wrap_key)
}

/// Combines all secret factors (session key, Argon2id passphrase key, and optional keyfile digest)
/// through HKDF-SHA3-512 with domain separation to produce independent data and metadata AEAD keys.
pub fn combine_keys(
    passphrase_key: Option<&[u8; 32]>,
    session_key: Option<&[u8; 32]>,
    keyfile_digest: Option<&[u8; 32]>,
    context: &[u8],
) -> Result<DerivedKeys> {
    let mut ikm = Zeroizing::new(Vec::with_capacity(96));
    if let Some(sk) = session_key {
        ikm.extend_from_slice(sk);
    }
    if let Some(pk) = passphrase_key {
        ikm.extend_from_slice(pk);
    }
    if let Some(kf) = keyfile_digest {
        ikm.extend_from_slice(kf);
    }

    if ikm.is_empty() {
        return Err(YeCryptError::KdfError(
            "No secret key material provided for derivation".into(),
        ));
    }

    let hk = SimpleHkdf::<Sha3_512>::new(Some(b"YeCrypt-v2-HKDF-SHA3-512"), &ikm);

    let mut okm = Zeroizing::new([0u8; 64]);
    hk.expand(context, &mut *okm)
        .map_err(|e| YeCryptError::KdfError(format!("HKDF expand failed: {e}")))?;

    let mut data_key = Zeroizing::new([0u8; 32]);
    let mut meta_key = Zeroizing::new([0u8; 32]);
    data_key.copy_from_slice(&okm[..32]);
    meta_key.copy_from_slice(&okm[32..64]);

    okm.zeroize();
    Ok(DerivedKeys { data_key, meta_key })
}
