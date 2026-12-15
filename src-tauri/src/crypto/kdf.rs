use argon2::{Algorithm, Argon2, Params, Version};
use hkdf::SimpleHkdf;
use sha3::Sha3_512;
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

/// Combines all available secret inputs (Argon2id key, ML-KEM-1024 shared secret, X25519 shared secret)
/// through HKDF-SHA3-512 with domain separation to produce independent data and metadata AEAD keys.
pub fn combine_keys(
    passphrase_key: Option<&[u8; 32]>,
    ml_kem_ss: Option<&[u8; 32]>,
    x25519_ss: Option<&[u8; 32]>,
    context: &[u8],
) -> Result<DerivedKeys> {
    let mut ikm = Zeroizing::new(Vec::with_capacity(96));
    if let Some(pk) = passphrase_key {
        ikm.extend_from_slice(pk);
    }
    if let Some(pq) = ml_kem_ss {
        ikm.extend_from_slice(pq);
    }
    if let Some(ec) = x25519_ss {
        ikm.extend_from_slice(ec);
    }

    if ikm.is_empty() {
        return Err(YeCryptError::KdfError(
            "No secret key material provided for derivation".into(),
        ));
    }

    let hk = SimpleHkdf::<Sha3_512>::new(Some(b"YeCrypt-v1-HKDF-SHA3-512"), &ikm);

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
