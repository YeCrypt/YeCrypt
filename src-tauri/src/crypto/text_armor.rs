use aes_gcm::{
    aead::{Aead as _, KeyInit as _, Payload},
    Aes256Gcm, Nonce as AesNonce,
};
use base64::{engine::general_purpose::STANDARD as B64, Engine as _};
use chacha20poly1305::{XChaCha20Poly1305, XNonce};
use rand::rngs::SysRng;
use rand_core::{Rng as _, UnwrapErr};
use serde::{Deserialize, Serialize};
use sha3::{Digest, Sha3_256};
use zeroize::Zeroizing;

use crate::crypto::kdf::{combine_keys, derive_argon2id, derive_recipient_wrap_key};
use crate::crypto::pqc::{
    compute_fingerprint, hybrid_decapsulate, hybrid_encapsulate, StoredKeyRecord,
};
use crate::crypto::types::{CipherSuite, KdfHeaderParams, KdfPreset, KeyMode, PqcRecipientSlot};
use crate::error::{Result, YeCryptError};

const TEXT_MAGIC: &[u8; 4] = b"YECM";
const TEXT_VERSION: u8 = 1;
const ARMOR_BEGIN: &str = "-----BEGIN YECRYPT MESSAGE-----";
const ARMOR_END: &str = "-----END YECRYPT MESSAGE-----";

#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct TextEncryptRequest {
    pub plaintext: String,
    pub cipher: CipherSuite,
    pub key_mode: KeyMode,
    pub kdf_preset: KdfPreset,
    pub passphrase: Option<String>,
    pub recipient_public_keys_b64: Vec<String>,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct TextDecryptRequest {
    pub armored_message: String,
    pub passphrase: Option<String>,
    pub key_id: Option<String>,
    pub key_passphrase: Option<String>,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct TextDecryptResult {
    pub plaintext: String,
    pub cipher: String,
    pub key_mode: String,
    pub recipient_count: usize,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct TextInspectReport {
    pub cipher: String,
    pub key_mode: String,
    pub requires_passphrase: bool,
    pub requires_pqc_key: bool,
    pub recipient_count: usize,
    pub recipient_fingerprints_hex: Vec<String>,
}

fn armor_encode(bytes: &[u8]) -> String {
    let b64 = B64.encode(bytes);
    let mut out = String::with_capacity(ARMOR_BEGIN.len() + b64.len() + ARMOR_END.len() + 32);
    out.push_str(ARMOR_BEGIN);
    out.push('\n');
    for chunk in b64.as_bytes().chunks(64) {
        out.push_str(std::str::from_utf8(chunk).unwrap_or(""));
        out.push('\n');
    }
    out.push_str(ARMOR_END);
    out
}

fn armor_decode(armored: &str) -> Result<Vec<u8>> {
    let start = armored
        .find(ARMOR_BEGIN)
        .ok_or_else(|| YeCryptError::InvalidFormat("Missing -----BEGIN YECRYPT MESSAGE----- header.".into()))?;
    let after_start = &armored[start + ARMOR_BEGIN.len()..];
    let end = after_start
        .find(ARMOR_END)
        .ok_or_else(|| YeCryptError::InvalidFormat("Missing -----END YECRYPT MESSAGE----- footer.".into()))?;
    let body: String = after_start[..end]
        .chars()
        .filter(|c| !c.is_whitespace())
        .collect();
    B64.decode(body.as_bytes())
        .map_err(|e| YeCryptError::InvalidFormat(format!("Invalid armored Base64: {e}")))
}

struct ParsedTextHeader {
    cipher: CipherSuite,
    key_mode: KeyMode,
    kdf: Option<KdfHeaderParams>,
    recipients: Vec<PqcRecipientSlot>,
    msg_nonce: [u8; 24],
    header_len: usize,
}

fn read_u16(data: &[u8], pos: &mut usize) -> Result<u16> {
    if *pos + 2 > data.len() {
        return Err(YeCryptError::InvalidFormat("Truncated text header".into()));
    }
    let v = u16::from_le_bytes([data[*pos], data[*pos + 1]]);
    *pos += 2;
    Ok(v)
}

fn read_u32(data: &[u8], pos: &mut usize) -> Result<u32> {
    if *pos + 4 > data.len() {
        return Err(YeCryptError::InvalidFormat("Truncated text header".into()));
    }
    let v = u32::from_le_bytes(data[*pos..*pos + 4].try_into().unwrap());
    *pos += 4;
    Ok(v)
}

fn parse_text_header(data: &[u8]) -> Result<ParsedTextHeader> {
    if data.len() < 8 || &data[..4] != TEXT_MAGIC {
        return Err(YeCryptError::InvalidFormat("Invalid YECRYPT message magic.".into()));
    }
    if data[4] != TEXT_VERSION {
        return Err(YeCryptError::InvalidFormat(format!(
            "Unsupported text message version: {}",
            data[4]
        )));
    }
    let cipher = CipherSuite::try_from(data[5])?;
    let key_mode = KeyMode::try_from(data[6])?;
    let mut pos = 7usize;

    if pos >= data.len() {
        return Err(YeCryptError::InvalidFormat("Truncated text header".into()));
    }
    let has_kdf = data[pos] != 0;
    pos += 1;
    let kdf = if has_kdf {
        if pos + 32 > data.len() {
            return Err(YeCryptError::InvalidFormat("Truncated KDF salt".into()));
        }
        let mut salt = [0u8; 32];
        salt.copy_from_slice(&data[pos..pos + 32]);
        pos += 32;
        let m_cost_kib = read_u32(data, &mut pos)?;
        let t_cost = read_u32(data, &mut pos)?;
        let p_cost = read_u32(data, &mut pos)?;
        Some(KdfHeaderParams {
            salt,
            m_cost_kib,
            t_cost,
            p_cost,
        })
    } else {
        None
    };

    let rec_count = read_u16(data, &mut pos)? as usize;
    if rec_count > 64 {
        return Err(YeCryptError::InvalidFormat("Too many recipients".into()));
    }
    let mut recipients = Vec::with_capacity(rec_count);
    for _ in 0..rec_count {
        let ct_len = read_u32(data, &mut pos)? as usize;
        if ct_len != 1568 || pos + ct_len + 32 + 32 + 24 > data.len() {
            return Err(YeCryptError::InvalidFormat("Truncated PQC slot".into()));
        }
        let ml_kem_ct = data[pos..pos + ct_len].to_vec();
        pos += ct_len;
        let mut ephemeral_x25519_pk = [0u8; 32];
        ephemeral_x25519_pk.copy_from_slice(&data[pos..pos + 32]);
        pos += 32;
        let mut recipient_fingerprint = [0u8; 32];
        recipient_fingerprint.copy_from_slice(&data[pos..pos + 32]);
        pos += 32;
        let mut wrap_nonce = [0u8; 24];
        wrap_nonce.copy_from_slice(&data[pos..pos + 24]);
        pos += 24;
        let wk_len = read_u16(data, &mut pos)? as usize;
        if pos + wk_len > data.len() {
            return Err(YeCryptError::InvalidFormat("Truncated wrapped key".into()));
        }
        let wrapped_session_key = data[pos..pos + wk_len].to_vec();
        pos += wk_len;
        recipients.push(PqcRecipientSlot {
            ml_kem_ct,
            ephemeral_x25519_pk,
            recipient_fingerprint,
            wrap_nonce,
            wrapped_session_key,
        });
    }

    if pos + 24 > data.len() {
        return Err(YeCryptError::InvalidFormat("Missing message nonce".into()));
    }
    let mut msg_nonce = [0u8; 24];
    msg_nonce.copy_from_slice(&data[pos..pos + 24]);
    pos += 24;

    Ok(ParsedTextHeader {
        cipher,
        key_mode,
        kdf,
        recipients,
        msg_nonce,
        header_len: pos,
    })
}

pub fn encrypt_text_impl(req: &TextEncryptRequest) -> Result<String> {
    if req.plaintext.is_empty() {
        return Err(YeCryptError::InvalidPath("Message cannot be empty.".into()));
    }

    let mut rng = UnwrapErr(SysRng);
    let mut msg_nonce = [0u8; 24];
    rng.fill_bytes(&mut msg_nonce);

    let (passphrase_key, kdf_header) = match req.key_mode {
        KeyMode::Passphrase | KeyMode::DualFactor => {
            let pw = req
                .passphrase
                .as_deref()
                .filter(|s| !s.is_empty())
                .ok_or_else(|| YeCryptError::InvalidKey("Passphrase is required.".into()))?;
            let (m, t, p) = req.kdf_preset.params();
            let mut salt = [0u8; 32];
            rng.fill_bytes(&mut salt);
            let k = derive_argon2id(pw, &salt, m, t, p)?;
            (
                Some(k),
                Some(KdfHeaderParams {
                    salt,
                    m_cost_kib: m,
                    t_cost: t,
                    p_cost: p,
                }),
            )
        }
        KeyMode::PqcHybrid => (None, None),
    };

    let (recipients, session_key) = match req.key_mode {
        KeyMode::PqcHybrid | KeyMode::DualFactor => {
            if req.recipient_public_keys_b64.is_empty() {
                return Err(YeCryptError::InvalidKey(
                    "Select at least one ML-KEM-1024 recipient.".into(),
                ));
            }
            let mut sk = Zeroizing::new([0u8; 32]);
            rng.fill_bytes(&mut *sk);
            let mut slots = Vec::with_capacity(req.recipient_public_keys_b64.len());
            for pk_b64 in &req.recipient_public_keys_b64 {
                let encap = hybrid_encapsulate(pk_b64)?;
                let wrap_key = derive_recipient_wrap_key(
                    &encap.ml_kem_ss,
                    &encap.x25519_ss,
                    &encap.recipient_fingerprint,
                )?;
                let mut wrap_nonce = [0u8; 24];
                rng.fill_bytes(&mut wrap_nonce);
                let wrap_cipher = XChaCha20Poly1305::new((&*wrap_key).into());
                let nonce = XNonce::from(wrap_nonce);
                let wrapped = wrap_cipher
                    .encrypt(
                        &nonce,
                        Payload {
                            msg: sk.as_slice(),
                            aad: &encap.recipient_fingerprint,
                        },
                    )
                    .map_err(|_| YeCryptError::PqcError("Failed to wrap session key".into()))?;
                slots.push(PqcRecipientSlot {
                    ml_kem_ct: encap.ml_kem_ct,
                    ephemeral_x25519_pk: encap.ephemeral_x25519_pk,
                    recipient_fingerprint: encap.recipient_fingerprint,
                    wrap_nonce,
                    wrapped_session_key: wrapped,
                });
            }
            (slots, Some(sk))
        }
        KeyMode::Passphrase => (Vec::new(), None),
    };

    let mut header = Vec::with_capacity(2048);
    header.extend_from_slice(TEXT_MAGIC);
    header.push(TEXT_VERSION);
    header.push(req.cipher as u8);
    header.push(req.key_mode as u8);
    match &kdf_header {
        Some(kdf) => {
            header.push(1);
            header.extend_from_slice(&kdf.salt);
            header.extend_from_slice(&kdf.m_cost_kib.to_le_bytes());
            header.extend_from_slice(&kdf.t_cost.to_le_bytes());
            header.extend_from_slice(&kdf.p_cost.to_le_bytes());
        }
        None => header.push(0),
    }
    header.extend_from_slice(&(recipients.len() as u16).to_le_bytes());
    for slot in &recipients {
        header.extend_from_slice(&(slot.ml_kem_ct.len() as u32).to_le_bytes());
        header.extend_from_slice(&slot.ml_kem_ct);
        header.extend_from_slice(&slot.ephemeral_x25519_pk);
        header.extend_from_slice(&slot.recipient_fingerprint);
        header.extend_from_slice(&slot.wrap_nonce);
        header.extend_from_slice(&(slot.wrapped_session_key.len() as u16).to_le_bytes());
        header.extend_from_slice(&slot.wrapped_session_key);
    }
    header.extend_from_slice(&msg_nonce);

    let header_hash_digest = Sha3_256::digest(&header);
    let mut header_hash = [0u8; 32];
    header_hash.copy_from_slice(&header_hash_digest);

    let derived = combine_keys(
        passphrase_key.as_deref(),
        session_key.as_deref(),
        None,
        &header_hash,
    )?;

    let ct = match req.cipher {
        CipherSuite::XChaCha20Poly1305 => {
            let cipher = XChaCha20Poly1305::new((&*derived.data_key).into());
            let nonce = XNonce::from(msg_nonce);
            cipher
                .encrypt(
                    &nonce,
                    Payload {
                        msg: req.plaintext.as_bytes(),
                        aad: &header_hash,
                    },
                )
                .map_err(|_| YeCryptError::AuthenticationFailed)?
        }
        CipherSuite::Aes256Gcm => {
            let cipher = Aes256Gcm::new((&*derived.data_key).into());
            let nonce = AesNonce::try_from(&msg_nonce[..12])
                .map_err(|_| YeCryptError::PqcError("Invalid AES nonce".into()))?;
            cipher
                .encrypt(
                    &nonce,
                    Payload {
                        msg: req.plaintext.as_bytes(),
                        aad: &header_hash,
                    },
                )
                .map_err(|_| YeCryptError::AuthenticationFailed)?
        }
    };

    let mut full = Vec::with_capacity(header.len() + ct.len());
    full.extend_from_slice(&header);
    full.extend_from_slice(&ct);
    Ok(armor_encode(&full))
}

pub fn inspect_text_impl(armored: &str) -> Result<TextInspectReport> {
    let raw = armor_decode(armored)?;
    let parsed = parse_text_header(&raw)?;
    Ok(TextInspectReport {
        cipher: match parsed.cipher {
            CipherSuite::XChaCha20Poly1305 => "XChaCha20-Poly1305".into(),
            CipherSuite::Aes256Gcm => "AES-256-GCM".into(),
        },
        key_mode: match parsed.key_mode {
            KeyMode::Passphrase => "Passphrase (Argon2id)".into(),
            KeyMode::PqcHybrid => "ML-KEM-1024 + X25519".into(),
            KeyMode::DualFactor => "Dual Factor (PQC + Argon2id)".into(),
        },
        requires_passphrase: matches!(parsed.key_mode, KeyMode::Passphrase | KeyMode::DualFactor),
        requires_pqc_key: matches!(parsed.key_mode, KeyMode::PqcHybrid | KeyMode::DualFactor),
        recipient_count: parsed.recipients.len(),
        recipient_fingerprints_hex: parsed
            .recipients
            .iter()
            .map(|r| hex::encode(r.recipient_fingerprint))
            .collect(),
    })
}

pub fn decrypt_text_impl(
    req: &TextDecryptRequest,
    key_record: Option<&StoredKeyRecord>,
) -> Result<TextDecryptResult> {
    let raw = armor_decode(&req.armored_message)?;
    let parsed = parse_text_header(&raw)?;
    let header_bytes = &raw[..parsed.header_len];
    let ct = &raw[parsed.header_len..];

    let header_hash_digest = Sha3_256::digest(header_bytes);
    let mut header_hash = [0u8; 32];
    header_hash.copy_from_slice(&header_hash_digest);

    let passphrase_key = match parsed.key_mode {
        KeyMode::Passphrase | KeyMode::DualFactor => {
            let kdf = parsed
                .kdf
                .as_ref()
                .ok_or_else(|| YeCryptError::InvalidFormat("Missing KDF params".into()))?;
            let pw = req
                .passphrase
                .as_deref()
                .filter(|s| !s.is_empty())
                .ok_or_else(|| YeCryptError::InvalidKey("Passphrase is required.".into()))?;
            Some(derive_argon2id(
                pw,
                &kdf.salt,
                kdf.m_cost_kib,
                kdf.t_cost,
                kdf.p_cost,
            )?)
        }
        KeyMode::PqcHybrid => None,
    };

    let session_key = match parsed.key_mode {
        KeyMode::PqcHybrid | KeyMode::DualFactor => {
            let rec = key_record.ok_or_else(|| {
                YeCryptError::InvalidKey("ML-KEM-1024 private key is required.".into())
            })?;
            let raw_pk = B64
                .decode(rec.public_key_b64.trim())
                .map_err(|e| YeCryptError::InvalidKey(e.to_string()))?;
            let rec_fp = compute_fingerprint(&raw_pk);
            let slot = parsed
                .recipients
                .iter()
                .find(|s| s.recipient_fingerprint == rec_fp)
                .ok_or_else(|| {
                    YeCryptError::InvalidKey("Selected key does not match any recipient.".into())
                })?;

            let (ml_ss, x_ss) = hybrid_decapsulate(
                rec,
                req.key_passphrase.as_deref(),
                &slot.ml_kem_ct,
                &slot.ephemeral_x25519_pk,
            )?;
            let wrap_key = derive_recipient_wrap_key(&ml_ss, &x_ss, &slot.recipient_fingerprint)?;
            let wrap_cipher = XChaCha20Poly1305::new((&*wrap_key).into());
            let nonce = XNonce::from(slot.wrap_nonce);
            let sk_bytes = wrap_cipher
                .decrypt(
                    &nonce,
                    Payload {
                        msg: slot.wrapped_session_key.as_slice(),
                        aad: &slot.recipient_fingerprint,
                    },
                )
                .map_err(|_| YeCryptError::AuthenticationFailed)?;
            if sk_bytes.len() != 32 {
                return Err(YeCryptError::InvalidKey("Invalid session key".into()));
            }
            let mut sk = Zeroizing::new([0u8; 32]);
            sk.copy_from_slice(&sk_bytes);
            Some(sk)
        }
        KeyMode::Passphrase => None,
    };

    let derived = combine_keys(
        passphrase_key.as_deref(),
        session_key.as_deref(),
        None,
        &header_hash,
    )?;

    let pt = match parsed.cipher {
        CipherSuite::XChaCha20Poly1305 => {
            let cipher = XChaCha20Poly1305::new((&*derived.data_key).into());
            let nonce = XNonce::from(parsed.msg_nonce);
            cipher
                .decrypt(
                    &nonce,
                    Payload {
                        msg: ct,
                        aad: &header_hash,
                    },
                )
                .map_err(|_| YeCryptError::AuthenticationFailed)?
        }
        CipherSuite::Aes256Gcm => {
            let cipher = Aes256Gcm::new((&*derived.data_key).into());
            let nonce = AesNonce::try_from(&parsed.msg_nonce[..12])
                .map_err(|_| YeCryptError::InvalidFormat("Invalid AES nonce".into()))?;
            cipher
                .decrypt(
                    &nonce,
                    Payload {
                        msg: ct,
                        aad: &header_hash,
                    },
                )
                .map_err(|_| YeCryptError::AuthenticationFailed)?
        }
    };

    let plaintext = String::from_utf8(pt)
        .map_err(|_| YeCryptError::InvalidFormat("Decrypted message is not valid UTF-8".into()))?;

    Ok(TextDecryptResult {
        plaintext,
        cipher: match parsed.cipher {
            CipherSuite::XChaCha20Poly1305 => "XChaCha20-Poly1305".into(),
            CipherSuite::Aes256Gcm => "AES-256-GCM".into(),
        },
        key_mode: match parsed.key_mode {
            KeyMode::Passphrase => "Passphrase (Argon2id)".into(),
            KeyMode::PqcHybrid => "ML-KEM-1024 + X25519".into(),
            KeyMode::DualFactor => "Dual Factor (PQC + Argon2id)".into(),
        },
        recipient_count: parsed.recipients.len(),
    })
}
