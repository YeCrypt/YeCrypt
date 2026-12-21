//! 100% Offline JWT Studio (Inspector, Verifier & Generator).
//!
//! Supports `HS256` (HMAC-SHA256), `EdDSA` (Ed25519), and `ES256` (P-256 ECDSA)
//! completely offline so developers never have to paste real tokens into
//! external websites.

use std::time::{SystemTime, UNIX_EPOCH};

use base64::engine::general_purpose::{STANDARD as B64, URL_SAFE_NO_PAD as B64U};
use base64::Engine;
use ed25519_dalek::{Signature as EdSig, Signer as _, SigningKey as EdSigning, Verifier as _, VerifyingKey as EdVerifying};
use p256::ecdsa::{
    signature::{Signer as _, Verifier as _},
    Signature as P256Sig, SigningKey as P256Signing, VerifyingKey as P256Verifying,
};
use rand::rngs::SysRng;
use rand_core::{Rng as _, UnwrapErr};
use serde::Serialize;
use serde_json::Value;
use sha2::{Digest, Sha256};

use crate::error::{Result, YeCryptError};
use crate::file_vault::extract_ed25519_seed_from_openssh;

fn now_unix() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0)
}

fn hmac_sha256(key: &[u8], msg: &[u8]) -> [u8; 32] {
    let mut k_block = [0u8; 64];
    if key.len() > 64 {
        let digest = Sha256::digest(key);
        k_block[..32].copy_from_slice(&digest);
    } else {
        k_block[..key.len()].copy_from_slice(key);
    }
    let mut ipad = [0x36u8; 64];
    let mut opad = [0x5cu8; 64];
    for i in 0..64 {
        ipad[i] ^= k_block[i];
        opad[i] ^= k_block[i];
    }
    let mut inner = Sha256::new();
    inner.update(ipad);
    inner.update(msg);
    let inner_hash = inner.finalize();

    let mut outer = Sha256::new();
    outer.update(opad);
    outer.update(inner_hash);
    outer.finalize().into()
}

fn ct_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for (&x, &y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    diff == 0
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct JwtInspectResult {
    pub algorithm: String,
    pub typ: Option<String>,
    pub kid: Option<String>,
    pub header_json: String,
    pub payload_json: String,
    pub signature_b64: String,
    pub issuer: Option<String>,
    pub subject: Option<String>,
    pub audience: Option<String>,
    pub issued_at: Option<i64>,
    pub not_before: Option<i64>,
    pub expires_at: Option<i64>,
    pub expired: bool,
    pub not_yet_valid: bool,
    pub expires_in_seconds: Option<i64>,
    pub signature_valid: Option<bool>,
    pub verification_detail: Option<String>,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct JwtSignResult {
    pub token: String,
    pub algorithm: String,
    pub header_json: String,
    pub payload_json: String,
    pub public_key_hint: Option<String>,
}

fn decode_key_bytes(raw: &str, expected_len: usize) -> Option<Vec<u8>> {
    let trimmed = raw.trim();
    if let Ok(b) = hex::decode(trimmed) {
        if b.len() == expected_len {
            return Some(b);
        }
    }
    if let Ok(b) = B64.decode(trimmed) {
        if b.len() == expected_len {
            return Some(b);
        }
    }
    if let Ok(b) = B64U.decode(trimmed) {
        if b.len() == expected_len {
            return Some(b);
        }
    }
    None
}

fn parse_ed25519_public(raw: &str) -> Result<EdVerifying> {
    let t = raw.trim();
    if t.contains("-----BEGIN OPENSSH PRIVATE KEY-----") {
        let (_, seed, _) = extract_ed25519_seed_from_openssh(t)?;
        let sk = EdSigning::from_bytes(&seed);
        return Ok(sk.verifying_key());
    }
    if t.starts_with("ssh-ed25519 ") {
        let b64_part = t.split_whitespace().nth(1).ok_or_else(|| {
            YeCryptError::InvalidFormat("Invalid ssh-ed25519 public key".into())
        })?;
        let blob = B64
            .decode(b64_part)
            .map_err(|e| YeCryptError::InvalidFormat(e.to_string()))?;
        if blob.len() < 4 + 11 + 4 + 32 {
            return Err(YeCryptError::InvalidFormat("Invalid ssh-ed25519 key blob".into()));
        }
        let pk_slice = &blob[blob.len() - 32..];
        let pk: [u8; 32] = pk_slice
            .try_into()
            .map_err(|_| YeCryptError::InvalidFormat("Invalid Ed25519 key length".into()))?;
        return EdVerifying::from_bytes(&pk)
            .map_err(|e| YeCryptError::InvalidKey(format!("Invalid Ed25519 key: {e}")));
    }
    let bytes = decode_key_bytes(t, 32).ok_or_else(|| {
        YeCryptError::InvalidKey("Provide a 32-byte Ed25519 public key (hex/base64) or `ssh-ed25519 ...`".into())
    })?;
    let pk: [u8; 32] = bytes.try_into().unwrap();
    EdVerifying::from_bytes(&pk)
        .map_err(|e| YeCryptError::InvalidKey(format!("Invalid Ed25519 key: {e}")))
}

fn parse_p256_public(raw: &str) -> Result<P256Verifying> {
    let t = raw.trim();
    for len in [33usize, 65usize] {
        if let Some(bytes) = decode_key_bytes(t, len) {
            return P256Verifying::from_sec1_bytes(&bytes)
                .map_err(|e| YeCryptError::InvalidKey(format!("Invalid ES256 public key: {e}")));
        }
    }
    if let Some(seed) = decode_key_bytes(t, 32) {
        let sk = P256Signing::from_slice(&seed)
            .map_err(|e| YeCryptError::InvalidKey(format!("Invalid ES256 key: {e}")))?;
        return Ok(*sk.verifying_key());
    }
    Err(YeCryptError::InvalidKey(
        "Provide a P-256 SEC1 public key (33 or 65 bytes in hex/base64)".into(),
    ))
}

pub fn inspect_jwt_offline(token: &str, verify_key: Option<&str>) -> Result<JwtInspectResult> {
    let parts: Vec<&str> = token.trim().split('.').collect();
    if parts.len() != 3 {
        return Err(YeCryptError::InvalidFormat(
            "JWT must have 3 dot-separated parts (header.payload.signature)".into(),
        ));
    }
    let header_bytes = B64U
        .decode(parts[0])
        .map_err(|e| YeCryptError::InvalidFormat(format!("Invalid header base64url: {e}")))?;
    let payload_bytes = B64U
        .decode(parts[1])
        .map_err(|e| YeCryptError::InvalidFormat(format!("Invalid payload base64url: {e}")))?;

    let header_val: Value = serde_json::from_slice(&header_bytes)
        .map_err(|e| YeCryptError::InvalidFormat(format!("Invalid header JSON: {e}")))?;
    let payload_val: Value = serde_json::from_slice(&payload_bytes)
        .map_err(|e| YeCryptError::InvalidFormat(format!("Invalid payload JSON: {e}")))?;

    let algorithm = header_val
        .get("alg")
        .and_then(|v| v.as_str())
        .unwrap_or("none")
        .to_string();
    let typ = header_val.get("typ").and_then(|v| v.as_str()).map(str::to_string);
    let kid = header_val.get("kid").and_then(|v| v.as_str()).map(str::to_string);

    let issuer = payload_val.get("iss").and_then(|v| v.as_str()).map(str::to_string);
    let subject = payload_val.get("sub").and_then(|v| v.as_str()).map(str::to_string);
    let audience = payload_val.get("aud").map(|v| match v {
        Value::String(s) => s.clone(),
        other => other.to_string(),
    });
    let issued_at = payload_val.get("iat").and_then(|v| v.as_i64());
    let not_before = payload_val.get("nbf").and_then(|v| v.as_i64());
    let expires_at = payload_val.get("exp").and_then(|v| v.as_i64());

    let now = now_unix();
    let expired = expires_at.is_some_and(|exp| now >= exp);
    let not_yet_valid = not_before.is_some_and(|nbf| now < nbf);
    let expires_in_seconds = expires_at.map(|exp| exp - now);

    let mut signature_valid = None;
    let mut verification_detail = None;

    if let Some(key_str) = verify_key.map(str::trim).filter(|s| !s.is_empty()) {
        let signing_input = format!("{}.{}", parts[0], parts[1]);
        let sig_bytes = B64U
            .decode(parts[2])
            .map_err(|e| YeCryptError::InvalidFormat(format!("Invalid signature base64url: {e}")))?;

        match algorithm.as_str() {
            "HS256" => {
                let expected = hmac_sha256(key_str.as_bytes(), signing_input.as_bytes());
                let ok = ct_eq(&expected, &sig_bytes);
                signature_valid = Some(ok);
                verification_detail = Some(if ok {
                    "HS256 HMAC-SHA256 signature verified.".into()
                } else {
                    "HS256 signature mismatch.".into()
                });
            }
            "EdDSA" => {
                let vk = parse_ed25519_public(key_str)?;
                let ok = EdSig::from_slice(&sig_bytes)
                    .ok()
                    .is_some_and(|sig| vk.verify(signing_input.as_bytes(), &sig).is_ok());
                signature_valid = Some(ok);
                verification_detail = Some(if ok {
                    "EdDSA (Ed25519) signature verified.".into()
                } else {
                    "EdDSA signature mismatch.".into()
                });
            }
            "ES256" => {
                let vk = parse_p256_public(key_str)?;
                let ok = P256Sig::from_slice(&sig_bytes)
                    .ok()
                    .is_some_and(|sig| vk.verify(signing_input.as_bytes(), &sig).is_ok());
                signature_valid = Some(ok);
                verification_detail = Some(if ok {
                    "ES256 (P-256 ECDSA) signature verified.".into()
                } else {
                    "ES256 signature mismatch.".into()
                });
            }
            other => {
                signature_valid = Some(false);
                verification_detail = Some(format!(
                    "Unsupported JWT algorithm '{other}' (supported: HS256, EdDSA, ES256)."
                ));
            }
        }
    }

    Ok(JwtInspectResult {
        algorithm,
        typ,
        kid,
        header_json: serde_json::to_string_pretty(&header_val).unwrap_or_default(),
        payload_json: serde_json::to_string_pretty(&payload_val).unwrap_or_default(),
        signature_b64: parts[2].to_string(),
        issuer,
        subject,
        audience,
        issued_at,
        not_before,
        expires_at,
        expired,
        not_yet_valid,
        expires_in_seconds,
        signature_valid,
        verification_detail,
    })
}

pub fn sign_jwt_offline(
    algorithm: &str,
    payload_json: &str,
    signing_key: &str,
    expires_in_seconds: Option<u64>,
) -> Result<JwtSignResult> {
    let alg = match algorithm.trim() {
        "HS256" | "EdDSA" | "ES256" => algorithm.trim().to_string(),
        other => {
            return Err(YeCryptError::InvalidFormat(format!(
                "Unsupported algorithm '{other}'. Choose HS256, EdDSA, or ES256."
            )))
        }
    };

    let mut payload_val: Value = serde_json::from_str(payload_json)
        .map_err(|e| YeCryptError::InvalidFormat(format!("Payload must be valid JSON: {e}")))?;
    let obj = payload_val.as_object_mut().ok_or_else(|| {
        YeCryptError::InvalidFormat("JWT payload must be a JSON object".into())
    })?;

    let now = now_unix();
    if !obj.contains_key("iat") {
        obj.insert("iat".into(), Value::from(now));
    }
    if let Some(secs) = expires_in_seconds.filter(|s| *s > 0) {
        obj.insert("exp".into(), Value::from(now + secs as i64));
    }

    let header_val = serde_json::json!({
        "alg": alg,
        "typ": "JWT"
    });

    let header_b64 = B64U.encode(serde_json::to_vec(&header_val).unwrap());
    let payload_b64 = B64U.encode(serde_json::to_vec(&payload_val).unwrap());
    let signing_input = format!("{header_b64}.{payload_b64}");

    let trimmed_key = signing_key.trim();
    let mut public_key_hint = None;

    let sig_bytes: Vec<u8> = match alg.as_str() {
        "HS256" => {
            if trimmed_key.is_empty() {
                return Err(YeCryptError::InvalidKey("Enter an HMAC secret for HS256".into()));
            }
            hmac_sha256(trimmed_key.as_bytes(), signing_input.as_bytes()).to_vec()
        }
        "EdDSA" => {
            let sk = if trimmed_key.eq_ignore_ascii_case("auto") || trimmed_key.is_empty() {
                let mut rng = UnwrapErr(SysRng);
                let mut seed = [0u8; 32];
                rng.fill_bytes(&mut seed);
                EdSigning::from_bytes(&seed)
            } else if trimmed_key.contains("-----BEGIN OPENSSH PRIVATE KEY-----") {
                let (_, seed, _) = extract_ed25519_seed_from_openssh(trimmed_key)?;
                EdSigning::from_bytes(&seed)
            } else if let Some(seed) = decode_key_bytes(trimmed_key, 32) {
                let arr: [u8; 32] = seed.try_into().unwrap();
                EdSigning::from_bytes(&arr)
            } else {
                return Err(YeCryptError::InvalidKey(
                    "For EdDSA, provide an OpenSSH private key, 32-byte hex/base64 seed, or leave blank to auto-generate".into(),
                ));
            };
            public_key_hint = Some(hex::encode(sk.verifying_key().to_bytes()));
            sk.sign(signing_input.as_bytes()).to_bytes().to_vec()
        }
        "ES256" => {
            let sk = if trimmed_key.eq_ignore_ascii_case("auto") || trimmed_key.is_empty() {
                let mut rng = UnwrapErr(SysRng);
                let mut seed = [0u8; 32];
                rng.fill_bytes(&mut seed);
                P256Signing::from_slice(&seed)
                    .map_err(|e| YeCryptError::InvalidKey(format!("Could not generate P-256 key: {e}")))?
            } else if let Some(seed) = decode_key_bytes(trimmed_key, 32) {
                P256Signing::from_slice(&seed)
                    .map_err(|e| YeCryptError::InvalidKey(format!("Invalid P-256 private key: {e}")))?
            } else {
                return Err(YeCryptError::InvalidKey(
                    "For ES256, provide a 32-byte P-256 scalar (hex/base64) or leave blank to auto-generate".into(),
                ));
            };
            let vk_bytes = sk.verifying_key().to_encoded_point(false);
            public_key_hint = Some(hex::encode(vk_bytes.as_bytes()));
            let sig: P256Sig = sk.sign(signing_input.as_bytes());
            sig.to_bytes().to_vec()
        }
        _ => unreachable!(),
    };

    let sig_b64 = B64U.encode(&sig_bytes);
    Ok(JwtSignResult {
        token: format!("{signing_input}.{sig_b64}"),
        algorithm: alg,
        header_json: serde_json::to_string_pretty(&header_val).unwrap_or_default(),
        payload_json: serde_json::to_string_pretty(&payload_val).unwrap_or_default(),
        public_key_hint,
    })
}

#[tauri::command]
pub fn inspect_jwt(token: String, verify_key: Option<String>) -> Result<JwtInspectResult> {
    inspect_jwt_offline(&token, verify_key.as_deref())
}

#[tauri::command]
pub fn sign_jwt(
    algorithm: String,
    payload_json: String,
    signing_key: String,
    expires_in_seconds: Option<u64>,
) -> Result<JwtSignResult> {
    sign_jwt_offline(&algorithm, &payload_json, &signing_key, expires_in_seconds)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn signs_and_verifies_hs256_eddsa_es256() {
        let payload = r#"{"sub":"dev-user","role":"admin"}"#;

        let hs = sign_jwt_offline("HS256", payload, "super-secret-hmac", Some(3600)).unwrap();
        let hs_chk = inspect_jwt_offline(&hs.token, Some("super-secret-hmac")).unwrap();
        assert_eq!(hs_chk.signature_valid, Some(true));
        assert!(!hs_chk.expired);

        let ed = sign_jwt_offline("EdDSA", payload, "", Some(600)).unwrap();
        let ed_chk = inspect_jwt_offline(&ed.token, ed.public_key_hint.as_deref()).unwrap();
        assert_eq!(ed_chk.signature_valid, Some(true));

        let es = sign_jwt_offline("ES256", payload, "", Some(600)).unwrap();
        let es_chk = inspect_jwt_offline(&es.token, es.public_key_hint.as_deref()).unwrap();
        assert_eq!(es_chk.signature_valid, Some(true));
    }
}
