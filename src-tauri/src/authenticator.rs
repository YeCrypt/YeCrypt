use std::fs;
use std::path::PathBuf;
use std::sync::Mutex;
use std::time::{SystemTime, UNIX_EPOCH};

use base64::{engine::general_purpose::STANDARD as B64, Engine as _};
use chacha20poly1305::{
    aead::{Aead, KeyInit, Payload},
    XChaCha20Poly1305, XNonce,
};
use rand::rngs::SysRng;
use rand_core::{Rng as _, UnwrapErr};
use serde::{Deserialize, Serialize};
use sha1::Sha1;
use sha2::{Digest, Sha256, Sha512};
use zeroize::Zeroizing;

use crate::error::{Result, YeCryptError};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum OtpType {
    Totp,
    Hotp,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "UPPERCASE")]
pub enum OtpAlgorithm {
    Sha1,
    Sha256,
    Sha512,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct OtpEntry {
    pub id: String,
    pub issuer: String,
    pub account: String,
    pub category: String,
    pub otp_type: OtpType,
    pub algorithm: OtpAlgorithm,
    pub digits: u8,
    pub period: u64,
    pub counter: u64,
    pub secret_b32: String,
    pub created_at: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct SealedOtpRecord {
    id: String,
    issuer: String,
    account: String,
    category: String,
    otp_type: OtpType,
    algorithm: OtpAlgorithm,
    digits: u8,
    period: u64,
    counter: u64,
    nonce_b64: String,
    ciphertext_b64: String,
    created_at: String,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct OtpCodeView {
    pub id: String,
    pub issuer: String,
    pub account: String,
    pub category: String,
    pub otp_type: OtpType,
    pub algorithm: OtpAlgorithm,
    pub digits: u8,
    pub period: u64,
    pub counter: u64,
    pub code: String,
    pub remaining_seconds: u64,
    pub otpauth_uri: String,
    pub created_at: String,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct AddOtpRequest {
    pub issuer: String,
    pub account: String,
    pub category: String,
    pub secret_b32: String,
    pub otp_type: Option<OtpType>,
    pub algorithm: Option<OtpAlgorithm>,
    pub digits: Option<u8>,
    pub period: Option<u64>,
    pub counter: Option<u64>,
}

pub struct AuthenticatorVault {
    vault_path: PathBuf,
    key_path: PathBuf,
    wrapping_key: Zeroizing<[u8; 32]>,
    records: Mutex<Vec<SealedOtpRecord>>,
}

impl AuthenticatorVault {
    pub fn load_or_init(vault_path: PathBuf) -> Result<Self> {
        if let Some(parent) = vault_path.parent() {
            fs::create_dir_all(parent)?;
        }
        let key_path = vault_path.with_extension("key");
        let wrapping_key = load_or_create_wrapping_key(&key_path)?;

        let records = if vault_path.exists() {
            let raw = fs::read_to_string(&vault_path)?;
            serde_json::from_str::<Vec<SealedOtpRecord>>(&raw).unwrap_or_default()
        } else {
            Vec::new()
        };

        Ok(Self {
            vault_path,
            key_path,
            wrapping_key,
            records: Mutex::new(records),
        })
    }

    fn persist(&self, records: &[SealedOtpRecord]) -> Result<()> {
        let json = serde_json::to_string_pretty(records)
            .map_err(|e| YeCryptError::Serialization(e.to_string()))?;
        fs::write(&self.vault_path, json)?;
        Ok(())
    }

    fn seal_secret(&self, id: &str, secret_b32: &str) -> Result<(String, String)> {
        let cipher = XChaCha20Poly1305::new((&*self.wrapping_key).into());
        let mut nonce_bytes = [0u8; 24];
        let mut rng = UnwrapErr(SysRng);
        rng.fill_bytes(&mut nonce_bytes);
        let nonce = XNonce::from(nonce_bytes);
        let ct = cipher
            .encrypt(
                &nonce,
                Payload {
                    msg: secret_b32.as_bytes(),
                    aad: id.as_bytes(),
                },
            )
            .map_err(|e| YeCryptError::PqcError(format!("OTP seal failed: {e}")))?;
        Ok((B64.encode(nonce_bytes), B64.encode(ct)))
    }

    fn unseal_secret(&self, rec: &SealedOtpRecord) -> Result<Zeroizing<String>> {
        let nonce_bytes = B64
            .decode(&rec.nonce_b64)
            .map_err(|_| YeCryptError::InvalidKey("Corrupted OTP nonce".into()))?;
        let ct = B64
            .decode(&rec.ciphertext_b64)
            .map_err(|_| YeCryptError::InvalidKey("Corrupted OTP ciphertext".into()))?;
        if nonce_bytes.len() != 24 {
            return Err(YeCryptError::InvalidKey("Invalid OTP nonce length".into()));
        }
        let cipher = XChaCha20Poly1305::new((&*self.wrapping_key).into());
        let nonce = XNonce::try_from(nonce_bytes.as_slice())
            .map_err(|_| YeCryptError::InvalidKey("Invalid OTP nonce length".into()))?;
        let pt = cipher
            .decrypt(
                &nonce,
                Payload {
                    msg: &ct,
                    aad: rec.id.as_bytes(),
                },
            )
            .map_err(|_| YeCryptError::AuthenticationFailed)?;
        let s = String::from_utf8(pt)
            .map_err(|_| YeCryptError::InvalidKey("OTP secret is not valid UTF-8".into()))?;
        Ok(Zeroizing::new(s))
    }

    pub fn add_entry(&self, req: AddOtpRequest) -> Result<OtpCodeView> {
        let normalized_secret = normalize_base32(&req.secret_b32)?;
        // Validate Base32 decodes cleanly
        let _ = decode_base32(&normalized_secret)?;

        let issuer = req.issuer.trim().to_string();
        let account = req.account.trim().to_string();
        if issuer.is_empty() && account.is_empty() {
            return Err(YeCryptError::InvalidPath(
                "Issuer or account name is required.".into(),
            ));
        }

        let digits = match req.digits.unwrap_or(6) {
            6 => 6,
            8 => 8,
            _ => {
                return Err(YeCryptError::InvalidPath(
                    "OTP digits must be 6 or 8.".into(),
                ))
            }
        };
        let period = req.period.unwrap_or(30).clamp(10, 300);
        let otp_type = req.otp_type.unwrap_or(OtpType::Totp);
        let algorithm = req.algorithm.unwrap_or(OtpAlgorithm::Sha1);
        let counter = req.counter.unwrap_or(0);
        let category = if req.category.trim().is_empty() {
            "General".to_string()
        } else {
            req.category.trim().to_string()
        };

        let mut id_bytes = [0u8; 8];
        UnwrapErr(SysRng).fill_bytes(&mut id_bytes);
        let id = hex::encode(id_bytes);
        let created_at = chrono::Utc::now().to_rfc3339();
        let (nonce_b64, ciphertext_b64) = self.seal_secret(&id, &normalized_secret)?;

        let rec = SealedOtpRecord {
            id,
            issuer,
            account,
            category,
            otp_type,
            algorithm,
            digits,
            period,
            counter,
            nonce_b64,
            ciphertext_b64,
            created_at,
        };

        let view = self.record_to_view(&rec, &normalized_secret, current_unix_secs())?;
        let mut guard = self
            .records
            .lock()
            .map_err(|_| YeCryptError::PqcError("Authenticator vault lock poisoned".into()))?;
        guard.push(rec);
        self.persist(&guard)?;
        Ok(view)
    }

    pub fn add_from_uri(&self, uri: &str, category: Option<String>) -> Result<OtpCodeView> {
        let mut req = parse_otpauth_uri(uri)?;
        if let Some(cat) = category {
            if !cat.trim().is_empty() {
                req.category = cat.trim().to_string();
            }
        }
        self.add_entry(req)
    }

    pub fn list_codes(&self, now_unix: Option<u64>) -> Result<Vec<OtpCodeView>> {
        let now = now_unix.unwrap_or_else(current_unix_secs);
        let guard = self
            .records
            .lock()
            .map_err(|_| YeCryptError::PqcError("Authenticator vault lock poisoned".into()))?;
        let mut out = Vec::with_capacity(guard.len());
        for rec in guard.iter() {
            let secret = self.unseal_secret(rec)?;
            out.push(self.record_to_view(rec, &secret, now)?);
        }
        Ok(out)
    }

    pub fn increment_hotp(&self, id: &str) -> Result<OtpCodeView> {
        let mut guard = self
            .records
            .lock()
            .map_err(|_| YeCryptError::PqcError("Authenticator vault lock poisoned".into()))?;
        let rec = guard
            .iter_mut()
            .find(|r| r.id == id)
            .ok_or_else(|| YeCryptError::InvalidPath("OTP entry not found".into()))?;
        if rec.otp_type != OtpType::Hotp {
            return Err(YeCryptError::InvalidPath(
                "Only HOTP entries can increment counter".into(),
            ));
        }
        rec.counter = rec.counter.saturating_add(1);
        let secret = self.unseal_secret(rec)?;
        let view = self.record_to_view(rec, &secret, current_unix_secs())?;
        self.persist(&guard)?;
        Ok(view)
    }

    pub fn delete_entry(&self, id: &str) -> Result<()> {
        let mut guard = self
            .records
            .lock()
            .map_err(|_| YeCryptError::PqcError("Authenticator vault lock poisoned".into()))?;
        let before = guard.len();
        guard.retain(|r| r.id != id);
        if guard.len() == before {
            return Err(YeCryptError::InvalidPath("OTP entry not found".into()));
        }
        self.persist(&guard)?;
        Ok(())
    }

    pub fn snapshot(&self) -> Result<Vec<OtpEntry>> {
        let guard = self
            .records
            .lock()
            .map_err(|_| YeCryptError::PqcError("Authenticator vault lock poisoned".into()))?;
        let mut entries = Vec::with_capacity(guard.len());
        for rec in guard.iter() {
            let secret = self.unseal_secret(rec)?;
            entries.push(OtpEntry {
                id: rec.id.clone(),
                issuer: rec.issuer.clone(),
                account: rec.account.clone(),
                category: rec.category.clone(),
                otp_type: rec.otp_type,
                algorithm: rec.algorithm,
                digits: rec.digits,
                period: rec.period,
                counter: rec.counter,
                secret_b32: secret.to_string(),
                created_at: rec.created_at.clone(),
            });
        }
        Ok(entries)
    }

    pub fn restore(&self, incoming: Vec<OtpEntry>, merge: bool) -> Result<usize> {
        let mut guard = self
            .records
            .lock()
            .map_err(|_| YeCryptError::PqcError("Authenticator vault lock poisoned".into()))?;
        if !merge {
            guard.clear();
        }
        for item in incoming {
            if merge && guard.iter().any(|existing| existing.id == item.id) {
                continue;
            }
            let normalized = normalize_base32(&item.secret_b32)?;
            let (nonce_b64, ciphertext_b64) = self.seal_secret(&item.id, &normalized)?;
            guard.push(SealedOtpRecord {
                id: item.id,
                issuer: item.issuer,
                account: item.account,
                category: item.category,
                otp_type: item.otp_type,
                algorithm: item.algorithm,
                digits: item.digits,
                period: item.period,
                counter: item.counter,
                nonce_b64,
                ciphertext_b64,
                created_at: item.created_at,
            });
        }
        self.persist(&guard)?;
        Ok(guard.len())
    }

    pub fn wipe_all(&self) -> Result<()> {
        let mut guard = self
            .records
            .lock()
            .map_err(|_| YeCryptError::PqcError("Authenticator vault lock poisoned".into()))?;
        guard.clear();
        if self.vault_path.exists() {
            let _ = fs::remove_file(&self.vault_path);
        }
        if self.key_path.exists() {
            let _ = fs::remove_file(&self.key_path);
        }
        Ok(())
    }

    fn record_to_view(
        &self,
        rec: &SealedOtpRecord,
        secret_b32: &str,
        now_unix: u64,
    ) -> Result<OtpCodeView> {
        let key = Zeroizing::new(decode_base32(secret_b32)?);
        let (counter_val, remaining) = match rec.otp_type {
            OtpType::Totp => {
                let period = rec.period.max(1);
                let step = now_unix / period;
                let rem = period - (now_unix % period);
                (step, rem)
            }
            OtpType::Hotp => (rec.counter, 0),
        };
        let code = compute_hotp(&key, counter_val, rec.algorithm, rec.digits);
        let otpauth_uri = build_otpauth_uri(rec, secret_b32);
        Ok(OtpCodeView {
            id: rec.id.clone(),
            issuer: rec.issuer.clone(),
            account: rec.account.clone(),
            category: rec.category.clone(),
            otp_type: rec.otp_type,
            algorithm: rec.algorithm,
            digits: rec.digits,
            period: rec.period,
            counter: rec.counter,
            code,
            remaining_seconds: remaining,
            otpauth_uri,
            created_at: rec.created_at.clone(),
        })
    }
}

fn load_or_create_wrapping_key(key_path: &PathBuf) -> Result<Zeroizing<[u8; 32]>> {
    if key_path.exists() {
        let raw = fs::read_to_string(key_path)?;
        let bytes = B64
            .decode(raw.trim())
            .map_err(|_| YeCryptError::InvalidKey("Invalid authenticator key file".into()))?;
        if bytes.len() == 32 {
            let mut key = Zeroizing::new([0u8; 32]);
            key.copy_from_slice(&bytes);
            return Ok(key);
        }
    }
    let mut key = Zeroizing::new([0u8; 32]);
    UnwrapErr(SysRng).fill_bytes(&mut *key);
    fs::write(key_path, B64.encode(&*key))?;
    Ok(key)
}

fn current_unix_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

fn normalize_base32(input: &str) -> Result<String> {
    let cleaned: String = input
        .chars()
        .filter(|c| !c.is_whitespace() && *c != '-' && *c != '=')
        .map(|c| c.to_ascii_uppercase())
        .collect();
    if cleaned.is_empty() {
        return Err(YeCryptError::InvalidPath(
            "OTP secret cannot be empty.".into(),
        ));
    }
    Ok(cleaned)
}

pub fn decode_base32(input: &str) -> Result<Vec<u8>> {
    let cleaned = normalize_base32(input)?;
    let mut out = Vec::with_capacity((cleaned.len() * 5) / 8);
    let mut buffer: u32 = 0;
    let mut bits_left: u8 = 0;

    for ch in cleaned.bytes() {
        let val = match ch {
            b'A'..=b'Z' => ch - b'A',
            b'2'..=b'7' => ch - b'2' + 26,
            _ => {
                return Err(YeCryptError::InvalidPath(format!(
                    "Invalid Base32 character in OTP secret: '{}'",
                    ch as char
                )))
            }
        };
        buffer = (buffer << 5) | (val as u32);
        bits_left += 5;
        if bits_left >= 8 {
            bits_left -= 8;
            out.push(((buffer >> bits_left) & 0xff) as u8);
        }
    }

    if out.is_empty() {
        return Err(YeCryptError::InvalidPath(
            "OTP secret is too short to decode.".into(),
        ));
    }
    Ok(out)
}

fn hmac_digest<D: Digest + Clone, const BLOCK_SIZE: usize>(key: &[u8], msg: &[u8]) -> Vec<u8> {
    let mut k_block = Zeroizing::new(vec![0u8; BLOCK_SIZE]);
    if key.len() > BLOCK_SIZE {
        let hashed = D::digest(key);
        k_block[..hashed.len()].copy_from_slice(&hashed);
    } else {
        k_block[..key.len()].copy_from_slice(key);
    }

    let mut ipad = Zeroizing::new(vec![0x36u8; BLOCK_SIZE]);
    let mut opad = Zeroizing::new(vec![0x5cu8; BLOCK_SIZE]);
    for i in 0..BLOCK_SIZE {
        ipad[i] ^= k_block[i];
        opad[i] ^= k_block[i];
    }

    let mut inner = D::new();
    inner.update(&*ipad);
    inner.update(msg);
    let inner_hash = inner.finalize();

    let mut outer = D::new();
    outer.update(&*opad);
    outer.update(&inner_hash);
    outer.finalize().to_vec()
}

pub fn compute_hotp(key: &[u8], counter: u64, algorithm: OtpAlgorithm, digits: u8) -> String {
    let msg = counter.to_be_bytes();
    let mac = match algorithm {
        OtpAlgorithm::Sha1 => hmac_digest::<Sha1, 64>(key, &msg),
        OtpAlgorithm::Sha256 => hmac_digest::<Sha256, 64>(key, &msg),
        OtpAlgorithm::Sha512 => hmac_digest::<Sha512, 128>(key, &msg),
    };
    let offset = (mac[mac.len() - 1] & 0x0f) as usize;
    let binary = (((mac[offset] & 0x7f) as u32) << 24)
        | ((mac[offset + 1] as u32) << 16)
        | ((mac[offset + 2] as u32) << 8)
        | (mac[offset + 3] as u32);
    let modulo = 10u32.pow(digits as u32);
    let code = binary % modulo;
    format!("{:0width$}", code, width = digits as usize)
}

fn percent_decode(input: &str) -> String {
    let bytes = input.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%' && i + 2 < bytes.len() {
            if let Ok(hex_str) = std::str::from_utf8(&bytes[i + 1..i + 3]) {
                if let Ok(val) = u8::from_str_radix(hex_str, 16) {
                    out.push(val);
                    i += 3;
                    continue;
                }
            }
        } else if bytes[i] == b'+' {
            out.push(b' ');
            i += 1;
            continue;
        }
        out.push(bytes[i]);
        i += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

fn percent_encode(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    for b in input.bytes() {
        match b {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'_' | b'.' | b'~' => {
                out.push(b as char)
            }
            _ => out.push_str(&format!("%{b:02X}")),
        }
    }
    out
}

pub fn parse_otpauth_uri(uri: &str) -> Result<AddOtpRequest> {
    let trimmed = uri.trim();
    let rest = trimmed
        .strip_prefix("otpauth://")
        .ok_or_else(|| YeCryptError::InvalidPath("URI must start with otpauth://".into()))?;

    let (kind_str, after_kind) = rest
        .split_once('/')
        .ok_or_else(|| YeCryptError::InvalidPath("Invalid otpauth URI structure".into()))?;

    let otp_type = match kind_str.to_ascii_lowercase().as_str() {
        "totp" => OtpType::Totp,
        "hotp" => OtpType::Hotp,
        _ => {
            return Err(YeCryptError::InvalidPath(format!(
                "Unsupported OTP type: {kind_str}"
            )))
        }
    };

    let (raw_label, raw_query) = after_kind
        .split_once('?')
        .ok_or_else(|| YeCryptError::InvalidPath("otpauth URI missing query parameters".into()))?;

    let decoded_label = percent_decode(raw_label);
    let (mut issuer, account) = match decoded_label.split_once(':') {
        Some((iss, acc)) => (iss.trim().to_string(), acc.trim().to_string()),
        None => (String::new(), decoded_label.trim().to_string()),
    };

    let mut secret_b32 = String::new();
    let mut algorithm = OtpAlgorithm::Sha1;
    let mut digits: u8 = 6;
    let mut period: u64 = 30;
    let mut counter: u64 = 0;

    for pair in raw_query.split('&') {
        if let Some((k, v)) = pair.split_once('=') {
            let key = k.to_ascii_lowercase();
            let val = percent_decode(v);
            match key.as_str() {
                "secret" => secret_b32 = val,
                "issuer" => {
                    if !val.trim().is_empty() {
                        issuer = val.trim().to_string();
                    }
                }
                "algorithm" => {
                    algorithm = match val.to_ascii_uppercase().as_str() {
                        "SHA1" => OtpAlgorithm::Sha1,
                        "SHA256" => OtpAlgorithm::Sha256,
                        "SHA512" => OtpAlgorithm::Sha512,
                        _ => OtpAlgorithm::Sha1,
                    };
                }
                "digits" => {
                    if let Ok(d) = val.parse::<u8>() {
                        if d == 6 || d == 8 {
                            digits = d;
                        }
                    }
                }
                "period" => {
                    if let Ok(p) = val.parse::<u64>() {
                        period = p.clamp(10, 300);
                    }
                }
                "counter" => {
                    if let Ok(c) = val.parse::<u64>() {
                        counter = c;
                    }
                }
                _ => {}
            }
        }
    }

    if secret_b32.trim().is_empty() {
        return Err(YeCryptError::InvalidPath(
            "otpauth URI is missing the secret parameter".into(),
        ));
    }

    Ok(AddOtpRequest {
        issuer,
        account,
        category: "General".to_string(),
        secret_b32,
        otp_type: Some(otp_type),
        algorithm: Some(algorithm),
        digits: Some(digits),
        period: Some(period),
        counter: Some(counter),
    })
}

fn build_otpauth_uri(rec: &SealedOtpRecord, secret_b32: &str) -> String {
    let kind = match rec.otp_type {
        OtpType::Totp => "totp",
        OtpType::Hotp => "hotp",
    };
    let label = if rec.issuer.is_empty() {
        percent_encode(&rec.account)
    } else if rec.account.is_empty() {
        percent_encode(&rec.issuer)
    } else {
        format!("{}:{}", percent_encode(&rec.issuer), percent_encode(&rec.account))
    };
    let algo = match rec.algorithm {
        OtpAlgorithm::Sha1 => "SHA1",
        OtpAlgorithm::Sha256 => "SHA256",
        OtpAlgorithm::Sha512 => "SHA512",
    };
    let mut uri = format!(
        "otpauth://{kind}/{label}?secret={secret_b32}&algorithm={algo}&digits={}",
        rec.digits
    );
    if !rec.issuer.is_empty() {
        uri.push_str(&format!("&issuer={}", percent_encode(&rec.issuer)));
    }
    match rec.otp_type {
        OtpType::Totp => uri.push_str(&format!("&period={}", rec.period)),
        OtpType::Hotp => uri.push_str(&format!("&counter={}", rec.counter)),
    }
    uri
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rfc6238_totp_vectors_match() {
        // RFC 6238 Appendix B test secrets (20B for SHA1, 32B for SHA256, 64B for SHA512) at t = 59 (step = 1)
        let key_sha1 = decode_base32("GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ").expect("base32");
        assert_eq!(key_sha1, b"12345678901234567890");
        let key_sha256 = b"12345678901234567890123456789012";
        let key_sha512 = b"1234567890123456789012345678901234567890123456789012345678901234";
        let step = 59u64 / 30u64; // step = 1
        assert_eq!(
            compute_hotp(&key_sha1, step, OtpAlgorithm::Sha1, 8),
            "94287082"
        );
        assert_eq!(
            compute_hotp(key_sha256, step, OtpAlgorithm::Sha256, 8),
            "46119246"
        );
        assert_eq!(
            compute_hotp(key_sha512, step, OtpAlgorithm::Sha512, 8),
            "90693936"
        );
    }

    #[test]
    fn roundtrip_otpauth_and_vault_persistence() {
        let dir = std::env::temp_dir().join(format!(
            "yecrypt_otp_test_{}",
            std::time::SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        let vault_path = dir.join("authenticator_vault.json");
        let vault = AuthenticatorVault::load_or_init(vault_path.clone()).expect("init vault");

        let uri = "otpauth://totp/GitHub:dev%40yecrypt.io?secret=JBSWY3DPEHPK3PXP&issuer=GitHub&algorithm=SHA256&digits=6&period=30";
        let added = vault
            .add_from_uri(uri, Some("Development".into()))
            .expect("add uri");
        assert_eq!(added.issuer, "GitHub");
        assert_eq!(added.account, "dev@yecrypt.io");
        assert_eq!(added.category, "Development");
        assert_eq!(added.code.len(), 6);

        // Reload from disk and verify unsealing works
        let reloaded = AuthenticatorVault::load_or_init(vault_path).expect("reload");
        let list = reloaded.list_codes(Some(59)).expect("list");
        assert_eq!(list.len(), 1);
        assert_eq!(list[0].issuer, "GitHub");

        let snap = reloaded.snapshot().expect("snapshot");
        assert_eq!(snap.len(), 1);
        assert_eq!(snap[0].secret_b32, "JBSWY3DPEHPK3PXP");

        let _ = fs::remove_dir_all(&dir);
    }
}
