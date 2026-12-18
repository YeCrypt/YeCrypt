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

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct OtpBatchImportResult {
    pub imported_count: usize,
    pub skipped_count: usize,
    pub entries: Vec<OtpCodeView>,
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
            let raw = crate::at_rest::read_to_string(&vault_path)?;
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
        crate::at_rest::write(&self.vault_path, json)?;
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

    pub fn import_uri_any(
        &self,
        uri: &str,
        category: Option<String>,
    ) -> Result<OtpBatchImportResult> {
        let trimmed = uri.trim();
        let reqs = if trimmed.starts_with("otpauth-migration://") {
            parse_otpauth_migration_uri(trimmed)?
        } else {
            vec![parse_otpauth_uri(trimmed)?]
        };
        self.import_requests(reqs, category)
    }

    pub fn import_file_content(
        &self,
        content: &str,
        category: Option<String>,
    ) -> Result<OtpBatchImportResult> {
        let trimmed = content.trim_start_matches('\u{feff}').trim();
        if trimmed.is_empty() {
            return Err(YeCryptError::InvalidFormat(
                "Import file is empty.".into(),
            ));
        }

        let mut reqs: Vec<AddOtpRequest> = Vec::new();
        let mut skipped_count = 0usize;

        if trimmed.starts_with('{') || trimmed.starts_with('[') {
            let val: serde_json::Value = serde_json::from_str(trimmed)
                .map_err(|e| YeCryptError::Serialization(format!("Invalid JSON: {e}")))?;

            // Detect password-encrypted Proton Authenticator / Aegis exports
            let is_encrypted_proton = val.get("entries").and_then(|v| v.as_str()).is_some()
                || (val.get("salt").is_some()
                    && val.get("entries").and_then(|v| v.as_array()).is_none())
                || (val.get("header").is_some() && val.get("db").and_then(|v| v.as_str()).is_some());
            if is_encrypted_proton {
                return Err(YeCryptError::InvalidFormat(
                    "This export file is password-encrypted. Export it without a password (Proton Authenticator -> Export without password) and try again.".into(),
                ));
            }

            extract_otp_from_json(&val, &mut reqs, &mut skipped_count);
        } else {
            for line in trimmed.lines() {
                let l = line.trim();
                if l.is_empty() || l.starts_with('#') {
                    continue;
                }
                if l.starts_with("otpauth-migration://") {
                    match parse_otpauth_migration_uri(l) {
                        Ok(mut list) => reqs.append(&mut list),
                        Err(_) => skipped_count += 1,
                    }
                } else if l.starts_with("otpauth://") {
                    match parse_otpauth_uri(l) {
                        Ok(req) => reqs.push(req),
                        Err(_) => skipped_count += 1,
                    }
                } else {
                    skipped_count += 1;
                }
            }
        }

        if reqs.is_empty() {
            return Err(YeCryptError::InvalidFormat(
                "No valid 2FA entries found in the imported file.".into(),
            ));
        }

        let mut res = self.import_requests(reqs, category)?;
        res.skipped_count += skipped_count;
        Ok(res)
    }

    fn import_requests(
        &self,
        reqs: Vec<AddOtpRequest>,
        category: Option<String>,
    ) -> Result<OtpBatchImportResult> {
        let cat_override = category
            .map(|c| c.trim().to_string())
            .filter(|c| !c.is_empty());

        let mut entries = Vec::new();
        let mut skipped_count = 0usize;
        for mut req in reqs {
            if let Some(ref cat) = cat_override {
                req.category = cat.clone();
            }
            match self.add_entry(req) {
                Ok(view) => entries.push(view),
                Err(_) => skipped_count += 1,
            }
        }
        Ok(OtpBatchImportResult {
            imported_count: entries.len(),
            skipped_count,
            entries,
        })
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

    /// The stored (still encrypted) record, for the trash.
    pub fn export_record(&self, id: &str) -> Result<Option<serde_json::Value>> {
        let guard = self.records.lock().map_err(|_| YeCryptError::PqcError("Vault lock poisoned".into()))?;
        guard
            .iter()
            .find(|r| r.id == id)
            .map(|r| serde_json::to_value(r).map_err(|e| YeCryptError::Serialization(e.to_string())))
            .transpose()
    }

    /// Puts a record back (from the trash). Refuses if the id is already in use.
    pub fn import_record(&self, value: serde_json::Value) -> Result<()> {
        let rec: SealedOtpRecord =
            serde_json::from_value(value).map_err(|e| YeCryptError::Serialization(e.to_string()))?;
        let mut guard = self.records.lock().map_err(|_| YeCryptError::PqcError("Vault lock poisoned".into()))?;
        if guard.iter().any(|r| r.id == rec.id) {
            return Err(YeCryptError::InvalidPath("An entry with this id already exists.".into()));
        }
        guard.push(rec);
        self.persist(&guard)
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

    pub fn clear_entries(&self) -> Result<usize> {
        let mut guard = self
            .records
            .lock()
            .map_err(|_| YeCryptError::PqcError("Authenticator vault lock poisoned".into()))?;
        let count = guard.len();
        guard.clear();
        self.persist(&guard)?;
        Ok(count)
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
        let raw = crate::at_rest::read_to_string(key_path)?;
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
    crate::at_rest::write(key_path, B64.encode(&*key))?;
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

pub fn encode_base32(bytes: &[u8]) -> String {
    const ALPHABET: &[u8; 32] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";
    let mut out = String::with_capacity((bytes.len() * 8 + 4) / 5);
    let mut buffer: u32 = 0;
    let mut bits_left: u8 = 0;
    for &b in bytes {
        buffer = (buffer << 8) | (b as u32);
        bits_left += 8;
        while bits_left >= 5 {
            bits_left -= 5;
            let idx = ((buffer >> bits_left) & 0x1f) as usize;
            out.push(ALPHABET[idx] as char);
        }
    }
    if bits_left > 0 {
        let idx = ((buffer << (5 - bits_left)) & 0x1f) as usize;
        out.push(ALPHABET[idx] as char);
    }
    out
}

fn read_varint(data: &[u8], pos: &mut usize) -> Result<u64> {
    let mut val: u64 = 0;
    let mut shift: u32 = 0;
    while *pos < data.len() {
        let b = data[*pos];
        *pos += 1;
        val |= ((b & 0x7f) as u64) << shift;
        if b & 0x80 == 0 {
            return Ok(val);
        }
        shift += 7;
        if shift >= 64 {
            return Err(YeCryptError::InvalidFormat(
                "Malformed protobuf varint".into(),
            ));
        }
    }
    Err(YeCryptError::InvalidFormat(
        "Unexpected EOF reading protobuf varint".into(),
    ))
}

fn read_len_delimited<'a>(data: &'a [u8], pos: &mut usize) -> Result<&'a [u8]> {
    let len = read_varint(data, pos)? as usize;
    if *pos + len > data.len() {
        return Err(YeCryptError::InvalidFormat(
            "Protobuf field exceeds payload length".into(),
        ));
    }
    let slice = &data[*pos..*pos + len];
    *pos += len;
    Ok(slice)
}

fn skip_pb_field(data: &[u8], pos: &mut usize, wire_type: u8) -> Result<()> {
    match wire_type {
        0 => {
            let _ = read_varint(data, pos)?;
        }
        1 => {
            if *pos + 8 > data.len() {
                return Err(YeCryptError::InvalidFormat("Protobuf EOF".into()));
            }
            *pos += 8;
        }
        2 => {
            let _ = read_len_delimited(data, pos)?;
        }
        5 => {
            if *pos + 4 > data.len() {
                return Err(YeCryptError::InvalidFormat("Protobuf EOF".into()));
            }
            *pos += 4;
        }
        _ => {
            return Err(YeCryptError::InvalidFormat(format!(
                "Unsupported protobuf wire type: {wire_type}"
            )))
        }
    }
    Ok(())
}

fn parse_google_otp_params(buf: &[u8]) -> Result<AddOtpRequest> {
    let mut pos = 0;
    let mut secret_bytes: Option<Zeroizing<Vec<u8>>> = None;
    let mut name = String::new();
    let mut issuer = String::new();
    let mut algorithm = OtpAlgorithm::Sha1;
    let mut digits: u8 = 6;
    let mut otp_type = OtpType::Totp;
    let mut counter: u64 = 0;

    while pos < buf.len() {
        let tag = read_varint(buf, &mut pos)?;
        let field_num = tag >> 3;
        let wire_type = (tag & 0x07) as u8;
        match (field_num, wire_type) {
            (1, 2) => {
                let b = read_len_delimited(buf, &mut pos)?;
                secret_bytes = Some(Zeroizing::new(b.to_vec()));
            }
            (2, 2) => {
                let b = read_len_delimited(buf, &mut pos)?;
                name = String::from_utf8_lossy(b).into_owned();
            }
            (3, 2) => {
                let b = read_len_delimited(buf, &mut pos)?;
                issuer = String::from_utf8_lossy(b).into_owned();
            }
            (4, 0) => {
                let v = read_varint(buf, &mut pos)?;
                algorithm = match v {
                    2 => OtpAlgorithm::Sha256,
                    3 => OtpAlgorithm::Sha512,
                    _ => OtpAlgorithm::Sha1,
                };
            }
            (5, 0) => {
                let v = read_varint(buf, &mut pos)?;
                digits = if v == 2 { 8 } else { 6 };
            }
            (6, 0) => {
                let v = read_varint(buf, &mut pos)?;
                otp_type = if v == 1 { OtpType::Hotp } else { OtpType::Totp };
            }
            (7, 0) => {
                counter = read_varint(buf, &mut pos)?;
            }
            _ => skip_pb_field(buf, &mut pos, wire_type)?,
        }
    }

    let raw_secret = secret_bytes.ok_or_else(|| {
        YeCryptError::InvalidFormat("Google Authenticator entry missing secret".into())
    })?;
    if raw_secret.is_empty() {
        return Err(YeCryptError::InvalidFormat(
            "Google Authenticator entry has empty secret".into(),
        ));
    }
    let secret_b32 = encode_base32(&raw_secret);

    let account = match name.split_once(':') {
        Some((prefix_iss, acc)) => {
            if issuer.is_empty() {
                issuer = prefix_iss.trim().to_string();
            }
            acc.trim().to_string()
        }
        None => name.trim().to_string(),
    };

    Ok(AddOtpRequest {
        issuer,
        account,
        category: "General".to_string(),
        secret_b32,
        otp_type: Some(otp_type),
        algorithm: Some(algorithm),
        digits: Some(digits),
        period: Some(30),
        counter: Some(counter),
    })
}

pub fn parse_otpauth_migration_uri(uri: &str) -> Result<Vec<AddOtpRequest>> {
    let trimmed = uri.trim();
    let rest = trimmed
        .strip_prefix("otpauth-migration://")
        .ok_or_else(|| {
            YeCryptError::InvalidPath("URI must start with otpauth-migration://".into())
        })?;
    let (_, query) = rest
        .split_once('?')
        .ok_or_else(|| YeCryptError::InvalidPath("Migration URI missing query".into()))?;

    let mut data_b64: Option<String> = None;
    for pair in query.split('&') {
        if let Some((k, v)) = pair.split_once('=') {
            if k.eq_ignore_ascii_case("data") {
                data_b64 = Some(percent_decode(v));
                break;
            }
        }
    }

    let encoded = data_b64.ok_or_else(|| {
        YeCryptError::InvalidPath("Google Authenticator URI missing data parameter".into())
    })?;
    let normalized_b64: String = encoded.chars().filter(|c| !c.is_whitespace()).collect();
    let payload = B64
        .decode(normalized_b64.as_bytes())
        .or_else(|_| {
            base64::engine::general_purpose::URL_SAFE.decode(normalized_b64.as_bytes())
        })
        .or_else(|_| {
            base64::engine::general_purpose::URL_SAFE_NO_PAD.decode(normalized_b64.as_bytes())
        })
        .map_err(|_| YeCryptError::InvalidFormat("Invalid Base64 in migration data".into()))?;

    let mut pos = 0usize;
    let mut out = Vec::new();
    while pos < payload.len() {
        let tag = read_varint(&payload, &mut pos)?;
        let field_num = tag >> 3;
        let wire_type = (tag & 0x07) as u8;
        if field_num == 1 && wire_type == 2 {
            let entry_bytes = read_len_delimited(&payload, &mut pos)?;
            if let Ok(req) = parse_google_otp_params(entry_bytes) {
                out.push(req);
            }
        } else {
            skip_pb_field(&payload, &mut pos, wire_type)?;
        }
    }

    if out.is_empty() {
        return Err(YeCryptError::InvalidFormat(
            "No valid OTP accounts found in Google Authenticator export.".into(),
        ));
    }
    Ok(out)
}

fn extract_otp_from_json(
    val: &serde_json::Value,
    out: &mut Vec<AddOtpRequest>,
    skipped: &mut usize,
) {
    match val {
        serde_json::Value::Array(arr) => {
            for item in arr {
                extract_otp_from_json(item, out, skipped);
            }
        }
        serde_json::Value::String(s) => {
            let s_trim = s.trim();
            let lower = s_trim.to_ascii_lowercase();
            if lower.starts_with("otpauth-migration://") {
                match parse_otpauth_migration_uri(s_trim) {
                    Ok(mut list) => out.append(&mut list),
                    Err(_) => *skipped += 1,
                }
            } else if lower.starts_with("otpauth://") {
                match parse_otpauth_uri(s_trim) {
                    Ok(req) => out.push(req),
                    Err(_) => *skipped += 1,
                }
            }
        }
        serde_json::Value::Object(map) => {
            // Check Proton / generic URI field first
            let uri_opt = map
                .get("content")
                .and_then(|c| c.get("uri"))
                .and_then(|u| u.as_str())
                .or_else(|| map.get("uri").and_then(|u| u.as_str()));

            if let Some(uri) = uri_opt {
                let u_trim = uri.trim();
                let u_lower = u_trim.to_ascii_lowercase();
                if u_lower.starts_with("otpauth-migration://") {
                    match parse_otpauth_migration_uri(u_trim) {
                        Ok(mut list) => out.append(&mut list),
                        Err(_) => *skipped += 1,
                    }
                    return;
                }
                if u_lower.starts_with("otpauth://") {
                    match parse_otpauth_uri(u_trim) {
                        Ok(mut req) => {
                            if req.account.is_empty() {
                                if let Some(name) = map
                                    .get("content")
                                    .and_then(|c| c.get("name"))
                                    .and_then(|n| n.as_str())
                                    .or_else(|| map.get("name").and_then(|n| n.as_str()))
                                {
                                    req.account = name.trim().to_string();
                                }
                            }
                            out.push(req);
                        }
                        Err(_) => *skipped += 1,
                    }
                    return;
                }
            }

            // Check Aegis / generic structured entry with `secret`
            let info = map.get("info").unwrap_or(val);
            if let Some(secret) = info.get("secret").and_then(|s| s.as_str()) {
                let issuer = map
                    .get("issuer")
                    .and_then(|s| s.as_str())
                    .unwrap_or("")
                    .trim()
                    .to_string();
                let account = map
                    .get("name")
                    .and_then(|s| s.as_str())
                    .or_else(|| map.get("account").and_then(|s| s.as_str()))
                    .unwrap_or("")
                    .trim()
                    .to_string();
                let kind_str = map
                    .get("type")
                    .and_then(|s| s.as_str())
                    .unwrap_or("totp")
                    .to_ascii_lowercase();
                let otp_type = if kind_str == "hotp" {
                    OtpType::Hotp
                } else {
                    OtpType::Totp
                };
                let algo_str = info
                    .get("algo")
                    .or_else(|| info.get("algorithm"))
                    .and_then(|s| s.as_str())
                    .unwrap_or("SHA1")
                    .to_ascii_uppercase();
                let algorithm = match algo_str.as_str() {
                    "SHA256" => OtpAlgorithm::Sha256,
                    "SHA512" => OtpAlgorithm::Sha512,
                    _ => OtpAlgorithm::Sha1,
                };
                let digits = info
                    .get("digits")
                    .and_then(|d| d.as_u64())
                    .map(|d| if d == 8 { 8 } else { 6 })
                    .unwrap_or(6);
                let period = info
                    .get("period")
                    .and_then(|p| p.as_u64())
                    .unwrap_or(30)
                    .clamp(10, 300);
                let counter = info.get("counter").and_then(|c| c.as_u64()).unwrap_or(0);

                out.push(AddOtpRequest {
                    issuer,
                    account,
                    category: "General".to_string(),
                    secret_b32: secret.to_string(),
                    otp_type: Some(otp_type),
                    algorithm: Some(algorithm),
                    digits: Some(digits),
                    period: Some(period),
                    counter: Some(counter),
                });
                return;
            }

            // Otherwise recurse into all nested fields
            for v in map.values() {
                extract_otp_from_json(v, out, skipped);
            }
        }
        _ => {}
    }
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

    #[test]
    fn import_google_migration_and_proton_json() {
        let dir = std::env::temp_dir().join(format!(
            "yecrypt_otp_imp_{}",
            std::time::SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        let vault = AuthenticatorVault::load_or_init(dir.join("auth.json")).expect("init");

        // Build minimal Google Authenticator protobuf MigrationPayload with 1 OtpParameters entry:
        // secret = b"Hello!\xde\xad\xbe\xef" (10 bytes), name = "GitHub:alice", issuer = "GitHub", algo=1(SHA1), digits=1(6), type=2(TOTP)
        let secret = b"1234567890";
        let mut entry = Vec::new();
        entry.extend_from_slice(&[0x0a, secret.len() as u8]);
        entry.extend_from_slice(secret);
        let name = b"GitHub:alice";
        entry.extend_from_slice(&[0x12, name.len() as u8]);
        entry.extend_from_slice(name);
        let iss = b"GitHub";
        entry.extend_from_slice(&[0x1a, iss.len() as u8]);
        entry.extend_from_slice(iss);
        entry.extend_from_slice(&[0x20, 0x01, 0x28, 0x01, 0x30, 0x02]);

        let mut payload = Vec::new();
        payload.extend_from_slice(&[0x0a, entry.len() as u8]);
        payload.extend_from_slice(&entry);

        let b64 = percent_encode(&B64.encode(&payload));
        let migration_uri = format!("otpauth-migration://offline?data={b64}");

        let g_res = vault
            .import_uri_any(&migration_uri, Some("Work".into()))
            .expect("google import");
        assert_eq!(g_res.imported_count, 1);
        assert_eq!(g_res.entries[0].issuer, "GitHub");
        assert_eq!(g_res.entries[0].account, "alice");
        assert_eq!(g_res.entries[0].category, "Work");

        // Proton Authenticator JSON export format
        let proton_json = r#"{
          "version": 1,
          "entries": [
            {
              "id": "1",
              "content": {
                "uri": "otpauth://totp/Proton:me%40proton.me?secret=JBSWY3DPEHPK3PXP&issuer=Proton&algorithm=SHA256&digits=6&period=30",
                "entry_type": "Totp",
                "name": "Proton"
              },
              "note": "Primary"
            }
          ]
        }"#;

        let p_res = vault
            .import_file_content(proton_json, Some("Personal".into()))
            .expect("proton import");
        assert_eq!(p_res.imported_count, 1);
        assert_eq!(p_res.entries[0].issuer, "Proton");
        assert_eq!(p_res.entries[0].account, "me@proton.me");
        assert_eq!(p_res.entries[0].category, "Personal");

        let _ = fs::remove_dir_all(&dir);
    }
}
