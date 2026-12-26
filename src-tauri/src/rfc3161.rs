use crate::error::YeCryptError;
use base64::engine::general_purpose::STANDARD as B64;
use base64::Engine;
use chrono::Utc;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use sha2::{Digest, Sha256};
use std::fs;
use std::path::Path;
use std::time::Duration;

const DEFAULT_TSA_URL: &str = "http://timestamp.digicert.com";

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Rfc3161TimestampInfo {
    pub tsa_url: String,
    pub digest_sha256: String,
    pub tsr_base64: String,
    pub stamped_at: String,
    pub response_size_bytes: usize,
    pub status: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Rfc3161VerifyResult {
    pub valid_format: bool,
    pub tsa_url: String,
    pub digest_sha256: String,
    pub stamped_at: String,
    pub digest_present_in_tsr: bool,
    pub tsr_size_bytes: usize,
    pub pki_status: Option<u8>,
    pub message: String,
}

/// Build an ASN.1 DER RFC 3161 TimeStampReq for a 32-byte SHA-256 digest.
fn build_timestamp_req_der(sha256_digest: &[u8; 32]) -> Vec<u8> {
    // AlgorithmIdentifier for SHA-256 (OID 2.16.840.1.101.3.4.2.1 + NULL)
    let alg_id: [u8; 15] = [
        0x30, 0x0d, 0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x01, 0x05, 0x00,
    ];

    // MessageImprint: SEQUENCE (0x30, len = 15 + 2 + 32 = 49 = 0x31)
    let mut msg_imprint = Vec::with_capacity(51);
    msg_imprint.push(0x30);
    msg_imprint.push(0x31);
    msg_imprint.extend_from_slice(&alg_id);
    msg_imprint.push(0x04); // OCTET STRING
    msg_imprint.push(0x20); // 32 bytes
    msg_imprint.extend_from_slice(sha256_digest);

    // TimeStampReq: SEQUENCE { version INTEGER 1, messageImprint, certReq BOOLEAN TRUE }
    let body_len = 3 + msg_imprint.len() + 3; // 3 + 51 + 3 = 57 (0x39)
    let mut req = Vec::with_capacity(2 + body_len);
    req.push(0x30);
    req.push(body_len as u8);
    req.extend_from_slice(&[0x02, 0x01, 0x01]); // version = 1
    req.extend_from_slice(&msg_imprint);
    req.extend_from_slice(&[0x01, 0x01, 0xff]); // certReq = TRUE
    req
}

/// Extract PKIStatus INTEGER from the beginning of a DER TimeStampResp:
/// TimeStampResp ::= SEQUENCE { status PKIStatusInfo, ... }
/// PKIStatusInfo ::= SEQUENCE { status INTEGER, ... }
fn parse_pki_status(tsr: &[u8]) -> Option<u8> {
    if tsr.len() < 8 || tsr[0] != 0x30 {
        return None;
    }
    let mut idx = 1;
    let len_byte = tsr[idx];
    idx += 1;
    if len_byte & 0x80 != 0 {
        let count = (len_byte & 0x7f) as usize;
        if idx + count >= tsr.len() {
            return None;
        }
        idx += count;
    }
    if idx + 5 >= tsr.len() || tsr[idx] != 0x30 {
        return None;
    }
    idx += 1;
    let inner_len = tsr[idx];
    idx += 1;
    if inner_len & 0x80 != 0 {
        let count = (inner_len & 0x7f) as usize;
        if idx + count >= tsr.len() {
            return None;
        }
        idx += count;
    }
    if idx + 3 <= tsr.len() && tsr[idx] == 0x02 && tsr[idx + 1] == 0x01 {
        return Some(tsr[idx + 2]);
    }
    None
}

fn compute_yecsig_digest(doc: &Value) -> Result<[u8; 32], YeCryptError> {
    let mut canonical = doc.clone();
    if let Some(obj) = canonical.as_object_mut() {
        obj.remove("rfc3161Timestamp");
    }
    let bytes = serde_json::to_vec(&canonical)
        .map_err(|e| YeCryptError::Serialization(e.to_string()))?;
    let digest = Sha256::digest(&bytes);
    let mut arr = [0u8; 32];
    arr.copy_from_slice(&digest);
    Ok(arr)
}

#[tauri::command]
pub fn timestamp_yecsig_file(
    sig_path: String,
    tsa_url: Option<String>,
) -> Result<Rfc3161TimestampInfo, YeCryptError> {
    let path = Path::new(&sig_path);
    if !path.exists() {
        return Err(YeCryptError::InvalidPath(format!(
            "Signature file not found: {sig_path}"
        )));
    }

    let raw = fs::read_to_string(path)?;
    let mut doc: Value = serde_json::from_str(&raw)
        .map_err(|e| YeCryptError::Serialization(format!("Invalid .yecsig JSON: {e}")))?;

    let digest_bytes = compute_yecsig_digest(&doc)?;
    let digest_hex = hex::encode(digest_bytes);
    let req_der = build_timestamp_req_der(&digest_bytes);

    let url = tsa_url
        .map(|u| u.trim().to_string())
        .filter(|u| !u.is_empty())
        .unwrap_or_else(|| DEFAULT_TSA_URL.to_string());

    let client = reqwest::blocking::Client::builder()
        .timeout(Duration::from_secs(15))
        .build()
        .map_err(|e| YeCryptError::Io(std::io::Error::other(e.to_string())))?;

    let resp = client
        .post(&url)
        .header("Content-Type", "application/timestamp-query")
        .body(req_der)
        .send()
        .map_err(|e| YeCryptError::Io(std::io::Error::other(format!("TSA request failed: {e}"))))?;

    if !resp.status().is_success() {
        return Err(YeCryptError::Network(format!(
            "TSA returned HTTP {}",
            resp.status()
        )));
    }

    let tsr_bytes = resp
        .bytes()
        .map_err(|e| YeCryptError::Network(e.to_string()))?
        .to_vec();

    if tsr_bytes.len() < 16 || tsr_bytes[0] != 0x30 {
        return Err(YeCryptError::InvalidFormat(
            "TSA returned invalid ASN.1 DER TimeStampResp".to_string(),
        ));
    }

    let pki_status = parse_pki_status(&tsr_bytes);
    if let Some(code) = pki_status {
        if code > 1 {
            return Err(YeCryptError::InvalidFormat(format!(
                "TSA rejected timestamp request (PKIStatus={code})"
            )));
        }
    }

    let stamped_at = Utc::now().to_rfc3339();
    let info = Rfc3161TimestampInfo {
        tsa_url: url,
        digest_sha256: digest_hex,
        tsr_base64: B64.encode(&tsr_bytes),
        stamped_at,
        response_size_bytes: tsr_bytes.len(),
        status: match pki_status {
            Some(0) => "granted".to_string(),
            Some(1) => "grantedWithMods".to_string(),
            _ => "received".to_string(),
        },
    };

    if let Some(obj) = doc.as_object_mut() {
        obj.insert(
            "rfc3161Timestamp".to_string(),
            serde_json::to_value(&info)
                .map_err(|e| YeCryptError::Serialization(e.to_string()))?,
        );
    }

    let updated = serde_json::to_string_pretty(&doc)
        .map_err(|e| YeCryptError::Serialization(e.to_string()))?;
    fs::write(path, updated)?;

    Ok(info)
}

#[tauri::command]
pub fn verify_rfc3161_token(sig_path: String) -> Result<Rfc3161VerifyResult, YeCryptError> {
    let path = Path::new(&sig_path);
    if !path.exists() {
        return Err(YeCryptError::InvalidPath(format!(
            "Signature file not found: {sig_path}"
        )));
    }

    let raw = fs::read_to_string(path)?;
    let doc: Value = serde_json::from_str(&raw)
        .map_err(|e| YeCryptError::Serialization(format!("Invalid .yecsig JSON: {e}")))?;

    let ts_val = doc.get("rfc3161Timestamp").ok_or_else(|| {
        YeCryptError::InvalidFormat("This .yecsig file does not contain an RFC 3161 timestamp".to_string())
    })?;

    let info: Rfc3161TimestampInfo = serde_json::from_value(ts_val.clone())
        .map_err(|e| YeCryptError::Serialization(e.to_string()))?;

    let expected_digest = compute_yecsig_digest(&doc)?;
    let expected_hex = hex::encode(expected_digest);
    let tsr_bytes = B64
        .decode(&info.tsr_base64)
        .map_err(|e| YeCryptError::InvalidFormat(format!("Invalid TSR base64: {e}")))?;

    let digest_present_in_tsr = tsr_bytes
        .windows(32)
        .any(|w| w == expected_digest.as_slice());
    let pki_status = parse_pki_status(&tsr_bytes);
    let valid_format = !tsr_bytes.is_empty()
        && tsr_bytes[0] == 0x30
        && expected_hex == info.digest_sha256
        && digest_present_in_tsr
        && pki_status.map(|s| s <= 1).unwrap_or(true);

    let message = if valid_format {
        format!(
            "Valid RFC 3161 timestamp token ({} bytes) bound to SHA-256 {}",
            tsr_bytes.len(),
            &expected_hex[..16]
        )
    } else {
        "Timestamp token digest or ASN.1 structure mismatch".to_string()
    };

    Ok(Rfc3161VerifyResult {
        valid_format,
        tsa_url: info.tsa_url,
        digest_sha256: info.digest_sha256,
        stamped_at: info.stamped_at,
        digest_present_in_tsr,
        tsr_size_bytes: tsr_bytes.len(),
        pki_status,
        message,
    })
}
