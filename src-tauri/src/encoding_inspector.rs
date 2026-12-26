//! Offline Encoding Converter & Payload Inspector (UTF-8 / Hex / Base64 / Base64URL / Bech32).
//!
//! Converts and inspects strings, hashes, public keys, and binary payloads 100%
//! locally without ever pasting sensitive material into third-party web tools.

use base64::engine::general_purpose::{STANDARD as B64_STD, URL_SAFE_NO_PAD as B64_URL};
use base64::Engine;
use serde::Serialize;
use sha2::{Digest, Sha256};
use sha3::Sha3_256;

use crate::error::{Result, YeCryptError};

const BECH32_CHARSET: &[u8; 32] = b"qpzry9x8gf2tvdw0s3jn54khce6mua7l";
const BECH32_CONST: u32 = 1;
const BECH32M_CONST: u32 = 0x2bc8_30a3;

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct EncodingInspectResult {
    pub detected_format: String,
    pub byte_length: usize,
    pub bit_length: usize,
    pub utf8_valid: bool,
    pub utf8_text: String,
    pub hex: String,
    pub hex_upper: String,
    pub base64: String,
    pub base64_url: String,
    pub bech32: String,
    pub bech32_hrp: String,
    pub blake3: String,
    pub sha256: String,
    pub sha3_256: String,
    pub hex_dump: String,
}

fn bech32_polymod(values: &[u8]) -> u32 {
    const GEN: [u32; 5] = [0x3b6a_57b2, 0x2650_8e6d, 0x1ea1_19fa, 0x3d42_33dd, 0x2a14_62b3];
    let mut chk = 1u32;
    for &v in values {
        let top = chk >> 25;
        chk = ((chk & 0x01ff_ffff) << 5) ^ (v as u32);
        for (i, &g) in GEN.iter().enumerate() {
            if (top >> i) & 1 != 0 {
                chk ^= g;
            }
        }
    }
    chk
}

fn bech32_hrp_expand(hrp: &str) -> Vec<u8> {
    let mut out = Vec::with_capacity(hrp.len() * 2 + 1);
    for b in hrp.bytes() {
        out.push(b >> 5);
    }
    out.push(0);
    for b in hrp.bytes() {
        out.push(b & 31);
    }
    out
}

fn convert_bits(data: &[u8], from_bits: u32, to_bits: u32, pad: bool) -> Option<Vec<u8>> {
    let mut acc = 0u32;
    let mut bits = 0u32;
    let mut out = Vec::new();
    let maxv = (1u32 << to_bits) - 1;
    for &val in data {
        let v = val as u32;
        if (v >> from_bits) != 0 {
            return None;
        }
        acc = (acc << from_bits) | v;
        bits += from_bits;
        while bits >= to_bits {
            bits -= to_bits;
            out.push(((acc >> bits) & maxv) as u8);
        }
    }
    if pad {
        if bits > 0 {
            out.push(((acc << (to_bits - bits)) & maxv) as u8);
        }
    } else if bits >= from_bits || ((acc << (to_bits - bits)) & maxv) != 0 {
        return None;
    }
    Some(out)
}

fn encode_bech32(hrp: &str, bytes: &[u8]) -> Result<String> {
    let clean_hrp: String = hrp
        .trim()
        .to_ascii_lowercase()
        .chars()
        .filter(|c| c.is_ascii_alphanumeric() || *c == '-' || *c == '_')
        .collect();
    let hrp_use = if clean_hrp.is_empty() {
        "yec".to_string()
    } else {
        clean_hrp
    };
    let data5 = convert_bits(bytes, 8, 5, true)
        .ok_or_else(|| YeCryptError::InvalidFormat("Bech32 bit conversion failed".into()))?;
    let mut values = bech32_hrp_expand(&hrp_use);
    values.extend_from_slice(&data5);
    values.extend_from_slice(&[0u8; 6]);
    let polymod = bech32_polymod(&values) ^ BECH32_CONST;
    let mut out = format!("{hrp_use}1");
    for d in data5 {
        out.push(BECH32_CHARSET[d as usize] as char);
    }
    for i in 0..6 {
        let c = ((polymod >> (5 * (5 - i))) & 31) as usize;
        out.push(BECH32_CHARSET[c] as char);
    }
    Ok(out)
}

fn decode_bech32(input: &str) -> Option<(String, Vec<u8>, &'static str)> {
    let s = input.trim();
    if s.len() < 8 || s.chars().any(|c| !c.is_ascii()) {
        return None;
    }
    let has_lower = s.chars().any(|c| c.is_ascii_lowercase());
    let has_upper = s.chars().any(|c| c.is_ascii_uppercase());
    if has_lower && has_upper {
        return None;
    }
    let lower = s.to_ascii_lowercase();
    let pos = lower.rfind('1')?;
    if pos == 0 || pos + 7 > lower.len() {
        return None;
    }
    let hrp = &lower[..pos];
    let data_part = &lower[pos + 1..];
    let mut data5 = Vec::with_capacity(data_part.len());
    for b in data_part.bytes() {
        let idx = BECH32_CHARSET.iter().position(|&c| c == b)? as u8;
        data5.push(idx);
    }
    let mut values = bech32_hrp_expand(hrp);
    values.extend_from_slice(&data5);
    let check = bech32_polymod(&values);
    let variant = match check {
        BECH32_CONST => "bech32",
        BECH32M_CONST => "bech32m",
        _ => return None,
    };
    let payload5 = &data5[..data5.len() - 6];
    let bytes = convert_bits(payload5, 5, 8, false)?;
    Some((hrp.to_string(), bytes, variant))
}

fn decode_base64_any(s: &str) -> Option<Vec<u8>> {
    let clean: String = s.chars().filter(|c| !c.is_whitespace()).collect();
    if clean.is_empty() {
        return None;
    }
    if let Ok(b) = B64_STD.decode(&clean) {
        return Some(b);
    }
    let unpadded = clean.trim_end_matches('=');
    B64_URL.decode(unpadded).ok()
}

fn format_hex_dump(bytes: &[u8]) -> String {
    let limit = bytes.len().min(512);
    let mut lines = Vec::new();
    for (row, chunk) in bytes[..limit].chunks(16).enumerate() {
        let offset = row * 16;
        let hex_cols: Vec<String> = (0..16)
            .map(|i| {
                chunk
                    .get(i)
                    .map(|b| format!("{b:02x}"))
                    .unwrap_or_else(|| "  ".into())
            })
            .collect();
        let ascii: String = chunk
            .iter()
            .map(|&b| {
                if (0x20..=0x7E).contains(&b) {
                    b as char
                } else {
                    '.'
                }
            })
            .collect();
        lines.push(format!("{offset:08x}  {}  |{ascii}|", hex_cols.join(" ")));
    }
    if bytes.len() > limit {
        lines.push(format!("... ({} more bytes omitted)", bytes.len() - limit));
    }
    lines.join("\n")
}

pub fn inspect_encoding_internal(
    input: &str,
    input_format: &str,
    bech32_hrp: &str,
) -> Result<EncodingInspectResult> {
    let trimmed = input.trim();
    let (bytes, detected_format, effective_hrp) = match input_format.to_ascii_lowercase().as_str() {
        "hex" => {
            let clean: String = trimmed.chars().filter(|c| !c.is_whitespace()).collect();
            let clean = clean.strip_prefix("0x").unwrap_or(&clean);
            let b = hex::decode(clean)
                .map_err(|e| YeCryptError::InvalidFormat(format!("Invalid Hex: {e}")))?;
            (b, "hex".to_string(), bech32_hrp.to_string())
        }
        "base64" => {
            let clean: String = trimmed.chars().filter(|c| !c.is_whitespace()).collect();
            let b = B64_STD
                .decode(&clean)
                .map_err(|e| YeCryptError::InvalidFormat(format!("Invalid Base64: {e}")))?;
            (b, "base64".to_string(), bech32_hrp.to_string())
        }
        "base64url" => {
            let clean: String = trimmed.chars().filter(|c| !c.is_whitespace()).collect();
            let b = B64_URL
                .decode(clean.trim_end_matches('='))
                .map_err(|e| YeCryptError::InvalidFormat(format!("Invalid Base64URL: {e}")))?;
            (b, "base64url".to_string(), bech32_hrp.to_string())
        }
        "bech32" => {
            let (hrp, b, var) = decode_bech32(trimmed)
                .ok_or_else(|| YeCryptError::InvalidFormat("Invalid Bech32 / Bech32m string.".into()))?;
            (b, var.to_string(), hrp)
        }
        "utf8" => (input.as_bytes().to_vec(), "utf8".to_string(), bech32_hrp.to_string()),
        _ => {
            // Auto-detect
            if let Some((hrp, b, var)) = decode_bech32(trimmed) {
                (b, var.to_string(), hrp)
            } else {
                let hex_clean: String = trimmed.chars().filter(|c| !c.is_whitespace()).collect();
                let hex_body = hex_clean.strip_prefix("0x").unwrap_or(&hex_clean);
                if hex_body.len() >= 4
                    && hex_body.len() % 2 == 0
                    && hex_body.chars().all(|c| c.is_ascii_hexdigit())
                {
                    (hex::decode(hex_body).unwrap(), "hex".to_string(), bech32_hrp.to_string())
                } else if trimmed.len() >= 8
                    && !trimmed.contains(' ')
                    && (trimmed.ends_with('=') || trimmed.contains('+') || trimmed.contains('/') || trimmed.contains('_') || trimmed.contains('-'))
                {
                    if let Some(b) = decode_base64_any(trimmed) {
                        (b, "base64".to_string(), bech32_hrp.to_string())
                    } else {
                        (input.as_bytes().to_vec(), "utf8".to_string(), bech32_hrp.to_string())
                    }
                } else {
                    (input.as_bytes().to_vec(), "utf8".to_string(), bech32_hrp.to_string())
                }
            }
        }
    };

    let utf8_valid = std::str::from_utf8(&bytes).is_ok();
    let utf8_text = String::from_utf8_lossy(&bytes).into_owned();
    let hex_str = hex::encode(&bytes);
    let hex_upper = hex_str.to_ascii_uppercase();
    let base64 = B64_STD.encode(&bytes);
    let base64_url = B64_URL.encode(&bytes);
    let hrp_out = if effective_hrp.trim().is_empty() {
        "yec"
    } else {
        effective_hrp.trim()
    };
    let bech32 = encode_bech32(hrp_out, &bytes)?;

    let blake3 = blake3::hash(&bytes).to_hex().to_string();
    let sha256 = hex::encode(Sha256::digest(&bytes));
    let sha3_256 = hex::encode(Sha3_256::digest(&bytes));
    let hex_dump = format_hex_dump(&bytes);

    Ok(EncodingInspectResult {
        detected_format,
        byte_length: bytes.len(),
        bit_length: bytes.len() * 8,
        utf8_valid,
        utf8_text,
        hex: hex_str,
        hex_upper,
        base64,
        base64_url,
        bech32,
        bech32_hrp: hrp_out.to_ascii_lowercase(),
        blake3,
        sha256,
        sha3_256,
        hex_dump,
    })
}

#[tauri::command]
pub fn inspect_encoding_payload(
    input: String,
    input_format: Option<String>,
    bech32_hrp: Option<String>,
) -> Result<EncodingInspectResult> {
    inspect_encoding_internal(
        &input,
        input_format.as_deref().unwrap_or("auto"),
        bech32_hrp.as_deref().unwrap_or("yec"),
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn roundtrips_utf8_hex_base64_and_bech32() {
        let rep = inspect_encoding_internal("YeCrypt PQC", "utf8", "yec").unwrap();
        assert_eq!(rep.hex, "5965437279707420505143");
        let from_b32 = inspect_encoding_internal(&rep.bech32, "bech32", "yec").unwrap();
        assert_eq!(from_b32.utf8_text, "YeCrypt PQC");
        assert_eq!(from_b32.bech32_hrp, "yec");
    }
}
