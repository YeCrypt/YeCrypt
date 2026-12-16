use std::collections::HashSet;

use base64::{engine::general_purpose::URL_SAFE_NO_PAD as B64URL, Engine as _};
use rand::rngs::SysRng;
use rand_core::{Rng as _, UnwrapErr};
use sha3::{Digest, Sha3_256};
use zeroize::Zeroizing;

use crate::error::{Result, YeCryptError};

const SHARE_PREFIX: &str = "YESSS1";

#[inline]
fn gf_add(a: u8, b: u8) -> u8 {
    a ^ b
}

#[inline]
fn gf_mul(mut a: u8, mut b: u8) -> u8 {
    let mut p: u8 = 0;
    for _ in 0..8 {
        if (b & 1) != 0 {
            p ^= a;
        }
        let hi_bit = (a & 0x80) != 0;
        a <<= 1;
        if hi_bit {
            a ^= 0x1b; // x^8 + x^4 + x^3 + x + 1
        }
        b >>= 1;
    }
    p
}

fn gf_pow(mut base: u8, mut exp: u8) -> u8 {
    let mut res: u8 = 1;
    while exp > 0 {
        if (exp & 1) != 0 {
            res = gf_mul(res, base);
        }
        base = gf_mul(base, base);
        exp >>= 1;
    }
    res
}

#[inline]
fn gf_inv(a: u8) -> u8 {
    if a == 0 {
        0
    } else {
        gf_pow(a, 254)
    }
}

#[inline]
fn gf_div(a: u8, b: u8) -> u8 {
    gf_mul(a, gf_inv(b))
}

fn share_checksum(threshold: u8, total: u8, index: u8, payload: &[u8]) -> [u8; 4] {
    let mut h = Sha3_256::new();
    h.update(SHARE_PREFIX.as_bytes());
    h.update([threshold, total, index]);
    h.update(payload);
    let digest = h.finalize();
    let mut out = [0u8; 4];
    out.copy_from_slice(&digest[..4]);
    out
}

/// Splits a UTF-8 secret into `total` shares requiring `threshold` shares to reconstruct.
pub fn split_secret(secret: &str, threshold: u8, total: u8) -> Result<Vec<String>> {
    if secret.is_empty() {
        return Err(YeCryptError::InvalidKey("Secret cannot be empty".into()));
    }
    if threshold < 2 || threshold > total {
        return Err(YeCryptError::InvalidKey(
            "Threshold K must satisfy 2 <= K <= N".into(),
        ));
    }

    let secret_bytes = secret.as_bytes();
    let mut rng = UnwrapErr(SysRng);

    let mut raw_shares: Vec<Vec<u8>> = (0..total)
        .map(|_| Vec::with_capacity(secret_bytes.len()))
        .collect();

    let mut coeffs = Zeroizing::new(vec![0u8; threshold as usize]);
    for &byte in secret_bytes {
        coeffs[0] = byte;
        rng.fill_bytes(&mut coeffs[1..]);

        for i in 1..=total {
            // Horner's method evaluation at x = i
            let x = i;
            let mut y: u8 = 0;
            for &c in coeffs.iter().rev() {
                y = gf_add(gf_mul(y, x), c);
            }
            raw_shares[(i - 1) as usize].push(y);
        }
    }

    let mut encoded = Vec::with_capacity(total as usize);
    for (idx_zero, payload) in raw_shares.into_iter().enumerate() {
        let index = (idx_zero + 1) as u8;
        let chk = share_checksum(threshold, total, index, &payload);
        let mut combined = Zeroizing::new(Vec::with_capacity(payload.len() + 4));
        combined.extend_from_slice(&payload);
        combined.extend_from_slice(&chk);
        encoded.push(format!(
            "{SHARE_PREFIX}-{threshold}-{total}-{index}-{}",
            B64URL.encode(combined.as_slice())
        ));
    }

    Ok(encoded)
}

struct ParsedShare {
    threshold: u8,
    total: u8,
    index: u8,
    payload: Zeroizing<Vec<u8>>,
}

fn parse_share(raw: &str) -> Result<ParsedShare> {
    let parts: Vec<&str> = raw.trim().splitn(5, '-').collect();
    if parts.len() != 5 || parts[0] != SHARE_PREFIX {
        return Err(YeCryptError::InvalidFormat(
            "Invalid Shamir share format (expected YESSS1-K-N-I-...)".into(),
        ));
    }
    let threshold: u8 = parts[1]
        .parse()
        .map_err(|_| YeCryptError::InvalidFormat("Invalid share threshold".into()))?;
    let total: u8 = parts[2]
        .parse()
        .map_err(|_| YeCryptError::InvalidFormat("Invalid share total".into()))?;
    let index: u8 = parts[3]
        .parse()
        .map_err(|_| YeCryptError::InvalidFormat("Invalid share index".into()))?;

    if index == 0 || index > total || threshold < 2 || threshold > total {
        return Err(YeCryptError::InvalidFormat("Invalid share parameters".into()));
    }

    let decoded = B64URL
        .decode(parts[4])
        .map_err(|e| YeCryptError::InvalidFormat(format!("Invalid share Base64: {e}")))?;
    if decoded.len() < 5 {
        return Err(YeCryptError::InvalidFormat("Share payload too short".into()));
    }

    let split_at = decoded.len() - 4;
    let payload = Zeroizing::new(decoded[..split_at].to_vec());
    let expected_chk = share_checksum(threshold, total, index, &payload);
    if &decoded[split_at..] != expected_chk.as_slice() {
        return Err(YeCryptError::AuthenticationFailed);
    }

    Ok(ParsedShare {
        threshold,
        total,
        index,
        payload,
    })
}

/// Reconstructs the original secret from at least `K` valid Shamir shares using Lagrange interpolation at x = 0.
pub fn combine_shares(shares: &[String]) -> Result<String> {
    if shares.is_empty() {
        return Err(YeCryptError::InvalidKey("Provide at least K shares".into()));
    }

    let mut parsed = Vec::with_capacity(shares.len());
    let mut seen_indices = HashSet::new();
    for s in shares {
        if s.trim().is_empty() {
            continue;
        }
        let p = parse_share(s)?;
        if !seen_indices.insert(p.index) {
            return Err(YeCryptError::InvalidFormat(format!(
                "Duplicate share index: {}",
                p.index
            )));
        }
        parsed.push(p);
    }

    if parsed.is_empty() {
        return Err(YeCryptError::InvalidKey("No valid shares provided".into()));
    }

    let k = parsed[0].threshold as usize;
    let n = parsed[0].total;
    let len = parsed[0].payload.len();

    for p in &parsed {
        if p.threshold as usize != k || p.total != n || p.payload.len() != len {
            return Err(YeCryptError::InvalidFormat(
                "Shares do not belong to the same secret group".into(),
            ));
        }
    }

    if parsed.len() < k {
        return Err(YeCryptError::InvalidKey(format!(
            "Need at least {k} shares to reconstruct (got {})",
            parsed.len()
        )));
    }

    let subset = &parsed[..k];
    let mut out = Zeroizing::new(vec![0u8; len]);

    for byte_idx in 0..len {
        let mut acc: u8 = 0;
        for (j, sj) in subset.iter().enumerate() {
            let xj = sj.index;
            let yj = sj.payload[byte_idx];

            let mut basis: u8 = 1;
            for (m, sm) in subset.iter().enumerate() {
                if m == j {
                    continue;
                }
                let xm = sm.index;
                // Lagrange basis at x = 0: xm / (xm ^ xj)
                basis = gf_mul(basis, gf_div(xm, gf_add(xm, xj)));
            }
            acc = gf_add(acc, gf_mul(yj, basis));
        }
        out[byte_idx] = acc;
    }

    String::from_utf8(out.to_vec())
        .map_err(|_| YeCryptError::InvalidFormat("Reconstructed bytes are not valid UTF-8".into()))
}
