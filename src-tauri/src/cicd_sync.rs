//! Direct CI/CD Secret Sync (GitHub Actions / GitLab CI / Cloudflare Workers).
//!
//! Decrypts secrets from Env Vault or API Keys locally in memory and pushes
//! them directly to GitHub Actions Repository Secrets (via NaCl crypto_box_seal),
//! GitLab CI/CD Project Variables, or Cloudflare Workers Secrets.

use std::fs;
use std::path::PathBuf;
use std::sync::Mutex;
use std::time::Duration;

use base64::engine::general_purpose::STANDARD as B64;
use base64::Engine;
use blake2::digest::{consts::U24, Digest};
use blake2::Blake2b;
use rand::RngExt;
use reqwest::blocking::Client;
use serde::{Deserialize, Serialize};
use x25519_dalek::{PublicKey as X25519PublicKey, StaticSecret as X25519StaticSecret};

use crate::env_vault::EnvVault;
use crate::error::{Result, YeCryptError};
use crate::history::OperationHistory;
use crate::vault::KeyVault;
use crate::vault_items::VaultItemVault;

const TARGETS_FILE: &str = "cicd_targets.json";

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CicdTarget {
    pub id: String,
    pub name: String,
    /// "github" | "gitlab" | "cloudflare"
    pub provider: String,
    /// GitHub: "owner/repo", GitLab: "group/project" or numeric ID, Cloudflare: "account_id/script_name"
    pub target_ref: String,
    pub base_url: Option<String>,
    pub last_synced_at: Option<String>,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct CicdKeyResult {
    pub key: String,
    pub ok: bool,
    pub message: String,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct CicdSyncReport {
    pub provider: String,
    pub target_ref: String,
    pub pushed_count: usize,
    pub failed_count: usize,
    pub results: Vec<CicdKeyResult>,
}

pub struct CicdState {
    dir: PathBuf,
    targets: Mutex<Vec<CicdTarget>>,
}

impl CicdState {
    pub fn load(dir: PathBuf) -> Self {
        let p = dir.join(TARGETS_FILE);
        let targets = fs::read_to_string(&p)
            .ok()
            .and_then(|s| serde_json::from_str(&s).ok())
            .unwrap_or_default();
        Self {
            dir,
            targets: Mutex::new(targets),
        }
    }

    fn save(&self, list: &[CicdTarget]) {
        if let Ok(json) = serde_json::to_string_pretty(list) {
            let _ = fs::write(self.dir.join(TARGETS_FILE), json);
        }
    }

    pub fn list(&self) -> Vec<CicdTarget> {
        self.targets.lock().unwrap().clone()
    }
}

// ─────────── Pure-Rust NaCl crypto_box_seal (X25519 + XSalsa20-Poly1305) ───────────

#[inline]
fn qr(s: &mut [u32; 16], a: usize, b: usize, c: usize, d: usize) {
    s[b] ^= s[a].wrapping_add(s[d]).rotate_left(7);
    s[c] ^= s[b].wrapping_add(s[a]).rotate_left(9);
    s[d] ^= s[c].wrapping_add(s[b]).rotate_left(13);
    s[a] ^= s[d].wrapping_add(s[c]).rotate_left(18);
}

fn salsa20_core(input: &[u32; 16], add_input: bool) -> [u32; 16] {
    let mut x = *input;
    for _ in 0..10 {
        qr(&mut x, 0, 4, 8, 12);
        qr(&mut x, 5, 9, 13, 1);
        qr(&mut x, 10, 14, 2, 6);
        qr(&mut x, 15, 3, 7, 11);
        qr(&mut x, 0, 1, 2, 3);
        qr(&mut x, 5, 6, 7, 4);
        qr(&mut x, 10, 11, 8, 9);
        qr(&mut x, 15, 12, 13, 14);
    }
    if add_input {
        for i in 0..16 {
            x[i] = x[i].wrapping_add(input[i]);
        }
    }
    x
}

fn le32(b: &[u8]) -> u32 {
    u32::from_le_bytes([b[0], b[1], b[2], b[3]])
}

fn hsalsa20(key: &[u8; 32], nonce16: &[u8; 16]) -> [u8; 32] {
    let st = [
        0x6170_7865,
        le32(&key[0..4]),
        le32(&key[4..8]),
        le32(&key[8..12]),
        le32(&key[12..16]),
        0x3320_646e,
        le32(&nonce16[0..4]),
        le32(&nonce16[4..8]),
        le32(&nonce16[8..12]),
        le32(&nonce16[12..16]),
        0x7962_2d32,
        le32(&key[16..20]),
        le32(&key[20..24]),
        le32(&key[24..28]),
        le32(&key[28..32]),
        0x6b20_6574,
    ];
    let x = salsa20_core(&st, false);
    let mut out = [0u8; 32];
    for (i, idx) in [0, 5, 10, 15, 6, 7, 8, 9].iter().enumerate() {
        out[i * 4..(i + 1) * 4].copy_from_slice(&x[*idx].to_le_bytes());
    }
    out
}

fn xsalsa20_stream_xor(key: &[u8; 32], nonce24: &[u8; 24], data: &[u8]) -> Vec<u8> {
    let mut n16 = [0u8; 16];
    n16.copy_from_slice(&nonce24[..16]);
    let subkey = hsalsa20(key, &n16);
    let mut out = data.to_vec();
    let mut counter: u64 = 0;
    let mut offset = 0usize;

    while offset < out.len() {
        let ctr_bytes = counter.to_le_bytes();
        let st = [
            0x6170_7865,
            le32(&subkey[0..4]),
            le32(&subkey[4..8]),
            le32(&subkey[8..12]),
            le32(&subkey[12..16]),
            0x3320_646e,
            le32(&nonce24[16..20]),
            le32(&nonce24[20..24]),
            le32(&ctr_bytes[0..4]),
            le32(&ctr_bytes[4..8]),
            0x7962_2d32,
            le32(&subkey[16..20]),
            le32(&subkey[20..24]),
            le32(&subkey[24..28]),
            le32(&subkey[28..32]),
            0x6b20_6574,
        ];
        let blk = salsa20_core(&st, true);
        let mut ks = [0u8; 64];
        for (i, w) in blk.iter().enumerate() {
            ks[i * 4..(i + 1) * 4].copy_from_slice(&w.to_le_bytes());
        }
        let take = (out.len() - offset).min(64);
        for i in 0..take {
            out[offset + i] ^= ks[i];
        }
        offset += take;
        counter += 1;
    }
    out
}

/// Exact 130-bit Poly1305 using 5x26-bit limbs.
fn poly1305_exact(key: &[u8; 32], msg: &[u8]) -> [u8; 16] {
    let r0 = (u32::from_le_bytes(key[0..4].try_into().unwrap())) & 0x03ff_ffff;
    let r1 = (u32::from_le_bytes(key[3..7].try_into().unwrap()) >> 2) & 0x03ff_ff03;
    let r2 = (u32::from_le_bytes(key[6..10].try_into().unwrap()) >> 4) & 0x03ff_c0ff;
    let r3 = (u32::from_le_bytes(key[9..13].try_into().unwrap()) >> 6) & 0x03f0_3fff;
    let r4 = (u32::from_le_bytes(key[12..16].try_into().unwrap()) >> 8) & 0x000f_ffff;

    let s1 = r1 * 5;
    let s2 = r2 * 5;
    let s3 = r3 * 5;
    let s4 = r4 * 5;

    let (mut h0, mut h1, mut h2, mut h3, mut h4): (u32, u32, u32, u32, u32) = (0, 0, 0, 0, 0);

    for chunk in msg.chunks(16) {
        let mut b = [0u8; 17];
        b[..chunk.len()].copy_from_slice(chunk);
        b[chunk.len()] = 1;
        let hibit = if chunk.len() == 16 { 1 << 24 } else { 0 };

        h0 += u32::from_le_bytes(b[0..4].try_into().unwrap()) & 0x03ff_ffff;
        h1 += (u32::from_le_bytes(b[3..7].try_into().unwrap()) >> 2) & 0x03ff_ffff;
        h2 += (u32::from_le_bytes(b[6..10].try_into().unwrap()) >> 4) & 0x03ff_ffff;
        h3 += (u32::from_le_bytes(b[9..13].try_into().unwrap()) >> 6) & 0x03ff_ffff;
        h4 += (u32::from_le_bytes(b[12..16].try_into().unwrap()) >> 8) | hibit;

        let d0 = h0 as u64 * r0 as u64
            + h1 as u64 * s4 as u64
            + h2 as u64 * s3 as u64
            + h3 as u64 * s2 as u64
            + h4 as u64 * s1 as u64;
        let mut d1 = h0 as u64 * r1 as u64
            + h1 as u64 * r0 as u64
            + h2 as u64 * s4 as u64
            + h3 as u64 * s3 as u64
            + h4 as u64 * s2 as u64;
        let mut d2 = h0 as u64 * r2 as u64
            + h1 as u64 * r1 as u64
            + h2 as u64 * r0 as u64
            + h3 as u64 * s4 as u64
            + h4 as u64 * s3 as u64;
        let mut d3 = h0 as u64 * r3 as u64
            + h1 as u64 * r2 as u64
            + h2 as u64 * r1 as u64
            + h3 as u64 * r0 as u64
            + h4 as u64 * s4 as u64;
        let mut d4 = h0 as u64 * r4 as u64
            + h1 as u64 * r3 as u64
            + h2 as u64 * r2 as u64
            + h3 as u64 * r1 as u64
            + h4 as u64 * r0 as u64;

        let mut c = (d0 >> 26) as u32;
        h0 = (d0 as u32) & 0x03ff_ffff;
        d1 += c as u64;
        c = (d1 >> 26) as u32;
        h1 = (d1 as u32) & 0x03ff_ffff;
        d2 += c as u64;
        c = (d2 >> 26) as u32;
        h2 = (d2 as u32) & 0x03ff_ffff;
        d3 += c as u64;
        c = (d3 >> 26) as u32;
        h3 = (d3 as u32) & 0x03ff_ffff;
        d4 += c as u64;
        c = (d4 >> 26) as u32;
        h4 = (d4 as u32) & 0x03ff_ffff;
        h0 += c * 5;
        c = h0 >> 26;
        h0 &= 0x03ff_ffff;
        h1 += c;
    }

    let mut c = h1 >> 26;
    h1 &= 0x03ff_ffff;
    h2 += c;
    c = h2 >> 26;
    h2 &= 0x03ff_ffff;
    h3 += c;
    c = h3 >> 26;
    h3 &= 0x03ff_ffff;
    h4 += c;
    c = h4 >> 26;
    h4 &= 0x03ff_ffff;
    h0 += c * 5;
    c = h0 >> 26;
    h0 &= 0x03ff_ffff;
    h1 += c;

    let mut g0 = h0.wrapping_add(5);
    c = g0 >> 26;
    g0 &= 0x03ff_ffff;
    let mut g1 = h1.wrapping_add(c);
    c = g1 >> 26;
    g1 &= 0x03ff_ffff;
    let mut g2 = h2.wrapping_add(c);
    c = g2 >> 26;
    g2 &= 0x03ff_ffff;
    let mut g3 = h3.wrapping_add(c);
    c = g3 >> 26;
    g3 &= 0x03ff_ffff;
    let mut g4 = h4.wrapping_add(c).wrapping_sub(1 << 26);

    let mask = (g4 >> 31).wrapping_sub(1);
    g0 &= mask;
    g1 &= mask;
    g2 &= mask;
    g3 &= mask;
    g4 &= mask;
    let nmask = !mask;
    h0 = (h0 & nmask) | g0;
    h1 = (h1 & nmask) | g1;
    h2 = (h2 & nmask) | g2;
    h3 = (h3 & nmask) | g3;
    h4 = (h4 & nmask) | g4;

    let f0 = (h0 | (h1 << 26)) as u64 + u32::from_le_bytes(key[16..20].try_into().unwrap()) as u64;
    let f1 = ((h1 >> 6) | (h2 << 20)) as u64
        + u32::from_le_bytes(key[20..24].try_into().unwrap()) as u64
        + (f0 >> 32);
    let f2 = ((h2 >> 12) | (h3 << 14)) as u64
        + u32::from_le_bytes(key[24..28].try_into().unwrap()) as u64
        + (f1 >> 32);
    let f3 = ((h3 >> 18) | (h4 << 8)) as u64
        + u32::from_le_bytes(key[28..32].try_into().unwrap()) as u64
        + (f2 >> 32);

    let mut out = [0u8; 16];
    out[0..4].copy_from_slice(&(f0 as u32).to_le_bytes());
    out[4..8].copy_from_slice(&(f1 as u32).to_le_bytes());
    out[8..12].copy_from_slice(&(f2 as u32).to_le_bytes());
    out[12..16].copy_from_slice(&(f3 as u32).to_le_bytes());
    out
}

fn crypto_box_seal(recipient_pk_bytes: &[u8; 32], plaintext: &[u8]) -> Vec<u8> {
    let mut eph_bytes = [0u8; 32];
    rand::rng().fill(&mut eph_bytes);
    let eph_sk = X25519StaticSecret::from(eph_bytes);
    let eph_pk = X25519PublicKey::from(&eph_sk);
    let recip_pk = X25519PublicKey::from(*recipient_pk_bytes);

    let shared = eph_sk.diffie_hellman(&recip_pk);
    let mut box_key = hsalsa20(shared.as_bytes(), &[0u8; 16]);

    // Nonce = Blake2b-24(eph_pk || recipient_pk)
    let mut hasher = Blake2b::<U24>::new();
    hasher.update(eph_pk.as_bytes());
    hasher.update(recipient_pk_bytes);
    let nonce_bytes: [u8; 24] = hasher.finalize().into();

    // Prepend 32 zero bytes to obtain Poly1305 one-time key + encrypted payload
    let mut padded = vec![0u8; 32 + plaintext.len()];
    padded[32..].copy_from_slice(plaintext);
    let stream = xsalsa20_stream_xor(&box_key, &nonce_bytes, &padded);
    box_key.fill(0);

    let otk: [u8; 32] = stream[..32].try_into().unwrap();
    let ct = &stream[32..];
    let tag = poly1305_exact(&otk, ct);

    let mut sealed = Vec::with_capacity(32 + 16 + ct.len());
    sealed.extend_from_slice(eph_pk.as_bytes());
    sealed.extend_from_slice(&tag);
    sealed.extend_from_slice(ct);
    sealed
}

// ─────────── Provider Push Logic ───────────

fn push_secrets_to_provider(
    provider: &str,
    target_ref: &str,
    base_url: Option<&str>,
    api_token: &str,
    pairs: Vec<(String, String)>,
) -> Result<CicdSyncReport> {
    let client = Client::builder()
        .timeout(Duration::from_secs(30))
        .build()
        .map_err(|e| YeCryptError::PqcError(e.to_string()))?;

    let mut results = Vec::with_capacity(pairs.len());
    let mut pushed_count = 0usize;
    let mut failed_count = 0usize;

    match provider.to_ascii_lowercase().as_str() {
        "github" => {
            let repo = target_ref.trim().trim_matches('/');
            let api_base = base_url
                .map(|s| s.trim_end_matches('/'))
                .filter(|s| !s.is_empty())
                .unwrap_or("https://api.github.com");

            let pk_resp = client
                .get(format!("{api_base}/repos/{repo}/actions/secrets/public-key"))
                .bearer_auth(api_token.trim())
                .header("Accept", "application/vnd.github+json")
                .header("User-Agent", "YeCrypt")
                .send()
                .map_err(|e| YeCryptError::PqcError(format!("GitHub API failed: {e}")))?;
            if !pk_resp.status().is_success() {
                let txt = pk_resp.text().unwrap_or_default();
                return Err(YeCryptError::PqcError(format!("GitHub public-key error: {txt}")));
            }
            let pk_json: serde_json::Value = pk_resp
                .json()
                .map_err(|e| YeCryptError::InvalidFormat(e.to_string()))?;
            let key_id = pk_json["key_id"]
                .as_str()
                .ok_or_else(|| YeCryptError::InvalidFormat("Missing GitHub key_id".into()))?;
            let key_b64 = pk_json["key"]
                .as_str()
                .ok_or_else(|| YeCryptError::InvalidFormat("Missing GitHub public key".into()))?;
            let pk_raw = B64
                .decode(key_b64)
                .map_err(|e| YeCryptError::InvalidFormat(e.to_string()))?;
            let pk_arr: [u8; 32] = pk_raw
                .try_into()
                .map_err(|_| YeCryptError::InvalidKey("Invalid GitHub X25519 key length".into()))?;

            for (k, v) in pairs {
                let sealed = crypto_box_seal(&pk_arr, v.as_bytes());
                let put = client
                    .put(format!("{api_base}/repos/{repo}/actions/secrets/{k}"))
                    .bearer_auth(api_token.trim())
                    .header("Accept", "application/vnd.github+json")
                    .header("User-Agent", "YeCrypt")
                    .json(&serde_json::json!({
                        "encrypted_value": B64.encode(sealed),
                        "key_id": key_id
                    }))
                    .send();
                match put {
                    Ok(r) if r.status().is_success() => {
                        pushed_count += 1;
                        results.push(CicdKeyResult {
                            key: k,
                            ok: true,
                            message: "Synced (sealed with repo public key)".into(),
                        });
                    }
                    Ok(r) => {
                        failed_count += 1;
                        let msg = r.text().unwrap_or_default();
                        results.push(CicdKeyResult {
                            key: k,
                            ok: false,
                            message: msg,
                        });
                    }
                    Err(e) => {
                        failed_count += 1;
                        results.push(CicdKeyResult {
                            key: k,
                            ok: false,
                            message: e.to_string(),
                        });
                    }
                }
            }
        }
        "gitlab" => {
            let api_base = base_url
                .map(|s| s.trim_end_matches('/'))
                .filter(|s| !s.is_empty())
                .unwrap_or("https://gitlab.com");
            let proj = target_ref.trim().trim_matches('/').replace('/', "%2F");

            for (k, v) in pairs {
                let put = client
                    .put(format!("{api_base}/api/v4/projects/{proj}/variables/{k}"))
                    .header("PRIVATE-TOKEN", api_token.trim())
                    .json(&serde_json::json!({
                        "value": v,
                        "masked": true,
                        "protected": false
                    }))
                    .send();
                let final_resp = match put {
                    Ok(r) if r.status().as_u16() == 404 => client
                        .post(format!("{api_base}/api/v4/projects/{proj}/variables"))
                        .header("PRIVATE-TOKEN", api_token.trim())
                        .json(&serde_json::json!({
                            "key": k,
                            "value": v,
                            "masked": true,
                            "protected": false
                        }))
                        .send(),
                    other => other,
                };
                match final_resp {
                    Ok(r) if r.status().is_success() => {
                        pushed_count += 1;
                        results.push(CicdKeyResult {
                            key: k,
                            ok: true,
                            message: "Synced to GitLab CI/CD".into(),
                        });
                    }
                    Ok(r) => {
                        failed_count += 1;
                        results.push(CicdKeyResult {
                            key: k,
                            ok: false,
                            message: r.text().unwrap_or_default(),
                        });
                    }
                    Err(e) => {
                        failed_count += 1;
                        results.push(CicdKeyResult {
                            key: k,
                            ok: false,
                            message: e.to_string(),
                        });
                    }
                }
            }
        }
        "cloudflare" => {
            let parts: Vec<&str> = target_ref.trim().split('/').collect();
            if parts.len() != 2 {
                return Err(YeCryptError::InvalidFormat(
                    "Cloudflare target must be 'account_id/worker_script_name'.".into(),
                ));
            }
            let (account_id, script_name) = (parts[0].trim(), parts[1].trim());
            for (k, v) in pairs {
                let put = client
                    .put(format!(
                        "https://api.cloudflare.com/client/v4/accounts/{account_id}/workers/scripts/{script_name}/secrets"
                    ))
                    .bearer_auth(api_token.trim())
                    .json(&serde_json::json!({
                        "name": k,
                        "text": v,
                        "type": "secret_text"
                    }))
                    .send();
                match put {
                    Ok(r) if r.status().is_success() => {
                        pushed_count += 1;
                        results.push(CicdKeyResult {
                            key: k,
                            ok: true,
                            message: "Synced to Cloudflare Worker".into(),
                        });
                    }
                    Ok(r) => {
                        failed_count += 1;
                        results.push(CicdKeyResult {
                            key: k,
                            ok: false,
                            message: r.text().unwrap_or_default(),
                        });
                    }
                    Err(e) => {
                        failed_count += 1;
                        results.push(CicdKeyResult {
                            key: k,
                            ok: false,
                            message: e.to_string(),
                        });
                    }
                }
            }
        }
        other => {
            return Err(YeCryptError::InvalidFormat(format!(
                "Unsupported CI/CD provider: {other}"
            )));
        }
    }

    Ok(CicdSyncReport {
        provider: provider.to_string(),
        target_ref: target_ref.to_string(),
        pushed_count,
        failed_count,
        results,
    })
}

fn parse_env_pairs(content: &str) -> Vec<(String, String)> {
    let mut out = Vec::new();
    for line in content.lines() {
        let t = line.trim();
        if t.is_empty() || t.starts_with('#') {
            continue;
        }
        if let Some((k, v)) = t.split_once('=') {
            let key = k.trim().trim_start_matches("export ").trim().to_string();
            let val = v.trim().trim_matches('"').trim_matches('\'').to_string();
            if !key.is_empty() {
                out.push((key, val));
            }
        }
    }
    out
}

#[tauri::command]
pub fn list_cicd_targets(state: tauri::State<'_, CicdState>) -> Vec<CicdTarget> {
    state.list()
}

#[tauri::command]
pub fn add_cicd_target(
    state: tauri::State<'_, CicdState>,
    name: String,
    provider: String,
    target_ref: String,
    base_url: Option<String>,
) -> Vec<CicdTarget> {
    let mut guard = state.targets.lock().unwrap();
    guard.push(CicdTarget {
        id: format!("ci_{}", chrono::Utc::now().timestamp_millis()),
        name: if name.trim().is_empty() {
            target_ref.trim().to_string()
        } else {
            name.trim().to_string()
        },
        provider,
        target_ref: target_ref.trim().to_string(),
        base_url: base_url.filter(|s| !s.trim().is_empty()),
        last_synced_at: None,
    });
    state.save(&guard);
    guard.clone()
}

#[tauri::command]
pub fn remove_cicd_target(state: tauri::State<'_, CicdState>, id: String) -> Vec<CicdTarget> {
    let mut guard = state.targets.lock().unwrap();
    guard.retain(|t| t.id != id);
    state.save(&guard);
    guard.clone()
}

#[tauri::command]
#[allow(clippy::too_many_arguments)]
pub async fn sync_env_entry_to_cicd(
    state: tauri::State<'_, CicdState>,
    key_vault: tauri::State<'_, KeyVault>,
    env_vault: tauri::State<'_, EnvVault>,
    history: tauri::State<'_, OperationHistory>,
    target_id: String,
    api_token: String,
    env_entry_id: String,
    key_id: String,
    key_passphrase: Option<String>,
    entry_passphrase: String,
) -> Result<CicdSyncReport> {
    let target = state
        .list()
        .into_iter()
        .find(|t| t.id == target_id)
        .ok_or_else(|| YeCryptError::InvalidKey("CI/CD target not found.".into()))?;
    let key_rec = key_vault.get(&key_id)?;
    let dec = env_vault.decrypt_entry(
        &env_entry_id,
        &key_rec,
        key_passphrase.as_deref(),
        &entry_passphrase,
    )?;
    let pairs = parse_env_pairs(&dec.content);
    if pairs.is_empty() {
        return Err(YeCryptError::InvalidFormat(
            "No KEY=VALUE variables found in this Env Vault entry.".into(),
        ));
    }

    let hist = history.inner().clone();
    let t_clone = target.clone();
    let report = tauri::async_runtime::spawn_blocking(move || {
        push_secrets_to_provider(
            &t_clone.provider,
            &t_clone.target_ref,
            t_clone.base_url.as_deref(),
            &api_token,
            pairs,
        )
    })
    .await
    .map_err(|e| YeCryptError::PqcError(e.to_string()))??;

    {
        let now = chrono::Local::now().format("%Y-%m-%d %H:%M:%S").to_string();
        let mut guard = state.targets.lock().unwrap();
        if let Some(slot) = guard.iter_mut().find(|t| t.id == target_id) {
            slot.last_synced_at = Some(now);
        }
        state.save(&guard);
    }

    hist.record(
        "CI/CD Secret Sync",
        &target.target_ref,
        None,
        &format!(
            "{} · {} synced, {} failed",
            target.provider, report.pushed_count, report.failed_count
        ),
    );

    Ok(report)
}

#[tauri::command]
#[allow(clippy::too_many_arguments)]
pub async fn sync_api_key_to_cicd(
    state: tauri::State<'_, CicdState>,
    key_vault: tauri::State<'_, KeyVault>,
    items_vault: tauri::State<'_, VaultItemVault>,
    history: tauri::State<'_, OperationHistory>,
    target_id: String,
    api_token: String,
    item_id: String,
    secret_name: String,
    key_id: String,
    key_passphrase: Option<String>,
    item_passphrase: String,
) -> Result<CicdSyncReport> {
    if secret_name.trim().is_empty() {
        return Err(YeCryptError::InvalidFormat("Secret name cannot be empty.".into()));
    }
    let target = state
        .list()
        .into_iter()
        .find(|t| t.id == target_id)
        .ok_or_else(|| YeCryptError::InvalidKey("CI/CD target not found.".into()))?;
    let key_rec = key_vault.get(&key_id)?;
    let dec = items_vault.decrypt_item(
        &item_id,
        &key_rec,
        key_passphrase.as_deref(),
        &item_passphrase,
    )?;

    let fields_val = serde_json::to_value(&dec.fields).unwrap_or(serde_json::Value::Null);
    let secret_val = ["apiKey", "secretToken", "secretKey", "token", "key", "value"]
        .iter()
        .find_map(|k| fields_val.get(*k).and_then(|v| v.as_str()).filter(|s| !s.trim().is_empty()))
        .map(|s| s.to_string())
        .unwrap_or(dec.notes);
    if secret_val.trim().is_empty() {
        return Err(YeCryptError::InvalidFormat("No secret value found in selected item.".into()));
    }

    let hist = history.inner().clone();
    let t_clone = target.clone();
    let pairs = vec![(secret_name.trim().to_string(), secret_val)];
    let report = tauri::async_runtime::spawn_blocking(move || {
        push_secrets_to_provider(
            &t_clone.provider,
            &t_clone.target_ref,
            t_clone.base_url.as_deref(),
            &api_token,
            pairs,
        )
    })
    .await
    .map_err(|e| YeCryptError::PqcError(e.to_string()))??;

    hist.record(
        "CI/CD Secret Sync",
        &target.target_ref,
        None,
        &format!("{} · {}", target.provider, secret_name.trim()),
    );

    Ok(report)
}
