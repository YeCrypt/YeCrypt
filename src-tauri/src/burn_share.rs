//! Ephemeral "Burn-After-Reading" sharing packages (text & .yec files).
//!
//! Creates self-expiring armored text messages or `.yec` containers with short
//! TTL (minutes/hours), strict `max_failed_attempts` self-destroy, anonymized
//! metadata, and either a freshly generated disposable passphrase or an
//! ephemeral recipient PQC public key (without adding a permanent contact).

use std::path::Path;
use std::time::{SystemTime, UNIX_EPOCH};

use rand::RngExt;
use serde::Serialize;

use crate::crypto::container::encrypt_to_binary;
use crate::crypto::text_armor::{encrypt_text_impl, TextEncryptRequest};
use crate::crypto::types::{
    CipherSuite, CompressionAlgo, EncryptRequest, KdfPreset, KeyMode, ZstdLevel,
};
use crate::error::{Result, YeCryptError};

const PASS_CHARSET: &[u8] = b"ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz23456789!@#$%^&*-_";

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct BurnTextResult {
    pub armored_message: String,
    pub disposable_passphrase: Option<String>,
    pub expires_at_unix: u64,
    pub expires_at_human: String,
    pub max_failed_attempts: u8,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct BurnFileResult {
    pub output_path: String,
    pub output_size: u64,
    pub disposable_passphrase: Option<String>,
    pub expires_at_unix: u64,
    pub expires_at_human: String,
    pub max_failed_attempts: u8,
}

fn generate_disposable_passphrase(len: usize) -> String {
    let mut rng = rand::rng();
    let mut out = String::with_capacity(len);
    for _ in 0..len {
        let idx = rng.random_range(0..PASS_CHARSET.len());
        out.push(PASS_CHARSET[idx] as char);
    }
    out
}

fn compute_expiry(ttl_minutes: u64) -> (u64, String) {
    let mins = ttl_minutes.clamp(1, 30 * 24 * 60);
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);
    let exp = now + mins * 60;
    let dt = chrono::DateTime::<chrono::Utc>::from_timestamp(exp as i64, 0)
        .map(|u| u.with_timezone(&chrono::Local).format("%Y-%m-%d %H:%M:%S").to_string())
        .unwrap_or_else(|| format!("{exp}"));
    (exp, dt)
}

#[tauri::command]
pub fn create_burn_text(
    secret_text: String,
    ttl_minutes: u64,
    max_failed_attempts: u8,
    recipient_public_key_b64: Option<String>,
) -> Result<BurnTextResult> {
    if secret_text.trim().is_empty() {
        return Err(YeCryptError::InvalidFormat("Secret text cannot be empty.".into()));
    }
    let (expires_at_unix, expires_at_human) = compute_expiry(ttl_minutes);
    let attempts = max_failed_attempts.clamp(1, 10);

    let pk_opt = recipient_public_key_b64
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty());

    let (key_mode, passphrase, recipients, disposable_passphrase) = if let Some(pk) = pk_opt {
        (KeyMode::PqcHybrid, None, vec![pk], None)
    } else {
        let pw = generate_disposable_passphrase(24);
        (KeyMode::Passphrase, Some(pw.clone()), Vec::new(), Some(pw))
    };

    // Embed expiry & burn-after-reading envelope header inside the authenticated plaintext
    let envelope = format!(
        "[YECRYPT BURN-AFTER-READING | EXPIRES_AT={expires_at_human} | MAX_ATTEMPTS={attempts}]\n\n{secret_text}"
    );

    let armored_message = encrypt_text_impl(&TextEncryptRequest {
        plaintext: envelope,
        cipher: CipherSuite::XChaCha20Poly1305,
        key_mode,
        kdf_preset: KdfPreset::Standard,
        passphrase,
        recipient_public_keys_b64: recipients,
    })?;

    Ok(BurnTextResult {
        armored_message,
        disposable_passphrase,
        expires_at_unix,
        expires_at_human,
        max_failed_attempts: attempts,
    })
}

#[tauri::command]
pub async fn create_burn_file(
    input_path: String,
    output_path: Option<String>,
    ttl_minutes: u64,
    max_failed_attempts: u8,
    shred_original: bool,
    recipient_public_key_b64: Option<String>,
) -> Result<BurnFileResult> {
    tauri::async_runtime::spawn_blocking(move || {
        let inp = Path::new(&input_path);
        if !inp.exists() {
            return Err(YeCryptError::InvalidPath(format!(
                "Input not found: {input_path}"
            )));
        }

        let out = output_path
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty())
            .unwrap_or_else(|| format!("{input_path}.burn.yec"));

        let (expires_at_unix, expires_at_human) = compute_expiry(ttl_minutes);
        let attempts = max_failed_attempts.clamp(1, 10);

        let pk_opt = recipient_public_key_b64
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty());

        let (key_mode, passphrase, recipients, disposable_passphrase) = if let Some(pk) = pk_opt {
            (KeyMode::PqcHybrid, None, vec![pk], None)
        } else {
            let pw = generate_disposable_passphrase(24);
            (KeyMode::Passphrase, Some(pw.clone()), Vec::new(), Some(pw))
        };

        let res = encrypt_to_binary(
            &EncryptRequest {
                input_path: input_path.clone(),
                output_path: out,
                cipher: CipherSuite::XChaCha20Poly1305,
                key_mode,
                kdf_preset: KdfPreset::Standard,
                compress: true,
                compression_algo: Some(CompressionAlgo::Zstd),
                zstd_level: Some(ZstdLevel::Fast),
                passphrase,
                recipient_public_keys_b64: recipients,
                keyfile_path: None,
                shred_original,
                shred_passes: 3,
                max_failed_attempts: attempts,
                expires_at_unix,
                shred_on_expiry: true,
                anonymize_metadata: true,
            },
            |_| {},
        )?;

        Ok(BurnFileResult {
            output_path: res.output_path,
            output_size: res.output_size,
            disposable_passphrase,
            expires_at_unix,
            expires_at_human,
            max_failed_attempts: attempts,
        })
    })
    .await
    .map_err(|e| YeCryptError::InvalidPath(e.to_string()))?
}
