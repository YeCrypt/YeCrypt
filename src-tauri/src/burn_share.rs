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
use tauri::{AppHandle, Manager};

use crate::cloud_sync::{cloud_drop_upload_and_link, CloudProvider, CloudSyncStore};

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
    pub watermark_code: Option<String>,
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
    app: AppHandle,
    secret_text: String,
    ttl_minutes: u64,
    max_failed_attempts: u8,
    recipient_public_key_b64: Option<String>,
    recipient_label: Option<String>,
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

    let (payload_body, watermark_code) = if let Some(lbl) = recipient_label
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        let canary_state = app.try_state::<crate::canary::CanaryState>();
        let (wm_text, code) = crate::canary::apply_recipient_watermark(
            canary_state.as_deref(),
            &secret_text,
            lbl,
            "burn_text",
        );
        (wm_text, Some(code))
    } else {
        (secret_text, None)
    };

    // Embed expiry & burn-after-reading envelope header inside the authenticated plaintext
    let envelope = format!(
        "[YECRYPT BURN-AFTER-READING | EXPIRES_AT={expires_at_human} | MAX_ATTEMPTS={attempts}]\n\n{payload_body}"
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
        watermark_code,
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

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct CloudDropResult {
    pub provider: CloudProvider,
    pub share_url: String,
    pub link_kind: String,
    pub remote_path: String,
    pub file_name: String,
    pub output_size: u64,
    pub blake3: String,
    pub disposable_passphrase: Option<String>,
    pub expires_at_unix: u64,
    pub expires_at_human: String,
    pub max_failed_attempts: u8,
    pub watermark_code: Option<String>,
}

#[tauri::command]
#[allow(clippy::too_many_arguments)]
pub async fn create_cloud_drop(
    app: AppHandle,
    provider: CloudProvider,
    mode: String,
    secret_text: Option<String>,
    input_path: Option<String>,
    ttl_minutes: u64,
    max_failed_attempts: u8,
    shred_original: bool,
    recipient_public_key_b64: Option<String>,
    recipient_label: Option<String>,
) -> Result<CloudDropResult> {
    tauri::async_runtime::spawn_blocking(move || {
        let store = app
            .try_state::<CloudSyncStore>()
            .ok_or_else(|| YeCryptError::InvalidKey("Cloud Sync store not loaded.".into()))?;

        let (expires_at_unix, expires_at_human) = compute_expiry(ttl_minutes);
        let ttl_secs = ttl_minutes.clamp(1, 7 * 24 * 60) * 60;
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

        let nonce: u32 = rand::rng().random();
        let ts = chrono::Utc::now().format("%Y%m%d-%H%M%S");
        let temp_dir = std::env::temp_dir().join(format!("yecrypt_drop_{ts}_{nonce:08x}"));
        std::fs::create_dir_all(&temp_dir)?;

        let mut watermark_code: Option<String> = None;
        let (src_path, temp_plain_created, remote_file_name) = if mode == "text" {
            let txt = secret_text.unwrap_or_default();
            if txt.trim().is_empty() {
                let _ = std::fs::remove_dir_all(&temp_dir);
                return Err(YeCryptError::InvalidFormat("Secret text cannot be empty.".into()));
            }
            let body_txt = if let Some(lbl) = recipient_label
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
            {
                let canary_state = app.try_state::<crate::canary::CanaryState>();
                let (wm_text, code) = crate::canary::apply_recipient_watermark(
                    canary_state.as_deref(),
                    &txt,
                    lbl,
                    "cloud_drop",
                );
                watermark_code = Some(code);
                wm_text
            } else {
                txt
            };
            let plain_path = temp_dir.join("secret-drop.txt");
            let envelope = format!(
                "[YECRYPT CLOUD DROP | EXPIRES_AT={expires_at_human} | MAX_ATTEMPTS={attempts}]\n\n{body_txt}"
            );
            std::fs::write(&plain_path, envelope.as_bytes())?;
            (
                plain_path.to_string_lossy().to_string(),
                true,
                format!("drop-{ts}-{nonce:06x}.burn.yec"),
            )
        } else {
            let inp_str = input_path
                .map(|s| s.trim().to_string())
                .filter(|s| !s.is_empty())
                .ok_or_else(|| YeCryptError::InvalidPath("Select a file or folder first.".into()))?;
            let inp = Path::new(&inp_str);
            if !inp.exists() {
                let _ = std::fs::remove_dir_all(&temp_dir);
                return Err(YeCryptError::InvalidPath(format!("Input not found: {inp_str}")));
            }
            let stem = inp
                .file_stem()
                .and_then(|s| s.to_str())
                .unwrap_or("payload")
                .chars()
                .map(|c| if c.is_ascii_alphanumeric() || c == '-' || c == '_' { c } else { '_' })
                .collect::<String>();
            (
                inp_str,
                false,
                format!("{stem}-{ts}-{nonce:06x}.burn.yec"),
            )
        };

        let out_path = temp_dir.join(&remote_file_name);
        let out_str = out_path.to_string_lossy().to_string();

        let enc_res = encrypt_to_binary(
            &EncryptRequest {
                input_path: src_path,
                output_path: out_str.clone(),
                cipher: CipherSuite::XChaCha20Poly1305,
                key_mode,
                kdf_preset: KdfPreset::Standard,
                compress: true,
                compression_algo: Some(CompressionAlgo::Zstd),
                zstd_level: Some(ZstdLevel::Fast),
                passphrase,
                recipient_public_keys_b64: recipients,
                keyfile_path: None,
                shred_original: temp_plain_created || shred_original,
                shred_passes: 3,
                max_failed_attempts: attempts,
                expires_at_unix,
                shred_on_expiry: true,
                anonymize_metadata: true,
            },
            |_| {},
        );

        if let Err(e) = enc_res {
            let _ = std::fs::remove_dir_all(&temp_dir);
            return Err(e);
        }

        let bytes = std::fs::read(&out_path)?;
        let blake3_hex = blake3::hash(&bytes).to_hex().to_string();
        let output_size = bytes.len() as u64;
        let _ = std::fs::remove_dir_all(&temp_dir);

        let link = cloud_drop_upload_and_link(&store, provider, &remote_file_name, bytes, ttl_secs)?;

        crate::notify::notify(
            &app,
            crate::notify::Category::JobsFinished,
            &format!("cloud-drop:{remote_file_name}"),
            "Cloud Drop Ephemeral Link Ready",
            &format!(
                "Uploaded {remote_file_name} to {} ({}). Expires {expires_at_human}.",
                provider.label(),
                link.remote_path
            ),
        );

        Ok(CloudDropResult {
            provider: link.provider,
            share_url: link.share_url,
            link_kind: link.link_kind,
            remote_path: link.remote_path,
            file_name: remote_file_name,
            output_size,
            blake3: blake3_hex,
            disposable_passphrase,
            expires_at_unix,
            expires_at_human,
            max_failed_attempts: attempts,
            watermark_code,
        })
    })
    .await
    .map_err(|e| YeCryptError::InvalidPath(e.to_string()))?
}
