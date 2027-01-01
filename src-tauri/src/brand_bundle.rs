//! White-Label Theme Bundle (.zip) Downloader, Sealer & Protected Loader.
//!
//! Corporate themes controlled by the Admin Dashboard are downloaded when
//! activating a license and stored encrypted & authenticated inside
//! `<app_data_dir>/theme/corporate.yectheme` (XChaCha20-Poly1305, no plaintext
//! `brand.json` or loose images on disk) with Read-Only + Hidden attributes
//! so standard users cannot edit or tamper with the branding.

use std::fs::{self, File};
use std::io::Read;
use std::path::{Path, PathBuf};

use base64::engine::general_purpose::STANDARD as B64;
use base64::Engine;
use chacha20poly1305::aead::Aead;
use chacha20poly1305::{KeyInit, XChaCha20Poly1305, XNonce};
use rand::rngs::SysRng;
use rand_core::{Rng as _, UnwrapErr};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use tauri::{AppHandle, Manager};
use zip::ZipArchive;

use crate::error::{Result, YeCryptError};

const SEALED_THEME_FILE: &str = "corporate.yectheme";
const SEAL_MAGIC: &[u8; 8] = b"YECTHM01";

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ImportedThemeBundle {
    pub theme_dir: Option<String>,
    pub colors: Value,
    pub logo_path: String,
    pub icon_path: String,
    pub logo_data_url: Option<String>,
    pub icon_data_url: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
struct SealedThemePayload {
    colors: Value,
    logo_path: String,
    icon_path: String,
    logo_data_url: Option<String>,
    icon_data_url: Option<String>,
}

fn theme_folder(app: &AppHandle) -> Result<PathBuf> {
    let dir = app
        .path()
        .app_data_dir()
        .map_err(|e| YeCryptError::InvalidPath(e.to_string()))?;
    Ok(dir.join("theme"))
}

fn derive_theme_seal_key(app: &AppHandle) -> [u8; 32] {
    let base = app
        .path()
        .app_data_dir()
        .map(|p| p.to_string_lossy().to_string())
        .unwrap_or_default();
    let material = format!("YeCrypt-Corporate-Theme-v1::{base}");
    blake3::derive_key("YeCrypt Corporate Theme Seal Key", material.as_bytes())
}

#[cfg(windows)]
fn set_protected_attributes(path: &Path, protect: bool) {
    use std::os::windows::process::CommandExt;
    let p_str = path.to_string_lossy().to_string();
    let args = if protect {
        ["+R", "+H", &p_str]
    } else {
        ["-R", "-H", &p_str]
    };
    let mut cmd = std::process::Command::new("attrib");
    cmd.args(args);
    cmd.creation_flags(0x08000000);
    let _ = cmd.output();
}

#[cfg(not(windows))]
fn set_protected_attributes(_path: &Path, _protect: bool) {}

fn seal_theme_to_dir(app: &AppHandle, tdir: &Path, payload: &SealedThemePayload) -> Result<()> {
    fs::create_dir_all(tdir)?;
    let sealed_path = tdir.join(SEALED_THEME_FILE);
    if sealed_path.exists() {
        set_protected_attributes(&sealed_path, false);
    }

    let key = derive_theme_seal_key(app);
    let cipher = XChaCha20Poly1305::new((&key).into());
    let mut nonce_bytes = [0u8; 24];
    UnwrapErr(SysRng).fill_bytes(&mut nonce_bytes);
    let nonce = XNonce::from(nonce_bytes);

    let pt = serde_json::to_vec(payload)
        .map_err(|e| YeCryptError::Serialization(e.to_string()))?;
    let ct = cipher
        .encrypt(&nonce, pt.as_ref())
        .map_err(|_| YeCryptError::AuthenticationFailed)?;

    let mut out = Vec::with_capacity(SEAL_MAGIC.len() + 24 + ct.len());
    out.extend_from_slice(SEAL_MAGIC);
    out.extend_from_slice(&nonce_bytes);
    out.extend_from_slice(&ct);

    fs::write(&sealed_path, &out)?;
    set_protected_attributes(&sealed_path, true);
    set_protected_attributes(tdir, true);
    Ok(())
}

fn unseal_theme_from_dir(app: &AppHandle, tdir: &Path) -> Result<Option<ImportedThemeBundle>> {
    let sealed_path = tdir.join(SEALED_THEME_FILE);
    if !sealed_path.is_file() {
        return Ok(None);
    }
    let raw = fs::read(&sealed_path)?;
    if raw.len() < SEAL_MAGIC.len() + 24 + 16 || &raw[..SEAL_MAGIC.len()] != SEAL_MAGIC {
        return Err(YeCryptError::AuthenticationFailed);
    }
    let nonce_arr: [u8; 24] = raw[SEAL_MAGIC.len()..SEAL_MAGIC.len() + 24]
        .try_into()
        .map_err(|_| YeCryptError::AuthenticationFailed)?;
    let nonce = XNonce::from(nonce_arr);
    let ct = &raw[SEAL_MAGIC.len() + 24..];

    let key = derive_theme_seal_key(app);
    let cipher = XChaCha20Poly1305::new((&key).into());
    let pt = cipher
        .decrypt(&nonce, ct)
        .map_err(|_| YeCryptError::AuthenticationFailed)?;

    let payload: SealedThemePayload = serde_json::from_slice(&pt)
        .map_err(|e| YeCryptError::Serialization(e.to_string()))?;

    Ok(Some(ImportedThemeBundle {
        theme_dir: Some(tdir.to_string_lossy().to_string()),
        colors: payload.colors,
        logo_path: payload.logo_path,
        icon_path: payload.icon_path,
        logo_data_url: payload.logo_data_url,
        icon_data_url: payload.icon_data_url,
    }))
}

fn mime_for_ext(path: &str) -> &'static str {
    let lower = path.to_ascii_lowercase();
    if lower.ends_with(".jpg") || lower.ends_with(".jpeg") {
        "image/jpeg"
    } else if lower.ends_with(".webp") {
        "image/webp"
    } else if lower.ends_with(".svg") {
        "image/svg+xml"
    } else if lower.ends_with(".ico") {
        "image/x-icon"
    } else {
        "image/png"
    }
}

#[tauri::command]
pub fn get_installed_theme(app: AppHandle) -> Result<Option<ImportedThemeBundle>> {
    let tdir = theme_folder(&app)?;
    match unseal_theme_from_dir(&app, &tdir) {
        Ok(res) => Ok(res),
        Err(_) => Ok(None), // Tampered sealed theme is rejected silently
    }
}

pub fn clear_installed_theme_dir(app: &AppHandle) -> Result<()> {
    let tdir = theme_folder(app)?;
    let sealed_path = tdir.join(SEALED_THEME_FILE);
    if sealed_path.exists() {
        set_protected_attributes(&sealed_path, false);
    }
    if tdir.exists() {
        set_protected_attributes(&tdir, false);
        fs::remove_dir_all(&tdir)?;
    }
    Ok(())
}

pub fn download_and_install_theme_from_url(
    app: &AppHandle,
    url: &str,
    license_token: Option<&str>,
) -> Result<ImportedThemeBundle> {
    let client = reqwest::blocking::Client::builder()
        .timeout(std::time::Duration::from_secs(15))
        .build()
        .map_err(|e| YeCryptError::Network(e.to_string()))?;

    let mut req = client.get(url);
    if let Some(tok) = license_token.filter(|s| !s.trim().is_empty()) {
        req = req.header("Authorization", format!("Bearer {}", tok.trim()));
    }
    let resp = req
        .send()
        .map_err(|e| YeCryptError::Network(format!("Failed to download corporate theme: {e}")))?;

    if !resp.status().is_success() {
        return Err(YeCryptError::Network(format!(
            "Corporate theme server returned HTTP {}",
            resp.status()
        )));
    }

    let bytes = resp
        .bytes()
        .map_err(|e| YeCryptError::Network(e.to_string()))?
        .to_vec();

    let tmp_dir = std::env::temp_dir();
    let is_json = url.to_ascii_lowercase().ends_with(".json")
        || bytes.first().copied() == Some(b'{');
    let tmp_path = tmp_dir.join(format!(
        "yecrypt_corp_theme_{}.{}",
        chrono::Utc::now().timestamp_millis(),
        if is_json { "json" } else { "zip" }
    ));
    fs::write(&tmp_path, &bytes)?;
    let res = install_bundle_path(app, &tmp_path);
    let _ = fs::remove_file(&tmp_path);
    res
}

fn install_bundle_path(app: &AppHandle, path: &Path) -> Result<ImportedThemeBundle> {
    if !path.is_file() {
        return Err(YeCryptError::InvalidPath(format!(
            "Theme bundle not found: {}",
            path.display()
        )));
    }

    let _ = clear_installed_theme_dir(app);
    let tdir = theme_folder(app)?;

    if path
        .extension()
        .and_then(|e| e.to_str())
        .map(|e| e.eq_ignore_ascii_case("json"))
        .unwrap_or(false)
    {
        let raw = fs::read_to_string(path)?;
        let parsed: Value = serde_json::from_str(&raw)
            .map_err(|e| YeCryptError::Serialization(format!("Invalid brand.json: {e}")))?;
        let colors = parsed
            .get("colors")
            .cloned()
            .unwrap_or_else(|| serde_json::json!({}));
        let payload = SealedThemePayload {
            colors,
            logo_path: "assets/logo.png".to_string(),
            icon_path: "assets/icon.png".to_string(),
            logo_data_url: None,
            icon_data_url: None,
        };
        seal_theme_to_dir(app, &tdir, &payload)?;
        return unseal_theme_from_dir(app, &tdir)?.ok_or_else(|| {
            YeCryptError::InvalidPath("Failed to load sealed theme".into())
        });
    }

    let file = File::open(path)?;
    let mut archive = ZipArchive::new(file)
        .map_err(|e| YeCryptError::InvalidFormat(format!("Invalid ZIP theme bundle: {e}")))?;

    let mut brand_raw: Option<String> = None;
    let mut entry_names: Vec<String> = Vec::new();
    for i in 0..archive.len() {
        let mut entry = archive
            .by_index(i)
            .map_err(|e| YeCryptError::InvalidFormat(e.to_string()))?;
        let name = entry
            .name()
            .map_err(|e| YeCryptError::InvalidFormat(e.to_string()))?
            .replace('\\', "/");
        if name.ends_with("brand.json") && brand_raw.is_none() {
            let mut s = String::new();
            entry.read_to_string(&mut s)?;
            brand_raw = Some(s);
        }
        entry_names.push(name);
    }

    let raw = brand_raw.ok_or_else(|| {
        YeCryptError::InvalidFormat("Theme bundle .zip does not contain brand.json".into())
    })?;
    let parsed: Value = serde_json::from_str(&raw)
        .map_err(|e| YeCryptError::Serialization(format!("Invalid brand.json in bundle: {e}")))?;
    let colors = parsed
        .get("colors")
        .cloned()
        .unwrap_or_else(|| serde_json::json!({}));
    let logo_hint = parsed
        .get("logoPath")
        .and_then(|v| v.as_str())
        .unwrap_or("assets/logo.png");
    let icon_hint = parsed
        .get("iconPath")
        .and_then(|v| v.as_str())
        .unwrap_or("assets/icon.png");

    let mut read_zip_image = |target_rel: &str, kind: &str| -> (String, Option<String>) {
        let norm = target_rel.replace('\\', "/").trim_start_matches("./").to_string();
        let file_only = norm.split('/').last().unwrap_or("").to_ascii_lowercase();
        let Some(matched) = entry_names
            .iter()
            .find(|n| n.eq_ignore_ascii_case(&norm))
            .or_else(|| {
                entry_names.iter().find(|n| {
                    n.to_ascii_lowercase().ends_with(&format!("/{file_only}"))
                        || n.eq_ignore_ascii_case(&file_only)
                })
            })
            .or_else(|| {
                entry_names
                    .iter()
                    .find(|n| n.to_ascii_lowercase().contains(kind) && !n.ends_with('/'))
            })
            .cloned()
        else {
            return (format!("assets/{kind}.png"), None);
        };

        let Ok(mut entry) = archive.by_name(&matched) else {
            return (format!("assets/{kind}.png"), None);
        };
        let mut bytes = Vec::new();
        if entry.read_to_end(&mut bytes).is_err() {
            return (format!("assets/{kind}.png"), None);
        }
        let mime = mime_for_ext(&matched);
        let ext = Path::new(&matched)
            .extension()
            .and_then(|e| e.to_str())
            .unwrap_or("png");
        (
            format!("assets/{kind}.{ext}"),
            Some(format!("data:{mime};base64,{}", B64.encode(&bytes))),
        )
    };

    let (logo_rel, logo_data_url) = read_zip_image(logo_hint, "logo");
    let (icon_rel, icon_data_url) = read_zip_image(icon_hint, "icon");

    let payload = SealedThemePayload {
        colors,
        logo_path: logo_rel,
        icon_path: icon_rel,
        logo_data_url,
        icon_data_url,
    };
    seal_theme_to_dir(app, &tdir, &payload)?;

    unseal_theme_from_dir(app, &tdir)?.ok_or_else(|| {
        YeCryptError::InvalidPath("Failed to load sealed corporate theme".into())
    })
}

#[tauri::command]
pub async fn sync_corporate_theme(
    app: AppHandle,
    lic: tauri::State<'_, crate::license::LicenseStore>,
    portal_url: Option<String>,
) -> Result<Option<ImportedThemeBundle>> {
    let status = lic.status()?;
    if !status.activated || !status.valid {
        return Err(YeCryptError::InvalidKey(
            "An active corporate license is required to sync the corporate theme.".into(),
        ));
    }
    let resolved_url = portal_url
        .map(|s| s.trim().trim_end_matches('/').to_string())
        .filter(|s| !s.is_empty())
        .map(|base| {
            if base.ends_with(".zip") || base.ends_with(".json") {
                base
            } else if let Some(lid) = &status.license_id {
                format!("{base}/api/licenses/{lid}/theme.zip")
            } else {
                format!("{base}/api/theme.zip")
            }
        })
        .or(status.theme_bundle_url.clone())
        .or_else(|| {
            status.corporate_portal_url.as_ref().map(|base| {
                let b = base.trim_end_matches('/');
                if let Some(lid) = &status.license_id {
                    format!("{b}/api/licenses/{lid}/theme.zip")
                } else {
                    format!("{b}/api/theme.zip")
                }
            })
        });

    let Some(url) = resolved_url else {
        let tdir = theme_folder(&app)?;
        return Ok(unseal_theme_from_dir(&app, &tdir).ok().flatten());
    };

    tokio::task::spawn_blocking(move || download_and_install_theme_from_url(&app, &url, None))
        .await
        .map_err(|e| YeCryptError::Network(e.to_string()))
        .and_then(|r| r.map(Some))
}
