//! White-Label Theme Bundle (.zip) Export & Import.
//!
//! Packages `brand.json` together with logo & sidebar icon image files inside
//! a single `.zip` archive, and extracts/validates them on import.

use std::fs::{self, File};
use std::io::{Read, Write};
use std::path::Path;

use base64::engine::general_purpose::STANDARD as B64;
use base64::Engine;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use zip::write::SimpleFileOptions;
use zip::{CompressionMethod, ZipArchive, ZipWriter};

use crate::error::{Result, YeCryptError};

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ImportedThemeBundle {
    pub colors: Value,
    pub logo_path: String,
    pub icon_path: String,
    pub logo_data_url: Option<String>,
    pub icon_data_url: Option<String>,
}

fn decode_data_url(input: &str) -> Option<(String, Vec<u8>)> {
    if !input.starts_with("data:") {
        return None;
    }
    let (meta, b64) = input.split_once(',')?;
    let mime = meta
        .trim_start_matches("data:")
        .split(';')
        .next()
        .unwrap_or("image/png");
    let ext = match mime {
        "image/jpeg" | "image/jpg" => "jpg",
        "image/webp" => "webp",
        "image/svg+xml" => "svg",
        "image/x-icon" | "image/vnd.microsoft.icon" => "ico",
        _ => "png",
    };
    let bytes = B64.decode(b64.trim()).ok()?;
    Some((ext.to_string(), bytes))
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
pub fn export_theme_bundle(
    dest_path: String,
    colors_json: String,
    logo_data_url: Option<String>,
    icon_data_url: Option<String>,
) -> Result<String> {
    let colors: Value = serde_json::from_str(&colors_json)
        .map_err(|e| YeCryptError::Serialization(format!("Invalid colors JSON: {e}")))?;

    let file = File::create(&dest_path)?;
    let mut zw = ZipWriter::new(file);
    let opts = SimpleFileOptions::default().compression_method(CompressionMethod::Deflated);

    let mut logo_rel = "src/assets/yecrypt-logo.png".to_string();
    let mut icon_rel = "src/assets/yecrypt-icon.png".to_string();

    if let Some(ref l_url) = logo_data_url {
        if let Some((ext, bytes)) = decode_data_url(l_url) {
            logo_rel = format!("assets/logo.{ext}");
            zw.start_file(&logo_rel, opts)
                .map_err(|e| YeCryptError::Io(std::io::Error::other(e.to_string())))?;
            zw.write_all(&bytes)?;
        }
    }

    if let Some(ref i_url) = icon_data_url {
        if let Some((ext, bytes)) = decode_data_url(i_url) {
            icon_rel = format!("assets/icon.{ext}");
            zw.start_file(&icon_rel, opts)
                .map_err(|e| YeCryptError::Io(std::io::Error::other(e.to_string())))?;
            zw.write_all(&bytes)?;
        }
    }

    let brand_obj = serde_json::json!({
        "colors": colors,
        "logoPath": logo_rel,
        "iconPath": icon_rel,
    });
    let brand_str = serde_json::to_string_pretty(&brand_obj)
        .map_err(|e| YeCryptError::Serialization(e.to_string()))?;

    zw.start_file("brand.json", opts)
        .map_err(|e| YeCryptError::Io(std::io::Error::other(e.to_string())))?;
    zw.write_all(brand_str.as_bytes())?;
    zw.finish()
        .map_err(|e| YeCryptError::Io(std::io::Error::other(e.to_string())))?;

    Ok(dest_path)
}

#[tauri::command]
pub fn import_theme_bundle(bundle_path: String) -> Result<ImportedThemeBundle> {
    let path = Path::new(&bundle_path);
    if !path.is_file() {
        return Err(YeCryptError::InvalidPath(format!(
            "Theme bundle not found: {bundle_path}"
        )));
    }

    // Plain JSON fallback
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
        let logo_path = parsed
            .get("logoPath")
            .and_then(|v| v.as_str())
            .unwrap_or("src/assets/yecrypt-logo.png")
            .to_string();
        let icon_path = parsed
            .get("iconPath")
            .and_then(|v| v.as_str())
            .unwrap_or("src/assets/yecrypt-icon.png")
            .to_string();
        return Ok(ImportedThemeBundle {
            colors,
            logo_path,
            icon_path,
            logo_data_url: None,
            icon_data_url: None,
        });
    }

    // ZIP bundle containing brand.json + images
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
    let logo_path = parsed
        .get("logoPath")
        .and_then(|v| v.as_str())
        .unwrap_or("assets/logo.png")
        .to_string();
    let icon_path = parsed
        .get("iconPath")
        .and_then(|v| v.as_str())
        .unwrap_or("assets/icon.png")
        .to_string();

    let mut read_zip_image = |target_rel: &str, fallback_hint: &str| -> Option<String> {
        let norm = target_rel.replace('\\', "/").trim_start_matches("./").to_string();
        let file_only = norm.split('/').last().unwrap_or("").to_ascii_lowercase();
        let matched = entry_names
            .iter()
            .find(|n| n.eq_ignore_ascii_case(&norm))
            .or_else(|| {
                entry_names
                    .iter()
                    .find(|n| n.to_ascii_lowercase().ends_with(&format!("/{file_only}")) || n.eq_ignore_ascii_case(&file_only))
            })
            .or_else(|| {
                entry_names
                    .iter()
                    .find(|n| n.to_ascii_lowercase().contains(fallback_hint) && !n.ends_with('/'))
            })?
            .clone();

        let mut entry = archive.by_name(&matched).ok()?;
        let mut bytes = Vec::new();
        entry.read_to_end(&mut bytes).ok()?;
        let mime = mime_for_ext(&matched);
        Some(format!("data:{mime};base64,{}", B64.encode(&bytes)))
    };

    let logo_data_url = read_zip_image(&logo_path, "logo");
    let icon_data_url = read_zip_image(&icon_path, "icon");

    Ok(ImportedThemeBundle {
        colors,
        logo_path,
        icon_path,
        logo_data_url,
        icon_data_url,
    })
}
