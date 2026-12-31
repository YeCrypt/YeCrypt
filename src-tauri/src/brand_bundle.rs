//! White-Label Theme Bundle (.zip) Export, Install & Persistent Folder Loader.
//!
//! Installs themes into `<app_data_dir>/theme/` containing `brand.json` and
//! `assets/logo.*` / `assets/icon.*`, and loads them on startup.

use std::fs::{self, File};
use std::io::{Read, Write};
use std::path::{Path, PathBuf};

use base64::engine::general_purpose::STANDARD as B64;
use base64::Engine;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use tauri::{AppHandle, Manager};
use zip::write::SimpleFileOptions;
use zip::{CompressionMethod, ZipArchive, ZipWriter};

use crate::error::{Result, YeCryptError};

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

fn theme_folder(app: &AppHandle) -> Result<PathBuf> {
    let dir = app
        .path()
        .app_data_dir()
        .map_err(|e| YeCryptError::InvalidPath(e.to_string()))?;
    Ok(dir.join("theme"))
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

fn read_image_as_data_url(path: &Path) -> Option<String> {
    if !path.is_file() {
        return None;
    }
    let bytes = fs::read(path).ok()?;
    let mime = mime_for_ext(&path.to_string_lossy());
    Some(format!("data:{mime};base64,{}", B64.encode(&bytes)))
}

fn load_theme_from_dir(tdir: &Path) -> Result<Option<ImportedThemeBundle>> {
    let brand_file = tdir.join("brand.json");
    if !brand_file.is_file() {
        return Ok(None);
    }
    let raw = fs::read_to_string(&brand_file)?;
    let parsed: Value = serde_json::from_str(&raw)
        .map_err(|e| YeCryptError::Serialization(format!("Invalid installed brand.json: {e}")))?;
    let colors = parsed
        .get("colors")
        .cloned()
        .unwrap_or_else(|| serde_json::json!({}));
    let logo_rel = parsed
        .get("logoPath")
        .and_then(|v| v.as_str())
        .unwrap_or("assets/logo.png")
        .to_string();
    let icon_rel = parsed
        .get("iconPath")
        .and_then(|v| v.as_str())
        .unwrap_or("assets/icon.png")
        .to_string();

    let logo_data_url = read_image_as_data_url(&tdir.join(&logo_rel));
    let icon_data_url = read_image_as_data_url(&tdir.join(&icon_rel));

    Ok(Some(ImportedThemeBundle {
        theme_dir: Some(tdir.to_string_lossy().to_string()),
        colors,
        logo_path: logo_rel,
        icon_path: icon_rel,
        logo_data_url,
        icon_data_url,
    }))
}

#[tauri::command]
pub fn get_installed_theme(app: AppHandle) -> Result<Option<ImportedThemeBundle>> {
    let tdir = theme_folder(&app)?;
    load_theme_from_dir(&tdir)
}

#[tauri::command]
pub fn reset_installed_theme(app: AppHandle) -> Result<()> {
    let tdir = theme_folder(&app)?;
    if tdir.exists() {
        fs::remove_dir_all(&tdir)?;
    }
    Ok(())
}

#[tauri::command]
pub fn save_installed_theme(
    app: AppHandle,
    colors_json: String,
    logo_data_url: Option<String>,
    icon_data_url: Option<String>,
) -> Result<ImportedThemeBundle> {
    let colors: Value = serde_json::from_str(&colors_json)
        .map_err(|e| YeCryptError::Serialization(format!("Invalid colors JSON: {e}")))?;
    let tdir = theme_folder(&app)?;
    let assets_dir = tdir.join("assets");
    fs::create_dir_all(&assets_dir)?;

    let existing = load_theme_from_dir(&tdir).ok().flatten();
    let mut logo_rel = existing
        .as_ref()
        .map(|e| e.logo_path.clone())
        .unwrap_or_else(|| "assets/logo.png".to_string());
    let mut icon_rel = existing
        .as_ref()
        .map(|e| e.icon_path.clone())
        .unwrap_or_else(|| "assets/icon.png".to_string());

    if let Some(ref l_url) = logo_data_url {
        if let Some((ext, bytes)) = decode_data_url(l_url) {
            logo_rel = format!("assets/logo.{ext}");
            fs::write(tdir.join(&logo_rel), &bytes)?;
        }
    }
    if let Some(ref i_url) = icon_data_url {
        if let Some((ext, bytes)) = decode_data_url(i_url) {
            icon_rel = format!("assets/icon.{ext}");
            fs::write(tdir.join(&icon_rel), &bytes)?;
        }
    }

    let brand_obj = serde_json::json!({
        "colors": colors,
        "logoPath": logo_rel,
        "iconPath": icon_rel,
    });
    let brand_str = serde_json::to_string_pretty(&brand_obj)
        .map_err(|e| YeCryptError::Serialization(e.to_string()))?;
    fs::write(tdir.join("brand.json"), brand_str.as_bytes())?;

    load_theme_from_dir(&tdir)?.ok_or_else(|| {
        YeCryptError::InvalidPath("Failed to reload installed theme".into())
    })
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
pub fn import_theme_bundle(app: AppHandle, bundle_path: String) -> Result<ImportedThemeBundle> {
    let path = Path::new(&bundle_path);
    if !path.is_file() {
        return Err(YeCryptError::InvalidPath(format!(
            "Theme bundle not found: {bundle_path}"
        )));
    }

    let tdir = theme_folder(&app)?;
    if tdir.exists() {
        let _ = fs::remove_dir_all(&tdir);
    }
    let assets_dir = tdir.join("assets");
    fs::create_dir_all(&assets_dir)?;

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
        fs::write(
            tdir.join("brand.json"),
            serde_json::to_string_pretty(&parsed)
                .map_err(|e| YeCryptError::Serialization(e.to_string()))?,
        )?;
        return load_theme_from_dir(&tdir)?.ok_or_else(|| {
            YeCryptError::InvalidPath("Failed to load installed brand.json".into())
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
    let logo_hint = parsed
        .get("logoPath")
        .and_then(|v| v.as_str())
        .unwrap_or("assets/logo.png");
    let icon_hint = parsed
        .get("iconPath")
        .and_then(|v| v.as_str())
        .unwrap_or("assets/icon.png");

    let mut extract_zip_image = |target_rel: &str, kind: &str| -> Option<String> {
        let norm = target_rel.replace('\\', "/").trim_start_matches("./").to_string();
        let file_only = norm.split('/').last().unwrap_or("").to_ascii_lowercase();
        let matched = entry_names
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
            })?
            .clone();

        let mut entry = archive.by_name(&matched).ok()?;
        let mut bytes = Vec::new();
        entry.read_to_end(&mut bytes).ok()?;
        let ext = Path::new(&matched)
            .extension()
            .and_then(|e| e.to_str())
            .unwrap_or("png");
        let rel_out = format!("assets/{kind}.{ext}");
        fs::write(tdir.join(&rel_out), &bytes).ok()?;
        Some(rel_out)
    };

    let logo_rel = extract_zip_image(logo_hint, "logo")
        .unwrap_or_else(|| "assets/logo.png".to_string());
    let icon_rel = extract_zip_image(icon_hint, "icon")
        .unwrap_or_else(|| "assets/icon.png".to_string());

    let installed_brand = serde_json::json!({
        "colors": colors,
        "logoPath": logo_rel,
        "iconPath": icon_rel,
    });
    fs::write(
        tdir.join("brand.json"),
        serde_json::to_string_pretty(&installed_brand)
            .map_err(|e| YeCryptError::Serialization(e.to_string()))?,
    )?;

    load_theme_from_dir(&tdir)?.ok_or_else(|| {
        YeCryptError::InvalidPath("Failed to load extracted theme".into())
    })
}
