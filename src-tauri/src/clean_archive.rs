//! Clean Archive & Project Sanitizer (.zip / .tar.zst / .yec).
//!
//! Scans a project or document folder, flags accidental secrets (.env, *.pem,
//! *.key), VCS directories (.git/), OS traces (Thumbs.db, .DS_Store), and heavy
//! dependency/build folders (node_modules/, target/, dist/) with a full preview
//! before packing into a clean `.zip`, `.tar.zst`, or encrypted `.yec` archive.

use std::fs::{self, File};
use std::io::{BufReader, Read, Write};
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};
use zip::write::SimpleFileOptions;

use crate::crypto::container::encrypt_to_binary;
use crate::crypto::types::{
    CipherSuite, CompressionAlgo, EncryptRequest, KdfPreset, KeyMode, ZstdLevel,
};
use crate::error::{Result, YeCryptError};
use crate::history::OperationHistory;

#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SanitizeOptions {
    pub exclude_secrets: bool,
    pub exclude_vcs: bool,
    pub exclude_os_junk: bool,
    pub exclude_deps: bool,
    #[serde(default)]
    pub keep_env_examples: bool,
    #[serde(default)]
    pub custom_patterns: Vec<String>,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ExcludedItem {
    pub relative_path: String,
    pub reason: String,
    pub size_bytes: u64,
    pub is_dir: bool,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct CleanArchivePreview {
    pub source_dir: String,
    pub included_count: usize,
    pub included_bytes: u64,
    pub excluded_count: usize,
    pub excluded_bytes: u64,
    pub excluded_items: Vec<ExcludedItem>,
    pub included_sample: Vec<String>,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct CleanArchiveResult {
    pub output_path: String,
    pub format: String,
    pub output_size: u64,
    pub blake3: String,
    pub included_count: usize,
    pub excluded_count: usize,
    pub saved_bytes: u64,
}

fn dir_size(path: &Path) -> u64 {
    let mut total = 0u64;
    let Ok(rd) = fs::read_dir(path) else {
        return 0;
    };
    for e in rd.flatten() {
        let p = e.path();
        if let Ok(m) = fs::symlink_metadata(&p) {
            if m.file_type().is_symlink() {
                continue;
            }
            if m.is_file() {
                total += m.len();
            } else if m.is_dir() {
                total += dir_size(&p);
            }
        }
    }
    total
}

fn match_custom(name_lower: &str, rel_lower: &str, patterns: &[String]) -> Option<String> {
    for raw in patterns {
        let pat = raw.trim().to_ascii_lowercase();
        if pat.is_empty() {
            continue;
        }
        let pat_clean = pat.trim_end_matches('/');
        if let Some(ext) = pat_clean.strip_prefix("*.") {
            if name_lower.ends_with(&format!(".{ext}")) {
                return Some(format!("Custom rule ({raw})"));
            }
        } else if name_lower == pat_clean || rel_lower == pat_clean {
            return Some(format!("Custom rule ({raw})"));
        }
    }
    None
}

fn exclusion_reason(
    name: &str,
    rel: &str,
    is_dir: bool,
    opts: &SanitizeOptions,
) -> Option<String> {
    let lower = name.to_ascii_lowercase();
    let rel_lower = rel.to_ascii_lowercase();

    if let Some(r) = match_custom(&lower, &rel_lower, &opts.custom_patterns) {
        return Some(r);
    }

    if is_dir {
        if opts.exclude_vcs && matches!(lower.as_str(), ".git" | ".svn" | ".hg") {
            return Some(format!("VCS metadata ({name}/)"));
        }
        if opts.exclude_deps
            && matches!(
                lower.as_str(),
                "node_modules"
                    | "target"
                    | "dist"
                    | "build"
                    | ".venv"
                    | "venv"
                    | "__pycache__"
                    | ".next"
                    | ".turbo"
                    | ".parcel-cache"
            )
        {
            return Some(format!("Dependencies / Build ({name}/)"));
        }
        return None;
    }

    if opts.exclude_os_junk
        && (matches!(lower.as_str(), "thumbs.db" | "desktop.ini" | ".ds_store")
            || lower.starts_with("._"))
    {
        return Some(format!("OS trace ({name})"));
    }

    if opts.exclude_secrets {
        if opts.keep_env_examples
            && matches!(
                lower.as_str(),
                ".env.example" | ".env.sample" | ".env.template"
            )
        {
            return None;
        }
        if lower == ".env"
            || lower.starts_with(".env.")
            || lower.ends_with(".pem")
            || lower.ends_with(".key")
            || lower.ends_with(".p12")
            || lower.ends_with(".pfx")
            || lower.ends_with(".jks")
            || lower.ends_with(".kdbx")
            || matches!(
                lower.as_str(),
                "id_rsa"
                    | "id_ed25519"
                    | "id_ecdsa"
                    | "credentials.json"
                    | "secrets.json"
                    | ".npmrc"
                    | ".pypirc"
            )
        {
            return Some(format!("Secret / Key ({name})"));
        }
    }

    None
}

struct WalkResult {
    included: Vec<(PathBuf, String, u64)>,
    excluded: Vec<ExcludedItem>,
    included_bytes: u64,
    excluded_bytes: u64,
}

fn scan_directory(root: &Path, opts: &SanitizeOptions) -> Result<WalkResult> {
    if !root.is_dir() {
        return Err(YeCryptError::InvalidPath(format!(
            "Source folder not found: {}",
            root.display()
        )));
    }
    let mut res = WalkResult {
        included: Vec::new(),
        excluded: Vec::new(),
        included_bytes: 0,
        excluded_bytes: 0,
    };

    fn walk(root: &Path, cur: &Path, opts: &SanitizeOptions, res: &mut WalkResult) -> Result<()> {
        let entries = fs::read_dir(cur)?;
        for entry in entries.flatten() {
            let p = entry.path();
            let Ok(meta) = fs::symlink_metadata(&p) else {
                continue;
            };
            if meta.file_type().is_symlink() {
                continue;
            }
            let name = p.file_name().and_then(|n| n.to_str()).unwrap_or("");
            let rel = p
                .strip_prefix(root)
                .unwrap_or(&p)
                .to_string_lossy()
                .replace('\\', "/");
            let is_dir = meta.is_dir();

            if let Some(reason) = exclusion_reason(name, &rel, is_dir, opts) {
                let sz = if is_dir { dir_size(&p) } else { meta.len() };
                res.excluded_bytes += sz;
                res.excluded.push(ExcludedItem {
                    relative_path: rel,
                    reason,
                    size_bytes: sz,
                    is_dir,
                });
                continue;
            }

            if is_dir {
                walk(root, &p, opts, res)?;
            } else if meta.is_file() {
                let sz = meta.len();
                res.included_bytes += sz;
                res.included.push((p, rel, sz));
            }
        }
        Ok(())
    }

    walk(root, root, opts, &mut res)?;
    res.excluded.sort_by(|a, b| b.size_bytes.cmp(&a.size_bytes));
    Ok(res)
}

#[tauri::command]
pub async fn preview_clean_archive(
    source_dir: String,
    options: SanitizeOptions,
) -> Result<CleanArchivePreview> {
    tauri::async_runtime::spawn_blocking(move || {
        let root = Path::new(source_dir.trim());
        let walk = scan_directory(root, &options)?;
        let included_sample = walk
            .included
            .iter()
            .take(200)
            .map(|(_, rel, _)| rel.clone())
            .collect();
        Ok(CleanArchivePreview {
            source_dir,
            included_count: walk.included.len(),
            included_bytes: walk.included_bytes,
            excluded_count: walk.excluded.len(),
            excluded_bytes: walk.excluded_bytes,
            excluded_items: walk.excluded,
            included_sample,
        })
    })
    .await
    .map_err(|e| YeCryptError::InvalidPath(e.to_string()))?
}

fn write_tar_to_path(tar_path: &Path, included: &[(PathBuf, String, u64)]) -> Result<()> {
    let file = File::create(tar_path)?;
    let mut builder = tar::Builder::new(file);
    for (abs, rel, _) in included {
        builder.append_path_with_name(abs, rel)?;
    }
    builder.finish()?;
    Ok(())
}

pub fn create_clean_archive_internal(
    source_dir: &str,
    output_path: &str,
    format: &str,
    options: &SanitizeOptions,
    passphrase: Option<String>,
    recipient_public_keys_b64: Vec<String>,
) -> Result<CleanArchiveResult> {
    let root = Path::new(source_dir.trim());
    let walk = scan_directory(root, options)?;
    if walk.included.is_empty() {
        return Err(YeCryptError::InvalidFormat(
            "No files left to archive after applying sanitization rules.".into(),
        ));
    }

    let fmt = format.trim().to_ascii_lowercase();
    let out = Path::new(output_path.trim());
    if let Some(parent) = out.parent() {
        if !parent.as_os_str().is_empty() {
            fs::create_dir_all(parent)?;
        }
    }

    match fmt.as_str() {
        "zip" => {
            let f = File::create(out)?;
            let mut zw = zip::ZipWriter::new(f);
            let zip_opts =
                SimpleFileOptions::default().compression_method(zip::CompressionMethod::Deflated);
            let mut buf = [0u8; 65_536];
            for (abs, rel, _) in &walk.included {
                zw.start_file(rel, zip_opts)
                    .map_err(|e| YeCryptError::InvalidFormat(e.to_string()))?;
                let mut r = BufReader::new(File::open(abs)?);
                loop {
                    let n = r.read(&mut buf)?;
                    if n == 0 {
                        break;
                    }
                    zw.write_all(&buf[..n])?;
                }
            }
            zw.finish()
                .map_err(|e| YeCryptError::InvalidFormat(e.to_string()))?;
        }
        "tar.zst" => {
            let f = File::create(out)?;
            let enc = zstd::stream::Encoder::new(f, 6)
                .map_err(|e| YeCryptError::InvalidFormat(e.to_string()))?;
            let mut builder = tar::Builder::new(enc);
            for (abs, rel, _) in &walk.included {
                builder.append_path_with_name(abs, rel)?;
            }
            let enc = builder.into_inner()?;
            enc.finish()?;
        }
        "yec" => {
            let stamp = chrono::Utc::now().timestamp_millis();
            let temp_tar = std::env::temp_dir().join(format!("yecrypt_clean_{stamp}.tar"));
            write_tar_to_path(&temp_tar, &walk.included)?;

            let has_pqc = !recipient_public_keys_b64.is_empty();
            let key_mode = if has_pqc {
                KeyMode::PqcHybrid
            } else {
                KeyMode::Passphrase
            };
            if !has_pqc && passphrase.as_deref().map(|s| s.is_empty()).unwrap_or(true) {
                let _ = fs::remove_file(&temp_tar);
                return Err(YeCryptError::InvalidKey(
                    "Enter a passphrase or select a PQC recipient for .yec output.".into(),
                ));
            }

            let enc_res = encrypt_to_binary(
                &EncryptRequest {
                    input_path: temp_tar.display().to_string(),
                    output_path: out.display().to_string(),
                    cipher: CipherSuite::XChaCha20Poly1305,
                    key_mode,
                    kdf_preset: KdfPreset::Standard,
                    compress: true,
                    compression_algo: Some(CompressionAlgo::Zstd),
                    zstd_level: Some(ZstdLevel::Balanced),
                    passphrase,
                    recipient_public_keys_b64,
                    keyfile_path: None,
                    shred_original: true,
                    shred_passes: 1,
                    max_failed_attempts: 0,
                    expires_at_unix: 0,
                    shred_on_expiry: false,
                    anonymize_metadata: true,
                },
                |_| {},
            );
            let _ = fs::remove_file(&temp_tar);
            enc_res?;
        }
        other => {
            return Err(YeCryptError::InvalidFormat(format!(
                "Unsupported archive format: {other}"
            )));
        }
    }

    let out_bytes = fs::read(out)?;
    let blake3 = blake3::hash(&out_bytes).to_hex().to_string();
    let output_size = out_bytes.len() as u64;

    Ok(CleanArchiveResult {
        output_path: out.display().to_string(),
        format: fmt,
        output_size,
        blake3,
        included_count: walk.included.len(),
        excluded_count: walk.excluded.len(),
        saved_bytes: walk.excluded_bytes,
    })
}

#[tauri::command]
#[allow(clippy::too_many_arguments)]
pub async fn create_clean_archive(
    history: tauri::State<'_, OperationHistory>,
    source_dir: String,
    output_path: String,
    format: String,
    options: SanitizeOptions,
    passphrase: Option<String>,
    recipient_public_keys_b64: Vec<String>,
) -> Result<CleanArchiveResult> {
    let hist = history.inner().clone();
    tauri::async_runtime::spawn_blocking(move || {
        let res = create_clean_archive_internal(
            &source_dir,
            &output_path,
            &format,
            &options,
            passphrase,
            recipient_public_keys_b64,
        )?;
        hist.record(
            "Clean Archive",
            Path::new(&res.output_path)
                .file_name()
                .and_then(|n| n.to_str())
                .unwrap_or("archive"),
            Some(&res.output_path),
            &format!(
                "{} · {} kept, {} stripped ({} bytes)",
                res.format, res.included_count, res.excluded_count, res.output_size
            ),
        );
        Ok(res)
    })
    .await
    .map_err(|e| YeCryptError::InvalidPath(e.to_string()))?
}
