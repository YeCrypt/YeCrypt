use std::fs::{self, File};
use std::io::{BufReader, BufWriter, Read, Write};
use std::path::{Path, PathBuf};

use serde::Serialize;

use crate::crypto::types::CryptoProgress;
use crate::error::{Result, YeCryptError};

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct SplitResult {
    pub source_path: String,
    pub part_paths: Vec<String>,
    pub part_count: usize,
    pub part_size_bytes: u64,
    pub total_size: u64,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct MergeResult {
    pub output_path: String,
    pub part_count: usize,
    pub total_size: u64,
}

/// Returns `Some(base_path)` if `path` ends with `.partNNN` (e.g. `archive.yec.part001`).
pub fn strip_part_suffix(path: &Path) -> Option<PathBuf> {
    let name = path.file_name()?.to_str()?;
    let idx = name.rfind(".part")?;
    let digits = &name[idx + 5..];
    if digits.is_empty() || !digits.chars().all(|c| c.is_ascii_digit()) {
        return None;
    }
    let base_name = &name[..idx];
    Some(path.parent().unwrap_or_else(|| Path::new(".")).join(base_name))
}

/// Discovers contiguous `.part001`, `.part002`, ... files for a given part path or base path.
pub fn discover_parts(path: &Path) -> Result<(PathBuf, Vec<PathBuf>)> {
    let base = strip_part_suffix(path).unwrap_or_else(|| path.to_path_buf());
    let mut parts = Vec::new();
    for i in 1usize..=9999 {
        let candidate = PathBuf::from(format!("{}.part{i:03}", base.display()));
        if candidate.is_file() {
            parts.push(candidate);
        } else {
            break;
        }
    }
    if parts.is_empty() {
        return Err(YeCryptError::InvalidPath(format!(
            "No .part001.. files found for {}",
            base.display()
        )));
    }
    Ok((base, parts))
}

/// Splits a binary file into fixed-size `.part001`, `.part002`, ... shards.
pub fn split_binary_file<F>(
    file_path: &str,
    part_size_mib: u64,
    mut progress_cb: F,
) -> Result<SplitResult>
where
    F: FnMut(CryptoProgress),
{
    let src = Path::new(file_path);
    if !src.is_file() {
        return Err(YeCryptError::InvalidPath(file_path.to_string()));
    }
    let total_size = fs::metadata(src)?.len();
    let part_size_bytes = part_size_mib.max(1) * 1024 * 1024;

    let mut reader = BufReader::new(File::open(src)?);
    let mut buf = vec![0u8; 64 * 1024];
    let mut part_paths = Vec::new();
    let mut part_index: usize = 1;
    let mut processed: u64 = 0;

    loop {
        let part_path = PathBuf::from(format!("{}.part{part_index:03}", src.display()));
        let mut writer = BufWriter::new(File::create(&part_path)?);
        let mut written_this_part: u64 = 0;

        while written_this_part < part_size_bytes {
            let max_read = ((part_size_bytes - written_this_part) as usize).min(buf.len());
            let n = reader.read(&mut buf[..max_read])?;
            if n == 0 {
                break;
            }
            writer.write_all(&buf[..n])?;
            written_this_part += n as u64;
            processed += n as u64;
        }
        writer.flush()?;

        if written_this_part == 0 {
            let _ = fs::remove_file(&part_path);
            break;
        }

        part_paths.push(part_path.display().to_string());
        let pct = if total_size > 0 {
            ((processed * 100) / total_size).min(99) as u8
        } else {
            99
        };
        progress_cb(CryptoProgress {
            stage: format!("Writing part {part_index:03}"),
            percent: pct,
            processed_bytes: processed,
            total_bytes: total_size,
        });

        if processed >= total_size {
            break;
        }
        part_index += 1;
    }

    progress_cb(CryptoProgress {
        stage: "Done".into(),
        percent: 100,
        processed_bytes: total_size,
        total_bytes: total_size,
    });

    Ok(SplitResult {
        source_path: file_path.to_string(),
        part_count: part_paths.len(),
        part_paths,
        part_size_bytes,
        total_size,
    })
}

/// Merges `.part001..` shards into `dest_path`.
pub fn merge_part_files<F>(
    any_part_or_base: &Path,
    dest_path: &Path,
    mut progress_cb: F,
) -> Result<MergeResult>
where
    F: FnMut(CryptoProgress),
{
    let (_base, parts) = discover_parts(any_part_or_base)?;
    let total_size: u64 = parts
        .iter()
        .map(|p| fs::metadata(p).map(|m| m.len()).unwrap_or(0))
        .sum();

    let mut writer = BufWriter::new(File::create(dest_path)?);
    let mut buf = vec![0u8; 64 * 1024];
    let mut processed: u64 = 0;

    for (idx, part) in parts.iter().enumerate() {
        let mut reader = BufReader::new(File::open(part)?);
        loop {
            let n = reader.read(&mut buf)?;
            if n == 0 {
                break;
            }
            writer.write_all(&buf[..n])?;
            processed += n as u64;
        }
        let pct = if total_size > 0 {
            ((processed * 100) / total_size).min(99) as u8
        } else {
            99
        };
        progress_cb(CryptoProgress {
            stage: format!("Merging part {}/{}", idx + 1, parts.len()),
            percent: pct,
            processed_bytes: processed,
            total_bytes: total_size,
        });
    }
    writer.flush()?;

    progress_cb(CryptoProgress {
        stage: "Done".into(),
        percent: 100,
        processed_bytes: total_size,
        total_bytes: total_size,
    });

    Ok(MergeResult {
        output_path: dest_path.display().to_string(),
        part_count: parts.len(),
        total_size,
    })
}
