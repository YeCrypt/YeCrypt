//! Shannon Entropy Analyzer & Hidden Payload Detector.
//!
//! Computes block-level Shannon entropy (0..8 bits/byte), byte distribution
//! (zero ratio, ASCII ratio, unique byte count), head-vs-tail entropy deltas,
//! and batch folder entropy scans to spot encrypted/compressed containers,
//! anomalous high-entropy blocks appended to documents/images, and post-shred
//! zeroed/randomized files.

use std::fs::{self, File};
use std::io::{BufReader, Read};
use std::path::Path;

use serde::Serialize;

use crate::error::{Result, YeCryptError};

const MAX_FOLDER_FILES: usize = 500;
const STREAM_BUF_SIZE: usize = 65_536;

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct EntropyBlock {
    pub index: usize,
    pub offset_start: u64,
    pub offset_end: u64,
    pub size: u64,
    pub entropy: f64,
    pub zero_ratio: f64,
    pub ascii_ratio: f64,
    pub anomalous: bool,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct FileEntropyReport {
    pub path: String,
    pub file_name: String,
    pub size_bytes: u64,
    pub blake3: String,
    pub magic_hint: String,
    pub global_entropy: f64,
    pub min_block_entropy: f64,
    pub max_block_entropy: f64,
    pub head_entropy: f64,
    pub tail_entropy: f64,
    pub unique_bytes: usize,
    pub zero_ratio: f64,
    pub ascii_ratio: f64,
    pub classification: String,
    pub verdict: String,
    pub has_anomaly: bool,
    pub anomalies: Vec<String>,
    pub blocks: Vec<EntropyBlock>,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct FolderEntropyItem {
    pub path: String,
    pub file_name: String,
    pub size_bytes: u64,
    pub magic_hint: String,
    pub global_entropy: f64,
    pub head_entropy: f64,
    pub tail_entropy: f64,
    pub zero_ratio: f64,
    pub classification: String,
    pub has_anomaly: bool,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct FolderEntropyReport {
    pub folder_path: String,
    pub total_files: usize,
    pub truncated: bool,
    pub encrypted_or_random_count: usize,
    pub anomalous_count: usize,
    pub zeroed_count: usize,
    pub plaintext_count: usize,
    pub items: Vec<FolderEntropyItem>,
}

fn shannon_from_counts(counts: &[u64; 256], total: u64) -> (f64, usize, f64, f64) {
    if total == 0 {
        return (0.0, 0, 0.0, 0.0);
    }
    let total_f = total as f64;
    let mut entropy = 0.0_f64;
    let mut unique = 0usize;
    for &c in counts {
        if c > 0 {
            unique += 1;
            let p = (c as f64) / total_f;
            entropy -= p * p.log2();
        }
    }
    let zero_ratio = (counts[0] as f64) / total_f;
    let mut ascii_count = counts[b'\t' as usize] + counts[b'\n' as usize] + counts[b'\r' as usize];
    for b in 0x20u8..=0x7Eu8 {
        ascii_count += counts[b as usize];
    }
    let ascii_ratio = (ascii_count as f64) / total_f;
    (entropy.clamp(0.0, 8.0), unique, zero_ratio, ascii_ratio)
}

fn detect_magic_hint(head: &[u8], path: &Path) -> String {
    if head.starts_with(b"YEC") || path.extension().and_then(|e| e.to_str()).map(|e| e.eq_ignore_ascii_case("yec")).unwrap_or(false) {
        return "YeCrypt Container (.yec)".into();
    }
    if head.starts_with(b"\x89PNG\r\n\x1a\n") {
        return "PNG Image".into();
    }
    if head.starts_with(&[0xFF, 0xD8, 0xFF]) {
        return "JPEG Image".into();
    }
    if head.starts_with(b"%PDF-") {
        return "PDF Document".into();
    }
    if head.starts_with(b"PK\x03\x04") {
        return "ZIP / Office Archive".into();
    }
    if head.starts_with(b"MZ") {
        return "Windows PE / Executable".into();
    }
    if head.starts_with(b"\x7FELF") {
        return "ELF Executable".into();
    }
    if head.starts_with(b"GIF8") {
        return "GIF Image".into();
    }
    if head.starts_with(b"\x28\xB5\x2F\xFD") {
        return "Zstandard Compressed".into();
    }
    if head.starts_with(b"\x1F\x8B") {
        return "Gzip Compressed".into();
    }
    "Generic / Unknown".into()
}

fn classify_file(
    global_entropy: f64,
    zero_ratio: f64,
    ascii_ratio: f64,
    head_entropy: f64,
    tail_entropy: f64,
    min_block: f64,
    max_block: f64,
    magic_hint: &str,
) -> (String, String, bool, Vec<String>) {
    let mut anomalies = Vec::new();
    let is_naturally_compressed = magic_hint.contains("PNG")
        || magic_hint.contains("JPEG")
        || magic_hint.contains("ZIP")
        || magic_hint.contains("Zstandard")
        || magic_hint.contains("Gzip")
        || magic_hint.contains("YeCrypt");

    if zero_ratio >= 0.98 || global_entropy < 0.15 {
        return (
            "zeroed".into(),
            "Uniform or zero-filled data (consistent with a zero-pass wipe or sparse file).".into(),
            false,
            anomalies,
        );
    }

    // Check for high-entropy spike or tail payload inside low/medium entropy files
    let tail_spike = tail_entropy >= 7.3 && head_entropy < 6.2 && (tail_entropy - head_entropy) >= 1.4;
    let block_contrast = !is_naturally_compressed && max_block >= 7.45 && min_block < 5.6 && (max_block - min_block) >= 1.8;

    if tail_spike {
        anomalies.push(format!(
            "High-entropy tail detected ({tail_entropy:.2} vs head {head_entropy:.2} bits/byte) — possible appended encrypted/hidden payload."
        ));
    }
    if block_contrast {
        anomalies.push(format!(
            "Strong entropy contrast across blocks (min {min_block:.2}, max {max_block:.2} bits/byte) — anomalous high-randomness region."
        ));
    }

    if !anomalies.is_empty() {
        return (
            "mixed_anomalous".into(),
            "Anomalous entropy spikes detected inside a lower-entropy file (review highlighted blocks).".into(),
            true,
            anomalies,
        );
    }

    if global_entropy >= 7.5 {
        let verdict = if magic_hint.contains("YeCrypt") {
            "High uniform entropy (~7.5–8.0 bits/byte), expected for encrypted YeCrypt containers."
        } else {
            "Very high uniform entropy (~7.5–8.0 bits/byte): encrypted, compressed, or randomized post-shred data."
        };
        return ("compressed_or_encrypted".into(), verdict.into(), false, anomalies);
    }

    if global_entropy < 5.5 && ascii_ratio >= 0.65 {
        return (
            "plaintext".into(),
            "Low entropy with high printable ASCII ratio (unencrypted text, source code, or logs).".into(),
            false,
            anomalies,
        );
    }

    (
        "structured".into(),
        "Moderate entropy (structured binary, executable, or lightly encoded document).".into(),
        false,
        anomalies,
    )
}

pub fn analyze_file_internal(path: &Path, block_count: usize) -> Result<FileEntropyReport> {
    let meta = fs::metadata(path)?;
    if !meta.is_file() {
        return Err(YeCryptError::InvalidPath(format!(
            "Not a regular file: {}",
            path.display()
        )));
    }
    let size_bytes = meta.len();
    let target_blocks = block_count.clamp(1, 128);
    let block_size = if size_bytes == 0 {
        1
    } else {
        (size_bytes as usize).div_ceil(target_blocks).max(256)
    };

    let file = File::open(path)?;
    let mut reader = BufReader::with_capacity(STREAM_BUF_SIZE, file);
    let mut hasher = blake3::Hasher::new();

    let mut global_counts = [0u64; 256];
    let mut head_bytes = Vec::with_capacity(32);

    let mut blocks = Vec::new();
    let mut cur_counts = [0u64; 256];
    let mut cur_len = 0u64;
    let mut cur_start = 0u64;
    let mut offset = 0u64;

    let mut buf = [0u8; STREAM_BUF_SIZE];
    loop {
        let n = reader.read(&mut buf)?;
        if n == 0 {
            break;
        }
        let slice = &buf[..n];
        hasher.update(slice);
        if head_bytes.len() < 32 {
            let take = (32 - head_bytes.len()).min(n);
            head_bytes.extend_from_slice(&slice[..take]);
        }

        for &b in slice {
            global_counts[b as usize] += 1;
            cur_counts[b as usize] += 1;
            cur_len += 1;
            offset += 1;

            if cur_len >= block_size as u64 {
                let (ent, _, zr, ar) = shannon_from_counts(&cur_counts, cur_len);
                blocks.push(EntropyBlock {
                    index: blocks.len(),
                    offset_start: cur_start,
                    offset_end: offset,
                    size: cur_len,
                    entropy: ent,
                    zero_ratio: zr,
                    ascii_ratio: ar,
                    anomalous: false,
                });
                cur_counts = [0u64; 256];
                cur_len = 0;
                cur_start = offset;
            }
        }
    }

    if cur_len > 0 {
        let (ent, _, zr, ar) = shannon_from_counts(&cur_counts, cur_len);
        blocks.push(EntropyBlock {
            index: blocks.len(),
            offset_start: cur_start,
            offset_end: offset,
            size: cur_len,
            entropy: ent,
            zero_ratio: zr,
            ascii_ratio: ar,
            anomalous: false,
        });
    }

    let blake3 = hasher.finalize().to_hex().to_string();
    let magic_hint = detect_magic_hint(&head_bytes, path);
    let (global_entropy, unique_bytes, zero_ratio, ascii_ratio) =
        shannon_from_counts(&global_counts, size_bytes);

    let min_block_entropy = blocks
        .iter()
        .map(|b| b.entropy)
        .fold(f64::INFINITY, f64::min);
    let max_block_entropy = blocks
        .iter()
        .map(|b| b.entropy)
        .fold(0.0_f64, f64::max);
    let min_block = if min_block_entropy.is_finite() {
        min_block_entropy
    } else {
        0.0
    };

    let head_end = (blocks.len() / 2).max(1).min(blocks.len());
    let head_entropy = if blocks.is_empty() {
        0.0
    } else {
        blocks[..head_end].iter().map(|b| b.entropy).sum::<f64>() / (head_end as f64)
    };
    let tail_start = (blocks.len() * 3) / 4;
    let tail_slice = if blocks.is_empty() {
        &[][..]
    } else {
        &blocks[tail_start..]
    };
    let tail_entropy = if tail_slice.is_empty() {
        head_entropy
    } else {
        tail_slice.iter().map(|b| b.entropy).sum::<f64>() / (tail_slice.len() as f64)
    };

    let (classification, verdict, has_anomaly, anomalies) = classify_file(
        global_entropy,
        zero_ratio,
        ascii_ratio,
        head_entropy,
        tail_entropy,
        min_block,
        max_block_entropy,
        &magic_hint,
    );

    if has_anomaly {
        for blk in &mut blocks {
            if blk.entropy >= 7.35 {
                blk.anomalous = true;
            }
        }
    }

    let file_name = path
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("file")
        .to_string();

    Ok(FileEntropyReport {
        path: path.display().to_string(),
        file_name,
        size_bytes,
        blake3,
        magic_hint,
        global_entropy,
        min_block_entropy: min_block,
        max_block_entropy,
        head_entropy,
        tail_entropy,
        unique_bytes,
        zero_ratio,
        ascii_ratio,
        classification,
        verdict,
        has_anomaly,
        anomalies,
        blocks,
    })
}

fn collect_files(dir: &Path, recursive: bool, out: &mut Vec<std::path::PathBuf>, truncated: &mut bool) {
    if out.len() >= MAX_FOLDER_FILES {
        *truncated = true;
        return;
    }
    let Ok(entries) = fs::read_dir(dir) else {
        return;
    };
    for entry in entries.flatten() {
        if out.len() >= MAX_FOLDER_FILES {
            *truncated = true;
            return;
        }
        let p = entry.path();
        if p.is_file() {
            out.push(p);
        } else if recursive && p.is_dir() {
            collect_files(&p, true, out, truncated);
        }
    }
}

#[tauri::command]
pub async fn analyze_file_entropy(
    path: String,
    block_count: Option<usize>,
) -> Result<FileEntropyReport> {
    tauri::async_runtime::spawn_blocking(move || {
        analyze_file_internal(Path::new(&path), block_count.unwrap_or(64))
    })
    .await
    .map_err(|e| YeCryptError::InvalidPath(e.to_string()))?
}

#[tauri::command]
pub async fn analyze_folder_entropy(
    folder_path: String,
    recursive: Option<bool>,
) -> Result<FolderEntropyReport> {
    tauri::async_runtime::spawn_blocking(move || {
        let dir = Path::new(&folder_path);
        if !dir.is_dir() {
            return Err(YeCryptError::InvalidPath(format!(
                "Folder not found: {folder_path}"
            )));
        }
        let mut files = Vec::new();
        let mut truncated = false;
        collect_files(dir, recursive.unwrap_or(true), &mut files, &mut truncated);

        let mut items = Vec::with_capacity(files.len());
        let mut encrypted_or_random_count = 0usize;
        let mut anomalous_count = 0usize;
        let mut zeroed_count = 0usize;
        let mut plaintext_count = 0usize;

        for f in files {
            if let Ok(rep) = analyze_file_internal(&f, 16) {
                match rep.classification.as_str() {
                    "compressed_or_encrypted" => encrypted_or_random_count += 1,
                    "mixed_anomalous" => anomalous_count += 1,
                    "zeroed" => zeroed_count += 1,
                    "plaintext" => plaintext_count += 1,
                    _ => {}
                }
                items.push(FolderEntropyItem {
                    path: rep.path,
                    file_name: rep.file_name,
                    size_bytes: rep.size_bytes,
                    magic_hint: rep.magic_hint,
                    global_entropy: rep.global_entropy,
                    head_entropy: rep.head_entropy,
                    tail_entropy: rep.tail_entropy,
                    zero_ratio: rep.zero_ratio,
                    classification: rep.classification,
                    has_anomaly: rep.has_anomaly,
                });
            }
        }

        items.sort_by(|a, b| {
            b.has_anomaly
                .cmp(&a.has_anomaly)
                .then_with(|| {
                    b.global_entropy
                        .partial_cmp(&a.global_entropy)
                        .unwrap_or(std::cmp::Ordering::Equal)
                })
        });

        Ok(FolderEntropyReport {
            folder_path,
            total_files: items.len(),
            truncated,
            encrypted_or_random_count,
            anomalous_count,
            zeroed_count,
            plaintext_count,
            items,
        })
    })
    .await
    .map_err(|e| YeCryptError::InvalidPath(e.to_string()))?
}

#[cfg(test)]
mod tests {
    use super::*;
    use rand::RngExt;

    #[test]
    fn detects_zeroed_plaintext_and_mixed_anomaly() {
        let dir = std::env::temp_dir().join("yecrypt_entropy_test");
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();

        let zero_path = dir.join("wiped.bin");
        fs::write(&zero_path, vec![0u8; 8192]).unwrap();
        let zero_rep = analyze_file_internal(&zero_path, 16).unwrap();
        assert_eq!(zero_rep.classification, "zeroed");
        assert!(zero_rep.global_entropy < 0.01);

        let text_path = dir.join("notes.txt");
        fs::write(&text_path, "YeCrypt security audit log line.\n".repeat(300)).unwrap();
        let text_rep = analyze_file_internal(&text_path, 16).unwrap();
        assert_eq!(text_rep.classification, "plaintext");
        assert!(!text_rep.has_anomaly);

        // Mixed file: plaintext header + random high-entropy tail
        let mixed_path = dir.join("document.txt");
        let mut mixed = "Normal corporate report header.\n".repeat(400).into_bytes();
        let mut tail = vec![0u8; 8192];
        rand::rng().fill(&mut tail[..]);
        mixed.extend_from_slice(&tail);
        fs::write(&mixed_path, mixed).unwrap();
        let mixed_rep = analyze_file_internal(&mixed_path, 32).unwrap();
        assert_eq!(mixed_rep.classification, "mixed_anomalous");
        assert!(mixed_rep.has_anomaly);

        let _ = fs::remove_dir_all(&dir);
    }
}
