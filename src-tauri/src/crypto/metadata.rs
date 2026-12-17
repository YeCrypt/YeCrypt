use std::fs;
use std::path::Path;

use serde::Serialize;

use crate::error::{Result, YeCryptError};

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct MetadataReport {
    pub format: String,
    pub file_size: u64,
    pub found_tags: Vec<String>,
    pub has_metadata: bool,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct MetadataStripResult {
    pub output_path: String,
    pub format: String,
    pub original_size: u64,
    pub cleaned_size: u64,
    pub bytes_removed: u64,
    pub removed_tags: Vec<String>,
}

fn process_jpeg(data: &[u8]) -> Result<(Vec<u8>, Vec<String>)> {
    if data.len() < 4 || data[0] != 0xff || data[1] != 0xd8 {
        return Err(YeCryptError::InvalidFormat("Invalid JPEG file.".into()));
    }
    let mut out = Vec::with_capacity(data.len());
    out.extend_from_slice(&[0xff, 0xd8]);
    let mut removed = Vec::new();
    let mut pos = 2usize;

    while pos < data.len() {
        if data[pos] != 0xff {
            out.extend_from_slice(&data[pos..]);
            break;
        }
        while pos < data.len() && data[pos] == 0xff {
            pos += 1;
        }
        if pos >= data.len() {
            break;
        }
        let marker = data[pos];
        pos += 1;

        // Standalone markers (TEM, RST0..7, SOI, EOI)
        if marker == 0x01 || (0xd0..=0xd9).contains(&marker) {
            out.push(0xff);
            out.push(marker);
            if marker == 0xd9 {
                break;
            }
            continue;
        }

        if pos + 2 > data.len() {
            break;
        }
        let seg_len = u16::from_be_bytes([data[pos], data[pos + 1]]) as usize;
        if seg_len < 2 || pos + seg_len > data.len() {
            return Err(YeCryptError::InvalidFormat("Corrupted JPEG segment.".into()));
        }

        // SOS (0xDA): copy marker + header + rest of entropy-coded scan until EOI
        if marker == 0xda {
            out.push(0xff);
            out.push(marker);
            out.extend_from_slice(&data[pos..]);
            break;
        }

        // Strip APP1..APP15 (EXIF/GPS/XMP/IPTC/ICC) and COM (0xFE)
        if (0xe1..=0xef).contains(&marker) || marker == 0xfe {
            let tag = match marker {
                0xe1 => "EXIF / XMP (APP1)".to_string(),
                0xe2 => "ICC / FlashPix (APP2)".to_string(),
                0xed => "IPTC / Photoshop (APP13)".to_string(),
                0xee => "Adobe (APP14)".to_string(),
                0xfe => "JPEG Comment (COM)".to_string(),
                _ => format!("APP{} (0xFF{:02X})", marker - 0xe0, marker),
            };
            if !removed.contains(&tag) {
                removed.push(tag);
            }
            pos += seg_len;
            continue;
        }

        out.push(0xff);
        out.push(marker);
        out.extend_from_slice(&data[pos..pos + seg_len]);
        pos += seg_len;
    }

    Ok((out, removed))
}

fn process_png(data: &[u8]) -> Result<(Vec<u8>, Vec<String>)> {
    const PNG_SIG: &[u8; 8] = b"\x89PNG\r\n\x1a\n";
    if data.len() < 16 || &data[..8] != PNG_SIG {
        return Err(YeCryptError::InvalidFormat("Invalid PNG file.".into()));
    }
    let mut out = Vec::with_capacity(data.len());
    out.extend_from_slice(PNG_SIG);
    let mut removed = Vec::new();
    let mut pos = 8usize;

    while pos + 12 <= data.len() {
        let len = u32::from_be_bytes(data[pos..pos + 4].try_into().unwrap()) as usize;
        let total_chunk = 12 + len;
        if pos + total_chunk > data.len() {
            return Err(YeCryptError::InvalidFormat("Corrupted PNG chunk.".into()));
        }
        let chunk_type = &data[pos + 4..pos + 8];
        let is_meta = matches!(
            chunk_type,
            b"eXIf" | b"tEXt" | b"zTXt" | b"iTXt" | b"tIME" | b"pCAL" | b"sCAL"
        );
        if is_meta {
            let name = String::from_utf8_lossy(chunk_type).into_owned();
            if !removed.contains(&name) {
                removed.push(name);
            }
        } else {
            out.extend_from_slice(&data[pos..pos + total_chunk]);
        }
        pos += total_chunk;
        if chunk_type == b"IEND" {
            break;
        }
    }

    Ok((out, removed))
}

fn process_webp(data: &[u8]) -> Result<(Vec<u8>, Vec<String>)> {
    if data.len() < 16 || &data[..4] != b"RIFF" || &data[8..12] != b"WEBP" {
        return Err(YeCryptError::InvalidFormat("Invalid WebP file.".into()));
    }
    let mut body = Vec::with_capacity(data.len());
    body.extend_from_slice(b"WEBP");
    let mut removed = Vec::new();
    let mut pos = 12usize;

    while pos + 8 <= data.len() {
        let chunk_id = &data[pos..pos + 4];
        let chunk_size = u32::from_le_bytes(data[pos + 4..pos + 8].try_into().unwrap()) as usize;
        let padded = chunk_size + (chunk_size & 1);
        let end = (pos + 8 + padded).min(data.len());

        if chunk_id == b"EXIF" || chunk_id == b"XMP " {
            let name = String::from_utf8_lossy(chunk_id).trim().to_string();
            if !removed.contains(&name) {
                removed.push(name);
            }
        } else {
            let start_idx = body.len();
            body.extend_from_slice(&data[pos..end]);
            // Clear EXIF (bit 3 = 0x08) and XMP (bit 2 = 0x04) flags in VP8X if present
            if chunk_id == b"VP8X" && body.len() >= start_idx + 9 {
                body[start_idx + 8] &= !(0x08 | 0x04);
            }
        }
        pos = pos + 8 + padded;
    }

    let mut out = Vec::with_capacity(8 + body.len());
    out.extend_from_slice(b"RIFF");
    out.extend_from_slice(&(body.len() as u32).to_le_bytes());
    out.extend_from_slice(&body);
    Ok((out, removed))
}

fn process_wav(data: &[u8]) -> Result<(Vec<u8>, Vec<String>)> {
    if data.len() < 16 || &data[..4] != b"RIFF" || &data[8..12] != b"WAVE" {
        return Err(YeCryptError::InvalidFormat("Invalid WAV file.".into()));
    }
    let mut body = Vec::with_capacity(data.len());
    body.extend_from_slice(b"WAVE");
    let mut removed = Vec::new();
    let mut pos = 12usize;

    while pos + 8 <= data.len() {
        let chunk_id = &data[pos..pos + 4];
        let chunk_size = u32::from_le_bytes(data[pos + 4..pos + 8].try_into().unwrap()) as usize;
        let padded = chunk_size + (chunk_size & 1);
        let end = (pos + 8 + padded).min(data.len());

        let is_meta = matches!(
            chunk_id,
            b"LIST" | b"id3 " | b"ID3 " | b"bext" | b"iXML" | b"DISP"
        );
        if is_meta {
            let name = String::from_utf8_lossy(chunk_id).trim().to_string();
            if !removed.contains(&name) {
                removed.push(name);
            }
        } else {
            body.extend_from_slice(&data[pos..end]);
        }
        pos = pos + 8 + padded;
    }

    let mut out = Vec::with_capacity(8 + body.len());
    out.extend_from_slice(b"RIFF");
    out.extend_from_slice(&(body.len() as u32).to_le_bytes());
    out.extend_from_slice(&body);
    Ok((out, removed))
}

fn process_mp3(data: &[u8]) -> Result<(Vec<u8>, Vec<String>)> {
    let mut start = 0usize;
    let mut end = data.len();
    let mut removed = Vec::new();

    // Strip ID3v2 header
    if data.len() >= 10 && &data[..3] == b"ID3" {
        let sz = (((data[6] & 0x7f) as usize) << 21)
            | (((data[7] & 0x7f) as usize) << 14)
            | (((data[8] & 0x7f) as usize) << 7)
            | ((data[9] & 0x7f) as usize);
        let tag_end = (10 + sz).min(data.len());
        start = tag_end;
        removed.push("ID3v2 Tag".into());
    }

    // Strip trailing ID3v1 (128 bytes starting with "TAG")
    if end >= start + 128 && &data[end - 128..end - 125] == b"TAG" {
        end -= 128;
        removed.push("ID3v1 Tag".into());
    }

    Ok((data[start..end].to_vec(), removed))
}

fn run_metadata_processor(path: &Path) -> Result<(String, Vec<u8>, Vec<String>, u64)> {
    let data = fs::read(path)?;
    let orig_size = data.len() as u64;
    let ext = path
        .extension()
        .and_then(|e| e.to_str())
        .map(|s| s.to_ascii_lowercase())
        .unwrap_or_default();

    let (format, (cleaned, removed)) = match ext.as_str() {
        "jpg" | "jpeg" => ("JPEG (Lossless)", process_jpeg(&data)?),
        "png" => ("PNG (Lossless)", process_png(&data)?),
        "webp" => ("WebP (Lossless)", process_webp(&data)?),
        "wav" => ("WAV (Lossless)", process_wav(&data)?),
        "mp3" => ("MP3 (Lossless)", process_mp3(&data)?),
        _ => {
            return Err(YeCryptError::InvalidFormat(
                "Unsupported file type. Supports JPG, JPEG, PNG, WebP, WAV, and MP3.".into(),
            ))
        }
    };

    Ok((format.to_string(), cleaned, removed, orig_size))
}

pub fn inspect_file_metadata(path: &Path) -> Result<MetadataReport> {
    let (format, _, found_tags, file_size) = run_metadata_processor(path)?;
    Ok(MetadataReport {
        format,
        file_size,
        has_metadata: !found_tags.is_empty(),
        found_tags,
    })
}

pub fn strip_file_metadata(src: &Path, dest: &Path) -> Result<MetadataStripResult> {
    let (format, cleaned, removed_tags, original_size) = run_metadata_processor(src)?;
    let cleaned_size = cleaned.len() as u64;
    fs::write(dest, &cleaned)?;
    Ok(MetadataStripResult {
        output_path: dest.display().to_string(),
        format,
        original_size,
        cleaned_size,
        bytes_removed: original_size.saturating_sub(cleaned_size),
        removed_tags,
    })
}
