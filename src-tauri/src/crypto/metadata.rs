use std::fs;
use std::io::{Cursor, Read as _, Write as _};
use std::path::Path;

use serde::Serialize;
use walkdir::WalkDir;
use zip::write::SimpleFileOptions;
use zip::{CompressionMethod, DateTime as ZipDateTime, ZipArchive, ZipWriter};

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

fn find_subslice(haystack: &[u8], needle: &[u8], start: usize) -> Option<usize> {
    if needle.is_empty() || start + needle.len() > haystack.len() {
        return None;
    }
    haystack[start..]
        .windows(needle.len())
        .position(|w| w == needle)
        .map(|rel| start + rel)
}

fn process_pdf(data: &[u8]) -> Result<(Vec<u8>, Vec<String>)> {
    if data.len() < 8 || !data.starts_with(b"%PDF-") {
        return Err(YeCryptError::InvalidFormat("Invalid PDF file.".into()));
    }
    let mut out = data.to_vec();
    let mut removed = Vec::new();

    const PDF_INFO_KEYS: &[&[u8]] = &[
        b"/Author",
        b"/Creator",
        b"/Producer",
        b"/Title",
        b"/Subject",
        b"/Keywords",
        b"/CreationDate",
        b"/ModDate",
    ];

    // Byte-length-preserving sanitization keeps PDF xref offsets intact.
    for key in PDF_INFO_KEYS {
        let mut search_from = 0usize;
        while let Some(pos) = find_subslice(&out, key, search_from) {
            let mut cursor = pos + key.len();
            // Ensure key boundary (whitespace, '(' or '<' or '/')
            if cursor < out.len()
                && !matches!(out[cursor], b' ' | b'\t' | b'\r' | b'\n' | b'(' | b'<')
            {
                search_from = cursor;
                continue;
            }
            while cursor < out.len() && matches!(out[cursor], b' ' | b'\t' | b'\r' | b'\n') {
                cursor += 1;
            }
            if cursor >= out.len() {
                break;
            }

            if out[cursor] == b'(' {
                let inner_start = cursor + 1;
                let mut i = inner_start;
                let mut depth = 1usize;
                let mut escaped = false;
                while i < out.len() && depth > 0 {
                    let b = out[i];
                    if escaped {
                        escaped = false;
                    } else if b == b'\\' {
                        escaped = true;
                    } else if b == b'(' {
                        depth += 1;
                    } else if b == b')' {
                        depth -= 1;
                        if depth == 0 {
                            break;
                        }
                    }
                    i += 1;
                }
                if depth == 0 && i > inner_start {
                    let has_non_space = out[inner_start..i].iter().any(|&b| b != b' ');
                    if has_non_space {
                        for byte in &mut out[inner_start..i] {
                            *byte = b' ';
                        }
                        let tag = String::from_utf8_lossy(key).into_owned();
                        if !removed.contains(&tag) {
                            removed.push(tag);
                        }
                    }
                }
                search_from = i.saturating_add(1);
            } else if out[cursor] == b'<' && out.get(cursor + 1) != Some(&b'<') {
                let inner_start = cursor + 1;
                if let Some(close_rel) = out[inner_start..].iter().position(|&b| b == b'>') {
                    let inner_end = inner_start + close_rel;
                    if inner_end > inner_start {
                        let has_non_space = out[inner_start..inner_end]
                            .iter()
                            .any(|&b| !matches!(b, b'2' | b'0' | b' '));
                        if has_non_space {
                            for byte in &mut out[inner_start..inner_end] {
                                *byte = b' ';
                            }
                            let tag = String::from_utf8_lossy(key).into_owned();
                            if !removed.contains(&tag) {
                                removed.push(tag);
                            }
                        }
                    }
                    search_from = inner_end + 1;
                } else {
                    search_from = inner_start;
                }
            } else {
                search_from = cursor;
            }
        }
    }

    // Blank out embedded XMP metadata blocks while preserving exact byte length
    let mut xmp_from = 0usize;
    while let Some(xmp_start) = find_subslice(&out, b"<x:xmpmeta", xmp_from) {
        if let Some(xmp_end_rel) = find_subslice(&out, b"</x:xmpmeta>", xmp_start) {
            let xmp_end = xmp_end_rel + b"</x:xmpmeta>".len();
            for byte in &mut out[xmp_start..xmp_end] {
                *byte = b' ';
            }
            if !removed.iter().any(|t| t == "XMP Metadata") {
                removed.push("XMP Metadata".into());
            }
            xmp_from = xmp_end;
        } else {
            break;
        }
    }

    Ok((out, removed))
}

fn process_office(data: &[u8]) -> Result<(Vec<u8>, Vec<String>)> {
    let reader = Cursor::new(data);
    let mut archive = ZipArchive::new(reader)
        .map_err(|_| YeCryptError::InvalidFormat("Invalid Office (OOXML) archive.".into()))?;

    let mut out_buf = Vec::with_capacity(data.len());
    let mut removed = Vec::new();
    let zero_dt = ZipDateTime::from_date_and_time(1980, 1, 1, 0, 0, 0).unwrap_or_default();

    {
        let mut writer = ZipWriter::new(Cursor::new(&mut out_buf));
        for i in 0..archive.len() {
            let mut file = archive
                .by_index(i)
                .map_err(|e| YeCryptError::InvalidFormat(e.to_string()))?;
            let name = file
                .name()
                .map_err(|e| YeCryptError::InvalidFormat(e.to_string()))?
                .to_string();

            if file.is_dir() {
                let opts = SimpleFileOptions::default().last_modified_time(zero_dt);
                writer
                    .add_directory(&name, opts)
                    .map_err(|e| YeCryptError::InvalidFormat(e.to_string()))?;
                continue;
            }

            if name.eq_ignore_ascii_case("docProps/custom.xml") {
                removed.push("Custom Properties (docProps/custom.xml)".into());
                continue;
            }

            let method = match file.compression() {
                CompressionMethod::Stored => CompressionMethod::Stored,
                _ => CompressionMethod::Deflated,
            };
            let opts = SimpleFileOptions::default()
                .compression_method(method)
                .last_modified_time(zero_dt);

            if name.eq_ignore_ascii_case("docProps/core.xml") {
                let mut orig = String::new();
                let _ = file.read_to_string(&mut orig);
                if orig.contains("creator")
                    || orig.contains("lastModifiedBy")
                    || orig.contains("created")
                    || orig.contains("modified")
                    || orig.contains("title")
                    || orig.contains("subject")
                {
                    removed.push("Author & Timestamps (docProps/core.xml)".into());
                }
                let clean_core = r#"<?xml version="1.0" encoding="UTF-8" standalone="yes"?>
<cp:coreProperties xmlns:cp="http://schemas.openxmlformats.org/package/2006/metadata/core-properties" xmlns:dc="http://purl.org/dc/elements/1.1/" xmlns:dcterms="http://purl.org/dc/terms/" xmlns:xsi="http://www.w3.org/2001/XMLSchema-instance"/>"#;
                writer
                    .start_file(&name, opts)
                    .map_err(|e| YeCryptError::InvalidFormat(e.to_string()))?;
                writer.write_all(clean_core.as_bytes())?;
                continue;
            }

            if name.eq_ignore_ascii_case("docProps/app.xml") {
                let mut orig = String::new();
                let _ = file.read_to_string(&mut orig);
                if orig.contains("Company")
                    || orig.contains("Manager")
                    || orig.contains("Application")
                {
                    removed.push("Company & Software (docProps/app.xml)".into());
                }
                let clean_app = r#"<?xml version="1.0" encoding="UTF-8" standalone="yes"?>
<Properties xmlns="http://schemas.openxmlformats.org/officeDocument/2006/extended-properties"/>"#;
                writer
                    .start_file(&name, opts)
                    .map_err(|e| YeCryptError::InvalidFormat(e.to_string()))?;
                writer.write_all(clean_app.as_bytes())?;
                continue;
            }

            let mut entry_bytes = Vec::new();
            file.read_to_end(&mut entry_bytes)?;
            writer
                .start_file(&name, opts)
                .map_err(|e| YeCryptError::InvalidFormat(e.to_string()))?;
            writer.write_all(&entry_bytes)?;
        }
        writer
            .finish()
            .map_err(|e| YeCryptError::InvalidFormat(e.to_string()))?;
    }

    Ok((out_buf, removed))
}

pub fn is_supported_metadata_path(path: &Path) -> bool {
    let ext = path
        .extension()
        .and_then(|e| e.to_str())
        .map(|s| s.to_ascii_lowercase())
        .unwrap_or_default();
    matches!(
        ext.as_str(),
        "jpg" | "jpeg" | "png" | "webp" | "wav" | "mp3" | "pdf" | "docx" | "xlsx" | "pptx"
    )
}

pub fn collect_supported_metadata_files(paths: &[String]) -> Vec<String> {
    let mut out = Vec::new();
    for raw in paths {
        let p = Path::new(raw);
        if p.is_file() {
            if is_supported_metadata_path(p) {
                out.push(p.display().to_string());
            }
        } else if p.is_dir() {
            for entry in WalkDir::new(p).into_iter().filter_map(|e| e.ok()) {
                let ep = entry.path();
                if ep.is_file() && is_supported_metadata_path(ep) {
                    let stem = ep
                        .file_stem()
                        .and_then(|s| s.to_str())
                        .unwrap_or_default();
                    if !stem.ends_with("_clean") {
                        out.push(ep.display().to_string());
                    }
                }
            }
        }
    }
    out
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
        "pdf" => ("PDF (In-Place Scrub)", process_pdf(&data)?),
        "docx" => ("Word (.docx OOXML)", process_office(&data)?),
        "xlsx" => ("Excel (.xlsx OOXML)", process_office(&data)?),
        "pptx" => ("PowerPoint (.pptx OOXML)", process_office(&data)?),
        _ => {
            return Err(YeCryptError::InvalidFormat(
                "Unsupported file type. Supports JPG, JPEG, PNG, WebP, WAV, MP3, PDF, DOCX, XLSX, and PPTX.".into(),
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
