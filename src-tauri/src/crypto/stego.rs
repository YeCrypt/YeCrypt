use std::fs;
use std::path::Path;

use image::ImageFormat;
use serde::Serialize;
use sha3::{Digest, Sha3_256};

use crate::error::{Result, YeCryptError};

const STEGO_MAGIC: &[u8; 4] = b"YECS";
const STEGO_VERSION: u8 = 1;
const STEGO_HEADER_LEN: usize = 4 + 1 + 1 + 8 + 32; // 46 bytes

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct StegoCapacityReport {
    pub carrier_kind: String,
    pub capacity_bytes: u64,
    pub carrier_size: u64,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct StegoEmbedResult {
    pub output_path: String,
    pub carrier_kind: String,
    pub payload_size: u64,
    pub capacity_bytes: u64,
    pub output_size: u64,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct StegoExtractResult {
    pub output_path: String,
    pub carrier_kind: String,
    pub payload_size: u64,
    pub sha3_256_hex: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum CarrierKind {
    ImagePng,
    WavPcm16,
}

fn detect_carrier_kind(path: &Path) -> Result<CarrierKind> {
    let ext = path
        .extension()
        .and_then(|e| e.to_str())
        .map(|s| s.to_ascii_lowercase())
        .unwrap_or_default();
    match ext.as_str() {
        "png" | "jpg" | "jpeg" | "webp" => Ok(CarrierKind::ImagePng),
        "wav" => Ok(CarrierKind::WavPcm16),
        _ => Err(YeCryptError::InvalidFormat(
            "Unsupported carrier format. Use PNG, JPG, WebP, or 16-bit PCM WAV.".into(),
        )),
    }
}

fn build_stego_packet(payload: &[u8]) -> Vec<u8> {
    let hash = Sha3_256::digest(payload);
    let mut packet = Vec::with_capacity(STEGO_HEADER_LEN + payload.len());
    packet.extend_from_slice(STEGO_MAGIC);
    packet.push(STEGO_VERSION);
    packet.push(0); // reserved flags
    packet.extend_from_slice(&(payload.len() as u64).to_le_bytes());
    packet.extend_from_slice(&hash);
    packet.extend_from_slice(payload);
    packet
}

fn parse_stego_header(header: &[u8]) -> Result<(u64, [u8; 32])> {
    if header.len() < STEGO_HEADER_LEN || &header[..4] != STEGO_MAGIC {
        return Err(YeCryptError::InvalidFormat(
            "No hidden YeCrypt payload found in this carrier.".into(),
        ));
    }
    if header[4] != STEGO_VERSION {
        return Err(YeCryptError::InvalidFormat(format!(
            "Unsupported stego packet version: {}",
            header[4]
        )));
    }
    let len = u64::from_le_bytes(header[6..14].try_into().unwrap());
    let mut expected_hash = [0u8; 32];
    expected_hash.copy_from_slice(&header[14..46]);
    Ok((len, expected_hash))
}

fn find_wav_pcm16_data_range(wav: &[u8]) -> Result<(usize, usize)> {
    if wav.len() < 44 || &wav[0..4] != b"RIFF" || &wav[8..12] != b"WAVE" {
        return Err(YeCryptError::InvalidFormat(
            "Invalid RIFF/WAVE file.".into(),
        ));
    }
    let mut pos = 12usize;
    let mut audio_format = 0u16;
    let mut bits_per_sample = 0u16;
    let mut data_range: Option<(usize, usize)> = None;

    while pos + 8 <= wav.len() {
        let chunk_id = &wav[pos..pos + 4];
        let chunk_size = u32::from_le_bytes(wav[pos + 4..pos + 8].try_into().unwrap()) as usize;
        let payload_start = pos + 8;
        let payload_end = payload_start.saturating_add(chunk_size).min(wav.len());

        if chunk_id == b"fmt " && payload_end - payload_start >= 16 {
            audio_format = u16::from_le_bytes([wav[payload_start], wav[payload_start + 1]]);
            bits_per_sample = u16::from_le_bytes([wav[payload_start + 14], wav[payload_start + 15]]);
        } else if chunk_id == b"data" {
            data_range = Some((payload_start, payload_end));
        }

        // RIFF chunks are padded to even byte boundaries
        pos = payload_start + chunk_size + (chunk_size & 1);
    }

    if audio_format != 1 || bits_per_sample != 16 {
        return Err(YeCryptError::InvalidFormat(
            "WAV steganography requires uncompressed 16-bit PCM audio.".into(),
        ));
    }
    data_range.ok_or_else(|| YeCryptError::InvalidFormat("WAV file missing data chunk.".into()))
}

pub fn measure_stego_capacity(carrier_path: &Path) -> Result<StegoCapacityReport> {
    let meta = fs::metadata(carrier_path)?;
    let kind = detect_carrier_kind(carrier_path)?;
    match kind {
        CarrierKind::ImagePng => {
            let img = image::open(carrier_path)
                .map_err(|e| YeCryptError::InvalidFormat(format!("Failed to decode image: {e}")))?;
            let total_bits = (img.width() as u64) * (img.height() as u64) * 3;
            let cap = (total_bits / 8).saturating_sub(STEGO_HEADER_LEN as u64);
            Ok(StegoCapacityReport {
                carrier_kind: "PNG / Image (RGB-LSB)".into(),
                capacity_bytes: cap,
                carrier_size: meta.len(),
            })
        }
        CarrierKind::WavPcm16 => {
            let wav = fs::read(carrier_path)?;
            let (start, end) = find_wav_pcm16_data_range(&wav)?;
            let samples = ((end - start) / 2) as u64;
            let cap = (samples / 8).saturating_sub(STEGO_HEADER_LEN as u64);
            Ok(StegoCapacityReport {
                carrier_kind: "WAV 16-bit PCM (LSB)".into(),
                capacity_bytes: cap,
                carrier_size: meta.len(),
            })
        }
    }
}

pub fn embed_in_carrier(
    carrier_path: &Path,
    payload_path: &Path,
    output_path: &Path,
) -> Result<StegoEmbedResult> {
    let kind = detect_carrier_kind(carrier_path)?;
    let payload = fs::read(payload_path)?;
    if payload.is_empty() {
        return Err(YeCryptError::InvalidPath("Payload file is empty.".into()));
    }
    let packet = build_stego_packet(&payload);

    match kind {
        CarrierKind::ImagePng => {
            let mut rgba = image::open(carrier_path)
                .map_err(|e| YeCryptError::InvalidFormat(format!("Failed to decode image: {e}")))?
                .to_rgba8();
            let raw = rgba.as_mut();
            let total_channels = (raw.len() / 4) * 3;
            let cap = (total_channels / 8).saturating_sub(STEGO_HEADER_LEN) as u64;
            if packet.len() * 8 > total_channels {
                return Err(YeCryptError::InvalidFormat(format!(
                    "Payload ({} bytes) exceeds image capacity ({cap} bytes). Use a larger image.",
                    payload.len()
                )));
            }

            let mut bit_idx = 0usize;
            for px in raw.chunks_exact_mut(4) {
                for c in 0..3 {
                    let byte_idx = bit_idx / 8;
                    if byte_idx >= packet.len() {
                        break;
                    }
                    let bit = (packet[byte_idx] >> (7 - (bit_idx % 8))) & 1;
                    px[c] = (px[c] & 0xfe) | bit;
                    bit_idx += 1;
                }
                if bit_idx / 8 >= packet.len() {
                    break;
                }
            }

            rgba.save_with_format(output_path, ImageFormat::Png)
                .map_err(|e| YeCryptError::InvalidFormat(format!("Failed to save PNG: {e}")))?;
            let out_size = fs::metadata(output_path)?.len();

            Ok(StegoEmbedResult {
                output_path: output_path.display().to_string(),
                carrier_kind: "PNG (RGB-LSB)".into(),
                payload_size: payload.len() as u64,
                capacity_bytes: cap,
                output_size: out_size,
            })
        }
        CarrierKind::WavPcm16 => {
            let mut wav = fs::read(carrier_path)?;
            let (start, end) = find_wav_pcm16_data_range(&wav)?;
            let samples = (end - start) / 2;
            let cap = (samples / 8).saturating_sub(STEGO_HEADER_LEN) as u64;
            if packet.len() * 8 > samples {
                return Err(YeCryptError::InvalidFormat(format!(
                    "Payload ({} bytes) exceeds WAV capacity ({cap} bytes). Use a longer audio file.",
                    payload.len()
                )));
            }

            for (bit_idx, sample) in wav[start..end].chunks_exact_mut(2).enumerate() {
                let byte_idx = bit_idx / 8;
                if byte_idx >= packet.len() {
                    break;
                }
                let bit = (packet[byte_idx] >> (7 - (bit_idx % 8))) & 1;
                // Little-endian 16-bit PCM: LSB of sample is bit 0 of sample[0]
                sample[0] = (sample[0] & 0xfe) | bit;
            }

            fs::write(output_path, &wav)?;
            Ok(StegoEmbedResult {
                output_path: output_path.display().to_string(),
                carrier_kind: "WAV 16-bit PCM (LSB)".into(),
                payload_size: payload.len() as u64,
                capacity_bytes: cap,
                output_size: wav.len() as u64,
            })
        }
    }
}

pub fn extract_from_carrier(carrier_path: &Path, output_path: &Path) -> Result<StegoExtractResult> {
    let kind = detect_carrier_kind(carrier_path)?;
    match kind {
        CarrierKind::ImagePng => {
            let rgba = image::open(carrier_path)
                .map_err(|e| YeCryptError::InvalidFormat(format!("Failed to decode image: {e}")))?
                .to_rgba8();
            let raw = rgba.as_raw();
            let total_channels = (raw.len() / 4) * 3;
            if total_channels < STEGO_HEADER_LEN * 8 {
                return Err(YeCryptError::InvalidFormat(
                    "Image too small to contain hidden payload.".into(),
                ));
            }

            let mut header = [0u8; STEGO_HEADER_LEN];
            let mut bit_idx = 0usize;
            for px in raw.chunks_exact(4) {
                for c in 0..3 {
                    let byte_idx = bit_idx / 8;
                    if byte_idx >= STEGO_HEADER_LEN {
                        break;
                    }
                    let bit = px[c] & 1;
                    header[byte_idx] |= bit << (7 - (bit_idx % 8));
                    bit_idx += 1;
                }
                if bit_idx / 8 >= STEGO_HEADER_LEN {
                    break;
                }
            }

            let (payload_len, expected_hash) = parse_stego_header(&header)?;
            let total_needed_bytes = STEGO_HEADER_LEN + payload_len as usize;
            if total_needed_bytes * 8 > total_channels {
                return Err(YeCryptError::InvalidFormat(
                    "Corrupted stego header: payload length exceeds image capacity.".into(),
                ));
            }

            let mut payload = vec![0u8; payload_len as usize];
            bit_idx = 0;
            for px in raw.chunks_exact(4) {
                for c in 0..3 {
                    let byte_idx = bit_idx / 8;
                    if byte_idx >= total_needed_bytes {
                        break;
                    }
                    if byte_idx >= STEGO_HEADER_LEN {
                        let p_idx = byte_idx - STEGO_HEADER_LEN;
                        payload[p_idx] |= (px[c] & 1) << (7 - (bit_idx % 8));
                    }
                    bit_idx += 1;
                }
                if bit_idx / 8 >= total_needed_bytes {
                    break;
                }
            }

            let actual_hash = Sha3_256::digest(&payload);
            if actual_hash.as_slice() != expected_hash {
                return Err(YeCryptError::AuthenticationFailed);
            }
            fs::write(output_path, &payload)?;
            Ok(StegoExtractResult {
                output_path: output_path.display().to_string(),
                carrier_kind: "PNG (RGB-LSB)".into(),
                payload_size: payload_len,
                sha3_256_hex: hex::encode(actual_hash),
            })
        }
        CarrierKind::WavPcm16 => {
            let wav = fs::read(carrier_path)?;
            let (start, end) = find_wav_pcm16_data_range(&wav)?;
            let samples = (end - start) / 2;
            if samples < STEGO_HEADER_LEN * 8 {
                return Err(YeCryptError::InvalidFormat(
                    "WAV file too short to contain hidden payload.".into(),
                ));
            }

            let mut header = [0u8; STEGO_HEADER_LEN];
            for (bit_idx, sample) in wav[start..end].chunks_exact(2).enumerate() {
                let byte_idx = bit_idx / 8;
                if byte_idx >= STEGO_HEADER_LEN {
                    break;
                }
                header[byte_idx] |= (sample[0] & 1) << (7 - (bit_idx % 8));
            }

            let (payload_len, expected_hash) = parse_stego_header(&header)?;
            let total_needed_bytes = STEGO_HEADER_LEN + payload_len as usize;
            if total_needed_bytes * 8 > samples {
                return Err(YeCryptError::InvalidFormat(
                    "Corrupted stego header: payload length exceeds WAV capacity.".into(),
                ));
            }

            let mut payload = vec![0u8; payload_len as usize];
            for (bit_idx, sample) in wav[start..end].chunks_exact(2).enumerate() {
                let byte_idx = bit_idx / 8;
                if byte_idx >= total_needed_bytes {
                    break;
                }
                if byte_idx >= STEGO_HEADER_LEN {
                    payload[byte_idx - STEGO_HEADER_LEN] |= (sample[0] & 1) << (7 - (bit_idx % 8));
                }
            }

            let actual_hash = Sha3_256::digest(&payload);
            if actual_hash.as_slice() != expected_hash {
                return Err(YeCryptError::AuthenticationFailed);
            }
            fs::write(output_path, &payload)?;
            Ok(StegoExtractResult {
                output_path: output_path.display().to_string(),
                carrier_kind: "WAV 16-bit PCM (LSB)".into(),
                payload_size: payload_len,
                sha3_256_hex: hex::encode(actual_hash),
            })
        }
    }
}
