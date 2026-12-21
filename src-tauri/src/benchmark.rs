//! Local cryptographic & compression hardware benchmark + profile recommender.

use std::io::{Read, Write};
use std::time::Instant;

use aes_gcm::{aead::Aead as AesAead, Aes256Gcm, KeyInit as AesKeyInit, Nonce as AesNonce};
use chacha20poly1305::{XChaCha20Poly1305, XNonce};
use serde::Serialize;

use crate::crypto::kdf::derive_argon2id;
use crate::crypto::types::KdfPreset;
use crate::error::{Result, YeCryptError};

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct CipherBenchResult {
    pub id: String,
    pub name: String,
    pub encrypt_mib_s: f64,
    pub decrypt_mib_s: f64,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct CompressionBenchResult {
    pub id: String,
    pub name: String,
    pub compress_mib_s: f64,
    pub decompress_mib_s: f64,
    pub ratio_percent: f64,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct KdfBenchResult {
    pub preset: String,
    pub memory_mib: u32,
    pub iterations: u32,
    pub duration_ms: u64,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ProfileRecommendation {
    pub use_case: String,
    pub cipher: String,
    pub compression: String,
    pub kdf: String,
    pub reason: String,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct BenchmarkReport {
    pub cpu_threads: usize,
    pub payload_mib: f64,
    pub ciphers: Vec<CipherBenchResult>,
    pub compressions: Vec<CompressionBenchResult>,
    pub kdfs: Vec<KdfBenchResult>,
    pub recommendations: Vec<ProfileRecommendation>,
}

fn build_sample_payload(bytes: usize) -> Vec<u8> {
    // Mix structured text with deterministic pseudo-random bytes for realistic ratios.
    let mut out = Vec::with_capacity(bytes);
    let sample = b"YeCrypt-PQC-Benchmark-Record|ML-KEM-1024|XChaCha20-Poly1305|Argon2id|";
    let mut state: u64 = 0x9e37_79b9_7f4a_7c15;
    while out.len() < bytes {
        out.extend_from_slice(sample);
        state = state.wrapping_mul(6364136223846793005).wrapping_add(1);
        out.extend_from_slice(&state.to_le_bytes());
    }
    out.truncate(bytes);
    out
}

fn mib_per_sec(bytes: usize, secs: f64) -> f64 {
    if secs <= 0.0 {
        return 0.0;
    }
    ((bytes as f64) / (1024.0 * 1024.0)) / secs
}

pub fn run_local_benchmark() -> Result<BenchmarkReport> {
    let cpu_threads = std::thread::available_parallelism()
        .map(|n| n.get())
        .unwrap_or(1);

    let aead_chunk_size = 4 * 1024 * 1024;
    let aead_rounds = 6usize;
    let aead_payload = build_sample_payload(aead_chunk_size);
    let total_aead_bytes = aead_chunk_size * aead_rounds;
    let key = [0x42u8; 32];

    // 1. XChaCha20-Poly1305
    let xcipher = XChaCha20Poly1305::new((&key).into());
    let xnonce = XNonce::try_from(&[0x11u8; 24][..])
        .map_err(|_| YeCryptError::PqcError("Nonce error".into()))?;
    let mut x_ct = Vec::new();
    let t0 = Instant::now();
    for _ in 0..aead_rounds {
        x_ct = xcipher
            .encrypt(&xnonce, aead_payload.as_slice())
            .map_err(|e| YeCryptError::PqcError(e.to_string()))?;
    }
    let x_enc_s = t0.elapsed().as_secs_f64();
    let t1 = Instant::now();
    for _ in 0..aead_rounds {
        let _ = xcipher
            .decrypt(&xnonce, x_ct.as_slice())
            .map_err(|e| YeCryptError::PqcError(e.to_string()))?;
    }
    let x_dec_s = t1.elapsed().as_secs_f64();

    // 2. AES-256-GCM
    let acipher = Aes256Gcm::new((&key).into());
    let anonce = AesNonce::try_from(&[0x22u8; 12][..])
        .map_err(|_| YeCryptError::PqcError("Nonce error".into()))?;
    let mut a_ct = Vec::new();
    let t2 = Instant::now();
    for _ in 0..aead_rounds {
        a_ct = acipher
            .encrypt(&anonce, aead_payload.as_slice())
            .map_err(|e| YeCryptError::PqcError(e.to_string()))?;
    }
    let a_enc_s = t2.elapsed().as_secs_f64();
    let t3 = Instant::now();
    for _ in 0..aead_rounds {
        let _ = acipher
            .decrypt(&anonce, a_ct.as_slice())
            .map_err(|e| YeCryptError::PqcError(e.to_string()))?;
    }
    let a_dec_s = t3.elapsed().as_secs_f64();

    let ciphers = vec![
        CipherBenchResult {
            id: "XChaCha20Poly1305".into(),
            name: "XChaCha20-Poly1305".into(),
            encrypt_mib_s: mib_per_sec(total_aead_bytes, x_enc_s),
            decrypt_mib_s: mib_per_sec(total_aead_bytes, x_dec_s),
        },
        CipherBenchResult {
            id: "Aes256Gcm".into(),
            name: "AES-256-GCM".into(),
            encrypt_mib_s: mib_per_sec(total_aead_bytes, a_enc_s),
            decrypt_mib_s: mib_per_sec(total_aead_bytes, a_dec_s),
        },
    ];

    // 3. Compression algorithms (2 MiB payload)
    let comp_bytes = 2 * 1024 * 1024;
    let comp_payload = &aead_payload[..comp_bytes];
    let mut compressions = Vec::new();

    // LZ4
    {
        let ts = Instant::now();
        let compressed = lz4_flex::compress_prepend_size(comp_payload);
        let c_s = ts.elapsed().as_secs_f64();
        let td = Instant::now();
        let _ = lz4_flex::decompress_size_prepended(&compressed)
            .map_err(|e| YeCryptError::InvalidFormat(e.to_string()))?;
        let d_s = td.elapsed().as_secs_f64();
        compressions.push(CompressionBenchResult {
            id: "lz4".into(),
            name: "LZ4".into(),
            compress_mib_s: mib_per_sec(comp_bytes, c_s),
            decompress_mib_s: mib_per_sec(comp_bytes, d_s),
            ratio_percent: (compressed.len() as f64 / comp_bytes as f64) * 100.0,
        });
    }

    // Zstd Fast (level 1) & Balanced (level 6)
    for (id, label, level) in [
        ("zstd-fast", "Zstd (Fast)", 1),
        ("zstd-balanced", "Zstd (Balanced)", 6),
    ] {
        let ts = Instant::now();
        let compressed = zstd::bulk::compress(comp_payload, level)?;
        let c_s = ts.elapsed().as_secs_f64();
        let td = Instant::now();
        let _ = zstd::bulk::decompress(&compressed, comp_bytes)?;
        let d_s = td.elapsed().as_secs_f64();
        compressions.push(CompressionBenchResult {
            id: id.into(),
            name: label.into(),
            compress_mib_s: mib_per_sec(comp_bytes, c_s),
            decompress_mib_s: mib_per_sec(comp_bytes, d_s),
            ratio_percent: (compressed.len() as f64 / comp_bytes as f64) * 100.0,
        });
    }

    // Brotli (quality 4)
    {
        let ts = Instant::now();
        let mut compressed = Vec::new();
        {
            let mut writer = brotli::CompressorWriter::new(&mut compressed, 4096, 4, 22);
            writer.write_all(comp_payload)?;
        }
        let c_s = ts.elapsed().as_secs_f64();
        let td = Instant::now();
        let mut decompressed = Vec::with_capacity(comp_bytes);
        let mut reader = brotli::Decompressor::new(compressed.as_slice(), 4096);
        reader.read_to_end(&mut decompressed)?;
        let d_s = td.elapsed().as_secs_f64();
        compressions.push(CompressionBenchResult {
            id: "brotli".into(),
            name: "Brotli".into(),
            compress_mib_s: mib_per_sec(comp_bytes, c_s),
            decompress_mib_s: mib_per_sec(comp_bytes, d_s),
            ratio_percent: (compressed.len() as f64 / comp_bytes as f64) * 100.0,
        });
    }

    // XZ (level 3)
    {
        let ts = Instant::now();
        let mut compressed = Vec::new();
        {
            let mut enc = liblzma::write::XzEncoder::new(&mut compressed, 3);
            enc.write_all(comp_payload)?;
            enc.finish()?;
        }
        let c_s = ts.elapsed().as_secs_f64();
        let td = Instant::now();
        let mut decompressed = Vec::with_capacity(comp_bytes);
        let mut dec = liblzma::read::XzDecoder::new(compressed.as_slice());
        dec.read_to_end(&mut decompressed)?;
        let d_s = td.elapsed().as_secs_f64();
        compressions.push(CompressionBenchResult {
            id: "xz".into(),
            name: "XZ (LZMA2)".into(),
            compress_mib_s: mib_per_sec(comp_bytes, c_s),
            decompress_mib_s: mib_per_sec(comp_bytes, d_s),
            ratio_percent: (compressed.len() as f64 / comp_bytes as f64) * 100.0,
        });
    }

    // 4. Argon2id presets
    let salt = [0x33u8; 32];
    let mut kdfs = Vec::new();
    for (label, preset) in [
        ("Standard", KdfPreset::Standard),
        ("High", KdfPreset::High),
        ("Paranoid", KdfPreset::Paranoid),
    ] {
        let (m, t, p) = preset.params();
        let tk = Instant::now();
        let _ = derive_argon2id("benchmark-passphrase-123", &salt, m, t, p)?;
        let ms = tk.elapsed().as_millis() as u64;
        kdfs.push(KdfBenchResult {
            preset: label.into(),
            memory_mib: m / 1024,
            iterations: t,
            duration_ms: ms,
        });
    }

    // 5. Recommendations
    let fastest_cipher = if ciphers[1].encrypt_mib_s > ciphers[0].encrypt_mib_s * 1.15 {
        &ciphers[1]
    } else {
        &ciphers[0]
    };
    let fastest_comp = compressions
        .iter()
        .max_by(|a, b| a.compress_mib_s.total_cmp(&b.compress_mib_s))
        .unwrap_or(&compressions[0]);
    let best_ratio_comp = compressions
        .iter()
        .filter(|c| c.compress_mib_s >= 15.0)
        .min_by(|a, b| a.ratio_percent.total_cmp(&b.ratio_percent))
        .unwrap_or(&compressions[1]);
    let paranoid_ms = kdfs.last().map(|k| k.duration_ms).unwrap_or(2000);
    let backup_kdf = if paranoid_ms <= 1200 { "Paranoid" } else { "High" };

    let recommendations = vec![
        ProfileRecommendation {
            use_case: "Large Files & Media".into(),
            cipher: fastest_cipher.name.clone(),
            compression: fastest_comp.name.clone(),
            kdf: "Standard".into(),
            reason: format!(
                "{} reached {:.0} MiB/s encrypt and {} compressed at {:.0} MiB/s on this CPU.",
                fastest_cipher.name,
                fastest_cipher.encrypt_mib_s,
                fastest_comp.name,
                fastest_comp.compress_mib_s
            ),
        },
        ProfileRecommendation {
            use_case: "Backups & Long-Term Archival".into(),
            cipher: fastest_cipher.name.clone(),
            compression: best_ratio_comp.name.clone(),
            kdf: backup_kdf.into(),
            reason: format!(
                "{} reduced payload size to {:.1}% while staying fast, paired with {} Argon2id ({} ms).",
                best_ratio_comp.name,
                best_ratio_comp.ratio_percent,
                backup_kdf,
                if backup_kdf == "Paranoid" { paranoid_ms } else { kdfs[1].duration_ms }
            ),
        },
    ];

    Ok(BenchmarkReport {
        cpu_threads,
        payload_mib: (total_aead_bytes as f64) / (1024.0 * 1024.0),
        ciphers,
        compressions,
        kdfs,
        recommendations,
    })
}

#[tauri::command]
pub async fn run_crypto_benchmark() -> Result<BenchmarkReport> {
    tauri::async_runtime::spawn_blocking(run_local_benchmark)
        .await
        .map_err(|e| YeCryptError::PqcError(e.to_string()))?
}
