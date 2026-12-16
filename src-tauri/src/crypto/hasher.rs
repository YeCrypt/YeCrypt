use std::fs::{self, File};
use std::io::{BufReader, Read};
use std::path::Path;
use std::time::Instant;

use adler2::Adler32;
use blake2::{digest::consts::U32, Blake2b, Blake2b512, Blake2s256};
use crc::{Crc, CRC_64_XZ};
use md5::Md5;
use serde::Serialize;
use sha1::Sha1;
use sha2::{Sha224, Sha256, Sha384, Sha512};
use sha3::{Digest, Sha3_256, Sha3_384, Sha3_512};
use xxhash_rust::{xxh3::Xxh3, xxh32::Xxh32, xxh64::Xxh64};

use crate::crypto::types::CryptoProgress;
use crate::error::{Result, YeCryptError};

const CRC64_ALGO: Crc<u64> = Crc::<u64>::new(&CRC_64_XZ);

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct HashEntry {
    pub algorithm: String,
    pub bits: u32,
    pub category: String,
    pub digest: String,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct FileHashesReport {
    pub file_path: String,
    pub file_name: String,
    pub file_size: u64,
    pub duration_ms: u64,
    pub hashes: Vec<HashEntry>,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ChecksumVerifyEntry {
    pub file_name: String,
    pub algorithm: String,
    pub expected_digest: String,
    pub actual_digest: Option<String>,
    pub status: String, // "match" | "mismatch" | "missing"
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ChecksumVerifyReport {
    pub manifest_path: String,
    pub base_dir: String,
    pub total_entries: usize,
    pub passed_count: usize,
    pub failed_count: usize,
    pub missing_count: usize,
    pub duration_ms: u64,
    pub results: Vec<ChecksumVerifyEntry>,
}

/// Computes all 20 cryptographic and non-cryptographic hashes of a file in a single streaming pass.
pub fn compute_file_hashes<F>(file_path: &str, mut progress_cb: F) -> Result<FileHashesReport>
where
    F: FnMut(CryptoProgress),
{
    let started = Instant::now();
    let path = Path::new(file_path);
    if !path.is_file() {
        return Err(YeCryptError::InvalidPath(file_path.to_string()));
    }

    let file_size = fs::metadata(path)?.len();
    let file_name = path
        .file_name()
        .map(|n| n.to_string_lossy().to_string())
        .unwrap_or_else(|| file_path.to_string());

    let mut reader = BufReader::new(File::open(path)?);
    let mut buf = vec![0u8; 64 * 1024];

    let mut h_md5 = Md5::new();
    let mut h_sha1 = Sha1::new();
    let mut h_sha224 = Sha224::new();
    let mut h_sha256 = Sha256::new();
    let mut h_sha384 = Sha384::new();
    let mut h_sha512 = Sha512::new();
    let mut h_crc32 = crc32fast::Hasher::new();
    let mut h_crc64 = CRC64_ALGO.digest();
    let mut h_adler32 = Adler32::new();
    let mut h_sha3_256 = Sha3_256::new();
    let mut h_sha3_384 = Sha3_384::new();
    let mut h_sha3_512 = Sha3_512::new();
    let mut h_xxh32 = Xxh32::new(0);
    let mut h_xxh64 = Xxh64::new(0);
    let mut h_xxh3 = Xxh3::new();
    let mut h_blake2b_256 = Blake2b::<U32>::new();
    let mut h_blake2b_512 = Blake2b512::new();
    let mut h_blake2s = Blake2s256::new();
    let mut h_blake3 = blake3::Hasher::new();

    let mut processed: u64 = 0;
    loop {
        let n = reader.read(&mut buf)?;
        if n == 0 {
            break;
        }
        let chunk = &buf[..n];

        h_md5.update(chunk);
        h_sha1.update(chunk);
        h_sha224.update(chunk);
        h_sha256.update(chunk);
        h_sha384.update(chunk);
        h_sha512.update(chunk);
        h_crc32.update(chunk);
        h_crc64.update(chunk);
        h_adler32.write_slice(chunk);
        h_sha3_256.update(chunk);
        h_sha3_384.update(chunk);
        h_sha3_512.update(chunk);
        h_xxh32.update(chunk);
        h_xxh64.update(chunk);
        h_xxh3.update(chunk);
        h_blake2b_256.update(chunk);
        h_blake2b_512.update(chunk);
        h_blake2s.update(chunk);
        h_blake3.update(chunk);

        processed += n as u64;
        let pct = if file_size > 0 {
            ((processed * 100) / file_size).min(99) as u8
        } else {
            99
        };
        progress_cb(CryptoProgress {
            stage: "Computing 20 file hashes".into(),
            percent: pct,
            processed_bytes: processed,
            total_bytes: file_size,
        });
    }

    progress_cb(CryptoProgress {
        stage: "Done".into(),
        percent: 100,
        processed_bytes: file_size,
        total_bytes: file_size,
    });

    let hashes = vec![
        HashEntry {
            algorithm: "MD5".into(),
            bits: 128,
            category: "Legacy".into(),
            digest: hex::encode(h_md5.finalize()),
        },
        HashEntry {
            algorithm: "SHA-1".into(),
            bits: 160,
            category: "Legacy".into(),
            digest: hex::encode(h_sha1.finalize()),
        },
        HashEntry {
            algorithm: "SHA-224".into(),
            bits: 224,
            category: "NIST SHA-2".into(),
            digest: hex::encode(h_sha224.finalize()),
        },
        HashEntry {
            algorithm: "SHA-256".into(),
            bits: 256,
            category: "NIST SHA-2".into(),
            digest: hex::encode(h_sha256.finalize()),
        },
        HashEntry {
            algorithm: "SHA-384".into(),
            bits: 384,
            category: "NIST SHA-2".into(),
            digest: hex::encode(h_sha384.finalize()),
        },
        HashEntry {
            algorithm: "SHA-512".into(),
            bits: 512,
            category: "NIST SHA-2".into(),
            digest: hex::encode(h_sha512.finalize()),
        },
        HashEntry {
            algorithm: "CRC32".into(),
            bits: 32,
            category: "Checksum".into(),
            digest: format!("{:08x}", h_crc32.finalize()),
        },
        HashEntry {
            algorithm: "CRC64".into(),
            bits: 64,
            category: "Checksum".into(),
            digest: format!("{:016x}", h_crc64.finalize()),
        },
        HashEntry {
            algorithm: "Adler32".into(),
            bits: 32,
            category: "Checksum".into(),
            digest: format!("{:08x}", h_adler32.checksum()),
        },
        HashEntry {
            algorithm: "SHA3-256".into(),
            bits: 256,
            category: "NIST SHA-3".into(),
            digest: hex::encode(h_sha3_256.finalize()),
        },
        HashEntry {
            algorithm: "SHA3-384".into(),
            bits: 384,
            category: "NIST SHA-3".into(),
            digest: hex::encode(h_sha3_384.finalize()),
        },
        HashEntry {
            algorithm: "SHA3-512".into(),
            bits: 512,
            category: "NIST SHA-3".into(),
            digest: hex::encode(h_sha3_512.finalize()),
        },
        HashEntry {
            algorithm: "XXH32".into(),
            bits: 32,
            category: "xxHash".into(),
            digest: format!("{:08x}", h_xxh32.digest()),
        },
        HashEntry {
            algorithm: "XXH64".into(),
            bits: 64,
            category: "xxHash".into(),
            digest: format!("{:016x}", h_xxh64.digest()),
        },
        HashEntry {
            algorithm: "XXH3".into(),
            bits: 64,
            category: "xxHash".into(),
            digest: format!("{:016x}", h_xxh3.digest()),
        },
        HashEntry {
            algorithm: "XXH128".into(),
            bits: 128,
            category: "xxHash".into(),
            digest: format!("{:032x}", h_xxh3.digest128()),
        },
        HashEntry {
            algorithm: "BLAKE2b-256".into(),
            bits: 256,
            category: "RFC 7693".into(),
            digest: hex::encode(h_blake2b_256.finalize()),
        },
        HashEntry {
            algorithm: "BLAKE2b-512".into(),
            bits: 512,
            category: "RFC 7693".into(),
            digest: hex::encode(h_blake2b_512.finalize()),
        },
        HashEntry {
            algorithm: "BLAKE2s".into(),
            bits: 256,
            category: "RFC 7693".into(),
            digest: hex::encode(h_blake2s.finalize()),
        },
        HashEntry {
            algorithm: "BLAKE3".into(),
            bits: 256,
            category: "High-Speed".into(),
            digest: h_blake3.finalize().to_hex().to_string(),
        },
    ];

    Ok(FileHashesReport {
        file_path: file_path.to_string(),
        file_name,
        file_size,
        duration_ms: started.elapsed().as_millis() as u64,
        hashes,
    })
}

fn infer_algo_from_ext(ext: &str) -> Option<&'static str> {
    match ext {
        "sha256" => Some("SHA-256"),
        "sha512" => Some("SHA-512"),
        "sha384" => Some("SHA-384"),
        "sha224" => Some("SHA-224"),
        "sha1" => Some("SHA-1"),
        "md5" => Some("MD5"),
        "blake3" | "b3" => Some("BLAKE3"),
        "sfv" => Some("CRC32"),
        _ => None,
    }
}

/// Parses a checksum manifest (.sha256, .sha512, .md5, .sha1, .blake3, .sfv, .txt, .json)
/// and verifies all referenced files relative to the manifest's directory.
pub fn verify_checksum_manifest<F>(
    manifest_path: &str,
    mut progress_cb: F,
) -> Result<ChecksumVerifyReport>
where
    F: FnMut(CryptoProgress),
{
    let started = Instant::now();
    let mpath = Path::new(manifest_path);
    if !mpath.is_file() {
        return Err(YeCryptError::InvalidPath(manifest_path.to_string()));
    }

    let base_dir = mpath
        .parent()
        .unwrap_or_else(|| Path::new("."))
        .to_path_buf();
    let ext = mpath
        .extension()
        .and_then(|e| e.to_str())
        .map(|s| s.to_ascii_lowercase())
        .unwrap_or_default();

    let raw = fs::read_to_string(mpath)?;

    // (file_name, expected_digest_lowercase, optional_explicit_algorithm)
    let mut targets: Vec<(String, String, Option<String>)> = Vec::new();

    if ext == "json" {
        let val: serde_json::Value = serde_json::from_str(&raw)
            .map_err(|e| YeCryptError::Serialization(format!("Invalid JSON manifest: {e}")))?;
        let fname = val["fileName"]
            .as_str()
            .ok_or_else(|| YeCryptError::InvalidFormat("Missing fileName in JSON manifest".into()))?;
        if let Some(arr) = val["hashes"].as_array() {
            for item in arr {
                if let (Some(algo), Some(digest)) =
                    (item["algorithm"].as_str(), item["digest"].as_str())
                {
                    targets.push((
                        fname.to_string(),
                        digest.trim().to_ascii_lowercase(),
                        Some(algo.to_string()),
                    ));
                }
            }
        }
    } else if ext == "sfv" {
        for line in raw.lines() {
            let trimmed = line.trim();
            if trimmed.is_empty() || trimmed.starts_with(';') || trimmed.starts_with('#') {
                continue;
            }
            if let Some((fname, crc)) = trimmed.rsplit_once(char::is_whitespace) {
                let crc_clean = crc.trim().to_ascii_lowercase();
                if crc_clean.len() == 8 && crc_clean.chars().all(|c| c.is_ascii_hexdigit()) {
                    targets.push((
                        fname.trim().to_string(),
                        crc_clean,
                        Some("CRC32".to_string()),
                    ));
                }
            }
        }
    } else {
        let default_algo = infer_algo_from_ext(&ext).map(|s| s.to_string());
        for line in raw.lines() {
            let trimmed = line.trim();
            if trimmed.is_empty() || trimmed.starts_with('#') {
                continue;
            }

            // Optional trailing "# ALGO" comment (YeCrypt manifest format)
            let (body, explicit_algo) = if let Some((left, comment)) = trimmed.split_once('#') {
                (left.trim(), Some(comment.trim().to_string()))
            } else {
                (trimmed, default_algo.clone())
            };

            let mut parts = body.splitn(2, char::is_whitespace);
            if let (Some(digest), Some(rest)) = (parts.next(), parts.next()) {
                let digest_clean = digest.trim().to_ascii_lowercase();
                let fname_clean = rest.trim().trim_start_matches('*').to_string();
                if !digest_clean.is_empty()
                    && !fname_clean.is_empty()
                    && digest_clean.chars().all(|c| c.is_ascii_hexdigit())
                {
                    targets.push((fname_clean, digest_clean, explicit_algo));
                }
            }
        }
    }

    if targets.is_empty() {
        return Err(YeCryptError::InvalidFormat(
            "No valid checksum entries found in manifest".into(),
        ));
    }

    // Cache computed hashes per unique file path
    let mut cache: std::collections::HashMap<String, Option<FileHashesReport>> =
        std::collections::HashMap::new();
    let total = targets.len();
    let mut results = Vec::with_capacity(total);
    let mut passed_count = 0usize;
    let mut failed_count = 0usize;
    let mut missing_count = 0usize;

    for (idx, (fname, expected, explicit_algo)) in targets.into_iter().enumerate() {
        let file_path = base_dir.join(&fname);
        let key = file_path.display().to_string();

        if !cache.contains_key(&key) {
            let computed = if file_path.is_file() {
                Some(compute_file_hashes(&key, |_| {})?)
            } else {
                None
            };
            cache.insert(key.clone(), computed);
        }

        let pct = (((idx + 1) * 100) / total).min(100) as u8;
        progress_cb(CryptoProgress {
            stage: format!("Verifying {fname}"),
            percent: pct,
            processed_bytes: (idx + 1) as u64,
            total_bytes: total as u64,
        });

        match cache.get(&key).and_then(|o| o.as_ref()) {
            None => {
                missing_count += 1;
                results.push(ChecksumVerifyEntry {
                    file_name: fname,
                    algorithm: explicit_algo.unwrap_or_else(|| "Unknown".into()),
                    expected_digest: expected,
                    actual_digest: None,
                    status: "missing".into(),
                });
            }
            Some(report) => {
                let matched_entry = if let Some(ref algo) = explicit_algo {
                    report
                        .hashes
                        .iter()
                        .find(|h| h.algorithm.eq_ignore_ascii_case(algo))
                } else {
                    report
                        .hashes
                        .iter()
                        .find(|h| h.digest.eq_ignore_ascii_case(&expected))
                        .or_else(|| {
                            report
                                .hashes
                                .iter()
                                .find(|h| h.digest.len() == expected.len())
                        })
                };

                match matched_entry {
                    Some(entry) if entry.digest.eq_ignore_ascii_case(&expected) => {
                        passed_count += 1;
                        results.push(ChecksumVerifyEntry {
                            file_name: fname,
                            algorithm: entry.algorithm.clone(),
                            expected_digest: expected,
                            actual_digest: Some(entry.digest.clone()),
                            status: "match".into(),
                        });
                    }
                    Some(entry) => {
                        failed_count += 1;
                        results.push(ChecksumVerifyEntry {
                            file_name: fname,
                            algorithm: entry.algorithm.clone(),
                            expected_digest: expected,
                            actual_digest: Some(entry.digest.clone()),
                            status: "mismatch".into(),
                        });
                    }
                    None => {
                        failed_count += 1;
                        results.push(ChecksumVerifyEntry {
                            file_name: fname,
                            algorithm: explicit_algo.unwrap_or_else(|| "Unknown".into()),
                            expected_digest: expected,
                            actual_digest: None,
                            status: "mismatch".into(),
                        });
                    }
                }
            }
        }
    }

    Ok(ChecksumVerifyReport {
        manifest_path: manifest_path.to_string(),
        base_dir: base_dir.display().to_string(),
        total_entries: total,
        passed_count,
        failed_count,
        missing_count,
        duration_ms: started.elapsed().as_millis() as u64,
        results,
    })
}
