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
