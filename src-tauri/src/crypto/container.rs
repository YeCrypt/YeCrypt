use crate::jobs::CancelWriter;
use std::fs::{self, File};
use std::io::{BufReader, BufWriter, Read, Seek, SeekFrom, Write};
use std::path::{Component, Path, PathBuf};
use std::time::Instant;

use aes_gcm::{
    aead::{Aead as _, KeyInit as _, Payload},
    Aes256Gcm, Nonce as AesNonce,
};
use chacha20poly1305::{XChaCha20Poly1305, XNonce};
use crate::crypto::compress;
use rand::rngs::SysRng;
use rand_core::{Rng as _, UnwrapErr};
use sha3::{Digest, Sha3_256};
use walkdir::WalkDir;
use zeroize::Zeroizing;

use crate::crypto::kdf::{
    combine_keys, derive_argon2id, derive_recipient_wrap_key, hash_keyfile,
};
use crate::crypto::pqc::{
    compute_fingerprint, hybrid_decapsulate, hybrid_encapsulate, StoredKeyRecord,
};
use crate::crypto::shredder::shred_path;
use crate::crypto::splitter::{discover_parts, merge_part_files, strip_part_suffix};
use crate::crypto::types::{
    ArchiveEntryInfo, ArchiveListingResult, BinaryHeader, CipherSuite, CompressionAlgo,
    CryptoProgress, DecryptRequest, DecryptResult, EncryptRequest, EncryptResult,
    EncryptedMetadata, InMemoryPreviewResult, InspectReport, KdfHeaderParams, KeyMode,
    PqcRecipientSlot, SourceKind, ZstdLevel, DEFAULT_CHUNK_SIZE, FORMAT_VERSION, MAGIC,
};
use crate::error::{Result, YeCryptError};

struct TempFileGuard(PathBuf);
impl Drop for TempFileGuard {
    fn drop(&mut self) {
        let _ = fs::remove_file(&self.0);
    }
}

fn make_temp_path(prefix: &str) -> PathBuf {
    let mut rnd = [0u8; 8];
    UnwrapErr(SysRng).fill_bytes(&mut rnd);
    std::env::temp_dir().join(format!("yecrypt_{prefix}_{}.tmp", hex::encode(rnd)))
}

fn serialize_header(header: &BinaryHeader) -> Vec<u8> {
    let mut buf = Vec::with_capacity(2048);
    buf.extend_from_slice(MAGIC);
    buf.extend_from_slice(&header.version.to_le_bytes());
    buf.push(header.cipher as u8);
    buf.push(header.key_mode as u8);
    buf.push(header.source_kind as u8);
    buf.push(header.compression_algo as u8);
    buf.push(u8::from(header.has_keyfile));
    buf.push(header.max_failed_attempts);
    buf.extend_from_slice(&header.expires_at_unix.to_le_bytes());
    buf.push(u8::from(header.shred_on_expiry));
    buf.extend_from_slice(&header.chunk_size.to_le_bytes());
    buf.extend_from_slice(&header.base_nonce);

    match &header.kdf {
        Some(kdf) => {
            buf.push(1);
            buf.extend_from_slice(&kdf.salt);
            buf.extend_from_slice(&kdf.m_cost_kib.to_le_bytes());
            buf.extend_from_slice(&kdf.t_cost.to_le_bytes());
            buf.extend_from_slice(&kdf.p_cost.to_le_bytes());
        }
        None => buf.push(0),
    }

    let count = header.recipients.len() as u16;
    buf.extend_from_slice(&count.to_le_bytes());
    for slot in &header.recipients {
        let ct_len = slot.ml_kem_ct.len() as u32;
        buf.extend_from_slice(&ct_len.to_le_bytes());
        buf.extend_from_slice(&slot.ml_kem_ct);
        buf.extend_from_slice(&slot.ephemeral_x25519_pk);
        buf.extend_from_slice(&slot.recipient_fingerprint);
        buf.extend_from_slice(&slot.wrap_nonce);
        let wk_len = slot.wrapped_session_key.len() as u16;
        buf.extend_from_slice(&wk_len.to_le_bytes());
        buf.extend_from_slice(&slot.wrapped_session_key);
    }

    buf
}

fn read_exact_u8<R: Read>(r: &mut R) -> Result<u8> {
    let mut b = [0u8; 1];
    r.read_exact(&mut b).map_err(|_| {
        YeCryptError::InvalidFormat("Truncated or invalid header".into())
    })?;
    Ok(b[0])
}

fn read_exact_u16<R: Read>(r: &mut R) -> Result<u16> {
    let mut b = [0u8; 2];
    r.read_exact(&mut b).map_err(|_| {
        YeCryptError::InvalidFormat("Truncated or invalid header".into())
    })?;
    Ok(u16::from_le_bytes(b))
}

fn read_exact_u32<R: Read>(r: &mut R) -> Result<u32> {
    let mut b = [0u8; 4];
    r.read_exact(&mut b).map_err(|_| {
        YeCryptError::InvalidFormat("Truncated or invalid header".into())
    })?;
    Ok(u32::from_le_bytes(b))
}

fn read_exact_u64<R: Read>(r: &mut R) -> Result<u64> {
    let mut b = [0u8; 8];
    r.read_exact(&mut b).map_err(|_| {
        YeCryptError::InvalidFormat("Truncated or invalid header".into())
    })?;
    Ok(u64::from_le_bytes(b))
}

fn parse_header<R: Read>(reader: &mut R) -> Result<(BinaryHeader, Vec<u8>)> {
    let mut magic = [0u8; 4];
    reader.read_exact(&mut magic).map_err(|_| {
        YeCryptError::InvalidFormat("File too small to be a YeCrypt binary".into())
    })?;
    if &magic != MAGIC {
        return Err(YeCryptError::InvalidFormat(
            "Invalid magic signature (expected 'YECR')".into(),
        ));
    }

    let version = read_exact_u16(reader)?;
    if version < 2 || version > FORMAT_VERSION {
        return Err(YeCryptError::InvalidFormat(format!(
            "Unsupported format version: {version}"
        )));
    }

    let cipher = CipherSuite::try_from(read_exact_u8(reader)?)?;
    let key_mode = KeyMode::try_from(read_exact_u8(reader)?)?;
    let source_kind = SourceKind::try_from(read_exact_u8(reader)?)?;
    let compression_algo = CompressionAlgo::try_from(read_exact_u8(reader)?)?;
    let has_keyfile = read_exact_u8(reader)? != 0;
    let max_failed_attempts = read_exact_u8(reader)?;
    let (expires_at_unix, shred_on_expiry) = if version >= 3 {
        (read_exact_u64(reader)?, read_exact_u8(reader)? != 0)
    } else {
        (0, false)
    };
    let chunk_size = read_exact_u32(reader)?;
    if chunk_size == 0 || chunk_size > 16 * 1024 * 1024 {
        return Err(YeCryptError::InvalidFormat("Invalid chunk size".into()));
    }

    let mut base_nonce = [0u8; 24];
    reader.read_exact(&mut base_nonce).map_err(|_| {
        YeCryptError::InvalidFormat("Missing base nonce in header".into())
    })?;

    let has_kdf = read_exact_u8(reader)? != 0;
    let kdf = if has_kdf {
        let mut salt = [0u8; 32];
        reader.read_exact(&mut salt).map_err(|_| {
            YeCryptError::InvalidFormat("Truncated KDF salt".into())
        })?;
        let m_cost_kib = read_exact_u32(reader)?;
        let t_cost = read_exact_u32(reader)?;
        let p_cost = read_exact_u32(reader)?;
        Some(KdfHeaderParams {
            salt,
            m_cost_kib,
            t_cost,
            p_cost,
        })
    } else {
        None
    };

    let recipient_count = read_exact_u16(reader)? as usize;
    if recipient_count > 64 {
        return Err(YeCryptError::InvalidFormat("Too many PQC recipients".into()));
    }
    let mut recipients = Vec::with_capacity(recipient_count);
    for _ in 0..recipient_count {
        let ct_len = read_exact_u32(reader)? as usize;
        if ct_len != 1568 {
            return Err(YeCryptError::InvalidFormat(format!(
                "Invalid ML-KEM-1024 ciphertext length: {ct_len}"
            )));
        }
        let mut ml_kem_ct = vec![0u8; ct_len];
        reader.read_exact(&mut ml_kem_ct).map_err(|_| {
            YeCryptError::InvalidFormat("Truncated ML-KEM-1024 ciphertext".into())
        })?;
        let mut ephemeral_x25519_pk = [0u8; 32];
        reader.read_exact(&mut ephemeral_x25519_pk).map_err(|_| {
            YeCryptError::InvalidFormat("Truncated ephemeral X25519 key".into())
        })?;
        let mut recipient_fingerprint = [0u8; 32];
        reader.read_exact(&mut recipient_fingerprint).map_err(|_| {
            YeCryptError::InvalidFormat("Truncated recipient fingerprint".into())
        })?;
        let mut wrap_nonce = [0u8; 24];
        reader.read_exact(&mut wrap_nonce).map_err(|_| {
            YeCryptError::InvalidFormat("Truncated wrap nonce".into())
        })?;
        let wk_len = read_exact_u16(reader)? as usize;
        if wk_len != 48 {
            return Err(YeCryptError::InvalidFormat("Invalid wrapped session key length".into()));
        }
        let mut wrapped_session_key = vec![0u8; wk_len];
        reader.read_exact(&mut wrapped_session_key).map_err(|_| {
            YeCryptError::InvalidFormat("Truncated wrapped session key".into())
        })?;
        recipients.push(PqcRecipientSlot {
            ml_kem_ct,
            ephemeral_x25519_pk,
            recipient_fingerprint,
            wrap_nonce,
            wrapped_session_key,
        });
    }

    let header = BinaryHeader {
        version,
        cipher,
        key_mode,
        source_kind,
        compression_algo,
        has_keyfile,
        max_failed_attempts,
        expires_at_unix,
        shred_on_expiry,
        chunk_size,
        base_nonce,
        kdf,
        recipients,
    };
    let raw_bytes = serialize_header(&header);
    Ok((header, raw_bytes))
}

fn sha3_256_bytes(data: &[u8]) -> [u8; 32] {
    let mut h = Sha3_256::new();
    h.update(data);
    let out = h.finalize();
    let mut arr = [0u8; 32];
    arr.copy_from_slice(&out);
    arr
}

fn build_aad(header_hash: &[u8; 32], chunk_index: u64, is_final: bool) -> [u8; 41] {
    let mut aad = [0u8; 41];
    aad[..32].copy_from_slice(header_hash);
    aad[32..40].copy_from_slice(&chunk_index.to_le_bytes());
    aad[40] = u8::from(is_final);
    aad
}

fn derive_chunk_nonce_24(base_nonce: &[u8; 24], chunk_index: u64) -> [u8; 24] {
    let mut n = *base_nonce;
    let idx = chunk_index.to_le_bytes();
    for i in 0..8 {
        n[i] ^= idx[i];
    }
    n
}

fn encrypt_chunk(
    cipher_suite: CipherSuite,
    key: &[u8; 32],
    base_nonce: &[u8; 24],
    chunk_index: u64,
    is_final: bool,
    header_hash: &[u8; 32],
    plaintext: &[u8],
) -> Result<Vec<u8>> {
    let nonce_24 = derive_chunk_nonce_24(base_nonce, chunk_index);
    let aad = build_aad(header_hash, chunk_index, is_final);
    let payload = Payload {
        msg: plaintext,
        aad: &aad,
    };

    match cipher_suite {
        CipherSuite::XChaCha20Poly1305 => {
            let cipher = XChaCha20Poly1305::new(key.into());
            let nonce = XNonce::try_from(nonce_24.as_slice())
                .map_err(|_| YeCryptError::AuthenticationFailed)?;
            cipher
                .encrypt(&nonce, payload)
                .map_err(|_| YeCryptError::AuthenticationFailed)
        }
        CipherSuite::Aes256Gcm => {
            let cipher = Aes256Gcm::new(key.into());
            let nonce = AesNonce::try_from(&nonce_24[..12])
                .map_err(|_| YeCryptError::AuthenticationFailed)?;
            cipher
                .encrypt(&nonce, payload)
                .map_err(|_| YeCryptError::AuthenticationFailed)
        }
    }
}

fn decrypt_chunk(
    cipher_suite: CipherSuite,
    key: &[u8; 32],
    base_nonce: &[u8; 24],
    chunk_index: u64,
    is_final: bool,
    header_hash: &[u8; 32],
    ciphertext: &[u8],
) -> Result<Vec<u8>> {
    let nonce_24 = derive_chunk_nonce_24(base_nonce, chunk_index);
    let aad = build_aad(header_hash, chunk_index, is_final);
    let payload = Payload {
        msg: ciphertext,
        aad: &aad,
    };

    match cipher_suite {
        CipherSuite::XChaCha20Poly1305 => {
            let cipher = XChaCha20Poly1305::new(key.into());
            let nonce = XNonce::try_from(nonce_24.as_slice())
                .map_err(|_| YeCryptError::AuthenticationFailed)?;
            cipher
                .decrypt(&nonce, payload)
                .map_err(|_| YeCryptError::AuthenticationFailed)
        }
        CipherSuite::Aes256Gcm => {
            let cipher = Aes256Gcm::new(key.into());
            let nonce = AesNonce::try_from(&nonce_24[..12])
                .map_err(|_| YeCryptError::AuthenticationFailed)?;
            cipher
                .decrypt(&nonce, payload)
                .map_err(|_| YeCryptError::AuthenticationFailed)
        }
    }
}

fn generate_blind_id() -> String {
    let mut rng = UnwrapErr(SysRng);
    let mut bytes = [0u8; 3];
    rng.fill_bytes(&mut bytes);
    format!("vault_{:02x}{:02x}{:02x}", bytes[0], bytes[1], bytes[2])
}

fn append_dir_all_anonymized<W: Write>(
    builder: &mut tar::Builder<W>,
    root_name: &str,
    src_dir: &Path,
) -> Result<()> {
    let mut root_hdr = tar::Header::new_gnu();
    root_hdr.set_entry_type(tar::EntryType::Directory);
    root_hdr.set_mode(0o755);
    root_hdr.set_size(0);
    root_hdr.set_mtime(0);
    root_hdr.set_uid(0);
    root_hdr.set_gid(0);
    root_hdr.set_cksum();
    builder.append_data(&mut root_hdr, root_name, std::io::empty())?;

    for entry in WalkDir::new(src_dir).min_depth(1).into_iter().filter_map(|e| e.ok()) {
        let rel = entry
            .path()
            .strip_prefix(src_dir)
            .map_err(|e| YeCryptError::InvalidPath(e.to_string()))?;
        let archive_path = Path::new(root_name).join(rel);
        let mut hdr = tar::Header::new_gnu();
        hdr.set_mtime(0);
        hdr.set_uid(0);
        hdr.set_gid(0);
        if entry.file_type().is_dir() {
            hdr.set_entry_type(tar::EntryType::Directory);
            hdr.set_mode(0o755);
            hdr.set_size(0);
            hdr.set_cksum();
            builder.append_data(&mut hdr, &archive_path, std::io::empty())?;
        } else if entry.file_type().is_file() {
            let meta = fs::metadata(entry.path())?;
            hdr.set_entry_type(tar::EntryType::Regular);
            hdr.set_mode(0o644);
            hdr.set_size(meta.len());
            hdr.set_cksum();
            let mut f = File::open(entry.path())?;
            builder.append_data(&mut hdr, &archive_path, &mut f)?;
        }
    }
    Ok(())
}

/// More entries than this in one archive is treated as an attack, not a backup.
const MAX_ARCHIVE_ENTRIES: u64 = 5_000_000;
/// Most a preview may hold in memory after decompression.
const MAX_PREVIEW_OUTPUT_BYTES: u64 = 512 * 1024 * 1024;

fn prepare_payload_stream<F>(
    input_path: &Path,
    compression_algo: CompressionAlgo,
    zstd_level: ZstdLevel,
    anonymize_metadata: bool,
    progress_cb: &mut F,
) -> Result<(PathBuf, Option<TempFileGuard>, SourceKind, EncryptedMetadata)>
where
    F: FnMut(CryptoProgress),
{
    if !input_path.exists() {
        return Err(YeCryptError::InvalidPath(input_path.display().to_string()));
    }

    let raw_name = input_path
        .file_name()
        .map(|n| n.to_string_lossy().to_string())
        .ok_or_else(|| YeCryptError::InvalidPath("Invalid file or folder name".into()))?;

    let created_at = if anonymize_metadata {
        "1970-01-01T00:00:00Z".to_string()
    } else {
        chrono::Utc::now().to_rfc3339()
    };

    if input_path.is_file() {
        let meta = fs::metadata(input_path)?;
        let original_size = meta.len();
        let original_name = if anonymize_metadata {
            let ext = input_path
                .extension()
                .and_then(|e| e.to_str())
                .filter(|e| !e.is_empty());
            match ext {
                Some(e) => format!("{}.{}", generate_blind_id(), e),
                None => generate_blind_id(),
            }
        } else {
            raw_name
        };
        let metadata = EncryptedMetadata {
            original_name,
            original_size,
            item_count: 1,
            created_at,
        };

        if compression_algo == CompressionAlgo::None {
            return Ok((input_path.to_path_buf(), None, SourceKind::SingleFile, metadata));
        }

        progress_cb(CryptoProgress {
            stage: format!("Compressing file ({})", compress::label(compression_algo)),
            percent: 15,
            processed_bytes: 0,
            total_bytes: original_size,
        });

        let temp_path = make_temp_path("comp_file");
        let guard = TempFileGuard(temp_path.clone());
        let mut src = BufReader::new(File::open(input_path)?);
        let dst = CancelWriter(BufWriter::new(File::create(&temp_path)?));
        compress::encode_with(compression_algo, zstd_level.level(), dst, |w| {
            std::io::copy(&mut src, w)?;
            Ok(())
        })?;

        Ok((temp_path, Some(guard), SourceKind::SingleFile, metadata))
    } else if input_path.is_dir() {
        let mut total_bytes: u64 = 0;
        let mut item_count: u64 = 0;
        for entry in WalkDir::new(input_path).into_iter().filter_map(|e| e.ok()) {
            item_count += 1;
            if entry.file_type().is_file() {
                total_bytes += entry.metadata().map(|m| m.len()).unwrap_or(0);
            }
        }

        progress_cb(CryptoProgress {
            stage: "Packing folder into TAR stream".into(),
            percent: 15,
            processed_bytes: 0,
            total_bytes,
        });

        let temp_path = make_temp_path("pack_dir");
        let guard = TempFileGuard(temp_path.clone());
        let dst = CancelWriter(BufWriter::new(File::create(&temp_path)?));

        let folder_name = if anonymize_metadata {
            generate_blind_id()
        } else {
            raw_name
        };

        compress::encode_with(compression_algo, zstd_level.level(), dst, |w| {
            let mut builder = tar::Builder::new(w);
            if anonymize_metadata {
                append_dir_all_anonymized(&mut builder, &folder_name, input_path)?;
            } else {
                builder.append_dir_all(&folder_name, input_path)?;
            }
            builder.finish()?;
            Ok(())
        })?;

        let metadata = EncryptedMetadata {
            original_name: folder_name,
            original_size: total_bytes,
            item_count,
            created_at,
        };

        Ok((temp_path, Some(guard), SourceKind::FolderArchive, metadata))
    } else {
        Err(YeCryptError::InvalidPath(
            "Selected path is neither a file nor a folder".into(),
        ))
    }
}

const INCOMPRESSIBLE_EXTS: &[&str] = &[
    "mp4", "mkv", "avi", "mov", "webm", "m4v", "mp3", "aac", "flac", "ogg", "opus", "m4a",
    "jpg", "jpeg", "png", "webp", "gif", "heic", "avif",
    "zip", "7z", "rar", "gz", "tgz", "zst", "xz", "bz2", "lz4", "br",
    "pdf", "docx", "xlsx", "pptx", "yec", "bin",
];

fn is_incompressible_ext(path: &Path) -> bool {
    path.extension()
        .and_then(|e| e.to_str())
        .map(|e| {
            let low = e.to_ascii_lowercase();
            INCOMPRESSIBLE_EXTS.contains(&low.as_str())
        })
        .unwrap_or(false)
}

/// Chooses `CompressionAlgo::None` for already-compressed files/folders (>75% incompressible bytes),
/// and `preferred` (defaulting to `Zstd`) for compressible data such as `.sql`, `.json`, `.log`, `.txt`, and source code.
pub fn resolve_smart_compression(input_path: &Path, preferred: CompressionAlgo) -> (CompressionAlgo, String) {
    let target_algo = if preferred == CompressionAlgo::None {
        CompressionAlgo::Zstd
    } else {
        preferred
    };
    if input_path.is_file() {
        if is_incompressible_ext(input_path) {
            return (
                CompressionAlgo::None,
                "Already compressed format — skipping compression for max speed".into(),
            );
        }
        return (
            target_algo,
            format!("Compressible format — applying {}", compress::label(target_algo)),
        );
    }
    if input_path.is_dir() {
        let mut total: u64 = 0;
        let mut incomp: u64 = 0;
        for entry in WalkDir::new(input_path).into_iter().filter_map(|e| e.ok()) {
            if entry.file_type().is_file() {
                let sz = entry.metadata().map(|m| m.len()).unwrap_or(0);
                total += sz;
                if is_incompressible_ext(entry.path()) {
                    incomp += sz;
                }
            }
        }
        if total > 0 && incomp * 4 >= total * 3 {
            return (
                CompressionAlgo::None,
                "Folder is >75% already-compressed media/archives — skipping compression".into(),
            );
        }
        return (
            target_algo,
            format!("Compressible folder contents — applying {}", compress::label(target_algo)),
        );
    }
    (target_algo, format!("Defaulting to {}", compress::label(target_algo)))
}

pub fn encrypt_to_binary<F>(req: &EncryptRequest, mut progress_cb: F) -> Result<EncryptResult>
where
    F: FnMut(CryptoProgress),
{
    let started = Instant::now();
    let input_path = Path::new(&req.input_path);
    let output_path = Path::new(&req.output_path);

    let compression_algo = req.compression_algo.unwrap_or(if req.compress {
        CompressionAlgo::Deflate
    } else {
        CompressionAlgo::None
    });
    let zstd_level = req.zstd_level.unwrap_or(ZstdLevel::Balanced);

    let (payload_path, _guard, source_kind, metadata) = prepare_payload_stream(
        input_path,
        compression_algo,
        zstd_level,
        req.anonymize_metadata,
        &mut progress_cb,
    )?;

    progress_cb(CryptoProgress {
        stage: "Deriving post-quantum keys".into(),
        percent: 25,
        processed_bytes: 0,
        total_bytes: metadata.original_size,
    });

    let mut rng = UnwrapErr(SysRng);
    let mut base_nonce = [0u8; 24];
    rng.fill_bytes(&mut base_nonce);

    let (kdf_header, passphrase_key) = match req.key_mode {
        KeyMode::Passphrase | KeyMode::DualFactor => {
            let pw = req.passphrase.as_deref().filter(|s| !s.is_empty()).ok_or_else(|| {
                YeCryptError::InvalidKey("Passphrase is required for this mode".into())
            })?;
            let mut salt = [0u8; 32];
            rng.fill_bytes(&mut salt);
            let (m_cost_kib, t_cost, p_cost) = req.kdf_preset.params();
            let key = derive_argon2id(pw, &salt, m_cost_kib, t_cost, p_cost)?;
            (
                Some(KdfHeaderParams {
                    salt,
                    m_cost_kib,
                    t_cost,
                    p_cost,
                }),
                Some(key),
            )
        }
        KeyMode::PqcHybrid => (None, None),
    };

    let keyfile_digest = match req.keyfile_path.as_deref().filter(|s| !s.trim().is_empty()) {
        Some(kf) => Some(hash_keyfile(kf.trim())?),
        None => None,
    };
    let has_keyfile = keyfile_digest.is_some();

    let (recipients, session_key) = match req.key_mode {
        KeyMode::PqcHybrid | KeyMode::DualFactor => {
            if req.recipient_public_keys_b64.is_empty() {
                return Err(YeCryptError::InvalidKey(
                    "At least one ML-KEM-1024 public key is required".into(),
                ));
            }
            if req.recipient_public_keys_b64.len() > 64 {
                return Err(YeCryptError::InvalidKey(
                    "Maximum 64 recipients per binary".into(),
                ));
            }

            let mut sk = Zeroizing::new([0u8; 32]);
            rng.fill_bytes(&mut *sk);

            let mut slots = Vec::with_capacity(req.recipient_public_keys_b64.len());
            for pk_b64 in &req.recipient_public_keys_b64 {
                let encap = hybrid_encapsulate(pk_b64)?;
                let wrap_key = derive_recipient_wrap_key(
                    &encap.ml_kem_ss,
                    &encap.x25519_ss,
                    &encap.recipient_fingerprint,
                )?;
                let mut wrap_nonce = [0u8; 24];
                rng.fill_bytes(&mut wrap_nonce);

                let wrap_cipher = XChaCha20Poly1305::new((&*wrap_key).into());
                let nonce = XNonce::try_from(wrap_nonce.as_slice())
                    .map_err(|_| YeCryptError::PqcError("Invalid wrap nonce".into()))?;
                let wrapped = wrap_cipher
                    .encrypt(
                        &nonce,
                        Payload {
                            msg: sk.as_slice(),
                            aad: &encap.recipient_fingerprint,
                        },
                    )
                    .map_err(|_| YeCryptError::PqcError("Failed to wrap session key".into()))?;

                slots.push(PqcRecipientSlot {
                    ml_kem_ct: encap.ml_kem_ct,
                    ephemeral_x25519_pk: encap.ephemeral_x25519_pk,
                    recipient_fingerprint: encap.recipient_fingerprint,
                    wrap_nonce,
                    wrapped_session_key: wrapped,
                });
            }

            (slots, Some(sk))
        }
        KeyMode::Passphrase => (Vec::new(), None),
    };

    let header = BinaryHeader {
        version: FORMAT_VERSION,
        cipher: req.cipher,
        key_mode: req.key_mode,
        source_kind,
        compression_algo,
        has_keyfile,
        max_failed_attempts: req.max_failed_attempts,
        expires_at_unix: req.expires_at_unix,
        shred_on_expiry: req.shred_on_expiry,
        chunk_size: DEFAULT_CHUNK_SIZE as u32,
        base_nonce,
        kdf: kdf_header,
        recipients,
    };

    let header_bytes = serialize_header(&header);
    let header_hash = sha3_256_bytes(&header_bytes);

    let derived = combine_keys(
        passphrase_key.as_deref(),
        session_key.as_deref(),
        keyfile_digest.as_deref(),
        &header_hash,
    )?;

    if let Some(parent) = output_path.parent() {
        if !parent.as_os_str().is_empty() {
            fs::create_dir_all(parent)?;
        }
    }

    let mut out_writer = BufWriter::new(File::create(output_path)?);
    out_writer.write_all(&header_bytes)?;

    // Chunk 0: encrypted metadata
    let meta_json = serde_json::to_vec(&metadata)
        .map_err(|e| YeCryptError::Serialization(e.to_string()))?;
    let meta_ct = encrypt_chunk(
        header.cipher,
        &derived.meta_key,
        &header.base_nonce,
        0,
        false,
        &header_hash,
        &meta_json,
    )?;
    out_writer.write_all(&(meta_ct.len() as u32).to_le_bytes())?;
    out_writer.write_all(&meta_ct)?;

    // Payload chunks starting at chunk_index = 1
    let payload_file_size = fs::metadata(&payload_path)?.len();
    let mut reader = BufReader::new(File::open(&payload_path)?);
    let mut chunk_buf = vec![0u8; header.chunk_size as usize];
    let mut chunk_index: u64 = 1;
    let mut processed: u64 = 0;

    loop {
        crate::jobs::check_cancelled()?;
        let mut read_total = 0;
        while read_total < chunk_buf.len() {
            let n = reader.read(&mut chunk_buf[read_total..])?;
            if n == 0 {
                break;
            }
            read_total += n;
        }

        // Peek if EOF reached
        let mut peek = [0u8; 1];
        let is_final = if read_total < chunk_buf.len() {
            true
        } else {
            let p = reader.read(&mut peek)?;
            if p == 0 {
                true
            } else {
                reader.seek(SeekFrom::Current(-1))?;
                false
            }
        };

        let ct = encrypt_chunk(
            header.cipher,
            &derived.data_key,
            &header.base_nonce,
            chunk_index,
            is_final,
            &header_hash,
            &chunk_buf[..read_total],
        )?;

        out_writer.write_all(&(ct.len() as u32).to_le_bytes())?;
        out_writer.write_all(&ct)?;

        processed += read_total as u64;
        let pct = if payload_file_size > 0 {
            30 + ((processed * 68) / payload_file_size).min(68) as u8
        } else {
            98
        };
        progress_cb(CryptoProgress {
            stage: "Encrypting binary stream".into(),
            percent: pct,
            processed_bytes: processed,
            total_bytes: payload_file_size,
        });

        chunk_index += 1;
        if is_final {
            break;
        }
    }

    out_writer.flush()?;
    drop(out_writer);
    let output_size = fs::metadata(output_path)?.len();

    let mut shredded = false;
    if req.shred_original && output_size > 0 {
        progress_cb(CryptoProgress {
            stage: format!("Securely wiping original ({}-pass)", req.shred_passes.max(1)),
            percent: 99,
            processed_bytes: payload_file_size,
            total_bytes: payload_file_size,
        });
        shred_path(input_path, req.shred_passes)?;
        shredded = true;
    }

    progress_cb(CryptoProgress {
        stage: "Done".into(),
        percent: 100,
        processed_bytes: payload_file_size,
        total_bytes: payload_file_size,
    });

    Ok(EncryptResult {
        output_path: output_path.display().to_string(),
        input_size: metadata.original_size,
        output_size,
        source_kind,
        item_count: metadata.item_count,
        duration_ms: started.elapsed().as_millis() as u64,
        header_hash_hex: hex::encode(header_hash),
        shredded,
    })
}

fn normalize_archive_rel_path(path: &Path) -> Result<String> {
    if path.is_absolute()
        || path
            .components()
            .any(|c| matches!(c, Component::ParentDir | Component::RootDir | Component::Prefix(_)))
    {
        return Err(YeCryptError::InvalidFormat(
            "Unsafe path detected inside archive".into(),
        ));
    }
    let parts: Vec<String> = path
        .components()
        .filter_map(|c| match c {
            Component::Normal(s) => Some(s.to_string_lossy().into_owned()),
            _ => None,
        })
        .collect();
    Ok(parts.join("/"))
}

fn entry_matches_selection(rel_norm: &str, selection: &[String]) -> bool {
    selection.iter().any(|sel| {
        let s = sel.replace('\\', "/");
        let s = s.trim_matches('/');
        !s.is_empty() && (rel_norm == s || rel_norm.starts_with(&format!("{s}/")))
    })
}

fn sanitize_archive_extract(
    tar_path: &Path,
    output_dir: &Path,
    compression_algo: CompressionAlgo,
    selected_paths: Option<&[String]>,
    allow_extreme_ratio: bool,
) -> Result<(PathBuf, u64)> {
    fs::create_dir_all(output_dir)?;
    let file = BufReader::new(File::open(tar_path)?);

    let mut top_folder: Option<PathBuf> = None;
    let mut extracted_count: u64 = 0;

    let mut unpack_from = |reader: &mut dyn Read| -> Result<()> {
        let mut archive = tar::Archive::new(reader);
        let mut seen: u64 = 0;
        for entry_res in archive.entries()? {
            seen += 1;
            if seen > MAX_ARCHIVE_ENTRIES {
                return Err(YeCryptError::InvalidFormat(format!(
                    "The archive has more than {MAX_ARCHIVE_ENTRIES} entries, which looks like an attack on the file system. Extraction was stopped."
                )));
            }
            let mut entry = entry_res?;
            let rel_path = entry.path()?.into_owned();
            let rel_norm = normalize_archive_rel_path(&rel_path)?;
            if let Some(sel) = selected_paths {
                if !entry_matches_selection(&rel_norm, sel) {
                    continue;
                }
            }
            if top_folder.is_none() {
                if let Some(first) = rel_path.components().next() {
                    top_folder = Some(output_dir.join(first.as_os_str()));
                }
            }
            entry.unpack_in(output_dir)?;
            extracted_count += 1;
        }
        Ok(())
    };

    let mut decoder = compress::guarded_decoder(compression_algo, file, allow_extreme_ratio)?;
    unpack_from(&mut *decoder)?;

    Ok((top_folder.unwrap_or_else(|| output_dir.to_path_buf()), extracted_count))
}

fn list_tar_archive_entries(
    tar_path: &Path,
    compression_algo: CompressionAlgo,
    allow_extreme_ratio: bool,
) -> Result<Vec<ArchiveEntryInfo>> {
    let file = BufReader::new(File::open(tar_path)?);
    let mut entries = Vec::new();

    let mut scan_from = |reader: &mut dyn Read| -> Result<()> {
        let mut archive = tar::Archive::new(reader);
        for entry_res in archive.entries()? {
            if entries.len() as u64 >= MAX_ARCHIVE_ENTRIES {
                return Err(YeCryptError::InvalidFormat(format!(
                    "The archive has more than {MAX_ARCHIVE_ENTRIES} entries. Listing was stopped."
                )));
            }
            let entry = entry_res?;
            let rel_path = entry.path()?.into_owned();
            let rel_norm = normalize_archive_rel_path(&rel_path)?;
            if rel_norm.is_empty() {
                continue;
            }
            let header = entry.header();
            let is_dir = header.entry_type().is_dir();
            let size = if is_dir { 0 } else { header.size().unwrap_or(0) };
            let modified_unix = header.mtime().unwrap_or(0);
            entries.push(ArchiveEntryInfo {
                path: rel_norm,
                size,
                is_dir,
                modified_unix,
            });
        }
        Ok(())
    };

    let mut decoder = compress::guarded_decoder(compression_algo, file, allow_extreme_ratio)?;
    scan_from(&mut *decoder)?;

    Ok(entries)
}

struct AuthenticatedPayload {
    header: BinaryHeader,
    metadata: EncryptedMetadata,
    plain_path: PathBuf,
    total_file_size: u64,
    started: Instant,
    _guards: Vec<TempFileGuard>,
}

struct AuthenticatedPayloadMeta {
    header: BinaryHeader,
    metadata: EncryptedMetadata,
    total_file_size: u64,
    started: Instant,
    _guards: Vec<TempFileGuard>,
}

fn decrypt_to_sink<W: Write, F>(
    req: &DecryptRequest,
    key_record: Option<&StoredKeyRecord>,
    sink: &mut W,
    max_plain_bytes: Option<usize>,
    progress_cb: &mut F,
) -> Result<AuthenticatedPayloadMeta>
where
    F: FnMut(CryptoProgress),
{
    let started = Instant::now();
    let orig_input = Path::new(&req.input_path);

    if !orig_input.is_file() {
        return Err(YeCryptError::InvalidPath(orig_input.display().to_string()));
    }

    let mut guards: Vec<TempFileGuard> = Vec::new();

    // Auto-merge `.part001..` shards if a split part was provided
    let input_path_buf = if strip_part_suffix(orig_input).is_some() {
        let temp_merged = make_temp_path("merged_yec");
        guards.push(TempFileGuard(temp_merged.clone()));
        merge_part_files(orig_input, &temp_merged, |p| progress_cb(p))?;
        temp_merged
    } else {
        orig_input.to_path_buf()
    };
    let input_path = input_path_buf.as_path();

    let total_file_size = fs::metadata(input_path)?.len();
    let mut reader = BufReader::new(File::open(input_path)?);
    let (header, header_bytes) = parse_header(&mut reader)?;
    let header_hash = sha3_256_bytes(&header_bytes);

    if header.expires_at_unix > 0 {
        let now_unix = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_secs())
            .unwrap_or(0);
        if now_unix > header.expires_at_unix {
            drop(reader);
            if header.shred_on_expiry {
                if strip_part_suffix(orig_input).is_some() {
                    if let Ok((_, parts)) = discover_parts(orig_input) {
                        for part in parts {
                            let _ = shred_path(&part, 3);
                        }
                    }
                } else {
                    let _ = shred_path(orig_input, 3);
                }
                return Err(YeCryptError::InvalidPath(
                    "EXPIRED & SELF-DESTROYED: This binary passed its expiration deadline and was permanently shredded.".into(),
                ));
            }
            return Err(YeCryptError::InvalidKey(
                "EXPIRED: This binary has passed its expiration deadline and can no longer be decrypted.".into(),
            ));
        }
    }

    progress_cb(CryptoProgress {
        stage: "Authenticating and deriving keys".into(),
        percent: 15,
        processed_bytes: 0,
        total_bytes: total_file_size,
    });

    let passphrase_key = match header.key_mode {
        KeyMode::Passphrase | KeyMode::DualFactor => {
            let kdf = header.kdf.as_ref().ok_or_else(|| {
                YeCryptError::InvalidFormat("Missing KDF parameters".into())
            })?;
            let pw = req.passphrase.as_deref().filter(|s| !s.is_empty()).ok_or_else(|| {
                YeCryptError::InvalidKey("Passphrase is required to decrypt this binary".into())
            })?;
            Some(derive_argon2id(
                pw,
                &kdf.salt,
                kdf.m_cost_kib,
                kdf.t_cost,
                kdf.p_cost,
            )?)
        }
        KeyMode::PqcHybrid => None,
    };

    let keyfile_digest = if header.has_keyfile {
        let kf = req
            .keyfile_path
            .as_deref()
            .filter(|s| !s.trim().is_empty())
            .ok_or_else(|| {
                YeCryptError::InvalidKey("A physical Keyfile (3FA) is required to decrypt this binary".into())
            })?;
        Some(hash_keyfile(kf.trim())?)
    } else {
        None
    };

    let session_key = match header.key_mode {
        KeyMode::PqcHybrid | KeyMode::DualFactor => {
            if header.recipients.is_empty() {
                return Err(YeCryptError::InvalidFormat("Missing ML-KEM-1024 recipient slots".into()));
            }
            let rec = key_record.ok_or_else(|| {
                YeCryptError::InvalidKey(
                    "ML-KEM-1024 private key is required for this binary".into(),
                )
            })?;

            // Match recipient slot by SHA3-256 fingerprint of the stored public key
            let rec_fp = {
                use base64::{engine::general_purpose::STANDARD as B64, Engine as _};
                let raw = B64
                    .decode(rec.public_key_b64.trim())
                    .map_err(|e| YeCryptError::InvalidKey(e.to_string()))?;
                compute_fingerprint(&raw)
            };

            let slot = header
                .recipients
                .iter()
                .find(|s| s.recipient_fingerprint == rec_fp)
                .ok_or_else(|| {
                    YeCryptError::InvalidKey(
                        "Selected private key does not match any recipient in this binary".into(),
                    )
                })?;

            let (ml_ss, x_ss) = hybrid_decapsulate(
                rec,
                req.key_passphrase.as_deref(),
                &slot.ml_kem_ct,
                &slot.ephemeral_x25519_pk,
            )?;

            let wrap_key = derive_recipient_wrap_key(&ml_ss, &x_ss, &slot.recipient_fingerprint)?;
            let wrap_cipher = XChaCha20Poly1305::new((&*wrap_key).into());
            let nonce = XNonce::try_from(slot.wrap_nonce.as_slice())
                .map_err(|_| YeCryptError::InvalidFormat("Invalid wrap nonce".into()))?;
            let plain_sk = wrap_cipher
                .decrypt(
                    &nonce,
                    Payload {
                        msg: slot.wrapped_session_key.as_slice(),
                        aad: &slot.recipient_fingerprint,
                    },
                )
                .map_err(|_| YeCryptError::AuthenticationFailed)?;

            let mut sk = Zeroizing::new([0u8; 32]);
            if plain_sk.len() != 32 {
                return Err(YeCryptError::AuthenticationFailed);
            }
            sk.copy_from_slice(&plain_sk);
            Some(sk)
        }
        KeyMode::Passphrase => None,
    };

    let derived = combine_keys(
        passphrase_key.as_deref(),
        session_key.as_deref(),
        keyfile_digest.as_deref(),
        &header_hash,
    )?;

    // Read chunk 0 (encrypted metadata)
    let meta_len = read_exact_u32(&mut reader)? as usize;
    if meta_len > 1024 * 1024 {
        return Err(YeCryptError::InvalidFormat("Invalid metadata block".into()));
    }
    let mut meta_ct = vec![0u8; meta_len];
    reader.read_exact(&mut meta_ct).map_err(|_| {
        YeCryptError::InvalidFormat("Truncated metadata".into())
    })?;
    let meta_plain = decrypt_chunk(
        header.cipher,
        &derived.meta_key,
        &header.base_nonce,
        0,
        false,
        &header_hash,
        &meta_ct,
    )?;
    let metadata: EncryptedMetadata = serde_json::from_slice(&meta_plain)
        .map_err(|e| YeCryptError::Serialization(e.to_string()))?;

    let mut chunk_index: u64 = 1;
    let mut bytes_read: u64 = header_bytes.len() as u64 + 4 + meta_len as u64;
    let mut plain_written: usize = 0;
    let mut len_buf = [0u8; 4];

    loop {
        match reader.read_exact(&mut len_buf) {
            Ok(()) => {}
            Err(e) if e.kind() == std::io::ErrorKind::UnexpectedEof => {
                return Err(YeCryptError::AuthenticationFailed);
            }
            Err(e) => return Err(YeCryptError::Io(e)),
        }

        let ct_len = u32::from_le_bytes(len_buf) as usize;
        if ct_len > (header.chunk_size as usize) + 64 {
            return Err(YeCryptError::InvalidFormat("Chunk exceeds limit".into()));
        }
        let mut ct = vec![0u8; ct_len];
        reader.read_exact(&mut ct).map_err(|_| YeCryptError::AuthenticationFailed)?;

        // Check if we are at EOF
        let mut peek = [0u8; 1];
        let is_final = match reader.read(&mut peek) {
            Ok(0) => true,
            Ok(_) => {
                reader.seek(SeekFrom::Current(-1))?;
                false
            }
            Err(e) => return Err(YeCryptError::Io(e)),
        };

        let plain = decrypt_chunk(
            header.cipher,
            &derived.data_key,
            &header.base_nonce,
            chunk_index,
            is_final,
            &header_hash,
            &ct,
        )?;
        plain_written += plain.len();
        if let Some(limit) = max_plain_bytes {
            if plain_written > limit {
                return Err(YeCryptError::InvalidPath(format!(
                    "In-memory preview is limited to {} MiB",
                    limit / (1024 * 1024)
                )));
            }
        }
        sink.write_all(&plain)?;

        bytes_read += 4 + ct_len as u64;
        let pct = if total_file_size > 0 {
            20 + ((bytes_read * 65) / total_file_size).min(65) as u8
        } else {
            85
        };
        progress_cb(CryptoProgress {
            stage: "Decrypting and verifying integrity".into(),
            percent: pct,
            processed_bytes: bytes_read,
            total_bytes: total_file_size,
        });

        chunk_index += 1;
        if is_final {
            break;
        }
    }
    sink.flush()?;

    Ok(AuthenticatedPayloadMeta {
        header,
        metadata,
        total_file_size,
        started,
        _guards: guards,
    })
}

fn decrypt_to_authenticated_temp<F>(
    req: &DecryptRequest,
    key_record: Option<&StoredKeyRecord>,
    progress_cb: &mut F,
) -> Result<AuthenticatedPayload>
where
    F: FnMut(CryptoProgress),
{
    let temp_plain_path = make_temp_path("dec_plain");
    let mut temp_writer = BufWriter::new(File::create(&temp_plain_path)?);
    let mut meta = decrypt_to_sink(req, key_record, &mut temp_writer, None, progress_cb)?;
    meta._guards.push(TempFileGuard(temp_plain_path.clone()));

    Ok(AuthenticatedPayload {
        header: meta.header,
        metadata: meta.metadata,
        plain_path: temp_plain_path,
        total_file_size: meta.total_file_size,
        started: meta.started,
        _guards: meta._guards,
    })
}

/// Decrypts a `.yec` container (single file or folder TAR) completely in memory for virtual drive mounting.
pub fn decrypt_to_memory_entries(
    req: &DecryptRequest,
    key_record: Option<&StoredKeyRecord>,
    max_mount_mib: Option<u64>,
) -> Result<(CipherSuite, Vec<(String, Vec<u8>)>)> {
    let mib = max_mount_mib.unwrap_or(128).clamp(64, 2048);
    let max_mount_bytes: usize = (mib as usize).saturating_mul(1024 * 1024);
    let mut raw_mem = Zeroizing::new(Vec::<u8>::new());
    let mut noop = |_p: CryptoProgress| {};
    let meta = decrypt_to_sink(
        req,
        key_record,
        &mut *raw_mem,
        Some(max_mount_bytes),
        &mut noop,
    )?;

    let mut decompressed = Zeroizing::new(Vec::<u8>::new());
    {
        let cursor = std::io::Cursor::new(raw_mem.as_slice());
        let decoder = compress::guarded_decoder(
            meta.header.compression_algo,
            cursor,
            req.allow_extreme_ratio,
        )?;
        let mut limited = decoder.take((max_mount_bytes as u64) + 1);
        std::io::copy(&mut limited, &mut *decompressed)?;
        if decompressed.len() > max_mount_bytes {
            return Err(YeCryptError::InvalidFormat(format!(
                "Container exceeds the {mib} MiB in-memory virtual drive limit. Increase the capacity or extract it to a folder."
            )));
        }
    }

    let entries = match meta.header.source_kind {
        SourceKind::SingleFile => vec![(meta.metadata.original_name, decompressed.to_vec())],
        SourceKind::FolderArchive => {
            let cursor = std::io::Cursor::new(decompressed.as_slice());
            let mut archive = tar::Archive::new(cursor);
            let mut out = Vec::new();
            for entry_res in archive.entries()? {
                let mut entry = entry_res?;
                if entry.header().entry_type().is_dir() {
                    continue;
                }
                let rel_path = entry.path()?.into_owned();
                let rel_norm = normalize_archive_rel_path(&rel_path)?;
                let mut buf = Zeroizing::new(Vec::new());
                entry.read_to_end(&mut buf)?;
                out.push((rel_norm, buf.to_vec()));
            }
            out
        }
    };

    Ok((meta.header.cipher, entries))
}

fn detect_preview_kind(name: &str, bytes: &[u8]) -> (&'static str, &'static str) {
    let ext = Path::new(name)
        .extension()
        .and_then(|e| e.to_str())
        .map(|s| s.to_ascii_lowercase())
        .unwrap_or_default();
    match ext.as_str() {
        "png" => ("image", "image/png"),
        "jpg" | "jpeg" => ("image", "image/jpeg"),
        "webp" => ("image", "image/webp"),
        "gif" => ("image", "image/gif"),
        "svg" => ("image", "image/svg+xml"),
        "pdf" => ("pdf", "application/pdf"),
        _ => {
            if !bytes[..bytes.len().min(4096)].contains(&0)
                && std::str::from_utf8(bytes).is_ok()
            {
                ("text", "text/plain")
            } else {
                ("unsupported", "application/octet-stream")
            }
        }
    }
}

pub fn decrypt_to_memory_preview<F>(
    req: &DecryptRequest,
    key_record: Option<&StoredKeyRecord>,
    mut progress_cb: F,
) -> Result<InMemoryPreviewResult>
where
    F: FnMut(CryptoProgress),
{
    const MAX_PREVIEW_BYTES: usize = 32 * 1024 * 1024;
    let mut raw_mem = Zeroizing::new(Vec::<u8>::new());
    let meta = decrypt_to_sink(
        req,
        key_record,
        &mut *raw_mem,
        Some(MAX_PREVIEW_BYTES),
        &mut progress_cb,
    )?;

    let mut decompressed = Zeroizing::new(Vec::<u8>::new());
    {
        let cursor = std::io::Cursor::new(raw_mem.as_slice());
        // The preview lives in memory, so it is capped outright as well as by ratio.
        let decoder = compress::guarded_decoder(meta.header.compression_algo, cursor, req.allow_extreme_ratio)?;
        let mut limited = decoder.take(MAX_PREVIEW_OUTPUT_BYTES + 1);
        std::io::copy(&mut limited, &mut *decompressed)?;
        if decompressed.len() as u64 > MAX_PREVIEW_OUTPUT_BYTES {
            return Err(YeCryptError::InvalidFormat(
                "This file is too large to preview in memory once decompressed. Extract it to a folder instead.".into(),
            ));
        }
    }

    let (display_name, file_bytes): (String, Zeroizing<Vec<u8>>) = match meta.header.source_kind {
        SourceKind::SingleFile => (meta.metadata.original_name, decompressed),
        SourceKind::FolderArchive => {
            let target_sel = req
                .selected_paths
                .as_ref()
                .and_then(|v| v.first())
                .ok_or_else(|| {
                    YeCryptError::InvalidPath(
                        "Select a file inside the Archive File Browser to preview in memory".into(),
                    )
                })?;
            let cursor = std::io::Cursor::new(decompressed.as_slice());
            let mut archive = tar::Archive::new(cursor);
            let mut found: Option<(String, Zeroizing<Vec<u8>>)> = None;
            for entry_res in archive.entries()? {
                let mut entry = entry_res?;
                let rel_path = entry.path()?.into_owned();
                let rel_norm = normalize_archive_rel_path(&rel_path)?;
                if entry_matches_selection(&rel_norm, std::slice::from_ref(target_sel))
                    && !entry.header().entry_type().is_dir()
                {
                    let mut buf = Zeroizing::new(Vec::new());
                    entry.read_to_end(&mut buf)?;
                    found = Some((rel_norm, buf));
                    break;
                }
            }
            found.ok_or_else(|| {
                YeCryptError::InvalidPath("Selected archive entry is not a previewable file".into())
            })?
        }
    };

    let (kind, mime) = detect_preview_kind(&display_name, &file_bytes);
    if kind == "unsupported" {
        return Err(YeCryptError::InvalidFormat(format!(
            "In-memory preview supports PNG, JPG, WebP, GIF, SVG, PDF, and UTF-8 text/code files (got '{}').",
            display_name
        )));
    }

    use base64::{engine::general_purpose::STANDARD as B64, Engine as _};
    let byte_size = file_bytes.len();
    let (data_b64, text_content) = if kind == "text" {
        let s = String::from_utf8_lossy(&file_bytes).into_owned();
        (None, Some(s))
    } else {
        (Some(B64.encode(file_bytes.as_slice())), None)
    };

    progress_cb(CryptoProgress {
        stage: "Done".into(),
        percent: 100,
        processed_bytes: meta.total_file_size,
        total_bytes: meta.total_file_size,
    });

    Ok(InMemoryPreviewResult {
        original_name: display_name,
        mime_type: mime.to_string(),
        preview_kind: kind.to_string(),
        byte_size,
        data_b64,
        text_content,
    })
}

pub fn list_archive_from_binary<F>(
    req: &DecryptRequest,
    key_record: Option<&StoredKeyRecord>,
    mut progress_cb: F,
) -> Result<ArchiveListingResult>
where
    F: FnMut(CryptoProgress),
{
    let payload = decrypt_to_authenticated_temp(req, key_record, &mut progress_cb)?;
    if payload.header.source_kind != SourceKind::FolderArchive {
        return Err(YeCryptError::InvalidFormat(
            "Archive browser is only available for FolderArchive (.yec) containers".into(),
        ));
    }

    progress_cb(CryptoProgress {
        stage: "Indexing TAR entries".into(),
        percent: 90,
        processed_bytes: payload.total_file_size,
        total_bytes: payload.total_file_size,
    });

    let entries = list_tar_archive_entries(&payload.plain_path, payload.header.compression_algo, req.allow_extreme_ratio)?;

    progress_cb(CryptoProgress {
        stage: "Done".into(),
        percent: 100,
        processed_bytes: payload.total_file_size,
        total_bytes: payload.total_file_size,
    });

    Ok(ArchiveListingResult {
        original_name: payload.metadata.original_name,
        original_size: payload.metadata.original_size,
        item_count: payload.metadata.item_count,
        entries,
        duration_ms: payload.started.elapsed().as_millis() as u64,
    })
}

pub fn decrypt_from_binary<F>(
    req: &DecryptRequest,
    key_record: Option<&StoredKeyRecord>,
    mut progress_cb: F,
) -> Result<DecryptResult>
where
    F: FnMut(CryptoProgress),
{
    if let Some(ref sel) = req.selected_paths {
        if sel.is_empty() {
            return Err(YeCryptError::InvalidPath(
                "Select at least one file or folder to extract".into(),
            ));
        }
    }

    let payload = decrypt_to_authenticated_temp(req, key_record, &mut progress_cb)?;
    let normalized_out_dir = if req.output_dir.len() == 2
        && req.output_dir.as_bytes()[0].is_ascii_alphabetic()
        && req.output_dir.as_bytes()[1] == b':'
    {
        format!("{}\\", req.output_dir)
    } else {
        req.output_dir.clone()
    };
    let output_dir = Path::new(&normalized_out_dir);

    progress_cb(CryptoProgress {
        stage: "Restoring files".into(),
        percent: 90,
        processed_bytes: payload.total_file_size,
        total_bytes: payload.total_file_size,
    });

    fs::create_dir_all(output_dir)?;
    let (restored_path, extracted_count) = match payload.header.source_kind {
        SourceKind::SingleFile => {
            let safe_name = Path::new(&payload.metadata.original_name)
                .file_name()
                .ok_or_else(|| YeCryptError::InvalidFormat("Invalid file name".into()))?;
            let target = output_dir.join(safe_name);
            if payload.header.compression_algo == CompressionAlgo::None {
                fs::copy(&payload.plain_path, &target)?;
            } else {
                let src = BufReader::new(File::open(&payload.plain_path)?);
                let mut decoder =
                    compress::guarded_decoder(payload.header.compression_algo, src, req.allow_extreme_ratio)?;
                let mut dst = BufWriter::new(File::create(&target)?);
                let copied = std::io::copy(&mut decoder, &mut dst);
                if let Err(e) = copied {
                    // A stopped bomb must not leave a half-written file behind.
                    drop(dst);
                    let _ = fs::remove_file(&target);
                    return Err(e.into());
                }
                dst.flush()?;
            }
            (target, payload.metadata.item_count)
        }
        SourceKind::FolderArchive => {
            let (top, count) = sanitize_archive_extract(
                &payload.plain_path,
                output_dir,
                payload.header.compression_algo,
                req.selected_paths.as_deref(),
                req.allow_extreme_ratio,
            )?;
            let count = if req.selected_paths.is_some() {
                count
            } else {
                payload.metadata.item_count
            };
            (top, count)
        }
    };

    progress_cb(CryptoProgress {
        stage: "Done".into(),
        percent: 100,
        processed_bytes: payload.total_file_size,
        total_bytes: payload.total_file_size,
    });

    Ok(DecryptResult {
        restored_path: restored_path.display().to_string(),
        original_name: payload.metadata.original_name,
        original_size: payload.metadata.original_size,
        item_count: extracted_count,
        source_kind: payload.header.source_kind,
        duration_ms: payload.started.elapsed().as_millis() as u64,
    })
}

pub fn inspect_binary(file_path: &str) -> Result<InspectReport> {
    let orig_path = Path::new(file_path);
    if !orig_path.is_file() {
        return Err(YeCryptError::InvalidPath(file_path.to_string()));
    }

    let (read_path, file_size) = if strip_part_suffix(orig_path).is_some() {
        let (_base, parts) = discover_parts(orig_path)?;
        let total: u64 = parts
            .iter()
            .map(|p| fs::metadata(p).map(|m| m.len()).unwrap_or(0))
            .sum();
        (parts[0].clone(), total)
    } else {
        (orig_path.to_path_buf(), fs::metadata(orig_path)?.len())
    };

    let mut reader = BufReader::new(File::open(&read_path)?);
    let (header, header_bytes) = parse_header(&mut reader)?;
    let header_hash = sha3_256_bytes(&header_bytes);

    let mut preview_bytes = vec![0u8; 128.min(file_size as usize)];
    reader.seek(SeekFrom::Start(0))?;
    reader.read_exact(&mut preview_bytes)?;

    let hex_preview: Vec<String> = preview_bytes
        .chunks(16)
        .enumerate()
        .map(|(i, chunk)| {
            let hex_str: Vec<String> = chunk.iter().map(|b| format!("{b:02X}")).collect();
            let ascii_str: String = chunk
                .iter()
                .map(|&b| if b.is_ascii_graphic() || b == b' ' { b as char } else { '.' })
                .collect();
            format!("{:04X}: {:<47}  |{}|", i * 16, hex_str.join(" "), ascii_str)
        })
        .collect();

    let payload_size = file_size.saturating_sub(header_bytes.len() as u64);
    let estimated_chunks = (payload_size / (header.chunk_size as u64)).max(1);

    let kdf_info = header.kdf.as_ref().map(|k| {
        format!(
            "Argon2id (m={} MiB, t={}, p={})",
            k.m_cost_kib / 1024,
            k.t_cost,
            k.p_cost
        )
    });

    let pqc_info = if !header.recipients.is_empty() {
        Some(format!(
            "ML-KEM-1024 (FIPS 203, {} bytes CT) + X25519 Ephemeral ({} recipient{})",
            header.recipients[0].ml_kem_ct.len(),
            header.recipients.len(),
            if header.recipients.len() == 1 { "" } else { "s" }
        ))
    } else {
        None
    };

    let recipient_fingerprints_hex: Vec<String> = header
        .recipients
        .iter()
        .map(|s| hex::encode(s.recipient_fingerprint))
        .collect();

    Ok(InspectReport {
        file_path: file_path.to_string(),
        file_size,
        magic: String::from_utf8_lossy(MAGIC).to_string(),
        version: header.version,
        cipher: match header.cipher {
            CipherSuite::XChaCha20Poly1305 => "XChaCha20-Poly1305 (256-bit AEAD)".into(),
            CipherSuite::Aes256Gcm => "AES-256-GCM (256-bit AEAD)".into(),
        },
        key_mode: match header.key_mode {
            KeyMode::Passphrase => "Passphrase (Argon2id + HKDF-SHA3-512)".into(),
            KeyMode::PqcHybrid => "Post-Quantum Hybrid (ML-KEM-1024 + X25519)".into(),
            KeyMode::DualFactor => "Dual-Factor (ML-KEM-1024 + X25519 + Argon2id)".into(),
        },
        source_kind: match header.source_kind {
            SourceKind::SingleFile => "Single File".into(),
            SourceKind::FolderArchive => "Packed Folder (TAR)".into(),
        },
        compressed: header.compression_algo != CompressionAlgo::None,
        compression_label: compress::label(header.compression_algo).into(),
        chunk_size: header.chunk_size,
        header_size: header_bytes.len(),
        payload_size,
        estimated_chunks,
        kdf_info,
        pqc_info,
        has_keyfile: header.has_keyfile,
        max_failed_attempts: header.max_failed_attempts,
        expires_at_unix: header.expires_at_unix,
        shred_on_expiry: header.shred_on_expiry,
        is_expired: header.expires_at_unix > 0
            && std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.as_secs())
                .unwrap_or(0)
                > header.expires_at_unix,
        recipient_count: header.recipients.len(),
        recipient_fingerprints_hex,
        header_hash_hex: hex::encode(header_hash),
        hex_preview,
    })
}
