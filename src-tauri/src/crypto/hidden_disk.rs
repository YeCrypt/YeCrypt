use std::collections::BTreeMap;
use std::fs::{self, File, OpenOptions};
use std::io::{Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};

use aes_gcm::{Aes256Gcm, Nonce as AesNonce};
use chacha20poly1305::aead::{Aead, KeyInit, Payload};
use chacha20poly1305::{XChaCha20Poly1305, XNonce};
use chrono::Utc;
use rand::Rng;
use serde::{Deserialize, Serialize};
use zeroize::{Zeroize, Zeroizing};

use crate::crypto::kdf::derive_argon2id;
use crate::crypto::types::CipherSuite;
use crate::error::{Result, YeCryptError};

const HEADER_SLOT_SIZE: usize = 4096;
const OUTER_HEADER_OFFSET: u64 = 0;
const HIDDEN_HEADER_OFFSET: u64 = 65_536; // 64 KiB
const DATA_START_OFFSET: u64 = 131_072; // 128 KiB
const HEADER_MAGIC: &[u8; 8] = b"YECDISK1";
const FS_MAGIC: &[u8; 6] = b"YECFS1";

// Argon2id parameters for deniable disk headers
const KDF_M_COST_KIB: u32 = 65_536;
const KDF_T_COST: u32 = 3;
const KDF_P_COST: u32 = 1;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub enum DiskVolumeKind {
    Outer,
    Hidden,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct DiskEntryInfo {
    pub name: String,
    pub path: String,
    pub is_dir: bool,
    pub size: u64,
    pub modified_unix: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct HiddenDiskCreateResult {
    pub container_path: String,
    pub total_bytes: u64,
    pub outer_capacity_bytes: u64,
    pub hidden_capacity_bytes: Option<u64>,
}

fn default_cipher() -> CipherSuite {
    CipherSuite::XChaCha20Poly1305
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct DiskVolumeHeader {
    magic: [u8; 8],
    kind: DiskVolumeKind,
    data_offset: u64,
    data_len: u64,
    master_key: [u8; 32],
    #[serde(default)]
    label: Option<String>,
    #[serde(default = "default_cipher")]
    cipher: CipherSuite,
}

impl Drop for DiskVolumeHeader {
    fn drop(&mut self) {
        self.master_key.zeroize();
    }
}

#[derive(Debug, Clone)]
enum FsNode {
    Dir {
        modified_unix: u64,
    },
    File {
        data: Vec<u8>,
        modified_unix: u64,
    },
}

pub struct UnlockedDiskVolume {
    pub container_path: PathBuf,
    pub kind: DiskVolumeKind,
    pub cipher: CipherSuite,
    pub label: Option<String>,
    pub data_offset: u64,
    pub data_len: u64,
    pub writable_limit: u64,
    pub protect_hidden: bool,
    pub in_memory_only: bool,
    master_key: Zeroizing<[u8; 32]>,
    nodes: BTreeMap<String, FsNode>,
}

fn fill_random(buf: &mut [u8]) {
    rand::rng().fill_bytes(buf);
}

fn write_csprng_file(path: &Path, total_bytes: u64) -> Result<()> {
    let mut file = OpenOptions::new()
        .create(true)
        .truncate(true)
        .write(true)
        .read(true)
        .open(path)?;

    let mut chunk = vec![0u8; 1024 * 1024]; // 1 MiB chunks
    let mut remaining = total_bytes;
    while remaining > 0 {
        let to_write = (remaining.min(chunk.len() as u64)) as usize;
        fill_random(&mut chunk[..to_write]);
        file.write_all(&chunk[..to_write])?;
        remaining -= to_write as u64;
    }
    file.sync_all()?;
    Ok(())
}

fn aead_encrypt(
    cipher_suite: CipherSuite,
    key: &[u8; 32],
    nonce_bytes: &[u8; 24],
    pt: &[u8],
    aad: &[u8],
) -> Result<Vec<u8>> {
    match cipher_suite {
        CipherSuite::XChaCha20Poly1305 => {
            let cipher = XChaCha20Poly1305::new(key.into());
            let nonce = XNonce::from(*nonce_bytes);
            cipher
                .encrypt(&nonce, Payload { msg: pt, aad })
                .map_err(|_| YeCryptError::PqcError("XChaCha20-Poly1305 encryption failed".into()))
        }
        CipherSuite::Aes256Gcm => {
            let cipher = Aes256Gcm::new(key.into());
            let mut n12 = [0u8; 12];
            n12.copy_from_slice(&nonce_bytes[..12]);
            let nonce = AesNonce::from(n12);
            cipher
                .encrypt(&nonce, Payload { msg: pt, aad })
                .map_err(|_| YeCryptError::PqcError("AES-256-GCM encryption failed".into()))
        }
    }
}

fn aead_decrypt(
    cipher_suite: CipherSuite,
    key: &[u8; 32],
    nonce_bytes: &[u8; 24],
    ct: &[u8],
    aad: &[u8],
) -> std::result::Result<Vec<u8>, ()> {
    match cipher_suite {
        CipherSuite::XChaCha20Poly1305 => {
            let cipher = XChaCha20Poly1305::new(key.into());
            let nonce = XNonce::from(*nonce_bytes);
            cipher
                .decrypt(&nonce, Payload { msg: ct, aad })
                .map_err(|_| ())
        }
        CipherSuite::Aes256Gcm => {
            let cipher = Aes256Gcm::new(key.into());
            let mut n12 = [0u8; 12];
            n12.copy_from_slice(&nonce_bytes[..12]);
            let nonce = AesNonce::from(n12);
            cipher
                .decrypt(&nonce, Payload { msg: ct, aad })
                .map_err(|_| ())
        }
    }
}

fn encrypt_header_slot(passphrase: &str, header: &DiskVolumeHeader) -> Result<[u8; HEADER_SLOT_SIZE]> {
    let mut salt = [0u8; 32];
    let mut nonce_bytes = [0u8; 24];
    fill_random(&mut salt);
    fill_random(&mut nonce_bytes);

    let key = derive_argon2id(passphrase, &salt, KDF_M_COST_KIB, KDF_T_COST, KDF_P_COST)?;

    let json = serde_json::to_vec(header)
        .map_err(|e| YeCryptError::PqcError(format!("Header serialize failed: {e}")))?;
    // Plaintext length = 4096 - 32 (salt) - 24 (nonce) - 16 (tag) = 4024 bytes
    const PT_LEN: usize = HEADER_SLOT_SIZE - 32 - 24 - 16;
    if json.len() + 2 > PT_LEN {
        return Err(YeCryptError::InvalidFormat("Disk header too large".into()));
    }
    let mut pt = vec![0u8; PT_LEN];
    fill_random(&mut pt);
    let len_u16 = json.len() as u16;
    pt[0..2].copy_from_slice(&len_u16.to_le_bytes());
    pt[2..2 + json.len()].copy_from_slice(&json);

    let ct = aead_encrypt(
        header.cipher,
        &key,
        &nonce_bytes,
        &pt,
        b"YeCrypt-HiddenDisk-Header-v1",
    )?;

    let mut slot = [0u8; HEADER_SLOT_SIZE];
    slot[0..32].copy_from_slice(&salt);
    slot[32..56].copy_from_slice(&nonce_bytes);
    slot[56..].copy_from_slice(&ct);
    Ok(slot)
}

fn try_decrypt_header_slot(file: &mut File, offset: u64, passphrase: &str) -> Result<Option<DiskVolumeHeader>> {
    file.seek(SeekFrom::Start(offset))?;
    let mut slot = [0u8; HEADER_SLOT_SIZE];
    if file.read_exact(&mut slot).is_err() {
        return Ok(None);
    }

    let mut salt = [0u8; 32];
    salt.copy_from_slice(&slot[0..32]);
    let mut nonce_bytes = [0u8; 24];
    nonce_bytes.copy_from_slice(&slot[32..56]);
    let ct = &slot[56..];

    let key = derive_argon2id(passphrase, &salt, KDF_M_COST_KIB, KDF_T_COST, KDF_P_COST)?;
    let aad = b"YeCrypt-HiddenDisk-Header-v1";
    let pt = if let Ok(p) = aead_decrypt(CipherSuite::XChaCha20Poly1305, &key, &nonce_bytes, ct, aad) {
        p
    } else if let Ok(p) = aead_decrypt(CipherSuite::Aes256Gcm, &key, &nonce_bytes, ct, aad) {
        p
    } else {
        return Ok(None);
    };

    if pt.len() < 2 {
        return Ok(None);
    }
    let json_len = u16::from_le_bytes([pt[0], pt[1]]) as usize;
    if 2 + json_len > pt.len() {
        return Ok(None);
    }
    let header: DiskVolumeHeader = match serde_json::from_slice(&pt[2..2 + json_len]) {
        Ok(h) => h,
        Err(_) => return Ok(None),
    };
    if &header.magic != HEADER_MAGIC {
        return Ok(None);
    }
    Ok(Some(header))
}

fn serialize_fs(nodes: &BTreeMap<String, FsNode>) -> Vec<u8> {
    let mut out = Vec::new();
    out.extend_from_slice(FS_MAGIC);
    out.extend_from_slice(&(nodes.len() as u32).to_le_bytes());
    for (path, node) in nodes {
        let path_bytes = path.as_bytes();
        match node {
            FsNode::Dir { modified_unix } => {
                out.push(0u8);
                out.extend_from_slice(&modified_unix.to_le_bytes());
                out.extend_from_slice(&(path_bytes.len() as u32).to_le_bytes());
                out.extend_from_slice(path_bytes);
                out.extend_from_slice(&0u64.to_le_bytes());
            }
            FsNode::File { data, modified_unix } => {
                out.push(1u8);
                out.extend_from_slice(&modified_unix.to_le_bytes());
                out.extend_from_slice(&(path_bytes.len() as u32).to_le_bytes());
                out.extend_from_slice(path_bytes);
                out.extend_from_slice(&(data.len() as u64).to_le_bytes());
                out.extend_from_slice(data);
            }
        }
    }
    out
}

fn deserialize_fs(raw: &[u8]) -> Result<BTreeMap<String, FsNode>> {
    if raw.len() < FS_MAGIC.len() + 4 || &raw[0..6] != FS_MAGIC {
        return Err(YeCryptError::InvalidFormat("Corrupted virtual filesystem".into()));
    }
    let mut pos = 6;
    let count = u32::from_le_bytes(raw[pos..pos + 4].try_into().unwrap()) as usize;
    pos += 4;

    let mut nodes = BTreeMap::new();
    for _ in 0..count {
        if pos + 1 + 8 + 4 > raw.len() {
            return Err(YeCryptError::InvalidFormat("Truncated virtual FS entry".into()));
        }
        let kind = raw[pos];
        pos += 1;
        let modified_unix = u64::from_le_bytes(raw[pos..pos + 8].try_into().unwrap());
        pos += 8;
        let path_len = u32::from_le_bytes(raw[pos..pos + 4].try_into().unwrap()) as usize;
        pos += 4;
        if pos + path_len + 8 > raw.len() {
            return Err(YeCryptError::InvalidFormat("Truncated virtual FS path".into()));
        }
        let path = String::from_utf8(raw[pos..pos + path_len].to_vec())
            .map_err(|_| YeCryptError::InvalidFormat("Invalid UTF-8 path in virtual FS".into()))?;
        pos += path_len;
        let data_len = u64::from_le_bytes(raw[pos..pos + 8].try_into().unwrap()) as usize;
        pos += 8;
        if pos + data_len > raw.len() {
            return Err(YeCryptError::InvalidFormat("Truncated virtual FS data".into()));
        }
        let node = if kind == 0 {
            FsNode::Dir { modified_unix }
        } else {
            FsNode::File {
                data: raw[pos..pos + data_len].to_vec(),
                modified_unix,
            }
        };
        pos += data_len;
        nodes.insert(path, node);
    }
    Ok(nodes)
}

fn write_encrypted_fs(
    file: &mut File,
    data_offset: u64,
    writable_limit: u64,
    master_key: &[u8; 32],
    kind: DiskVolumeKind,
    cipher_suite: CipherSuite,
    nodes: &BTreeMap<String, FsNode>,
) -> Result<()> {
    let pt = Zeroizing::new(serialize_fs(nodes));
    let mut nonce_bytes = [0u8; 24];
    fill_random(&mut nonce_bytes);

    let aad: &[u8] = match kind {
        DiskVolumeKind::Outer => b"YeCrypt-HiddenDisk-OuterFS-v1",
        DiskVolumeKind::Hidden => b"YeCrypt-HiddenDisk-HiddenFS-v1",
    };

    let ct = aead_encrypt(cipher_suite, master_key, &nonce_bytes, &pt, aad)?;

    // Layout at data_offset: [u64 ct_len][24B nonce][ct]
    let total_needed = 8u64 + 24u64 + ct.len() as u64;
    if total_needed > writable_limit {
        return Err(YeCryptError::InvalidFormat(format!(
            "Virtual disk capacity exceeded (need {} bytes, limit {} bytes)",
            total_needed, writable_limit
        )));
    }

    file.seek(SeekFrom::Start(data_offset))?;
    file.write_all(&(ct.len() as u64).to_le_bytes())?;
    file.write_all(&nonce_bytes)?;
    file.write_all(&ct)?;
    file.sync_all()?;
    Ok(())
}

fn read_encrypted_fs(
    file: &mut File,
    data_offset: u64,
    data_len: u64,
    master_key: &[u8; 32],
    kind: DiskVolumeKind,
    cipher_suite: CipherSuite,
) -> Result<BTreeMap<String, FsNode>> {
    file.seek(SeekFrom::Start(data_offset))?;
    let mut len_buf = [0u8; 8];
    file.read_exact(&mut len_buf)?;
    let ct_len = u64::from_le_bytes(len_buf);
    if ct_len < 16 || 8 + 24 + ct_len > data_len {
        return Err(YeCryptError::InvalidFormat("Invalid virtual FS length".into()));
    }

    let mut nonce_bytes = [0u8; 24];
    file.read_exact(&mut nonce_bytes)?;
    let mut ct = vec![0u8; ct_len as usize];
    file.read_exact(&mut ct)?;

    let aad: &[u8] = match kind {
        DiskVolumeKind::Outer => b"YeCrypt-HiddenDisk-OuterFS-v1",
        DiskVolumeKind::Hidden => b"YeCrypt-HiddenDisk-HiddenFS-v1",
    };

    let pt = Zeroizing::new(
        aead_decrypt(cipher_suite, master_key, &nonce_bytes, &ct, aad)
            .map_err(|_| YeCryptError::InvalidKey("Failed to authenticate virtual disk payload".into()))?,
    );
    deserialize_fs(&pt)
}

/// Normalizes a virtual disk path to `/a/b/c` (or `/` for root).
pub fn normalize_disk_path(raw: &str) -> String {
    let cleaned = raw.replace('\\', "/");
    let parts: Vec<&str> = cleaned
        .split('/')
        .filter(|s| !s.is_empty() && *s != ".")
        .collect();
    if parts.is_empty() {
        "/".to_string()
    } else {
        format!("/{}", parts.join("/"))
    }
}

/// Creates a fixed-size deniable container filled with CSPRNG noise, with an Outer Volume
/// and an optional invisible Hidden Volume in the upper region.
pub fn create_hidden_disk(
    container_path: &Path,
    size_mb: u64,
    outer_passphrase: &str,
    hidden_passphrase: Option<&str>,
    hidden_percent: u8,
    outer_label: Option<&str>,
    hidden_label: Option<&str>,
    cipher_suite: CipherSuite,
) -> Result<HiddenDiskCreateResult> {
    if size_mb < 8 || size_mb > 16_384 {
        return Err(YeCryptError::InvalidPath(
            "Disk size must be between 8 MB and 16,384 MB.".into(),
        ));
    }
    if outer_passphrase.len() < 4 {
        return Err(YeCryptError::InvalidKey(
            "Outer passphrase must be at least 4 characters.".into(),
        ));
    }
    if let Some(hp) = hidden_passphrase {
        if hp.len() < 4 {
            return Err(YeCryptError::InvalidKey(
                "Hidden passphrase must be at least 4 characters.".into(),
            ));
        }
        if hp == outer_passphrase {
            return Err(YeCryptError::InvalidKey(
                "Hidden passphrase must differ from the Outer passphrase.".into(),
            ));
        }
    }

    if let Some(parent) = container_path.parent() {
        if !parent.as_os_str().is_empty() {
            fs::create_dir_all(parent)?;
        }
    }

    let total_bytes = size_mb * 1024 * 1024;
    write_csprng_file(container_path, total_bytes)?;

    let usable_bytes = total_bytes - DATA_START_OFFSET;
    let pct = hidden_percent.clamp(15, 70) as u64;
    let hidden_bytes = if hidden_passphrase.is_some() {
        (usable_bytes * pct) / 100
    } else {
        0
    };
    let hidden_offset = total_bytes - hidden_bytes;

    let mut outer_key = [0u8; 32];
    fill_random(&mut outer_key);
    let outer_header = DiskVolumeHeader {
        magic: *HEADER_MAGIC,
        kind: DiskVolumeKind::Outer,
        data_offset: DATA_START_OFFSET,
        data_len: usable_bytes,
        master_key: outer_key,
        label: outer_label
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty()),
        cipher: cipher_suite,
    };
    let outer_slot = encrypt_header_slot(outer_passphrase, &outer_header)?;

    let mut file = OpenOptions::new().read(true).write(true).open(container_path)?;
    file.seek(SeekFrom::Start(OUTER_HEADER_OFFSET))?;
    file.write_all(&outer_slot)?;

    let empty_nodes: BTreeMap<String, FsNode> = BTreeMap::new();
    // Write outer FS (note: if hidden exists, outer FS starts at DATA_START_OFFSET and fits well before hidden_offset)
    write_encrypted_fs(
        &mut file,
        DATA_START_OFFSET,
        usable_bytes,
        &outer_header.master_key,
        DiskVolumeKind::Outer,
        cipher_suite,
        &empty_nodes,
    )?;

    let hidden_cap = if let Some(hp) = hidden_passphrase {
        let mut hidden_key = [0u8; 32];
        fill_random(&mut hidden_key);
        let hidden_header = DiskVolumeHeader {
            magic: *HEADER_MAGIC,
            kind: DiskVolumeKind::Hidden,
            data_offset: hidden_offset,
            data_len: hidden_bytes,
            master_key: hidden_key,
            label: hidden_label
                .map(|s| s.trim().to_string())
                .filter(|s| !s.is_empty()),
            cipher: cipher_suite,
        };
        let hidden_slot = encrypt_header_slot(hp, &hidden_header)?;
        file.seek(SeekFrom::Start(HIDDEN_HEADER_OFFSET))?;
        file.write_all(&hidden_slot)?;
        write_encrypted_fs(
            &mut file,
            hidden_offset,
            hidden_bytes,
            &hidden_header.master_key,
            DiskVolumeKind::Hidden,
            cipher_suite,
            &empty_nodes,
        )?;
        Some(hidden_bytes)
    } else {
        None
    };

    file.sync_all()?;
    Ok(HiddenDiskCreateResult {
        container_path: container_path.display().to_string(),
        total_bytes,
        outer_capacity_bytes: usable_bytes,
        hidden_capacity_bytes: hidden_cap,
    })
}

/// Unlocks either the Outer or Hidden volume of a deniable container without revealing which exists.
pub fn unlock_hidden_disk(
    container_path: &Path,
    passphrase: &str,
    protect_hidden_passphrase: Option<&str>,
) -> Result<UnlockedDiskVolume> {
    if !container_path.is_file() {
        return Err(YeCryptError::InvalidPath(format!(
            "Container not found: {}",
            container_path.display()
        )));
    }
    let mut file = OpenOptions::new().read(true).write(true).open(container_path)?;

    // Try Outer header first, then Hidden header
    let header = if let Some(h) = try_decrypt_header_slot(&mut file, OUTER_HEADER_OFFSET, passphrase)? {
        h
    } else if let Some(h) = try_decrypt_header_slot(&mut file, HIDDEN_HEADER_OFFSET, passphrase)? {
        h
    } else {
        return Err(YeCryptError::InvalidKey(
            "Invalid passphrase for this virtual disk container.".into(),
        ));
    };

    let mut writable_limit = header.data_len;
    let mut protect_hidden = false;

    if header.kind == DiskVolumeKind::Outer {
        if let Some(hp) = protect_hidden_passphrase {
            if !hp.is_empty() {
                if let Some(hidden_hdr) =
                    try_decrypt_header_slot(&mut file, HIDDEN_HEADER_OFFSET, hp)?
                {
                    if hidden_hdr.data_offset > header.data_offset {
                        writable_limit = (hidden_hdr.data_offset - header.data_offset).min(header.data_len);
                        protect_hidden = true;
                    }
                } else {
                    return Err(YeCryptError::InvalidKey(
                        "Protect-Hidden passphrase did not match any hidden volume.".into(),
                    ));
                }
            }
        }
    }

    let nodes = read_encrypted_fs(
        &mut file,
        header.data_offset,
        header.data_len,
        &header.master_key,
        header.kind,
        header.cipher,
    )?;

    Ok(UnlockedDiskVolume {
        container_path: container_path.to_path_buf(),
        kind: header.kind,
        cipher: header.cipher,
        label: header.label.clone(),
        data_offset: header.data_offset,
        data_len: header.data_len,
        writable_limit,
        protect_hidden,
        in_memory_only: false,
        master_key: Zeroizing::new(header.master_key),
        nodes,
    })
}

impl UnlockedDiskVolume {
    pub fn from_memory_files(
        container_path: PathBuf,
        cipher: CipherSuite,
        label: Option<String>,
        files: Vec<(String, Vec<u8>)>,
        capacity_mib: Option<u64>,
    ) -> Self {
        let now = Utc::now().timestamp().max(0) as u64;
        let mut nodes = BTreeMap::new();
        let mut total_bytes: u64 = 0;
        for (raw_path, data) in files {
            let norm = normalize_disk_path(&raw_path);
            if norm == "/" {
                continue;
            }
            if let Some((parent, _)) = norm.rsplit_once('/') {
                if !parent.is_empty() {
                    let mut cur = String::new();
                    for seg in parent.split('/').filter(|s| !s.is_empty()) {
                        cur.push('/');
                        cur.push_str(seg);
                        nodes
                            .entry(cur.clone())
                            .or_insert(FsNode::Dir { modified_unix: now });
                    }
                }
            }
            total_bytes = total_bytes.saturating_add(data.len() as u64);
            nodes.insert(
                norm,
                FsNode::File {
                    data,
                    modified_unix: now,
                },
            );
        }
        let writable_limit = match capacity_mib {
            Some(mib) if mib > 0 => total_bytes.max(mib.saturating_mul(1024 * 1024)),
            _ => total_bytes.saturating_add(64 * 1024 * 1024),
        };
        Self {
            container_path,
            kind: DiskVolumeKind::Outer,
            cipher,
            label,
            data_offset: 0,
            data_len: 0,
            writable_limit,
            protect_hidden: false,
            in_memory_only: true,
            master_key: Zeroizing::new([0u8; 32]),
            nodes,
        }
    }

    fn persist(&self) -> Result<()> {
        if self.in_memory_only {
            return Ok(());
        }
        let mut file = OpenOptions::new()
            .read(true)
            .write(true)
            .open(&self.container_path)?;
        write_encrypted_fs(
            &mut file,
            self.data_offset,
            self.writable_limit,
            &self.master_key,
            self.kind,
            self.cipher,
            &self.nodes,
        )
    }

    pub fn used_bytes(&self) -> u64 {
        self.nodes
            .values()
            .map(|n| match n {
                FsNode::Dir { .. } => 0,
                FsNode::File { data, .. } => data.len() as u64,
            })
            .sum()
    }

    pub fn is_dir(&self, raw_path: &str) -> bool {
        let norm = normalize_disk_path(raw_path);
        if norm == "/" {
            return true;
        }
        matches!(self.nodes.get(&norm), Some(FsNode::Dir { .. }))
    }

    pub fn exists(&self, raw_path: &str) -> bool {
        let norm = normalize_disk_path(raw_path);
        norm == "/" || self.nodes.contains_key(&norm)
    }

    pub fn get_entry(&self, raw_path: &str) -> Option<DiskEntryInfo> {
        let norm = normalize_disk_path(raw_path);
        if norm == "/" {
            return Some(DiskEntryInfo {
                name: "/".into(),
                path: "/".into(),
                is_dir: true,
                size: 0,
                modified_unix: 0,
            });
        }
        let name = norm.rsplit('/').next().unwrap_or("").to_string();
        self.nodes.get(&norm).map(|n| match n {
            FsNode::Dir { modified_unix } => DiskEntryInfo {
                name,
                path: norm.clone(),
                is_dir: true,
                size: 0,
                modified_unix: *modified_unix,
            },
            FsNode::File { data, modified_unix } => DiskEntryInfo {
                name,
                path: norm.clone(),
                is_dir: false,
                size: data.len() as u64,
                modified_unix: *modified_unix,
            },
        })
    }

    pub fn list_entries(&self, raw_dir: &str) -> Result<Vec<DiskEntryInfo>> {
        let dir = normalize_disk_path(raw_dir);
        if dir != "/" && !self.is_dir(&dir) {
            return Err(YeCryptError::InvalidPath(format!("Directory not found: {dir}")));
        }
        let prefix = if dir == "/" {
            "/".to_string()
        } else {
            format!("{dir}/")
        };

        let mut out = Vec::new();
        for (path, node) in &self.nodes {
            if let Some(rest) = path.strip_prefix(&prefix) {
                if !rest.is_empty() && !rest.contains('/') {
                    let info = match node {
                        FsNode::Dir { modified_unix } => DiskEntryInfo {
                            name: rest.to_string(),
                            path: path.clone(),
                            is_dir: true,
                            size: 0,
                            modified_unix: *modified_unix,
                        },
                        FsNode::File { data, modified_unix } => DiskEntryInfo {
                            name: rest.to_string(),
                            path: path.clone(),
                            is_dir: false,
                            size: data.len() as u64,
                            modified_unix: *modified_unix,
                        },
                    };
                    out.push(info);
                }
            }
        }
        out.sort_by(|a, b| b.is_dir.cmp(&a.is_dir).then_with(|| a.name.cmp(&b.name)));
        Ok(out)
    }

    pub fn read_file(&self, raw_path: &str) -> Result<Vec<u8>> {
        let norm = normalize_disk_path(raw_path);
        match self.nodes.get(&norm) {
            Some(FsNode::File { data, .. }) => Ok(data.clone()),
            _ => Err(YeCryptError::InvalidPath(format!("File not found: {norm}"))),
        }
    }

    pub fn create_dir(&mut self, raw_path: &str) -> Result<()> {
        let norm = normalize_disk_path(raw_path);
        if norm == "/" {
            return Ok(());
        }
        let now = Utc::now().timestamp().max(0) as u64;
        // Ensure parent directories exist
        let mut cur = String::new();
        for seg in norm.split('/').filter(|s| !s.is_empty()) {
            cur.push('/');
            cur.push_str(seg);
            self.nodes.entry(cur.clone()).or_insert(FsNode::Dir { modified_unix: now });
        }
        self.persist()
    }

    pub fn write_file(&mut self, raw_path: &str, data: Vec<u8>) -> Result<()> {
        let norm = normalize_disk_path(raw_path);
        if norm == "/" {
            return Err(YeCryptError::InvalidPath("Cannot overwrite root directory".into()));
        }
        let now = Utc::now().timestamp().max(0) as u64;
        // Ensure parent directories exist
        if let Some((parent, _)) = norm.rsplit_once('/') {
            if !parent.is_empty() {
                let mut cur = String::new();
                for seg in parent.split('/').filter(|s| !s.is_empty()) {
                    cur.push('/');
                    cur.push_str(seg);
                    self.nodes.entry(cur.clone()).or_insert(FsNode::Dir { modified_unix: now });
                }
            }
        }
        let prev = self.nodes.insert(
            norm.clone(),
            FsNode::File {
                data,
                modified_unix: now,
            },
        );
        if let Err(e) = self.persist() {
            // Rollback in-memory change on capacity/IO failure
            match prev {
                Some(old) => {
                    self.nodes.insert(norm, old);
                }
                None => {
                    self.nodes.remove(&norm);
                }
            }
            return Err(e);
        }
        Ok(())
    }

    pub fn delete_entry(&mut self, raw_path: &str) -> Result<()> {
        let norm = normalize_disk_path(raw_path);
        if norm == "/" {
            return Err(YeCryptError::InvalidPath("Cannot delete root directory".into()));
        }
        let prefix = format!("{norm}/");
        self.nodes
            .retain(|k, _| k != &norm && !k.starts_with(&prefix));
        self.persist()
    }

    pub fn rename_entry(&mut self, raw_from: &str, raw_to: &str) -> Result<()> {
        let from = normalize_disk_path(raw_from);
        let to = normalize_disk_path(raw_to);
        if from == "/" || to == "/" {
            return Err(YeCryptError::InvalidPath("Cannot rename root directory".into()));
        }
        if !self.nodes.contains_key(&from) {
            return Err(YeCryptError::InvalidPath(format!("Source not found: {from}")));
        }
        let from_prefix = format!("{from}/");
        let to_prefix = format!("{to}/");
        let keys_to_move: Vec<String> = self
            .nodes
            .keys()
            .filter(|k| *k == &from || k.starts_with(&from_prefix))
            .cloned()
            .collect();

        for old_key in keys_to_move {
            if let Some(node) = self.nodes.remove(&old_key) {
                let new_key = if old_key == from {
                    to.clone()
                } else {
                    format!("{to_prefix}{}", &old_key[from_prefix.len()..])
                };
                self.nodes.insert(new_key, node);
            }
        }
        self.persist()
    }

    /// Recursively imports a host folder into `disk_dir` and persists once atomically.
    pub fn import_folder(&mut self, host_dir: &Path, raw_disk_dir: &str) -> Result<usize> {
        if !host_dir.is_dir() {
            return Err(YeCryptError::InvalidPath(format!(
                "Folder not found: {}",
                host_dir.display()
            )));
        }
        let folder_name = host_dir
            .file_name()
            .and_then(|n| n.to_str())
            .ok_or_else(|| YeCryptError::InvalidPath("Invalid folder name".into()))?;
        let base_dir = normalize_disk_path(raw_disk_dir);
        let root_target = if base_dir == "/" {
            format!("/{folder_name}")
        } else {
            format!("{base_dir}/{folder_name}")
        };

        let snapshot = self.nodes.clone();
        let now = Utc::now().timestamp().max(0) as u64;
        self.nodes
            .entry(root_target.clone())
            .or_insert(FsNode::Dir { modified_unix: now });

        let mut imported_files = 0usize;
        for entry in walkdir::WalkDir::new(host_dir) {
            let entry = entry.map_err(|e| YeCryptError::InvalidPath(e.to_string()))?;
            let rel = entry
                .path()
                .strip_prefix(host_dir)
                .map_err(|e| YeCryptError::InvalidPath(e.to_string()))?;
            if rel.as_os_str().is_empty() {
                continue;
            }
            let rel_str = rel.to_string_lossy().replace('\\', "/");
            let disk_path = normalize_disk_path(&format!("{root_target}/{rel_str}"));

            if entry.file_type().is_dir() {
                self.nodes
                    .entry(disk_path)
                    .or_insert(FsNode::Dir { modified_unix: now });
            } else if entry.file_type().is_file() {
                let data = fs::read(entry.path())?;
                self.nodes.insert(
                    disk_path,
                    FsNode::File {
                        data,
                        modified_unix: now,
                    },
                );
                imported_files += 1;
            }
        }

        if let Err(e) = self.persist() {
            self.nodes = snapshot;
            return Err(e);
        }
        Ok(imported_files)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn temp_file(name: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!("yecrypt_hdisk_{}", std::process::id()));
        fs::create_dir_all(&dir).unwrap();
        let p = dir.join(name);
        let _ = fs::remove_file(&p);
        p
    }

    #[test]
    fn outer_and_hidden_volumes_are_isolated_and_deniable() {
        let container = temp_file("deniable_disk.dat");
        let res = create_hidden_disk(
            &container,
            8,
            "outer-pass-123",
            Some("hidden-pass-999"),
            40,
            Some("Public Docs"),
            Some("Secret Vault"),
            CipherSuite::Aes256Gcm,
        )
        .expect("create hidden disk");
        assert_eq!(res.total_bytes, 8 * 1024 * 1024);
        assert!(res.hidden_capacity_bytes.is_some());

        // Verify zero cleartext magic bytes in the container
        let raw_head = fs::read(&container).unwrap();
        assert!(!raw_head[..4096].windows(4).any(|w| w == b"YECR"));
        assert!(!raw_head[..4096].windows(8).any(|w| w == HEADER_MAGIC));

        // Mount Outer volume and write a decoy file
        {
            let mut outer = unlock_hidden_disk(&container, "outer-pass-123", None).unwrap();
            assert_eq!(outer.kind, DiskVolumeKind::Outer);
            assert_eq!(outer.cipher, CipherSuite::Aes256Gcm);
            assert_eq!(outer.label.as_deref(), Some("Public Docs"));
            outer
                .write_file("/decoy.txt", b"normal tax documents".to_vec())
                .unwrap();
        }

        // Mount Hidden volume and write a secret file
        {
            let mut hidden = unlock_hidden_disk(&container, "hidden-pass-999", None).unwrap();
            assert_eq!(hidden.kind, DiskVolumeKind::Hidden);
            assert_eq!(hidden.label.as_deref(), Some("Secret Vault"));
            // Outer file must NOT be visible in Hidden volume
            assert!(hidden.list_entries("/").unwrap().is_empty());
            hidden
                .write_file("/wallet/seed.txt", b"abandon ability able".to_vec())
                .unwrap();
        }

        // Re-open Outer with Protect-Hidden enabled and verify Hidden files stay invisible
        // and Outer writable limit is capped before Hidden region
        let outer = unlock_hidden_disk(&container, "outer-pass-123", Some("hidden-pass-999")).unwrap();
        assert!(outer.protect_hidden);
        assert!(outer.writable_limit < outer.data_len);
        let entries = outer.list_entries("/").unwrap();
        assert_eq!(entries.len(), 1);
        assert_eq!(entries[0].name, "decoy.txt");

        let _ = fs::remove_file(&container);
    }
}
