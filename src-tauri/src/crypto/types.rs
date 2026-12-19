use serde::{Deserialize, Serialize};

pub const MAGIC: &[u8; 4] = b"YECR";
pub const FORMAT_VERSION: u16 = 4;
pub const DEFAULT_CHUNK_SIZE: usize = 64 * 1024; // 64 KiB

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[repr(u8)]
pub enum CipherSuite {
    XChaCha20Poly1305 = 1,
    Aes256Gcm = 2,
}

impl TryFrom<u8> for CipherSuite {
    type Error = crate::error::YeCryptError;

    fn try_from(value: u8) -> Result<Self, Self::Error> {
        match value {
            1 => Ok(Self::XChaCha20Poly1305),
            2 => Ok(Self::Aes256Gcm),
            _ => Err(crate::error::YeCryptError::InvalidFormat(format!(
                "Unknown CipherSuite: {value}"
            ))),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[repr(u8)]
pub enum KeyMode {
    Passphrase = 1,
    PqcHybrid = 2,
    DualFactor = 3,
}

impl TryFrom<u8> for KeyMode {
    type Error = crate::error::YeCryptError;

    fn try_from(value: u8) -> Result<Self, Self::Error> {
        match value {
            1 => Ok(Self::Passphrase),
            2 => Ok(Self::PqcHybrid),
            3 => Ok(Self::DualFactor),
            _ => Err(crate::error::YeCryptError::InvalidFormat(format!(
                "Unknown KeyMode: {value}"
            ))),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum KdfPreset {
    Standard,
    High,
    Paranoid,
}

impl KdfPreset {
    /// Returns (m_cost_kib, t_cost, p_cost)
    pub fn params(self) -> (u32, u32, u32) {
        match self {
            Self::Standard => (65_536, 3, 4), // 64 MiB
            Self::High => (131_072, 4, 4),    // 128 MiB
            Self::Paranoid => (262_144, 6, 4), // 256 MiB
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[repr(u8)]
pub enum SourceKind {
    SingleFile = 1,
    FolderArchive = 2,
}

impl TryFrom<u8> for SourceKind {
    type Error = crate::error::YeCryptError;

    fn try_from(value: u8) -> Result<Self, Self::Error> {
        match value {
            1 => Ok(Self::SingleFile),
            2 => Ok(Self::FolderArchive),
            _ => Err(crate::error::YeCryptError::InvalidFormat(format!(
                "Unknown SourceKind: {value}"
            ))),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct EncryptedMetadata {
    pub original_name: String,
    pub original_size: u64,
    pub item_count: u64,
    pub created_at: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct KdfHeaderParams {
    pub salt: [u8; 32],
    pub m_cost_kib: u32,
    pub t_cost: u32,
    pub p_cost: u32,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PqcRecipientSlot {
    pub ml_kem_ct: Vec<u8>,
    pub ephemeral_x25519_pk: [u8; 32],
    pub recipient_fingerprint: [u8; 32],
    pub wrap_nonce: [u8; 24],
    pub wrapped_session_key: Vec<u8>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[repr(u8)]
pub enum CompressionAlgo {
    None = 0,
    Deflate = 1,
    Zstd = 2,
    Xz = 3,
    Bzip2 = 4,
    Brotli = 5,
    Lz4 = 6,
}

impl TryFrom<u8> for CompressionAlgo {
    type Error = crate::error::YeCryptError;

    fn try_from(value: u8) -> Result<Self, Self::Error> {
        match value {
            0 => Ok(Self::None),
            1 => Ok(Self::Deflate),
            2 => Ok(Self::Zstd),
            3 => Ok(Self::Xz),
            4 => Ok(Self::Bzip2),
            5 => Ok(Self::Brotli),
            6 => Ok(Self::Lz4),
            _ => Err(crate::error::YeCryptError::InvalidFormat(format!(
                "Unknown CompressionAlgo: {value}"
            ))),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum ZstdLevel {
    Fast,
    Balanced,
    Max,
}

impl ZstdLevel {
    pub fn level(self) -> i32 {
        match self {
            Self::Fast => 1,
            Self::Balanced => 3,
            Self::Max => 15,
        }
    }
}

#[derive(Debug, Clone)]
pub struct BinaryHeader {
    pub version: u16,
    pub cipher: CipherSuite,
    pub key_mode: KeyMode,
    pub source_kind: SourceKind,
    pub compression_algo: CompressionAlgo,
    pub has_keyfile: bool,
    pub max_failed_attempts: u8,
    pub expires_at_unix: u64,
    pub shred_on_expiry: bool,
    pub chunk_size: u32,
    pub base_nonce: [u8; 24],
    pub kdf: Option<KdfHeaderParams>,
    pub recipients: Vec<PqcRecipientSlot>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct EncryptRequest {
    pub input_path: String,
    pub output_path: String,
    pub cipher: CipherSuite,
    pub key_mode: KeyMode,
    pub kdf_preset: KdfPreset,
    pub compress: bool,
    #[serde(default)]
    pub compression_algo: Option<CompressionAlgo>,
    #[serde(default)]
    pub zstd_level: Option<ZstdLevel>,
    pub passphrase: Option<String>,
    #[serde(default)]
    pub recipient_public_keys_b64: Vec<String>,
    pub keyfile_path: Option<String>,
    #[serde(default)]
    pub shred_original: bool,
    #[serde(default = "default_shred_passes")]
    pub shred_passes: u8,
    #[serde(default)]
    pub max_failed_attempts: u8,
    #[serde(default)]
    pub expires_at_unix: u64,
    #[serde(default)]
    pub shred_on_expiry: bool,
    #[serde(default)]
    pub anonymize_metadata: bool,
}

fn default_shred_passes() -> u8 {
    3
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct DecryptRequest {
    pub input_path: String,
    pub output_dir: String,
    pub passphrase: Option<String>,
    pub key_id: Option<String>,
    pub key_passphrase: Option<String>,
    pub keyfile_path: Option<String>,
    #[serde(default)]
    pub selected_paths: Option<Vec<String>>,
    /// Skips the decompression-bomb check. Only for files whose source is trusted.
    #[serde(default)]
    pub allow_extreme_ratio: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ArchiveEntryInfo {
    pub path: String,
    pub size: u64,
    pub is_dir: bool,
    pub modified_unix: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ArchiveListingResult {
    pub original_name: String,
    pub original_size: u64,
    pub item_count: u64,
    pub entries: Vec<ArchiveEntryInfo>,
    pub duration_ms: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct EncryptResult {
    pub output_path: String,
    pub input_size: u64,
    pub output_size: u64,
    pub source_kind: SourceKind,
    pub item_count: u64,
    pub duration_ms: u64,
    pub header_hash_hex: String,
    pub shredded: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct DecryptResult {
    pub restored_path: String,
    pub original_name: String,
    pub original_size: u64,
    pub item_count: u64,
    pub source_kind: SourceKind,
    pub duration_ms: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct InspectReport {
    pub file_path: String,
    pub file_size: u64,
    pub magic: String,
    pub version: u16,
    pub cipher: String,
    pub key_mode: String,
    pub source_kind: String,
    pub compressed: bool,
    pub compression_label: String,
    pub chunk_size: u32,
    pub header_size: usize,
    pub payload_size: u64,
    pub estimated_chunks: u64,
    pub kdf_info: Option<String>,
    pub pqc_info: Option<String>,
    pub has_keyfile: bool,
    pub max_failed_attempts: u8,
    pub expires_at_unix: u64,
    pub shred_on_expiry: bool,
    pub is_expired: bool,
    pub recipient_count: usize,
    pub recipient_fingerprints_hex: Vec<String>,
    pub header_hash_hex: String,
    pub hex_preview: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct KeyPairSummary {
    pub id: String,
    pub label: String,
    pub algorithm: String,
    pub fingerprint_hex: String,
    pub public_key_b64: String,
    pub created_at: String,
    pub has_passphrase: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CryptoProgress {
    pub stage: String,
    pub percent: u8,
    pub processed_bytes: u64,
    pub total_bytes: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct InMemoryPreviewResult {
    pub original_name: String,
    pub mime_type: String,
    pub preview_kind: String, // "image" | "pdf" | "text"
    pub byte_size: usize,
    pub data_b64: Option<String>,
    pub text_content: Option<String>,
}
