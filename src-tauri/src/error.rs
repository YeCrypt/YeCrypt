use serde::Serialize;
use thiserror::Error;

#[derive(Debug, Error)]
pub enum YeCryptError {
    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),

    #[error("Invalid or missing path: {0}")]
    InvalidPath(String),

    #[error("Invalid binary format: {0}")]
    InvalidFormat(String),

    #[error("Cryptographic authentication failed (wrong key/passphrase or tampered file)")]
    AuthenticationFailed,

    #[error("Key derivation error (Argon2id): {0}")]
    KdfError(String),

    #[error("Post-quantum algorithm error (ML-KEM-1024): {0}")]
    PqcError(String),

    #[error("Invalid or corrupted key: {0}")]
    InvalidKey(String),

    #[error("Serialization error: {0}")]
    Serialization(String),

    #[error("Network error: {0}")]
    Network(String),

    #[error("Operation cancelled")]
    Cancelled,
}

impl Serialize for YeCryptError {
    fn serialize<S>(&self, serializer: S) -> std::result::Result<S::Ok, S::Error>
    where
        S: serde::Serializer,
    {
        serializer.serialize_str(&self.to_string())
    }
}

pub type Result<T> = std::result::Result<T, YeCryptError>;
