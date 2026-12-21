//! Encrypted attachments (a passport scan, a contract, a recovery PDF…) and SSH keys.
//!
//! Both are stored the same way as every other vault entry: a hybrid ML-KEM + X25519 key
//! encapsulation, an optional per-entry passphrase and XChaCha20-Poly1305. The file name and the
//! contents (or the private key) are inside the ciphertext. Four things stay readable on purpose:
//! the label the person typed, the optional expiry date, and, for SSH keys, the public key and its
//! fingerprint (they are public by definition and let the list show which key is which).

use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};

use base64::{engine::general_purpose::STANDARD as B64, Engine as _};
use chacha20poly1305::{
    aead::{Aead, KeyInit, Payload},
    XChaCha20Poly1305, XNonce,
};
use chrono::{NaiveDate, Utc};
use hkdf::SimpleHkdf;
use rand::rngs::SysRng;
use rand_core::{Rng as _, UnwrapErr};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use sha3::Sha3_512;
use tauri::State;
use zeroize::Zeroizing;

use crate::crypto::kdf::derive_argon2id;
use crate::crypto::pqc::{hybrid_decapsulate, hybrid_encapsulate, StoredKeyRecord};
use crate::error::{Result, YeCryptError};

const FILE: &str = "file_vault.json";
/// Attachments live inside the vault file, so they are kept small.
pub const MAX_FILE_BYTES: u64 = 10 * 1024 * 1024;
const MAX_SSH_BYTES: usize = 64 * 1024;

pub const KIND_FILE: &str = "file";
pub const KIND_SSH: &str = "ssh";

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct EncryptedFileRecord {
    pub id: String,
    /// "file" or "ssh".
    pub kind: String,
    pub label: String,
    #[serde(default)]
    pub expires_at: Option<String>,
    pub size: u64,
    #[serde(default)]
    pub public_key: Option<String>,
    #[serde(default)]
    pub fingerprint: Option<String>,
    #[serde(default)]
    pub algorithm: Option<String>,
    pub key_id: String,
    pub created_at: String,
    pub updated_at: String,
    pub ml_kem_ct_b64: String,
    pub ephemeral_x25519_pk_b64: String,
    pub salt_b64: String,
    pub nonce_b64: String,
    pub ciphertext_b64: String,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct FileEntryMetadata {
    pub id: String,
    pub kind: String,
    pub label: String,
    pub expires_at: Option<String>,
    pub size: u64,
    pub public_key: Option<String>,
    pub fingerprint: Option<String>,
    pub algorithm: Option<String>,
    pub key_id: String,
    pub created_at: String,
    pub updated_at: String,
}

impl From<&EncryptedFileRecord> for FileEntryMetadata {
    fn from(r: &EncryptedFileRecord) -> Self {
        Self {
            id: r.id.clone(),
            kind: r.kind.clone(),
            label: r.label.clone(),
            expires_at: r.expires_at.clone(),
            size: r.size,
            public_key: r.public_key.clone(),
            fingerprint: r.fingerprint.clone(),
            algorithm: r.algorithm.clone(),
            key_id: r.key_id.clone(),
            created_at: r.created_at.clone(),
            updated_at: r.updated_at.clone(),
        }
    }
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct DecryptedFileEntry {
    #[serde(flatten)]
    pub meta: FileEntryMetadata,
    pub name: String,
    /// Raw bytes, base64. For an SSH key this is the OpenSSH private key text.
    pub data_b64: String,
}

#[derive(Serialize, Deserialize)]
struct PlainPayload {
    name: String,
    data_b64: String,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ExpiringFile {
    pub id: String,
    pub kind: String,
    pub label: String,
    pub expires_at: String,
    /// Negative when already expired.
    pub days_left: i64,
}

#[derive(Clone)]
pub struct FileVault {
    file_path: PathBuf,
    records: Arc<Mutex<Vec<EncryptedFileRecord>>>,
}

fn derive_entry_key(
    ml_kem_ss: &[u8; 32],
    x25519_ss: &[u8; 32],
    passphrase_key: Option<&[u8; 32]>,
    entry_id: &str,
) -> Result<Zeroizing<[u8; 32]>> {
    let mut ikm = Zeroizing::new(Vec::with_capacity(96));
    ikm.extend_from_slice(ml_kem_ss);
    ikm.extend_from_slice(x25519_ss);
    if let Some(pk) = passphrase_key {
        ikm.extend_from_slice(pk);
    }
    let hk = SimpleHkdf::<Sha3_512>::new(Some(b"YeCrypt-FileVault-v1"), &ikm);
    let mut key = Zeroizing::new([0u8; 32]);
    hk.expand(entry_id.as_bytes(), &mut *key).map_err(|e| YeCryptError::KdfError(e.to_string()))?;
    Ok(key)
}

/// `YYYY-MM-DD` or nothing.
pub fn clean_expiry(raw: Option<String>) -> Result<Option<String>> {
    match raw.map(|s| s.trim().to_string()).filter(|s| !s.is_empty()) {
        None => Ok(None),
        Some(s) => NaiveDate::parse_from_str(&s, "%Y-%m-%d")
            .map(|d| Some(d.format("%Y-%m-%d").to_string()))
            .map_err(|_| YeCryptError::InvalidFormat("Expiry must be a date (YYYY-MM-DD).".into())),
    }
}

/// What `save` needs besides the secrets.
pub struct NewEntry<'a> {
    pub kind: &'a str,
    pub label: &'a str,
    pub expires_at: Option<String>,
    pub name: &'a str,
    pub data: &'a [u8],
    pub public_key: Option<String>,
    pub fingerprint: Option<String>,
    pub algorithm: Option<String>,
}

impl FileVault {
    pub fn load(dir: PathBuf) -> Result<Self> {
        std::fs::create_dir_all(&dir)?;
        let file_path = dir.join(FILE);
        let records = if file_path.exists() {
            let raw = crate::at_rest::read_to_string(&file_path)?;
            serde_json::from_str(&raw).unwrap_or_default()
        } else {
            Vec::new()
        };
        Ok(Self { file_path, records: Arc::new(Mutex::new(records)) })
    }

    fn lock(&self) -> Result<std::sync::MutexGuard<'_, Vec<EncryptedFileRecord>>> {
        self.records.lock().map_err(|_| YeCryptError::PqcError("File vault lock poisoned".into()))
    }

    fn persist(&self, records: &[EncryptedFileRecord]) -> Result<()> {
        let json = serde_json::to_string(records).map_err(|e| YeCryptError::Serialization(e.to_string()))?;
        Ok(crate::at_rest::write(&self.file_path, json)?)
    }

    pub fn list_metadata(&self) -> Result<Vec<FileEntryMetadata>> {
        Ok(self.lock()?.iter().map(FileEntryMetadata::from).collect())
    }

    pub fn save(
        &self,
        key_record: &StoredKeyRecord,
        entry_passphrase: &str,
        new: NewEntry<'_>,
    ) -> Result<FileEntryMetadata> {
        if !matches!(new.kind, KIND_FILE | KIND_SSH) {
            return Err(YeCryptError::InvalidFormat("Unknown entry kind".into()));
        }
        if new.label.trim().is_empty() {
            return Err(YeCryptError::InvalidPath("A label is required".into()));
        }
        let expires_at = clean_expiry(new.expires_at)?;
        let mut rng = UnwrapErr(SysRng);
        let now = Utc::now().to_rfc3339();
        let mut id_bytes = [0u8; 8];
        rng.fill_bytes(&mut id_bytes);
        let id = hex::encode(id_bytes);

        let encap = hybrid_encapsulate(&key_record.public_key_b64)?;
        let mut salt = [0u8; 32];
        rng.fill_bytes(&mut salt);
        let pw_key = if entry_passphrase.is_empty() {
            None
        } else {
            Some(derive_argon2id(entry_passphrase, &salt, 65_536, 3, 4)?)
        };
        let aead_key = derive_entry_key(&encap.ml_kem_ss, &encap.x25519_ss, pw_key.as_deref(), &id)?;
        let cipher = XChaCha20Poly1305::new((&*aead_key).into());
        let mut nonce_bytes = [0u8; 24];
        rng.fill_bytes(&mut nonce_bytes);
        let nonce = XNonce::try_from(nonce_bytes.as_slice())
            .map_err(|_| YeCryptError::PqcError("Invalid nonce".into()))?;

        let payload = PlainPayload { name: new.name.to_string(), data_b64: B64.encode(new.data) };
        let plain = Zeroizing::new(
            serde_json::to_vec(&payload).map_err(|e| YeCryptError::Serialization(e.to_string()))?,
        );
        let ct = cipher
            .encrypt(&nonce, Payload { msg: plain.as_slice(), aad: id.as_bytes() })
            .map_err(|_| YeCryptError::AuthenticationFailed)?;

        let record = EncryptedFileRecord {
            id,
            kind: new.kind.to_string(),
            label: new.label.trim().chars().take(120).collect(),
            expires_at,
            size: new.data.len() as u64,
            public_key: new.public_key,
            fingerprint: new.fingerprint,
            algorithm: new.algorithm,
            key_id: key_record.id.clone(),
            created_at: now.clone(),
            updated_at: now,
            ml_kem_ct_b64: B64.encode(&encap.ml_kem_ct),
            ephemeral_x25519_pk_b64: B64.encode(encap.ephemeral_x25519_pk),
            salt_b64: B64.encode(salt),
            nonce_b64: B64.encode(nonce_bytes),
            ciphertext_b64: B64.encode(ct),
        };
        let meta = FileEntryMetadata::from(&record);
        let mut g = self.lock()?;
        g.insert(0, record);
        self.persist(&g)?;
        Ok(meta)
    }

    pub fn decrypt(
        &self,
        id: &str,
        key_record: &StoredKeyRecord,
        key_passphrase: Option<&str>,
        entry_passphrase: &str,
    ) -> Result<DecryptedFileEntry> {
        let rec = self
            .lock()?
            .iter()
            .find(|r| r.id == id)
            .cloned()
            .ok_or_else(|| YeCryptError::InvalidPath("Entry not found".into()))?;
        let dec = |s: &str| B64.decode(s).map_err(|e| YeCryptError::InvalidFormat(e.to_string()));
        let ml_kem_ct = dec(&rec.ml_kem_ct_b64)?;
        let eph = dec(&rec.ephemeral_x25519_pk_b64)?;
        let salt_v = dec(&rec.salt_b64)?;
        let nonce_v = dec(&rec.nonce_b64)?;
        let ct = dec(&rec.ciphertext_b64)?;
        if eph.len() != 32 || salt_v.len() != 32 || nonce_v.len() != 24 {
            return Err(YeCryptError::InvalidFormat("Corrupted entry header".into()));
        }
        let mut eph_pk = [0u8; 32];
        eph_pk.copy_from_slice(&eph);
        let mut salt = [0u8; 32];
        salt.copy_from_slice(&salt_v);

        let (ml_ss, x_ss) = hybrid_decapsulate(key_record, key_passphrase, &ml_kem_ct, &eph_pk)?;
        let pw_key = if entry_passphrase.is_empty() {
            None
        } else {
            Some(derive_argon2id(entry_passphrase, &salt, 65_536, 3, 4)?)
        };
        let aead_key = derive_entry_key(&ml_ss, &x_ss, pw_key.as_deref(), &rec.id)?;
        let cipher = XChaCha20Poly1305::new((&*aead_key).into());
        let nonce = XNonce::try_from(nonce_v.as_slice())
            .map_err(|_| YeCryptError::InvalidFormat("Invalid nonce".into()))?;
        let plain = Zeroizing::new(
            cipher
                .decrypt(&nonce, Payload { msg: ct.as_slice(), aad: rec.id.as_bytes() })
                .map_err(|_| YeCryptError::AuthenticationFailed)?,
        );
        let payload: PlainPayload =
            serde_json::from_slice(&plain).map_err(|e| YeCryptError::Serialization(e.to_string()))?;
        Ok(DecryptedFileEntry { meta: FileEntryMetadata::from(&rec), name: payload.name, data_b64: payload.data_b64 })
    }

    /// Label and expiry are plain, so they change without the key.
    pub fn update_meta(&self, id: &str, label: &str, expires_at: Option<String>) -> Result<FileEntryMetadata> {
        if label.trim().is_empty() {
            return Err(YeCryptError::InvalidPath("A label is required".into()));
        }
        let expires_at = clean_expiry(expires_at)?;
        let mut g = self.lock()?;
        let rec = g
            .iter_mut()
            .find(|r| r.id == id)
            .ok_or_else(|| YeCryptError::InvalidPath("Entry not found".into()))?;
        rec.label = label.trim().chars().take(120).collect();
        rec.expires_at = expires_at;
        rec.updated_at = Utc::now().to_rfc3339();
        let meta = FileEntryMetadata::from(&*rec);
        self.persist(&g)?;
        Ok(meta)
    }

    pub fn expiring(&self, within_days: i64, today: NaiveDate) -> Result<Vec<ExpiringFile>> {
        let mut out: Vec<ExpiringFile> = self
            .lock()?
            .iter()
            .filter_map(|r| {
                let exp = r.expires_at.as_deref()?;
                let date = NaiveDate::parse_from_str(exp, "%Y-%m-%d").ok()?;
                let days_left = (date - today).num_days();
                (days_left <= within_days).then(|| ExpiringFile {
                    id: r.id.clone(),
                    kind: r.kind.clone(),
                    label: r.label.clone(),
                    expires_at: exp.to_string(),
                    days_left,
                })
            })
            .collect();
        out.sort_by_key(|e| e.days_left);
        Ok(out)
    }

    pub fn delete(&self, id: &str) -> Result<()> {
        let mut g = self.lock()?;
        g.retain(|r| r.id != id);
        self.persist(&g)
    }

    pub fn export_record(&self, id: &str) -> Result<Option<serde_json::Value>> {
        self.lock()?
            .iter()
            .find(|r| r.id == id)
            .map(|r| serde_json::to_value(r).map_err(|e| YeCryptError::Serialization(e.to_string())))
            .transpose()
    }

    pub fn import_record(&self, value: serde_json::Value) -> Result<()> {
        let rec: EncryptedFileRecord =
            serde_json::from_value(value).map_err(|e| YeCryptError::Serialization(e.to_string()))?;
        let mut g = self.lock()?;
        if g.iter().any(|r| r.id == rec.id) {
            return Err(YeCryptError::InvalidPath("An entry with this id already exists.".into()));
        }
        g.push(rec);
        self.persist(&g)
    }

    pub fn clear_all(&self) -> Result<usize> {
        let mut g = self.lock()?;
        let n = g.len();
        g.clear();
        self.persist(&g)?;
        Ok(n)
    }

    pub fn snapshot(&self) -> Result<Vec<EncryptedFileRecord>> {
        Ok(self.lock()?.clone())
    }

    pub fn restore(&self, incoming: Vec<EncryptedFileRecord>, merge: bool) -> Result<()> {
        let mut g = self.lock()?;
        if merge {
            for rec in incoming {
                if !g.iter().any(|e| e.id == rec.id) {
                    g.push(rec);
                }
            }
        } else {
            *g = incoming;
        }
        self.persist(&g)
    }
}

// ───────────────────────────── OpenSSH keys ─────────────────────────────

fn put_u32(out: &mut Vec<u8>, v: u32) {
    out.extend_from_slice(&v.to_be_bytes());
}

fn put_string(out: &mut Vec<u8>, s: &[u8]) {
    put_u32(out, s.len() as u32);
    out.extend_from_slice(s);
}

/// A tiny reader for the SSH wire format.
struct Reader<'a>(&'a [u8]);

impl<'a> Reader<'a> {
    fn take(&mut self, n: usize) -> Result<&'a [u8]> {
        if self.0.len() < n {
            return Err(YeCryptError::InvalidFormat("Truncated SSH key".into()));
        }
        let (a, b) = self.0.split_at(n);
        self.0 = b;
        Ok(a)
    }
    fn u32(&mut self) -> Result<u32> {
        let b = self.take(4)?;
        Ok(u32::from_be_bytes([b[0], b[1], b[2], b[3]]))
    }
    fn string(&mut self) -> Result<&'a [u8]> {
        let n = self.u32()? as usize;
        self.take(n)
    }
}

/// `SHA256:…`, the same text `ssh-keygen -l` prints.
pub fn fingerprint_of(public_blob: &[u8]) -> String {
    use base64::engine::general_purpose::STANDARD_NO_PAD;
    format!("SHA256:{}", STANDARD_NO_PAD.encode(Sha256::digest(public_blob)))
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SshKeyInfo {
    pub algorithm: String,
    /// `ssh-ed25519 AAAA… comment`
    pub public_key: String,
    pub fingerprint: String,
    /// The private key needs a passphrase of its own.
    pub encrypted: bool,
}

const PEM_BEGIN: &str = "-----BEGIN OPENSSH PRIVATE KEY-----";
const PEM_END: &str = "-----END OPENSSH PRIVATE KEY-----";
const MAGIC: &[u8] = b"openssh-key-v1\0";

/// Reads the public half out of an OpenSSH private key without needing its passphrase: the
/// container keeps the public key in the clear.
pub fn inspect_openssh_private(pem: &str, comment: &str) -> Result<SshKeyInfo> {
    let body: String = pem
        .lines()
        .map(str::trim)
        .skip_while(|l| *l != PEM_BEGIN)
        .skip(1)
        .take_while(|l| *l != PEM_END)
        .collect();
    if body.is_empty() {
        return Err(YeCryptError::InvalidFormat(
            "Not an OpenSSH private key. Convert older PEM keys with `ssh-keygen -p -o -f <key>`.".into(),
        ));
    }
    let raw = B64
        .decode(body.as_bytes())
        .map_err(|_| YeCryptError::InvalidFormat("Invalid SSH key encoding".into()))?;
    if !raw.starts_with(MAGIC) {
        return Err(YeCryptError::InvalidFormat("Unsupported SSH key container".into()));
    }
    let mut r = Reader(&raw[MAGIC.len()..]);
    let cipher = r.string()?.to_vec();
    let _kdf = r.string()?;
    let _kdf_opts = r.string()?;
    if r.u32()? != 1 {
        return Err(YeCryptError::InvalidFormat("Only single-key files are supported".into()));
    }
    let blob = r.string()?.to_vec();
    let algorithm = String::from_utf8_lossy(Reader(&blob).string()?).to_string();
    let comment = comment.trim().replace(['\r', '\n'], " ");
    Ok(SshKeyInfo {
        public_key: if comment.is_empty() {
            format!("{algorithm} {}", B64.encode(&blob))
        } else {
            format!("{algorithm} {} {comment}", B64.encode(&blob))
        },
        fingerprint: fingerprint_of(&blob),
        algorithm,
        encrypted: cipher != b"none",
    })
}

/// A fresh Ed25519 key in OpenSSH format, no passphrase (the vault entry protects it).
pub fn generate_ed25519(comment: &str) -> Result<(Zeroizing<String>, SshKeyInfo)> {
    let mut rng = UnwrapErr(SysRng);
    let mut seed = Zeroizing::new([0u8; 32]);
    rng.fill_bytes(&mut *seed);
    let signing = ed25519_dalek::SigningKey::from_bytes(&seed);
    let public = signing.verifying_key().to_bytes();

    let mut blob = Vec::new();
    put_string(&mut blob, b"ssh-ed25519");
    put_string(&mut blob, &public);

    let mut check = [0u8; 4];
    rng.fill_bytes(&mut check);
    let check = u32::from_be_bytes(check);
    let mut private = Zeroizing::new(Vec::new());
    put_u32(&mut private, check);
    put_u32(&mut private, check);
    put_string(&mut private, b"ssh-ed25519");
    put_string(&mut private, &public);
    let mut secret = Zeroizing::new(Vec::with_capacity(64));
    secret.extend_from_slice(&*seed);
    secret.extend_from_slice(&public);
    put_string(&mut private, &secret);
    put_string(&mut private, comment.as_bytes());
    let mut pad = 1u8;
    while private.len() % 8 != 0 {
        private.push(pad);
        pad += 1;
    }

    let mut out = Zeroizing::new(Vec::new());
    out.extend_from_slice(MAGIC);
    put_string(&mut out, b"none");
    put_string(&mut out, b"none");
    put_string(&mut out, b"");
    put_u32(&mut out, 1);
    put_string(&mut out, &blob);
    put_string(&mut out, &private);

    let b64 = B64.encode(&*out);
    let mut pem = String::from(PEM_BEGIN);
    pem.push('\n');
    for chunk in b64.as_bytes().chunks(70) {
        pem.push_str(std::str::from_utf8(chunk).unwrap_or(""));
        pem.push('\n');
    }
    pem.push_str(PEM_END);
    pem.push('\n');
    let info = inspect_openssh_private(&pem, comment)?;
    Ok((Zeroizing::new(pem), info))
}

/// Extracts `(public_blob, ed25519_seed, comment)` from an unencrypted OpenSSH Ed25519 private key.
pub fn extract_ed25519_seed_from_openssh(pem: &str) -> Result<(Vec<u8>, Zeroizing<[u8; 32]>, String)> {
    let body: String = pem
        .lines()
        .map(str::trim)
        .skip_while(|l| *l != PEM_BEGIN)
        .skip(1)
        .take_while(|l| *l != PEM_END)
        .collect();
    if body.is_empty() {
        return Err(YeCryptError::InvalidFormat("Not an OpenSSH private key".into()));
    }
    let raw = Zeroizing::new(
        B64.decode(body.as_bytes())
            .map_err(|_| YeCryptError::InvalidFormat("Invalid SSH key encoding".into()))?,
    );
    if !raw.starts_with(MAGIC) {
        return Err(YeCryptError::InvalidFormat("Unsupported SSH key container".into()));
    }
    let mut r = Reader(&raw[MAGIC.len()..]);
    let cipher = r.string()?.to_vec();
    let _kdf = r.string()?;
    let _kdf_opts = r.string()?;
    if cipher != b"none" {
        return Err(YeCryptError::InvalidFormat(
            "Passphrase-protected OpenSSH keys must be decrypted before loading into the built-in SSH agent.".into(),
        ));
    }
    if r.u32()? != 1 {
        return Err(YeCryptError::InvalidFormat("Only single-key files are supported".into()));
    }
    let pub_blob = r.string()?.to_vec();
    let priv_block = r.string()?;
    let mut pr = Reader(priv_block);
    let check1 = pr.u32()?;
    let check2 = pr.u32()?;
    if check1 != check2 {
        return Err(YeCryptError::InvalidFormat("Corrupted OpenSSH private key checksum".into()));
    }
    let alg = pr.string()?;
    if alg != b"ssh-ed25519" {
        return Err(YeCryptError::InvalidFormat(format!(
            "Built-in SSH agent currently supports ssh-ed25519 keys (found {})",
            String::from_utf8_lossy(alg)
        )));
    }
    let _pub_inner = pr.string()?;
    let secret = pr.string()?;
    if secret.len() < 32 {
        return Err(YeCryptError::InvalidFormat("Invalid Ed25519 secret length".into()));
    }
    let mut seed = Zeroizing::new([0u8; 32]);
    seed.copy_from_slice(&secret[..32]);
    let comment_bytes = pr.string()?;
    let comment = String::from_utf8_lossy(comment_bytes).to_string();
    Ok((pub_blob, seed, comment))
}

// ───────────────────────────── commands ─────────────────────────────

#[tauri::command]
pub fn list_file_entries(files: State<'_, FileVault>) -> Result<Vec<FileEntryMetadata>> {
    files.list_metadata()
}

#[tauri::command]
pub fn list_expiring_files(files: State<'_, FileVault>, within_days: Option<i64>) -> Result<Vec<ExpiringFile>> {
    files.expiring(within_days.unwrap_or(30), Utc::now().date_naive())
}

#[tauri::command]
pub async fn save_file_entry(
    vault: State<'_, crate::vault::KeyVault>,
    files: State<'_, FileVault>,
    auto_sync: State<'_, crate::cloud_sync::AutoSyncManager>,
    key_id: String,
    entry_passphrase: String,
    label: String,
    expires_at: Option<String>,
    file_path: String,
) -> Result<FileEntryMetadata> {
    let key_record = vault.get(&key_id)?;
    let store = (*files).clone();
    let meta = tokio::task::spawn_blocking(move || -> Result<FileEntryMetadata> {
        let path = Path::new(&file_path);
        let size = std::fs::metadata(path)?.len();
        if size > MAX_FILE_BYTES {
            return Err(YeCryptError::InvalidPath(format!(
                "Attachments are limited to {} MiB (this one is {:.1} MiB). Encrypt larger files with Encrypt Files.",
                MAX_FILE_BYTES / 1024 / 1024,
                size as f64 / 1024.0 / 1024.0
            )));
        }
        let data = Zeroizing::new(std::fs::read(path)?);
        let name = path.file_name().map(|n| n.to_string_lossy().to_string()).unwrap_or_else(|| "file".into());
        store.save(
            &key_record,
            &entry_passphrase,
            NewEntry {
                kind: KIND_FILE,
                label: &label,
                expires_at,
                name: &name,
                data: &data,
                public_key: None,
                fingerprint: None,
                algorithm: None,
            },
        )
    })
    .await
    .map_err(|e| YeCryptError::PqcError(e.to_string()))??;
    auto_sync.notify_vault_changed();
    Ok(meta)
}

#[tauri::command]
pub async fn save_file_bytes_entry(
    vault: State<'_, crate::vault::KeyVault>,
    files: State<'_, FileVault>,
    auto_sync: State<'_, crate::cloud_sync::AutoSyncManager>,
    key_id: String,
    entry_passphrase: String,
    label: String,
    expires_at: Option<String>,
    file_name: String,
    data_b64: String,
) -> Result<FileEntryMetadata> {
    let key_record = vault.get(&key_id)?;
    let store = (*files).clone();
    let meta = tokio::task::spawn_blocking(move || -> Result<FileEntryMetadata> {
        let data = Zeroizing::new(
            B64.decode(&data_b64)
                .map_err(|e| YeCryptError::InvalidFormat(e.to_string()))?,
        );
        if data.len() as u64 > MAX_FILE_BYTES {
            return Err(YeCryptError::InvalidPath(format!(
                "Voice memos / attachments are limited to {} MiB.",
                MAX_FILE_BYTES / 1024 / 1024
            )));
        }
        store.save(
            &key_record,
            &entry_passphrase,
            NewEntry {
                kind: KIND_FILE,
                label: &label,
                expires_at,
                name: &file_name,
                data: &data,
                public_key: None,
                fingerprint: None,
                algorithm: None,
            },
        )
    })
    .await
    .map_err(|e| YeCryptError::PqcError(e.to_string()))??;
    auto_sync.notify_vault_changed();
    Ok(meta)
}

#[tauri::command]
pub async fn generate_ssh_key(
    vault: State<'_, crate::vault::KeyVault>,
    files: State<'_, FileVault>,
    auto_sync: State<'_, crate::cloud_sync::AutoSyncManager>,
    key_id: String,
    entry_passphrase: String,
    label: String,
    comment: String,
    expires_at: Option<String>,
) -> Result<FileEntryMetadata> {
    let key_record = vault.get(&key_id)?;
    let store = (*files).clone();
    let meta = tokio::task::spawn_blocking(move || -> Result<FileEntryMetadata> {
        let comment = if comment.trim().is_empty() { label.clone() } else { comment };
        let (pem, info) = generate_ed25519(&comment)?;
        store.save(
            &key_record,
            &entry_passphrase,
            NewEntry {
                kind: KIND_SSH,
                label: &label,
                expires_at,
                name: "id_ed25519",
                data: pem.as_bytes(),
                public_key: Some(info.public_key),
                fingerprint: Some(info.fingerprint),
                algorithm: Some(info.algorithm),
            },
        )
    })
    .await
    .map_err(|e| YeCryptError::PqcError(e.to_string()))??;
    auto_sync.notify_vault_changed();
    Ok(meta)
}

#[tauri::command]
pub async fn import_ssh_key(
    vault: State<'_, crate::vault::KeyVault>,
    files: State<'_, FileVault>,
    auto_sync: State<'_, crate::cloud_sync::AutoSyncManager>,
    key_id: String,
    entry_passphrase: String,
    label: String,
    expires_at: Option<String>,
    file_path: String,
) -> Result<FileEntryMetadata> {
    let key_record = vault.get(&key_id)?;
    let store = (*files).clone();
    let meta = tokio::task::spawn_blocking(move || -> Result<FileEntryMetadata> {
        let path = Path::new(&file_path);
        if std::fs::metadata(path)?.len() as usize > MAX_SSH_BYTES {
            return Err(YeCryptError::InvalidPath("That file is too large to be an SSH key.".into()));
        }
        let text = Zeroizing::new(std::fs::read_to_string(path)?);
        let info = inspect_openssh_private(&text, &label)?;
        let name = path.file_name().map(|n| n.to_string_lossy().to_string()).unwrap_or_else(|| "id".into());
        store.save(
            &key_record,
            &entry_passphrase,
            NewEntry {
                kind: KIND_SSH,
                label: &label,
                expires_at,
                name: &name,
                data: text.as_bytes(),
                public_key: Some(info.public_key),
                fingerprint: Some(info.fingerprint),
                algorithm: Some(info.algorithm),
            },
        )
    })
    .await
    .map_err(|e| YeCryptError::PqcError(e.to_string()))??;
    auto_sync.notify_vault_changed();
    Ok(meta)
}

pub async fn decrypt_entry_logged(
    vault: &crate::vault::KeyVault,
    files: &FileVault,
    access: &crate::access_log::AccessLog,
    entry_id: String,
    key_id: String,
    key_passphrase: Option<String>,
    entry_passphrase: String,
) -> Result<DecryptedFileEntry> {
    let key_record = vault.get(&key_id)?;
    let store = files.clone();
    let entry = tokio::task::spawn_blocking(move || {
        store.decrypt(&entry_id, &key_record, key_passphrase.as_deref(), &entry_passphrase)
    })
    .await
    .map_err(|e| YeCryptError::PqcError(e.to_string()))??;
    let kind = if entry.meta.kind == KIND_SSH { "ssh" } else { "attachment" };
    access.record(kind, &entry.meta.id, &entry.meta.label, "reveal");
    Ok(entry)
}

#[tauri::command]
pub async fn decrypt_file_entry(
    vault: State<'_, crate::vault::KeyVault>,
    files: State<'_, FileVault>,
    access: State<'_, crate::access_log::AccessLog>,
    entry_id: String,
    key_id: String,
    key_passphrase: Option<String>,
    entry_passphrase: String,
) -> Result<DecryptedFileEntry> {
    decrypt_entry_logged(&vault, &files, &access, entry_id, key_id, key_passphrase, entry_passphrase).await
}

/// Writes the decrypted contents to a path the person picked.
#[tauri::command]
pub async fn export_file_entry(
    vault: State<'_, crate::vault::KeyVault>,
    files: State<'_, FileVault>,
    access: State<'_, crate::access_log::AccessLog>,
    entry_id: String,
    key_id: String,
    key_passphrase: Option<String>,
    entry_passphrase: String,
    dest_path: String,
) -> Result<u64> {
    let entry =
        decrypt_entry_logged(&vault, &files, &access, entry_id, key_id, key_passphrase, entry_passphrase).await?;
    let data = Zeroizing::new(B64.decode(&entry.data_b64).map_err(|e| YeCryptError::InvalidFormat(e.to_string()))?);
    std::fs::write(&dest_path, &*data)?;
    Ok(data.len() as u64)
}

#[tauri::command]
pub fn update_file_entry(
    files: State<'_, FileVault>,
    id: String,
    label: String,
    expires_at: Option<String>,
) -> Result<FileEntryMetadata> {
    files.update_meta(&id, &label, expires_at)
}

#[tauri::command]
pub fn delete_file_entry(
    files: State<'_, FileVault>,
    trash: State<'_, crate::trash::TrashStore>,
    auto_sync: State<'_, crate::cloud_sync::AutoSyncManager>,
    id: String,
) -> Result<()> {
    if let Some(rec) = files.export_record(&id)? {
        trash.put("file", rec)?;
    }
    files.delete(&id)?;
    auto_sync.notify_vault_changed();
    Ok(())
}

/// Loads an SSH key into the running ssh-agent (`ssh-add`), optionally for a limited time. The
/// key goes through ssh-add's standard input, never through a file or the command line.
#[tauri::command]
pub async fn run_ssh_agent_add(
    vault: State<'_, crate::vault::KeyVault>,
    files: State<'_, FileVault>,
    access: State<'_, crate::access_log::AccessLog>,
    entry_id: String,
    key_id: String,
    key_passphrase: Option<String>,
    entry_passphrase: String,
    lifetime_minutes: Option<u32>,
    confirm_each_use: Option<bool>,
) -> Result<String> {
    let entry =
        decrypt_entry_logged(&vault, &files, &access, entry_id, key_id, key_passphrase, entry_passphrase).await?;
    if entry.meta.kind != KIND_SSH {
        return Err(YeCryptError::InvalidFormat("That entry is not an SSH key".into()));
    }
    let data = Zeroizing::new(B64.decode(&entry.data_b64).map_err(|e| YeCryptError::InvalidFormat(e.to_string()))?);
    let label = entry.meta.label.clone();
    tokio::task::spawn_blocking(move || ssh_add(&data, lifetime_minutes, confirm_each_use.unwrap_or(false)))
        .await
        .map_err(|e| YeCryptError::PqcError(e.to_string()))??;
    Ok(match lifetime_minutes.filter(|m| *m > 0) {
        Some(m) => format!("\"{label}\" is loaded in ssh-agent for {m} minute(s)."),
        None => format!("\"{label}\" is loaded in ssh-agent until it is removed."),
    })
}

fn ssh_add_args(lifetime_minutes: Option<u32>, confirm: bool) -> Vec<String> {
    let mut args = Vec::new();
    if let Some(m) = lifetime_minutes.filter(|m| *m > 0) {
        args.push("-t".to_string());
        args.push((u64::from(m) * 60).to_string());
    }
    if confirm {
        args.push("-c".to_string());
    }
    args.push("-".to_string());
    args
}

fn ssh_add(key: &[u8], lifetime_minutes: Option<u32>, confirm: bool) -> Result<()> {
    use std::io::Write;
    use std::process::{Command, Stdio};
    let mut child = Command::new("ssh-add")
        .args(ssh_add_args(lifetime_minutes, confirm))
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .map_err(|_| {
            YeCryptError::InvalidPath(
                "ssh-add was not found. Install OpenSSH and start its authentication agent first.".into(),
            )
        })?;
    if let Some(mut stdin) = child.stdin.take() {
        stdin.write_all(key)?;
    }
    let out = child.wait_with_output()?;
    if out.status.success() {
        Ok(())
    } else {
        let msg = String::from_utf8_lossy(&out.stderr).trim().to_string();
        Err(YeCryptError::InvalidPath(if msg.is_empty() {
            "ssh-add failed. Is the ssh-agent service running?".into()
        } else {
            format!("ssh-add: {msg}")
        }))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::crypto::pqc::generate_hybrid_keypair;

    fn dir(name: &str) -> PathBuf {
        let d = std::env::temp_dir().join(format!("yec-files-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        d
    }

    fn plain<'a>(kind: &'a str, label: &'a str, exp: Option<&str>) -> NewEntry<'a> {
        NewEntry {
            kind,
            label,
            expires_at: exp.map(String::from),
            name: "f",
            data: b"x",
            public_key: None,
            fingerprint: None,
            algorithm: None,
        }
    }

    #[test]
    fn generated_ssh_key_roundtrips_through_the_parser() {
        let (pem, info) = generate_ed25519("me@laptop").unwrap();
        assert!(pem.starts_with(PEM_BEGIN));
        assert!(info.public_key.starts_with("ssh-ed25519 AAAA"));
        assert!(info.public_key.ends_with(" me@laptop"));
        assert!(info.fingerprint.starts_with("SHA256:"));
        assert!(!info.encrypted);
        let again = inspect_openssh_private(&pem, "me@laptop").unwrap();
        assert_eq!(again, info);
        assert!(inspect_openssh_private("not a key", "").is_err());
        assert!(
            inspect_openssh_private("-----BEGIN RSA PRIVATE KEY-----\nabc\n-----END RSA PRIVATE KEY-----", "")
                .is_err()
        );
    }

    #[test]
    fn private_section_is_padded_and_lengths_are_consistent() {
        let (pem, _) = generate_ed25519("x").unwrap();
        let body: String = pem.lines().filter(|l| !l.starts_with("-----")).collect();
        let raw = B64.decode(body).unwrap();
        let mut r = Reader(&raw[MAGIC.len()..]);
        r.string().unwrap();
        r.string().unwrap();
        r.string().unwrap();
        assert_eq!(r.u32().unwrap(), 1);
        r.string().unwrap();
        let private = r.string().unwrap();
        assert_eq!(private.len() % 8, 0);
        assert!(r.0.is_empty());
        let mut p = Reader(private);
        assert_eq!(p.u32().unwrap(), p.u32().unwrap());
    }

    #[test]
    fn encrypts_decrypts_and_keeps_name_and_data_out_of_the_stored_record() {
        let d = dir("rt");
        let kp = generate_hybrid_keypair("Files", None).unwrap();
        let v = FileVault::load(d.clone()).unwrap();
        let meta = v
            .save(
                &kp,
                "entry-pass",
                NewEntry {
                    kind: KIND_FILE,
                    label: "Passport",
                    expires_at: Some("2031-05-04".into()),
                    name: "passport-scan.pdf",
                    data: b"%PDF-1.7 secret bytes",
                    public_key: None,
                    fingerprint: None,
                    algorithm: None,
                },
            )
            .unwrap();
        let on_disk = std::fs::read_to_string(d.join(FILE)).unwrap();
        assert!(!on_disk.contains("passport-scan"));
        assert!(!on_disk.contains("secret bytes"));
        assert!(on_disk.contains("Passport"));

        let again = FileVault::load(d.clone()).unwrap();
        let got = again.decrypt(&meta.id, &kp, None, "entry-pass").unwrap();
        assert_eq!(got.name, "passport-scan.pdf");
        assert_eq!(B64.decode(got.data_b64).unwrap(), b"%PDF-1.7 secret bytes");
        assert!(again.decrypt(&meta.id, &kp, None, "wrong").is_err());
        let _ = std::fs::remove_dir_all(d);
    }

    #[test]
    fn expiry_validation_listing_and_metadata_update() {
        let d = dir("exp");
        let kp = generate_hybrid_keypair("Files", None).unwrap();
        let v = FileVault::load(d.clone()).unwrap();
        assert!(v.save(&kp, "", plain(KIND_FILE, "Bad", Some("tomorrow"))).is_err());
        let soon = v.save(&kp, "", plain(KIND_FILE, "Soon", Some("2026-12-30"))).unwrap();
        v.save(&kp, "", plain(KIND_FILE, "Late", Some("2030-01-01"))).unwrap();
        v.save(&kp, "", plain(KIND_FILE, "Never", None)).unwrap();
        let gone = v.save(&kp, "", plain(KIND_FILE, "Gone", Some("2026-12-01"))).unwrap();
        let today = NaiveDate::from_ymd_opt(2026, 12, 18).unwrap();
        let list = v.expiring(30, today).unwrap();
        assert_eq!(list.iter().map(|e| e.label.as_str()).collect::<Vec<_>>(), ["Gone", "Soon"]);
        assert_eq!(list[0].days_left, -17);
        v.update_meta(&gone.id, "Gone", Some("2031-01-01".into())).unwrap();
        v.update_meta(&soon.id, "Soon", None).unwrap();
        assert!(v.expiring(30, today).unwrap().is_empty());
        assert!(v.update_meta(&soon.id, " ", None).is_err());
        let _ = std::fs::remove_dir_all(d);
    }

    #[test]
    fn trash_roundtrip_refuses_duplicates() {
        let d = dir("trash");
        let kp = generate_hybrid_keypair("Files", None).unwrap();
        let v = FileVault::load(d.clone()).unwrap();
        let m = v.save(&kp, "", plain(KIND_SSH, "k", None)).unwrap();
        let rec = v.export_record(&m.id).unwrap().unwrap();
        assert!(v.import_record(rec.clone()).is_err());
        v.delete(&m.id).unwrap();
        v.import_record(rec).unwrap();
        assert_eq!(v.list_metadata().unwrap().len(), 1);
        let _ = std::fs::remove_dir_all(d);
    }

    #[test]
    fn ssh_add_arguments_read_the_key_from_stdin() {
        assert_eq!(ssh_add_args(None, false), ["-"]);
        assert_eq!(ssh_add_args(Some(30), true), ["-t", "1800", "-c", "-"]);
        assert_eq!(ssh_add_args(Some(0), false), ["-"]);
    }
}
