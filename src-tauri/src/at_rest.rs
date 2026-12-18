//! Encryption at rest for the vault files, keyed by the Master Lock.
//!
//! A random 32-byte vault key (VEK) encrypts every sensitive vault file with XChaCha20-Poly1305.
//! The VEK itself is stored only in `vault_envelope.json`, wrapped once per way of unlocking:
//!
//! * `passphrase`: Argon2id of the Master Lock passphrase
//! * `recovery`: Argon2id of the recovery key (so the recovery key still works)
//! * `hello`: the random Windows Hello token kept in Credential Manager
//! * `fido:<id>`: the hmac-secret output of an enrolled FIDO2 security key. The credential id and
//!   salt needed to ask the key for it are stored (not secret) next to the wrap, because the
//!   hardware key list itself is encrypted and unreadable until the vault is open.
//!
//! While the vault is unlocked the VEK lives in memory (per vault directory) and is wiped on
//! `lock_memory`. Files written while a key is loaded are encrypted; files without the `YECV`
//! magic are legacy plaintext and still read fine, so migration can be interrupted and resumed.
//!
//! The Master Lock hashes (`master_lock.json`) intentionally stay readable: they are needed to
//! check a passphrase before anything is decrypted.

use std::collections::HashMap;
use std::fs;
use std::io;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Mutex;

use base64::{engine::general_purpose::STANDARD as B64, Engine as _};
use chacha20poly1305::{
    aead::{Aead, KeyInit, Payload},
    XChaCha20Poly1305, XNonce,
};
use hkdf::SimpleHkdf;
use rand::rngs::SysRng;
use rand_core::{Rng as _, UnwrapErr};
use serde::{Deserialize, Serialize};
use sha3::Sha3_512;
use zeroize::Zeroizing;

use crate::crypto::kdf::derive_argon2id;
use crate::error::{Result, YeCryptError};

const MAGIC: &[u8; 4] = b"YECV";
const FILE_VERSION: u8 = 1;
const ENVELOPE_FILE: &str = "vault_envelope.json";
const MIN_PASSPHRASE_LEN: usize = 8;

#[cfg(not(test))]
const M_COST_KIB: u32 = 131_072; // 128 MiB
#[cfg(test)]
const M_COST_KIB: u32 = 256;
#[cfg(not(test))]
const T_COST: u32 = 3;
#[cfg(test)]
const T_COST: u32 = 1;
const P_COST: u32 = 4;

/// Files protected when encryption at rest is on. `master_lock.json` is deliberately absent.
pub const PROTECTED_FILES: &[&str] = &[
    "vault_keys.json",
    "signing_keys.json",
    "secure_notes.json",
    "passwords_vault.json",
    "env_vault.json",
    "hardware_keys.json",
    "authenticator_vault.json",
    "authenticator_vault.key",
    "cloud_sync.json",
    "cloud_sync.key",
    "operation_history.json",
    "rotation_policy.json",
    "sync_base.json",
    "access_log.json",
    "integrity_rollback.json",
    "backup_schedule.json",
];

// ───────────────────────────── in-memory key ring ─────────────────────────────

type Key = Zeroizing<[u8; 32]>;
static KEYS: Mutex<Option<HashMap<PathBuf, Key>>> = Mutex::new(None);

fn set_key(dir: &Path, key: &Key) {
    if let Ok(mut g) = KEYS.lock() {
        g.get_or_insert_with(HashMap::new)
            .insert(dir.to_path_buf(), Zeroizing::new(**key));
    }
}

pub fn lock_memory(dir: &Path) {
    if let Ok(mut g) = KEYS.lock() {
        if let Some(m) = g.as_mut() {
            m.remove(dir);
        }
    }
}

fn key_for(dir: &Path) -> Option<Key> {
    let g = KEYS.lock().ok()?;
    g.as_ref()?.get(dir).map(|k| Zeroizing::new(**k))
}

pub fn is_unlocked(dir: &Path) -> bool {
    key_for(dir).is_some()
}

/// True when the vault files can be read and written right now: either nothing is encrypted, or
/// the vault key is in memory.
pub fn vault_available(dir: &Path) -> bool {
    !is_enabled(dir) || is_unlocked(dir)
}

pub fn memory_lock_minutes(dir: &Path) -> u32 {
    load_envelope(dir).map(|e| e.memory_lock_minutes).unwrap_or(0)
}

pub fn set_memory_lock_minutes(dir: &Path, minutes: u32) -> Result<()> {
    let mut env = load_envelope(dir)?;
    env.memory_lock_minutes = minutes.min(24 * 60);
    save_envelope(dir, &env)
}

// ───────────────────────────── file encryption ─────────────────────────────

fn file_aad(name: &str) -> Vec<u8> {
    let mut aad = Vec::with_capacity(8 + name.len());
    aad.extend_from_slice(MAGIC);
    aad.push(FILE_VERSION);
    aad.extend_from_slice(name.as_bytes());
    aad
}

fn name_of(path: &Path) -> String {
    path.file_name()
        .map(|n| n.to_string_lossy().into_owned())
        .unwrap_or_default()
}

fn random_nonce() -> [u8; 24] {
    let mut n = [0u8; 24];
    UnwrapErr(SysRng).fill_bytes(&mut n);
    n
}

fn encrypt_file_bytes(key: &Key, name: &str, plain: &[u8]) -> Result<Vec<u8>> {
    let nonce_bytes = random_nonce();
    let cipher = XChaCha20Poly1305::new((&**key).into());
    let nonce = XNonce::try_from(nonce_bytes.as_slice())
        .map_err(|_| YeCryptError::PqcError("Invalid nonce".into()))?;
    let ct = cipher
        .encrypt(&nonce, Payload { msg: plain, aad: &file_aad(name) })
        .map_err(|_| YeCryptError::AuthenticationFailed)?;
    let mut out = Vec::with_capacity(MAGIC.len() + 1 + 24 + ct.len());
    out.extend_from_slice(MAGIC);
    out.push(FILE_VERSION);
    out.extend_from_slice(&nonce_bytes);
    out.extend_from_slice(&ct);
    Ok(out)
}

fn is_encrypted(raw: &[u8]) -> bool {
    raw.len() > MAGIC.len() + 1 && raw.starts_with(MAGIC)
}

pub fn looks_encrypted(raw: &[u8]) -> bool {
    is_encrypted(raw)
}

/// Checks that the envelope parses and can still open the vault with a passphrase; returns the
/// kinds of unlock it holds. No secrets involved.
pub fn envelope_kinds(dir: &Path) -> Result<Vec<String>> {
    let env = load_envelope(dir)?;
    if !env.wraps.iter().any(|w| w.kind == "passphrase") {
        return Err(YeCryptError::InvalidFormat("The envelope has no passphrase unlock".into()));
    }
    for w in &env.wraps {
        if B64.decode(&w.ct_b64).is_err() || B64.decode(&w.nonce_b64).is_err() {
            return Err(YeCryptError::InvalidFormat(format!("The '{}' unlock is damaged", w.kind)));
        }
    }
    Ok(env.wraps.iter().map(|w| w.kind.split(':').next().unwrap_or("").to_string()).collect())
}

fn decrypt_file_bytes(key: &Key, name: &str, raw: &[u8]) -> Result<Vec<u8>> {
    let header = MAGIC.len() + 1;
    if !is_encrypted(raw) || raw.len() < header + 24 + 16 {
        return Err(YeCryptError::InvalidFormat("Not an encrypted vault file".into()));
    }
    if raw[MAGIC.len()] != FILE_VERSION {
        return Err(YeCryptError::InvalidFormat("Unsupported vault file version".into()));
    }
    let nonce = XNonce::try_from(&raw[header..header + 24])
        .map_err(|_| YeCryptError::InvalidFormat("Invalid nonce".into()))?;
    XChaCha20Poly1305::new((&**key).into())
        .decrypt(&nonce, Payload { msg: &raw[header + 24..], aad: &file_aad(name) })
        .map_err(|_| YeCryptError::AuthenticationFailed)
}

fn to_io(e: YeCryptError) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, e.to_string())
}

fn locked_error() -> io::Error {
    io::Error::new(
        io::ErrorKind::PermissionDenied,
        "The vault is encrypted at rest and locked. Unlock it with the Master Lock passphrase first.",
    )
}

fn parent_of(path: &Path) -> PathBuf {
    path.parent().map(Path::to_path_buf).unwrap_or_default()
}

/// Drop-in for `fs::read`: transparently decrypts protected files.
pub fn read(path: &Path) -> io::Result<Vec<u8>> {
    let raw = fs::read(path)?;
    if !is_encrypted(&raw) {
        return Ok(raw);
    }
    let key = key_for(&parent_of(path)).ok_or_else(locked_error)?;
    decrypt_file_bytes(&key, &name_of(path), &raw).map_err(to_io)
}

/// Drop-in for `fs::read_to_string`.
pub fn read_to_string(path: &Path) -> io::Result<String> {
    String::from_utf8(read(path)?)
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "vault file is not valid UTF-8"))
}

/// Drop-in for `fs::write`: encrypts when this directory's vault key is loaded.
pub fn write(path: &Path, contents: impl AsRef<[u8]>) -> io::Result<()> {
    match key_for(&parent_of(path)) {
        // Never fall back to plaintext in a vault that is encrypted: the key was wiped.
        None if is_enabled(&parent_of(path)) && PROTECTED_FILES.contains(&name_of(path).as_str()) => {
            Err(locked_error())
        }
        None => fs::write(path, contents),
        Some(key) => {
            let enc = encrypt_file_bytes(&key, &name_of(path), contents.as_ref()).map_err(to_io)?;
            atomic_write(path, &enc)
        }
    }
}

fn atomic_write(path: &Path, bytes: &[u8]) -> io::Result<()> {
    let tmp = path.with_file_name(format!("{}.tmp", name_of(path)));
    fs::write(&tmp, bytes)?;
    fs::rename(&tmp, path).inspect_err(|_| {
        let _ = fs::remove_file(&tmp);
    })
}

// ───────────────────────────── envelope ─────────────────────────────

#[derive(Debug, Clone, Serialize, Deserialize)]
struct Wrap {
    kind: String,
    #[serde(default)]
    salt_b64: Option<String>,
    #[serde(default)]
    m_cost: u32,
    #[serde(default)]
    t_cost: u32,
    #[serde(default)]
    p_cost: u32,
    nonce_b64: String,
    ct_b64: String,
    /// Only for `fido:` wraps.
    #[serde(default)]
    fido: Option<FidoMeta>,
}

/// What is needed to ask a FIDO2 key for its hmac-secret before the vault is readable.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FidoMeta {
    pub key_id: String,
    pub label: String,
    pub credential_id_b64: String,
    pub rp_id: String,
    pub hmac_salt_b64: String,
}

pub const FIDO_PREFIX: &str = "fido:";

/// Wraps whose secret is a random 32-byte token rather than a passphrase to stretch.
fn is_token_kind(kind: &str) -> bool {
    kind == "hello" || kind.starts_with(FIDO_PREFIX)
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct Envelope {
    version: u32,
    created_at: String,
    wraps: Vec<Wrap>,
    /// Wipe the vault key from memory after the screen has been locked this long (0 = never).
    #[serde(default)]
    memory_lock_minutes: u32,
}

fn envelope_path(dir: &Path) -> PathBuf {
    dir.join(ENVELOPE_FILE)
}

pub fn is_enabled(dir: &Path) -> bool {
    envelope_path(dir).is_file()
}

fn load_envelope(dir: &Path) -> Result<Envelope> {
    let raw = fs::read_to_string(envelope_path(dir))?;
    serde_json::from_str(&raw).map_err(|e| YeCryptError::Serialization(e.to_string()))
}

fn save_envelope(dir: &Path, env: &Envelope) -> Result<()> {
    let json = serde_json::to_string_pretty(env)
        .map_err(|e| YeCryptError::Serialization(e.to_string()))?;
    atomic_write(&envelope_path(dir), json.as_bytes())?;
    Ok(())
}

pub fn has_wrap(dir: &Path, kind: &str) -> bool {
    load_envelope(dir)
        .map(|e| e.wraps.iter().any(|w| w.kind == kind))
        .unwrap_or(false)
}

/// Turns the secret for a wrap into the key-encryption key.
fn derive_kek(kind: &str, secret: &[u8], wrap: &Wrap) -> Result<Key> {
    let base: Key = if is_token_kind(kind) {
        if secret.len() != 32 {
            return Err(YeCryptError::InvalidKey("Invalid unlock token".into()));
        }
        let mut k = Zeroizing::new([0u8; 32]);
        k.copy_from_slice(secret);
        k
    } else {
        let salt_b64 = wrap
            .salt_b64
            .as_deref()
            .ok_or_else(|| YeCryptError::InvalidFormat("Missing salt".into()))?;
        let salt_vec = B64.decode(salt_b64).map_err(|e| YeCryptError::InvalidFormat(e.to_string()))?;
        let salt: [u8; 32] = salt_vec
            .try_into()
            .map_err(|_| YeCryptError::InvalidFormat("Bad salt length".into()))?;
        let secret_str = std::str::from_utf8(secret)
            .map_err(|_| YeCryptError::InvalidKey("Secret must be text".into()))?;
        derive_argon2id(secret_str, &salt, wrap.m_cost, wrap.t_cost, wrap.p_cost)?
    };
    let hk = SimpleHkdf::<Sha3_512>::new(Some(b"YeCrypt-AtRest-v1"), &*base);
    let mut kek = Zeroizing::new([0u8; 32]);
    hk.expand(format!("vek-wrap/{kind}").as_bytes(), &mut *kek)
        .map_err(|_| YeCryptError::KdfError("HKDF expand failed".into()))?;
    Ok(kek)
}

fn wrap_aad(kind: &str) -> Vec<u8> {
    format!("yecrypt-vek-wrap:{kind}").into_bytes()
}

fn make_wrap(kind: &str, secret: &[u8], vek: &Key) -> Result<Wrap> {
    let mut wrap = Wrap {
        kind: kind.to_string(),
        salt_b64: None,
        m_cost: 0,
        t_cost: 0,
        p_cost: 0,
        nonce_b64: String::new(),
        ct_b64: String::new(),
        fido: None,
    };
    if !is_token_kind(kind) {
        let mut salt = [0u8; 32];
        UnwrapErr(SysRng).fill_bytes(&mut salt);
        wrap.salt_b64 = Some(B64.encode(salt));
        wrap.m_cost = M_COST_KIB;
        wrap.t_cost = T_COST;
        wrap.p_cost = P_COST;
    }
    let kek = derive_kek(kind, secret, &wrap)?;
    let nonce_bytes = random_nonce();
    let nonce = XNonce::try_from(nonce_bytes.as_slice())
        .map_err(|_| YeCryptError::PqcError("Invalid nonce".into()))?;
    let ct = XChaCha20Poly1305::new((&*kek).into())
        .encrypt(&nonce, Payload { msg: &vek[..], aad: &wrap_aad(kind) })
        .map_err(|_| YeCryptError::AuthenticationFailed)?;
    wrap.nonce_b64 = B64.encode(nonce_bytes);
    wrap.ct_b64 = B64.encode(ct);
    Ok(wrap)
}

fn open_wrap(wrap: &Wrap, secret: &[u8]) -> Result<Key> {
    let kek = derive_kek(&wrap.kind, secret, wrap)?;
    let nonce_bytes = B64.decode(&wrap.nonce_b64).map_err(|e| YeCryptError::InvalidFormat(e.to_string()))?;
    let ct = B64.decode(&wrap.ct_b64).map_err(|e| YeCryptError::InvalidFormat(e.to_string()))?;
    let nonce = XNonce::try_from(nonce_bytes.as_slice())
        .map_err(|_| YeCryptError::InvalidFormat("Invalid nonce".into()))?;
    let plain = Zeroizing::new(
        XChaCha20Poly1305::new((&*kek).into())
            .decrypt(&nonce, Payload { msg: &ct, aad: &wrap_aad(&wrap.kind) })
            .map_err(|_| YeCryptError::AuthenticationFailed)?,
    );
    if plain.len() != 32 {
        return Err(YeCryptError::InvalidFormat("Bad vault key length".into()));
    }
    let mut vek = Zeroizing::new([0u8; 32]);
    vek.copy_from_slice(&plain);
    Ok(vek)
}

// ───────────────────────────── file conversion ─────────────────────────────

/// Encrypts (`encrypt = true`) or decrypts every protected file in `dir`. Each file is replaced
/// atomically and only after the new bytes have been checked, so an interruption never loses data.
fn convert_files(dir: &Path, key: &Key, encrypt: bool) -> Result<usize> {
    let mut changed = 0;
    for name in PROTECTED_FILES {
        let path = dir.join(name);
        if !path.is_file() {
            continue;
        }
        let raw = fs::read(&path)?;
        if encrypt && !is_encrypted(&raw) {
            let enc = encrypt_file_bytes(key, name, &raw)?;
            if decrypt_file_bytes(key, name, &enc)? != raw {
                return Err(YeCryptError::AuthenticationFailed);
            }
            atomic_write(&path, &enc)?;
            changed += 1;
        } else if !encrypt && is_encrypted(&raw) {
            let plain = decrypt_file_bytes(key, name, &raw)?;
            atomic_write(&path, &plain)?;
            changed += 1;
        }
    }
    Ok(changed)
}

// ───────────────────────────── public operations ─────────────────────────────

fn check_passphrase_len(passphrase: &str) -> Result<()> {
    if passphrase.chars().count() < MIN_PASSPHRASE_LEN {
        return Err(YeCryptError::InvalidKey(format!(
            "With encryption at rest the Master Lock passphrase must be at least {MIN_PASSPHRASE_LEN} characters."
        )));
    }
    Ok(())
}

/// Starts encrypting the vault: creates the key, wraps it with the passphrase and converts files.
pub fn enroll(dir: &Path, passphrase: &str) -> Result<()> {
    if is_enabled(dir) {
        return Err(YeCryptError::InvalidKey("Encryption at rest is already on.".into()));
    }
    check_passphrase_len(passphrase)?;
    let mut vek = Zeroizing::new([0u8; 32]);
    UnwrapErr(SysRng).fill_bytes(&mut *vek);

    let envelope = Envelope {
        version: 1,
        created_at: chrono::Utc::now().to_rfc3339(),
        wraps: vec![make_wrap("passphrase", passphrase.as_bytes(), &vek)?],
        memory_lock_minutes: 0,
    };
    // The envelope goes first: from here on an interrupted run just needs the passphrase.
    save_envelope(dir, &envelope)?;
    set_key(dir, &vek);
    convert_files(dir, &vek, true)?;
    Ok(())
}

/// Opens the vault with one of its wraps and loads the key into memory.
pub fn unlock(dir: &Path, kind: &str, secret: &[u8]) -> Result<()> {
    let env = load_envelope(dir)?;
    let wrap = env
        .wraps
        .iter()
        .find(|w| w.kind == kind)
        .ok_or_else(|| YeCryptError::InvalidKey(format!("No '{kind}' unlock is set up for this vault.")))?;
    let vek = open_wrap(wrap, secret)?;
    set_key(dir, &vek);
    // Finish a migration that was interrupted earlier.
    let _ = convert_files(dir, &vek, true);
    Ok(())
}

fn with_key<T>(dir: &Path, f: impl FnOnce(&Key, Envelope) -> Result<T>) -> Result<T> {
    let key = key_for(dir).ok_or_else(|| YeCryptError::InvalidKey("The vault is locked.".into()))?;
    f(&key, load_envelope(dir)?)
}

/// Adds or replaces a wrap. Needs the vault to be unlocked.
pub fn add_wrap(dir: &Path, kind: &str, secret: &[u8]) -> Result<()> {
    with_key(dir, |vek, mut env| {
        env.wraps.retain(|w| w.kind != kind);
        env.wraps.push(make_wrap(kind, secret, vek)?);
        save_envelope(dir, &env)
    })
}

/// Adds the unlock wrap for a FIDO2 key from its hmac-secret output. Needs the vault unlocked.
pub fn add_fido_wrap(dir: &Path, meta: FidoMeta, secret: &[u8]) -> Result<()> {
    let kind = format!("{FIDO_PREFIX}{}", meta.key_id);
    with_key(dir, |vek, mut env| {
        env.wraps.retain(|w| w.kind != kind);
        let mut wrap = make_wrap(&kind, secret, vek)?;
        wrap.fido = Some(meta);
        env.wraps.push(wrap);
        save_envelope(dir, &env)
    })
}

/// FIDO2 keys that can open this vault. Readable while locked (no secrets in it).
pub fn fido_keys(dir: &Path) -> Vec<FidoMeta> {
    load_envelope(dir)
        .map(|e| e.wraps.into_iter().filter_map(|w| w.fido).collect())
        .unwrap_or_default()
}

pub fn remove_fido_wrap(dir: &Path, key_id: &str) -> Result<()> {
    if is_enabled(dir) {
        remove_wrap(dir, &format!("{FIDO_PREFIX}{key_id}"))?;
    }
    Ok(())
}

pub fn remove_wrap(dir: &Path, kind: &str) -> Result<()> {
    if kind == "passphrase" {
        return Err(YeCryptError::InvalidKey("The passphrase unlock cannot be removed.".into()));
    }
    let mut env = load_envelope(dir)?;
    let before = env.wraps.len();
    env.wraps.retain(|w| w.kind != kind);
    if env.wraps.len() != before {
        save_envelope(dir, &env)?;
    }
    Ok(())
}

/// Re-wraps the key for a new Master Lock passphrase. Needs the vault to be unlocked.
pub fn rewrap_passphrase(dir: &Path, new_passphrase: &str) -> Result<()> {
    check_passphrase_len(new_passphrase)?;
    add_wrap(dir, "passphrase", new_passphrase.as_bytes())
}

/// Recovery path while locked: opens the vault with the recovery key and re-wraps it for
/// `new_passphrase`. The old passphrase wrap is replaced.
pub fn recover(dir: &Path, recovery_secret: &str, new_passphrase: &str) -> Result<()> {
    check_passphrase_len(new_passphrase)?;
    unlock(dir, "recovery", recovery_secret.as_bytes())?;
    add_wrap(dir, "passphrase", new_passphrase.as_bytes())
}

/// Decrypts everything back to plaintext and removes the envelope.
pub fn disable(dir: &Path) -> Result<()> {
    let key = key_for(dir).ok_or_else(|| YeCryptError::InvalidKey("The vault is locked.".into()))?;
    convert_files(dir, &key, false)?;
    lock_memory(dir);
    fs::remove_file(envelope_path(dir))?;
    Ok(())
}

// ───────────────────────────── app state & commands ─────────────────────────────

/// Whether the vault state (keys, passwords, ...) has been loaded this run.
pub struct AtRestState {
    pub dir: PathBuf,
    ready: AtomicBool,
    /// When the screen was locked, while it is locked. Drives the memory auto-lock.
    locked_since: Mutex<Option<std::time::Instant>>,
}

impl AtRestState {
    pub fn new(dir: PathBuf, ready: bool) -> Self {
        Self { dir, ready: AtomicBool::new(ready), locked_since: Mutex::new(None) }
    }
    pub fn set_screen_locked(&self, locked: bool) {
        if let Ok(mut g) = self.locked_since.lock() {
            match (locked, g.is_some()) {
                (true, false) => *g = Some(std::time::Instant::now()),
                (false, _) => *g = None,
                _ => {}
            }
        }
    }
    pub fn locked_for(&self) -> Option<std::time::Duration> {
        self.locked_since.lock().ok().and_then(|g| g.map(|t| t.elapsed()))
    }
    pub fn is_ready(&self) -> bool {
        self.ready.load(Ordering::SeqCst)
    }

    /// Wipes the vault key if the screen has been locked longer than the configured time.
    /// Returns true when it wiped.
    pub fn wipe_if_due(&self) -> bool {
        let minutes = memory_lock_minutes(&self.dir);
        if minutes == 0 || !is_enabled(&self.dir) || !is_unlocked(&self.dir) {
            return false;
        }
        match self.locked_for() {
            Some(d) if d.as_secs() >= u64::from(minutes) * 60 => {
                lock_memory(&self.dir);
                true
            }
            _ => false,
        }
    }
    pub fn mark_ready(&self) {
        self.ready.store(true, Ordering::SeqCst);
    }
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct AtRestStatus {
    pub enabled: bool,
    /// False while the app is waiting for the passphrase before it can load the vault.
    pub ready: bool,
    pub has_hello: bool,
    pub has_recovery: bool,
    /// Ids of the hardware keys that can open the vault.
    pub fido_key_ids: Vec<String>,
    /// The vault key is in memory (false after the memory auto-lock wiped it).
    pub key_loaded: bool,
    pub memory_lock_minutes: u32,
    pub file_count: usize,
}

pub fn status(state: &AtRestState) -> AtRestStatus {
    status_for(&state.dir, state.is_ready())
}

/// FIDO2 keys as assertion candidates, built from the (unencrypted) envelope.
pub fn fido_candidates(dir: &Path) -> Vec<crate::hardware_key::HardwareKeyRecord> {
    fido_keys(dir)
        .into_iter()
        .map(|m| crate::hardware_key::HardwareKeyRecord {
            id: m.key_id,
            label: m.label,
            credential_id_b64: m.credential_id_b64,
            rp_id: m.rp_id,
            created_at: String::new(),
            unlock_master_lock: true,
            prf_supported: true,
            hmac_salt_b64: m.hmac_salt_b64,
        })
        .collect()
}

pub fn status_for(dir: &Path, ready: bool) -> AtRestStatus {
    let enabled = is_enabled(dir);
    AtRestStatus {
        enabled,
        // Usable right now: loaded, and the key has not been wiped from memory.
        ready: ready && (!enabled || is_unlocked(dir)),
        key_loaded: !enabled || is_unlocked(dir),
        memory_lock_minutes: if enabled { memory_lock_minutes(dir) } else { 0 },
        has_hello: enabled && has_wrap(dir, "hello"),
        has_recovery: enabled && has_wrap(dir, "recovery"),
        fido_key_ids: if enabled {
            fido_keys(dir).into_iter().map(|m| m.key_id).collect()
        } else {
            Vec::new()
        },
        file_count: PROTECTED_FILES.iter().filter(|f| dir.join(f).is_file()).count(),
    }
}

/// Background thread: wipes the vault key once the screen has been locked long enough.
pub fn start_memory_lock_watcher(app: tauri::AppHandle) {
    use tauri::{Emitter, Manager};
    std::thread::spawn(move || loop {
        std::thread::sleep(std::time::Duration::from_secs(5));
        let Some(state) = app.try_state::<AtRestState>() else {
            continue;
        };
        // Do not pull the key out from under a running upload or encryption: wait for the queue.
        if app
            .try_state::<crate::jobs::JobQueue>()
            .is_some_and(|q| q.active_count() > 0)
        {
            continue;
        }
        if state.wipe_if_due() {
            let _ = app.emit("vault-key-wiped", ());
        }
    });
}

/// The frontend reports when the lock screen is shown or dismissed.
#[tauri::command]
pub fn set_screen_locked(app: tauri::AppHandle, state: tauri::State<'_, AtRestState>, locked: bool) {
    state.set_screen_locked(locked);
    if locked {
        // The search index holds names; it does not outlive the unlocked session.
        crate::vault_search::clear_on_lock(&app);
    }
}

#[tauri::command]
pub fn set_memory_lock_minutes_cmd(
    state: tauri::State<'_, AtRestState>,
    minutes: u32,
) -> Result<AtRestStatus> {
    if !is_enabled(&state.dir) {
        return Err(YeCryptError::InvalidKey("Turn on encryption at rest first.".into()));
    }
    set_memory_lock_minutes(&state.dir, minutes)?;
    Ok(status(&state))
}

#[tauri::command]
pub fn get_at_rest_status(state: tauri::State<'_, AtRestState>) -> AtRestStatus {
    status(&state)
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct EnableAtRestResult {
    pub status: AtRestStatus,
    /// The old recovery key stopped working and a new one must be generated.
    pub recovery_reset: bool,
}

#[tauri::command]
pub async fn enable_at_rest(
    state: tauri::State<'_, AtRestState>,
    lock: tauri::State<'_, crate::lock::MasterLockState>,
    passphrase: String,
) -> Result<EnableAtRestResult> {
    let cfg = lock.status()?;
    if !cfg.enabled {
        return Err(YeCryptError::InvalidKey("Turn on the Master Lock first.".into()));
    }
    if cfg.has_decoy {
        return Err(YeCryptError::InvalidKey(
            "Encryption at rest can't be combined with a decoy passphrase. Remove the decoy first.".into(),
        ));
    }
    if !state.is_ready() || is_enabled(&state.dir) {
        return Err(YeCryptError::InvalidKey("Encryption at rest is already on.".into()));
    }
    lock.check_passphrase(&passphrase)?;

    let dir = state.dir.clone();
    let pass = passphrase.clone();
    tokio::task::spawn_blocking(move || enroll(&dir, &pass))
        .await
        .map_err(|e| YeCryptError::PqcError(e.to_string()))??;

    // The printed recovery key was made before the vault key existed, so it can't open it.
    let recovery_reset = cfg.has_recovery;
    if recovery_reset {
        lock.clear_recovery()?;
    }
    // Windows Hello keeps working: wrap the vault key with its token too.
    if cfg.has_biometric {
        if let Ok(token) = crate::hello::read_token() {
            let _ = add_wrap(&state.dir, "hello", &token);
        }
    }
    Ok(EnableAtRestResult { status: status(&state), recovery_reset })
}

#[tauri::command]
pub async fn disable_at_rest(
    state: tauri::State<'_, AtRestState>,
    lock: tauri::State<'_, crate::lock::MasterLockState>,
    passphrase: String,
) -> Result<AtRestStatus> {
    if !is_enabled(&state.dir) {
        return Ok(status(&state));
    }
    lock.check_passphrase(&passphrase)?;
    let dir = state.dir.clone();
    tokio::task::spawn_blocking(move || disable(&dir))
        .await
        .map_err(|e| YeCryptError::PqcError(e.to_string()))??;
    Ok(status(&state))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn temp_dir(tag: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!("yec-atrest-{tag}-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        dir
    }

    #[test]
    fn plaintext_when_off_and_encrypted_when_key_loaded() {
        let dir = temp_dir("rw");
        let f = dir.join("vault_keys.json");
        write(&f, b"[1,2,3]").unwrap();
        assert_eq!(fs::read(&f).unwrap(), b"[1,2,3]", "no key: stays plaintext");

        enroll(&dir, "correct horse battery").unwrap();
        // The existing plaintext file was converted.
        let raw = fs::read(&f).unwrap();
        assert!(raw.starts_with(MAGIC) && !String::from_utf8_lossy(&raw).contains("[1,2,3]"));
        assert_eq!(read_to_string(&f).unwrap(), "[1,2,3]");

        write(&f, b"[4]").unwrap();
        assert!(fs::read(&f).unwrap().starts_with(MAGIC));
        assert_eq!(read_to_string(&f).unwrap(), "[4]");
        // The envelope holds no plaintext key and master_lock.json is never touched.
        assert!(!dir.join("master_lock.json").exists());
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn wiped_key_never_falls_back_to_plaintext_writes() {
        let dir = temp_dir("wipe");
        let f = dir.join("passwords_vault.json");
        write(&f, b"[]").unwrap();
        enroll(&dir, "correct horse battery").unwrap();
        assert!(vault_available(&dir));

        lock_memory(&dir);
        assert!(!vault_available(&dir));
        let err = write(&f, b"{\"leak\":true}").unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::PermissionDenied);
        assert!(fs::read(&f).unwrap().starts_with(MAGIC), "file untouched and still encrypted");
        // Unprotected files (e.g. Master Lock config) are not affected.
        write(&dir.join("master_lock.json"), b"{}").unwrap();

        unlock(&dir, "passphrase", b"correct horse battery").unwrap();
        write(&f, b"[1]").unwrap();
        assert_eq!(read_to_string(&f).unwrap(), "[1]");
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn memory_lock_wipes_only_after_the_configured_time() {
        let dir = temp_dir("memlock");
        write(&dir.join("vault_keys.json"), b"[]").unwrap();
        enroll(&dir, "correct horse battery").unwrap();
        let state = AtRestState::new(dir.clone(), true);

        // Off by default: never wipes.
        state.set_screen_locked(true);
        assert!(!state.wipe_if_due() && is_unlocked(&dir));

        set_memory_lock_minutes(&dir, 10).unwrap();
        assert_eq!(memory_lock_minutes(&dir), 10);
        assert!(!state.wipe_if_due(), "only just locked");
        // Pretend the screen has been locked for 11 minutes.
        *state.locked_since.lock().unwrap() =
            Some(std::time::Instant::now() - std::time::Duration::from_secs(11 * 60));
        assert!(state.wipe_if_due());
        assert!(!is_unlocked(&dir));
        assert!(!status_for(&dir, true).ready, "status reports the vault as not usable");

        // Unlocking the screen resets the timer.
        unlock(&dir, "passphrase", b"correct horse battery").unwrap();
        state.set_screen_locked(false);
        assert!(state.locked_for().is_none());
        assert!(!state.wipe_if_due());
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn locked_vault_refuses_to_read_and_wrong_secret_fails() {
        let dir = temp_dir("lock");
        let f = dir.join("passwords_vault.json");
        write(&f, b"{\"secret\":true}").unwrap();
        enroll(&dir, "correct horse battery").unwrap();

        lock_memory(&dir);
        assert!(!is_unlocked(&dir));
        let err = read_to_string(&f).unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::PermissionDenied);

        assert!(unlock(&dir, "passphrase", b"wrong passphrase").is_err());
        assert!(!is_unlocked(&dir));
        unlock(&dir, "passphrase", b"correct horse battery").unwrap();
        assert_eq!(read_to_string(&f).unwrap(), "{\"secret\":true}");
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn files_are_bound_to_their_name_and_tampering_is_detected() {
        let dir = temp_dir("aad");
        write(&dir.join("secure_notes.json"), b"notes").unwrap();
        write(&dir.join("env_vault.json"), b"envs").unwrap();
        enroll(&dir, "correct horse battery").unwrap();

        // Swapping two encrypted files must not decrypt.
        let a = fs::read(dir.join("secure_notes.json")).unwrap();
        fs::write(dir.join("env_vault.json"), &a).unwrap();
        assert!(read(&dir.join("env_vault.json")).is_err());

        // Flipping a ciphertext bit must not decrypt either.
        let mut b = a.clone();
        let last = b.len() - 1;
        b[last] ^= 1;
        fs::write(dir.join("secure_notes.json"), &b).unwrap();
        assert!(read(&dir.join("secure_notes.json")).is_err());
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn recovery_hello_and_passphrase_change() {
        let dir = temp_dir("wraps");
        let f = dir.join("vault_keys.json");
        write(&f, b"data").unwrap();
        enroll(&dir, "first passphrase").unwrap();

        add_wrap(&dir, "recovery", b"ABCD-EFGH-recovery").unwrap();
        let token = [7u8; 32];
        add_wrap(&dir, "hello", &token).unwrap();
        assert!(has_wrap(&dir, "recovery") && has_wrap(&dir, "hello"));

        // Passphrase change while unlocked: old passphrase stops working.
        rewrap_passphrase(&dir, "second passphrase").unwrap();
        lock_memory(&dir);
        assert!(unlock(&dir, "passphrase", b"first passphrase").is_err());
        unlock(&dir, "passphrase", b"second passphrase").unwrap();

        // Windows Hello token.
        lock_memory(&dir);
        assert!(unlock(&dir, "hello", &[8u8; 32]).is_err());
        unlock(&dir, "hello", &token).unwrap();
        assert_eq!(read_to_string(&f).unwrap(), "data");

        // Forgotten passphrase: recovery key sets a new one and the data survives.
        lock_memory(&dir);
        recover(&dir, "ABCD-EFGH-recovery", "third passphrase").unwrap();
        lock_memory(&dir);
        unlock(&dir, "passphrase", b"third passphrase").unwrap();
        assert!(unlock(&dir, "passphrase", b"second passphrase").is_err());
        assert_eq!(read_to_string(&f).unwrap(), "data");

        remove_wrap(&dir, "hello").unwrap();
        assert!(!has_wrap(&dir, "hello"));
        assert!(remove_wrap(&dir, "passphrase").is_err());
        assert!(rewrap_passphrase(&dir, "short").is_err(), "minimum length applies");
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn fido_wraps_open_a_locked_vault_and_are_listed_without_the_key() {
        let dir = temp_dir("fido");
        let f = dir.join("vault_keys.json");
        write(&f, b"keys").unwrap();
        enroll(&dir, "correct horse battery").unwrap();

        let secret = [9u8; 32];
        let meta = FidoMeta {
            key_id: "k1".into(),
            label: "YubiKey".into(),
            credential_id_b64: "Y3JlZA==".into(),
            rp_id: "yecrypt.local".into(),
            hmac_salt_b64: "c2FsdA==".into(),
        };
        add_fido_wrap(&dir, meta.clone(), &secret).unwrap();
        add_fido_wrap(&dir, FidoMeta { key_id: "k2".into(), ..meta.clone() }, &[3u8; 32]).unwrap();

        // The envelope is readable while locked, so the lock screen knows which keys to ask.
        lock_memory(&dir);
        let listed = fido_keys(&dir);
        assert_eq!(listed.len(), 2);
        assert_eq!(listed[0].credential_id_b64, "Y3JlZA==");

        assert!(unlock(&dir, "fido:k1", &[1u8; 32]).is_err(), "wrong secret");
        assert!(unlock(&dir, "fido:k1", b"short").is_err());
        assert!(!is_unlocked(&dir));
        unlock(&dir, "fido:k1", &secret).unwrap();
        assert_eq!(read_to_string(&f).unwrap(), "keys");
        // k2's secret must not open k1's wrap.
        lock_memory(&dir);
        assert!(unlock(&dir, "fido:k1", &[3u8; 32]).is_err());
        unlock(&dir, "fido:k2", &[3u8; 32]).unwrap();

        // Re-enrolling replaces; removing one key leaves the other and the passphrase working.
        remove_fido_wrap(&dir, "k1").unwrap();
        assert_eq!(fido_keys(&dir).len(), 1);
        rewrap_passphrase(&dir, "another passphrase").unwrap();
        lock_memory(&dir);
        assert!(unlock(&dir, "fido:k1", &secret).is_err());
        unlock(&dir, "fido:k2", &[3u8; 32]).unwrap();
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn real_stores_write_ciphertext_and_reload_after_unlock() {
        use crate::cloud_sync::{CloudProvider, CloudSyncStore};
        use crate::history::OperationHistory;

        let dir = temp_dir("stores");
        // Existing plaintext data from before encryption was turned on.
        let before = CloudSyncStore::load(dir.clone()).unwrap();
        before.set_client_config(CloudProvider::Dropbox, "legacy-client-id", None).unwrap();
        assert!(fs::read_to_string(dir.join("cloud_sync.key")).is_err() || !is_enabled(&dir));
        drop(before);

        enroll(&dir, "correct horse battery").unwrap();
        let cloud = CloudSyncStore::load(dir.clone()).unwrap();
        cloud.set_client_config(CloudProvider::GoogleDrive, "client-id-xyz", Some("very-secret")).unwrap();
        let history = OperationHistory::load_or_init(dir.join("operation_history.json")).unwrap();
        history.record("Encrypt", "tax-return-2026.pdf", None, "ok");

        for name in ["cloud_sync.json", "cloud_sync.key", "operation_history.json"] {
            let raw = fs::read(dir.join(name)).unwrap();
            assert!(raw.starts_with(MAGIC), "{name} must be encrypted on disk");
        }
        let history_raw = fs::read(dir.join("operation_history.json")).unwrap();
        assert!(!String::from_utf8_lossy(&history_raw).contains("tax-return"));

        // A cold start without the passphrase cannot read the cloud store, with it everything is back.
        lock_memory(&dir);
        assert!(CloudSyncStore::load(dir.clone()).is_err());
        unlock(&dir, "passphrase", b"correct horse battery").unwrap();
        let again = CloudSyncStore::load(dir.clone()).unwrap();
        let statuses = again.statuses().unwrap();
        let google = statuses.iter().find(|s| s.provider == CloudProvider::GoogleDrive).unwrap();
        assert_eq!(google.client_id, "client-id-xyz");
        let dropbox = statuses.iter().find(|s| s.provider == CloudProvider::Dropbox).unwrap();
        assert_eq!(dropbox.client_id, "legacy-client-id", "pre-existing data survived the migration");
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn disable_restores_plaintext_and_interrupted_migration_resumes() {
        let dir = temp_dir("off");
        let a = dir.join("vault_keys.json");
        let b = dir.join("secure_notes.json");
        write(&a, b"AAA").unwrap();
        write(&b, b"BBB").unwrap();
        enroll(&dir, "correct horse battery").unwrap();

        // Simulate a crash that left one file as plaintext.
        fs::write(&b, b"BBB").unwrap();
        lock_memory(&dir);
        unlock(&dir, "passphrase", b"correct horse battery").unwrap();
        assert!(fs::read(&b).unwrap().starts_with(MAGIC), "unlock finishes the migration");

        disable(&dir).unwrap();
        assert!(!is_enabled(&dir) && !is_unlocked(&dir));
        assert_eq!(fs::read(&a).unwrap(), b"AAA");
        assert_eq!(fs::read(&b).unwrap(), b"BBB");
        assert!(enroll(&dir, "short").is_err());
        let _ = fs::remove_dir_all(&dir);
    }
}
