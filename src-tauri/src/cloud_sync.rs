use std::collections::HashMap;
use std::fs;
use std::io::{BufRead, BufReader, Write};
use std::net::TcpListener;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine as _;
use chacha20poly1305::aead::{Aead, KeyInit, Payload};
use chacha20poly1305::{XChaCha20Poly1305, XNonce};
use rand::Rng;
use reqwest::blocking::Client;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use zeroize::Zeroizing;

use crate::audit::record_backup_timestamp;
use crate::authenticator::AuthenticatorVault;
use crate::backup::export_full_backup;
use crate::crypto::shredder::shred_path;
use crate::crypto::signatures::SigningVault;
use crate::env_vault::EnvVault;
use crate::error::{Result, YeCryptError};
use crate::history::OperationHistory;
use crate::notes::NotesVault;
use crate::passwords::PasswordVault;
use crate::vault::KeyVault;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub enum CloudProvider {
    GoogleDrive,
    Dropbox,
}

impl CloudProvider {
    pub fn label(self) -> &'static str {
        match self {
            Self::GoogleDrive => "Google Drive",
            Self::Dropbox => "Dropbox",
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CloudProviderStatus {
    pub provider: CloudProvider,
    pub configured: bool,
    pub client_id: String,
    pub has_client_secret: bool,
    pub connected: bool,
    pub account_label: Option<String>,
    pub last_sync_unix: Option<u64>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CloudFileItem {
    pub id: String,
    pub name: String,
    pub size: u64,
    pub modified_at: String,
    pub provider: CloudProvider,
    pub web_url: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct StoredProviderRecord {
    client_id: String,
    #[serde(default)]
    client_secret: Option<String>,
    #[serde(default)]
    access_token: Option<String>,
    #[serde(default)]
    refresh_token: Option<String>,
    #[serde(default)]
    expires_at_unix: Option<u64>,
    #[serde(default)]
    account_label: Option<String>,
    #[serde(default)]
    last_sync_unix: Option<u64>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct AutoSyncConfig {
    pub enabled: bool,
    pub provider: CloudProvider,
    pub max_versions: usize,
    pub sync_watch_folder: bool,
}

impl Default for AutoSyncConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            provider: CloudProvider::GoogleDrive,
            max_versions: 5,
            sync_watch_folder: false,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct AutoSyncStatus {
    pub enabled: bool,
    pub provider: CloudProvider,
    pub max_versions: usize,
    pub sync_watch_folder: bool,
    pub session_armed: bool,
    pub last_auto_sync_unix: Option<u64>,
    pub last_error: Option<String>,
}

#[derive(Debug, Default, Serialize, Deserialize)]
struct CloudStoreFile {
    providers: HashMap<String, StoredProviderRecord>,
    #[serde(default)]
    auto_sync: AutoSyncConfig,
}

#[derive(Debug, Serialize, Deserialize)]
struct EncryptedDiskEnvelope {
    nonce_b64: String,
    ct_b64: String,
}

#[derive(Clone)]
pub struct CloudSyncStore {
    store_path: PathBuf,
    key_path: PathBuf,
    inner: Arc<Mutex<CloudStoreFile>>,
}

fn now_unix() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

fn provider_key(p: CloudProvider) -> &'static str {
    match p {
        CloudProvider::GoogleDrive => "googleDrive",
        CloudProvider::Dropbox => "dropbox",
    }
}

fn load_or_create_key(key_path: &Path) -> Result<Zeroizing<[u8; 32]>> {
    if key_path.is_file() {
        let raw = fs::read(key_path)?;
        if raw.len() == 32 {
            let mut k = Zeroizing::new([0u8; 32]);
            k.copy_from_slice(&raw);
            return Ok(k);
        }
    }
    let mut k = Zeroizing::new([0u8; 32]);
    rand::rng().fill_bytes(&mut *k);
    if let Some(parent) = key_path.parent() {
        fs::create_dir_all(parent)?;
    }
    fs::write(key_path, &*k)?;
    Ok(k)
}

fn encrypt_store(key: &[u8; 32], data: &CloudStoreFile) -> Result<Vec<u8>> {
    let json = Zeroizing::new(
        serde_json::to_vec(data)
            .map_err(|e| YeCryptError::PqcError(format!("Cloud store serialize error: {e}")))?,
    );
    let mut nonce_bytes = [0u8; 24];
    rand::rng().fill_bytes(&mut nonce_bytes);
    let cipher = XChaCha20Poly1305::new(key.into());
    let nonce = XNonce::from(nonce_bytes);
    let ct = cipher
        .encrypt(
            &nonce,
            Payload {
                msg: &json,
                aad: b"YeCrypt-CloudSync-v1",
            },
        )
        .map_err(|_| YeCryptError::PqcError("Failed to seal cloud token store".into()))?;
    let env = EncryptedDiskEnvelope {
        nonce_b64: URL_SAFE_NO_PAD.encode(nonce_bytes),
        ct_b64: URL_SAFE_NO_PAD.encode(ct),
    };
    serde_json::to_vec_pretty(&env)
        .map_err(|e| YeCryptError::PqcError(format!("Cloud envelope error: {e}")))
}

fn decrypt_store(key: &[u8; 32], raw: &[u8]) -> Result<CloudStoreFile> {
    let env: EncryptedDiskEnvelope = serde_json::from_slice(raw)
        .map_err(|e| YeCryptError::InvalidFormat(format!("Invalid cloud_sync.json: {e}")))?;
    let nonce_vec = URL_SAFE_NO_PAD
        .decode(&env.nonce_b64)
        .map_err(|_| YeCryptError::InvalidFormat("Invalid cloud nonce".into()))?;
    if nonce_vec.len() != 24 {
        return Err(YeCryptError::InvalidFormat("Invalid cloud nonce length".into()));
    }
    let mut nonce_bytes = [0u8; 24];
    nonce_bytes.copy_from_slice(&nonce_vec);
    let ct = URL_SAFE_NO_PAD
        .decode(&env.ct_b64)
        .map_err(|_| YeCryptError::InvalidFormat("Invalid cloud ciphertext".into()))?;
    let cipher = XChaCha20Poly1305::new(key.into());
    let nonce = XNonce::from(nonce_bytes);
    let pt = Zeroizing::new(
        cipher
            .decrypt(
                &nonce,
                Payload {
                    msg: &ct,
                    aad: b"YeCrypt-CloudSync-v1",
                },
            )
            .map_err(|_| YeCryptError::InvalidKey("Failed to decrypt cloud token store".into()))?,
    );
    serde_json::from_slice(&pt)
        .map_err(|e| YeCryptError::InvalidFormat(format!("Corrupt cloud store JSON: {e}")))
}

impl CloudSyncStore {
    pub fn load(active_dir: PathBuf) -> Result<Self> {
        let store_path = active_dir.join("cloud_sync.json");
        let key_path = active_dir.join("cloud_sync.key");
        let key = load_or_create_key(&key_path)?;
        let data = if store_path.is_file() {
            let raw = fs::read(&store_path)?;
            decrypt_store(&key, &raw).unwrap_or_default()
        } else {
            CloudStoreFile::default()
        };
        Ok(Self {
            store_path,
            key_path,
            inner: Arc::new(Mutex::new(data)),
        })
    }

    fn persist(&self, data: &CloudStoreFile) -> Result<()> {
        let key = load_or_create_key(&self.key_path)?;
        let bytes = encrypt_store(&key, data)?;
        if let Some(parent) = self.store_path.parent() {
            fs::create_dir_all(parent)?;
        }
        fs::write(&self.store_path, bytes)?;
        Ok(())
    }

    pub fn statuses(&self) -> Result<Vec<CloudProviderStatus>> {
        let guard = self
            .inner
            .lock()
            .map_err(|_| YeCryptError::PqcError("Cloud sync lock poisoned".into()))?;
        let mut out = Vec::new();
        for p in [CloudProvider::GoogleDrive, CloudProvider::Dropbox] {
            let rec = guard.providers.get(provider_key(p));
            out.push(CloudProviderStatus {
                provider: p,
                configured: rec.map(|r| !r.client_id.trim().is_empty()).unwrap_or(false),
                client_id: rec.map(|r| r.client_id.clone()).unwrap_or_default(),
                has_client_secret: rec
                    .and_then(|r| r.client_secret.as_deref())
                    .map(|s| !s.is_empty())
                    .unwrap_or(false),
                connected: rec
                    .and_then(|r| r.access_token.as_deref())
                    .map(|s| !s.is_empty())
                    .unwrap_or(false),
                account_label: rec.and_then(|r| r.account_label.clone()),
                last_sync_unix: rec.and_then(|r| r.last_sync_unix),
            });
        }
        Ok(out)
    }

    pub fn set_client_config(
        &self,
        provider: CloudProvider,
        client_id: &str,
        client_secret: Option<&str>,
    ) -> Result<()> {
        let mut guard = self
            .inner
            .lock()
            .map_err(|_| YeCryptError::PqcError("Cloud sync lock poisoned".into()))?;
        let k = provider_key(provider).to_string();
        let entry = guard.providers.entry(k).or_insert(StoredProviderRecord {
            client_id: String::new(),
            client_secret: None,
            access_token: None,
            refresh_token: None,
            expires_at_unix: None,
            account_label: None,
            last_sync_unix: None,
        });
        entry.client_id = client_id.trim().to_string();
        if let Some(sec) = client_secret {
            let trimmed = sec.trim();
            entry.client_secret = if trimmed.is_empty() {
                None
            } else {
                Some(trimmed.to_string())
            };
        }
        self.persist(&guard)
    }

    pub fn disconnect(&self, provider: CloudProvider) -> Result<()> {
        let mut guard = self
            .inner
            .lock()
            .map_err(|_| YeCryptError::PqcError("Cloud sync lock poisoned".into()))?;
        if let Some(rec) = guard.providers.get_mut(provider_key(provider)) {
            rec.access_token = None;
            rec.refresh_token = None;
            rec.expires_at_unix = None;
            rec.account_label = None;
        }
        self.persist(&guard)
    }

    fn get_record(&self, provider: CloudProvider) -> Result<StoredProviderRecord> {
        let guard = self
            .inner
            .lock()
            .map_err(|_| YeCryptError::PqcError("Cloud sync lock poisoned".into()))?;
        guard
            .providers
            .get(provider_key(provider))
            .cloned()
            .ok_or_else(|| {
                YeCryptError::InvalidKey(format!(
                    "{} is not configured. Save your OAuth Client ID first.",
                    provider.label()
                ))
            })
    }

    fn save_tokens(
        &self,
        provider: CloudProvider,
        access_token: String,
        refresh_token: Option<String>,
        expires_in: Option<u64>,
        account_label: Option<String>,
    ) -> Result<()> {
        let mut guard = self
            .inner
            .lock()
            .map_err(|_| YeCryptError::PqcError("Cloud sync lock poisoned".into()))?;
        let rec = guard
            .providers
            .get_mut(provider_key(provider))
            .ok_or_else(|| YeCryptError::InvalidKey("Provider missing".into()))?;
        rec.access_token = Some(access_token);
        if let Some(rt) = refresh_token {
            if !rt.is_empty() {
                rec.refresh_token = Some(rt);
            }
        }
        rec.expires_at_unix = expires_in.map(|secs| now_unix().saturating_add(secs.saturating_sub(60)));
        if let Some(lbl) = account_label {
            rec.account_label = Some(lbl);
        }
        self.persist(&guard)
    }

    pub fn mark_synced(&self, provider: CloudProvider) -> Result<()> {
        let mut guard = self
            .inner
            .lock()
            .map_err(|_| YeCryptError::PqcError("Cloud sync lock poisoned".into()))?;
        if let Some(rec) = guard.providers.get_mut(provider_key(provider)) {
            rec.last_sync_unix = Some(now_unix());
        }
        self.persist(&guard)
    }

    pub fn get_auto_sync_config(&self) -> Result<AutoSyncConfig> {
        let guard = self
            .inner
            .lock()
            .map_err(|_| YeCryptError::PqcError("Cloud sync lock poisoned".into()))?;
        Ok(guard.auto_sync.clone())
    }

    pub fn set_auto_sync_config(&self, mut cfg: AutoSyncConfig) -> Result<AutoSyncConfig> {
        cfg.max_versions = cfg.max_versions.clamp(1, 20);
        let mut guard = self
            .inner
            .lock()
            .map_err(|_| YeCryptError::PqcError("Cloud sync lock poisoned".into()))?;
        guard.auto_sync = cfg.clone();
        self.persist(&guard)?;
        Ok(cfg)
    }
}

pub fn upload_versioned_backup_to_cloud(
    store: &CloudSyncStore,
    provider: CloudProvider,
    bytes: Vec<u8>,
    max_versions: usize,
) -> Result<CloudFileItem> {
    let stamp = chrono::Utc::now().format("%Y%m%d-%H%M%S");
    let filename = format!("yecrypt-vault-backup-{stamp}.yec-backup");
    let uploaded = upload_bytes_to_cloud(store, provider, &filename, bytes)?;

    let keep = max_versions.clamp(1, 20);
    if let Ok(mut remote) = list_remote_files(store, provider) {
        remote.retain(|f| {
            f.name.starts_with("yecrypt-vault-backup-") && f.name.ends_with(".yec-backup")
        });
        // Sort newest first by filename timestamp
        remote.sort_by(|a, b| b.name.cmp(&a.name));
        for old in remote.into_iter().skip(keep) {
            let _ = delete_remote_file(store, provider, &old.id);
        }
    }
    Ok(uploaded)
}

#[derive(Clone)]
pub struct AutoSyncManager {
    store: CloudSyncStore,
    passphrase: Arc<Mutex<Option<Zeroizing<String>>>>,
    dirty: Arc<AtomicBool>,
    last_dirty_ms: Arc<AtomicU64>,
    last_auto_sync_unix: Arc<Mutex<Option<u64>>>,
    last_error: Arc<Mutex<Option<String>>>,
}

impl AutoSyncManager {
    pub fn new_and_spawn(
        store: CloudSyncStore,
        active_dir: PathBuf,
        history: OperationHistory,
    ) -> Self {
        let mgr = Self {
            store: store.clone(),
            passphrase: Arc::new(Mutex::new(None)),
            dirty: Arc::new(AtomicBool::new(false)),
            last_dirty_ms: Arc::new(AtomicU64::new(0)),
            last_auto_sync_unix: Arc::new(Mutex::new(None)),
            last_error: Arc::new(Mutex::new(None)),
        };

        let bg = mgr.clone();
        std::thread::spawn(move || loop {
            std::thread::sleep(Duration::from_secs(2));
            if !bg.dirty.load(Ordering::Relaxed) {
                continue;
            }
            let now_ms = chrono::Utc::now().timestamp_millis().max(0) as u64;
            let last_ms = bg.last_dirty_ms.load(Ordering::Relaxed);
            // 4-second debounce window so batch imports only trigger one upload
            if now_ms.saturating_sub(last_ms) < 4000 {
                continue;
            }

            let Ok(cfg) = bg.store.get_auto_sync_config() else {
                continue;
            };
            if !cfg.enabled {
                bg.dirty.store(false, Ordering::Relaxed);
                continue;
            }
            let pass_opt = bg.passphrase.lock().ok().and_then(|g| g.clone());
            let Some(pass) = pass_opt else {
                continue;
            };

            bg.dirty.store(false, Ordering::Relaxed);
            let tmp = std::env::temp_dir().join(format!(
                "yecrypt_autosync_{}.yec-backup",
                chrono::Utc::now().timestamp_millis()
            ));
            let tmp_str = tmp.display().to_string();

            let export_res = (|| -> Result<()> {
                let vault = KeyVault::load(active_dir.clone())?;
                let signing = SigningVault::load(active_dir.clone())?;
                let notes = NotesVault::load(active_dir.clone())?;
                let auth = AuthenticatorVault::load_or_init(
                    active_dir.join("authenticator_vault.json"),
                )?;
                let passwords = PasswordVault::load(active_dir.clone())?;
                let envs = EnvVault::load(active_dir.clone())?;
                export_full_backup(
                    &vault,
                    &signing,
                    &notes,
                    &auth,
                    &passwords,
                    &envs,
                    &tmp_str,
                    &pass,
                )?;
                Ok(())
            })();
            let res: Result<CloudFileItem> = match export_res {
                Ok(_) => {
                    record_backup_timestamp(&active_dir);
                    let bytes_res = fs::read(&tmp);
                    let _ = shred_path(&tmp, 1);
                    match bytes_res {
                        Ok(bytes) => upload_versioned_backup_to_cloud(
                            &bg.store,
                            cfg.provider,
                            bytes,
                            cfg.max_versions,
                        ),
                        Err(e) => Err(YeCryptError::Io(e)),
                    }
                }
                Err(e) => {
                    let _ = shred_path(&tmp, 1);
                    Err(e)
                }
            };

            match res {
                Ok(item) => {
                    if let Ok(mut g) = bg.last_auto_sync_unix.lock() {
                        *g = Some(now_unix());
                    }
                    if let Ok(mut g) = bg.last_error.lock() {
                        *g = None;
                    }
                    history.record(
                        "Auto-Sync Backup",
                        &item.name,
                        None,
                        &format!("{} · {} bytes", cfg.provider.label(), item.size),
                    );
                }
                Err(e) => {
                    if let Ok(mut g) = bg.last_error.lock() {
                        *g = Some(e.to_string());
                    }
                }
            }
        });

        mgr
    }

    pub fn arm_passphrase(&self, pass: Option<String>) {
        if let Ok(mut g) = self.passphrase.lock() {
            *g = pass
                .map(|s| s.trim().to_string())
                .filter(|s| s.len() >= 8)
                .map(Zeroizing::new);
        }
    }

    pub fn clear_session(&self) {
        if let Ok(mut g) = self.passphrase.lock() {
            *g = None;
        }
        self.dirty.store(false, Ordering::Relaxed);
    }

    pub fn notify_vault_changed(&self) {
        if let Ok(cfg) = self.store.get_auto_sync_config() {
            if cfg.enabled {
                let now_ms = chrono::Utc::now().timestamp_millis().max(0) as u64;
                self.last_dirty_ms.store(now_ms, Ordering::Relaxed);
                self.dirty.store(true, Ordering::Relaxed);
            }
        }
    }

    pub fn status(&self) -> Result<AutoSyncStatus> {
        let cfg = self.store.get_auto_sync_config()?;
        let armed = self
            .passphrase
            .lock()
            .map(|g| g.is_some())
            .unwrap_or(false);
        let last_auto_sync_unix = self
            .last_auto_sync_unix
            .lock()
            .ok()
            .and_then(|g| *g);
        let last_error = self.last_error.lock().ok().and_then(|g| g.clone());
        Ok(AutoSyncStatus {
            enabled: cfg.enabled,
            provider: cfg.provider,
            max_versions: cfg.max_versions,
            sync_watch_folder: cfg.sync_watch_folder,
            session_armed: armed,
            last_auto_sync_unix,
            last_error,
        })
    }
}

pub fn generate_pkce_pair() -> (String, String) {
    let mut raw = [0u8; 32];
    rand::rng().fill_bytes(&mut raw);
    let verifier = URL_SAFE_NO_PAD.encode(raw);
    let digest = Sha256::digest(verifier.as_bytes());
    let challenge = URL_SAFE_NO_PAD.encode(digest);
    (verifier, challenge)
}

fn open_browser(url: &str) -> Result<()> {
    #[cfg(target_os = "windows")]
    {
        std::process::Command::new("rundll32")
            .args(["url.dll,FileProtocolHandler", url])
            .spawn()?;
    }
    #[cfg(target_os = "macos")]
    {
        std::process::Command::new("open").arg(url).spawn()?;
    }
    #[cfg(all(unix, not(target_os = "macos")))]
    {
        std::process::Command::new("xdg-open").arg(url).spawn()?;
    }
    Ok(())
}

fn url_encode(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    for b in input.bytes() {
        if b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b'~') {
            out.push(b as char);
        } else {
            out.push_str(&format!("%{b:02X}"));
        }
    }
    out
}

fn url_decode(s: &str) -> String {
    let mut out = Vec::with_capacity(s.len());
    let bytes = s.replace('+', " ").into_bytes();
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%' && i + 2 < bytes.len() {
            if let Ok(hx) = std::str::from_utf8(&bytes[i + 1..i + 3]) {
                if let Ok(v) = u8::from_str_radix(hx, 16) {
                    out.push(v);
                    i += 3;
                    continue;
                }
            }
        }
        out.push(bytes[i]);
        i += 1;
    }
    String::from_utf8_lossy(&out).to_string()
}

fn parse_query_params(query: &str) -> HashMap<String, String> {
    let mut map = HashMap::new();
    for pair in query.split('&') {
        if let Some((k, v)) = pair.split_once('=') {
            map.insert(url_decode(k), url_decode(v));
        }
    }
    map
}

#[derive(Debug, Deserialize)]
struct OAuthTokenResponse {
    access_token: String,
    #[serde(default)]
    refresh_token: Option<String>,
    #[serde(default)]
    expires_in: Option<u64>,
}

fn http_client() -> Result<Client> {
    Client::builder()
        .timeout(Duration::from_secs(60))
        .build()
        .map_err(|e| YeCryptError::PqcError(format!("HTTP client error: {e}")))
}

pub fn connect_provider_oauth(store: &CloudSyncStore, provider: CloudProvider) -> Result<()> {
    let rec = store.get_record(provider)?;
    if rec.client_id.trim().is_empty() {
        return Err(YeCryptError::InvalidKey(format!(
            "Enter your {} OAuth Client ID first.",
            provider.label()
        )));
    }

    let listener = TcpListener::bind("127.0.0.1:0")?;
    listener.set_nonblocking(true)?;
    let port = listener.local_addr()?.port();
    let redirect_uri = format!("http://127.0.0.1:{port}/oauth/callback");

    let (verifier, challenge) = generate_pkce_pair();
    let mut state_bytes = [0u8; 16];
    rand::rng().fill_bytes(&mut state_bytes);
    let state = URL_SAFE_NO_PAD.encode(state_bytes);

    let auth_url = match provider {
        CloudProvider::GoogleDrive => format!(
            "https://accounts.google.com/o/oauth2/v2/auth?client_id={}&redirect_uri={}&response_type=code&scope={}&code_challenge={}&code_challenge_method=S256&state={}&access_type=offline&prompt=consent",
            url_encode(&rec.client_id),
            url_encode(&redirect_uri),
            url_encode("https://www.googleapis.com/auth/drive.appdata https://www.googleapis.com/auth/drive.file"),
            url_encode(&challenge),
            url_encode(&state),
        ),
        CloudProvider::Dropbox => format!(
            "https://www.dropbox.com/oauth2/authorize?client_id={}&redirect_uri={}&response_type=code&token_access_type=offline&code_challenge={}&code_challenge_method=S256&state={}",
            url_encode(&rec.client_id),
            url_encode(&redirect_uri),
            url_encode(&challenge),
            url_encode(&state),
        ),
    };

    open_browser(&auth_url)?;

    let deadline = std::time::Instant::now() + Duration::from_secs(120);
    let code = loop {
        if std::time::Instant::now() > deadline {
            return Err(YeCryptError::InvalidKey(
                "OAuth login timed out after 120 seconds.".into(),
            ));
        }
        match listener.accept() {
            Ok((mut stream, _)) => {
                stream.set_nonblocking(false)?;
                let mut reader = BufReader::new(stream.try_clone()?);
                let mut line = String::new();
                reader.read_line(&mut line)?;
                let path = line.split_whitespace().nth(1).unwrap_or("/");
                let query = path.split_once('?').map(|(_, q)| q).unwrap_or("");
                let params = parse_query_params(query);

                if let Some(err) = params.get("error") {
                    let html = format!(
                        "<html><body style='font-family:sans-serif;background:#09090d;color:#fda4af;padding:40px'><h2>Authorization Failed</h2><p>{err}</p></body></html>"
                    );
                    let resp = format!(
                        "HTTP/1.1 400 Bad Request\r\nContent-Type: text/html\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{html}",
                        html.len()
                    );
                    let _ = stream.write_all(resp.as_bytes());
                    return Err(YeCryptError::InvalidKey(format!("OAuth error: {err}")));
                }

                if params.get("state").map(|s| s.as_str()) != Some(state.as_str()) {
                    continue;
                }
                if let Some(c) = params.get("code") {
                    let html = "<html><body style='font-family:sans-serif;background:#09090d;color:#67e8f9;padding:40px'><h2>Connected to YeCrypt</h2><p>Zero-knowledge cloud sync authorized. You can close this browser tab.</p></body></html>";
                    let resp = format!(
                        "HTTP/1.1 200 OK\r\nContent-Type: text/html\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{html}",
                        html.len()
                    );
                    let _ = stream.write_all(resp.as_bytes());
                    break c.clone();
                }
            }
            Err(ref e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                std::thread::sleep(Duration::from_millis(100));
            }
            Err(e) => return Err(YeCryptError::Io(e)),
        }
    };

    let token_url = match provider {
        CloudProvider::GoogleDrive => "https://oauth2.googleapis.com/token",
        CloudProvider::Dropbox => "https://api.dropboxapi.com/oauth2/token",
    };

    let mut form: Vec<(&str, &str)> = vec![
        ("client_id", rec.client_id.as_str()),
        ("code", code.as_str()),
        ("code_verifier", verifier.as_str()),
        ("grant_type", "authorization_code"),
        ("redirect_uri", redirect_uri.as_str()),
    ];
    if let Some(sec) = rec.client_secret.as_deref() {
        form.push(("client_secret", sec));
    }

    let client = http_client()?;
    let resp = client
        .post(token_url)
        .form(&form)
        .send()
        .map_err(|e| YeCryptError::PqcError(format!("Token exchange failed: {e}")))?;

    if !resp.status().is_success() {
        let txt = resp.text().unwrap_or_default();
        return Err(YeCryptError::InvalidKey(format!(
            "OAuth token exchange rejected: {txt}"
        )));
    }
    let tok: OAuthTokenResponse = resp
        .json()
        .map_err(|e| YeCryptError::InvalidFormat(format!("Invalid OAuth JSON: {e}")))?;

    let account_label = fetch_account_label(&client, provider, &tok.access_token)
        .unwrap_or_else(|| format!("{} Connected", provider.label()));

    store.save_tokens(
        provider,
        tok.access_token,
        tok.refresh_token,
        tok.expires_in,
        Some(account_label),
    )
}

fn fetch_account_label(client: &Client, provider: CloudProvider, token: &str) -> Option<String> {
    match provider {
        CloudProvider::GoogleDrive => {
            let v: serde_json::Value = client
                .get("https://www.googleapis.com/drive/v3/about?fields=user(emailAddress,displayName)")
                .bearer_auth(token)
                .send()
                .ok()?
                .json()
                .ok()?;
            v["user"]["emailAddress"]
                .as_str()
                .or_else(|| v["user"]["displayName"].as_str())
                .map(|s| s.to_string())
        }
        CloudProvider::Dropbox => {
            let v: serde_json::Value = client
                .post("https://api.dropboxapi.com/2/users/get_current_account")
                .bearer_auth(token)
                .header("Content-Type", "application/json")
                .body("null")
                .send()
                .ok()?
                .json()
                .ok()?;
            v["email"]
                .as_str()
                .or_else(|| v["name"]["display_name"].as_str())
                .map(|s| s.to_string())
        }
    }
}

fn ensure_access_token(store: &CloudSyncStore, provider: CloudProvider) -> Result<String> {
    let rec = store.get_record(provider)?;
    let token = rec.access_token.clone().ok_or_else(|| {
        YeCryptError::InvalidKey(format!("{} is not connected.", provider.label()))
    })?;

    let expired = rec
        .expires_at_unix
        .map(|exp| now_unix() >= exp)
        .unwrap_or(false);
    if !expired {
        return Ok(token);
    }

    let rt = rec.refresh_token.ok_or_else(|| {
        YeCryptError::InvalidKey(format!(
            "{} session expired. Please reconnect.",
            provider.label()
        ))
    })?;

    let token_url = match provider {
        CloudProvider::GoogleDrive => "https://oauth2.googleapis.com/token",
        CloudProvider::Dropbox => "https://api.dropboxapi.com/oauth2/token",
    };
    let mut form: Vec<(&str, &str)> = vec![
        ("client_id", rec.client_id.as_str()),
        ("refresh_token", rt.as_str()),
        ("grant_type", "refresh_token"),
    ];
    if let Some(sec) = rec.client_secret.as_deref() {
        form.push(("client_secret", sec));
    }

    let client = http_client()?;
    let resp = client
        .post(token_url)
        .form(&form)
        .send()
        .map_err(|e| YeCryptError::PqcError(format!("Token refresh failed: {e}")))?;
    if !resp.status().is_success() {
        let txt = resp.text().unwrap_or_default();
        return Err(YeCryptError::InvalidKey(format!(
            "Token refresh failed (please reconnect): {txt}"
        )));
    }
    let tok: OAuthTokenResponse = resp
        .json()
        .map_err(|e| YeCryptError::InvalidFormat(format!("Invalid refresh JSON: {e}")))?;
    store.save_tokens(
        provider,
        tok.access_token.clone(),
        tok.refresh_token,
        tok.expires_in,
        None,
    )?;
    Ok(tok.access_token)
}

fn ensure_drive_yecrypt_folder(client: &Client, token: &str) -> Result<String> {
    let resp = client
        .get("https://www.googleapis.com/drive/v3/files")
        .bearer_auth(token)
        .query(&[
            ("spaces", "drive"),
            (
                "q",
                "name='YeCrypt' and mimeType='application/vnd.google-apps.folder' and trashed=false",
            ),
            ("fields", "files(id,name)"),
            ("pageSize", "1"),
        ])
        .send()
        .map_err(|e| YeCryptError::PqcError(format!("Drive folder lookup failed: {e}")))?;
    if !resp.status().is_success() {
        let txt = resp.text().unwrap_or_default();
        return Err(YeCryptError::PqcError(format!("Drive folder error: {txt}")));
    }
    let v: serde_json::Value = resp
        .json()
        .map_err(|e| YeCryptError::InvalidFormat(e.to_string()))?;
    if let Some(id) = v["files"]
        .as_array()
        .and_then(|arr| arr.first())
        .and_then(|f| f["id"].as_str())
    {
        return Ok(id.to_string());
    }

    let create_resp = client
        .post("https://www.googleapis.com/drive/v3/files?fields=id")
        .bearer_auth(token)
        .json(&serde_json::json!({
            "name": "YeCrypt",
            "mimeType": "application/vnd.google-apps.folder"
        }))
        .send()
        .map_err(|e| YeCryptError::PqcError(format!("Drive folder create failed: {e}")))?;
    if !create_resp.status().is_success() {
        let txt = create_resp.text().unwrap_or_default();
        return Err(YeCryptError::PqcError(format!("Drive folder create error: {txt}")));
    }
    let created: serde_json::Value = create_resp
        .json()
        .map_err(|e| YeCryptError::InvalidFormat(e.to_string()))?;
    created["id"]
        .as_str()
        .map(|s| s.to_string())
        .ok_or_else(|| YeCryptError::PqcError("Drive did not return folder ID".into()))
}

fn is_yecrypt_file(name: &str) -> bool {
    let lower = name.to_ascii_lowercase();
    lower.ends_with(".yec")
        || lower.ends_with(".yec-backup")
        || lower.ends_with(".yec-manifest")
        || lower.ends_with(".yecrypt-key")
        || lower.ends_with(".yecsig")
        || lower.ends_with(".yesig")
        || lower.contains(".yec.part")
        || lower.ends_with(".part001")
}

pub fn list_remote_files(store: &CloudSyncStore, provider: CloudProvider) -> Result<Vec<CloudFileItem>> {
    let token = ensure_access_token(store, provider)?;
    let client = http_client()?;

    match provider {
        CloudProvider::GoogleDrive => {
            let folder_id = ensure_drive_yecrypt_folder(&client, &token)?;
            let query = format!("'{folder_id}' in parents and trashed=false");
            let resp = client
                .get("https://www.googleapis.com/drive/v3/files")
                .bearer_auth(&token)
                .query(&[
                    ("spaces", "drive"),
                    ("q", query.as_str()),
                    ("fields", "files(id,name,size,modifiedTime,webViewLink)"),
                    ("orderBy", "modifiedTime desc"),
                    ("pageSize", "100"),
                ])
                .send()
                .map_err(|e| YeCryptError::PqcError(format!("Drive list failed: {e}")))?;
            if !resp.status().is_success() {
                let txt = resp.text().unwrap_or_default();
                return Err(YeCryptError::PqcError(format!("Drive API error: {txt}")));
            }
            let v: serde_json::Value = resp
                .json()
                .map_err(|e| YeCryptError::InvalidFormat(e.to_string()))?;
            let files = v["files"].as_array().cloned().unwrap_or_default();
            Ok(files
                .into_iter()
                .filter(|f| {
                    f["name"]
                        .as_str()
                        .map(is_yecrypt_file)
                        .unwrap_or(false)
                })
                .map(|f| {
                    let web_url = f["webViewLink"]
                        .as_str()
                        .map(|s| s.to_string())
                        .or_else(|| Some("https://drive.google.com/drive/my-drive".to_string()));
                    CloudFileItem {
                        id: f["id"].as_str().unwrap_or("").to_string(),
                        name: f["name"].as_str().unwrap_or("").to_string(),
                        size: f["size"]
                            .as_str()
                            .and_then(|s| s.parse().ok())
                            .unwrap_or(0),
                        modified_at: f["modifiedTime"].as_str().unwrap_or("").to_string(),
                        provider,
                        web_url,
                    }
                })
                .collect())
        }
        CloudProvider::Dropbox => {
            let resp = client
                .post("https://api.dropboxapi.com/2/files/list_folder")
                .bearer_auth(&token)
                .json(&serde_json::json!({ "path": "" }))
                .send()
                .map_err(|e| YeCryptError::PqcError(format!("Dropbox list failed: {e}")))?;
            if !resp.status().is_success() {
                let txt = resp.text().unwrap_or_default();
                return Err(YeCryptError::PqcError(format!("Dropbox API error: {txt}")));
            }
            let v: serde_json::Value = resp
                .json()
                .map_err(|e| YeCryptError::InvalidFormat(e.to_string()))?;
            let entries = v["entries"].as_array().cloned().unwrap_or_default();
            Ok(entries
                .into_iter()
                .filter(|e| {
                    e[".tag"].as_str() == Some("file")
                        && e["name"].as_str().map(is_yecrypt_file).unwrap_or(false)
                })
                .map(|e| {
                    let name = e["name"].as_str().unwrap_or("").to_string();
                    let web_url = Some(format!(
                        "https://www.dropbox.com/home?preview={}",
                        url_encode(&name)
                    ));
                    CloudFileItem {
                        id: e["path_lower"].as_str().unwrap_or("").to_string(),
                        name,
                        size: e["size"].as_u64().unwrap_or(0),
                        modified_at: e["server_modified"].as_str().unwrap_or("").to_string(),
                        provider,
                        web_url,
                    }
                })
                .collect())
        }
    }
}

pub fn upload_bytes_to_cloud(
    store: &CloudSyncStore,
    provider: CloudProvider,
    remote_name: &str,
    data: Vec<u8>,
) -> Result<CloudFileItem> {
    let token = ensure_access_token(store, provider)?;
    let client = http_client()?;

    match provider {
        CloudProvider::GoogleDrive => {
            let folder_id = ensure_drive_yecrypt_folder(&client, &token)?;
            // Check if file with same name already exists in YeCrypt folder to update in place
            let existing = list_remote_files(store, provider)?
                .into_iter()
                .find(|f| f.name == remote_name);

            let boundary = format!("yecrypt_boundary_{}", now_unix());
            let metadata = if existing.is_some() {
                serde_json::json!({ "name": remote_name }).to_string()
            } else {
                serde_json::json!({
                    "name": remote_name,
                    "parents": [folder_id]
                })
                .to_string()
            };

            let mut body = Vec::new();
            body.extend_from_slice(format!("--{boundary}\r\nContent-Type: application/json; charset=UTF-8\r\n\r\n{metadata}\r\n").as_bytes());
            body.extend_from_slice(format!("--{boundary}\r\nContent-Type: application/octet-stream\r\n\r\n").as_bytes());
            body.extend_from_slice(&data);
            body.extend_from_slice(format!("\r\n--{boundary}--").as_bytes());

            let req = if let Some(ex) = existing {
                client.patch(format!(
                    "https://www.googleapis.com/upload/drive/v3/files/{}?uploadType=multipart&fields=id,name,size,modifiedTime,webViewLink",
                    ex.id
                ))
            } else {
                client.post("https://www.googleapis.com/upload/drive/v3/files?uploadType=multipart&fields=id,name,size,modifiedTime,webViewLink")
            };

            let resp = req
                .bearer_auth(&token)
                .header(
                    "Content-Type",
                    format!("multipart/related; boundary={boundary}"),
                )
                .body(crate::jobs::tracked_body(body))
                .send()
                .map_err(|e| YeCryptError::PqcError(format!("Drive upload failed: {e}")))?;

            if !resp.status().is_success() {
                let txt = resp.text().unwrap_or_default();
                return Err(YeCryptError::PqcError(format!("Drive upload error: {txt}")));
            }
            let f: serde_json::Value = resp
                .json()
                .map_err(|e| YeCryptError::InvalidFormat(e.to_string()))?;
            store.mark_synced(provider)?;
            Ok(CloudFileItem {
                id: f["id"].as_str().unwrap_or("").to_string(),
                name: f["name"].as_str().unwrap_or(remote_name).to_string(),
                size: data.len() as u64,
                modified_at: f["modifiedTime"].as_str().unwrap_or("").to_string(),
                provider,
                web_url: f["webViewLink"]
                    .as_str()
                    .map(|s| s.to_string())
                    .or_else(|| Some("https://drive.google.com/drive/my-drive".to_string())),
            })
        }
        CloudProvider::Dropbox => {
            let dbx_path = if remote_name.starts_with('/') {
                remote_name.to_string()
            } else {
                format!("/{remote_name}")
            };
            let arg = serde_json::json!({
                "path": dbx_path,
                "mode": "overwrite",
                "autorename": false,
                "mute": true
            })
            .to_string();

            let resp = client
                .post("https://content.dropboxapi.com/2/files/upload")
                .bearer_auth(&token)
                .header("Dropbox-API-Arg", arg)
                .header("Content-Type", "application/octet-stream")
                .body(crate::jobs::tracked_body(data.clone()))
                .send()
                .map_err(|e| YeCryptError::PqcError(format!("Dropbox upload failed: {e}")))?;

            if !resp.status().is_success() {
                let txt = resp.text().unwrap_or_default();
                return Err(YeCryptError::PqcError(format!("Dropbox upload error: {txt}")));
            }
            let f: serde_json::Value = resp
                .json()
                .map_err(|e| YeCryptError::InvalidFormat(e.to_string()))?;
            store.mark_synced(provider)?;
            let uploaded_name = f["name"].as_str().unwrap_or(remote_name).to_string();
            Ok(CloudFileItem {
                id: f["path_lower"].as_str().unwrap_or(&dbx_path).to_string(),
                name: uploaded_name.clone(),
                size: data.len() as u64,
                modified_at: f["server_modified"].as_str().unwrap_or("").to_string(),
                provider,
                web_url: Some(format!(
                    "https://www.dropbox.com/home?preview={}",
                    url_encode(&uploaded_name)
                )),
            })
        }
    }
}

pub fn download_bytes_from_cloud(
    store: &CloudSyncStore,
    provider: CloudProvider,
    remote_id: &str,
) -> Result<Vec<u8>> {
    let token = ensure_access_token(store, provider)?;
    let client = http_client()?;

    match provider {
        CloudProvider::GoogleDrive => {
            let resp = client
                .get(format!(
                    "https://www.googleapis.com/drive/v3/files/{remote_id}?alt=media"
                ))
                .bearer_auth(&token)
                .send()
                .map_err(|e| YeCryptError::PqcError(format!("Drive download failed: {e}")))?;
            if !resp.status().is_success() {
                let txt = resp.text().unwrap_or_default();
                return Err(YeCryptError::PqcError(format!("Drive download error: {txt}")));
            }
            resp.bytes()
                .map(|b| b.to_vec())
                .map_err(|e| YeCryptError::PqcError(e.to_string()))
        }
        CloudProvider::Dropbox => {
            let arg = serde_json::json!({ "path": remote_id }).to_string();
            let resp = client
                .post("https://content.dropboxapi.com/2/files/download")
                .bearer_auth(&token)
                .header("Dropbox-API-Arg", arg)
                .send()
                .map_err(|e| YeCryptError::PqcError(format!("Dropbox download failed: {e}")))?;
            if !resp.status().is_success() {
                let txt = resp.text().unwrap_or_default();
                return Err(YeCryptError::PqcError(format!("Dropbox download error: {txt}")));
            }
            resp.bytes()
                .map(|b| b.to_vec())
                .map_err(|e| YeCryptError::PqcError(e.to_string()))
        }
    }
}

pub fn delete_remote_file(
    store: &CloudSyncStore,
    provider: CloudProvider,
    remote_id: &str,
) -> Result<()> {
    let token = ensure_access_token(store, provider)?;
    let client = http_client()?;

    match provider {
        CloudProvider::GoogleDrive => {
            let resp = client
                .delete(format!(
                    "https://www.googleapis.com/drive/v3/files/{remote_id}"
                ))
                .bearer_auth(&token)
                .send()
                .map_err(|e| YeCryptError::PqcError(format!("Drive delete failed: {e}")))?;
            if !resp.status().is_success() {
                let txt = resp.text().unwrap_or_default();
                return Err(YeCryptError::PqcError(format!("Drive delete error: {txt}")));
            }
            Ok(())
        }
        CloudProvider::Dropbox => {
            let resp = client
                .post("https://api.dropboxapi.com/2/files/delete_v2")
                .bearer_auth(&token)
                .json(&serde_json::json!({ "path": remote_id }))
                .send()
                .map_err(|e| YeCryptError::PqcError(format!("Dropbox delete failed: {e}")))?;
            if !resp.status().is_success() {
                let txt = resp.text().unwrap_or_default();
                return Err(YeCryptError::PqcError(format!("Dropbox delete error: {txt}")));
            }
            Ok(())
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn pkce_and_encrypted_store_roundtrip() {
        let (v, c) = generate_pkce_pair();
        assert!(v.len() >= 40);
        assert!(c.len() >= 40);
        assert_ne!(v, c);

        let dir = std::env::temp_dir().join(format!("yecrypt_cloud_{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();

        let store = CloudSyncStore::load(dir.clone()).unwrap();
        store
            .set_client_config(CloudProvider::GoogleDrive, "test-client-id.apps.googleusercontent.com", None)
            .unwrap();
        store
            .save_tokens(
                CloudProvider::GoogleDrive,
                "access_123".into(),
                Some("refresh_456".into()),
                Some(3600),
                Some("user@example.com".into()),
            )
            .unwrap();

        // Ensure raw file on disk does NOT contain plaintext tokens
        let raw = fs::read_to_string(dir.join("cloud_sync.json")).unwrap();
        assert!(!raw.contains("access_123"));
        assert!(!raw.contains("refresh_456"));

        let reloaded = CloudSyncStore::load(dir.clone()).unwrap();
        let statuses = reloaded.statuses().unwrap();
        let gdrive = statuses
            .into_iter()
            .find(|s| s.provider == CloudProvider::GoogleDrive)
            .unwrap();
        assert!(gdrive.configured);
        assert!(gdrive.connected);
        assert_eq!(gdrive.account_label.as_deref(), Some("user@example.com"));

        let _ = fs::remove_dir_all(&dir);
    }
}
