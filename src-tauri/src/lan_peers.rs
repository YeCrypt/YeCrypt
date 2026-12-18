//! Trusted computers: pair once, then sync with one click and no code.
//!
//! After a manual Direct Sync both computers know the same one-time secret. If the user chooses to
//! trust each other, each derives a lasting secret from it and stores it. From then on:
//!
//! * While "Let trusted computers sync with this one" is on, this app listens on a TCP port and
//!   announces itself on the local network with a small UDP beacon. The beacon carries a keyed tag,
//!   so only a computer that holds the shared secret can recognise it.
//! * A trusted computer that has heard the beacon can fetch an encrypted copy of this vault. It
//!   proves it knows the lasting secret first; the copy is encrypted with a key derived from that
//!   secret and a fresh nonce.
//! * The copy still goes through the usual preview, so nothing changes until the user applies it.
//!
//! Nothing is applied automatically. The service only answers while the vault is loaded and the
//! screen is not locked, and it backs off after repeated wrong proofs.

use std::collections::HashMap;
use std::io::{Read, Write};
use std::net::{IpAddr, Ipv4Addr, SocketAddr, TcpListener, TcpStream, UdpSocket};
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use rand::rngs::SysRng;
use rand_core::{Rng as _, UnwrapErr};
use serde::{Deserialize, Serialize};
use sha3::{Digest, Sha3_256};
use tauri::{AppHandle, Manager, State};

use crate::error::{Result, YeCryptError};
use crate::lan_sync::{is_private, proof, same_bytes, INCOMING_DIR, IO_TIMEOUT, LanFetchResult, MAX_BYTES};

const FILE: &str = "lan_peers.json";
const MAGIC2: &[u8; 8] = b"YECLAN2\n";
const BEACON_PORT: u16 = 47474;
const BEACON_EVERY: Duration = Duration::from_secs(20);
const ONLINE_FOR: Duration = Duration::from_secs(75);
const MAX_PEERS: usize = 10;
const BACKOFF_AFTER: u32 = 10;
const BACKOFF_FOR: Duration = Duration::from_secs(600);

fn h(parts: &[&[u8]]) -> [u8; 32] {
    let mut x = Sha3_256::new();
    for p in parts {
        x.update((p.len() as u32).to_be_bytes());
        x.update(p);
    }
    x.finalize().into()
}

/// The lasting secret both computers derive from the one-time pairing secret.
pub fn derive_peer_secret(one_time: &str) -> String {
    hex::encode(h(&[b"yec-peer-secret-v1", one_time.as_bytes()]))
}

fn peer_id(secret: &str) -> String {
    hex::encode(&h(&[b"yec-peer-id-v1", secret.as_bytes()])[..8])
}

/// The passphrase of the copy served for one request.
pub fn request_passphrase(secret: &str, nonce: &[u8; 16]) -> String {
    hex::encode(&h(&[b"yec-peer-pass-v1", secret.as_bytes(), nonce])[..20])
}

fn beacon_tag(secret: &str, port: u16, instance: &str, window: u64) -> String {
    hex::encode(&h(&[b"yec-beacon-v1", secret.as_bytes(), &port.to_be_bytes(), instance.as_bytes(), &window.to_be_bytes()])[..16])
}

fn window_now() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs() / 300)
        .unwrap_or(0)
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
struct Peer {
    id: String,
    name: String,
    secret_hex: String,
    added_at: String,
    #[serde(default)]
    last_sync: Option<String>,
}

#[derive(Default, Serialize, Deserialize)]
struct Config {
    #[serde(default)]
    listen: bool,
    #[serde(default)]
    peers: Vec<Peer>,
}

#[derive(Clone)]
pub struct PeerStore {
    file: PathBuf,
    cfg: Arc<Mutex<Config>>,
}

impl PeerStore {
    pub fn load(dir: PathBuf) -> Result<Self> {
        std::fs::create_dir_all(&dir)?;
        let file = dir.join(FILE);
        let cfg = if file.exists() {
            serde_json::from_str(&crate::at_rest::read_to_string(&file)?).unwrap_or_default()
        } else {
            Config::default()
        };
        Ok(Self { file, cfg: Arc::new(Mutex::new(cfg)) })
    }

    fn lock(&self) -> Result<std::sync::MutexGuard<'_, Config>> {
        self.cfg.lock().map_err(|_| YeCryptError::InvalidPath("Peer list lock poisoned".into()))
    }

    fn persist(&self, c: &Config) -> Result<()> {
        let json = serde_json::to_string(c).map_err(|e| YeCryptError::Serialization(e.to_string()))?;
        Ok(crate::at_rest::write(&self.file, json)?)
    }

    fn add(&self, name: &str, one_time_secret: &str) -> Result<()> {
        let name: String = name.trim().chars().take(60).collect();
        if name.is_empty() {
            return Err(YeCryptError::InvalidPath("Give this computer a name.".into()));
        }
        let secret = derive_peer_secret(one_time_secret);
        let id = peer_id(&secret);
        let mut g = self.lock()?;
        if g.peers.iter().any(|p| p.id == id) {
            return Err(YeCryptError::InvalidPath("This computer is already trusted.".into()));
        }
        if g.peers.len() >= MAX_PEERS {
            return Err(YeCryptError::InvalidPath("Too many trusted computers. Forget one first.".into()));
        }
        g.peers.push(Peer { id, name, secret_hex: secret, added_at: chrono::Utc::now().to_rfc3339(), last_sync: None });
        self.persist(&g)
    }

    fn forget(&self, id: &str) -> Result<()> {
        let mut g = self.lock()?;
        g.peers.retain(|p| p.id != id);
        if g.peers.is_empty() {
            g.listen = false;
        }
        self.persist(&g)
    }

    fn mark_synced(&self, id: &str) {
        if let Ok(mut g) = self.lock() {
            if let Some(p) = g.peers.iter_mut().find(|p| p.id == id) {
                p.last_sync = Some(chrono::Utc::now().to_rfc3339());
            }
            let _ = self.persist(&g);
        }
    }

    fn secrets(&self) -> Vec<(String, String)> {
        self.lock().map(|g| g.peers.iter().map(|p| (p.id.clone(), p.secret_hex.clone())).collect()).unwrap_or_default()
    }

    fn secret_of(&self, id: &str) -> Option<String> {
        self.lock().ok()?.peers.iter().find(|p| p.id == id).map(|p| p.secret_hex.clone())
    }
}

// ───────────────────────────── service ─────────────────────────────

struct Seen {
    addr: SocketAddr,
    at: Instant,
}

struct Service {
    stop: AtomicBool,
    port: u16,
    seen: Mutex<HashMap<String, Seen>>,
}

static SERVICE: Mutex<Option<Arc<Service>>> = Mutex::new(None);

fn running() -> Option<Arc<Service>> {
    SERVICE.lock().ok().and_then(|g| g.clone())
}

fn stop_service() {
    if let Ok(mut g) = SERVICE.lock() {
        if let Some(s) = g.take() {
            s.stop.store(true, Ordering::SeqCst);
        }
    }
}

fn start_service(app: AppHandle, store: PeerStore) -> Result<()> {
    stop_service();
    let listener = TcpListener::bind(SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), 0))?;
    listener.set_nonblocking(true)?;
    let port = listener.local_addr()?.port();
    let svc = Arc::new(Service { stop: AtomicBool::new(false), port, seen: Mutex::new(HashMap::new()) });
    *SERVICE.lock().map_err(|_| YeCryptError::InvalidPath("Service state poisoned".into()))? = Some(svc.clone());
    std::thread::spawn(move || service_loop(app, store, svc, listener));
    Ok(())
}

/// Starts the service at launch when it was left on.
pub fn resume(app: &AppHandle, store: &PeerStore) {
    let on = store.lock().map(|g| g.listen && !g.peers.is_empty()).unwrap_or(false);
    if on {
        let _ = start_service(app.clone(), store.clone());
    }
}

fn ready_and_unlocked(app: &AppHandle) -> bool {
    app.try_state::<crate::vault::KeyVault>().is_some()
        && app.try_state::<crate::at_rest::AtRestState>().is_none_or(|s| s.locked_for().is_none())
}

fn service_loop(app: AppHandle, store: PeerStore, svc: Arc<Service>, listener: TcpListener) {
    let mut instance = [0u8; 4];
    UnwrapErr(SysRng).fill_bytes(&mut instance);
    let instance = hex::encode(instance);
    let udp_rx = UdpSocket::bind(SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), BEACON_PORT)).ok();
    if let Some(s) = &udp_rx {
        let _ = s.set_nonblocking(true);
    }
    let udp_tx = UdpSocket::bind("0.0.0.0:0").ok();
    if let Some(s) = &udp_tx {
        let _ = s.set_broadcast(true);
    }
    let mut next_beacon = Instant::now();
    let mut failures = 0u32;
    let mut backoff_until: Option<Instant> = None;
    let mut buf = [0u8; 256];

    while !svc.stop.load(Ordering::SeqCst) {
        // Announce ourselves to every trusted computer.
        if Instant::now() >= next_beacon {
            next_beacon = Instant::now() + BEACON_EVERY;
            if let Some(tx) = &udp_tx {
                for (_, secret) in store.secrets() {
                    let tag = beacon_tag(&secret, svc.port, &instance, window_now());
                    let msg = format!("YECB1|{}|{}|{}", svc.port, instance, tag);
                    let _ = tx.send_to(msg.as_bytes(), SocketAddr::new(IpAddr::V4(Ipv4Addr::BROADCAST), BEACON_PORT));
                }
            }
        }
        // Listen for theirs.
        if let Some(rx) = &udp_rx {
            while let Ok((n, from)) = rx.recv_from(&mut buf) {
                let Ok(text) = std::str::from_utf8(&buf[..n]) else { continue };
                let parts: Vec<&str> = text.split('|').collect();
                if parts.len() != 4 || parts[0] != "YECB1" || parts[2] == instance || !is_private(from.ip()) {
                    continue;
                }
                let Ok(port) = parts[1].parse::<u16>() else { continue };
                let w = window_now();
                for (id, secret) in store.secrets() {
                    if [w, w.saturating_sub(1)].iter().any(|w| beacon_tag(&secret, port, parts[2], *w) == parts[3]) {
                        if let Ok(mut m) = svc.seen.lock() {
                            m.insert(id, Seen { addr: SocketAddr::new(from.ip(), port), at: Instant::now() });
                        }
                    }
                }
            }
        }
        // Answer a computer that wants our copy.
        match listener.accept() {
            Ok((mut stream, from)) => {
                let _ = stream.set_nonblocking(false);
                let blocked = backoff_until.is_some_and(|t| Instant::now() < t);
                if blocked || !is_private(from.ip()) || !ready_and_unlocked(&app) {
                    continue;
                }
                match serve_peer(&app, &store, &mut stream) {
                    Ok(Some(id)) => {
                        failures = 0;
                        store.mark_synced(&id);
                    }
                    Ok(None) => {
                        failures += 1;
                        if failures >= BACKOFF_AFTER {
                            failures = 0;
                            backoff_until = Some(Instant::now() + BACKOFF_FOR);
                        }
                    }
                    Err(_) => {}
                }
            }
            Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {}
            Err(_) => {}
        }
        std::thread::sleep(Duration::from_millis(150));
    }
}

/// Returns the peer's id when it proved itself and got a copy, `None` for a wrong proof.
fn serve_peer(app: &AppHandle, store: &PeerStore, stream: &mut TcpStream) -> std::io::Result<Option<String>> {
    stream.set_read_timeout(Some(IO_TIMEOUT))?;
    stream.set_write_timeout(Some(IO_TIMEOUT))?;
    let mut nonce = [0u8; 16];
    UnwrapErr(SysRng).fill_bytes(&mut nonce);
    stream.write_all(MAGIC2)?;
    stream.write_all(&nonce)?;
    let mut got = [0u8; 32];
    stream.read_exact(&mut got)?;
    let matched = store
        .secrets()
        .into_iter()
        .find(|(_, secret)| same_bytes(&got, &proof(&nonce, secret)));
    let Some((id, secret)) = matched else {
        stream.write_all(&[0])?;
        return Ok(None);
    };
    let pass = request_passphrase(&secret, &nonce);
    let bytes = match export_bytes(app, &pass) {
        Ok(b) => b,
        Err(_) => {
            stream.write_all(&[2])?;
            return Ok(Some(id));
        }
    };
    stream.write_all(&[1])?;
    stream.write_all(&(bytes.len() as u64).to_be_bytes())?;
    stream.write_all(&bytes)?;
    stream.flush()?;
    Ok(Some(id))
}

fn export_bytes(app: &AppHandle, passphrase: &str) -> Result<Vec<u8>> {
    let paths = app.try_state::<crate::ActiveVaultPaths>().ok_or_else(|| YeCryptError::InvalidPath("Not ready".into()))?;
    let dir = paths.active_dir.join(INCOMING_DIR);
    std::fs::create_dir_all(&dir)?;
    let mut rnd = [0u8; 6];
    UnwrapErr(SysRng).fill_bytes(&mut rnd);
    let file = dir.join(format!("peer-out-{}.yec-backup", hex::encode(rnd)));
    let path = file.display().to_string();
    let not_ready = || YeCryptError::InvalidPath("Not ready".into());
    let keys = app.try_state::<crate::vault::KeyVault>().ok_or_else(not_ready)?;
    let signing = app.try_state::<crate::crypto::signatures::SigningVault>().ok_or_else(not_ready)?;
    let notes = app.try_state::<crate::notes::NotesVault>().ok_or_else(not_ready)?;
    let auth = app.try_state::<crate::authenticator::AuthenticatorVault>().ok_or_else(not_ready)?;
    let passwords = app.try_state::<crate::passwords::PasswordVault>().ok_or_else(not_ready)?;
    let envs = app.try_state::<crate::env_vault::EnvVault>().ok_or_else(not_ready)?;
    let files = app.try_state::<crate::file_vault::FileVault>().ok_or_else(not_ready)?;
    let out = crate::backup::export_full_backup(&keys, &signing, &notes, &auth, &passwords, &envs, &files, &path, passphrase)
    .and_then(|_| Ok(std::fs::read(&file)?));
    let _ = std::fs::remove_file(&file);
    out
}

// ───────────────────────────── client ─────────────────────────────

fn fetch_from_peer(addr: SocketAddr, secret: &str) -> Result<(Vec<u8>, String)> {
    let unreachable = |e: std::io::Error| {
        YeCryptError::InvalidPath(format!("Could not reach that computer ({e}). Is YeCrypt open there, with trusted sync on?"))
    };
    let mut s = TcpStream::connect_timeout(&addr, Duration::from_secs(8)).map_err(unreachable)?;
    s.set_read_timeout(Some(Duration::from_secs(60))).map_err(unreachable)?;
    s.set_write_timeout(Some(IO_TIMEOUT)).map_err(unreachable)?;
    let mut magic = [0u8; 8];
    s.read_exact(&mut magic).map_err(unreachable)?;
    if &magic != MAGIC2 {
        return Err(YeCryptError::InvalidFormat("The other end is not a YeCrypt peer.".into()));
    }
    let mut nonce = [0u8; 16];
    s.read_exact(&mut nonce).map_err(unreachable)?;
    s.write_all(&proof(&nonce, secret)).map_err(unreachable)?;
    let mut ok = [0u8; 1];
    s.read_exact(&mut ok).map_err(unreachable)?;
    match ok[0] {
        1 => {}
        2 => return Err(YeCryptError::InvalidPath("The other computer could not prepare its vault copy. Is it locked?".into())),
        _ => return Err(YeCryptError::InvalidKey("That computer no longer trusts this one. Pair again with a code.".into())),
    }
    let mut len = [0u8; 8];
    s.read_exact(&mut len).map_err(unreachable)?;
    let len = u64::from_be_bytes(len);
    if len > MAX_BYTES {
        return Err(YeCryptError::InvalidFormat("The vault copy is unreasonably large.".into()));
    }
    let mut data = Vec::with_capacity(len as usize);
    s.take(len).read_to_end(&mut data).map_err(unreachable)?;
    if data.len() as u64 != len {
        return Err(YeCryptError::InvalidFormat("The transfer was cut short.".into()));
    }
    Ok((data, request_passphrase(secret, &nonce)))
}

// ───────────────────────────── commands ─────────────────────────────

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct PeerView {
    pub id: String,
    pub name: String,
    pub added_at: String,
    pub last_sync: Option<String>,
    pub online: bool,
    pub address: Option<String>,
}

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct TrustStatus {
    pub listening: bool,
    pub peers: Vec<PeerView>,
}

fn status_of(store: &PeerStore) -> Result<TrustStatus> {
    let svc = running();
    let g = store.lock()?;
    let peers = g
        .peers
        .iter()
        .map(|p| {
            let seen = svc.as_ref().and_then(|s| s.seen.lock().ok()).and_then(|m| {
                m.get(&p.id).filter(|x| x.at.elapsed() < ONLINE_FOR).map(|x| x.addr)
            });
            PeerView {
                id: p.id.clone(),
                name: p.name.clone(),
                added_at: p.added_at.clone(),
                last_sync: p.last_sync.clone(),
                online: seen.is_some(),
                address: seen.map(|a| a.ip().to_string()),
            }
        })
        .collect();
    Ok(TrustStatus { listening: svc.is_some(), peers })
}

#[tauri::command]
pub fn get_lan_trust_status(store: State<'_, PeerStore>) -> Result<TrustStatus> {
    status_of(&store)
}

/// Remembers the computer that just synced with the one-time secret of its pairing code.
#[tauri::command]
pub fn trust_lan_peer(store: State<'_, PeerStore>, name: String, pairing_secret: String) -> Result<TrustStatus> {
    if pairing_secret.len() < 16 {
        return Err(YeCryptError::InvalidKey("Missing pairing secret.".into()));
    }
    store.add(&name, &pairing_secret)?;
    status_of(&store)
}

/// Same, on the computer that showed the code.
#[tauri::command]
pub fn trust_lan_host_peer(store: State<'_, PeerStore>, name: String) -> Result<TrustStatus> {
    let secret = crate::lan_sync::finished_host_secret()
        .ok_or_else(|| YeCryptError::InvalidPath("No completed pairing to trust. Do a Direct Sync first.".into()))?;
    store.add(&name, &secret)?;
    status_of(&store)
}

#[tauri::command]
pub fn forget_lan_peer(store: State<'_, PeerStore>, id: String) -> Result<TrustStatus> {
    store.forget(&id)?;
    if store.lock()?.peers.is_empty() {
        stop_service();
    }
    status_of(&store)
}

#[tauri::command]
pub fn set_lan_trust_listening(app: AppHandle, store: State<'_, PeerStore>, enabled: bool) -> Result<TrustStatus> {
    {
        let mut g = store.lock()?;
        if enabled && g.peers.is_empty() {
            return Err(YeCryptError::InvalidPath("Trust a computer first.".into()));
        }
        g.listen = enabled;
        store.persist(&g)?;
    }
    if enabled {
        start_service(app, store.inner().clone())?;
    } else {
        stop_service();
    }
    status_of(&store)
}

/// Fetches a trusted computer's vault copy. Nothing is merged yet.
#[tauri::command]
pub async fn sync_with_lan_peer(
    paths: State<'_, crate::ActiveVaultPaths>,
    history: State<'_, crate::history::OperationHistory>,
    store: State<'_, PeerStore>,
    id: String,
) -> Result<LanFetchResult> {
    let secret = store.secret_of(&id).ok_or_else(|| YeCryptError::InvalidPath("That computer is not trusted.".into()))?;
    // Listening is what lets us hear their beacons; a quick listen-only start is not offered here.
    let addr = running()
        .and_then(|s| s.seen.lock().ok().and_then(|m| m.get(&id).filter(|x| x.at.elapsed() < ONLINE_FOR).map(|x| x.addr)))
        .ok_or_else(|| YeCryptError::InvalidPath("That computer was not found on the network. Turn on trusted sync here and make sure YeCrypt is open there.".into()))?;
    let (data, passphrase) = tokio::task::spawn_blocking(move || fetch_from_peer(addr, &secret))
        .await
        .map_err(|e| YeCryptError::PqcError(e.to_string()))??;
    let dir = paths.active_dir.join(INCOMING_DIR);
    std::fs::create_dir_all(&dir)?;
    let file = dir.join(format!("incoming-{}.yec-backup", chrono::Utc::now().format("%Y%m%d-%H%M%S")));
    std::fs::write(&file, &data)?;
    store.mark_synced(&id);
    history.record("LAN Sync", "Trusted computer copy received", None, &format!("{} bytes from {}", data.len(), addr.ip()));
    Ok(LanFetchResult { path: file.display().to_string(), passphrase, bytes: data.len() })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn both_sides_derive_the_same_identity_and_it_differs_per_pairing() {
        let a = derive_peer_secret("0123456789abcdef0123456789abcdef01234567");
        assert_eq!(a, derive_peer_secret("0123456789abcdef0123456789abcdef01234567"));
        assert_ne!(a, derive_peer_secret("ffffffffffffffffffffffffffffffffffffffff"));
        assert_eq!(peer_id(&a).len(), 16);
        // The copy's passphrase changes with every request and never equals the secret.
        let p1 = request_passphrase(&a, &[1u8; 16]);
        assert_ne!(p1, request_passphrase(&a, &[2u8; 16]));
        assert_ne!(p1, a);
        assert!(p1.len() >= 8);
        // A beacon tag is bound to the secret, port, sender and time window.
        let t = beacon_tag(&a, 5000, "abcd", 7);
        assert_ne!(t, beacon_tag(&a, 5001, "abcd", 7));
        assert_ne!(t, beacon_tag(&a, 5000, "abce", 7));
        assert_ne!(t, beacon_tag(&a, 5000, "abcd", 8));
        assert_ne!(t, beacon_tag(&derive_peer_secret("x".repeat(20).as_str()), 5000, "abcd", 7));
    }

    #[test]
    fn peers_persist_and_duplicates_are_refused() {
        let dir = std::env::temp_dir().join(format!("yec-peers-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let s = PeerStore::load(dir.clone()).unwrap();
        let one_time = "0123456789abcdef0123456789abcdef01234567";
        s.add("Laptop", one_time).unwrap();
        assert!(s.add("Laptop again", one_time).is_err());
        assert!(s.add(" ", "ffffffffffffffffffffffffffffffffffffffff").is_err());
        let again = PeerStore::load(dir.clone()).unwrap();
        let id = peer_id(&derive_peer_secret(one_time));
        assert!(again.secret_of(&id).is_some());
        again.mark_synced(&id);
        assert!(again.lock().unwrap().peers[0].last_sync.is_some());
        again.forget(&id).unwrap();
        assert!(again.secrets().is_empty());
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn a_peer_proves_itself_and_a_stranger_does_not() {
        // The handshake pieces the two ends share: only the right secret produces the proof.
        let secret = derive_peer_secret("0123456789abcdef0123456789abcdef01234567");
        let nonce = [9u8; 16];
        let good = proof(&nonce, &secret);
        assert!(same_bytes(&good, &proof(&nonce, &secret)));
        assert!(!same_bytes(&good, &proof(&nonce, "other")));
        assert!(!same_bytes(&good, &proof(&[8u8; 16], &secret)), "a proof can't be replayed on another nonce");
    }
}
