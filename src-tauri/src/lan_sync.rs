//! Direct vault transfer between two computers on the same network, with no cloud.
//!
//! One computer hosts: it writes an encrypted backup of its vault, listens on a random port and
//! shows a pairing code (`yecrypt-lan:v1:<ip>:<port>:<secret>`, also as a QR code). The other
//! computer enters that code, downloads the backup and merges it with the existing diff and
//! conflict flow, so nothing is overwritten without a choice.
//!
//! * The backup is encrypted with the one-time secret, which never crosses the network. Someone
//!   sniffing the traffic gets ciphertext protected by a 160-bit secret.
//! * The client proves it knows the secret (a hash over a fresh nonce) before any byte is sent.
//! * The host serves a single transfer, for at most five minutes, and stops after five wrong
//!   proofs. Closing the window stops it too.
//! * Only private-network addresses are accepted, so a pasted code can't point the app at the
//!   internet.

use std::io::{Read, Write};
use std::net::{IpAddr, Ipv4Addr, SocketAddr, TcpListener, TcpStream, UdpSocket};
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use rand::rngs::SysRng;
use rand_core::{Rng as _, UnwrapErr};
use serde::Serialize;
use sha3::{Digest, Sha3_256};
use tauri::State;

use crate::authenticator::AuthenticatorVault;
use crate::backup::export_full_backup;
use crate::env_vault::EnvVault;
use crate::error::{Result, YeCryptError};
use crate::file_vault::FileVault;
use crate::history::OperationHistory;
use crate::notes::NotesVault;
use crate::passwords::PasswordVault;
use crate::crypto::signatures::SigningVault;
use crate::vault::KeyVault;
use crate::ActiveVaultPaths;

pub(crate) const MAGIC: &[u8; 8] = b"YECLAN1\n";
const PAIR_PREFIX: &str = "yecrypt-lan:v1:";
const WINDOW: Duration = Duration::from_secs(300);
const MAX_FAILED: u32 = 5;
pub(crate) const MAX_BYTES: u64 = 512 * 1024 * 1024;
pub(crate) const IO_TIMEOUT: Duration = Duration::from_secs(15);
pub(crate) const INCOMING_DIR: &str = "lan-incoming";

pub(crate) fn proof(nonce: &[u8; 16], secret: &str) -> [u8; 32] {
    let mut h = Sha3_256::new();
    h.update(b"yec-lan-v1");
    h.update(nonce);
    h.update(secret.as_bytes());
    h.finalize().into()
}

/// Constant-time equality.
pub fn same_bytes(a: &[u8], b: &[u8]) -> bool {
    same(a, b)
}

fn same(a: &[u8], b: &[u8]) -> bool {
    a.len() == b.len() && a.iter().zip(b).fold(0u8, |d, (x, y)| d | (x ^ y)) == 0
}

pub(crate) fn is_private(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => v4.is_private() || v4.is_loopback() || v4.is_link_local(),
        IpAddr::V6(_) => false,
    }
}

// ───────────────────────────── host ─────────────────────────────

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct HostStatus {
    /// "idle", "waiting", "done", "expired", "stopped" or "locked" (too many wrong codes).
    pub phase: String,
    pub failed_attempts: u32,
    pub seconds_left: u64,
    pub pairing: Option<String>,
    pub address: Option<String>,
}

struct Shared {
    phase: Mutex<String>,
    failed: Mutex<u32>,
    stop: AtomicBool,
    deadline: Instant,
    pairing: String,
    address: String,
}

impl Shared {
    fn set_phase(&self, p: &str) {
        if let Ok(mut g) = self.phase.lock() {
            // A finished phase is final.
            if matches!(g.as_str(), "waiting") {
                *g = p.to_string();
            }
        }
    }

    fn status(&self) -> HostStatus {
        let phase = self.phase.lock().map(|g| g.clone()).unwrap_or_else(|_| "stopped".into());
        let left = self.deadline.saturating_duration_since(Instant::now()).as_secs();
        let live = phase == "waiting";
        HostStatus {
            phase,
            failed_attempts: self.failed.lock().map(|g| *g).unwrap_or(0),
            seconds_left: if live { left } else { 0 },
            pairing: live.then(|| self.pairing.clone()),
            address: Some(self.address.clone()),
        }
    }
}

static HOST: Mutex<Option<Arc<Shared>>> = Mutex::new(None);

pub(crate) fn local_ip() -> Result<Ipv4Addr> {
    // Connecting a UDP socket sends nothing: it only makes the OS pick the outgoing interface.
    let sock = UdpSocket::bind("0.0.0.0:0")?;
    sock.connect("10.255.255.255:9")
        .or_else(|_| sock.connect("192.168.255.255:9"))
        .map_err(|_| YeCryptError::InvalidPath("No network connection found.".into()))?;
    match sock.local_addr()?.ip() {
        IpAddr::V4(v4) if !v4.is_unspecified() => Ok(v4),
        _ => Err(YeCryptError::InvalidPath("No local network address found.".into())),
    }
}

fn handle(stream: &mut TcpStream, secret: &str, payload: &[u8]) -> std::io::Result<bool> {
    stream.set_read_timeout(Some(IO_TIMEOUT))?;
    stream.set_write_timeout(Some(IO_TIMEOUT))?;
    let mut nonce = [0u8; 16];
    UnwrapErr(SysRng).fill_bytes(&mut nonce);
    stream.write_all(MAGIC)?;
    stream.write_all(&nonce)?;
    let mut got = [0u8; 32];
    stream.read_exact(&mut got)?;
    if !same(&got, &proof(&nonce, secret)) {
        stream.write_all(&[0])?;
        return Ok(false);
    }
    stream.write_all(&[1])?;
    stream.write_all(&(payload.len() as u64).to_be_bytes())?;
    stream.write_all(payload)?;
    stream.flush()?;
    Ok(true)
}

fn serve(listener: TcpListener, secret: String, payload: Vec<u8>, shared: Arc<Shared>) {
    let _ = listener.set_nonblocking(true);
    loop {
        if shared.stop.load(Ordering::SeqCst) {
            shared.set_phase("stopped");
            return;
        }
        if Instant::now() >= shared.deadline {
            shared.set_phase("expired");
            return;
        }
        match listener.accept() {
            Ok((mut stream, _)) => {
                let _ = stream.set_nonblocking(false);
                match handle(&mut stream, &secret, &payload) {
                    Ok(true) => {
                        shared.set_phase("done");
                        return;
                    }
                    Ok(false) => {
                        let mut f = shared.failed.lock().unwrap_or_else(|e| e.into_inner());
                        *f += 1;
                        if *f >= MAX_FAILED {
                            drop(f);
                            shared.set_phase("locked");
                            return;
                        }
                    }
                    Err(_) => {} // a dropped connection is not an attempt
                }
            }
            Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                std::thread::sleep(Duration::from_millis(100));
            }
            Err(_) => std::thread::sleep(Duration::from_millis(200)),
        }
    }
}

/// Starts serving `payload`. Returns the shared state; the caller decides what the payload is.
fn start_host(ip: Ipv4Addr, secret: String, payload: Vec<u8>, ttl: Duration) -> Result<Arc<Shared>> {
    let listener = TcpListener::bind(SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), 0))?;
    let port = listener.local_addr()?.port();
    let shared = Arc::new(Shared {
        phase: Mutex::new("waiting".into()),
        failed: Mutex::new(0),
        stop: AtomicBool::new(false),
        deadline: Instant::now() + ttl,
        pairing: format!("{PAIR_PREFIX}{ip}:{port}:{secret}"),
        address: format!("{ip}:{port}"),
    });
    let s = shared.clone();
    std::thread::spawn(move || serve(listener, secret, payload, s));
    Ok(shared)
}

fn stop_current() {
    if let Ok(mut g) = HOST.lock() {
        if let Some(s) = g.take() {
            s.stop.store(true, Ordering::SeqCst);
        }
    }
}

fn idle() -> HostStatus {
    HostStatus { phase: "idle".into(), failed_attempts: 0, seconds_left: 0, pairing: None, address: None }
}

#[tauri::command]
#[allow(clippy::too_many_arguments)]
pub async fn start_lan_host(
    paths: State<'_, ActiveVaultPaths>,
    history: State<'_, OperationHistory>,
    vault: State<'_, KeyVault>,
    signing: State<'_, SigningVault>,
    notes: State<'_, NotesVault>,
    auth: State<'_, AuthenticatorVault>,
    passwords: State<'_, PasswordVault>,
    envs: State<'_, EnvVault>,
    files: State<'_, FileVault>,
) -> Result<HostStatus> {
    stop_current();
    let ip = local_ip()?;
    let mut raw = [0u8; 20];
    UnwrapErr(SysRng).fill_bytes(&mut raw);
    let secret = hex::encode(raw);

    let tmp = paths.active_dir.join(INCOMING_DIR);
    std::fs::create_dir_all(&tmp)?;
    let file = tmp.join("outgoing.yec-backup");
    let path = file.display().to_string();
    let result = export_full_backup(&vault, &signing, &notes, &auth, &passwords, &envs, &files, &path, &secret);
    let bytes = result.and_then(|_| Ok(std::fs::read(&file)?));
    // The plaintext-on-disk window is over as soon as the (already encrypted) bytes are in memory.
    let _ = std::fs::remove_file(&file);
    let bytes = bytes?;

    let shared = start_host(ip, secret, bytes, WINDOW)?;
    let status = shared.status();
    *HOST.lock().map_err(|_| YeCryptError::InvalidPath("Sync state poisoned".into()))? = Some(shared);
    history.record("LAN Sync", "Host started", None, "waiting for the other computer");
    Ok(status)
}

#[tauri::command]
pub fn get_lan_host_status() -> HostStatus {
    HOST.lock().ok().and_then(|g| g.as_ref().map(|s| s.status())).unwrap_or_else(idle)
}

#[tauri::command]
pub fn stop_lan_host() -> HostStatus {
    let current = HOST.lock().ok().and_then(|g| g.clone());
    stop_current();
    // Give the worker a moment to record the stop.
    std::thread::sleep(Duration::from_millis(150));
    current.map(|s| s.status()).unwrap_or_else(idle)
}

// ───────────────────────────── client ─────────────────────────────

pub fn parse_pairing(code: &str) -> Result<(SocketAddr, String)> {
    let bad = || YeCryptError::InvalidFormat("That is not a YeCrypt pairing code.".into());
    let rest = code.trim().strip_prefix(PAIR_PREFIX).ok_or_else(bad)?;
    let mut it = rest.splitn(3, ':');
    let ip: Ipv4Addr = it.next().ok_or_else(bad)?.parse().map_err(|_| bad())?;
    let port: u16 = it.next().ok_or_else(bad)?.parse().map_err(|_| bad())?;
    let secret = it.next().ok_or_else(bad)?.to_string();
    if secret.len() < 16 || secret.len() > 128 || !secret.chars().all(|c| c.is_ascii_alphanumeric()) {
        return Err(bad());
    }
    if port == 0 {
        return Err(bad());
    }
    if !is_private(IpAddr::V4(ip)) {
        return Err(YeCryptError::InvalidPath("Pairing codes only work on a local network.".into()));
    }
    Ok((SocketAddr::new(IpAddr::V4(ip), port), secret))
}

pub fn fetch(addr: SocketAddr, secret: &str) -> Result<Vec<u8>> {
    let unreachable = |e: std::io::Error| {
        YeCryptError::InvalidPath(format!(
            "Could not reach the other computer ({e}). Check that both are on the same network and that its firewall allows YeCrypt."
        ))
    };
    let mut s = TcpStream::connect_timeout(&addr, Duration::from_secs(8)).map_err(unreachable)?;
    s.set_read_timeout(Some(IO_TIMEOUT)).map_err(unreachable)?;
    s.set_write_timeout(Some(IO_TIMEOUT)).map_err(unreachable)?;
    let mut magic = [0u8; 8];
    s.read_exact(&mut magic).map_err(unreachable)?;
    if &magic != MAGIC {
        return Err(YeCryptError::InvalidFormat("The other end is not YeCrypt.".into()));
    }
    let mut nonce = [0u8; 16];
    s.read_exact(&mut nonce).map_err(unreachable)?;
    s.write_all(&proof(&nonce, secret)).map_err(unreachable)?;
    let mut ok = [0u8; 1];
    s.read_exact(&mut ok).map_err(unreachable)?;
    if ok[0] != 1 {
        return Err(YeCryptError::InvalidKey("The pairing code was refused. Start a new one on the other computer.".into()));
    }
    let mut len = [0u8; 8];
    s.read_exact(&mut len).map_err(unreachable)?;
    let len = u64::from_be_bytes(len);
    if len > MAX_BYTES {
        return Err(YeCryptError::InvalidFormat("The vault copy is unreasonably large.".into()));
    }
    // A slow sender should not stall us forever, but a big vault needs time.
    s.set_read_timeout(Some(Duration::from_secs(60))).map_err(unreachable)?;
    let mut data = Vec::with_capacity(len as usize);
    s.take(len).read_to_end(&mut data).map_err(unreachable)?;
    if data.len() as u64 != len {
        return Err(YeCryptError::InvalidFormat("The transfer was cut short.".into()));
    }
    Ok(data)
}

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct LanFetchResult {
    /// A `.yec-backup` in a private folder. Use it as a file source, then call `clear_lan_incoming`.
    pub path: String,
    /// The backup's passphrase: the one-time secret from the pairing code.
    pub passphrase: String,
    pub bytes: usize,
}

/// Downloads the other computer's vault copy. Nothing is merged yet.
#[tauri::command]
pub async fn fetch_lan_vault(
    paths: State<'_, ActiveVaultPaths>,
    history: State<'_, OperationHistory>,
    pairing: String,
) -> Result<LanFetchResult> {
    let (addr, secret) = parse_pairing(&pairing)?;
    let s2 = secret.clone();
    let data = tokio::task::spawn_blocking(move || fetch(addr, &s2))
        .await
        .map_err(|e| YeCryptError::PqcError(e.to_string()))??;
    let dir: PathBuf = paths.active_dir.join(INCOMING_DIR);
    std::fs::create_dir_all(&dir)?;
    let file = dir.join(format!("incoming-{}.yec-backup", chrono::Utc::now().format("%Y%m%d-%H%M%S")));
    std::fs::write(&file, &data)?;
    history.record("LAN Sync", "Vault copy received", None, &format!("{} bytes from {}", data.len(), addr.ip()));
    Ok(LanFetchResult { path: file.display().to_string(), passphrase: secret, bytes: data.len() })
}

/// Removes any vault copies received or prepared for LAN sync.
#[tauri::command]
pub fn clear_lan_incoming(paths: State<'_, ActiveVaultPaths>) -> Result<()> {
    let dir = paths.active_dir.join(INCOMING_DIR);
    if dir.exists() {
        std::fs::remove_dir_all(dir)?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn host(payload: &[u8], ttl: Duration) -> (Arc<Shared>, SocketAddr, String) {
        let secret = "0123456789abcdef0123456789abcdef01234567".to_string();
        let shared = start_host(Ipv4Addr::LOCALHOST, secret.clone(), payload.to_vec(), ttl).unwrap();
        let (addr, parsed) = parse_pairing(&shared.pairing).unwrap();
        assert_eq!(parsed, secret);
        (shared, addr, secret)
    }

    fn wait_for(shared: &Shared, phase: &str) {
        for _ in 0..100 {
            if shared.status().phase == phase {
                return;
            }
            std::thread::sleep(Duration::from_millis(50));
        }
        panic!("never reached {phase}, stuck at {}", shared.status().phase);
    }

    #[test]
    fn transfers_once_with_the_right_code() {
        let payload = vec![7u8; 100_000];
        let (shared, addr, secret) = host(&payload, Duration::from_secs(30));
        assert_eq!(fetch(addr, &secret).unwrap(), payload);
        wait_for(&shared, "done");
        assert!(shared.status().pairing.is_none(), "the code is withdrawn after the transfer");
        assert!(fetch(addr, &secret).is_err(), "a second transfer must not work");
    }

    #[test]
    fn wrong_code_gets_nothing_and_five_misses_lock_the_host() {
        let (shared, addr, secret) = host(b"top secret", Duration::from_secs(30));
        let wrong = "ffffffffffffffffffffffffffffffffffffffff";
        for i in 1..=4 {
            assert!(fetch(addr, wrong).is_err());
            // The host counts the miss just after replying.
            for _ in 0..100 {
                if shared.status().failed_attempts == i {
                    break;
                }
                std::thread::sleep(Duration::from_millis(20));
            }
            assert_eq!(shared.status().failed_attempts, i);
        }
        // The right code still works before the limit.
        let (shared2, addr2, secret2) = host(b"x", Duration::from_secs(30));
        let _ = (secret, shared);
        assert!(fetch(addr2, "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa").is_err());
        assert_eq!(fetch(addr2, &secret2).unwrap(), b"x");
        wait_for(&shared2, "done");

        let (shared3, addr3, _) = host(b"y", Duration::from_secs(30));
        for _ in 0..5 {
            let _ = fetch(addr3, wrong);
        }
        wait_for(&shared3, "locked");
    }

    #[test]
    fn expires_and_can_be_stopped() {
        let (shared, _, _) = host(b"z", Duration::from_millis(300));
        wait_for(&shared, "expired");
        let (shared, _, _) = host(b"z", Duration::from_secs(30));
        shared.stop.store(true, Ordering::SeqCst);
        wait_for(&shared, "stopped");
    }

    #[test]
    fn pairing_codes_are_validated() {
        assert!(parse_pairing("nope").is_err());
        assert!(parse_pairing("yecrypt-lan:v1:192.168.1.5:5000:0123456789abcdef0123").is_ok());
        assert!(parse_pairing("yecrypt-lan:v1:8.8.8.8:5000:0123456789abcdef0123").is_err(), "public address");
        assert!(parse_pairing("yecrypt-lan:v1:192.168.1.5:0:0123456789abcdef0123").is_err());
        assert!(parse_pairing("yecrypt-lan:v1:192.168.1.5:5000:short").is_err());
        assert!(parse_pairing("yecrypt-lan:v1:192.168.1.5:5000:0123456789abcdef!!!!").is_err());
    }
}

/// The one-time secret of a host session whose transfer completed, so the host can offer to
/// remember the computer that took it.
pub(crate) fn finished_host_secret() -> Option<String> {
    let g = HOST.lock().ok()?;
    let s = g.as_ref()?;
    if s.phase.lock().ok()?.as_str() != "done" {
        return None;
    }
    s.pairing.rsplit(':').next().map(str::to_string)
}
