//! Browser extension bridge.
//!
//! The browser extension never reads the vault. It sends a small request through the browser's
//! native messaging to `yec-bridge`, which hands it to this server on the loopback interface. The
//! request waits for a person: the app comes to the front, shows which site is asking, lists the
//! matching logins and fills nothing until one is picked. Only that login, decrypted in this
//! process, travels back to the page.
//!
//! * The server answers only while the feature is switched on in Settings.
//! * Every request carries a random per-launch token, written to a file only this user can read,
//!   and the extension ID the browser reports; an ID that is not ours is refused.
//! * The site is taken from the tab address the browser reports, never from the page.
//! * Nothing is cached on disk. A host index (no passwords) lives in memory for the session.

use std::collections::HashMap;
use std::io::{BufRead, BufReader, Write};
use std::net::{Ipv4Addr, SocketAddr, TcpListener, TcpStream};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU16, Ordering};
use std::sync::Mutex;
use std::time::Duration;

use rand::rngs::SysRng;
use rand_core::{Rng as _, UnwrapErr};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use tauri::{AppHandle, Manager, State};

use crate::authenticator::AuthenticatorVault;
use crate::error::{Result, YeCryptError};
use crate::lan_sync::same_bytes;
use crate::passwords::PasswordVault;
use crate::vault::KeyVault;

const CFG_FILE: &str = "browser_bridge.json";
const INFO_FILE: &str = "bridge.json";
const HOST_NAME: &str = "app.yecrypt.bridge";
const MAX_LINE: usize = 8 * 1024;

/// IDs the browser must report. The Chromium one comes from the `key` in the extension manifest.
pub const CHROME_EXTENSION_ID: &str = "iomjhinjnpbleppaceaoocdncchjhicp";
pub const FIREFOX_EXTENSION_ID: &str = "yecrypt-bridge@yecrypt.app";

#[derive(Debug, Default, Serialize, Deserialize)]
struct Config {
    enabled: bool,
    /// Extension IDs added by the user, for example the one a store gives a published build.
    #[serde(default)]
    extra_ids: Vec<String>,
    /// Fill a login without opening the app window, when the person picked it in the extension.
    #[serde(default)]
    auto_fill: bool,
}

/// A Chromium extension ID is 32 letters from a to p.
fn valid_chrome_id(id: &str) -> bool {
    id.len() == 32 && id.chars().all(|c| ('a'..='p').contains(&c))
}

#[derive(Clone)]
struct IndexRow {
    updated_at: String,
    host: String,
    service: String,
    username: String,
}

pub struct BridgeState {
    dir: PathBuf,
    enabled: AtomicBool,
    extra_ids: Mutex<Vec<String>>,
    auto_fill: AtomicBool,
    port: AtomicU16,
    token: String,
    /// Passphrases of keys, remembered until the screen locks or the feature is switched off.
    key_pass: Mutex<HashMap<String, String>>,
    fails: Mutex<(u32, Option<std::time::Instant>)>,
    /// Session tokens handed out after a correct Master Lock passphrase (never the passphrase).
    grants: Mutex<Vec<(String, std::time::Instant)>>,
    index: Mutex<HashMap<String, IndexRow>>,
}

fn random_hex(n: usize) -> String {
    let mut b = vec![0u8; n];
    UnwrapErr(SysRng).fill_bytes(&mut b);
    hex::encode(b)
}

impl BridgeState {
    /// Every Chromium extension ID allowed to talk to the app: the built-in one plus the user's.
    fn chrome_ids(&self) -> Vec<String> {
        let mut v = vec![CHROME_EXTENSION_ID.to_string()];
        if let Ok(g) = self.extra_ids.lock() {
            v.extend(g.iter().cloned());
        }
        v
    }

    pub fn load(dir: PathBuf) -> Self {
        let cfg: Config = std::fs::read_to_string(dir.join(CFG_FILE))
            .ok()
            .and_then(|s| serde_json::from_str(&s).ok())
            .unwrap_or_default();
        Self {
            dir,
            enabled: AtomicBool::new(cfg.enabled),
            extra_ids: Mutex::new(cfg.extra_ids.into_iter().filter(|i| valid_chrome_id(i)).collect()),
            auto_fill: AtomicBool::new(cfg.auto_fill),
            port: AtomicU16::new(0),
            token: random_hex(32),
            key_pass: Mutex::new(HashMap::new()),
            fails: Mutex::new((0, None)),
            grants: Mutex::new(Vec::new()),
            index: Mutex::new(HashMap::new()),
        }
    }

    fn save(&self) -> Result<()> {
        let extra_ids = self.extra_ids.lock().map(|g| g.clone()).unwrap_or_default();
        let json = serde_json::to_string_pretty(&Config { enabled: self.enabled.load(Ordering::SeqCst), extra_ids, auto_fill: self.auto_fill.load(Ordering::SeqCst) })
            .map_err(|e| YeCryptError::PqcError(e.to_string()))?;
        std::fs::write(self.dir.join(CFG_FILE), json)?;
        Ok(())
    }
}

// ───── site matching ─────

/// The host of the page the browser is on: it must be a real http(s) address.
fn page_host(url: &str) -> Option<(String, bool)> {
    let lower = url.trim_start().to_ascii_lowercase();
    if !(lower.starts_with("http://") || lower.starts_with("https://")) {
        return None;
    }
    host_of(url)
}

/// The host of an address, lowercase, without port, user info or a trailing dot. `None` for anything
/// that is not a plain http(s) address.
pub fn host_of(url: &str) -> Option<(String, bool)> {
    let url = url.trim();
    let (scheme, rest) = match url.split_once("://") {
        Some((s, r)) => (s.to_ascii_lowercase(), r),
        None => ("https".to_string(), url),
    };
    if scheme != "http" && scheme != "https" {
        return None;
    }
    let authority = rest.split(['/', '?', '#']).next()?;
    // The real host is after the last '@': `https://good.com@evil.com/` is evil.com.
    let host_port = authority.rsplit('@').next()?;
    if host_port.starts_with('[') {
        return None;
    }
    let host = host_port.split(':').next()?.trim_end_matches('.').to_ascii_lowercase();
    if host.is_empty() || !host.chars().all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '.') {
        return None;
    }
    Some((host, scheme == "https"))
}

fn is_local(host: &str) -> bool {
    host == "localhost" || host == "127.0.0.1" || host.ends_with(".localhost")
}

/// The part of a host a person would call "the site": `mail.google.com` and `google.com` agree.
pub fn registrable(host: &str) -> String {
    let host = host.strip_prefix("www.").unwrap_or(host);
    if host.chars().all(|c| c.is_ascii_digit() || c == '.') {
        return host.to_string();
    }
    let labels: Vec<&str> = host.split('.').collect();
    let n = labels.len();
    if n <= 2 {
        return host.to_string();
    }
    let second_level = matches!(labels[n - 2], "co" | "com" | "org" | "net" | "gov" | "edu" | "ac" | "ne" | "or");
    let take = if second_level && labels[n - 1].len() == 2 { 3 } else { 2 };
    labels[n - take..].join(".")
}

#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
enum MatchKind {
    Exact,
    Domain,
    Name,
}

impl MatchKind {
    fn as_str(self) -> &'static str {
        match self {
            MatchKind::Exact => "exact",
            MatchKind::Domain => "domain",
            MatchKind::Name => "name",
        }
    }
}

fn match_kind(page_host: &str, row: &IndexRow) -> Option<MatchKind> {
    let page = page_host.strip_prefix("www.").unwrap_or(page_host);
    if !row.host.is_empty() {
        let entry = row.host.strip_prefix("www.").unwrap_or(&row.host);
        if entry == page {
            return Some(MatchKind::Exact);
        }
        if registrable(entry) == registrable(page) {
            return Some(MatchKind::Domain);
        }
        return None;
    }
    // No address saved: fall back to the service name, and say so.
    let label = registrable(page).split('.').next().unwrap_or("").to_string();
    if label.len() >= 3 && row.service.to_lowercase().contains(&label) {
        return Some(MatchKind::Name);
    }
    None
}

// ───── server ─────

pub fn start(app: AppHandle) {
    let Some(state) = app.try_state::<BridgeState>() else { return };
    let listener = match TcpListener::bind(SocketAddr::from((Ipv4Addr::LOCALHOST, 0))) {
        Ok(l) => l,
        Err(_) => return,
    };
    let port = listener.local_addr().map(|a| a.port()).unwrap_or(0);
    state.port.store(port, Ordering::SeqCst);
    let info = json!({ "port": port, "token": state.token });
    let _ = std::fs::write(state.dir.join(INFO_FILE), info.to_string());
    drop(state);

    std::thread::spawn(move || {
        for stream in listener.incoming().flatten() {
            let app = app.clone();
            std::thread::spawn(move || {
                let _ = serve(app, stream);
            });
        }
    });
}

fn serve(app: AppHandle, stream: TcpStream) -> std::io::Result<()> {
    stream.set_read_timeout(Some(Duration::from_secs(5)))?;
    let mut line = String::new();
    {
        let mut reader = BufReader::new(std::io::Read::take(&stream, MAX_LINE as u64));
        reader.read_line(&mut line)?;
    }
    let reply = handle(&app, &line);
    let mut out = reply.to_string();
    out.push('\n');
    (&stream).write_all(out.as_bytes())?;
    (&stream).flush()
}

fn err(msg: &str) -> Value {
    json!({ "ok": false, "error": msg })
}

/// The popup has to ask the person for something before the request can go on.
fn need(what: &str, msg: &str) -> Value {
    json!({ "ok": false, "need": what, "error": msg })
}

fn need_key(id: &str, label: &str, msg: &str) -> Value {
    json!({ "ok": false, "need": "key", "keyId": id, "keyLabel": label, "error": msg })
}

fn str_field<'a>(req: &'a Value, k: &str, max: usize) -> Option<&'a str> {
    req.get(k).and_then(Value::as_str).filter(|v| !v.is_empty() && v.len() <= max)
}

fn handle(app: &AppHandle, line: &str) -> Value {
    let Some(state) = app.try_state::<BridgeState>() else { return err("The browser bridge is not ready.") };
    let Ok(req) = serde_json::from_str::<Value>(line) else { return err("Bad request.") };

    let token = req.get("token").and_then(Value::as_str).unwrap_or("");
    if !same_bytes(token.as_bytes(), state.token.as_bytes()) {
        return err("Not authorised.");
    }
    let origin = req.get("origin").and_then(Value::as_str).unwrap_or("");
    let allowed = state.chrome_ids().iter().any(|id| origin == format!("chrome-extension://{id}/"))
        || origin == FIREFOX_EXTENSION_ID;
    if !allowed {
        return err("This extension is not allowed to talk to YeCrypt.");
    }
    if !state.enabled.load(Ordering::SeqCst) {
        return err("Browser access is switched off in YeCrypt (Settings → Browser Extension).");
    }
    // The window reports the lock screen to the backend (see `set_screen_locked`). While it is up,
    // nothing is answered, and what was remembered for the browser is forgotten.
    let screen_locked = app.try_state::<crate::at_rest::AtRestState>().is_some_and(|s| s.locked_for().is_some());
    if screen_locked {
        if let Ok(mut c) = state.key_pass.lock() {
            c.clear();
        }
        if let Ok(mut i) = state.index.lock() {
            i.clear();
        }
        if let Ok(mut g) = state.grants.lock() {
            g.clear();
        }
        return err("YeCrypt is locked. Unlock it, then try again.");
    }
    if app.try_state::<PasswordVault>().is_none() || app.try_state::<KeyVault>().is_none() {
        return err("YeCrypt is locked. Unlock it, then try again.");
    }

    match req.get("op").and_then(Value::as_str).unwrap_or("") {
        "ping" => json!({ "ok": true }),
        "list" => op_list(app, &state, &req),
        "fill" => op_fill(app, &state, &req),
        _ => err("Unknown request."),
    }
}

// ───── the index of logins by site ─────

enum IndexError {
    NeedKey { id: String, label: String, wrong: bool },
    Other(String),
}

/// Makes sure every entry readable with the passphrases we have is in the in-memory index. Entries
/// are encrypted, so each is opened once, in parallel; only site, name and user are kept.
fn ensure_index(app: &AppHandle, state: &BridgeState, supplied: Option<(&str, &str)>) -> std::result::Result<(), IndexError> {
    let other = |e: YeCryptError| IndexError::Other(e.to_string());
    let (Some(passwords), Some(vault)) = (app.try_state::<PasswordVault>(), app.try_state::<KeyVault>()) else {
        return Err(IndexError::Other("YeCrypt is locked. Unlock it, then try again.".into()));
    };
    let pw = (*passwords).clone();
    let records = pw.snapshot().map_err(other)?;

    let mut keys: HashMap<String, crate::crypto::pqc::StoredKeyRecord> = HashMap::new();
    let mut passes: HashMap<String, String> = HashMap::new();
    for r in &records {
        if keys.contains_key(&r.key_id) {
            continue;
        }
        let Ok(k) = vault.get(&r.key_id) else { continue };
        if k.has_passphrase {
            let cached = state.key_pass.lock().ok().and_then(|g| g.get(&r.key_id).cloned());
            let given = supplied.filter(|(id, _)| *id == r.key_id).map(|(_, p)| p.to_string());
            match given.or(cached) {
                Some(p) => {
                    passes.insert(r.key_id.clone(), p);
                }
                None => return Err(IndexError::NeedKey { id: r.key_id.clone(), label: k.label.clone(), wrong: false }),
            }
        }
        keys.insert(r.key_id.clone(), k);
    }

    let todo: Vec<_> = {
        let idx = state.index.lock().map_err(|_| IndexError::Other("index lock".into()))?;
        records
            .iter()
            .filter(|r| keys.contains_key(&r.key_id))
            .filter(|r| idx.get(&r.id).is_none_or(|row| row.updated_at != r.updated_at))
            .cloned()
            .collect()
    };
    if todo.is_empty() {
        return Ok(());
    }

    let threads = std::thread::available_parallelism().map(|n| n.get()).unwrap_or(2).clamp(1, 8);
    let chunk = todo.len().div_ceil(threads).max(1);
    let mut rows: Vec<(String, IndexRow)> = Vec::new();
    // Per key: (opened, failed), to tell a wrong passphrase from entries with their own passphrase.
    let mut tally: HashMap<String, (usize, usize)> = HashMap::new();
    std::thread::scope(|s| {
        let handles: Vec<_> = todo
            .chunks(chunk)
            .map(|part| {
                let (keys, passes, pw) = (&keys, &passes, &pw);
                s.spawn(move || {
                    let mut ok = Vec::new();
                    let mut counts: HashMap<String, (usize, usize)> = HashMap::new();
                    for rec in part {
                        let Some(k) = keys.get(&rec.key_id) else { continue };
                        let kp = passes.get(&rec.key_id).map(String::as_str);
                        let c = counts.entry(rec.key_id.clone()).or_default();
                        match pw.decrypt_entry(&rec.id, k, kp, "") {
                            Ok(d) => {
                                c.0 += 1;
                                let host = host_of(&d.url).map(|(h, _)| h).unwrap_or_default();
                                ok.push((
                                    rec.id.clone(),
                                    IndexRow {
                                        updated_at: rec.updated_at.clone(),
                                        host,
                                        service: d.service,
                                        username: d.username,
                                    },
                                ));
                            }
                            Err(_) => c.1 += 1,
                        }
                    }
                    (ok, counts)
                })
            })
            .collect();
        for h in handles {
            if let Ok((ok, counts)) = h.join() {
                rows.extend(ok);
                for (k, (a, b)) in counts {
                    let t = tally.entry(k).or_default();
                    t.0 += a;
                    t.1 += b;
                }
            }
        }
    });

    // A key whose passphrase opened nothing was given a wrong one: do not remember it.
    for (key_id, (opened, failed)) in &tally {
        if passes.contains_key(key_id) && *opened == 0 && *failed > 0 {
            let label = keys.get(key_id).map(|k| k.label.clone()).unwrap_or_default();
            return Err(IndexError::NeedKey { id: key_id.clone(), label, wrong: true });
        }
    }
    if let Ok(mut cache) = state.key_pass.lock() {
        for (key_id, p) in &passes {
            if tally.get(key_id).is_some_and(|(opened, _)| *opened > 0) {
                cache.insert(key_id.clone(), p.clone());
            }
        }
    }
    let mut idx = state.index.lock().map_err(|_| IndexError::Other("index lock".into()))?;
    for (id, row) in rows {
        idx.insert(id, row);
    }
    Ok(())
}

fn index_error(e: IndexError) -> Value {
    match e {
        IndexError::NeedKey { id, label, wrong } => need_key(
            &id,
            &label,
            if wrong { "That passphrase did not open the key." } else { "This key needs its passphrase." },
        ),
        IndexError::Other(m) => err(&m),
    }
}

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct LoginCandidate {
    pub id: String,
    pub key_id: String,
    pub service: String,
    pub username: String,
    pub kind: String,
}

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct OtpCandidate {
    pub id: String,
    pub issuer: String,
    pub account: String,
}

/// Logins in the index that belong to `host`, best match first.
fn collect_logins(
    state: &BridgeState,
    records: &[crate::passwords::EncryptedPasswordRecord],
    host: &str,
) -> Vec<(MatchKind, LoginCandidate)> {
    let Ok(idx) = state.index.lock() else { return Vec::new() };
    let page = host.to_ascii_lowercase();
    let mut out: Vec<(MatchKind, LoginCandidate)> = Vec::new();
    for r in records {
        let Some(row) = idx.get(&r.id) else { continue };
        if let Some(kind) = match_kind(&page, row) {
            out.push((
                kind,
                LoginCandidate {
                    id: r.id.clone(),
                    key_id: r.key_id.clone(),
                    service: row.service.clone(),
                    username: row.username.clone(),
                    kind: kind.as_str().to_string(),
                },
            ));
        }
    }
    out.sort_by_key(|(k, _)| *k);
    out
}

/// 2FA accounts whose issuer or account mentions the site.
fn collect_otp(auth: &AuthenticatorVault, host: &str) -> Vec<OtpCandidate> {
    let label = registrable(host.strip_prefix("www.").unwrap_or(host)).split('.').next().unwrap_or("").to_string();
    if label.len() < 3 {
        return Vec::new();
    }
    auth.list_codes(None)
        .unwrap_or_default()
        .into_iter()
        .filter(|c| c.issuer.to_lowercase().contains(&label) || c.account.to_lowercase().contains(&label))
        .map(|c| OtpCandidate { id: c.id, issuer: c.issuer, account: c.account })
        .collect()
}

// ───── operations ─────

fn op_list(app: &AppHandle, state: &BridgeState, req: &Value) -> Value {
    let url = req.get("url").and_then(Value::as_str).unwrap_or("");
    let Some((host, secure)) = page_host(url) else { return err("This page can't be filled.") };
    // A 2FA code field only needs the authenticator accounts, so no key passphrase is asked.
    let otp_only = req.get("otpOnly").and_then(Value::as_bool).unwrap_or(false);
    let logins: Vec<LoginCandidate> = if otp_only {
        Vec::new()
    } else {
        let supplied = str_field(req, "keyId", 64).zip(str_field(req, "keyPass", 1024));
        if let Err(e) = ensure_index(app, state, supplied) {
            return index_error(e);
        }
        let Some(passwords) = app.try_state::<PasswordVault>() else {
            return err("YeCrypt is locked. Unlock it, then try again.");
        };
        let Ok(records) = passwords.snapshot() else { return err("Could not read the vault.") };
        collect_logins(state, &records, &host).into_iter().map(|(_, l)| l).collect()
    };
    let Some(auth) = app.try_state::<AuthenticatorVault>() else {
        return err("YeCrypt is locked. Unlock it, then try again.");
    };
    json!({
        "ok": true,
        "host": host,
        "insecure": !secure && !is_local(&host),
        "logins": logins,
        "otp": collect_otp(&auth, &host),
        "needsMaster": needs_master(app, state),
    })
}

/// Whether filling a login must be confirmed with the Master Lock passphrase.
fn needs_master(app: &AppHandle, state: &BridgeState) -> bool {
    if state.auto_fill.load(Ordering::SeqCst) {
        return false;
    }
    app.try_state::<crate::lock::MasterLockState>()
        .and_then(|l| l.status().ok())
        .is_some_and(|s| s.enabled)
}

/// Checks the Master Lock passphrase, with a short pause after repeated mistakes.
fn verify_master(app: &AppHandle, state: &BridgeState, pass: &str) -> std::result::Result<(), Value> {
    if let Ok(mut f) = state.fails.lock() {
        if let Some(since) = f.1 {
            if f.0 >= 5 && since.elapsed() < Duration::from_secs(60) {
                return Err(err("Too many wrong passphrases. Wait a minute."));
            }
            if since.elapsed() >= Duration::from_secs(60) {
                *f = (0, None);
            }
        }
    }
    let (Some(lock), Some(paths)) = (app.try_state::<crate::lock::MasterLockState>(), app.try_state::<crate::ActiveVaultPaths>())
    else {
        return Ok(());
    };
    if !lock.status().map(|s| s.enabled).unwrap_or(false) {
        return Ok(());
    }
    if lock.check_passphrase(pass).is_ok() || (paths.mode == "profile:decoy" && lock.check_decoy(pass)) {
        if let Ok(mut f) = state.fails.lock() {
            *f = (0, None);
        }
        return Ok(());
    }
    if let Ok(mut f) = state.fails.lock() {
        f.0 += 1;
        f.1 = Some(std::time::Instant::now());
    }
    crate::access_log::record_failed_unlock(app, "Browser extension");
    Err(need("master", "That Master Lock passphrase is wrong."))
}

const GRANT_LIFE: Duration = Duration::from_secs(24 * 60 * 60);

fn grant_valid(state: &BridgeState, token: &str) -> bool {
    let Ok(mut g) = state.grants.lock() else { return false };
    g.retain(|(_, t)| t.elapsed() < GRANT_LIFE);
    g.iter().any(|(k, _)| same_bytes(k.as_bytes(), token.as_bytes()))
}

fn op_fill(app: &AppHandle, state: &BridgeState, req: &Value) -> Value {
    let mut grant = None;
    let mut reply = op_fill_inner(app, state, req, &mut grant);
    if let (Some(g), Some(o)) = (grant, reply.as_object_mut()) {
        o.insert("grant".into(), json!(g));
    }
    reply
}

fn op_fill_inner(app: &AppHandle, state: &BridgeState, req: &Value, new_grant: &mut Option<String>) -> Value {
    let url = req.get("url").and_then(Value::as_str).unwrap_or("");
    let Some((host, secure)) = page_host(url) else { return err("This page can't be filled.") };
    let auto = req.get("auto").and_then(Value::as_bool).unwrap_or(false);
    let insecure = !secure && !is_local(&host);
    if auto && !state.auto_fill.load(Ordering::SeqCst) {
        return err("Automatic fill is off in YeCrypt (Settings → Browser Extension).");
    }
    if auto && insecure {
        return err("This page is not using HTTPS, so it is not filled automatically.");
    }
    if insecure && !req.get("insecureOk").and_then(Value::as_bool).unwrap_or(false) {
        return need("insecure", "This page is not using HTTPS. Anyone on the network could read what you fill in.");
    }

    // Authorisation first: a wrong or missing passphrase must not reveal whether a login exists.
    if !auto && needs_master(app, state) {
        let granted = str_field(req, "grant", 128).is_some_and(|t| grant_valid(state, t));
        if !granted {
            match str_field(req, "masterPass", 1024) {
                Some(p) => {
                    if let Err(v) = verify_master(app, state, p) {
                        return v;
                    }
                    // Asked once: from here the extension proves it with a token, not the passphrase.
                    let token = random_hex(32);
                    if let Ok(mut g) = state.grants.lock() {
                        g.push((token.clone(), std::time::Instant::now()));
                        if g.len() > 8 {
                            g.remove(0);
                        }
                    }
                    *new_grant = Some(token);
                }
                None => return need("master", "Enter your Master Lock passphrase to fill."),
            }
        }
    }

    // Only a 2FA code: no login is opened, so no key passphrase is needed.
    if req.get("otpOnly").and_then(Value::as_bool).unwrap_or(false) {
        if auto {
            return err("2FA codes are not filled automatically.");
        }
        let Some(auth) = app.try_state::<AuthenticatorVault>() else {
            return err("YeCrypt is locked. Unlock it, then try again.");
        };
        let otps = collect_otp(&auth, &host);
        let Some(otp) = str_field(req, "otpId", 64).and_then(|id| otps.iter().find(|o| o.id == id)) else {
            return err("That 2FA account does not belong to this site.");
        };
        let code = auth.list_codes(None).ok().and_then(|v| v.into_iter().find(|c| c.id == otp.id).map(|c| c.code));
        let Some(code) = code else { return err("Could not read that 2FA code.") };
        if let Some(access) = app.try_state::<crate::access_log::AccessLog>() {
            access.record("otp", &otp.id, &format!("{} (browser: {})", otp.issuer, host), "reveal");
        }
        return json!({ "ok": true, "username": "", "password": "", "totp": code });
    }

    let supplied = str_field(req, "keyId", 64).zip(str_field(req, "keyPass", 1024));
    if let Err(e) = ensure_index(app, state, supplied) {
        // In automatic mode nobody is there to type a passphrase.
        return if auto { err("A key needs its passphrase. Open the YeCrypt popup once to unlock it.") } else { index_error(e) };
    }
    let (Some(passwords), Some(vault), Some(auth)) = (
        app.try_state::<PasswordVault>(),
        app.try_state::<KeyVault>(),
        app.try_state::<AuthenticatorVault>(),
    ) else {
        return err("YeCrypt is locked. Unlock it, then try again.");
    };
    let Ok(records) = passwords.snapshot() else { return err("Could not read the vault.") };
    let matches = collect_logins(state, &records, &host);

    let entry_id: String = if auto {
        let strong: Vec<_> = matches.iter().filter(|(k, _)| *k != MatchKind::Name).collect();
        match strong.as_slice() {
            [] => return err("No saved login for this site."),
            [one] => one.1.id.clone(),
            _ => return err("Several logins match. Click the YeCrypt button to choose."),
        }
    } else {
        let Some(id) = str_field(req, "entryId", 64) else { return err("Pick a login in the popup.") };
        // The extension may only ask for a login that belongs to this page.
        let Some((kind, _)) = matches.iter().find(|(_, l)| l.id == id) else {
            return err("That login does not belong to this site.");
        };
        if *kind == MatchKind::Name && !req.get("weakOk").and_then(Value::as_bool).unwrap_or(false) {
            return need("weak", "This login matched by name only, with no saved address for this site.");
        }
        id.to_string()
    };

    let Some(rec) = records.iter().find(|r| r.id == entry_id) else { return err("Password entry not found.") };
    let Ok(key) = vault.get(&rec.key_id) else { return err("Key not found.") };
    let key_pass = if key.has_passphrase { state.key_pass.lock().ok().and_then(|g| g.get(&rec.key_id).cloned()) } else { None };
    let Ok(entry) = passwords.decrypt_entry(&entry_id, &key, key_pass.as_deref(), "") else {
        return err("Could not open that login.");
    };

    let otps = collect_otp(&auth, &host);
    let otp_id = if auto {
        if otps.len() == 1 { Some(otps[0].id.clone()) } else { None }
    } else {
        str_field(req, "otpId", 64).filter(|id| otps.iter().any(|o| o.id == *id)).map(str::to_string)
    };
    let totp = otp_id.and_then(|id| auth.list_codes(None).ok()?.into_iter().find(|c| c.id == id).map(|c| c.code));

    if let Some(access) = app.try_state::<crate::access_log::AccessLog>() {
        access.record("password", &entry.id, &format!("{} (browser: {})", entry.service, host), "reveal");
    }
    json!({ "ok": true, "username": entry.username, "password": entry.password, "totp": totp })
}

// ───── commands: status and registration ─────

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct HostRegistration {
    pub browser: String,
    pub registered: bool,
}

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct BridgeStatus {
    pub enabled: bool,
    pub running: bool,
    pub bridge_path: Option<String>,
    pub bridge_found: bool,
    pub hosts: Vec<HostRegistration>,
    pub chrome_id: String,
    pub extra_ids: Vec<String>,
    pub auto_fill: bool,
    pub firefox_id: String,
    pub platform_supported: bool,
}

fn bridge_exe() -> Option<PathBuf> {
    let exe = std::env::current_exe().ok()?;
    let name = if cfg!(windows) { "yec-bridge.exe" } else { "yec-bridge" };
    Some(exe.parent()?.join(name))
}

struct Browser {
    name: &'static str,
    reg_key: &'static str,
    firefox: bool,
}

const BROWSERS: [Browser; 4] = [
    Browser { name: "Chrome", reg_key: r"Software\Google\Chrome\NativeMessagingHosts", firefox: false },
    Browser { name: "Edge", reg_key: r"Software\Microsoft\Edge\NativeMessagingHosts", firefox: false },
    Browser { name: "Brave", reg_key: r"Software\BraveSoftware\Brave-Browser\NativeMessagingHosts", firefox: false },
    Browser { name: "Firefox", reg_key: r"Software\Mozilla\NativeMessagingHosts", firefox: true },
];

#[cfg(windows)]
fn reg(args: &[&str]) -> bool {
    use std::os::windows::process::CommandExt;
    std::process::Command::new("reg")
        .args(args)
        .creation_flags(0x0800_0000)
        .output()
        .map(|o| o.status.success())
        .unwrap_or(false)
}

fn manifest_path(dir: &Path, firefox: bool) -> PathBuf {
    dir.join(if firefox { "native-host-firefox.json" } else { "native-host-chromium.json" })
}

#[tauri::command]
pub fn get_browser_bridge_status(state: State<'_, BridgeState>) -> BridgeStatus {
    let exe = bridge_exe();
    #[allow(unused_mut)]
    let mut hosts: Vec<HostRegistration> = Vec::new();
    for b in BROWSERS.iter() {
        #[cfg(windows)]
        let registered = reg(&["query", &format!(r"HKCU\{}\{}", b.reg_key, HOST_NAME)]);
        #[cfg(not(windows))]
        let registered = false;
        hosts.push(HostRegistration { browser: b.name.to_string(), registered });
    }
    BridgeStatus {
        enabled: state.enabled.load(Ordering::SeqCst),
        running: state.port.load(Ordering::SeqCst) != 0,
        bridge_found: exe.as_ref().is_some_and(|p| p.exists()),
        bridge_path: exe.map(|p| p.to_string_lossy().to_string()),
        hosts,
        chrome_id: CHROME_EXTENSION_ID.to_string(),
        auto_fill: state.auto_fill.load(Ordering::SeqCst),
        extra_ids: state.extra_ids.lock().map(|g| g.clone()).unwrap_or_default(),
        firefox_id: FIREFOX_EXTENSION_ID.to_string(),
        platform_supported: cfg!(windows),
    }
}

#[tauri::command]
pub fn set_browser_bridge(state: State<'_, BridgeState>, enabled: bool) -> Result<()> {
    state.enabled.store(enabled, Ordering::SeqCst);
    if !enabled {
        if let Ok(mut c) = state.key_pass.lock() {
            c.clear();
        }
        if let Ok(mut i) = state.index.lock() {
            i.clear();
        }
        if let Ok(mut g) = state.grants.lock() {
            g.clear();
        }
    }
    state.save()
}

/// Lets a login picked in the extension popup be filled without opening the YeCrypt window.
#[tauri::command]
pub fn set_browser_auto_fill(state: State<'_, BridgeState>, enabled: bool) -> Result<()> {
    state.auto_fill.store(enabled, Ordering::SeqCst);
    state.save()
}

/// Saves extra Chromium extension IDs (for example the one the Chrome Web Store gives a published
/// build). If the bridge is already registered, its manifest is rewritten so the browser accepts them.
#[tauri::command]
pub fn set_browser_extension_ids(state: State<'_, BridgeState>, ids: Vec<String>) -> Result<()> {
    let mut clean: Vec<String> = Vec::new();
    for raw in ids {
        let id = raw.trim().to_ascii_lowercase();
        if id.is_empty() || id == CHROME_EXTENSION_ID || clean.contains(&id) {
            continue;
        }
        if !valid_chrome_id(&id) {
            return Err(YeCryptError::InvalidPath(format!(
                "\"{}\" is not an extension ID. It is 32 letters, a to p, shown on chrome://extensions.",
                raw.trim()
            )));
        }
        clean.push(id);
    }
    if clean.len() > 10 {
        return Err(YeCryptError::InvalidPath("At most 10 extra IDs.".into()));
    }
    *state.extra_ids.lock().map_err(|_| YeCryptError::PqcError("ids lock".into()))? = clean;
    state.save()?;
    #[cfg(windows)]
    {
        let dir = state.dir.join("native-messaging");
        if manifest_path(&dir, false).exists() {
            if let Some(exe) = bridge_exe().filter(|p| p.exists()) {
                let origins: Vec<String> =
                    state.chrome_ids().iter().map(|id| format!("chrome-extension://{id}/")).collect();
                let chromium = json!({
                    "name": HOST_NAME,
                    "description": "YeCrypt browser bridge",
                    "path": exe.to_string_lossy(),
                    "type": "stdio",
                    "allowed_origins": origins,
                });
                std::fs::write(manifest_path(&dir, false), serde_json::to_string_pretty(&chromium).unwrap_or_default())?;
            }
        }
    }
    Ok(())
}

/// Writes the native messaging manifests and registers them for each browser (current user only).
#[tauri::command]
pub fn set_browser_hosts(state: State<'_, BridgeState>, install: bool) -> Result<()> {
    #[cfg(not(windows))]
    {
        let _ = (&state, install);
        Err(YeCryptError::InvalidPath("Browser registration is only available on Windows.".into()))
    }
    #[cfg(windows)]
    {
        let dir = state.dir.join("native-messaging");
        if install {
            let exe = bridge_exe().filter(|p| p.exists()).ok_or_else(|| {
                YeCryptError::InvalidPath("yec-bridge.exe was not found next to YeCrypt.".into())
            })?;
            std::fs::create_dir_all(&dir)?;
            let path = exe.to_string_lossy().to_string();
            let origins: Vec<String> =
                state.chrome_ids().iter().map(|id| format!("chrome-extension://{id}/")).collect();
            let chromium = json!({
                "name": HOST_NAME,
                "description": "YeCrypt browser bridge",
                "path": path,
                "type": "stdio",
                "allowed_origins": origins,
            });
            let firefox = json!({
                "name": HOST_NAME,
                "description": "YeCrypt browser bridge",
                "path": path,
                "type": "stdio",
                "allowed_extensions": [FIREFOX_EXTENSION_ID],
            });
            std::fs::write(manifest_path(&dir, false), serde_json::to_string_pretty(&chromium).unwrap_or_default())?;
            std::fs::write(manifest_path(&dir, true), serde_json::to_string_pretty(&firefox).unwrap_or_default())?;
        }
        for b in BROWSERS.iter() {
            let key = format!(r"HKCU\{}\{}", b.reg_key, HOST_NAME);
            if install {
                let file = manifest_path(&dir, b.firefox);
                reg(&["add", &key, "/ve", "/t", "REG_SZ", "/d", &file.to_string_lossy(), "/f"]);
            } else {
                reg(&["delete", &key, "/f"]);
            }
        }
        if !install {
            let _ = std::fs::remove_dir_all(&dir);
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn row(host: &str, service: &str) -> IndexRow {
        IndexRow {
            updated_at: String::new(),
            host: host.into(),
            service: service.into(),
            username: String::new(),
        }
    }

    #[test]
    fn extension_ids_are_validated() {
        assert!(valid_chrome_id(CHROME_EXTENSION_ID));
        assert!(!valid_chrome_id("short"));
        assert!(!valid_chrome_id("zzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzz"));
    }

    #[test]
    fn host_parsing_resists_tricks() {
        assert_eq!(host_of("https://Mail.Google.com/inbox?x=1").unwrap().0, "mail.google.com");
        assert_eq!(host_of("https://google.com@evil.com/").unwrap().0, "evil.com");
        assert_eq!(host_of("https://evil.com:8443/https://google.com").unwrap().0, "evil.com");
        assert!(page_host("javascript:alert(1)").is_none());
        assert!(page_host("data:text/html,x").is_none());
        assert!(host_of("file:///etc/passwd").is_none());
        assert!(!host_of("http://example.com").unwrap().1);
    }

    #[test]
    fn registrable_domain() {
        assert_eq!(registrable("mail.google.com"), "google.com");
        assert_eq!(registrable("www.bbc.co.uk"), "bbc.co.uk");
        assert_eq!(registrable("login.itau.com.br"), "itau.com.br");
        assert_eq!(registrable("192.168.0.1"), "192.168.0.1");
    }

    #[test]
    fn matching_is_strict_about_the_domain() {
        assert!(match_kind("accounts.google.com", &row("accounts.google.com", "Google")) == Some(MatchKind::Exact));
        assert!(match_kind("mail.google.com", &row("accounts.google.com", "Google")) == Some(MatchKind::Domain));
        assert!(match_kind("google.com.evil.com", &row("google.com", "Google")).is_none());
        assert!(match_kind("evilgoogle.com", &row("google.com", "Google")).is_none());
        // No saved address: only the name can match, and it is flagged as such.
        assert!(match_kind("github.com", &row("", "GitHub work")) == Some(MatchKind::Name));
        assert!(match_kind("example.com", &row("", "GitHub work")).is_none());
    }
}
