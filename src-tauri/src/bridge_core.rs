//! Standalone core of the browser extension bridge.
//!
//! This runs inside `yec-bridge`, the native messaging host the browser starts, so the extension
//! works without the YeCrypt window being open and is not locked when the window locks. The host
//! opens the vault files itself (like the `yec` CLI) and keeps its own session in memory:
//!
//! * The Master Lock passphrase is typed in the extension popup. It opens the vault (encryption at
//!   rest) or passes the Master Lock check, and starts a session. The passphrase is never stored.
//! * The session ends after an idle time chosen in the extension (or when the browser closes, which
//!   ends this process), on an explicit lock, and after too many wrong passphrases it pauses.
//! * Key passphrases are kept in memory for the session only.
//! * The site comes from the tab address the browser reports, never from the page.
//! * Reveals are appended to a side file that the app merges into the Access Report.

use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::sync::Mutex;
use std::time::{Duration, Instant};

use serde::{Deserialize, Serialize};
use serde_json::{json, Value};

use crate::access_log::AccessLog;
use crate::authenticator::AuthenticatorVault;
use crate::error::YeCryptError;
use crate::lock::MasterLockState;
use crate::passwords::PasswordVault;
use crate::portable::resolve_active_vault_dir;
use crate::vault::KeyVault;

pub const CFG_FILE: &str = "browser_bridge.json";

/// The Firefox add-on ID. There is no built-in Chromium ID: the extension has no fixed key, so the
/// browser gives it an ID of its own and the person adds it in Settings → Browser Extension.
pub const FIREFOX_EXTENSION_ID: &str = "yecrypt-bridge@yecrypt.app";

/// Default idle time of an extension session, in minutes.
const DEFAULT_IDLE_MINUTES: u64 = 15;
const MAX_IDLE_MINUTES: u64 = 24 * 60;

#[derive(Debug, Default, Serialize, Deserialize)]
pub struct Config {
    pub enabled: bool,
    /// Extension IDs added by the user, for example the one a store gives a published build.
    #[serde(default)]
    pub extra_ids: Vec<String>,
    /// Skip the Master Lock passphrase for logins and allow automatic fill on page load. It does
    /// not apply to a vault encrypted at rest: that one can't be read without the passphrase.
    #[serde(default)]
    pub auto_fill: bool,
}

pub fn load_config(app_data: &Path) -> Config {
    std::fs::read_to_string(app_data.join(CFG_FILE))
        .ok()
        .and_then(|s| serde_json::from_str(&s).ok())
        .unwrap_or_default()
}

/// A Chromium extension ID is 32 letters from a to p.
pub fn valid_chrome_id(id: &str) -> bool {
    id.len() == 32 && id.chars().all(|c| ('a'..='p').contains(&c))
}

pub fn allowed_chrome_ids(cfg: &Config) -> Vec<String> {
    cfg.extra_ids.iter().filter(|i| valid_chrome_id(i)).cloned().collect()
}

#[derive(Clone)]
struct IndexRow {
    updated_at: String,
    host: String,
    service: String,
    username: String,
}

// ───── site matching ─────

/// The host of the page the browser is on: it must be a real http(s) address.
pub fn page_host(url: &str) -> Option<(String, bool)> {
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

pub fn is_local(host: &str) -> bool {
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


// ───── session ─────

#[derive(Default)]
struct Session {
    unlocked: bool,
    last: Option<Instant>,
    /// `None`: no idle limit, the session lasts until the browser (this process) closes.
    idle: Option<Duration>,
    /// Passphrases of keys, remembered for the session.
    key_pass: HashMap<String, String>,
    fails: (u32, Option<Instant>),
    index: HashMap<String, IndexRow>,
}

impl Session {
    fn end(&mut self, dir: &Path) {
        self.unlocked = false;
        self.last = None;
        self.key_pass.clear();
        self.index.clear();
        crate::at_rest::lock_memory(dir);
    }
}

pub struct Host {
    app_data: PathBuf,
    sess: Mutex<Session>,
}

/// What is needed to read the vault for one request. The files are read fresh each time, so what
/// the app saved in the meantime is seen.
struct Ctx {
    dir: PathBuf,
    passwords: PasswordVault,
    vault: KeyVault,
    auth: Option<AuthenticatorVault>,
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

fn flag(req: &Value, k: &str) -> bool {
    req.get(k).and_then(Value::as_bool).unwrap_or(false)
}

impl Host {
    pub fn new(app_data: PathBuf) -> Self {
        Self { app_data, sess: Mutex::new(Session::default()) }
    }

    /// Ends the session: the vault key and every remembered passphrase are dropped.
    pub fn close(&self) {
        if let Ok(mut s) = self.sess.lock() {
            let (dir, _, _) = resolve_active_vault_dir(&self.app_data);
            s.end(&dir);
        }
    }

    pub fn handle(&self, origin: &str, req: &Value) -> Value {
        let Ok(mut s) = self.sess.lock() else { return err("The browser bridge is not ready.") };
        let cfg = load_config(&self.app_data);
        let allowed = allowed_chrome_ids(&cfg).iter().any(|id| origin == format!("chrome-extension://{id}/"))
            || origin == FIREFOX_EXTENSION_ID;
        if !allowed {
            return err("This extension is not allowed to talk to YeCrypt.");
        }
        if !cfg.enabled {
            return err("Browser access is switched off in YeCrypt (Settings → Browser Extension).");
        }

        let (dir, mode, _) = resolve_active_vault_dir(&self.app_data);
        let decoy = mode == "profile:decoy";
        let lock_dir = if decoy { self.app_data.clone() } else { dir.clone() };

        // Idle timeout of the session.
        if s.unlocked {
            if let (Some(idle), Some(last)) = (s.idle, s.last) {
                if last.elapsed() >= idle {
                    s.end(&dir);
                }
            }
        }

        let op = req.get("op").and_then(Value::as_str).unwrap_or("");
        if op == "lock" {
            s.end(&dir);
            return json!({ "ok": true });
        }

        let at_rest = crate::at_rest::is_enabled(&dir);
        let lock = MasterLockState::load(lock_dir).ok();
        let lock_on = lock.as_ref().and_then(|l| l.status().ok()).is_some_and(|st| st.enabled);
        // Without encryption at rest, "skip the passphrase" lets the Master Lock check be skipped.
        let gated = at_rest || (lock_on && !cfg.auto_fill);
        if s.unlocked && at_rest && !crate::at_rest::is_unlocked(&dir) {
            s.end(&dir);
        }
        let open = !gated || s.unlocked;

        match op {
            "ping" => json!({ "ok": true, "locked": !open, "gated": gated }),
            "list" | "fill" | "save" => {
                let auto = flag(req, "auto");
                if !open {
                    if auto {
                        return err("YeCrypt is locked. Open the extension popup once to unlock it.");
                    }
                    let Some(pass) = str_field(req, "masterPass", 1024) else {
                        return need("master", "Enter your Master Lock passphrase to unlock YeCrypt.");
                    };
                    if let Err(v) = self.unlock(&mut s, &dir, at_rest, decoy, lock.as_ref(), pass, req) {
                        return v;
                    }
                }
                if let Some(minutes) = req.get("sessionMinutes").and_then(Value::as_u64) {
                    s.idle = (minutes > 0).then(|| Duration::from_secs(minutes.min(MAX_IDLE_MINUTES) * 60));
                } else if s.unlocked && s.last.is_none() {
                    s.idle = Some(Duration::from_secs(DEFAULT_IDLE_MINUTES * 60));
                }
                if gated {
                    s.last = Some(Instant::now());
                }
                let Some(ctx) = open_ctx(&dir) else { return err("Could not read the vault.") };
                match op {
                    "list" => op_list(&mut s, &ctx, req),
                    "save" => op_save(&mut s, &ctx, req, decoy),
                    _ => op_fill(&mut s, &ctx, &cfg, req),
                }
            }
            _ => err("Unknown request."),
        }
    }

    /// Checks the Master Lock passphrase, with a short pause after repeated mistakes, and starts the
    /// session. With encryption at rest the passphrase is what opens the vault.
    #[allow(clippy::too_many_arguments)]
    fn unlock(
        &self,
        s: &mut Session,
        dir: &Path,
        at_rest: bool,
        decoy: bool,
        lock: Option<&MasterLockState>,
        pass: &str,
        req: &Value,
    ) -> std::result::Result<(), Value> {
        if let Some(since) = s.fails.1 {
            if s.fails.0 >= 5 && since.elapsed() < Duration::from_secs(60) {
                return Err(err("Too many wrong passphrases. Wait a minute."));
            }
            if since.elapsed() >= Duration::from_secs(60) {
                s.fails = (0, None);
            }
        }
        let ok = if at_rest {
            crate::at_rest::unlock(dir, "passphrase", pass.as_bytes()).is_ok()
        } else {
            lock.is_some_and(|l| l.check_passphrase(pass).is_ok() || (decoy && l.check_decoy(pass)))
        };
        if !ok {
            s.fails.0 += 1;
            s.fails.1 = Some(Instant::now());
            AccessLog::append_external(dir, "unlock", "", "Browser extension", "failed");
            return Err(need("master", "That Master Lock passphrase is wrong."));
        }
        s.fails = (0, None);
        s.unlocked = true;
        s.last = Some(Instant::now());
        let minutes = req.get("sessionMinutes").and_then(Value::as_u64).unwrap_or(DEFAULT_IDLE_MINUTES);
        s.idle = (minutes > 0).then(|| Duration::from_secs(minutes.min(MAX_IDLE_MINUTES) * 60));
        Ok(())
    }
}

fn open_ctx(dir: &Path) -> Option<Ctx> {
    let passwords = PasswordVault::load(dir.to_path_buf()).ok()?;
    let vault = KeyVault::load(dir.to_path_buf()).ok()?;
    let auth_path = dir.join("authenticator_vault.json");
    let auth = if auth_path.exists() { AuthenticatorVault::load_or_init(auth_path).ok() } else { None };
    Some(Ctx { dir: dir.to_path_buf(), passwords, vault, auth })
}

// ───── the index of logins by site ─────

enum IndexError {
    NeedKey { id: String, label: String, wrong: bool },
    Other(String),
}

/// Makes sure every entry readable with the passphrases we have is in the in-memory index. Entries
/// are encrypted, so each is opened once, in parallel; only site, name and user are kept.
fn ensure_index(s: &mut Session, ctx: &Ctx, supplied: Option<(&str, &str)>) -> std::result::Result<(), IndexError> {
    let other = |e: YeCryptError| IndexError::Other(e.to_string());
    let pw = ctx.passwords.clone();
    let records = pw.snapshot().map_err(other)?;

    let mut keys: HashMap<String, crate::crypto::pqc::StoredKeyRecord> = HashMap::new();
    let mut passes: HashMap<String, String> = HashMap::new();
    for r in &records {
        if keys.contains_key(&r.key_id) {
            continue;
        }
        let Ok(k) = ctx.vault.get(&r.key_id) else { continue };
        if k.has_passphrase {
            let cached = s.key_pass.get(&r.key_id).cloned();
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

    let todo: Vec<_> = records
        .iter()
        .filter(|r| keys.contains_key(&r.key_id))
        .filter(|r| s.index.get(&r.id).is_none_or(|row| row.updated_at != r.updated_at))
        .cloned()
        .collect();
    if todo.is_empty() {
        return Ok(());
    }

    let threads = std::thread::available_parallelism().map(|n| n.get()).unwrap_or(2).clamp(1, 8);
    let chunk = todo.len().div_ceil(threads).max(1);
    let mut rows: Vec<(String, IndexRow)> = Vec::new();
    // Per key: (opened, failed), to tell a wrong passphrase from entries with their own passphrase.
    let mut tally: HashMap<String, (usize, usize)> = HashMap::new();
    std::thread::scope(|sc| {
        let handles: Vec<_> = todo
            .chunks(chunk)
            .map(|part| {
                let (keys, passes, pw) = (&keys, &passes, &pw);
                sc.spawn(move || {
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
    for (key_id, p) in &passes {
        if tally.get(key_id).is_some_and(|(opened, _)| *opened > 0) {
            s.key_pass.insert(key_id.clone(), p.clone());
        }
    }
    for (id, row) in rows {
        s.index.insert(id, row);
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
    s: &Session,
    records: &[crate::passwords::EncryptedPasswordRecord],
    host: &str,
) -> Vec<(MatchKind, LoginCandidate)> {
    let idx = &s.index;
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

fn op_list(s: &mut Session, ctx: &Ctx, req: &Value) -> Value {
    let url = req.get("url").and_then(Value::as_str).unwrap_or("");
    let Some((host, secure)) = page_host(url) else { return err("This page can't be filled.") };
    // A 2FA code field only needs the authenticator accounts, so no key passphrase is asked.
    let logins: Vec<LoginCandidate> = if flag(req, "otpOnly") {
        Vec::new()
    } else {
        let supplied = str_field(req, "keyId", 64).zip(str_field(req, "keyPass", 1024));
        if let Err(e) = ensure_index(s, ctx, supplied) {
            return index_error(e);
        }
        let Ok(records) = ctx.passwords.snapshot() else { return err("Could not read the vault.") };
        collect_logins(s, &records, &host).into_iter().map(|(_, l)| l).collect()
    };
    json!({
        "ok": true,
        "host": host,
        "insecure": !secure && !is_local(&host),
        "logins": logins,
        "otp": ctx.auth.as_ref().map(|a| collect_otp(a, &host)).unwrap_or_default(),
        "needsMaster": false,
    })
}

/// `https://host[:port]` of a page address: what is stored as the login's site.
fn origin_of(url: &str) -> String {
    let url = url.trim();
    let (scheme, rest) = url.split_once("://").unwrap_or(("https", url));
    let authority = rest.split(['/', '?', '#']).next().unwrap_or("");
    let host_port = authority.rsplit('@').next().unwrap_or("");
    format!("{}://{}", scheme.to_ascii_lowercase(), host_port.to_ascii_lowercase())
}

/// A readable name for a site that was saved without one: `mail.google.com` becomes `Google`.
fn default_service(host: &str) -> String {
    let label = registrable(host).split('.').next().unwrap_or("").to_string();
    let mut c = label.chars();
    match c.next() {
        Some(f) => f.to_uppercase().collect::<String>() + c.as_str(),
        None => host.to_string(),
    }
}

/// Saves the login typed on a site, or updates the password of one that is already saved.
fn op_save(s: &mut Session, ctx: &Ctx, req: &Value, decoy: bool) -> Value {
    if decoy {
        return err("Saving is not available in this vault.");
    }
    let url = req.get("url").and_then(Value::as_str).unwrap_or("");
    let Some((host, secure)) = page_host(url) else { return err("This page can't be saved.") };
    if !secure && !is_local(&host) && !flag(req, "insecureOk") {
        return need("insecure", "This page is not using HTTPS. Save the login anyway?");
    }
    let Some(password) = str_field(req, "password", 4096) else { return err("Enter a password.") };
    let username = req.get("username").and_then(Value::as_str).unwrap_or("").trim();
    if username.len() > 320 {
        return err("That username is too long.");
    }
    let service = str_field(req, "service", 120).map(|v| v.trim().to_string()).filter(|v| !v.is_empty()).unwrap_or_else(|| default_service(&host));

    // Is this login already saved? Reading the saved ones may need a key passphrase.
    let supplied = str_field(req, "keyId", 64).zip(str_field(req, "keyPass", 1024));
    if let Err(e) = ensure_index(s, ctx, supplied) {
        return index_error(e);
    }
    let Ok(records) = ctx.passwords.snapshot() else { return err("Could not read the vault.") };
    let same_user = |l: &LoginCandidate| l.username.trim().eq_ignore_ascii_case(username);
    let existing = collect_logins(s, &records, &host)
        .into_iter()
        .find(|(k, l)| *k != MatchKind::Name && same_user(l))
        .map(|(_, l)| l);

    let (id_opt, key, service, url_saved, category, notes) = if let Some(l) = existing {
        let Ok(key) = ctx.vault.get(&l.key_id) else { return err("Key not found.") };
        let key_pass = if key.has_passphrase { s.key_pass.get(&l.key_id).cloned() } else { None };
        let Ok(old) = ctx.passwords.decrypt_entry(&l.id, &key, key_pass.as_deref(), "") else {
            return err("Could not open the saved login.");
        };
        if old.password == password {
            return json!({ "ok": true, "saved": false, "unchanged": true, "service": old.service });
        }
        if !flag(req, "overwrite") {
            return need(
                "overwrite",
                &format!("A login for {} on {host} is already saved with another password. Replace it?", if username.is_empty() { "this account" } else { username }),
            );
        }
        let url = if old.url.is_empty() { origin_of(url) } else { old.url.clone() };
        (Some(l.id), key, old.service, url, old.category, old.notes)
    } else {
        let keys = ctx.vault.list().unwrap_or_default();
        let chosen = match str_field(req, "keyId", 64).filter(|id| keys.iter().any(|k| k.id == *id)) {
            Some(id) => id.to_string(),
            None => match keys.as_slice() {
                [] => return err("Create a key in YeCrypt first (PQC Key Vault)."),
                [one] => one.id.clone(),
                many => {
                    // The key most of the saved logins use, else ask.
                    let mut count: HashMap<&str, usize> = HashMap::new();
                    for r in &records {
                        *count.entry(r.key_id.as_str()).or_default() += 1;
                    }
                    match many.iter().filter_map(|k| count.get(k.id.as_str()).map(|n| (n, &k.id))).max() {
                        Some((_, id)) => id.clone(),
                        None => {
                            let list: Vec<Value> = many.iter().map(|k| json!({ "id": k.id, "label": k.label })).collect();
                            return json!({ "ok": false, "need": "pickKey", "error": "Which key should protect this login?", "keys": list });
                        }
                    }
                }
            },
        };
        let Ok(key) = ctx.vault.get(&chosen) else { return err("Key not found.") };
        (None, key, service, origin_of(url), "Login".to_string(), String::new())
    };

    let updated = id_opt.is_some();
    match ctx.passwords.save_entry(&key, "", id_opt, &service, username, password, &url_saved, &category, &notes) {
        Ok(meta) => {
            s.index.remove(&meta.id);
            json!({ "ok": true, "saved": true, "updated": updated, "service": service })
        }
        Err(e) => err(&format!("Could not save: {e}")),
    }
}

fn op_fill(s: &mut Session, ctx: &Ctx, cfg: &Config, req: &Value) -> Value {
    let url = req.get("url").and_then(Value::as_str).unwrap_or("");
    let Some((host, secure)) = page_host(url) else { return err("This page can't be filled.") };
    let auto = flag(req, "auto");
    let insecure = !secure && !is_local(&host);
    if auto && !cfg.auto_fill {
        return err("Automatic fill is off in YeCrypt (Settings → Browser Extension).");
    }
    if auto && insecure {
        return err("This page is not using HTTPS, so it is not filled automatically.");
    }
    if insecure && !flag(req, "insecureOk") {
        return need("insecure", "This page is not using HTTPS. Anyone on the network could read what you fill in.");
    }

    // Only a 2FA code: no login is opened, so no key passphrase is needed.
    if flag(req, "otpOnly") {
        if auto {
            return err("2FA codes are not filled automatically.");
        }
        let Some(auth) = ctx.auth.as_ref() else { return err("There is no 2FA account in this vault.") };
        let otps = collect_otp(auth, &host);
        let Some(otp) = str_field(req, "otpId", 64).and_then(|id| otps.iter().find(|o| o.id == id)) else {
            return err("That 2FA account does not belong to this site.");
        };
        let code = auth.list_codes(None).ok().and_then(|v| v.into_iter().find(|c| c.id == otp.id).map(|c| c.code));
        let Some(code) = code else { return err("Could not read that 2FA code.") };
        AccessLog::append_external(&ctx.dir, "otp", &otp.id, &format!("{} (browser: {})", otp.issuer, host), "reveal");
        return json!({ "ok": true, "username": "", "password": "", "totp": code });
    }

    let supplied = str_field(req, "keyId", 64).zip(str_field(req, "keyPass", 1024));
    if let Err(e) = ensure_index(s, ctx, supplied) {
        // In automatic mode nobody is there to type a passphrase.
        return if auto { err("A key needs its passphrase. Open the YeCrypt popup once to unlock it.") } else { index_error(e) };
    }
    let Ok(records) = ctx.passwords.snapshot() else { return err("Could not read the vault.") };
    let matches = collect_logins(s, &records, &host);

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
        if *kind == MatchKind::Name && !flag(req, "weakOk") {
            return need("weak", "This login matched by name only, with no saved address for this site.");
        }
        id.to_string()
    };

    let Some(rec) = records.iter().find(|r| r.id == entry_id) else { return err("Password entry not found.") };
    let Ok(key) = ctx.vault.get(&rec.key_id) else { return err("Key not found.") };
    let key_pass = if key.has_passphrase { s.key_pass.get(&rec.key_id).cloned() } else { None };
    let Ok(entry) = ctx.passwords.decrypt_entry(&entry_id, &key, key_pass.as_deref(), "") else {
        return err("Could not open that login.");
    };

    let otps = ctx.auth.as_ref().map(|a| collect_otp(a, &host)).unwrap_or_default();
    let otp_id = if auto {
        if otps.len() == 1 { Some(otps[0].id.clone()) } else { None }
    } else {
        str_field(req, "otpId", 64).filter(|id| otps.iter().any(|o| o.id == *id)).map(str::to_string)
    };
    let totp = otp_id.and_then(|id| {
        ctx.auth.as_ref()?.list_codes(None).ok()?.into_iter().find(|c| c.id == id).map(|c| c.code)
    });

    AccessLog::append_external(&ctx.dir, "password", &entry.id, &format!("{} (browser: {})", entry.service, host), "reveal");
    json!({ "ok": true, "username": entry.username, "password": entry.password, "totp": totp })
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
        assert!(valid_chrome_id("iomjhinjnpbleppaceaoocdncchjhicp"));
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

    fn temp(tag: &str) -> PathBuf {
        let d = std::env::temp_dir().join(format!("yec-bridge-{tag}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(&d).unwrap();
        d
    }

    const ORIGIN: &str = "chrome-extension://iomjhinjnpbleppaceaoocdncchjhicp/";

    #[test]
    fn works_on_its_own_with_its_own_session() {
        let dir = temp("standalone");
        std::fs::write(dir.join(CFG_FILE), r#"{"enabled":true,"extra_ids":["iomjhinjnpbleppaceaoocdncchjhicp"]}"#).unwrap();
        let kp = crate::crypto::pqc::generate_hybrid_keypair("K", None).unwrap();
        let vault = KeyVault::load(dir.clone()).unwrap();
        vault.add(kp.clone()).unwrap();
        let pw = PasswordVault::load(dir.clone()).unwrap();
        pw.save_entry(&kp, "", None, "Example", "alice", "Secret-Pass-1", "https://example.com/login", "Login", "")
            .unwrap();
        // Encrypted at rest, then the app "closes": nothing is unlocked any more.
        crate::at_rest::enroll(&dir, "correct horse battery").unwrap();
        crate::at_rest::lock_memory(&dir);

        let host = Host::new(dir.clone());
        let list = |h: &Host, extra: Value| {
            let mut r = json!({ "op": "list", "url": "https://example.com/login" });
            r.as_object_mut().unwrap().extend(extra.as_object().unwrap().clone());
            h.handle(ORIGIN, &r)
        };

        // A wrong extension, and the vault locked: nothing is revealed.
        assert_eq!(host.handle("chrome-extension://aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa/", &json!({"op":"ping"}))["ok"], false);
        assert_eq!(list(&host, json!({}))["need"], "master");
        let wrong = list(&host, json!({ "masterPass": "nope nope nope" }));
        assert_eq!(wrong["need"], "master");
        assert!(dir.join("access_failed_ext.json").exists(), "a failed unlock is recorded");

        let ok = list(&host, json!({ "masterPass": "correct horse battery", "sessionMinutes": 30 }));
        assert_eq!(ok["ok"], true, "{ok}");
        assert_eq!(ok["logins"].as_array().unwrap().len(), 1);
        let id = ok["logins"][0]["id"].as_str().unwrap().to_string();

        // The session is the host's own: no passphrase is needed again.
        let fill = host.handle(ORIGIN, &json!({ "op": "fill", "url": "https://example.com/login", "entryId": id }));
        assert_eq!(fill["password"], "Secret-Pass-1", "{fill}");
        // A login for another site is refused.
        let other = host.handle(ORIGIN, &json!({ "op": "fill", "url": "https://evil.com/", "entryId": id }));
        assert_eq!(other["ok"], false);

        // The reveal and the failed unlock reach the app's Access Report.
        let log = AccessLog::load(dir.clone()).unwrap();
        let events = log.events_within(1);
        assert!(events.iter().any(|e| e.kind == "password" && e.action == "reveal" && e.label.contains("example.com")));
        assert!(events.iter().any(|e| e.kind == "unlock" && e.action == "failed"));
        assert!(!dir.join("access_external.json").exists());

        // Saving a new login, then a changed password for it.
        let save = |h: &Host, extra: Value| {
            let mut r = json!({ "op": "save", "url": "https://shop.test.org/signin", "username": "bob@x.com", "password": "First-Pw-1" });
            r.as_object_mut().unwrap().extend(extra.as_object().unwrap().clone());
            h.handle(ORIGIN, &r)
        };
        let saved = save(&host, json!({ "service": "Shop" }));
        assert_eq!(saved["saved"], true, "{saved}");
        assert_eq!(save(&host, json!({}))["unchanged"], true, "same password is not saved twice");
        let changed = save(&host, json!({ "password": "Second-Pw-2" }));
        assert_eq!(changed["need"], "overwrite", "{changed}");
        let replaced = save(&host, json!({ "password": "Second-Pw-2", "overwrite": true }));
        assert_eq!(replaced["updated"], true, "{replaced}");
        let shop = host.handle(ORIGIN, &json!({ "op": "list", "url": "https://shop.test.org/" }));
        assert_eq!(shop["logins"].as_array().unwrap().len(), 1);
        let sid = shop["logins"][0]["id"].as_str().unwrap().to_string();
        let got = host.handle(ORIGIN, &json!({ "op": "fill", "url": "https://shop.test.org/", "entryId": sid }));
        assert_eq!(got["password"], "Second-Pw-2");
        assert_eq!(got["username"], "bob@x.com");

        // Locking ends the session; the vault needs the passphrase again.
        assert_eq!(host.handle(ORIGIN, &json!({ "op": "lock" }))["ok"], true);
        assert!(!crate::at_rest::is_unlocked(&dir));
        assert_eq!(list(&host, json!({}))["need"], "master");
        let _ = std::fs::remove_dir_all(&dir);
    }
}
