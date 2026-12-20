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
use crate::vault_items::{VaultItemFields, VaultItemKind, VaultItemVault};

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
    category: String,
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

/// Look-alike letters people mistake for each other, folded to one form.
fn skeleton(label: &str) -> String {
    let mut s: String = label
        .chars()
        .filter(|c| *c != '-')
        .map(|c| match c {
            '0' => 'o',
            '1' | 'i' | '|' => 'l',
            '3' => 'e',
            '5' => 's',
            '$' => 's',
            c => c,
        })
        .collect();
    s = s.replace("rn", "m").replace("vv", "w");
    s
}

fn edit_distance(a: &str, b: &str) -> usize {
    let a: Vec<char> = a.chars().collect();
    let b: Vec<char> = b.chars().collect();
    let mut prev: Vec<usize> = (0..=b.len()).collect();
    for (i, ca) in a.iter().enumerate() {
        let mut cur = vec![i + 1];
        for (j, cb) in b.iter().enumerate() {
            cur.push((prev[j] + usize::from(ca != cb)).min(prev[j + 1] + 1).min(cur[j] + 1));
        }
        prev = cur;
    }
    prev[b.len()]
}

/// True when `page` is a different site than `saved` that is easy to mistake for it: the same name
/// on another ending (`paypal.co`), swapped look-alike letters (`paypa1.com`, `rnicrosoft.com`), one
/// letter more, less or different (`gooogle.com`), or an international (xn--) lookalike.
fn looks_like(page: &str, saved: &str) -> bool {
    let (p, s) = (registrable(page), registrable(saved));
    if p == s || s.is_empty() || p.is_empty() {
        return false;
    }
    if p.split('.').any(|l| l.starts_with("xn--")) {
        // Not exact, and written with look-alike characters from another alphabet.
        return true;
    }
    let (pl, pt) = p.split_once('.').unwrap_or((&p, ""));
    let (sl, st) = s.split_once('.').unwrap_or((&s, ""));
    if pl == sl {
        return pt != st; // same name, another ending
    }
    if sl.len() < 4 {
        return false; // short names would flag too much
    }
    if pt == st && (skeleton(pl) == skeleton(sl) || edit_distance(pl, sl) == 1) {
        return true;
    }
    false
}

/// Saved sites that the page may be imitating. Only asked when nothing matches the page, because that
/// is when a fake login page is most dangerous.
fn lookalikes(s: &Session, host: &str) -> Vec<String> {
    let mut out: Vec<String> = Vec::new();
    for row in s.index.values().filter(|r| r.category != crate::passkey::CATEGORY) {
        let entry = row.host.strip_prefix("www.").unwrap_or(&row.host);
        if !entry.is_empty() && looks_like(host, entry) {
            let r = registrable(entry);
            if !out.contains(&r) {
                out.push(r);
            }
        }
        if out.len() >= 3 {
            break;
        }
    }
    out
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
    /// When this session was unlocked, in ms since 1970 (compared with the panic shortcut's stamp).
    started_ms: u128,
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
    vault_items: Option<VaultItemVault>,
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

        // The panic shortcut in the app ends every extension session that began before it.
        if s.unlocked && crate::panic_hotkey::read_stamp(&self.app_data) > s.started_ms {
            s.end(&dir);
        }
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
            "list" | "fill" | "save" | "passkey_list" | "passkey_get" | "passkey_create" | "list_items" | "fill_item" => {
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
                    "passkey_list" => op_passkey_list(&mut s, &ctx, req, decoy),
                    "passkey_get" => op_passkey_get(&mut s, &ctx, req, decoy),
                    "passkey_create" => op_passkey_create(&mut s, &ctx, req, decoy),
                    "list_items" => op_list_items(&mut s, &ctx, req),
                    "fill_item" => op_fill_item(&mut s, &ctx, req),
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
        s.started_ms = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_millis())
            .unwrap_or(0);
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
    let items_path = dir.join("vault_items.json");
    let vault_items = if items_path.exists() { VaultItemVault::load(dir.to_path_buf()).ok() } else { None };
    Some(Ctx { dir: dir.to_path_buf(), passwords, vault, auth, vault_items })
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
                                        category: d.category.clone(),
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
        if row.category == crate::passkey::CATEGORY {
            continue;
        }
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
    let lookalike = if logins.iter().any(|l| l.kind != "name") { Vec::new() } else { lookalikes(s, &host) };
    json!({
        "ok": true,
        "host": host,
        "lookalike": lookalike,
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
/// The key that will protect a new item: the one asked for, the only one, the one most items use, or
/// a question to the person.
fn pick_key(
    ctx: &Ctx,
    req: &Value,
    records: &[crate::passwords::EncryptedPasswordRecord],
) -> std::result::Result<crate::crypto::pqc::StoredKeyRecord, Value> {
    let keys = ctx.vault.list().unwrap_or_default();
    let chosen = match str_field(req, "keyId", 64).filter(|id| keys.iter().any(|k| k.id == *id)) {
        Some(id) => id.to_string(),
        None => match keys.as_slice() {
            [] => return Err(err("Create a key in YeCrypt first (PQC Key Vault).")),
            [one] => one.id.clone(),
            many => {
                let mut count: HashMap<&str, usize> = HashMap::new();
                for r in records {
                    *count.entry(r.key_id.as_str()).or_default() += 1;
                }
                match many.iter().filter_map(|k| count.get(k.id.as_str()).map(|n| (n, &k.id))).max() {
                    Some((_, id)) => id.clone(),
                    None => {
                        let list: Vec<Value> = many.iter().map(|k| json!({ "id": k.id, "label": k.label })).collect();
                        return Err(json!({ "ok": false, "need": "pickKey", "error": "Which key should protect this login?", "keys": list }));
                    }
                }
            }
        },
    };
    ctx.vault.get(&chosen).map_err(|_| err("Key not found."))
}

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
        let key = match pick_key(ctx, req, &records) {
            Ok(k) => k,
            Err(v) => return v,
        };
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

// ───── passkeys ─────

/// What the vault keeps for one passkey, as the "password" of its record.
struct StoredPasskey {
    credential_id: String,
    secret: Vec<u8>,
    user_handle: String,
}

fn parse_passkey(secret_json: &str) -> Option<StoredPasskey> {
    let v: Value = serde_json::from_str(secret_json).ok()?;
    Some(StoredPasskey {
        credential_id: v.get("cred")?.as_str()?.to_string(),
        secret: crate::passkey::unb64u(v.get("sk")?.as_str()?)?,
        user_handle: v.get("uh").and_then(Value::as_str).unwrap_or("").to_string(),
    })
}

/// Page address, origin and relying party ID of a passkey request, checked.
fn passkey_scope(req: &Value) -> std::result::Result<(String, String, String), Value> {
    let url = req.get("url").and_then(Value::as_str).unwrap_or("");
    let Some((host, secure)) = page_host(url) else { return Err(err("This page can't use a passkey.")) };
    if !secure && !is_local(&host) {
        return Err(err("Passkeys only work on HTTPS pages."));
    }
    let rp_id = str_field(req, "rpId", 253).map(str::to_ascii_lowercase).unwrap_or_else(|| host.clone());
    if !crate::passkey::rp_id_ok(&rp_id, &host, &registrable(&host)) {
        return Err(err("This site is not allowed to use that passkey domain."));
    }
    Ok((host, origin_of(url), rp_id))
}

fn string_list(req: &Value, k: &str) -> Vec<String> {
    req.get(k)
        .and_then(Value::as_array)
        .map(|a| a.iter().filter_map(Value::as_str).filter(|v| v.len() <= 1400).take(64).map(str::to_string).collect())
        .unwrap_or_default()
}

/// Opens a stored passkey record that belongs to `rp_id`.
fn open_passkey(s: &Session, ctx: &Ctx, record_id: &str, rp_id: &str) -> Option<(String, StoredPasskey)> {
    let row = s.index.get(record_id)?;
    if row.category != crate::passkey::CATEGORY || row.host != rp_id {
        return None;
    }
    let rec = ctx.passwords.snapshot().ok()?.into_iter().find(|r| r.id == record_id)?;
    let key = ctx.vault.get(&rec.key_id).ok()?;
    let key_pass = if key.has_passphrase { s.key_pass.get(&rec.key_id).cloned() } else { None };
    let entry = ctx.passwords.decrypt_entry(record_id, &key, key_pass.as_deref(), "").ok()?;
    parse_passkey(&entry.password).map(|p| (entry.service, p))
}

fn op_passkey_list(s: &mut Session, ctx: &Ctx, req: &Value, decoy: bool) -> Value {
    let (_, origin, rp_id) = match passkey_scope(req) {
        Ok(v) => v,
        Err(e) => return e,
    };
    if decoy {
        return json!({ "ok": true, "rpId": rp_id, "origin": origin, "passkeys": [] });
    }
    let supplied = str_field(req, "keyId", 64).zip(str_field(req, "keyPass", 1024));
    if let Err(e) = ensure_index(s, ctx, supplied) {
        return index_error(e);
    }
    let Ok(records) = ctx.passwords.snapshot() else { return err("Could not read the vault.") };
    let allow = string_list(req, "allow");
    let mut out: Vec<Value> = Vec::new();
    for r in &records {
        let Some(row) = s.index.get(&r.id) else { continue };
        if row.category != crate::passkey::CATEGORY || row.host != rp_id {
            continue;
        }
        // The site may list the credentials it accepts.
        if !allow.is_empty() && !open_passkey(s, ctx, &r.id, &rp_id).is_some_and(|(_, p)| allow.contains(&p.credential_id)) {
            continue;
        }
        out.push(json!({ "id": r.id, "service": row.service, "username": row.username }));
    }
    json!({ "ok": true, "rpId": rp_id, "origin": origin, "passkeys": out })
}

fn op_passkey_get(s: &mut Session, ctx: &Ctx, req: &Value, decoy: bool) -> Value {
    if decoy {
        return err("No passkey for this site.");
    }
    let (host, origin, rp_id) = match passkey_scope(req) {
        Ok(v) => v,
        Err(e) => return e,
    };
    let Some(challenge) = str_field(req, "challenge", 1400).filter(|c| crate::passkey::unb64u(c).is_some()) else {
        return err("The site sent no challenge.");
    };
    let Some(id) = str_field(req, "entryId", 64) else { return err("Pick a passkey.") };
    let supplied = str_field(req, "keyId", 64).zip(str_field(req, "keyPass", 1024));
    if let Err(e) = ensure_index(s, ctx, supplied) {
        return index_error(e);
    }
    let Some((service, pk)) = open_passkey(s, ctx, id, &rp_id) else { return err("That passkey does not belong to this site.") };
    let auth = crate::passkey::auth_data(&rp_id, None);
    let client = crate::passkey::client_data_json("webauthn.get", challenge, &origin);
    let Some(sig) = crate::passkey::sign(&pk.secret, &auth, &client) else { return err("Could not sign with that passkey.") };
    AccessLog::append_external(&ctx.dir, "password", id, &format!("Passkey {service} (browser: {host})"), "reveal");
    json!({
        "ok": true,
        "credentialId": pk.credential_id,
        "clientDataJSON": crate::passkey::b64u(client.as_bytes()),
        "authenticatorData": crate::passkey::b64u(&auth),
        "signature": crate::passkey::b64u(&sig),
        "userHandle": pk.user_handle,
    })
}

fn op_passkey_create(s: &mut Session, ctx: &Ctx, req: &Value, decoy: bool) -> Value {
    if decoy {
        return err("Saving is not available in this vault.");
    }
    let (host, origin, rp_id) = match passkey_scope(req) {
        Ok(v) => v,
        Err(e) => return e,
    };
    let Some(challenge) = str_field(req, "challenge", 1400).filter(|c| crate::passkey::unb64u(c).is_some()) else {
        return err("The site sent no challenge.");
    };
    let handle = str_field(req, "userHandle", 200).filter(|h| crate::passkey::unb64u(h).is_some_and(|b| !b.is_empty() && b.len() <= 64));
    let Some(user_handle) = handle else { return err("The site sent no user ID.") };
    let username = req.get("username").and_then(Value::as_str).unwrap_or("").trim();
    if username.len() > 320 {
        return err("That username is too long.");
    }
    let supplied = str_field(req, "keyId", 64).zip(str_field(req, "keyPass", 1024));
    if let Err(e) = ensure_index(s, ctx, supplied) {
        return index_error(e);
    }
    let Ok(records) = ctx.passwords.snapshot() else { return err("Could not read the vault.") };

    // The site may name passkeys the person already has, so one is not made twice.
    let exclude = string_list(req, "exclude");
    if !exclude.is_empty() {
        for r in &records {
            if s.index.get(&r.id).is_some_and(|row| row.category == crate::passkey::CATEGORY && row.host == rp_id)
                && open_passkey(s, ctx, &r.id, &rp_id).is_some_and(|(_, p)| exclude.contains(&p.credential_id))
            {
                return json!({ "ok": false, "exists": true, "error": "You already have a passkey for this account." });
            }
        }
    }

    let key = match pick_key(ctx, req, &records) {
        Ok(k) => k,
        Err(v) => return v,
    };
    let nk = crate::passkey::new_key();
    let credential_id = crate::passkey::b64u(&nk.credential_id);
    let stored = json!({
        "v": 1,
        "cred": credential_id,
        "sk": crate::passkey::b64u(&nk.secret),
        "uh": user_handle,
        "rp": rp_id,
    })
    .to_string();
    let service = str_field(req, "service", 120).map(|v| v.trim().to_string()).filter(|v| !v.is_empty()).unwrap_or_else(|| rp_id.clone());
    match ctx.passwords.save_entry(&key, "", None, &service, username, &stored, &format!("https://{rp_id}"), crate::passkey::CATEGORY, "") {
        Ok(meta) => {
            s.index.remove(&meta.id);
            AccessLog::append_external(&ctx.dir, "password", &meta.id, &format!("Passkey {service} (browser: {host})"), "create");
            let auth = crate::passkey::auth_data(&rp_id, Some((&nk.credential_id, &nk.x, &nk.y)));
            let client = crate::passkey::client_data_json("webauthn.create", challenge, &origin);
            json!({
                "ok": true,
                "credentialId": credential_id,
                "clientDataJSON": crate::passkey::b64u(client.as_bytes()),
                "attestationObject": crate::passkey::b64u(&crate::passkey::attestation_object(&auth)),
                "authenticatorData": crate::passkey::b64u(&auth),
                "publicKey": crate::passkey::b64u(&crate::passkey::spki(&nk.x, &nk.y)),
                "publicKeyAlgorithm": -7,
            })
        }
        Err(e) => err(&format!("Could not save the passkey: {e}")),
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

fn op_list_items(s: &mut Session, ctx: &Ctx, req: &Value) -> Value {
    if let (Some(kid), Some(kpass)) = (str_field(req, "keyId", 64), str_field(req, "keyPass", 1024)) {
        s.key_pass.insert(kid.to_string(), kpass.to_string());
    }
    let Some(ref store) = ctx.vault_items else {
        return json!({ "ok": true, "items": [] });
    };
    let Ok(records) = store.snapshot() else {
        return err("Could not read structured vault.");
    };
    let mut items = Vec::new();
    for rec in records {
        if !matches!(rec.kind, VaultItemKind::Card | VaultItemKind::Identity) {
            continue;
        }
        let Ok(key) = ctx.vault.get(&rec.key_id) else { continue };
        let key_pass = if key.has_passphrase { s.key_pass.get(&rec.key_id).cloned() } else { None };
        if key.has_passphrase && key_pass.is_none() {
            return json!({
                "ok": false,
                "need": "keyPass",
                "keyId": key.id,
                "keyLabel": key.label,
                "error": "This key needs its passphrase."
            });
        }
        if let Ok(dec) = store.decrypt_item(&rec.id, &key, key_pass.as_deref(), "") {
            let subtitle = match &dec.fields {
                VaultItemFields::Card { card_number, exp_month, exp_year, brand, .. } => {
                    let digits: String = card_number.chars().filter(|c| c.is_ascii_digit()).collect();
                    let last4 = if digits.len() >= 4 { &digits[digits.len() - 4..] } else { digits.as_str() };
                    let b = if brand.is_empty() { "Card" } else { brand.as_str() };
                    format!("{b} •••• {last4} · {exp_month}/{exp_year}")
                }
                VaultItemFields::Identity { first_name, last_name, city, email, .. } => {
                    let full = format!("{first_name} {last_name}").trim().to_string();
                    let name = if full.is_empty() { email.clone() } else { full };
                    if city.is_empty() { name } else { format!("{name} · {city}") }
                }
                _ => dec.category.clone(),
            };
            items.push(json!({
                "id": dec.id,
                "kind": dec.kind,
                "title": dec.title,
                "subtitle": subtitle
            }));
        }
    }
    json!({ "ok": true, "items": items })
}

fn op_fill_item(s: &mut Session, ctx: &Ctx, req: &Value) -> Value {
    let url = str_field(req, "url", 2048).unwrap_or("");
    let Some((host, secure)) = page_host(url) else {
        return err("This page can't be filled.");
    };
    if !secure && !flag(req, "insecureOk") {
        return need("insecure", "This page is not using HTTPS. Anyone on the network could read what you fill in.");
    }
    let Some(entry_id) = str_field(req, "entryId", 64) else {
        return err("Pick a card or identity in the popup.");
    };
    let Some(ref store) = ctx.vault_items else {
        return err("Structured vault is empty.");
    };
    let Ok(records) = store.snapshot() else {
        return err("Could not read structured vault.");
    };
    let Some(rec) = records.iter().find(|r| r.id == entry_id) else {
        return err("Vault item not found.");
    };
    if !matches!(rec.kind, VaultItemKind::Card | VaultItemKind::Identity) {
        return err("Only cards and identities can be filled in browser forms.");
    }
    let Ok(key) = ctx.vault.get(&rec.key_id) else {
        return err("Key not found.");
    };
    let key_pass = if key.has_passphrase { s.key_pass.get(&rec.key_id).cloned() } else { None };
    let Ok(dec) = store.decrypt_item(entry_id, &key, key_pass.as_deref(), "") else {
        return err("Could not open that item.");
    };
    AccessLog::append_external(
        &ctx.dir,
        "vault_item",
        &dec.id,
        &format!("{} (browser: {})", dec.title, host),
        "reveal",
    );
    json!({
        "ok": true,
        "kind": dec.kind,
        "fields": dec.fields
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn row(host: &str, service: &str) -> IndexRow {
        IndexRow {
            category: String::new(),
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

    #[test]
    fn lookalike_sites_are_recognised_and_real_ones_are_not() {
        for (fake, saved) in [
            ("paypa1.com", "paypal.com"),
            ("paypal.co", "paypal.com"),
            ("rnicrosoft.com", "microsoft.com"),
            ("gooogle.com", "google.com"),
            ("xn--pypal-4ve.com", "paypal.com"),
            ("login.g00gle.com", "google.com"),
        ] {
            assert!(looks_like(fake, saved), "{fake} should look like {saved}");
        }
        assert!(!looks_like("mail.google.com", "google.com"));
        assert!(!looks_like("github.com", "google.com"));
        assert!(!looks_like("x.com", "y.com"));
        assert!(!looks_like("example.org", "example.org"));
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

        // Passkeys: create one, see it listed, sign in with it, and check the signature like a site would.
        let pk_url = "https://accounts.example.com/login";
        let b64 = crate::passkey::b64u;
        let created = host.handle(ORIGIN, &json!({
            "op": "passkey_create", "url": pk_url, "rpId": "example.com", "challenge": b64(b"challenge-one"),
            "userHandle": b64(b"user-1"), "username": "alice", "rpName": "Example",
        }));
        assert_eq!(created["ok"], true, "{created}");
        let cred_id = created["credentialId"].as_str().unwrap().to_string();
        let spki = crate::passkey::unb64u(created["publicKey"].as_str().unwrap()).unwrap();
        let mut sec1 = vec![0x04];
        sec1.extend_from_slice(&spki[spki.len() - 64..]);
        let again = host.handle(ORIGIN, &json!({
            "op": "passkey_create", "url": pk_url, "rpId": "example.com", "challenge": b64(b"c"),
            "userHandle": b64(b"user-1"), "username": "alice", "exclude": [cred_id.clone()],
        }));
        assert_eq!(again["exists"], true, "an excluded credential is not made twice");
        // A passkey is not a login: it never shows up as one, and a site cannot claim another domain.
        let logins = host.handle(ORIGIN, &json!({ "op": "list", "url": "https://example.com/" }));
        assert_eq!(logins["logins"].as_array().unwrap().len(), 1, "{logins}");
        let bad = host.handle(ORIGIN, &json!({ "op": "passkey_list", "url": pk_url, "rpId": "com" }));
        assert_eq!(bad["ok"], false);
        let evil = host.handle(ORIGIN, &json!({ "op": "passkey_list", "url": "https://evil.com/", "rpId": "example.com" }));
        assert_eq!(evil["ok"], false);

        let listed = host.handle(ORIGIN, &json!({ "op": "passkey_list", "url": pk_url, "rpId": "example.com" }));
        assert_eq!(listed["passkeys"].as_array().unwrap().len(), 1, "{listed}");
        assert_eq!(listed["passkeys"][0]["username"], "alice");
        let only_other = host.handle(ORIGIN, &json!({ "op": "passkey_list", "url": pk_url, "rpId": "example.com", "allow": [b64(b"nope")] }));
        assert_eq!(only_other["passkeys"].as_array().unwrap().len(), 0);
        let pid = listed["passkeys"][0]["id"].as_str().unwrap().to_string();
        let got_pk = host.handle(ORIGIN, &json!({
            "op": "passkey_get", "url": pk_url, "rpId": "example.com", "entryId": pid, "challenge": b64(b"challenge-two"),
        }));
        assert_eq!(got_pk["ok"], true, "{got_pk}");
        assert_eq!(got_pk["credentialId"], cred_id.as_str());
        {
            use p256::ecdsa::{signature::Verifier, Signature, VerifyingKey};
            use sha2::{Digest, Sha256};
            let auth = crate::passkey::unb64u(got_pk["authenticatorData"].as_str().unwrap()).unwrap();
            let client = crate::passkey::unb64u(got_pk["clientDataJSON"].as_str().unwrap()).unwrap();
            let client_json: Value = serde_json::from_slice(&client).unwrap();
            assert_eq!(client_json["origin"], "https://accounts.example.com");
            assert_eq!(client_json["type"], "webauthn.get");
            let mut msg = auth.clone();
            msg.extend_from_slice(&Sha256::digest(&client));
            let sig = Signature::from_der(&crate::passkey::unb64u(got_pk["signature"].as_str().unwrap()).unwrap()).unwrap();
            assert!(VerifyingKey::from_sec1_bytes(&sec1).unwrap().verify(&msg, &sig).is_ok());
        }
        // The panic shortcut ends a session that began before it.
        std::thread::sleep(Duration::from_millis(5));
        crate::panic_hotkey::write_stamp(&dir);
        assert_eq!(list(&host, json!({}))["need"], "master", "the panic shortcut ends the session");
        let relogin = list(&host, json!({ "masterPass": "correct horse battery" }));
        assert_eq!(relogin["ok"], true, "{relogin}");

        // Locking ends the session; the vault needs the passphrase again.
        assert_eq!(host.handle(ORIGIN, &json!({ "op": "lock" }))["ok"], true);
        assert!(!crate::at_rest::is_unlocked(&dir));
        assert_eq!(list(&host, json!({}))["need"], "master");
        let _ = std::fs::remove_dir_all(&dir);
    }
}
