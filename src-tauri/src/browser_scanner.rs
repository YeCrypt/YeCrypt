//! Offline Browser History Phishing & Malicious Site Scanner.
//!
//! Reads Chromium (`History`) and Firefox (`places.sqlite`) SQLite databases
//! via Windows' built-in `winsqlite3.dll` (copying locked files to a temporary
//! read-only copy that is deleted immediately after querying) and inspects URLs
//! for phishing/typosquatting, Punycode homographs, deceptive subdomains,
//! suspicious TLDs, raw-IP lures, unencrypted auth pages, and leaked tokens.

use std::collections::{HashMap, HashSet};
use std::ffi::{c_char, c_int, c_void, CStr, CString};
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::Mutex;

use serde::{Deserialize, Serialize};
use tauri::{AppHandle, Manager, State};

use crate::error::{Result, YeCryptError};

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct BrowserProfileInfo {
    pub browser: String,
    pub profile: String,
    pub db_path: String,
    pub urls_scanned: usize,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct BrowserThreatFinding {
    pub browser: String,
    pub profile: String,
    pub url: String,
    pub domain: String,
    pub title: String,
    pub visit_count: i64,
    pub last_visit_unix: i64,
    pub severity: String, // "high" | "medium" | "low"
    pub threat_type: String, // "phishing" | "malware" | "ransomware" | "spam" | "spyware" | "adware"
    pub category: String,
    pub reason: String,
    pub target_brand: Option<String>,
}

#[derive(Debug, Clone, Default, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct BrowserThreatCounts {
    pub high: usize,
    pub medium: usize,
    pub low: usize,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct BrowserScanReport {
    pub scanned_at: String,
    pub profiles: Vec<BrowserProfileInfo>,
    pub total_urls_scanned: usize,
    pub datasets_used: Vec<String>,
    pub dataset_entries_loaded: usize,
    pub counts: BrowserThreatCounts,
    pub findings: Vec<BrowserThreatFinding>,
}

fn default_threat_type() -> String {
    "phishing".into()
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ThreatDatasetStatus {
    pub id: String,
    pub name: String,
    pub description: String,
    pub kind: String, // "urls" | "domains"
    #[serde(default = "default_threat_type")]
    pub threat_type: String, // "phishing" | "malware" | "ransomware" | "spam" | "spyware" | "adware"
    pub source_url: String,
    pub builtin: bool,
    pub downloaded: bool,
    pub enabled: bool,
    pub entry_count: usize,
    #[serde(default)]
    pub line_count: Option<usize>,
    #[serde(default)]
    pub source_repo: Option<String>,
    pub size_bytes: u64,
    pub updated_at: Option<String>,
}

#[derive(Debug, Clone, Deserialize)]
struct YecBotDatasetMeta {
    #[serde(default)]
    name: Option<String>,
    #[serde(default)]
    category: Option<String>,
    #[serde(default)]
    source_repo: Option<String>,
    #[serde(default)]
    download_url: Option<String>,
    #[serde(default)]
    line_count: Option<usize>,
    #[serde(default)]
    description: Option<String>,
}

struct RawHistoryRow {
    url: String,
    title: String,
    visit_count: i64,
    last_visit_unix: i64,
}

// ───────────────────── Windows built-in winsqlite3.dll ─────────────────────

#[cfg(target_os = "windows")]
mod sqlite_win {
    use super::*;
    use std::ffi::OsStr;
    use std::os::windows::ffi::OsStrExt;

    #[link(name = "kernel32")]
    extern "system" {
        fn LoadLibraryW(lp_lib_file_name: *const u16) -> isize;
        fn FreeLibrary(h_lib_module: isize) -> i32;
        fn GetProcAddress(h_module: isize, lp_proc_name: *const u8) -> *const c_void;
    }

    type FnOpenV2 = unsafe extern "C" fn(*const c_char, *mut *mut c_void, c_int, *const c_char) -> c_int;
    type FnCloseV2 = unsafe extern "C" fn(*mut c_void) -> c_int;
    type FnPrepareV2 = unsafe extern "C" fn(*mut c_void, *const c_char, c_int, *mut *mut c_void, *mut *const c_char) -> c_int;
    type FnStep = unsafe extern "C" fn(*mut c_void) -> c_int;
    type FnFinalize = unsafe extern "C" fn(*mut c_void) -> c_int;
    type FnColText = unsafe extern "C" fn(*mut c_void, c_int) -> *const c_char;
    type FnColInt64 = unsafe extern "C" fn(*mut c_void, c_int) -> i64;

    const SQLITE_OK: c_int = 0;
    const SQLITE_ROW: c_int = 100;
    const SQLITE_OPEN_READONLY: c_int = 0x0000_0001;

    pub fn query_history(db_copy: &Path, sql: &str, is_firefox: bool) -> Result<Vec<RawHistoryRow>> {
        let dll_wide: Vec<u16> = OsStr::new("winsqlite3.dll")
            .encode_wide()
            .chain(Some(0))
            .collect();
        let hmod = unsafe { LoadLibraryW(dll_wide.as_ptr()) };
        if hmod == 0 {
            return Err(YeCryptError::InvalidPath(
                "Could not load Windows built-in winsqlite3.dll".into(),
            ));
        }

        let load_sym = |name: &[u8]| -> Option<*const c_void> {
            let p = unsafe { GetProcAddress(hmod, name.as_ptr()) };
            if p.is_null() { None } else { Some(p) }
        };

        let res = (|| -> Result<Vec<RawHistoryRow>> {
            let open_v2: FnOpenV2 = unsafe {
                std::mem::transmute(load_sym(b"sqlite3_open_v2\0").ok_or_else(|| YeCryptError::PqcError("Missing sqlite3_open_v2".into()))?)
            };
            let close_v2: FnCloseV2 = unsafe {
                std::mem::transmute(load_sym(b"sqlite3_close_v2\0").ok_or_else(|| YeCryptError::PqcError("Missing sqlite3_close_v2".into()))?)
            };
            let prepare_v2: FnPrepareV2 = unsafe {
                std::mem::transmute(load_sym(b"sqlite3_prepare_v2\0").ok_or_else(|| YeCryptError::PqcError("Missing sqlite3_prepare_v2".into()))?)
            };
            let step: FnStep = unsafe {
                std::mem::transmute(load_sym(b"sqlite3_step\0").ok_or_else(|| YeCryptError::PqcError("Missing sqlite3_step".into()))?)
            };
            let finalize: FnFinalize = unsafe {
                std::mem::transmute(load_sym(b"sqlite3_finalize\0").ok_or_else(|| YeCryptError::PqcError("Missing sqlite3_finalize".into()))?)
            };
            let col_text: FnColText = unsafe {
                std::mem::transmute(load_sym(b"sqlite3_column_text\0").ok_or_else(|| YeCryptError::PqcError("Missing sqlite3_column_text".into()))?)
            };
            let col_int64: FnColInt64 = unsafe {
                std::mem::transmute(load_sym(b"sqlite3_column_int64\0").ok_or_else(|| YeCryptError::PqcError("Missing sqlite3_column_int64".into()))?)
            };

            let c_path = CString::new(db_copy.to_string_lossy().as_bytes())
                .map_err(|e| YeCryptError::InvalidPath(e.to_string()))?;
            let mut db: *mut c_void = std::ptr::null_mut();
            let rc = unsafe { open_v2(c_path.as_ptr(), &mut db, SQLITE_OPEN_READONLY, std::ptr::null()) };
            if rc != SQLITE_OK || db.is_null() {
                if !db.is_null() {
                    unsafe { close_v2(db) };
                }
                return Err(YeCryptError::InvalidPath("Failed to open SQLite history copy".into()));
            }

            let c_sql = CString::new(sql).map_err(|e| YeCryptError::InvalidFormat(e.to_string()))?;
            let mut stmt: *mut c_void = std::ptr::null_mut();
            let prc = unsafe { prepare_v2(db, c_sql.as_ptr(), -1, &mut stmt, std::ptr::null_mut()) };
            if prc != SQLITE_OK || stmt.is_null() {
                unsafe { close_v2(db) };
                return Err(YeCryptError::InvalidFormat("Failed to prepare SQLite query".into()));
            }

            let mut rows = Vec::new();
            while unsafe { step(stmt) } == SQLITE_ROW {
                let url_ptr = unsafe { col_text(stmt, 0) };
                if url_ptr.is_null() {
                    continue;
                }
                let url = unsafe { CStr::from_ptr(url_ptr) }.to_string_lossy().to_string();
                let title_ptr = unsafe { col_text(stmt, 1) };
                let title = if title_ptr.is_null() {
                    String::new()
                } else {
                    unsafe { CStr::from_ptr(title_ptr) }.to_string_lossy().to_string()
                };
                let visit_count = unsafe { col_int64(stmt, 2) };
                let raw_ts = unsafe { col_int64(stmt, 3) };
                // Convert Chromium WebKit timestamp (microseconds since 1601) or Firefox PRTime (microseconds since 1970)
                let last_visit_unix = if is_firefox {
                    raw_ts / 1_000_000
                } else if raw_ts > 11_644_473_600_000_000 {
                    (raw_ts / 1_000_000) - 11_644_473_600
                } else {
                    0
                };
                rows.push(RawHistoryRow {
                    url,
                    title,
                    visit_count,
                    last_visit_unix,
                });
            }
            unsafe {
                finalize(stmt);
                close_v2(db);
            }
            Ok(rows)
        })();

        unsafe { FreeLibrary(hmod) };
        res
    }
}

#[cfg(not(target_os = "windows"))]
mod sqlite_win {
    use super::*;
    pub fn query_history(_db_copy: &Path, _sql: &str, _is_firefox: bool) -> Result<Vec<RawHistoryRow>> {
        Ok(Vec::new())
    }
}

// ───────────────────── Browser Discovery ─────────────────────

fn discover_browser_dbs() -> Vec<(String, String, PathBuf, bool)> {
    let mut out = Vec::new();
    let local = std::env::var_os("LOCALAPPDATA").map(PathBuf::from);
    let roaming = std::env::var_os("APPDATA").map(PathBuf::from);

    if let Some(ref l) = local {
        for (browser, rel) in [
            ("Google Chrome", "Google/Chrome/User Data"),
            ("Microsoft Edge", "Microsoft/Edge/User Data"),
            ("Brave", "BraveSoftware/Brave-Browser/User Data"),
            ("Vivaldi", "Vivaldi/User Data"),
        ] {
            let base = l.join(rel);
            if let Ok(rd) = fs::read_dir(&base) {
                for entry in rd.flatten() {
                    let p = entry.path();
                    if p.is_dir() {
                        let hist = p.join("History");
                        if hist.is_file() {
                            let prof = p
                                .file_name()
                                .map(|n| n.to_string_lossy().to_string())
                                .unwrap_or_else(|| "Default".into());
                            out.push((browser.to_string(), prof, hist, false));
                        }
                    }
                }
            }
        }
    }

    if let Some(ref r) = roaming {
        let opera = r.join("Opera Software/Opera Stable/History");
        if opera.is_file() {
            out.push(("Opera".into(), "Default".into(), opera, false));
        }
        let ff_profiles = r.join("Mozilla/Firefox/Profiles");
        if let Ok(rd) = fs::read_dir(&ff_profiles) {
            for entry in rd.flatten() {
                let p = entry.path();
                if p.is_dir() {
                    let places = p.join("places.sqlite");
                    if places.is_file() {
                        let prof = p
                            .file_name()
                            .map(|n| n.to_string_lossy().to_string())
                            .unwrap_or_else(|| "default".into());
                        out.push(("Firefox".into(), prof, places, true));
                    }
                }
            }
        }
    }

    out
}

// ───────────────────── Phishing & Threat Analysis ─────────────────────

const KNOWN_BRANDS: &[&str] = &[
    "paypal.com",
    "microsoft.com",
    "microsoftonline.com",
    "google.com",
    "apple.com",
    "icloud.com",
    "amazon.com",
    "github.com",
    "gitlab.com",
    "binance.com",
    "coinbase.com",
    "metamask.io",
    "phantom.app",
    "blockchain.com",
    "facebook.com",
    "instagram.com",
    "netflix.com",
    "steampowered.com",
    "discord.com",
    "dropbox.com",
    "proton.me",
    "cloudflare.com",
    "stripe.com",
    "nubank.com.br",
    "itau.com.br",
    "bradesco.com.br",
    "santander.com.br",
    "mercadolivre.com.br",
];

const TRUSTED_OFFICIAL_DOMAINS: &[&str] = &[
    "google.com",
    "google.com.br",
    "googleapis.com",
    "googleusercontent.com",
    "googlevideo.com",
    "gstatic.com",
    "youtube.com",
    "youtu.be",
    "ytimg.com",
    "microsoft.com",
    "microsoftonline.com",
    "live.com",
    "office.com",
    "office365.com",
    "windows.com",
    "azure.com",
    "msn.com",
    "bing.com",
    "apple.com",
    "icloud.com",
    "mzstatic.com",
    "amazon.com",
    "amazon.com.br",
    "amazonaws.com",
    "github.com",
    "github.io",
    "githubusercontent.com",
    "githubassets.com",
    "gitlab.com",
    "cloudflare.com",
    "cloudfront.net",
    "discord.com",
    "discordapp.com",
    "discord.gg",
    "proton.me",
    "protonmail.com",
    "steampowered.com",
    "steamcommunity.com",
    "steamstatic.com",
    "paypal.com",
    "paypal.com.br",
    "mercadolivre.com.br",
    "mercadopago.com.br",
    "nubank.com.br",
    "itau.com.br",
    "bradesco.com.br",
    "santander.com.br",
    "gov.br",
    "bb.com.br",
    "caixa.gov.br",
    "stripe.com",
    "facebook.com",
    "fbcdn.net",
    "instagram.com",
    "cdninstagram.com",
    "netflix.com",
    "nflxvideo.net",
    "dropbox.com",
    "dropboxusercontent.com",
    "binance.com",
    "coinbase.com",
    "metamask.io",
    "phantom.app",
    "blockchain.com",
    // Common legitimate dictionary words within edit distance 1 of a brand SLD
    "cloud.com",
    "finance.com",
    "pineapple.com",
    "stipe.com",
    "strife.com",
];

const MULTI_PART_SUFFIXES: &[&str] = &[
    "com.br", "org.br", "net.br", "gov.br", "edu.br", "adv.br", "eng.br",
    "co.uk", "org.uk", "gov.uk", "ac.uk",
    "com.au", "net.au", "org.au",
    "co.jp", "ne.jp", "or.jp",
    "com.mx", "com.ar", "co.in", "com.tw", "com.cn", "co.kr",
];

const SUSPICIOUS_TLDS: &[&str] = &[
    ".tk", ".ml", ".ga", ".cf", ".gq", ".top", ".click", ".loan", ".work", ".zip", ".mov", ".rest",
    ".cam", ".icu",
];

const LURE_KEYWORDS: &[&str] = &[
    "login", "signin", "verify", "verification", "suspend", "unlock", "wallet", "seed",
    "airdrop", "claim", "webscr", "update-billing", "security-alert", "password-reset",
];

const SECRET_QUERY_KEYS: &[&str] = &[
    "api_key", "apikey", "access_token", "secret", "password", "passwd",
    "private_key", "auth_token", "client_secret", "id_token", "token",
];

fn extract_host(url: &str) -> Option<String> {
    let (_, rest) = url.split_once("://")?;
    let authority = rest.split(['/', '?', '#']).next()?;
    let host_port = authority.rsplit('@').next().unwrap_or(authority);
    let host = if host_port.starts_with('[') {
        host_port.split(']').next()?.trim_start_matches('[')
    } else {
        host_port.split(':').next()?
    };
    let h = host.trim().to_ascii_lowercase();
    if h.is_empty() { None } else { Some(h) }
}

/// Splits a domain into (subdomains, registrable_domain, sld, tld).
fn split_domain(host: &str) -> (Vec<&str>, String, String, String) {
    let parts: Vec<&str> = host.split('.').filter(|s| !s.is_empty()).collect();
    if parts.len() < 2 {
        return (vec![], host.to_string(), host.to_string(), String::new());
    }
    let last_two = format!("{}.{}", parts[parts.len() - 2], parts[parts.len() - 1]);
    let suffix_len = if parts.len() >= 3 && MULTI_PART_SUFFIXES.contains(&last_two.as_str()) {
        2
    } else {
        1
    };
    let tld = parts[parts.len() - suffix_len..].join(".");
    let sld_idx = parts.len() - suffix_len - 1;
    let sld = parts[sld_idx].to_string();
    let registrable = format!("{sld}.{tld}");
    let subs = parts[..sld_idx].to_vec();
    (subs, registrable, sld, tld)
}

pub(crate) fn is_trusted_domain(host: &str) -> bool {
    TRUSTED_OFFICIAL_DOMAINS
        .iter()
        .any(|d| host == *d || host.ends_with(&format!(".{d}")))
}

fn normalize_confusables(s: &str) -> String {
    s.replace("rn", "m")
        .replace("vv", "w")
        .replace('0', "o")
        .replace('1', "l")
        .replace('3', "e")
        .replace('5', "s")
}

fn levenshtein(a: &str, b: &str) -> usize {
    let av: Vec<char> = a.chars().collect();
    let bv: Vec<char> = b.chars().collect();
    let mut prev: Vec<usize> = (0..=bv.len()).collect();
    let mut cur = vec![0; bv.len() + 1];
    for (i, &ca) in av.iter().enumerate() {
        cur[0] = i + 1;
        for (j, &cb) in bv.iter().enumerate() {
            let cost = usize::from(ca != cb);
            cur[j + 1] = (cur[j] + 1).min(prev[j + 1] + 1).min(prev[j] + cost);
        }
        std::mem::swap(&mut prev, &mut cur);
    }
    prev[bv.len()]
}

fn is_local_or_private_host(host: &str) -> bool {
    if host == "localhost" || host == "::1" || host.ends_with(".local") || host.ends_with(".internal") {
        return true;
    }
    if is_ipv4(host) {
        let octets: Vec<u8> = host.split('.').filter_map(|p| p.parse::<u8>().ok()).collect();
        if octets.len() == 4 {
            let (a, b) = (octets[0], octets[1]);
            return a == 0
                || a == 10
                || a == 127
                || (a == 100 && (64..=127).contains(&b)) // CGNAT / Tailscale
                || (a == 169 && b == 254) // Link-local
                || (a == 172 && (16..=31).contains(&b)) // RFC1918
                || (a == 192 && b == 168); // RFC1918
        }
    }
    false
}

fn is_ipv4(host: &str) -> bool {
    let parts: Vec<&str> = host.split('.').collect();
    parts.len() == 4 && parts.iter().all(|p| p.parse::<u8>().is_ok())
}

fn has_leaked_secret_param(url_l: &str) -> bool {
    let query_or_frag = url_l
        .split_once('?')
        .map(|(_, q)| q)
        .or_else(|| url_l.split_once('#').map(|(_, f)| f));
    let Some(tail) = query_or_frag else {
        return false;
    };
    for pair in tail.split(['&', '#', ';']) {
        let Some((k, v)) = pair.split_once('=') else {
            continue;
        };
        let key = k.trim();
        let val = v.trim();
        if val.len() < 8
            || matches!(val, "true" | "false" | "null" | "none" | "undefined" | "0" | "1")
        {
            continue;
        }
        if SECRET_QUERY_KEYS.contains(&key) {
            return true;
        }
    }
    false
}

// ───────────────────── Threat Intelligence Datasets ─────────────────────

struct BuiltinFeed {
    id: &'static str,
    name: &'static str,
    description: &'static str,
    kind: &'static str,
    threat_type: &'static str,
    source_url: &'static str,
    mirrors: &'static [&'static str],
}

const BUILTIN_FEEDS: &[BuiltinFeed] = &[
    BuiltinFeed {
        id: "openphish",
        name: "OpenPhish Community",
        description: "Active phishing URLs updated continuously by OpenPhish.",
        kind: "urls",
        threat_type: "phishing",
        source_url: "https://openphish.com/feed.txt",
        mirrors: &[
            "https://openphish.com/feed.txt",
            "https://raw.githubusercontent.com/openphish/public_feed/main/feed.txt",
        ],
    },
    BuiltinFeed {
        id: "urlhaus",
        name: "URLhaus Online (Malware Filter)",
        description: "Active malware distribution hosts & IPs sourced from abuse.ch URLhaus.",
        kind: "domains",
        threat_type: "malware",
        source_url: "https://malware-filter.gitlab.io/malware-filter/urlhaus-filter-online.txt",
        mirrors: &[
            "https://malware-filter.gitlab.io/malware-filter/urlhaus-filter-online.txt",
            "https://raw.githubusercontent.com/curbengh/urlhaus-filter/master/urlhaus-filter-online.txt",
        ],
    },
    BuiltinFeed {
        id: "phishing_db",
        name: "Phishing.Database Active",
        description: "Verified active phishing domains from Phishing.Database / Malware Filter.",
        kind: "domains",
        threat_type: "phishing",
        source_url: "https://malware-filter.gitlab.io/malware-filter/phishing-filter-domains.txt",
        mirrors: &[
            "https://malware-filter.gitlab.io/malware-filter/phishing-filter-domains.txt",
            "https://malware-filter.gitlab.io/malware-filter/phishing-filter-hosts.txt",
        ],
    },
    BuiltinFeed {
        id: "phishing_army",
        name: "Phishing Army Extended",
        description: "Curated domain blocklist of active phishing infrastructure.",
        kind: "domains",
        threat_type: "phishing",
        source_url: "https://phishing.army/download/phishing_army_blocklist_extended.txt",
        mirrors: &[
            "https://phishing.army/download/phishing_army_blocklist_extended.txt",
            "https://phishing.army/download/phishing_army_blocklist.txt",
        ],
    },
];

fn feeds_dir() -> PathBuf {
    let base = std::env::var_os("LOCALAPPDATA")
        .map(PathBuf::from)
        .unwrap_or_else(std::env::temp_dir);
    base.join("YeCrypt").join("threat-feeds")
}

fn feeds_meta_path() -> PathBuf {
    feeds_dir().join("feeds-meta.json")
}

pub(crate) fn feed_data_path(id: &str) -> PathBuf {
    feeds_dir().join(format!("{id}.txt"))
}

fn normalize_url_for_match(url: &str) -> String {
    let trimmed = url.trim();
    let without_frag = trimmed.split('#').next().unwrap_or(trimmed);
    let mut out = without_frag.to_ascii_lowercase();
    while out.ends_with('/') && out.len() > "https://a.b".len() {
        out.pop();
    }
    out
}

pub(crate) fn load_dataset_statuses_sync() -> Vec<ThreatDatasetStatus> {
    let meta_path = feeds_meta_path();
    let saved: Vec<ThreatDatasetStatus> = fs::read_to_string(&meta_path)
        .ok()
        .and_then(|s| serde_json::from_str(&s).ok())
        .unwrap_or_default();
    let saved_map: HashMap<String, ThreatDatasetStatus> =
        saved.into_iter().map(|s| (s.id.clone(), s)).collect();

    let mut result = Vec::new();
    for bf in BUILTIN_FEEDS {
        let data_exists = feed_data_path(bf.id).exists();
        if let Some(mut st) = saved_map.get(bf.id).cloned() {
            st.name = bf.name.into();
            st.description = bf.description.into();
            st.kind = bf.kind.into();
            st.threat_type = bf.threat_type.into();
            st.source_url = bf.source_url.into();
            st.builtin = true;
            st.downloaded = data_exists;
            if !data_exists {
                st.entry_count = 0;
                st.size_bytes = 0;
                st.updated_at = None;
            }
            result.push(st);
        } else {
            result.push(ThreatDatasetStatus {
                id: bf.id.into(),
                name: bf.name.into(),
                description: bf.description.into(),
                kind: bf.kind.into(),
                threat_type: bf.threat_type.into(),
                source_url: bf.source_url.into(),
                builtin: true,
                downloaded: data_exists,
                enabled: true,
                entry_count: 0,
                line_count: None,
                source_repo: None,
                size_bytes: 0,
                updated_at: None,
            });
        }
    }

    for (_, mut st) in saved_map {
        if !st.builtin {
            st.downloaded = feed_data_path(&st.id).exists();
            result.push(st);
        }
    }
    result
}

fn save_dataset_statuses_sync(statuses: &[ThreatDatasetStatus]) -> Result<()> {
    let dir = feeds_dir();
    fs::create_dir_all(&dir)?;
    let json = serde_json::to_string_pretty(statuses)
        .map_err(|e| YeCryptError::InvalidPath(e.to_string()))?;
    fs::write(feeds_meta_path(), json)?;
    Ok(())
}

fn split_csv_fields(line: &str) -> Vec<String> {
    let mut fields = Vec::new();
    let mut cur = String::new();
    let mut in_quotes = false;
    let mut chars = line.chars().peekable();
    while let Some(c) = chars.next() {
        match c {
            '"' => {
                if in_quotes && chars.peek() == Some(&'"') {
                    cur.push('"');
                    chars.next();
                } else {
                    in_quotes = !in_quotes;
                }
            }
            ',' if !in_quotes => {
                fields.push(cur.trim().to_string());
                cur.clear();
            }
            _ => cur.push(c),
        }
    }
    fields.push(cur.trim().to_string());
    fields
}

fn looks_like_domain(s: &str) -> bool {
    if s.len() < 4 || s.len() > 253 || !s.contains('.') || s.contains(' ') {
        return false;
    }
    let parts: Vec<&str> = s.split('.').collect();
    if parts.len() < 2 {
        return false;
    }
    let tld = parts.last().copied().unwrap_or("");
    if tld.len() < 2 || !tld.chars().all(|c| c.is_ascii_alphabetic()) {
        return false;
    }
    parts.iter().all(|p| {
        !p.is_empty()
            && p.chars().all(|c| c.is_ascii_alphanumeric() || c == '-')
            && !p.starts_with('-')
            && !p.ends_with('-')
    })
}

fn parse_feed_entries(raw: &str, kind: &str) -> Vec<String> {
    let mut set = HashSet::new();
    for line in raw.lines() {
        let s = line.trim();
        if s.is_empty() || s.starts_with('#') || s.starts_with('!') || s.starts_with("//") {
            continue;
        }
        // Support hosts-file format: `0.0.0.0 evil.com` or `127.0.0.1 evil.com`
        if let Some(rest) = s.strip_prefix("0.0.0.0").or_else(|| s.strip_prefix("127.0.0.1")) {
            let trimmed = rest.trim();
            if !trimmed.is_empty() {
                let candidate = trimmed.split_whitespace().next().unwrap_or(trimmed);
                if kind == "domains" && looks_like_domain(&candidate.to_ascii_lowercase()) && !is_local_or_private_host(&candidate.to_ascii_lowercase()) {
                    set.insert(candidate.to_ascii_lowercase());
                }
                continue;
            }
        }

        let candidates: Vec<String> = if s.contains(',') {
            split_csv_fields(s)
        } else {
            vec![s.to_string()]
        };

        for cand in candidates {
            let t = cand.trim().trim_matches('"').trim();
            if t.is_empty() {
                continue;
            }
            let tl = t.to_ascii_lowercase();
            if kind == "urls" {
                if tl.starts_with("http://") || tl.starts_with("https://") {
                    set.insert(normalize_url_for_match(t));
                }
            } else {
                let host = if tl.contains("://") {
                    extract_host(&tl).unwrap_or_default()
                } else {
                    tl.split('/').next().unwrap_or(&tl).trim().to_string()
                };
                if (looks_like_domain(&host) || is_ipv4(&host)) && !is_local_or_private_host(&host) {
                    set.insert(host);
                }
            }
        }
    }
    let mut out: Vec<String> = set.into_iter().collect();
    out.sort();
    out
}

#[derive(Default)]
pub(crate) struct LoadedDatasets {
    urls: HashMap<String, (String, String)>, // url -> (feed_name, threat_type)
    domains: HashMap<String, (String, String)>, // domain -> (feed_name, threat_type)
    active_names: Vec<String>,
    pub(crate) total_entries: usize,
}

impl LoadedDatasets {
    pub(crate) fn load_enabled() -> Self {
        let mut loaded = Self::default();
        for st in load_dataset_statuses_sync() {
            if !st.enabled || !st.downloaded {
                continue;
            }
            let path = feed_data_path(&st.id);
            let Ok(content) = fs::read_to_string(&path) else {
                continue;
            };
            let ttype = normalize_threat_type(&st.threat_type);
            let mut count = 0usize;
            for line in content.lines() {
                let s = line.trim();
                if s.is_empty() {
                    continue;
                }
                if st.kind == "urls" {
                    loaded
                        .urls
                        .entry(s.to_string())
                        .or_insert_with(|| (st.name.clone(), ttype.clone()));
                } else {
                    loaded
                        .domains
                        .entry(s.to_string())
                        .or_insert_with(|| (st.name.clone(), ttype.clone()));
                }
                count += 1;
            }
            if count > 0 {
                loaded.total_entries += count;
                loaded.active_names.push(st.name);
            }
        }
        loaded
    }

    pub(crate) fn match_entry(&self, url_l: &str, host: &str) -> Option<(&'static str, String, String)> {
        if !self.urls.is_empty() {
            let norm = normalize_url_for_match(url_l);
            if let Some((feed_name, ttype)) = self.urls.get(&norm) {
                return Some(("URL", feed_name.clone(), ttype.clone()));
            }
        }
        if !self.domains.is_empty() && !is_trusted_domain(host) {
            if let Some((feed_name, ttype)) = self.domains.get(host) {
                return Some(("Domain", feed_name.clone(), ttype.clone()));
            }
            // Also check parent domain labels (e.g. login.evil.com -> evil.com)
            let parts: Vec<&str> = host.split('.').collect();
            for i in 1..parts.len().saturating_sub(1) {
                let parent = parts[i..].join(".");
                if let Some((feed_name, ttype)) = self.domains.get(&parent) {
                    return Some(("Domain", feed_name.clone(), ttype.clone()));
                }
            }
        }
        None
    }
}

fn normalize_threat_type(s: &str) -> String {
    match s.trim().to_ascii_lowercase().as_str() {
        "phishing" => "phishing",
        "malware" => "malware",
        "ransomware" => "ransomware",
        "spam" => "spam",
        "spyware" => "spyware",
        "adware" => "adware",
        _ => "phishing",
    }
    .to_string()
}

fn infer_threat_type_from_hint(hint: &str) -> String {
    let h = hint.to_ascii_lowercase();
    if h.contains("ransom") {
        "ransomware"
    } else if h.contains("spyware") {
        "spyware"
    } else if h.contains("adware") {
        "adware"
    } else if h.contains("spam") {
        "spam"
    } else if h.contains("malware") || h.contains("urlhaus") || h.contains("trojan") || h.contains("botnet") {
        "malware"
    } else {
        "phishing"
    }
    .to_string()
}

fn threat_type_label(ttype: &str) -> &'static str {
    match ttype {
        "phishing" => "Phishing",
        "malware" => "Malware",
        "ransomware" => "Ransomware",
        "spam" => "Spam",
        "spyware" => "Spyware",
        "adware" => "Adware",
        _ => "Phishing",
    }
}

fn analyze_url(
    browser: &str,
    profile: &str,
    row: &RawHistoryRow,
    custom_brands: &[String],
    datasets: &LoadedDatasets,
    include_heuristics: bool,
) -> Option<BrowserThreatFinding> {
    let url_l = row.url.to_ascii_lowercase();
    if !(url_l.starts_with("http://") || url_l.starts_with("https://")) {
        return None;
    }
    let host = extract_host(&url_l)?;
    if is_local_or_private_host(&host) {
        return None;
    }

    // 0. Exact Threat Intelligence Dataset match (highest confidence)
    if let Some((kind, feed_name, ttype)) = datasets.match_entry(&url_l, &host) {
        let label = threat_type_label(&ttype);
        return Some(BrowserThreatFinding {
            browser: browser.into(),
            profile: profile.into(),
            url: row.url.clone(),
            domain: host,
            title: row.title.clone(),
            visit_count: row.visit_count,
            last_visit_unix: row.last_visit_unix,
            severity: "high".into(),
            threat_type: ttype,
            category: format!("Dataset: {label}"),
            reason: format!("Matched known {label} {kind} in local dataset '{feed_name}'."),
            target_brand: Some(feed_name),
        });
    }

    if !include_heuristics {
        return None;
    }

    // 1. Punycode / IDN homograph attack
    if host.split('.').any(|lbl| lbl.starts_with("xn--")) {
        return Some(BrowserThreatFinding {
            browser: browser.into(),
            profile: profile.into(),
            url: row.url.clone(),
            domain: host,
            title: row.title.clone(),
            visit_count: row.visit_count,
            last_visit_unix: row.last_visit_unix,
            severity: "high".into(),
            threat_type: "phishing".into(),
            category: "Homograph / Punycode".into(),
            reason: "Uses Punycode (xn--) which can visually spoof trusted domains.".into(),
            target_brand: None,
        });
    }

    // 2. Credential obfuscation (`https://trusted.com@evil.com`)
    if let Some((_, rest)) = url_l.split_once("://") {
        if let Some(auth) = rest.split(['/', '?', '#']).next() {
            if auth.contains('@') {
                return Some(BrowserThreatFinding {
                    browser: browser.into(),
                    profile: profile.into(),
                    url: row.url.clone(),
                    domain: host,
                    title: row.title.clone(),
                    visit_count: row.visit_count,
                    last_visit_unix: row.last_visit_unix,
                    severity: "high".into(),
                    threat_type: "phishing".into(),
                    category: "URL Authority Spoof".into(),
                    reason: "Contains '@' in URL authority, a classic phishing trick to hide the real destination host.".into(),
                    target_brand: None,
                });
            }
        }
    }

    // 3. Look-alike / Typosquatting against known brands + custom domains
    if !is_ipv4(&host) && !is_trusted_domain(&host) {
        let (sub_labels, host_reg, host_sld, _host_tld) = split_domain(&host);
        let host_sld_norm = normalize_confusables(&host_sld);
        let sub_joined = sub_labels.join(".");

        let all_brands: Vec<&str> = KNOWN_BRANDS
            .iter()
            .copied()
            .chain(custom_brands.iter().map(String::as_str))
            .collect();

        for brand in &all_brands {
            let b = brand.trim().to_ascii_lowercase();
            if b.is_empty() || host == b || host.ends_with(&format!(".{b}")) {
                continue;
            }
            let (_, brand_reg, brand_sld, _) = split_domain(&b);
            if host_reg == brand_reg || brand_sld.len() < 5 {
                continue;
            }

            // Deceptive subdomain impersonating a brand (e.g. paypal.com.verify-user.xyz or paypal.verify-user.xyz)
            let has_brand_in_sub = sub_joined.contains(&brand_reg)
                || sub_labels.iter().any(|lbl| *lbl == brand_sld);
            if has_brand_in_sub && host_sld != brand_sld {
                return Some(BrowserThreatFinding {
                    browser: browser.into(),
                    profile: profile.into(),
                    url: row.url.clone(),
                    domain: host,
                    title: row.title.clone(),
                    visit_count: row.visit_count,
                    last_visit_unix: row.last_visit_unix,
                    severity: "high".into(),
                    threat_type: "phishing".into(),
                    category: "Phishing / Look-Alike".into(),
                    reason: format!("Deceptive subdomain impersonating '{b}'."),
                    target_brand: Some(b),
                });
            }

            // Same SLD on a different TLD is only suspicious if the TLD is high-risk
            if host_sld == brand_sld {
                if SUSPICIOUS_TLDS.iter().any(|tld| host.ends_with(tld)) {
                    return Some(BrowserThreatFinding {
                        browser: browser.into(),
                        profile: profile.into(),
                        url: row.url.clone(),
                        domain: host,
                        title: row.title.clone(),
                        visit_count: row.visit_count,
                        last_visit_unix: row.last_visit_unix,
                        severity: "high".into(),
                        threat_type: "phishing".into(),
                        category: "Phishing / Look-Alike".into(),
                        reason: format!("Brand name '{brand_sld}' hosted on high-risk TLD."),
                        target_brand: Some(b),
                    });
                }
                continue;
            }

            let dist_raw = levenshtein(&host_sld, &brand_sld);
            let brand_sld_norm = normalize_confusables(&brand_sld);
            let confusable_exact = host_sld_norm == brand_sld_norm;
            let max_dist = if brand_sld.len() >= 8 { 2 } else { 1 };
            if confusable_exact || (dist_raw > 0 && dist_raw <= max_dist) {
                return Some(BrowserThreatFinding {
                    browser: browser.into(),
                    profile: profile.into(),
                    url: row.url.clone(),
                    domain: host,
                    title: row.title.clone(),
                    visit_count: row.visit_count,
                    last_visit_unix: row.last_visit_unix,
                    severity: "high".into(),
                    threat_type: "phishing".into(),
                    category: "Typosquatting".into(),
                    reason: format!("Domain closely resembles '{b}' (edit distance {dist_raw})."),
                    target_brand: Some(b),
                });
            }
        }
    }

    // 4. Leaked tokens/secrets in URL query or fragment
    if has_leaked_secret_param(&url_l)
        || url_l.contains("discord.com/api/webhooks/")
        || url_l.contains("hooks.slack.com/services/")
    {
        return Some(BrowserThreatFinding {
            browser: browser.into(),
            profile: profile.into(),
            url: row.url.clone(),
            domain: host,
            title: row.title.clone(),
            visit_count: row.visit_count,
            last_visit_unix: row.last_visit_unix,
            severity: "high".into(),
            threat_type: "phishing".into(),
            category: "Secret Exposed in URL".into(),
            reason: "URL contains a sensitive token, secret, password, or webhook key stored in browser history.".into(),
            target_brand: None,
        });
    }

    // 5. Suspicious TLD + Phishing lure keyword
    let has_bad_tld = SUSPICIOUS_TLDS.iter().any(|tld| host.ends_with(tld));
    let has_lure = LURE_KEYWORDS.iter().any(|kw| url_l.contains(kw));
    if has_bad_tld && has_lure {
        return Some(BrowserThreatFinding {
            browser: browser.into(),
            profile: profile.into(),
            url: row.url.clone(),
            domain: host,
            title: row.title.clone(),
            visit_count: row.visit_count,
            last_visit_unix: row.last_visit_unix,
            severity: "medium".into(),
            threat_type: "phishing".into(),
            category: "Suspicious Phishing Lure".into(),
            reason: "High-risk TLD combined with authentication/wallet lure keywords.".into(),
            target_brand: None,
        });
    }

    // 6. Direct public IPv4 URL
    if is_ipv4(&host) {
        return Some(BrowserThreatFinding {
            browser: browser.into(),
            profile: profile.into(),
            url: row.url.clone(),
            domain: host,
            title: row.title.clone(),
            visit_count: row.visit_count,
            last_visit_unix: row.last_visit_unix,
            severity: "medium".into(),
            threat_type: "malware".into(),
            category: "Raw IP Endpoint".into(),
            reason: "Direct connection to a public IPv4 address instead of a verified domain.".into(),
            target_brand: None,
        });
    }

    // 7. Executable download over plain HTTP
    if url_l.starts_with("http://")
        && [".exe", ".msi", ".scr", ".bat", ".ps1", ".vbs", ".hta"]
            .iter()
            .any(|ext| url_l.split('?').next().unwrap_or("").ends_with(ext))
    {
        return Some(BrowserThreatFinding {
            browser: browser.into(),
            profile: profile.into(),
            url: row.url.clone(),
            domain: host,
            title: row.title.clone(),
            visit_count: row.visit_count,
            last_visit_unix: row.last_visit_unix,
            severity: "medium".into(),
            threat_type: "malware".into(),
            category: "Insecure Executable URL".into(),
            reason: "Executable file URL over unencrypted HTTP.".into(),
            target_brand: None,
        });
    }

    // 8. Unencrypted HTTP login/auth page
    if url_l.starts_with("http://")
        && ["/login", "/signin", "/auth", "/oauth", "/admin"]
            .iter()
            .any(|p| url_l.contains(p))
    {
        return Some(BrowserThreatFinding {
            browser: browser.into(),
            profile: profile.into(),
            url: row.url.clone(),
            domain: host,
            title: row.title.clone(),
            visit_count: row.visit_count,
            last_visit_unix: row.last_visit_unix,
            severity: "low".into(),
            threat_type: "phishing".into(),
            category: "Unencrypted Auth Page".into(),
            reason: "Authentication or admin page visited over plain HTTP without TLS.".into(),
            target_brand: None,
        });
    }

    None
}

pub fn scan_browser_histories(
    limit_per_profile: usize,
    custom_brands: Vec<String>,
    include_heuristics: bool,
) -> Result<BrowserScanReport> {
    let datasets = LoadedDatasets::load_enabled();
    let dbs = discover_browser_dbs();
    let mut profiles = Vec::new();
    let mut findings = Vec::new();
    let mut total_urls_scanned = 0usize;
    let mut seen = HashSet::new();

    for (idx, (browser, profile, db_path, is_firefox)) in dbs.into_iter().enumerate() {
        let tmp = std::env::temp_dir().join(format!(
            "yec-bscan-{}-{idx}-{}.sqlite",
            std::process::id(),
            chrono::Utc::now().timestamp_millis()
        ));
        if fs::copy(&db_path, &tmp).is_err() {
            continue;
        }
        let sql = if is_firefox {
            format!(
                "SELECT url, COALESCE(title, ''), COALESCE(visit_count, 0), COALESCE(last_visit_date, 0) FROM moz_places ORDER BY last_visit_date DESC LIMIT {limit_per_profile}"
            )
        } else {
            format!(
                "SELECT url, COALESCE(title, ''), COALESCE(visit_count, 0), COALESCE(last_visit_time, 0) FROM urls ORDER BY last_visit_time DESC LIMIT {limit_per_profile}"
            )
        };
        let rows = sqlite_win::query_history(&tmp, &sql, is_firefox).unwrap_or_default();
        let _ = fs::remove_file(&tmp);

        total_urls_scanned += rows.len();
        profiles.push(BrowserProfileInfo {
            browser: browser.clone(),
            profile: profile.clone(),
            db_path: db_path.display().to_string(),
            urls_scanned: rows.len(),
        });

        for row in rows {
            if let Some(f) = analyze_url(
                &browser,
                &profile,
                &row,
                &custom_brands,
                &datasets,
                include_heuristics,
            ) {
                let key = format!("{}|{}|{}", f.browser, f.category, f.url);
                if seen.insert(key) {
                    findings.push(f);
                }
            }
        }
    }

    findings.sort_by(|a, b| {
        let rank = |s: &str| match s {
            "high" => 3,
            "medium" => 2,
            _ => 1,
        };
        rank(&b.severity)
            .cmp(&rank(&a.severity))
            .then_with(|| b.last_visit_unix.cmp(&a.last_visit_unix))
    });

    let mut counts = BrowserThreatCounts::default();
    for f in &findings {
        match f.severity.as_str() {
            "high" => counts.high += 1,
            "medium" => counts.medium += 1,
            _ => counts.low += 1,
        }
    }

    Ok(BrowserScanReport {
        scanned_at: chrono::Local::now().format("%Y-%m-%d %H:%M:%S").to_string(),
        profiles,
        total_urls_scanned,
        datasets_used: datasets.active_names,
        dataset_entries_loaded: datasets.total_entries,
        counts,
        findings,
    })
}

#[tauri::command]
pub async fn scan_browser_history_threats(
    app: AppHandle,
    limit_per_profile: Option<usize>,
    custom_domains: Option<Vec<String>>,
    include_heuristics: Option<bool>,
) -> Result<BrowserScanReport> {
    let limit = limit_per_profile.unwrap_or(5000).clamp(100, 25_000);
    let brands = custom_domains.unwrap_or_default();
    let heuristics = include_heuristics.unwrap_or(true);
    let report = tauri::async_runtime::spawn_blocking(move || scan_browser_histories(limit, brands, heuristics))
        .await
        .map_err(|e| YeCryptError::InvalidPath(e.to_string()))??;
    if let Some(sched) = app.try_state::<BrowserScanScheduler>() {
        sched.record_manual_history(&report);
    }
    Ok(report)
}

#[tauri::command]
pub fn list_threat_datasets() -> Result<Vec<ThreatDatasetStatus>> {
    Ok(load_dataset_statuses_sync())
}

async fn fetch_feed_text(url: &str) -> std::result::Result<String, String> {
    let client = reqwest::Client::builder()
        .http1_only()
        .connect_timeout(std::time::Duration::from_secs(15))
        .timeout(std::time::Duration::from_secs(45))
        .pool_max_idle_per_host(0)
        .user_agent("Mozilla/5.0 (compatible; YeCrypt/1.0)")
        .build()
        .map_err(|e| format!("HTTP client error: {e}"))?;

    match client.get(url).send().await {
        Ok(resp) if resp.status().is_success() => {
            let text = resp.text().await.map_err(|e| format!("{url}: {e}"))?;
            if text.trim().is_empty() {
                return Err(format!("{url}: empty response"));
            }
            return Ok(text);
        }
        Ok(resp) => {
            return Err(format!("{url}: HTTP {}", resp.status()));
        }
        Err(reqwest_err) => {
            // Fallback to Windows built-in curl.exe (uses Schannel + system proxy)
            #[cfg(windows)]
            {
                let u = url.to_string();
                let curl_res = tauri::async_runtime::spawn_blocking(move || {
                    use std::os::windows::process::CommandExt;
                    let mut cmd = std::process::Command::new("curl.exe");
                    cmd.creation_flags(0x08000000);
                    cmd.args([
                        "-fsSL",
                        "--max-time",
                        "35",
                        "-A",
                        "Mozilla/5.0 (compatible; YeCrypt/1.0)",
                        "--",
                        &u,
                    ]);
                    cmd.output()
                })
                .await;

                if let Ok(Ok(out)) = curl_res {
                    if out.status.success() {
                        let txt = String::from_utf8_lossy(&out.stdout).to_string();
                        if !txt.trim().is_empty() {
                            return Ok(txt);
                        }
                    }
                }
            }
            Err(format!("{url}: {reqwest_err}"))
        }
    }
}

async fn resolve_feed_payload(
    raw_body: String,
) -> std::result::Result<(String, Option<YecBotDatasetMeta>), String> {
    let trimmed = raw_body.trim_start();
    if trimmed.starts_with('{') {
        if let Ok(meta) = serde_json::from_str::<YecBotDatasetMeta>(trimmed) {
            if let Some(ref dl_url) = meta.download_url {
                let dl = dl_url.trim();
                if dl.starts_with("http://") || dl.starts_with("https://") {
                    let feed_body = fetch_feed_text(dl).await?;
                    return Ok((feed_body, Some(meta)));
                }
            }
        }
    }
    Ok((raw_body, None))
}

#[tauri::command]
pub async fn update_threat_dataset(id: String) -> Result<ThreatDatasetStatus> {
    let statuses = load_dataset_statuses_sync();
    let existing = statuses
        .iter()
        .find(|s| s.id == id)
        .cloned()
        .ok_or_else(|| YeCryptError::InvalidPath(format!("Unknown dataset: {id}")))?;

    let urls: Vec<String> = if let Some(bf) = BUILTIN_FEEDS.iter().find(|b| b.id == id) {
        bf.mirrors.iter().map(|u| (*u).to_string()).collect()
    } else if !existing.source_url.is_empty() {
        vec![existing.source_url.clone()]
    } else {
        return Err(YeCryptError::InvalidPath(
            "Custom local dataset has no remote URL to refresh.".into(),
        ));
    };

    let mut body_opt: Option<String> = None;
    let mut errors = Vec::new();
    for url in &urls {
        match fetch_feed_text(url).await {
            Ok(text) => {
                body_opt = Some(text);
                break;
            }
            Err(e) => errors.push(e),
        }
    }

    let raw_body = body_opt.ok_or_else(|| {
        YeCryptError::InvalidPath(format!("All feed mirrors failed ({})", errors.join(" | ")))
    })?;

    let (body, meta_opt) = resolve_feed_payload(raw_body)
        .await
        .map_err(YeCryptError::InvalidPath)?;

    let kind = existing.kind.clone();
    let id_clone = existing.id.clone();
    tauri::async_runtime::spawn_blocking(move || {
        let raw_line_count = body.lines().filter(|l| !l.trim().is_empty()).count();
        let entries = parse_feed_entries(&body, &kind);
        if entries.is_empty() {
            return Err(YeCryptError::InvalidPath(
                "Feed downloaded but contained 0 valid entries.".into(),
            ));
        }
        let serialized = entries.join("\n");
        let dir = feeds_dir();
        fs::create_dir_all(&dir)?;
        let data_path = feed_data_path(&id_clone);
        fs::write(&data_path, serialized.as_bytes())?;

        let mut statuses = load_dataset_statuses_sync();
        let target = statuses
            .iter_mut()
            .find(|s| s.id == id_clone)
            .ok_or_else(|| YeCryptError::InvalidPath(format!("Unknown dataset: {id_clone}")))?;

        if let Some(meta) = meta_opt {
            if let Some(desc) = meta.description.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
                target.description = match meta.source_repo.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
                    Some(repo) => format!("{desc} ({repo})"),
                    None => desc.to_string(),
                };
            }
            if let Some(cat) = meta.category.as_deref().filter(|s| !s.trim().is_empty()) {
                target.threat_type = normalize_threat_type(cat);
            }
            target.line_count = meta.line_count.or(Some(raw_line_count));
            if meta.source_repo.is_some() {
                target.source_repo = meta.source_repo;
            }
        } else {
            target.line_count = Some(raw_line_count);
        }

        target.downloaded = true;
        target.enabled = true;
        target.entry_count = entries.len();
        target.size_bytes = serialized.len() as u64;
        target.updated_at = Some(chrono::Local::now().format("%Y-%m-%d %H:%M:%S").to_string());

        let updated = target.clone();
        save_dataset_statuses_sync(&statuses)?;
        Ok(updated)
    })
    .await
    .map_err(|e| YeCryptError::InvalidPath(e.to_string()))?
}

#[tauri::command]
pub fn toggle_threat_dataset(id: String, enabled: bool) -> Result<Vec<ThreatDatasetStatus>> {
    let mut statuses = load_dataset_statuses_sync();
    if let Some(st) = statuses.iter_mut().find(|s| s.id == id) {
        st.enabled = enabled;
    }
    save_dataset_statuses_sync(&statuses)?;
    Ok(statuses)
}

#[tauri::command]
pub fn delete_threat_dataset(id: String) -> Result<Vec<ThreatDatasetStatus>> {
    let _ = fs::remove_file(feed_data_path(&id));
    let mut statuses = load_dataset_statuses_sync();
    if let Some(pos) = statuses.iter().position(|s| s.id == id) {
        if statuses[pos].builtin {
            statuses[pos].downloaded = false;
            statuses[pos].entry_count = 0;
            statuses[pos].size_bytes = 0;
            statuses[pos].updated_at = None;
        } else {
            statuses.remove(pos);
        }
    }
    save_dataset_statuses_sync(&statuses)?;
    Ok(statuses)
}

#[tauri::command]
pub fn import_custom_threat_dataset(
    file_path: String,
    name: Option<String>,
    threat_type: Option<String>,
) -> Result<ThreatDatasetStatus> {
    let path = Path::new(&file_path);
    let raw = fs::read_to_string(path)?;
    let url_count = raw
        .lines()
        .take(200)
        .filter(|l| {
            let tl = l.to_ascii_lowercase();
            tl.contains("http://") || tl.contains("https://")
        })
        .count();
    let kind = if url_count > 0 { "urls" } else { "domains" };
    let entries = parse_feed_entries(&raw, kind);
    if entries.is_empty() {
        return Err(YeCryptError::InvalidPath(
            "No valid domains or URLs found in the selected file.".into(),
        ));
    }

    let id = format!("custom_{}", chrono::Utc::now().timestamp_millis());
    let display_name = name
        .filter(|n| !n.trim().is_empty())
        .unwrap_or_else(|| {
            path.file_name()
                .map(|n| n.to_string_lossy().to_string())
                .unwrap_or_else(|| "Custom Blocklist".into())
        });
    let resolved_threat_type = threat_type
        .as_deref()
        .filter(|t| !t.trim().is_empty() && !t.eq_ignore_ascii_case("auto"))
        .map(normalize_threat_type)
        .unwrap_or_else(|| infer_threat_type_from_hint(&format!("{file_path} {display_name}")));

    let serialized = entries.join("\n");
    fs::create_dir_all(feeds_dir())?;
    fs::write(feed_data_path(&id), serialized.as_bytes())?;

    let status = ThreatDatasetStatus {
        id,
        name: display_name,
        description: format!("Imported from {}", path.display()),
        kind: kind.into(),
        threat_type: resolved_threat_type,
        source_url: String::new(),
        builtin: false,
        downloaded: true,
        enabled: true,
        entry_count: entries.len(),
        line_count: Some(raw.lines().filter(|l| !l.trim().is_empty()).count()),
        source_repo: None,
        size_bytes: serialized.len() as u64,
        updated_at: Some(chrono::Local::now().format("%Y-%m-%d %H:%M:%S").to_string()),
    };

    let mut statuses = load_dataset_statuses_sync();
    statuses.push(status.clone());
    save_dataset_statuses_sync(&statuses)?;
    Ok(status)
}

#[tauri::command]
pub async fn add_custom_online_dataset(
    url: String,
    name: Option<String>,
    kind: Option<String>,
    threat_type: Option<String>,
) -> Result<ThreatDatasetStatus> {
    let clean_url = url.trim().to_string();
    let lower = clean_url.to_ascii_lowercase();
    if !(lower.starts_with("http://") || lower.starts_with("https://")) {
        return Err(YeCryptError::InvalidPath(
            "Dataset URL must start with http:// or https://".into(),
        ));
    }

    let raw_body = fetch_feed_text(&clean_url)
        .await
        .map_err(YeCryptError::InvalidPath)?;
    let (body, meta_opt) = resolve_feed_payload(raw_body)
        .await
        .map_err(YeCryptError::InvalidPath)?;

    let host_hint = extract_host(&lower).unwrap_or_else(|| "Custom Online Feed".into());
    tauri::async_runtime::spawn_blocking(move || {
        let raw_line_count = body.lines().filter(|l| !l.trim().is_empty()).count();
        let detected_kind = match kind.as_deref().map(str::trim) {
            Some("urls") => "urls",
            Some("domains") => "domains",
            _ => {
                let url_count = body
                    .lines()
                    .filter(|l| {
                        let t = l.trim();
                        !t.is_empty() && !t.starts_with('#') && !t.starts_with('!') && !t.starts_with("//")
                    })
                    .take(200)
                    .filter(|l| {
                        let tl = l.to_ascii_lowercase();
                        tl.contains("http://") || tl.contains("https://")
                    })
                    .count();
                if url_count > 0 { "urls" } else { "domains" }
            }
        };

        let entries = parse_feed_entries(&body, detected_kind);
        if entries.is_empty() {
            return Err(YeCryptError::InvalidPath(
                "No valid domains, IPs, or URLs found in the remote feed.".into(),
            ));
        }

        let id = format!("custom_url_{}", chrono::Utc::now().timestamp_millis());
        let meta_name = meta_opt
            .as_ref()
            .and_then(|m| m.name.as_deref())
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(String::from);
        let display_name = name
            .filter(|n| !n.trim().is_empty())
            .or(meta_name)
            .unwrap_or(host_hint);

        let meta_repo = meta_opt
            .as_ref()
            .and_then(|m| m.source_repo.as_deref())
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(String::from);
        let meta_desc = meta_opt
            .as_ref()
            .and_then(|m| m.description.as_deref())
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(String::from);
        let description = match (meta_desc, meta_repo.as_deref()) {
            (Some(d), Some(r)) => format!("{d} ({r})"),
            (Some(d), None) => d,
            (None, Some(r)) => format!("Repository: {r}"),
            (None, None) => format!("Online feed: {clean_url}"),
        };

        let meta_cat = meta_opt
            .as_ref()
            .and_then(|m| m.category.as_deref())
            .map(str::trim)
            .filter(|s| !s.is_empty());
        let resolved_threat_type = threat_type
            .as_deref()
            .filter(|t| !t.trim().is_empty() && !t.eq_ignore_ascii_case("auto"))
            .map(normalize_threat_type)
            .or_else(|| meta_cat.map(normalize_threat_type))
            .unwrap_or_else(|| infer_threat_type_from_hint(&format!("{clean_url} {display_name}")));

        let line_count = meta_opt
            .as_ref()
            .and_then(|m| m.line_count)
            .or(Some(raw_line_count));

        let serialized = entries.join("\n");
        fs::create_dir_all(feeds_dir())?;
        fs::write(feed_data_path(&id), serialized.as_bytes())?;

        let status = ThreatDatasetStatus {
            id,
            name: display_name,
            description,
            kind: detected_kind.into(),
            threat_type: resolved_threat_type,
            source_url: clean_url,
            builtin: false,
            downloaded: true,
            enabled: true,
            entry_count: entries.len(),
            line_count,
            source_repo: meta_repo,
            size_bytes: serialized.len() as u64,
            updated_at: Some(chrono::Local::now().format("%Y-%m-%d %H:%M:%S").to_string()),
        };

        let mut statuses = load_dataset_statuses_sync();
        statuses.push(status.clone());
        save_dataset_statuses_sync(&statuses)?;
        Ok(status)
    })
    .await
    .map_err(|e| YeCryptError::InvalidPath(e.to_string()))?
}

#[tauri::command]
pub fn save_browser_scan_report(path: String, content: String) -> Result<()> {
    fs::write(Path::new(&path), content.as_bytes())?;
    Ok(())
}

// ───────────────────── Browser Extension Security Audit ─────────────────────

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct BrowserExtensionInfo {
    pub browser: String,
    pub profile: String,
    pub id: String,
    pub name: String,
    pub version: String,
    pub manifest_version: u32,
    pub description: String,
    pub risk: String, // "high" | "medium" | "low" | "clean"
    pub store_status: String, // "verified" | "removed" | "sideloaded" | "unchecked"
    pub store_source: String,
    pub flagged_permissions: Vec<String>,
    pub all_permissions: Vec<String>,
    pub host_permissions: Vec<String>,
    pub reasons: Vec<String>,
}

#[derive(Debug, Clone, Default, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct BrowserExtensionCounts {
    pub total: usize,
    pub high: usize,
    pub medium: usize,
    pub low: usize,
    pub clean: usize,
    pub removed_from_store: usize,
    pub sideloaded: usize,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct BrowserExtensionsReport {
    pub scanned_at: String,
    pub checked_stores: bool,
    pub counts: BrowserExtensionCounts,
    pub extensions: Vec<BrowserExtensionInfo>,
}

fn discover_browser_profiles() -> Vec<(String, String, PathBuf, bool)> {
    let mut out = Vec::new();
    let local = std::env::var_os("LOCALAPPDATA").map(PathBuf::from);
    let roaming = std::env::var_os("APPDATA").map(PathBuf::from);

    if let Some(ref l) = local {
        for (browser, rel) in [
            ("Google Chrome", "Google/Chrome/User Data"),
            ("Microsoft Edge", "Microsoft/Edge/User Data"),
            ("Brave", "BraveSoftware/Brave-Browser/User Data"),
            ("Vivaldi", "Vivaldi/User Data"),
        ] {
            let base = l.join(rel);
            if let Ok(rd) = fs::read_dir(&base) {
                for entry in rd.flatten() {
                    let p = entry.path();
                    if p.is_dir() && (p.join("Extensions").is_dir() || p.join("History").is_file()) {
                        let prof = p
                            .file_name()
                            .map(|n| n.to_string_lossy().to_string())
                            .unwrap_or_else(|| "Default".into());
                        out.push((browser.to_string(), prof, p, false));
                    }
                }
            }
        }
    }

    if let Some(ref r) = roaming {
        let opera_dir = r.join("Opera Software/Opera Stable");
        if opera_dir.is_dir() {
            out.push(("Opera".into(), "Default".into(), opera_dir, false));
        }
        let ff_profiles = r.join("Mozilla/Firefox/Profiles");
        if let Ok(rd) = fs::read_dir(&ff_profiles) {
            for entry in rd.flatten() {
                let p = entry.path();
                if p.is_dir() && (p.join("extensions.json").is_file() || p.join("places.sqlite").is_file()) {
                    let prof = p
                        .file_name()
                        .map(|n| n.to_string_lossy().to_string())
                        .unwrap_or_else(|| "default".into());
                    out.push(("Firefox".into(), prof, p, true));
                }
            }
        }
    }
    out
}

fn resolve_i18n_string(ext_dir: &Path, raw: &str) -> String {
    let trimmed = raw.trim();
    if !(trimmed.starts_with("__MSG_") && trimmed.ends_with("__")) {
        return trimmed.to_string();
    }
    let key = &trimmed[6..trimmed.len() - 2];
    for locale in ["en", "en_US", "en_GB", "pt_BR", "pt"] {
        let msg_path = ext_dir.join("_locales").join(locale).join("messages.json");
        if let Ok(txt) = fs::read_to_string(&msg_path) {
            if let Ok(val) = serde_json::from_str::<serde_json::Value>(&txt) {
                if let Some(msg) = val.get(key).and_then(|v| v.get("message")).and_then(|m| m.as_str()) {
                    if !msg.trim().is_empty() {
                        return msg.trim().to_string();
                    }
                }
                // Case-insensitive fallback
                let key_l = key.to_ascii_lowercase();
                if let Some(obj) = val.as_object() {
                    for (k, v) in obj {
                        if k.to_ascii_lowercase() == key_l {
                            if let Some(msg) = v.get("message").and_then(|m| m.as_str()) {
                                if !msg.trim().is_empty() {
                                    return msg.trim().to_string();
                                }
                            }
                        }
                    }
                }
            }
        }
    }
    trimmed.to_string()
}

const KNOWN_TRUSTED_EXTENSION_IDS: &[&str] = &[
    // Password Managers
    "aeblfdkhhhdcdjpifhhbdiojplfjncoa", // 1Password
    "nngceckbapebfimnlniiiahkandclblb", // Bitwarden
    "hdokiejnpimakedhajhdlcegeplioahd", // LastPass
    "fdjamakpfbbddfjaooikfcpapjohcfmg", // Dashlane
    "ghmbeldphafepmbegfdlkpapadhbakde", // Proton Pass
    "oboonakemofpalcgghocfoadofidjkkk", // KeePassXC-Browser
    "bhghoamapcdpbohphigoooaddinpkbai", // Authenticator
    // Ad Blockers / Privacy
    "cjpalhdlnbpafiamejdnhcphjbkeiagm", // uBlock Origin
    "ddkjiahejlhfcafbddmgiahcphecmpfh", // uBlock Origin Lite
    "bgnkhhnnamicmpeenaelnjggikabbkpo", // AdGuard AdBlocker
    "gighmmpiobklfepjocnamgkkbiglidom", // AdBlock
    "cfhdojbkjhnklbpkdaibdccddilifddb", // Adblock Plus
    "pkehgijcmpdhfbdbbnkijodmdjhbjlgp", // Privacy Badger
    "fihnjjcciajhdojfnbdddfaoknhalnja", // I don't care about cookies
    // Productivity / Dev / Utilities
    "eimadpbcbfnmbkopoojfekhnkhdbieeh", // Dark Reader
    "kbfnbcaeplbcioakkpcpgfkobkghlhen", // Grammarly
    "aapbdbdomjkkjkaonfhkkikfgjllcleb", // Google Translate
    "ghbmnnjooekpmoecnnnilnnbdlolhkhi", // Google Docs Offline
    "fmkadmapgofadopljbjfkapdkoienihi", // React Developer Tools
    "nhdogjmejiglipccpnnnanhbledajbpd", // Vue.js devtools
    "lmhkpmbekcpmknklioeibfkpmmfibljd", // Redux DevTools
    "mnjggcdmjocbbbhaepdhchncahnbgone", // SponsorBlock
    "gebbhagfogifgggkldgodflihgfeippi", // Return YouTube Dislike
    "dhdgffkkebhmkfjojejmpbldmpobfkfo", // Tampermonkey
    // Wallets
    "nkbihfbeogaeaoehlefnkodbefgpgknn", // MetaMask
    "bfnaelmomeimhlpmgjnjophhpkkoljpa", // Phantom
    // Built-in Chrome/Edge components
    "nmmhkkegccagdldgiimedpiccmgmieda", // Chrome Web Store Payments
    "pkedcjkdefgpdelpbcmbmeomcjbeemfm", // Chrome Media Router
    "mhjfbmdgcfjbbpaeojofohoefgiehjai", // Chrome PDF Viewer
    // Firefox trusted add-ons
    "uBlock0@rayhill.net",
    "{446900e4-71c2-419f-a6a7-df9c091e268b}", // Bitwarden
    "{d634138d-c276-4fc8-924b-40a0ea21d284}", // 1Password
    "addon@darkreader.org",
    "jid1-MnnxcxisBPnSXQ@jetpack", // Privacy Badger
    "78272b6fa58f4a1abaac99321d503a20@proton.me", // Proton Pass
];

fn is_broad_host(pattern: &str) -> bool {
    let p = pattern.trim().to_ascii_lowercase();
    matches!(
        p.as_str(),
        "<all_urls>" | "*://*/*" | "http://*/*" | "https://*/*" | "*://*" | "http://*" | "https://*"
    )
}

fn evaluate_extension_risk(
    ext_id: &str,
    permissions: &[String],
    host_permissions: &[String],
    content_script_matches: &[String],
    manifest_version: u32,
    store_source: &str,
    sideloaded: bool,
) -> (String, Vec<String>, Vec<String>) {
    let mut flagged = Vec::new();
    let mut reasons = Vec::new();
    let mut score: u8 = 0; // 3 = high, 2 = medium, 1 = low, 0 = clean
    let is_known_trusted = !sideloaded
        && KNOWN_TRUSTED_EXTENSION_IDS
            .iter()
            .any(|id| id.eq_ignore_ascii_case(ext_id));

    let all_hosts: Vec<&String> = host_permissions.iter().chain(content_script_matches.iter()).collect();
    let has_broad_host = all_hosts.iter().any(|h| is_broad_host(h))
        || permissions.iter().any(|p| is_broad_host(p));

    if has_broad_host {
        flagged.push("<all_urls> / All Sites".into());
        reasons.push("Can read and modify data on all websites you visit.".into());
        score = score.max(2);
    }

    let has_perm = |name: &str| permissions.iter().any(|p| p.eq_ignore_ascii_case(name));

    if has_perm("debugger") {
        flagged.push("debugger".into());
        reasons.push("Has debugger API access (full low-level control over browser tabs and network).".into());
        score = score.max(3);
    }
    if has_perm("cookies") {
        flagged.push("cookies".into());
        if has_broad_host && (has_perm("webRequest") || has_perm("clipboardRead") || sideloaded) {
            reasons.push("Can read session cookies across all sites combined with network/clipboard/sideload access.".into());
            score = score.max(3);
        } else {
            reasons.push("Can read and modify browser cookies.".into());
            score = score.max(if has_broad_host { 2 } else { 1 });
        }
    }
    if has_perm("clipboardRead") || has_perm("clipboardWrite") {
        if has_perm("clipboardRead") {
            flagged.push("clipboardRead".into());
            reasons.push("Can silently read contents copied to your clipboard (passwords, seeds, tokens).".into());
            score = score.max(if has_broad_host || sideloaded { 3 } else { 2 });
        } else {
            flagged.push("clipboardWrite".into());
            reasons.push("Can overwrite clipboard contents.".into());
            score = score.max(1);
        }
    }
    if has_perm("webRequest") || has_perm("webRequestBlocking") {
        flagged.push("webRequest".into());
        reasons.push("Can intercept, inspect, or alter HTTP/HTTPS network requests.".into());
        score = score.max(if sideloaded && has_broad_host { 3 } else { 2 });
    }
    if has_perm("scripting") && has_broad_host {
        flagged.push("scripting".into());
        reasons.push("Can inject JavaScript into pages where it has host access.".into());
        score = score.max(if sideloaded { 3 } else { 2 });
    } else if !content_script_matches.is_empty() && content_script_matches.iter().any(|m| is_broad_host(m)) {
        flagged.push("content_scripts (all sites)".into());
        reasons.push("Injects content scripts into every web page.".into());
        score = score.max(1);
    }
    if has_perm("nativeMessaging") {
        flagged.push("nativeMessaging".into());
        reasons.push("Can communicate with external native executables on the OS.".into());
        score = score.max(if sideloaded { 3 } else { 1 });
    }
    if has_perm("management") {
        flagged.push("management".into());
        reasons.push("Can inspect, enable, or disable other installed extensions.".into());
        score = score.max(1);
    }
    if has_perm("history") || has_perm("downloads") {
        if has_perm("history") {
            flagged.push("history".into());
        }
        if has_perm("downloads") {
            flagged.push("downloads".into());
        }
        reasons.push("Can read browsing history or manage downloads.".into());
        score = score.max(1);
    }
    if sideloaded {
        reasons.push(format!("Installed outside official store ({store_source})."));
        score = score.max(if has_broad_host { 3 } else { 2 });
    }
    if manifest_version == 2 {
        reasons.push("Uses legacy Manifest V2.".into());
        score = score.max(1);
    }

    if is_known_trusted {
        reasons.insert(0, "Well-known verified extension — broad permissions are expected for its functionality.".into());
        score = 0;
    }

    let risk = match score {
        3 => "high",
        2 => "medium",
        1 => "low",
        _ => "clean",
    };
    (risk.into(), flagged, reasons)
}

fn scan_chromium_extensions(browser: &str, profile: &str, profile_dir: &Path) -> Vec<BrowserExtensionInfo> {
    let mut out = Vec::new();
    let ext_root = profile_dir.join("Extensions");
    let Ok(rd) = fs::read_dir(&ext_root) else {
        return out;
    };

    // Read Chromium Preferences to accurately distinguish Web Store / built-in components from sideloaded extensions
    let prefs_settings: Option<serde_json::Map<String, serde_json::Value>> =
        fs::read_to_string(profile_dir.join("Preferences"))
            .ok()
            .and_then(|s| serde_json::from_str::<serde_json::Value>(&s).ok())
            .and_then(|v| {
                v.get("extensions")
                    .and_then(|e| e.get("settings"))
                    .and_then(|s| s.as_object())
                    .cloned()
            });

    for entry in rd.flatten() {
        let ext_id_path = entry.path();
        if !ext_id_path.is_dir() {
            continue;
        }
        let ext_id = entry.file_name().to_string_lossy().to_string();
        if ext_id == "Temp" {
            continue;
        }

        // Pick latest version directory
        let mut versions: Vec<PathBuf> = fs::read_dir(&ext_id_path)
            .ok()
            .into_iter()
            .flatten()
            .flatten()
            .map(|e| e.path())
            .filter(|p| p.is_dir() && p.join("manifest.json").is_file())
            .collect();
        versions.sort();
        let Some(ver_dir) = versions.pop() else {
            continue;
        };

        let Ok(raw) = fs::read_to_string(ver_dir.join("manifest.json")) else {
            continue;
        };
        let Ok(val) = serde_json::from_str::<serde_json::Value>(&raw) else {
            continue;
        };

        let raw_name = val.get("name").and_then(|v| v.as_str()).unwrap_or(&ext_id);
        let name = resolve_i18n_string(&ver_dir, raw_name);
        let version = val
            .get("version")
            .and_then(|v| v.as_str())
            .unwrap_or("0.0.0")
            .to_string();
        let manifest_version = val
            .get("manifest_version")
            .and_then(|v| v.as_u64())
            .unwrap_or(2) as u32;
        let raw_desc = val.get("description").and_then(|v| v.as_str()).unwrap_or("");
        let description = resolve_i18n_string(&ver_dir, raw_desc);

        let update_url = val
            .get("update_url")
            .and_then(|v| v.as_str())
            .unwrap_or("")
            .to_ascii_lowercase();

        let pref_entry = prefs_settings.as_ref().and_then(|m| m.get(&ext_id));
        let from_webstore = pref_entry
            .and_then(|p| p.get("from_webstore"))
            .and_then(|v| v.as_bool())
            .unwrap_or(false);
        let was_default = pref_entry
            .and_then(|p| p.get("was_installed_by_default"))
            .and_then(|v| v.as_bool())
            .unwrap_or(false);
        let pref_loc = pref_entry
            .and_then(|p| p.get("location"))
            .and_then(|v| v.as_i64())
            .unwrap_or(0);
        let is_component = was_default || matches!(pref_loc, 5 | 10);

        let (store_source, sideloaded) = if update_url.contains("clients2.google.com") {
            ("Chrome Web Store".to_string(), false)
        } else if update_url.contains("edge.microsoft.com") {
            ("Edge Add-ons".to_string(), false)
        } else if update_url.contains("addons.opera.com") {
            ("Opera Add-ons".to_string(), false)
        } else if is_component {
            (format!("{browser} Built-in"), false)
        } else if from_webstore {
            let store = if browser == "Microsoft Edge" {
                "Edge Add-ons"
            } else if browser == "Opera" {
                "Opera Add-ons"
            } else {
                "Chrome Web Store"
            };
            (store.to_string(), false)
        } else if update_url.is_empty() {
            ("Sideloaded / Unpacked".to_string(), true)
        } else {
            ("Custom Update URL".to_string(), true)
        };

        let mut permissions = Vec::new();
        let mut host_permissions = Vec::new();
        for key in ["permissions", "optional_permissions"] {
            if let Some(arr) = val.get(key).and_then(|v| v.as_array()) {
                for item in arr {
                    if let Some(s) = item.as_str() {
                        if s.contains("://") || s == "<all_urls>" {
                            host_permissions.push(s.to_string());
                        } else {
                            permissions.push(s.to_string());
                        }
                    }
                }
            }
        }
        if let Some(arr) = val.get("host_permissions").and_then(|v| v.as_array()) {
            for item in arr {
                if let Some(s) = item.as_str() {
                    host_permissions.push(s.to_string());
                }
            }
        }
        let mut content_matches = Vec::new();
        if let Some(cs) = val.get("content_scripts").and_then(|v| v.as_array()) {
            for item in cs {
                if let Some(matches) = item.get("matches").and_then(|v| v.as_array()) {
                    for m in matches {
                        if let Some(s) = m.as_str() {
                            content_matches.push(s.to_string());
                        }
                    }
                }
            }
        }

        let (risk, flagged_permissions, reasons) = evaluate_extension_risk(
            &ext_id,
            &permissions,
            &host_permissions,
            &content_matches,
            manifest_version,
            &store_source,
            sideloaded,
        );

        out.push(BrowserExtensionInfo {
            browser: browser.to_string(),
            profile: profile.to_string(),
            id: ext_id,
            name,
            version,
            manifest_version,
            description,
            risk,
            store_status: if sideloaded { "sideloaded" } else { "unchecked" }.into(),
            store_source,
            flagged_permissions,
            all_permissions: permissions,
            host_permissions,
            reasons,
        });
    }
    out
}

fn scan_firefox_extensions(profile: &str, profile_dir: &Path) -> Vec<BrowserExtensionInfo> {
    let mut out = Vec::new();
    let ext_json = profile_dir.join("extensions.json");
    let Ok(raw) = fs::read_to_string(&ext_json) else {
        return out;
    };
    let Ok(val) = serde_json::from_str::<serde_json::Value>(&raw) else {
        return out;
    };
    let Some(addons) = val.get("addons").and_then(|v| v.as_array()) else {
        return out;
    };

    for addon in addons {
        let typ = addon.get("type").and_then(|v| v.as_str()).unwrap_or("");
        if typ != "extension" {
            continue;
        }
        let location = addon.get("location").and_then(|v| v.as_str()).unwrap_or("");
        if location == "app-builtin" || location == "app-system-defaults" {
            continue;
        }

        let id = addon.get("id").and_then(|v| v.as_str()).unwrap_or("").to_string();
        let name = addon
            .get("defaultLocale")
            .and_then(|d| d.get("name"))
            .and_then(|n| n.as_str())
            .unwrap_or(&id)
            .to_string();
        let description = addon
            .get("defaultLocale")
            .and_then(|d| d.get("description"))
            .and_then(|n| n.as_str())
            .unwrap_or("")
            .to_string();
        let version = addon.get("version").and_then(|v| v.as_str()).unwrap_or("0.0.0").to_string();
        let source_uri = addon
            .get("sourceURI")
            .and_then(|v| v.as_str())
            .unwrap_or("")
            .to_ascii_lowercase();

        let (store_source, sideloaded) = if source_uri.contains("addons.mozilla.org") {
            ("Firefox AMO".to_string(), false)
        } else if source_uri.is_empty() {
            ("Sideloaded / Local".to_string(), true)
        } else {
            ("External Source".to_string(), true)
        };

        let mut permissions = Vec::new();
        let mut host_permissions = Vec::new();
        if let Some(up) = addon.get("userPermissions") {
            if let Some(arr) = up.get("permissions").and_then(|v| v.as_array()) {
                for p in arr {
                    if let Some(s) = p.as_str() {
                        permissions.push(s.to_string());
                    }
                }
            }
            if let Some(arr) = up.get("origins").and_then(|v| v.as_array()) {
                for p in arr {
                    if let Some(s) = p.as_str() {
                        host_permissions.push(s.to_string());
                    }
                }
            }
        }

        let (risk, flagged_permissions, reasons) = evaluate_extension_risk(
            &id,
            &permissions,
            &host_permissions,
            &[],
            3,
            &store_source,
            sideloaded,
        );

        out.push(BrowserExtensionInfo {
            browser: "Firefox".into(),
            profile: profile.to_string(),
            id,
            name,
            version,
            manifest_version: 3,
            description,
            risk,
            store_status: if sideloaded { "sideloaded" } else { "unchecked" }.into(),
            store_source,
            flagged_permissions,
            all_permissions: permissions,
            host_permissions,
            reasons,
        });
    }
    out
}

#[tauri::command]
pub async fn scan_browser_extensions(
    check_store_status: Option<bool>,
) -> Result<BrowserExtensionsReport> {
    let check_stores = check_store_status.unwrap_or(false);
    let mut extensions = tauri::async_runtime::spawn_blocking(|| {
        let mut all = Vec::new();
        for (browser, profile, profile_dir, is_firefox) in discover_browser_profiles() {
            if is_firefox {
                all.extend(scan_firefox_extensions(&profile, &profile_dir));
            } else {
                all.extend(scan_chromium_extensions(&browser, &profile, &profile_dir));
            }
        }
        all
    })
    .await
    .map_err(|e| YeCryptError::InvalidPath(e.to_string()))?;

    if check_stores && !extensions.is_empty() {
        let client = reqwest::Client::builder()
            .timeout(std::time::Duration::from_secs(8))
            .user_agent("Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36")
            .build()
            .map_err(|e| YeCryptError::InvalidPath(format!("HTTP client error: {e}")))?;

        let mut cache: HashMap<(String, String), String> = HashMap::new();
        let mut queries: Vec<(String, String, String)> = Vec::new();
        for ext in &extensions {
            if ext.store_status == "sideloaded" {
                continue;
            }
            let key = (ext.store_source.clone(), ext.id.clone());
            if cache.contains_key(&key) {
                continue;
            }
            let url = match ext.store_source.as_str() {
                "Chrome Web Store" => format!("https://chromewebstore.google.com/detail/{}", ext.id),
                "Edge Add-ons" => format!("https://microsoftedge.microsoft.com/addons/detail/{}", ext.id),
                "Firefox AMO" => format!("https://addons.mozilla.org/api/v5/addons/addon/{}/", ext.id),
                _ => continue,
            };
            cache.insert(key, "unchecked".into());
            queries.push((ext.store_source.clone(), ext.id.clone(), url));
        }

        for (source, id, url) in queries {
            let status = match client.get(&url).send().await {
                Ok(resp) if resp.status().as_u16() == 404 || resp.status().as_u16() == 410 => {
                    "removed".to_string()
                }
                Ok(resp) if resp.status().is_success() => "verified".to_string(),
                _ => "unchecked".to_string(),
            };
            cache.insert((source, id), status);
        }

        for ext in &mut extensions {
            if let Some(st) = cache.get(&(ext.store_source.clone(), ext.id.clone())) {
                ext.store_status = st.clone();
                if st == "removed" {
                    ext.risk = "high".into();
                    ext.reasons.insert(
                        0,
                        format!("Extension not found (404/410) on {} — may have been removed for policy/malware violations.", ext.store_source),
                    );
                }
            }
        }
    }

    extensions.sort_by(|a, b| {
        let rank = |r: &str| match r {
            "high" => 3,
            "medium" => 2,
            "low" => 1,
            _ => 0,
        };
        rank(&b.risk)
            .cmp(&rank(&a.risk))
            .then_with(|| a.name.to_lowercase().cmp(&b.name.to_lowercase()))
    });

    let mut counts = BrowserExtensionCounts {
        total: extensions.len(),
        ..Default::default()
    };
    for ext in &extensions {
        match ext.risk.as_str() {
            "high" => counts.high += 1,
            "medium" => counts.medium += 1,
            "low" => counts.low += 1,
            _ => counts.clean += 1,
        }
        if ext.store_status == "removed" {
            counts.removed_from_store += 1;
        }
        if ext.store_status == "sideloaded" {
            counts.sideloaded += 1;
        }
    }

    Ok(BrowserExtensionsReport {
        scanned_at: chrono::Local::now().format("%Y-%m-%d %H:%M:%S").to_string(),
        checked_stores: check_stores,
        counts,
        extensions,
    })
}

// ───────────────────── Scheduled Browser Audit & History ─────────────────────

const SCHEDULE_FILE: &str = "scan-schedule.json";

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct BrowserScanHistoryEntry {
    pub id: String,
    pub ran_at: String,
    pub trigger: String, // "manual" | "scheduled"
    pub urls_scanned: usize,
    pub threats_found: usize,
    pub new_threats: usize,
    pub extensions_scanned: usize,
    pub removed_extensions: usize,
    pub datasets_updated: usize,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
struct BrowserScanPersisted {
    enabled: bool,
    interval_hours: u64,
    auto_update_datasets: bool,
    check_extensions_stores: bool,
    include_heuristics: bool,
    last_run_at: Option<String>,
    last_run_unix: i64,
    seen_keys: HashSet<String>,
    history: Vec<BrowserScanHistoryEntry>,
}

impl Default for BrowserScanPersisted {
    fn default() -> Self {
        Self {
            enabled: false,
            interval_hours: 24,
            auto_update_datasets: true,
            check_extensions_stores: true,
            include_heuristics: true,
            last_run_at: None,
            last_run_unix: 0,
            seen_keys: HashSet::new(),
            history: Vec::new(),
        }
    }
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct BrowserScanScheduleStatus {
    pub enabled: bool,
    pub interval_hours: u64,
    pub auto_update_datasets: bool,
    pub check_extensions_stores: bool,
    pub include_heuristics: bool,
    pub last_run_at: Option<String>,
    pub history: Vec<BrowserScanHistoryEntry>,
}

pub struct BrowserScanScheduler {
    path: PathBuf,
    inner: Mutex<BrowserScanPersisted>,
}

impl BrowserScanScheduler {
    pub fn load() -> Self {
        let path = feeds_dir().join(SCHEDULE_FILE);
        let data: BrowserScanPersisted = fs::read_to_string(&path)
            .ok()
            .and_then(|s| serde_json::from_str(&s).ok())
            .unwrap_or_default();
        Self {
            path,
            inner: Mutex::new(data),
        }
    }

    fn save_locked(&self, data: &BrowserScanPersisted) {
        if let Some(parent) = self.path.parent() {
            let _ = fs::create_dir_all(parent);
        }
        if let Ok(json) = serde_json::to_string_pretty(data) {
            let _ = fs::write(&self.path, json);
        }
    }

    fn status(&self) -> BrowserScanScheduleStatus {
        let g = self.inner.lock().map(|d| d.clone()).unwrap_or_default();
        BrowserScanScheduleStatus {
            enabled: g.enabled,
            interval_hours: g.interval_hours,
            auto_update_datasets: g.auto_update_datasets,
            check_extensions_stores: g.check_extensions_stores,
            include_heuristics: g.include_heuristics,
            last_run_at: g.last_run_at,
            history: g.history,
        }
    }

    pub fn record_manual_history(&self, report: &BrowserScanReport) {
        if let Ok(mut g) = self.inner.lock() {
            let mut new_threats = 0usize;
            for f in &report.findings {
                if f.severity == "high" || f.severity == "medium" {
                    let key = format!("url|{}|{}", f.browser, f.url);
                    if g.seen_keys.insert(key) {
                        new_threats += 1;
                    }
                }
            }
            let entry = BrowserScanHistoryEntry {
                id: format!("bhist-{}", chrono::Utc::now().timestamp_millis()),
                ran_at: report.scanned_at.clone(),
                trigger: "manual".into(),
                urls_scanned: report.total_urls_scanned,
                threats_found: report.findings.len(),
                new_threats,
                extensions_scanned: 0,
                removed_extensions: 0,
                datasets_updated: 0,
            };
            g.history.insert(0, entry);
            if g.history.len() > 50 {
                g.history.truncate(50);
            }
            self.save_locked(&g);
        }
    }
}

async fn execute_scheduled_browser_scan(app: &AppHandle, trigger: &str) -> Result<BrowserScanScheduleStatus> {
    let (auto_update, check_stores, include_heuristics) = {
        let sched = app
            .try_state::<BrowserScanScheduler>()
            .ok_or_else(|| YeCryptError::InvalidPath("Browser scan scheduler not initialized.".into()))?;
        let g = sched.inner.lock().map_err(|_| YeCryptError::PqcError("Scheduler lock poisoned".into()))?;
        (g.auto_update_datasets, g.check_extensions_stores, g.include_heuristics)
    };

    let mut datasets_updated = 0usize;
    if auto_update {
        let feeds = load_dataset_statuses_sync();
        for ds in feeds {
            if ds.enabled && ds.downloaded && !ds.source_url.is_empty() {
                if update_threat_dataset(ds.id).await.is_ok() {
                    datasets_updated += 1;
                }
            }
        }
        if datasets_updated > 0 {
            crate::sinkhole::sync_after_dataset_update(app);
        }
    }

    let history_report = tauri::async_runtime::spawn_blocking(move || {
        scan_browser_histories(2500, Vec::new(), include_heuristics)
    })
    .await
    .map_err(|e| YeCryptError::InvalidPath(e.to_string()))??;

    let ext_report = scan_browser_extensions(Some(check_stores)).await?;

    let now_str = chrono::Local::now().format("%Y-%m-%d %H:%M:%S").to_string();
    let now_unix = chrono::Utc::now().timestamp();

    let (new_urls, new_removed_exts, status) = {
        let sched = app
            .try_state::<BrowserScanScheduler>()
            .ok_or_else(|| YeCryptError::InvalidPath("Browser scan scheduler not initialized.".into()))?;
        let mut g = sched.inner.lock().map_err(|_| YeCryptError::PqcError("Scheduler lock poisoned".into()))?;

        let mut new_urls = 0usize;
        for f in &history_report.findings {
            if f.severity == "high" || f.severity == "medium" {
                let key = format!("url|{}|{}", f.browser, f.url);
                if g.seen_keys.insert(key) {
                    new_urls += 1;
                }
            }
        }

        let mut new_removed_exts = 0usize;
        for ext in &ext_report.extensions {
            if ext.store_status == "removed" {
                let key = format!("removed-ext|{}|{}", ext.browser, ext.id);
                if g.seen_keys.insert(key) {
                    new_removed_exts += 1;
                }
            }
        }

        if g.seen_keys.len() > 5000 {
            g.seen_keys.clear();
        }

        let entry = BrowserScanHistoryEntry {
            id: format!("bhist-{}", chrono::Utc::now().timestamp_millis()),
            ran_at: now_str.clone(),
            trigger: trigger.into(),
            urls_scanned: history_report.total_urls_scanned,
            threats_found: history_report.findings.len(),
            new_threats: new_urls,
            extensions_scanned: ext_report.counts.total,
            removed_extensions: ext_report.counts.removed_from_store,
            datasets_updated,
        };
        g.last_run_at = Some(now_str.clone());
        g.last_run_unix = now_unix;
        g.history.insert(0, entry);
        if g.history.len() > 50 {
            g.history.truncate(50);
        }
        sched.save_locked(&g);

        (
            new_urls,
            new_removed_exts,
            BrowserScanScheduleStatus {
                enabled: g.enabled,
                interval_hours: g.interval_hours,
                auto_update_datasets: g.auto_update_datasets,
                check_extensions_stores: g.check_extensions_stores,
                include_heuristics: g.include_heuristics,
                last_run_at: g.last_run_at.clone(),
                history: g.history.clone(),
            },
        )
    };

    if new_urls > 0 || new_removed_exts > 0 {
        crate::notify::notify(
            app,
            crate::notify::Category::UnusualAccess,
            &format!("bscan-alert:{now_unix}"),
            "Browser Threat Alert",
            &format!(
                "Scheduled browser scan found {new_urls} new malicious URL(s) and {new_removed_exts} removed extension(s)."
            ),
        );
    }

    Ok(status)
}

pub fn spawn_scheduler(app: AppHandle) {
    std::thread::spawn(move || loop {
        std::thread::sleep(std::time::Duration::from_secs(60));
        let due = app
            .try_state::<BrowserScanScheduler>()
            .and_then(|s| s.inner.lock().ok().map(|g| {
                if !g.enabled {
                    return false;
                }
                let now = chrono::Utc::now().timestamp();
                let interval_secs = (g.interval_hours.max(1) * 3600) as i64;
                now - g.last_run_unix >= interval_secs
            }))
            .unwrap_or(false);
        if due {
            let _ = tauri::async_runtime::block_on(execute_scheduled_browser_scan(&app, "scheduled"));
        }
    });
}

#[tauri::command]
pub fn get_browser_scan_schedule(state: State<'_, BrowserScanScheduler>) -> BrowserScanScheduleStatus {
    state.status()
}

#[tauri::command]
pub fn set_browser_scan_schedule(
    state: State<'_, BrowserScanScheduler>,
    enabled: bool,
    interval_hours: u64,
    auto_update_datasets: bool,
    check_extensions_stores: bool,
    include_heuristics: bool,
) -> Result<BrowserScanScheduleStatus> {
    let mut g = state
        .inner
        .lock()
        .map_err(|_| YeCryptError::PqcError("Scheduler lock poisoned".into()))?;
    g.enabled = enabled;
    g.interval_hours = if interval_hours >= 168 { 168 } else { 24 };
    g.auto_update_datasets = auto_update_datasets;
    g.check_extensions_stores = check_extensions_stores;
    g.include_heuristics = include_heuristics;
    state.save_locked(&g);
    Ok(BrowserScanScheduleStatus {
        enabled: g.enabled,
        interval_hours: g.interval_hours,
        auto_update_datasets: g.auto_update_datasets,
        check_extensions_stores: g.check_extensions_stores,
        include_heuristics: g.include_heuristics,
        last_run_at: g.last_run_at.clone(),
        history: g.history.clone(),
    })
}

#[tauri::command]
pub async fn run_scheduled_browser_scan_now(app: AppHandle) -> Result<BrowserScanScheduleStatus> {
    execute_scheduled_browser_scan(&app, "scheduled").await
}

#[tauri::command]
pub fn clear_browser_scan_history(state: State<'_, BrowserScanScheduler>) -> BrowserScanScheduleStatus {
    if let Ok(mut g) = state.inner.lock() {
        g.history.clear();
        state.save_locked(&g);
    }
    state.status()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn detects_phishing_typosquatting_and_leaked_tokens() {
        let mk = |u: &str| RawHistoryRow {
            url: u.into(),
            title: "Login".into(),
            visit_count: 1,
            last_visit_unix: 1_700_000_000,
        };
        let empty_ds = LoadedDatasets::default();
        let f1 = analyze_url("Chrome", "Default", &mk("https://paypa1.com/signin"), &[], &empty_ds, true).unwrap();
        assert_eq!(f1.severity, "high");
        assert_eq!(f1.category, "Typosquatting");

        let f2 = analyze_url("Chrome", "Default", &mk("https://xn--pypal-4ve.com/login"), &[], &empty_ds, true).unwrap();
        assert_eq!(f2.severity, "high");
        assert_eq!(f2.category, "Homograph / Punycode");

        let f3 = analyze_url("Firefox", "default", &mk("https://app.example.com/cb?access_token=ghp_abc123456789"), &[], &empty_ds, true).unwrap();
        assert_eq!(f3.severity, "high");
        assert_eq!(f3.category, "Secret Exposed in URL");

        let f4 = analyze_url("Chrome", "Default", &mk("https://paypal.com.verify-user.xyz/login"), &[], &empty_ds, true).unwrap();
        assert_eq!(f4.severity, "high");
        assert_eq!(f4.category, "Phishing / Look-Alike");

        // Dataset match test
        let mut ds = LoadedDatasets::default();
        ds.domains.insert("evil-phish-example.org".into(), ("OpenPhish".into(), "phishing".into()));
        let f5 = analyze_url("Chrome", "Default", &mk("https://login.evil-phish-example.org/auth"), &[], &ds, false).unwrap();
        assert_eq!(f5.category, "Dataset: Phishing");

        // Legitimate domains must NOT trigger false positives
        for legit in [
            "https://github.com/YeDawa/YeCrypt",
            "https://www.google.com.br/search?q=yecrypt",
            "https://login.live.com/oauth20_authorize.srf",
            "https://login.microsoftonline.com/common/oauth2/v2.0/authorize",
            "https://pineapple.com/recipes",
            "https://finance.com/markets",
            "https://cloud.com/pricing",
            "https://uol.com.br/",
            "https://www.youtube.com/watch?v=dQw4w9WgXcQ&page_token=CAAQAA",
            "http://172.17.0.1:8080/dashboard",
        ] {
            assert!(
                analyze_url("Chrome", "Default", &mk(legit), &[], &empty_ds, true).is_none(),
                "false positive on legitimate URL: {legit}"
            );
        }
    }
}
