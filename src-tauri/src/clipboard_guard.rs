//! Intelligent Clipboard Guard.
//!
//! Watches `GetClipboardSequenceNumber()` in the background when enabled,
//! detects accidentally copied API tokens, private keys, JWTs, or recovery
//! phrases, emits an in-app alert + optional Windows notification, and can
//! auto-clear the clipboard after a configurable timeout.

use std::path::PathBuf;
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::{Duration, Instant};

use serde::{Deserialize, Serialize};
use tauri::{AppHandle, Emitter, State};
use tauri_plugin_notification::NotificationExt;
use zeroize::Zeroizing;

use crate::error::{Result, YeCryptError};
use crate::trace_cleaner::clear_system_clipboard;

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ClipboardGuardAlert {
    pub id: String,
    pub kind: String,
    pub preview: String,
    pub detected_at: String,
    pub auto_clear_seconds: u64,
    pub cleared: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ClipboardGuardStatus {
    pub enabled: bool,
    pub auto_clear_seconds: u64,
    pub notify: bool,
    pub clear_win_history: bool,
    pub alerts_count: u64,
    pub win_history_clears: u64,
    pub pending_alert: Option<ClipboardGuardAlert>,
}

struct GuardInner {
    enabled: bool,
    auto_clear_seconds: u64,
    notify: bool,
    clear_win_history: bool,
    alerts_count: u64,
    win_history_clears: u64,
    pending_alert: Option<ClipboardGuardAlert>,
    pending_secret: Option<Zeroizing<String>>,
    pending_detected_instant: Option<Instant>,
    last_seq: u32,
    ignored_hashes: Vec<u64>,
    last_crypto: Option<(String, String, Instant)>,
}

impl Default for GuardInner {
    fn default() -> Self {
        Self {
            enabled: false,
            auto_clear_seconds: 30,
            notify: true,
            clear_win_history: true,
            alerts_count: 0,
            win_history_clears: 0,
            pending_alert: None,
            pending_secret: None,
            pending_detected_instant: None,
            last_seq: current_clipboard_seq(),
            ignored_hashes: Vec::new(),
            last_crypto: None,
        }
    }
}

fn default_true() -> bool {
    true
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
struct PersistedClipboardGuardConfig {
    enabled: bool,
    auto_clear_seconds: u64,
    notify: bool,
    #[serde(default = "default_true")]
    clear_win_history: bool,
}

#[derive(Clone)]
pub struct ClipboardGuardState {
    config_file: PathBuf,
    inner: Arc<Mutex<GuardInner>>,
}

impl ClipboardGuardState {
    pub fn start(app: AppHandle, app_data_dir: PathBuf) -> Self {
        let _ = std::fs::create_dir_all(&app_data_dir);
        let config_file = app_data_dir.join("clipboard_guard.json");
        let mut initial = GuardInner::default();
        if config_file.exists() {
            if let Ok(raw) = std::fs::read_to_string(&config_file) {
                if let Ok(persisted) = serde_json::from_str::<PersistedClipboardGuardConfig>(&raw) {
                    initial.enabled = persisted.enabled;
                    initial.auto_clear_seconds = persisted.auto_clear_seconds;
                    initial.notify = persisted.notify;
                    initial.clear_win_history = persisted.clear_win_history;
                }
            }
        }
        let state = Self {
            config_file,
            inner: Arc::new(Mutex::new(initial)),
        };
        let inner_ref = Arc::clone(&state.inner);
        thread::spawn(move || loop {
            thread::sleep(Duration::from_millis(700));
            let (enabled, last_seq, should_auto_clear, expected_secret) = {
                let Ok(mut guard) = inner_ref.lock() else {
                    continue;
                };
                let mut auto_clear_now = false;
                let mut secret_to_check = None;
                if let (Some(alert), Some(inst)) =
                    (&guard.pending_alert, guard.pending_detected_instant)
                {
                    if !alert.cleared
                        && alert.auto_clear_seconds > 0
                        && inst.elapsed() >= Duration::from_secs(alert.auto_clear_seconds)
                    {
                        auto_clear_now = true;
                        secret_to_check = guard.pending_secret.as_ref().map(|s| (**s).clone());
                        if let Some(a) = guard.pending_alert.as_mut() {
                            a.cleared = true;
                        }
                        guard.pending_detected_instant = None;
                    }
                }
                (guard.enabled, guard.last_seq, auto_clear_now, secret_to_check)
            };

            if should_auto_clear {
                if let Some(exp) = expected_secret {
                    if let Some(cur) = read_clipboard_text() {
                        if *cur == exp {
                            let _ = clear_system_clipboard();
                            let clear_hist = inner_ref
                                .lock()
                                .map(|g| g.clear_win_history)
                                .unwrap_or(true);
                            if clear_hist {
                                clear_windows_clipboard_history();
                                if let Ok(mut g) = inner_ref.lock() {
                                    g.win_history_clears += 1;
                                }
                            }
                        }
                    }
                }
                if let Ok(guard) = inner_ref.lock() {
                    let _ = app.emit("clipboard-guard-alert", guard.pending_alert.clone());
                }
            }

            if !enabled {
                continue;
            }

            let seq = current_clipboard_seq();
            if seq == 0 || seq == last_seq {
                continue;
            }
            if let Ok(mut guard) = inner_ref.lock() {
                guard.last_seq = seq;
            }

            let Some(text) = read_clipboard_text() else {
                continue;
            };
            if text.len() > 16_384 || text.trim().is_empty() {
                continue;
            }
            let h = quick_hash(&text);
            let is_ignored = {
                let Ok(guard) = inner_ref.lock() else {
                    continue;
                };
                guard.ignored_hashes.contains(&h)
            };
            if is_ignored {
                continue;
            }

            // Check for Crypto Clipper hijacking (BTC/ETH/SOL address silently swapped)
            if let Some(chain) = classify_crypto_address(&text) {
                let trimmed_addr = text.trim().to_string();
                let hijack_info = {
                    let Ok(mut guard) = inner_ref.lock() else {
                        continue;
                    };
                    let mut hijacked: Option<(String, String)> = None;
                    if let Some((prev_chain, prev_addr, prev_at)) = &guard.last_crypto {
                        if prev_chain == chain
                            && prev_addr != &trimmed_addr
                            && prev_at.elapsed() <= Duration::from_secs(12)
                        {
                            hijacked = Some((prev_addr.clone(), trimmed_addr.clone()));
                        }
                    }
                    guard.last_crypto = Some((chain.to_string(), trimmed_addr.clone(), Instant::now()));
                    hijacked
                };

                if let Some((orig, swapped)) = hijack_info {
                    let kind_label = format!("Crypto Clipper Hijack ({chain})");
                    let preview = format!("{} -> {}", mask_preview(&orig), mask_preview(&swapped));
                    let alert = {
                        let Ok(mut guard) = inner_ref.lock() else {
                            continue;
                        };
                        guard.alerts_count += 1;
                        let a = ClipboardGuardAlert {
                            id: format!("cg_clip_{}", chrono::Utc::now().timestamp_millis()),
                            kind: kind_label.clone(),
                            preview: preview.clone(),
                            detected_at: chrono::Utc::now().to_rfc3339(),
                            auto_clear_seconds: 0,
                            cleared: false,
                        };
                        guard.pending_alert = Some(a.clone());
                        guard.pending_secret = None;
                        guard.pending_detected_instant = None;
                        a
                    };
                    let _ = app.emit("clipboard-guard-alert", Some(alert));
                    crate::notify::notify(
                        &app,
                        crate::notify::Category::UnusualAccess,
                        &format!("clipper:{chain}:{swapped}"),
                        "Possible Crypto Clipper Detected!",
                        &format!(
                            "A copied {chain} address was silently replaced in your clipboard ({preview}). Do NOT paste without verifying!"
                        ),
                    );
                    continue;
                }
            }

            if let Some(kind) = classify_sensitive_clipboard(&text) {
                let preview = mask_preview(&text);
                let (alert, do_notify) = {
                    let Ok(mut guard) = inner_ref.lock() else {
                        continue;
                    };
                    guard.alerts_count += 1;
                    let alert = ClipboardGuardAlert {
                        id: format!("cg_{}", chrono::Utc::now().timestamp_millis()),
                        kind: kind.to_string(),
                        preview,
                        detected_at: chrono::Utc::now().to_rfc3339(),
                        auto_clear_seconds: guard.auto_clear_seconds,
                        cleared: false,
                    };
                    guard.pending_alert = Some(alert.clone());
                    guard.pending_secret = Some(text);
                    guard.pending_detected_instant = Some(Instant::now());
                    (alert, guard.notify)
                };

                let _ = app.emit("clipboard-guard-alert", Some(alert.clone()));
                if do_notify {
                    let body = if alert.auto_clear_seconds > 0 {
                        format!(
                            "Detected {} ({}). Auto-clearing in {}s — open YeCrypt to save it to your vault.",
                            alert.kind, alert.preview, alert.auto_clear_seconds
                        )
                    } else {
                        format!(
                            "Detected {} ({}) in clipboard. Open YeCrypt to save it to your vault.",
                            alert.kind, alert.preview
                        )
                    };
                    let mut builder = app
                        .notification()
                        .builder()
                        .title("YeCrypt Clipboard Guard")
                        .body(&body);
                    if let Some(icon) = crate::notify::ensure_notify_icon(&app) {
                        builder = builder.icon(&icon);
                    }
                    let _ = builder.show();
                    crate::notify::notify(
                        &app,
                        crate::notify::Category::UnusualAccess,
                        &format!("clipguard:{}", alert.id),
                        "Sensitive Data in Clipboard",
                        &body,
                    );
                }
            }
        });
        state
    }

    pub fn mark_internal_text(&self, text: &str) {
        if let Ok(mut guard) = self.inner.lock() {
            let h = quick_hash(text);
            if !guard.ignored_hashes.contains(&h) {
                guard.ignored_hashes.push(h);
                if guard.ignored_hashes.len() > 32 {
                    guard.ignored_hashes.remove(0);
                }
            }
            guard.last_seq = current_clipboard_seq();
        }
    }

    pub fn status(&self) -> Result<ClipboardGuardStatus> {
        let guard = self
            .inner
            .lock()
            .map_err(|_| YeCryptError::PqcError("Clipboard guard lock poisoned".into()))?;
        Ok(ClipboardGuardStatus {
            enabled: guard.enabled,
            auto_clear_seconds: guard.auto_clear_seconds,
            notify: guard.notify,
            clear_win_history: guard.clear_win_history,
            alerts_count: guard.alerts_count,
            win_history_clears: guard.win_history_clears,
            pending_alert: guard.pending_alert.clone(),
        })
    }

    pub fn configure(
        &self,
        enabled: bool,
        auto_clear_seconds: u64,
        notify: bool,
        clear_win_history: Option<bool>,
    ) -> Result<ClipboardGuardStatus> {
        let mut guard = self
            .inner
            .lock()
            .map_err(|_| YeCryptError::PqcError("Clipboard guard lock poisoned".into()))?;
        guard.enabled = enabled;
        guard.auto_clear_seconds = auto_clear_seconds;
        guard.notify = notify;
        if let Some(cwh) = clear_win_history {
            guard.clear_win_history = cwh;
        }
        guard.last_seq = current_clipboard_seq();
        let persisted = PersistedClipboardGuardConfig {
            enabled,
            auto_clear_seconds,
            notify,
            clear_win_history: guard.clear_win_history,
        };
        if let Ok(json) = serde_json::to_string_pretty(&persisted) {
            let _ = std::fs::write(&self.config_file, json);
        }
        Ok(ClipboardGuardStatus {
            enabled: guard.enabled,
            auto_clear_seconds: guard.auto_clear_seconds,
            notify: guard.notify,
            clear_win_history: guard.clear_win_history,
            alerts_count: guard.alerts_count,
            win_history_clears: guard.win_history_clears,
            pending_alert: guard.pending_alert.clone(),
        })
    }

    pub fn dismiss(&self, clear_clipboard: bool) -> Result<ClipboardGuardStatus> {
        let should_clear_hist = self
            .inner
            .lock()
            .map(|g| g.clear_win_history)
            .unwrap_or(true);
        if clear_clipboard {
            let _ = clear_system_clipboard();
            if should_clear_hist {
                clear_windows_clipboard_history();
            }
        }
        let mut guard = self
            .inner
            .lock()
            .map_err(|_| YeCryptError::PqcError("Clipboard guard lock poisoned".into()))?;
        if clear_clipboard && should_clear_hist {
            guard.win_history_clears += 1;
        }
        guard.pending_alert = None;
        guard.pending_secret = None;
        guard.pending_detected_instant = None;
        guard.last_seq = current_clipboard_seq();
        Ok(ClipboardGuardStatus {
            enabled: guard.enabled,
            auto_clear_seconds: guard.auto_clear_seconds,
            notify: guard.notify,
            clear_win_history: guard.clear_win_history,
            alerts_count: guard.alerts_count,
            win_history_clears: guard.win_history_clears,
            pending_alert: None,
        })
    }

    pub fn clear_now(&self) -> Result<ClipboardGuardStatus> {
        let _ = clear_system_clipboard();
        clear_windows_clipboard_history();
        let mut guard = self
            .inner
            .lock()
            .map_err(|_| YeCryptError::PqcError("Clipboard guard lock poisoned".into()))?;
        guard.win_history_clears += 1;
        guard.pending_alert = None;
        guard.pending_secret = None;
        guard.pending_detected_instant = None;
        guard.last_seq = current_clipboard_seq();
        Ok(ClipboardGuardStatus {
            enabled: guard.enabled,
            auto_clear_seconds: guard.auto_clear_seconds,
            notify: guard.notify,
            clear_win_history: guard.clear_win_history,
            alerts_count: guard.alerts_count,
            win_history_clears: guard.win_history_clears,
            pending_alert: None,
        })
    }

    pub fn take_pending_secret(&self) -> Result<Option<(String, String)>> {
        let mut guard = self
            .inner
            .lock()
            .map_err(|_| YeCryptError::PqcError("Clipboard guard lock poisoned".into()))?;
        let kind = guard
            .pending_alert
            .as_ref()
            .map(|a| a.kind.clone())
            .unwrap_or_else(|| "Secret".to_string());
        let secret = guard.pending_secret.take().map(|s| (*s).clone());
        guard.pending_alert = None;
        guard.pending_detected_instant = None;
        Ok(secret.map(|s| (kind, s)))
    }
}

fn quick_hash(s: &str) -> u64 {
    let mut h: u64 = 0xcbf29ce484222325;
    for b in s.as_bytes() {
        h ^= *b as u64;
        h = h.wrapping_mul(0x100000001b3);
    }
    h
}

pub fn mask_preview(raw: &str) -> String {
    let trimmed = raw.trim();
    if trimmed.starts_with("-----BEGIN ") {
        return trimmed
            .lines()
            .next()
            .unwrap_or("PEM Private Key")
            .to_string();
    }
    let chars: Vec<char> = trimmed.chars().collect();
    if chars.len() <= 10 {
        return "••••••".to_string();
    }
    let head: String = chars.iter().take(6).collect();
    let tail: String = chars[chars.len() - 4..].iter().collect();
    format!("{head}••••{tail}")
}

pub fn classify_sensitive_clipboard(raw: &str) -> Option<&'static str> {
    let t = raw.trim();
    if t.len() < 12 {
        return None;
    }
    if t.contains("-----BEGIN OPENSSH PRIVATE KEY-----")
        || t.contains("-----BEGIN RSA PRIVATE KEY-----")
        || t.contains("-----BEGIN EC PRIVATE KEY-----")
        || t.contains("-----BEGIN PRIVATE KEY-----")
        || t.contains("-----BEGIN PGP PRIVATE KEY BLOCK-----")
    {
        return Some("Private Key");
    }
    if t.starts_with("ghp_")
        || t.starts_with("gho_")
        || t.starts_with("ghu_")
        || t.starts_with("ghs_")
        || t.starts_with("github_pat_")
    {
        return Some("GitHub Token");
    }
    if t.starts_with("AKIA") && t.len() == 20 && t.chars().all(|c| c.is_ascii_alphanumeric()) {
        return Some("AWS Access Key");
    }
    if t.starts_with("sk_live_") || t.starts_with("rk_live_") {
        return Some("Stripe Secret Key");
    }
    if t.starts_with("sk-proj-") || t.starts_with("sk-ant-") {
        return Some("AI API Key");
    }
    if t.starts_with("yec-rec-") {
        return Some("YeCrypt Recovery Key");
    }
    if t.starts_with("eyJ") && t.matches('.').count() == 2 && !t.contains(char::is_whitespace) {
        return Some("JWT / Bearer Token");
    }
    let words: Vec<&str> = t.split_whitespace().collect();
    if (words.len() == 12 || words.len() == 24)
        && words
            .iter()
            .all(|w| w.len() >= 3 && w.len() <= 10 && w.bytes().all(|b| b.is_ascii_lowercase()))
    {
        return Some("Seed / Recovery Phrase");
    }
    if is_valid_iban(t) {
        return Some("IBAN Bank Account");
    }
    if is_valid_us_ssn(t) {
        return Some("US SSN");
    }
    if is_valid_cpf(t) {
        return Some("Tax ID (CPF)");
    }
    if is_valid_cnpj(t) {
        return Some("Business Tax ID (CNPJ)");
    }
    if is_valid_credit_card(t) {
        return Some("Credit Card Number");
    }
    None
}

fn is_valid_iban(raw: &str) -> bool {
    let cleaned: String = raw.chars().filter(|c| !c.is_ascii_whitespace()).collect();
    if !(15..=34).contains(&cleaned.len()) {
        return false;
    }
    let bytes = cleaned.as_bytes();
    if !(bytes[0].is_ascii_uppercase()
        && bytes[1].is_ascii_uppercase()
        && bytes[2].is_ascii_digit()
        && bytes[3].is_ascii_digit())
    {
        return false;
    }
    if !cleaned.chars().all(|c| c.is_ascii_alphanumeric()) {
        return false;
    }
    // ISO 13616 mod-97 check: move first 4 chars to end, letters A-Z -> 10..35
    let mut rem: u32 = 0;
    for ch in cleaned[4..].chars().chain(cleaned[..4].chars()) {
        if let Some(d) = ch.to_digit(10) {
            rem = (rem * 10 + d) % 97;
        } else if ch.is_ascii_alphabetic() {
            let val = (ch.to_ascii_uppercase() as u32) - ('A' as u32) + 10;
            rem = (rem * 100 + val) % 97;
        } else {
            return false;
        }
    }
    rem == 1
}

fn is_valid_us_ssn(raw: &str) -> bool {
    // Require standard XXX-XX-XXXX formatting to avoid false positives on arbitrary 9-digit numbers
    let b = raw.as_bytes();
    if b.len() != 11 || b[3] != b'-' || b[6] != b'-' {
        return false;
    }
    if !raw.chars().enumerate().all(|(i, c)| i == 3 || i == 6 || c.is_ascii_digit()) {
        return false;
    }
    let area: u32 = raw[0..3].parse().unwrap_or(0);
    let group: u32 = raw[4..6].parse().unwrap_or(0);
    let serial: u32 = raw[7..11].parse().unwrap_or(0);
    area != 0 && area != 666 && area < 900 && group != 0 && serial != 0
}

fn is_valid_cpf(raw: &str) -> bool {
    if !raw.chars().all(|c| c.is_ascii_digit() || c == '.' || c == '-') {
        return false;
    }
    let digits: Vec<u32> = raw.chars().filter_map(|c| c.to_digit(10)).collect();
    if digits.len() != 11 || digits.iter().all(|&d| d == digits[0]) {
        return false;
    }
    let sum1: u32 = (0..9).map(|i| digits[i] * (10 - i as u32)).sum();
    let d1 = ((sum1 * 10) % 11) % 10;
    if d1 != digits[9] {
        return false;
    }
    let sum2: u32 = (0..10).map(|i| digits[i] * (11 - i as u32)).sum();
    let d2 = ((sum2 * 10) % 11) % 10;
    d2 == digits[10]
}

fn is_valid_cnpj(raw: &str) -> bool {
    if !raw.chars().all(|c| c.is_ascii_digit() || c == '.' || c == '-' || c == '/') {
        return false;
    }
    let digits: Vec<u32> = raw.chars().filter_map(|c| c.to_digit(10)).collect();
    if digits.len() != 14 || digits.iter().all(|&d| d == digits[0]) {
        return false;
    }
    const W1: [u32; 12] = [5, 4, 3, 2, 9, 8, 7, 6, 5, 4, 3, 2];
    const W2: [u32; 13] = [6, 5, 4, 3, 2, 9, 8, 7, 6, 5, 4, 3, 2];
    let sum1: u32 = (0..12).map(|i| digits[i] * W1[i]).sum();
    let d1 = if sum1 % 11 < 2 { 0 } else { 11 - (sum1 % 11) };
    if d1 != digits[12] {
        return false;
    }
    let sum2: u32 = (0..13).map(|i| digits[i] * W2[i]).sum();
    let d2 = if sum2 % 11 < 2 { 0 } else { 11 - (sum2 % 11) };
    d2 == digits[13]
}

fn is_valid_credit_card(raw: &str) -> bool {
    if !raw.chars().all(|c| c.is_ascii_digit() || c == ' ' || c == '-') {
        return false;
    }
    let digits: Vec<u32> = raw.chars().filter_map(|c| c.to_digit(10)).collect();
    if !(13..=19).contains(&digits.len()) || digits.iter().all(|&d| d == digits[0]) {
        return false;
    }
    // Check common card network prefixes (Visa, Mastercard, Amex, Discover, JCB, Diners)
    let first1 = digits[0];
    let first2 = digits[0] * 10 + digits[1];
    let first4 = digits[0] * 1000 + digits[1] * 100 + digits[2] * 10 + digits[3];
    let known_iin = first1 == 4
        || (51..=55).contains(&first2)
        || (2221..=2720).contains(&first4)
        || first2 == 34
        || first2 == 37
        || first2 == 35
        || first2 == 65
        || first4 == 6011;
    if !known_iin {
        return false;
    }
    // Luhn check
    let mut sum = 0u32;
    let mut dbl = false;
    for &d in digits.iter().rev() {
        let mut v = d;
        if dbl {
            v *= 2;
            if v > 9 {
                v -= 9;
            }
        }
        sum += v;
        dbl = !dbl;
    }
    sum % 10 == 0
}

pub fn classify_crypto_address(raw: &str) -> Option<&'static str> {
    let t = raw.trim();
    if t.is_empty() || t.contains(char::is_whitespace) {
        return None;
    }
    // Ethereum / EVM: 0x + 40 hex chars
    if (t.starts_with("0x") || t.starts_with("0X"))
        && t.len() == 42
        && t[2..].chars().all(|c| c.is_ascii_hexdigit())
    {
        return Some("ETH");
    }
    // Bitcoin Bech32 (bc1q / bc1p)
    let lower = t.to_ascii_lowercase();
    if (lower.starts_with("bc1q") || lower.starts_with("bc1p"))
        && (42..=62).contains(&lower.len())
        && lower[4..].chars().all(|c| "qpzry9x8gf2tvdw0s3jn54khce6mua7l".contains(c))
    {
        return Some("BTC");
    }
    // Base58 helper (no 0, O, I, l)
    let is_base58 = |s: &str| {
        s.chars()
            .all(|c| c.is_ascii_alphanumeric() && !matches!(c, '0' | 'O' | 'I' | 'l'))
    };
    // Bitcoin Legacy / P2SH
    if (t.starts_with('1') || t.starts_with('3')) && (26..=35).contains(&t.len()) && is_base58(t) {
        return Some("BTC");
    }
    // Solana: Base58, 32..=44 chars, contains both digits and mixed-case letters to avoid random words
    if (32..=44).contains(&t.len())
        && is_base58(t)
        && t.chars().any(|c| c.is_ascii_digit())
        && t.chars().any(|c| c.is_ascii_uppercase())
        && t.chars().any(|c| c.is_ascii_lowercase())
    {
        return Some("SOL");
    }
    None
}

#[cfg(target_os = "windows")]
fn current_clipboard_seq() -> u32 {
    #[link(name = "user32")]
    extern "system" {
        fn GetClipboardSequenceNumber() -> u32;
    }
    unsafe { GetClipboardSequenceNumber() }
}

#[cfg(not(target_os = "windows"))]
fn current_clipboard_seq() -> u32 {
    0
}

#[cfg(target_os = "windows")]
fn read_clipboard_text() -> Option<Zeroizing<String>> {
    #[link(name = "user32")]
    extern "system" {
        fn OpenClipboard(hwnd: isize) -> i32;
        fn CloseClipboard() -> i32;
        fn GetClipboardData(format: u32) -> isize;
    }
    #[link(name = "kernel32")]
    extern "system" {
        fn GlobalLock(h_mem: isize) -> *const u16;
        fn GlobalUnlock(h_mem: isize) -> i32;
    }

    const CF_UNICODETEXT: u32 = 13;
    unsafe {
        if OpenClipboard(0) == 0 {
            return None;
        }
        let handle = GetClipboardData(CF_UNICODETEXT);
        if handle == 0 {
            CloseClipboard();
            return None;
        }
        let ptr = GlobalLock(handle);
        if ptr.is_null() {
            CloseClipboard();
            return None;
        }
        let mut len = 0usize;
        while len < 16_384 && *ptr.add(len) != 0 {
            len += 1;
        }
        let slice = std::slice::from_raw_parts(ptr, len);
        let text = String::from_utf16_lossy(slice);
        GlobalUnlock(handle);
        CloseClipboard();
        Some(Zeroizing::new(text))
    }
}

#[cfg(not(target_os = "windows"))]
fn read_clipboard_text() -> Option<Zeroizing<String>> {
    None
}

#[tauri::command]
pub fn clipboard_guard_status(guard: State<'_, ClipboardGuardState>) -> Result<ClipboardGuardStatus> {
    guard.status()
}

#[tauri::command]
pub fn clipboard_guard_configure(
    guard: State<'_, ClipboardGuardState>,
    enabled: bool,
    auto_clear_seconds: u64,
    notify: bool,
    clear_win_history: Option<bool>,
) -> Result<ClipboardGuardStatus> {
    guard.configure(enabled, auto_clear_seconds, notify, clear_win_history)
}

#[tauri::command]
pub fn clipboard_guard_clear_now(guard: State<'_, ClipboardGuardState>) -> Result<ClipboardGuardStatus> {
    guard.clear_now()
}

#[tauri::command]
pub fn clipboard_guard_dismiss(
    guard: State<'_, ClipboardGuardState>,
    clear_clipboard: bool,
) -> Result<ClipboardGuardStatus> {
    guard.dismiss(clear_clipboard)
}

#[tauri::command]
pub fn clipboard_guard_take_pending_secret(
    guard: State<'_, ClipboardGuardState>,
) -> Result<Option<(String, String)>> {
    guard.take_pending_secret()
}

#[cfg(windows)]
fn clear_windows_clipboard_history() {
    use std::os::windows::process::CommandExt;
    let mut cmd = std::process::Command::new("powershell");
    cmd.args([
        "-NoProfile",
        "-Command",
        "[Windows.ApplicationModel.DataTransfer.Clipboard, Windows.ApplicationModel.DataTransfer, ContentType=WindowsRuntime] | Out-Null; [Windows.ApplicationModel.DataTransfer.Clipboard]::ClearHistory() | Out-Null",
    ]);
    cmd.creation_flags(0x08000000);
    let _ = cmd.output();
}

#[cfg(not(windows))]
fn clear_windows_clipboard_history() {}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn detects_sensitive_clipboard_patterns() {
        assert_eq!(
            classify_sensitive_clipboard("ghp_1234567890abcdef1234567890abcdef"),
            Some("GitHub Token")
        );
        assert_eq!(
            classify_sensitive_clipboard("-----BEGIN OPENSSH PRIVATE KEY-----\nabc\n-----END OPENSSH PRIVATE KEY-----"),
            Some("Private Key")
        );
        assert_eq!(
            classify_sensitive_clipboard("AKIAIOSFODNN7EXAMPLE"),
            Some("AWS Access Key")
        );
        assert_eq!(
            classify_sensitive_clipboard("abandon ability able about above absent absorb abstract absurd abuse access accident"),
            Some("Seed / Recovery Phrase")
        );
        assert_eq!(classify_sensitive_clipboard("hello normal clipboard text"), None);
        assert_eq!(classify_sensitive_clipboard("DE89 3704 0044 0532 0130 00"), Some("IBAN Bank Account"));
        assert_eq!(classify_sensitive_clipboard("123-45-6789"), Some("US SSN"));
        assert_eq!(classify_sensitive_clipboard("52998224725"), Some("Tax ID (CPF)"));
        assert_eq!(classify_sensitive_clipboard("11.222.333/0001-81"), Some("Business Tax ID (CNPJ)"));
        assert_eq!(classify_sensitive_clipboard("4532 0151 1283 0366"), Some("Credit Card Number"));
        assert_eq!(classify_sensitive_clipboard("4532 0151 1283 0367"), None); // invalid Luhn
        assert_eq!(
            classify_crypto_address("0x742d35Cc6634C0532925a3b844Bc454e4438f44e"),
            Some("ETH")
        );
        assert_eq!(
            classify_crypto_address("bc1qar0srrr7xfkvy5l643lydnw9re59gtzzwf5mdq"),
            Some("BTC")
        );
        assert_eq!(
            classify_crypto_address("9xQeWvG816bUx9EPjHmaT23yvVM2ZWbrrpZb9PusVFin"),
            Some("SOL")
        );
    }
}
