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
    pub alerts_count: u64,
    pub pending_alert: Option<ClipboardGuardAlert>,
}

struct GuardInner {
    enabled: bool,
    auto_clear_seconds: u64,
    notify: bool,
    alerts_count: u64,
    pending_alert: Option<ClipboardGuardAlert>,
    pending_secret: Option<Zeroizing<String>>,
    pending_detected_instant: Option<Instant>,
    last_seq: u32,
    ignored_hashes: Vec<u64>,
}

impl Default for GuardInner {
    fn default() -> Self {
        Self {
            enabled: false,
            auto_clear_seconds: 30,
            notify: true,
            alerts_count: 0,
            pending_alert: None,
            pending_secret: None,
            pending_detected_instant: None,
            last_seq: current_clipboard_seq(),
            ignored_hashes: Vec::new(),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
struct PersistedClipboardGuardConfig {
    enabled: bool,
    auto_clear_seconds: u64,
    notify: bool,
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
                    let _ = app
                        .notification()
                        .builder()
                        .title("YeCrypt Clipboard Guard")
                        .body(&body)
                        .show();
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
            alerts_count: guard.alerts_count,
            pending_alert: guard.pending_alert.clone(),
        })
    }

    pub fn configure(
        &self,
        enabled: bool,
        auto_clear_seconds: u64,
        notify: bool,
    ) -> Result<ClipboardGuardStatus> {
        let mut guard = self
            .inner
            .lock()
            .map_err(|_| YeCryptError::PqcError("Clipboard guard lock poisoned".into()))?;
        guard.enabled = enabled;
        guard.auto_clear_seconds = auto_clear_seconds;
        guard.notify = notify;
        guard.last_seq = current_clipboard_seq();
        let persisted = PersistedClipboardGuardConfig {
            enabled,
            auto_clear_seconds,
            notify,
        };
        if let Ok(json) = serde_json::to_string_pretty(&persisted) {
            let _ = std::fs::write(&self.config_file, json);
        }
        Ok(ClipboardGuardStatus {
            enabled: guard.enabled,
            auto_clear_seconds: guard.auto_clear_seconds,
            notify: guard.notify,
            alerts_count: guard.alerts_count,
            pending_alert: guard.pending_alert.clone(),
        })
    }

    pub fn dismiss(&self, clear_clipboard: bool) -> Result<ClipboardGuardStatus> {
        if clear_clipboard {
            let _ = clear_system_clipboard();
        }
        let mut guard = self
            .inner
            .lock()
            .map_err(|_| YeCryptError::PqcError("Clipboard guard lock poisoned".into()))?;
        guard.pending_alert = None;
        guard.pending_secret = None;
        guard.pending_detected_instant = None;
        guard.last_seq = current_clipboard_seq();
        Ok(ClipboardGuardStatus {
            enabled: guard.enabled,
            auto_clear_seconds: guard.auto_clear_seconds,
            notify: guard.notify,
            alerts_count: guard.alerts_count,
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
) -> Result<ClipboardGuardStatus> {
    guard.configure(enabled, auto_clear_seconds, notify)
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
    }
}
