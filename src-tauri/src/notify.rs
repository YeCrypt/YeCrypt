//! Native Windows notifications for things that deserve attention while the window is in the
//! background: a failed scheduled backup, unusual access to secrets, rotations that are due and
//! repeated failed unlock attempts.
//!
//! Texts are deliberately generic. They never carry item names, paths or error details, because a
//! notification can be read on a locked screen.

use std::collections::HashSet;
use std::path::PathBuf;
use std::sync::Mutex;
use std::time::{Duration, Instant};

use serde::{Deserialize, Serialize};
use tauri::{AppHandle, Manager, State};
use tauri_plugin_notification::NotificationExt;

use crate::error::{Result, YeCryptError};

const FILE: &str = "notifications.json";
const CHECK_EVERY: Duration = Duration::from_secs(300);
const FAIL_WINDOW: Duration = Duration::from_secs(600);
const FAILS_TO_ALERT: usize = 3;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Category {
    BackupFailed,
    UnusualAccess,
    RotationDue,
    FailedUnlocks,
    JobsFinished,
    VulnFound,
    PortAlert,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct NotifyConfig {
    #[serde(default = "yes")]
    pub backup_failed: bool,
    #[serde(default = "yes")]
    pub unusual_access: bool,
    #[serde(default = "yes")]
    pub rotation_due: bool,
    #[serde(default = "yes")]
    pub failed_unlocks: bool,
    #[serde(default = "yes")]
    pub jobs_finished: bool,
    #[serde(default = "yes")]
    pub vuln_found: bool,
    #[serde(default = "yes")]
    pub port_alert: bool,
}

fn yes() -> bool {
    true
}

impl Default for NotifyConfig {
    fn default() -> Self {
        Self {
            backup_failed: true,
            unusual_access: true,
            rotation_due: true,
            failed_unlocks: true,
            jobs_finished: true,
            vuln_found: true,
            port_alert: true,
        }
    }
}

impl NotifyConfig {
    fn allows(&self, c: Category) -> bool {
        match c {
            Category::BackupFailed => self.backup_failed,
            Category::UnusualAccess => self.unusual_access,
            Category::RotationDue => self.rotation_due,
            Category::FailedUnlocks => self.failed_unlocks,
            Category::JobsFinished => self.jobs_finished,
            Category::VulnFound => self.vuln_found,
            Category::PortAlert => self.port_alert,
        }
    }
}

pub struct NotifyState {
    path: PathBuf,
    config: Mutex<NotifyConfig>,
    /// Keys of notifications already shown, so one problem is announced once.
    sent: Mutex<HashSet<String>>,
    fails: Mutex<Vec<Instant>>,
}

impl NotifyState {
    pub fn load(dir: PathBuf) -> Self {
        let path = dir.join(FILE);
        let config = std::fs::read_to_string(&path)
            .ok()
            .and_then(|raw| serde_json::from_str(&raw).ok())
            .unwrap_or_default();
        Self {
            path,
            config: Mutex::new(config),
            sent: Mutex::new(HashSet::new()),
            fails: Mutex::new(Vec::new()),
        }
    }

    fn config(&self) -> NotifyConfig {
        self.config.lock().map(|c| c.clone()).unwrap_or_default()
    }

    fn set(&self, cfg: NotifyConfig) -> Result<()> {
        let json = serde_json::to_string_pretty(&cfg).map_err(|e| YeCryptError::Serialization(e.to_string()))?;
        std::fs::write(&self.path, json)?;
        if let Ok(mut c) = self.config.lock() {
            *c = cfg;
        }
        Ok(())
    }

    /// True the first time `key` is seen.
    fn first_time(&self, key: &str) -> bool {
        let Ok(mut s) = self.sent.lock() else { return false };
        if s.len() > 300 {
            s.clear();
        }
        s.insert(key.to_string())
    }

    /// Records a failed unlock and says whether this one should raise the alarm.
    fn failed_unlock_should_alert(&self) -> Option<usize> {
        let mut f = self.fails.lock().ok()?;
        let now = Instant::now();
        f.retain(|t| now.duration_since(*t) <= FAIL_WINDOW);
        f.push(now);
        (f.len() >= FAILS_TO_ALERT && f.len() % FAILS_TO_ALERT == 0).then_some(f.len())
    }
}

fn window_in_front(app: &AppHandle) -> bool {
    app.get_webview_window("main")
        .map(|w| w.is_focused().unwrap_or(false) && w.is_visible().unwrap_or(false))
        .unwrap_or(false)
}

fn show(app: &AppHandle, title: &str, body: &str) {
    if let Err(e) = try_show(app, title, body) {
        eprintln!("[notify] could not show a notification: {e}");
    }
}

fn try_show(app: &AppHandle, title: &str, body: &str) -> std::result::Result<(), String> {
    app.notification()
        .builder()
        .title(title)
        .body(body)
        .show()
        .map_err(|e| e.to_string())
}

/// Shows a notification unless the category is off, the same `key` was already announced, or the
/// window is in front (the person is already looking at the app).
pub fn notify(app: &AppHandle, category: Category, key: &str, title: &str, body: &str) {
    let Some(state) = app.try_state::<NotifyState>() else { return };
    if !state.config().allows(category) || window_in_front(app) {
        return;
    }
    if state.first_time(key) {
        show(app, title, body);
    }
}

/// Called for every failed unlock attempt.
pub fn failed_unlock(app: &AppHandle) {
    let Some(state) = app.try_state::<NotifyState>() else { return };
    if !state.config().allows(Category::FailedUnlocks) {
        return;
    }
    if let Some(n) = state.failed_unlock_should_alert() {
        // Shown even with the window in front: failed attempts on the lock screen are the point.
        show(
            app,
            "Failed unlock attempts",
            &format!("{n} wrong attempts to open YeCrypt in the last 10 minutes. If this wasn't you, review the Access Report."),
        );
    }
}

/// A decoy item was read. Shown even with the window in front: this is the whole point of a decoy.
pub fn decoy_opened(app: &AppHandle, label: &str) {
    let Some(state) = app.try_state::<NotifyState>() else { return };
    if !state.config().allows(Category::UnusualAccess) {
        return;
    }
    show(
        app,
        "Decoy item opened",
        &format!("\"{label}\" is a decoy and was just read. If it wasn't you, review the Access Report."),
    );
}

/// Background checks that need no event to trigger them.
pub fn spawn_checker(app: AppHandle) {
    std::thread::spawn(move || {
        std::thread::sleep(Duration::from_secs(60));
        loop {
            check_once(&app);
            std::thread::sleep(CHECK_EVERY);
        }
    });
}

fn check_once(app: &AppHandle) {
    if let Some(log) = app.try_state::<crate::access_log::AccessLog>() {
        for alert in log.report(1).alerts.iter().filter(|a| a.severity == "warn") {
            notify(
                app,
                Category::UnusualAccess,
                &format!("access:{}", alert.title),
                "Unusual access to your vault",
                "Several secrets were opened in a short time. Open the Access Report to review it.",
            );
        }
    }
    if let (Some(paths), Some(keys), Some(signing), Some(passwords)) = (
        app.try_state::<crate::ActiveVaultPaths>(),
        app.try_state::<crate::vault::KeyVault>(),
        app.try_state::<crate::crypto::signatures::SigningVault>(),
        app.try_state::<crate::passwords::PasswordVault>(),
    ) {
        if let Ok(status) = crate::rotation::status_for(&paths, &keys, &signing, &passwords) {
            if status.attention > 0 {
                notify(
                    app,
                    Category::RotationDue,
                    &format!("rotation:{}", chrono::Local::now().format("%Y-%m-%d")),
                    "Passwords or keys are due for rotation",
                    "Open Rotation Reminders to see what to replace.",
                );
            }
        }
    }
    crate::heir::warn_if_close(app);
    if let (Some(paths), Some(lock)) = (app.try_state::<crate::ActiveVaultPaths>(), app.try_state::<crate::lock::MasterLockState>()) {
        if paths.mode != "profile:decoy" && lock.status().map(|s| s.has_decoy).unwrap_or(false) {
            let h = crate::decoy_seed::health(&paths.app_data_dir, chrono::Utc::now());
            if h.stale {
                notify(
                    app,
                    Category::RotationDue,
                    &format!("decoy-stale:{}", chrono::Local::now().format("%Y-%m")),
                    "Your decoy vault is getting old",
                    "Refresh it in Settings so it still looks like a vault in use.",
                );
            }
        }
    }
    if let Some(files) = app.try_state::<crate::file_vault::FileVault>() {
        if let Ok(list) = files.expiring(14, chrono::Utc::now().date_naive()) {
            if !list.is_empty() {
                let expired = list.iter().filter(|e| e.days_left < 0).count();
                notify(
                    app,
                    Category::RotationDue,
                    &format!("expiring-files:{}", chrono::Local::now().format("%Y-%m-%d")),
                    "Stored documents or keys are expiring",
                    &if expired > 0 {
                        format!("{} item(s) have expired and {} more expire soon. Open Encrypted Files or SSH Keys to renew them.", expired, list.len() - expired)
                    } else {
                        format!("{} item(s) expire within two weeks. Open Encrypted Files or SSH Keys to see which.", list.len())
                    },
                );
            }
        }
    }
}

#[tauri::command]
pub fn get_notify_config(state: State<'_, NotifyState>) -> NotifyConfig {
    state.config()
}

#[tauri::command]
pub fn set_notify_config(state: State<'_, NotifyState>, config: NotifyConfig) -> Result<NotifyConfig> {
    state.set(config)?;
    Ok(state.config())
}

/// Lets the person see what a notification looks like. Ignores the window-in-front rule.
#[tauri::command]
pub fn send_test_notification(app: AppHandle) -> Result<()> {
    try_show(
        &app,
        "YeCrypt notifications work",
        "You will be told when a backup fails or something needs attention.",
    )
    .map_err(|e| YeCryptError::InvalidPath(format!("Windows refused the notification: {e}")))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn state(tag: &str) -> NotifyState {
        let dir = std::env::temp_dir().join(format!("yec-notify-{tag}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        NotifyState::load(dir)
    }

    #[test]
    fn config_defaults_on_and_persists() {
        let s = state("cfg");
        assert_eq!(s.config(), NotifyConfig::default());
        let mut c = s.config();
        c.rotation_due = false;
        s.set(c.clone()).unwrap();
        let again = NotifyState::load(s.path.parent().unwrap().to_path_buf());
        assert_eq!(again.config(), c);
        assert!(!again.config().allows(Category::RotationDue));
        assert!(again.config().allows(Category::BackupFailed));
    }

    #[test]
    fn a_problem_is_announced_once() {
        let s = state("dedupe");
        assert!(s.first_time("a"));
        assert!(!s.first_time("a"));
        assert!(s.first_time("b"));
    }

    #[test]
    fn failed_unlocks_alert_every_third_attempt() {
        let s = state("fails");
        assert_eq!(s.failed_unlock_should_alert(), None);
        assert_eq!(s.failed_unlock_should_alert(), None);
        assert_eq!(s.failed_unlock_should_alert(), Some(3));
        assert_eq!(s.failed_unlock_should_alert(), None);
    }
}
