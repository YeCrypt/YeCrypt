//! Browser extension bridge: settings and registration.
//!
//! The extension talks to `yec-bridge`, the native messaging host the browser starts. The host
//! (see `bridge_core`) opens the vault files itself, so the extension works with this window closed
//! or locked, and has its own session and timeout. This module holds what the app controls: whether
//! the feature is on, the allowed extension IDs, and registering the host with each browser.

use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Mutex;

use serde::Serialize;
use serde_json::json;
use tauri::State;

use crate::bridge_core::{allowed_chrome_ids, valid_chrome_id, Config, CFG_FILE};
pub use crate::bridge_core::{CHROME_EXTENSION_ID, FIREFOX_EXTENSION_ID};
use crate::error::{Result, YeCryptError};

const HOST_NAME: &str = "app.yecrypt.bridge";

pub struct BridgeState {
    dir: PathBuf,
    enabled: AtomicBool,
    extra_ids: Mutex<Vec<String>>,
    auto_fill: AtomicBool,
}

impl BridgeState {
    pub fn load(dir: PathBuf) -> Self {
        let cfg = crate::bridge_core::load_config(&dir);
        Self {
            dir,
            enabled: AtomicBool::new(cfg.enabled),
            extra_ids: Mutex::new(cfg.extra_ids.into_iter().filter(|i| valid_chrome_id(i)).collect()),
            auto_fill: AtomicBool::new(cfg.auto_fill),
        }
    }

    fn config(&self) -> Config {
        Config {
            enabled: self.enabled.load(Ordering::SeqCst),
            extra_ids: self.extra_ids.lock().map(|g| g.clone()).unwrap_or_default(),
            auto_fill: self.auto_fill.load(Ordering::SeqCst),
        }
    }

    /// Every Chromium extension ID allowed to talk to the host: the built-in one plus the user's.
    fn chrome_ids(&self) -> Vec<String> {
        allowed_chrome_ids(&self.config())
    }

    fn save(&self) -> Result<()> {
        let json = serde_json::to_string_pretty(&self.config()).map_err(|e| YeCryptError::PqcError(e.to_string()))?;
        std::fs::write(self.dir.join(CFG_FILE), json)?;
        Ok(())
    }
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
        running: state.enabled.load(Ordering::SeqCst),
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

