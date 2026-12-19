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
pub use crate::bridge_core::FIREFOX_EXTENSION_ID;
use crate::error::{Result, YeCryptError};

const HOST_NAME: &str = "app.yecrypt.bridge";
const MAX_IDS: usize = 10;

fn chromium_manifest(exe: &Path, ids: &[String]) -> String {
    let origins: Vec<String> = ids.iter().map(|id| format!("chrome-extension://{id}/")).collect();
    serde_json::to_string_pretty(&json!({
        "name": HOST_NAME,
        "description": "YeCrypt browser bridge",
        "path": exe.to_string_lossy(),
        "type": "stdio",
        "allowed_origins": origins,
    }))
    .unwrap_or_default()
}

/// The manifest of an installed extension. Chrome keeps it in the preferences only for some installs;
/// for the rest it is read from the unpacked folder (`path`) or from the profile's `Extensions` folder.
fn manifest_of(id: &str, ext: &serde_json::Value, profile: &Path) -> Option<serde_json::Value> {
    if ext["manifest"].is_object() {
        return Some(ext["manifest"].clone());
    }
    let read = |p: PathBuf| std::fs::read_to_string(p).ok().and_then(|t| serde_json::from_str(&t).ok());
    if let Some(path) = ext["path"].as_str().map(PathBuf::from) {
        let dir = if path.is_absolute() { path } else { profile.join("Extensions").join(path) };
        if let Some(m) = read(dir.join("manifest.json")) {
            return Some(m);
        }
    }
    let versions = std::fs::read_dir(profile.join("Extensions").join(id)).ok()?;
    versions.flatten().find_map(|v| read(v.path().join("manifest.json")))
}

/// The IDs of YeCrypt extensions listed in one browser `Preferences` / `Secure Preferences` file.
/// An entry counts only if it is named YeCrypt, describes itself as the desktop app's companion and
/// asks for native messaging, so an unrelated extension is not trusted by accident.
fn ids_in_prefs(prefs: &serde_json::Value, profile: &Path) -> Vec<String> {
    let Some(map) = prefs["extensions"]["settings"].as_object() else { return Vec::new() };
    map.iter()
        .filter(|(id, ext)| {
            if !valid_chrome_id(id) {
                return false;
            }
            let Some(m) = manifest_of(id, ext, profile) else { return false };
            m["name"].as_str() == Some("YeCrypt")
                && m["description"].as_str().is_some_and(|d| d.contains("YeCrypt desktop app"))
                && m["permissions"].as_array().is_some_and(|p| p.iter().any(|x| x.as_str() == Some("nativeMessaging")))
        })
        .map(|(id, _)| id.clone())
        .collect()
}

/// Finds the YeCrypt extension in every Chrome, Edge and Brave profile of this Windows user.
pub fn detect_extension_ids() -> Vec<String> {
    #[allow(unused_mut)]
    let mut out: Vec<String> = Vec::new();
    #[cfg(windows)]
    {
        let Some(base) = std::env::var_os("LOCALAPPDATA").map(PathBuf::from) else { return out };
        let roots = [
            base.join(r"Google\Chrome\User Data"),
            base.join(r"Microsoft\Edge\User Data"),
            base.join(r"BraveSoftware\Brave-Browser\User Data"),
        ];
        for root in roots {
            let Ok(entries) = std::fs::read_dir(&root) else { continue };
            for e in entries.flatten() {
                let name = e.file_name().to_string_lossy().to_string();
                if name != "Default" && !name.starts_with("Profile ") {
                    continue;
                }
                for file in ["Secure Preferences", "Preferences"] {
                    let Ok(text) = std::fs::read_to_string(e.path().join(file)) else { continue };
                    let Ok(v) = serde_json::from_str::<serde_json::Value>(&text) else { continue };
                    for id in ids_in_prefs(&v, &e.path()) {
                        if !out.contains(&id) {
                            out.push(id);
                        }
                    }
                }
            }
        }
    }
    out
}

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

    /// Looks for the YeCrypt extension in the browsers' profiles and allows the IDs it finds, so the
    /// person never has to copy one. Returns true when something new was allowed.
    pub fn sync_detected(&self) -> bool {
        let found = detect_extension_ids();
        let mut changed = false;
        if let Ok(mut ids) = self.extra_ids.lock() {
            for id in found {
                if ids.len() < MAX_IDS {
                    if !ids.contains(&id) {
                        ids.push(id);
                        changed = true;
                    }
                }
            }
        }
        if changed {
            let _ = self.save();
            self.rewrite_chromium_manifest();
        }
        changed
    }

    /// If the host is already registered, rewrites its Chromium manifest so the browser accepts the
    /// current IDs.
    fn rewrite_chromium_manifest(&self) {
        #[cfg(windows)]
        {
            let dir = self.dir.join("native-messaging");
            if !manifest_path(&dir, false).exists() {
                return;
            }
            if let Some(exe) = bridge_exe().filter(|p| p.exists()) {
                let _ = std::fs::write(manifest_path(&dir, false), chromium_manifest(&exe, &self.chrome_ids()));
            }
        }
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
    state.sync_detected();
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
        if id.is_empty() || clean.contains(&id) {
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
    if clean.len() > MAX_IDS {
        return Err(YeCryptError::InvalidPath("At most 10 extra IDs.".into()));
    }
    *state.extra_ids.lock().map_err(|_| YeCryptError::PqcError("ids lock".into()))? = clean;
    state.save()?;
    state.rewrite_chromium_manifest();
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
            state.sync_detected();
            if state.chrome_ids().is_empty() {
                return Err(YeCryptError::InvalidPath(
                    "YeCrypt did not find the extension in Chrome, Edge or Brave. Install it there first (Extensions → Load unpacked, or the store), then register. For another browser, add its ID by hand.".into(),
                ));
            }
            std::fs::create_dir_all(&dir)?;
            let path = exe.to_string_lossy().to_string();
            let chromium = chromium_manifest(&exe, &state.chrome_ids());
            let firefox = json!({
                "name": HOST_NAME,
                "description": "YeCrypt browser bridge",
                "path": path,
                "type": "stdio",
                "allowed_extensions": [FIREFOX_EXTENSION_ID],
            });
            std::fs::write(manifest_path(&dir, false), chromium)?;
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

    #[test]
    fn finds_only_the_yecrypt_extension_in_browser_preferences() {
        let prefs = json!({"extensions": {"settings": {
            "iomjhinjnpbleppaceaoocdncchjhicp": {"manifest": {
                "name": "YeCrypt",
                "description": "Companion for the YeCrypt desktop app (Windows): fills logins",
                "permissions": ["nativeMessaging", "storage"]}},
            "abcdefghijklmnopabcdefghijklmnop": {"manifest": {
                "name": "YeCrypt", "description": "A lookalike", "permissions": ["nativeMessaging"]}},
            "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb": {"manifest": {
                "name": "Other", "description": "YeCrypt desktop app", "permissions": ["nativeMessaging"]}},
            "cccccccccccccccccccccccccccccccc": {"manifest": {
                "name": "YeCrypt", "description": "YeCrypt desktop app", "permissions": ["storage"]}},
            "not-an-id": {"manifest": {
                "name": "YeCrypt", "description": "YeCrypt desktop app", "permissions": ["nativeMessaging"]}}
        }}});
        assert_eq!(ids_in_prefs(&prefs, Path::new("nowhere")), vec!["iomjhinjnpbleppaceaoocdncchjhicp".to_string()]);
        assert!(ids_in_prefs(&json!({}), Path::new("nowhere")).is_empty());
    }

    #[test]
    fn reads_the_manifest_from_an_unpacked_folder_and_from_the_store_folder() {
        let root = std::env::temp_dir().join(format!("yec-detect-{}", std::process::id()));
        let unpacked = root.join("src");
        let stored = root.join("Extensions").join("fkijfnoinodhmodiomiipnnmcefdengm").join("0.1.0_0");
        std::fs::create_dir_all(&unpacked).unwrap();
        std::fs::create_dir_all(&stored).unwrap();
        let m = r#"{"name":"YeCrypt","description":"Companion for the YeCrypt desktop app","permissions":["nativeMessaging"]}"#;
        std::fs::write(unpacked.join("manifest.json"), m).unwrap();
        std::fs::write(stored.join("manifest.json"), m).unwrap();
        let prefs = json!({"extensions": {"settings": {
            "iomjhinjnpbleppaceaoocdncchjhicp": {"path": unpacked.to_string_lossy()},
            "fkijfnoinodhmodiomiipnnmcefdengm": {"from_webstore": true},
            "dddddddddddddddddddddddddddddddd": {"path": "missing"}
        }}});
        let mut ids = ids_in_prefs(&prefs, &root);
        ids.sort();
        assert_eq!(ids, vec!["fkijfnoinodhmodiomiipnnmcefdengm", "iomjhinjnpbleppaceaoocdncchjhicp"]);
        let _ = std::fs::remove_dir_all(&root);
    }
}
