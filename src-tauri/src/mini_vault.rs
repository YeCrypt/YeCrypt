//! Global "mini-vault" shortcut and floating Spotlight-style window.

use std::path::PathBuf;
use std::str::FromStr;
use std::sync::Mutex;

use serde::{Deserialize, Serialize};
use tauri::window::Color;
use tauri::{AppHandle, Emitter, Manager, State, WebviewUrl, WebviewWindowBuilder};
use tauri_plugin_global_shortcut::Shortcut;

use crate::error::{Result, YeCryptError};
use crate::panic_hotkey::{self, PanicHotkeyState};

const CFG_FILE: &str = "mini_vault_hotkey.json";
pub const DEFAULT_SHORTCUT: &str = "Ctrl+Shift+Space";
pub const MINI_VAULT_LABEL: &str = "mini-vault";

#[derive(Debug, Clone, Serialize, Deserialize)]
struct Cfg {
    enabled: bool,
    shortcut: String,
}

impl Default for Cfg {
    fn default() -> Self {
        Self {
            enabled: true,
            shortcut: DEFAULT_SHORTCUT.to_string(),
        }
    }
}

pub struct MiniVaultHotkeyState {
    dir: PathBuf,
    cfg: Mutex<Cfg>,
    error: Mutex<Option<String>>,
}

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct MiniVaultHotkeyStatus {
    pub enabled: bool,
    pub shortcut: String,
    pub default_shortcut: String,
    pub error: Option<String>,
}

impl MiniVaultHotkeyState {
    pub fn load(dir: PathBuf) -> Self {
        let cfg = std::fs::read_to_string(dir.join(CFG_FILE))
            .ok()
            .and_then(|t| serde_json::from_str(&t).ok())
            .unwrap_or_default();
        Self {
            dir,
            cfg: Mutex::new(cfg),
            error: Mutex::new(None),
        }
    }

    fn save(&self) -> Result<()> {
        let cfg = self
            .cfg
            .lock()
            .map_err(|_| YeCryptError::PqcError("mini-vault hotkey lock".into()))?
            .clone();
        let json = serde_json::to_string_pretty(&cfg)
            .map_err(|e| YeCryptError::PqcError(e.to_string()))?;
        std::fs::write(self.dir.join(CFG_FILE), json)?;
        Ok(())
    }

    pub fn active_shortcut(&self) -> Option<String> {
        let cfg = self.cfg.lock().ok()?.clone();
        if cfg.enabled {
            Some(cfg.shortcut)
        } else {
            None
        }
    }

    pub fn matches(&self, sc: &Shortcut) -> bool {
        let Some(s) = self.active_shortcut() else {
            return false;
        };
        Shortcut::from_str(&s).map(|parsed| &parsed == sc).unwrap_or(false)
    }

    pub fn set_error(&self, err: Option<String>) {
        if let Ok(mut e) = self.error.lock() {
            *e = err;
        }
    }

    fn status(&self) -> MiniVaultHotkeyStatus {
        let cfg = self.cfg.lock().map(|c| c.clone()).unwrap_or_default();
        MiniVaultHotkeyStatus {
            enabled: cfg.enabled,
            shortcut: cfg.shortcut,
            default_shortcut: DEFAULT_SHORTCUT.to_string(),
            error: self.error.lock().ok().and_then(|e| e.clone()),
        }
    }
}

fn build_window<R: tauri::Runtime>(app: &AppHandle<R>, visible: bool) -> Option<tauri::WebviewWindow<R>> {
    WebviewWindowBuilder::new(
        app,
        MINI_VAULT_LABEL,
        WebviewUrl::App("index.html#/mini-vault".into()),
    )
    .title("YeCrypt Quick Vault")
    .inner_size(580.0, 460.0)
    .resizable(false)
    .decorations(false)
    .always_on_top(true)
    .skip_taskbar(true)
    .background_color(Color(7, 7, 11, 255))
    .visible(visible)
    .center()
    .focused(visible)
    .build()
    .ok()
}

/// Pre-creates the hidden mini-vault window during app setup so WebView2 is ready
/// and opening it from a global shortcut is instant (no white flash or COM deadlock).
pub fn init_window<R: tauri::Runtime>(app: &AppHandle<R>) {
    if app.get_webview_window(MINI_VAULT_LABEL).is_none() {
        let _ = build_window(app, false);
    }
}

/// Opens, focuses, or hides the floating mini-vault window.
pub fn toggle<R: tauri::Runtime>(app: &AppHandle<R>) {
    if let Some(win) = app.get_webview_window(MINI_VAULT_LABEL) {
        let visible = win.is_visible().unwrap_or(false);
        let focused = win.is_focused().unwrap_or(false);
        if visible && focused {
            let _ = win.hide();
        } else {
            let _ = win.center();
            let _ = win.show();
            let _ = win.unminimize();
            let _ = win.set_focus();
            let _ = app.emit_to(MINI_VAULT_LABEL, "mini-vault://opened", ());
        }
        return;
    }

    let handle = app.clone();
    let _ = app.run_on_main_thread(move || {
        if let Some(win) = build_window(&handle, true) {
            let _ = win.set_focus();
        }
    });
}

#[tauri::command]
pub fn toggle_mini_vault(app: AppHandle) {
    toggle(&app);
}

#[tauri::command]
pub fn hide_mini_vault(app: AppHandle) {
    if let Some(win) = app.get_webview_window(MINI_VAULT_LABEL) {
        let _ = win.hide();
    }
}

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct MiniVaultLockState {
    pub at_rest_ready: bool,
    pub screen_locked: bool,
    pub master_lock_enabled: bool,
}

#[tauri::command]
pub fn get_mini_vault_lock_state(
    at_rest: State<'_, crate::at_rest::AtRestState>,
    master_lock: State<'_, crate::lock::MasterLockState>,
) -> MiniVaultLockState {
    MiniVaultLockState {
        at_rest_ready: at_rest.is_ready(),
        screen_locked: at_rest.locked_for().is_some(),
        master_lock_enabled: master_lock.status().map(|s| s.enabled).unwrap_or(false),
    }
}

#[tauri::command]
pub fn get_mini_vault_hotkey(state: State<'_, MiniVaultHotkeyState>) -> MiniVaultHotkeyStatus {
    state.status()
}

#[tauri::command]
pub fn set_mini_vault_hotkey(
    app: AppHandle,
    state: State<'_, MiniVaultHotkeyState>,
    panic_state: State<'_, PanicHotkeyState>,
    enabled: bool,
    shortcut: String,
) -> Result<MiniVaultHotkeyStatus> {
    let shortcut = shortcut.trim().to_string();
    if enabled {
        let sc = Shortcut::from_str(&shortcut).map_err(|_| {
            YeCryptError::InvalidPath(format!(
                "\"{shortcut}\" is not a valid shortcut, for example Ctrl+Shift+Space."
            ))
        })?;
        if !shortcut.contains('+') {
            return Err(YeCryptError::InvalidPath(
                "Use at least one modifier, for example Ctrl+Shift+Space.".into(),
            ));
        }
        if panic_state.matches(&sc) {
            return Err(YeCryptError::InvalidPath(
                "This shortcut is already used by the Panic shortcut.".into(),
            ));
        }
    }
    if let Ok(mut c) = state.cfg.lock() {
        *c = Cfg { enabled, shortcut };
    }
    state.save()?;
    panic_hotkey::apply_all(&app);
    Ok(state.status())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn default_mini_vault_shortcut_parses() {
        assert!(Shortcut::from_str(DEFAULT_SHORTCUT).is_ok());
    }
}
