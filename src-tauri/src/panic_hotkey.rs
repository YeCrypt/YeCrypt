//! Global "panic" shortcut: one key combination, from any window, that locks YeCrypt, clears the
//! clipboard and ends the browser extension's session.
//!
//! The extension's session lives in the `yec-bridge` process, outside this app, so the shortcut leaves
//! a timestamp (`panic.stamp`) that the host checks: a session started before it is closed.

use std::path::{Path, PathBuf};
use std::str::FromStr;
use std::sync::Mutex;

use serde::{Deserialize, Serialize};
use tauri::{AppHandle, Emitter, Manager, State};
use tauri_plugin_global_shortcut::{GlobalShortcutExt, Shortcut, ShortcutState};

use crate::error::{Result, YeCryptError};

const CFG_FILE: &str = "panic_hotkey.json";
/// Read by the extension host.
pub const STAMP_FILE: &str = "panic.stamp";
pub const DEFAULT_SHORTCUT: &str = "Ctrl+Alt+Shift+L";

#[derive(Debug, Clone, Serialize, Deserialize)]
struct Cfg {
    enabled: bool,
    shortcut: String,
}

impl Default for Cfg {
    fn default() -> Self {
        Self { enabled: true, shortcut: DEFAULT_SHORTCUT.to_string() }
    }
}

pub struct PanicHotkeyState {
    dir: PathBuf,
    cfg: Mutex<Cfg>,
    /// Why the shortcut could not be registered (taken by another program, for example).
    error: Mutex<Option<String>>,
}

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct PanicHotkeyStatus {
    pub enabled: bool,
    pub shortcut: String,
    pub default_shortcut: String,
    pub error: Option<String>,
}

fn now_ms() -> u128 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_millis())
        .unwrap_or(0)
}

/// Marks "everything ends now" for the extension host.
pub fn write_stamp(app_data: &Path) {
    let _ = std::fs::write(app_data.join(STAMP_FILE), now_ms().to_string());
}

/// The time of the last panic, in milliseconds since 1970 (0 if never).
pub fn read_stamp(app_data: &Path) -> u128 {
    std::fs::read_to_string(app_data.join(STAMP_FILE)).ok().and_then(|t| t.trim().parse().ok()).unwrap_or(0)
}

impl PanicHotkeyState {
    pub fn load(dir: PathBuf) -> Self {
        let cfg = std::fs::read_to_string(dir.join(CFG_FILE))
            .ok()
            .and_then(|t| serde_json::from_str(&t).ok())
            .unwrap_or_default();
        Self { dir, cfg: Mutex::new(cfg), error: Mutex::new(None) }
    }

    fn save(&self) -> Result<()> {
        let cfg = self.cfg.lock().map_err(|_| YeCryptError::PqcError("hotkey lock".into()))?.clone();
        let json = serde_json::to_string_pretty(&cfg).map_err(|e| YeCryptError::PqcError(e.to_string()))?;
        std::fs::write(self.dir.join(CFG_FILE), json)?;
        Ok(())
    }

    fn status(&self) -> PanicHotkeyStatus {
        let cfg = self.cfg.lock().map(|c| c.clone()).unwrap_or_default();
        PanicHotkeyStatus {
            enabled: cfg.enabled,
            shortcut: cfg.shortcut,
            default_shortcut: DEFAULT_SHORTCUT.to_string(),
            error: self.error.lock().ok().and_then(|e| e.clone()),
        }
    }

    pub fn matches(&self, sc: &Shortcut) -> bool {
        let cfg = match self.cfg.lock() {
            Ok(c) if c.enabled => c.clone(),
            _ => return false,
        };
        Shortcut::from_str(&cfg.shortcut).map(|parsed| &parsed == sc).unwrap_or(false)
    }
}

/// What the shortcut does, with or without the window in front.
fn panic_now<R: tauri::Runtime>(app: &AppHandle<R>) {
    if let Some(paths) = app.try_state::<crate::ActiveVaultPaths>() {
        crate::at_rest::lock_memory(&paths.active_dir);
        write_stamp(&paths.app_data_dir);
    }
    // The window clears the clipboard, wipes passphrases, cancels jobs and shows the lock screen.
    let _ = app.emit("tray://lock-vault", ());
}

/// (Re)registers all global shortcuts (panic + mini-vault).
pub fn apply_all(app: &AppHandle) {
    let gs = app.global_shortcut();
    let _ = gs.unregister_all();

    if let Some(state) = app.try_state::<PanicHotkeyState>() {
        let cfg = state.cfg.lock().map(|c| c.clone()).unwrap_or_default();
        let result = if cfg.enabled {
            match Shortcut::from_str(&cfg.shortcut) {
                Ok(sc) => gs.register(sc).map_err(|e| format!("Could not register {}: {e}", cfg.shortcut)),
                Err(_) => Err(format!("\"{}\" is not a valid shortcut.", cfg.shortcut)),
            }
        } else {
            Ok(())
        };
        if let Ok(mut e) = state.error.lock() {
            *e = result.err();
        }
    }

    if let Some(mini) = app.try_state::<crate::mini_vault::MiniVaultHotkeyState>() {
        let result = match mini.active_shortcut() {
            Some(shortcut) => match Shortcut::from_str(&shortcut) {
                Ok(sc) => gs.register(sc).map_err(|e| format!("Could not register {shortcut}: {e}")),
                Err(_) => Err(format!("\"{shortcut}\" is not a valid shortcut.")),
            },
            None => Ok(()),
        };
        mini.set_error(result.err());
    }
}

pub fn apply(app: &AppHandle, _state: &PanicHotkeyState) {
    apply_all(app);
}

pub fn plugin<R: tauri::Runtime>() -> tauri::plugin::TauriPlugin<R> {
    tauri_plugin_global_shortcut::Builder::<R>::new()
        .with_handler(|app, sc, event| {
            if event.state() == ShortcutState::Pressed {
                if let Some(mini) = app.try_state::<crate::mini_vault::MiniVaultHotkeyState>() {
                    if mini.matches(sc) {
                        crate::mini_vault::toggle(app);
                        return;
                    }
                }
                if let Some(panic_st) = app.try_state::<PanicHotkeyState>() {
                    if panic_st.matches(sc) {
                        panic_now(app);
                    }
                }
            }
        })
        .build()
}

#[tauri::command]
pub fn get_panic_hotkey(state: State<'_, PanicHotkeyState>) -> PanicHotkeyStatus {
    state.status()
}

#[tauri::command]
pub fn set_panic_hotkey(
    app: AppHandle,
    state: State<'_, PanicHotkeyState>,
    enabled: bool,
    shortcut: String,
) -> Result<PanicHotkeyStatus> {
    let shortcut = shortcut.trim().to_string();
    if enabled {
        let sc = Shortcut::from_str(&shortcut)
            .map_err(|_| YeCryptError::InvalidPath(format!("\"{shortcut}\" is not a valid shortcut, for example Ctrl+Alt+Shift+L.")))?;
        // A bare key would fire while typing: ask for at least one modifier.
        if !shortcut.contains('+') {
            return Err(YeCryptError::InvalidPath("Use at least one modifier, for example Ctrl+Alt+L.".into()));
        }
        if let Some(mini) = app.try_state::<crate::mini_vault::MiniVaultHotkeyState>() {
            if mini.matches(&sc) {
                return Err(YeCryptError::InvalidPath(
                    "This shortcut is already used by the Quick Vault shortcut.".into(),
                ));
            }
        }
    }
    if let Ok(mut c) = state.cfg.lock() {
        *c = Cfg { enabled, shortcut };
    }
    state.save()?;
    apply(&app, &state);
    Ok(state.status())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_default_shortcut_parses_and_a_stamp_round_trips() {
        assert!(Shortcut::from_str(DEFAULT_SHORTCUT).is_ok());
        assert!(Shortcut::from_str("not a shortcut").is_err());
        let d = std::env::temp_dir().join(format!("yec-panic-{}", std::process::id()));
        std::fs::create_dir_all(&d).unwrap();
        assert_eq!(read_stamp(&d), 0);
        write_stamp(&d);
        assert!(read_stamp(&d) > 1_700_000_000_000);
        let _ = std::fs::remove_dir_all(&d);
    }
}
