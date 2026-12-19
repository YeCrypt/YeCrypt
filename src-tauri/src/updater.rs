//! Updates from the project's GitHub releases. Nothing is checked in the background: the person
//! presses "Check for updates". Every package is verified against the public key in `tauri.conf.json`
//! before it is installed, so a tampered download is refused.

use serde::Serialize;
use tauri::AppHandle;
use tauri_plugin_updater::UpdaterExt;

use crate::error::{Result, YeCryptError};

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct UpdateInfo {
    pub current: String,
    pub available: bool,
    pub version: Option<String>,
    pub notes: Option<String>,
}

fn fail(what: &str, e: impl std::fmt::Display) -> YeCryptError {
    YeCryptError::InvalidPath(format!("{what}: {e}"))
}

#[tauri::command]
pub async fn check_for_update(app: AppHandle) -> Result<UpdateInfo> {
    let current = app.package_info().version.to_string();
    let updater = app.updater().map_err(|e| fail("Updater is not available", e))?;
    let found = updater.check().await.map_err(|e| fail("Could not check for updates", e))?;
    Ok(match found {
        Some(u) => UpdateInfo { current, available: true, version: Some(u.version.clone()), notes: u.body.clone() },
        None => UpdateInfo { current, available: false, version: None, notes: None },
    })
}

/// Downloads, verifies and installs the update, then restarts the app.
#[tauri::command]
pub async fn install_update(app: AppHandle) -> Result<()> {
    let updater = app.updater().map_err(|e| fail("Updater is not available", e))?;
    let Some(update) = updater.check().await.map_err(|e| fail("Could not check for updates", e))? else {
        return Err(YeCryptError::InvalidPath("YeCrypt is already up to date.".into()));
    };
    update
        .download_and_install(|_, _| {}, || {})
        .await
        .map_err(|e| fail("The update could not be installed", e))?;
    app.restart();
}
