//! Dead Man's Switch & Lost-Device Lockdown.
//!
//! Tracks periodic user check-ins (updated on unlock or manual check-in).
//! If the configured number of days elapses without a check-in—or when the user
//! triggers Lost-Device Lockdown—YeCrypt dismounts virtual drives, invalidates
//! browser extension sessions (`panic.stamp`), locks the vault, and optionally
//! uploads the sealed Heir emergency package to Cloud Sync.

use std::fs;
use std::path::PathBuf;
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use serde::{Deserialize, Serialize};
use tauri::{AppHandle, Emitter, Manager, State};
use tauri_plugin_notification::NotificationExt;

use crate::cloud_sync::{upload_bytes_to_cloud, CloudSyncStore};
use crate::error::{Result, YeCryptError};
use crate::heir::HeirStore;
use crate::webdav_mount::MountedDiskManager;

const FILE: &str = "dead_mans_switch.json";

fn now_unix() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct DeadMansSwitchConfig {
    pub enabled: bool,
    pub check_in_days: u32,
    pub last_checkin_unix: u64,
    pub last_checkin_at: String,
    pub upload_heir_package_to_cloud: bool,
    #[serde(default)]
    pub export_folder: Option<String>,
    pub dismount_virtual_disks: bool,
    pub invalidate_extension_sessions: bool,
    pub lock_vault: bool,
    pub triggered: bool,
    pub triggered_at: Option<String>,
    pub last_action_summary: Option<String>,
}

impl Default for DeadMansSwitchConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            check_in_days: 14,
            last_checkin_unix: now_unix(),
            last_checkin_at: chrono::Utc::now().to_rfc3339(),
            upload_heir_package_to_cloud: true,
            export_folder: None,
            dismount_virtual_disks: true,
            invalidate_extension_sessions: true,
            lock_vault: true,
            triggered: false,
            triggered_at: None,
            last_action_summary: None,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct DeadMansSwitchStatus {
    pub enabled: bool,
    pub check_in_days: u32,
    pub last_checkin_unix: u64,
    pub last_checkin_at: String,
    pub days_elapsed: u64,
    pub days_remaining: u64,
    pub overdue: bool,
    pub upload_heir_package_to_cloud: bool,
    #[serde(default)]
    pub export_folder: Option<String>,
    pub dismount_virtual_disks: bool,
    pub invalidate_extension_sessions: bool,
    pub lock_vault: bool,
    pub triggered: bool,
    pub triggered_at: Option<String>,
    pub last_action_summary: Option<String>,
}

#[derive(Clone)]
pub struct DeadMansSwitchState {
    file: PathBuf,
    cfg: Arc<Mutex<DeadMansSwitchConfig>>,
}

impl DeadMansSwitchState {
    pub fn load(app_data_dir: PathBuf) -> Self {
        let _ = fs::create_dir_all(&app_data_dir);
        let file = app_data_dir.join(FILE);
        let cfg = if file.exists() {
            fs::read_to_string(&file)
                .ok()
                .and_then(|s| serde_json::from_str::<DeadMansSwitchConfig>(&s).ok())
                .unwrap_or_default()
        } else {
            DeadMansSwitchConfig::default()
        };
        Self {
            file,
            cfg: Arc::new(Mutex::new(cfg)),
        }
    }

    fn save_locked(&self, cfg: &DeadMansSwitchConfig) -> Result<()> {
        let json = serde_json::to_string_pretty(cfg)
            .map_err(|e| YeCryptError::Serialization(e.to_string()))?;
        fs::write(&self.file, json)?;
        Ok(())
    }

    fn to_status(cfg: &DeadMansSwitchConfig) -> DeadMansSwitchStatus {
        let now = now_unix();
        let elapsed_secs = now.saturating_sub(cfg.last_checkin_unix);
        let days_elapsed = elapsed_secs / 86_400;
        let target_secs = u64::from(cfg.check_in_days.max(1)) * 86_400;
        let overdue = cfg.enabled && elapsed_secs >= target_secs;
        let days_remaining = if elapsed_secs >= target_secs {
            0
        } else {
            (target_secs - elapsed_secs).div_ceil(86_400)
        };
        DeadMansSwitchStatus {
            enabled: cfg.enabled,
            check_in_days: cfg.check_in_days,
            last_checkin_unix: cfg.last_checkin_unix,
            last_checkin_at: cfg.last_checkin_at.clone(),
            days_elapsed,
            days_remaining,
            overdue,
            upload_heir_package_to_cloud: cfg.upload_heir_package_to_cloud,
            export_folder: cfg.export_folder.clone(),
            dismount_virtual_disks: cfg.dismount_virtual_disks,
            invalidate_extension_sessions: cfg.invalidate_extension_sessions,
            lock_vault: cfg.lock_vault,
            triggered: cfg.triggered,
            triggered_at: cfg.triggered_at.clone(),
            last_action_summary: cfg.last_action_summary.clone(),
        }
    }

    pub fn status(&self) -> Result<DeadMansSwitchStatus> {
        let guard = self
            .cfg
            .lock()
            .map_err(|_| YeCryptError::PqcError("Dead Man's Switch lock poisoned".into()))?;
        Ok(Self::to_status(&guard))
    }

    pub fn configure(
        &self,
        enabled: bool,
        check_in_days: u32,
        upload_heir_package_to_cloud: bool,
        export_folder: Option<String>,
        dismount_virtual_disks: bool,
        invalidate_extension_sessions: bool,
        lock_vault: bool,
    ) -> Result<DeadMansSwitchStatus> {
        let mut guard = self
            .cfg
            .lock()
            .map_err(|_| YeCryptError::PqcError("Dead Man's Switch lock poisoned".into()))?;
        guard.enabled = enabled;
        guard.check_in_days = check_in_days.clamp(1, 365);
        guard.upload_heir_package_to_cloud = upload_heir_package_to_cloud;
        guard.export_folder = export_folder
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty());
        guard.dismount_virtual_disks = dismount_virtual_disks;
        guard.invalidate_extension_sessions = invalidate_extension_sessions;
        guard.lock_vault = lock_vault;
        if enabled && guard.last_checkin_unix == 0 {
            guard.last_checkin_unix = now_unix();
            guard.last_checkin_at = chrono::Utc::now().to_rfc3339();
        }
        self.save_locked(&guard)?;
        Ok(Self::to_status(&guard))
    }

    pub fn check_in(&self) -> Result<DeadMansSwitchStatus> {
        let mut guard = self
            .cfg
            .lock()
            .map_err(|_| YeCryptError::PqcError("Dead Man's Switch lock poisoned".into()))?;
        guard.last_checkin_unix = now_unix();
        guard.last_checkin_at = chrono::Utc::now().to_rfc3339();
        guard.triggered = false;
        guard.triggered_at = None;
        guard.last_action_summary = None;
        self.save_locked(&guard)?;
        Ok(Self::to_status(&guard))
    }

    pub fn trigger_lockdown(&self, app: &AppHandle, reason: &str) -> Result<DeadMansSwitchStatus> {
        let cfg = {
            let guard = self
                .cfg
                .lock()
                .map_err(|_| YeCryptError::PqcError("Dead Man's Switch lock poisoned".into()))?;
            guard.clone()
        };

        let mut actions: Vec<String> = Vec::new();

        if cfg.dismount_virtual_disks {
            if let Some(disks) = app.try_state::<MountedDiskManager>() {
                if let Ok(n) = disks.dismount_all() {
                    actions.push(format!("dismounted {n} virtual drive(s)"));
                }
            }
        }

        if cfg.invalidate_extension_sessions {
            if let Some(paths) = app.try_state::<crate::ActiveVaultPaths>() {
                crate::panic_hotkey::write_stamp(&paths.app_data_dir);
                actions.push("invalidated browser extension sessions".into());
            }
        }

        if cfg.upload_heir_package_to_cloud {
            if let (Some(heir_store), Some(cloud_store)) = (
                app.try_state::<HeirStore>(),
                app.try_state::<CloudSyncStore>(),
            ) {
                if let (Ok(Some(plan)), Ok(auto_cfg)) =
                    (heir_store.get(), cloud_store.get_auto_sync_config())
                {
                    if let Some(pkg_path) = plan.package_path.as_deref() {
                        if let Ok(bytes) = fs::read(pkg_path) {
                            if upload_bytes_to_cloud(
                                &cloud_store,
                                auto_cfg.provider,
                                "heir-emergency-package.yec-share",
                                bytes,
                            )
                            .is_ok()
                            {
                                actions.push(format!(
                                    "uploaded sealed Heir package to {}",
                                    auto_cfg.provider.label()
                                ));
                            }
                        }
                    }
                    if let Some(hb_path) = plan.heartbeat_path.as_deref() {
                        if let Ok(hb_bytes) = fs::read(hb_path) {
                            let _ = upload_bytes_to_cloud(
                                &cloud_store,
                                auto_cfg.provider,
                                "heir-heartbeat.json",
                                hb_bytes,
                            );
                        }
                    }
                }
            }
        }

        if let Some(ref folder) = cfg.export_folder {
            if let Some(heir_store) = app.try_state::<HeirStore>() {
                if let Ok(Some(plan)) = heir_store.get() {
                    let dest_dir = PathBuf::from(folder);
                    if fs::create_dir_all(&dest_dir).is_ok() {
                        let mut copied = 0usize;
                        if let Some(pkg_path) = plan.package_path.as_deref() {
                            if let Ok(bytes) = fs::read(pkg_path) {
                                if fs::write(dest_dir.join("heir-emergency-package.yec-share"), bytes).is_ok() {
                                    copied += 1;
                                }
                            }
                        }
                        if let Some(hb_path) = plan.heartbeat_path.as_deref() {
                            if let Ok(bytes) = fs::read(hb_path) {
                                if fs::write(dest_dir.join("heir-heartbeat.json"), bytes).is_ok() {
                                    copied += 1;
                                }
                            }
                        }
                        if copied > 0 {
                            actions.push(format!("exported Heir inheritance package to {folder}"));
                        }
                    }
                }
            }
        }

        if cfg.lock_vault {
            if let Some(paths) = app.try_state::<crate::ActiveVaultPaths>() {
                crate::at_rest::lock_memory(&paths.active_dir);
            }
            let _ = app.emit("tray://lock-vault", ());
            let _ = app.emit("context-lock", reason);
            actions.push("locked vault".into());
        }

        let summary = if actions.is_empty() {
            format!("Lockdown triggered ({reason})")
        } else {
            format!("Lockdown ({reason}): {}", actions.join(", "))
        };

        let _ = app
            .notification()
            .builder()
            .title("YeCrypt Dead Man's Switch")
            .body(&summary)
            .show();

        let mut guard = self
            .cfg
            .lock()
            .map_err(|_| YeCryptError::PqcError("Dead Man's Switch lock poisoned".into()))?;
        guard.triggered = true;
        guard.triggered_at = Some(chrono::Utc::now().to_rfc3339());
        guard.last_action_summary = Some(summary);
        self.save_locked(&guard)?;
        Ok(Self::to_status(&guard))
    }
}

pub fn spawn_watcher(app: AppHandle) {
    thread::spawn(move || loop {
        thread::sleep(Duration::from_secs(60));
        let Some(state) = app.try_state::<DeadMansSwitchState>() else {
            continue;
        };
        let should_trigger = state
            .status()
            .map(|st| st.enabled && !st.triggered && st.overdue)
            .unwrap_or(false);
        if should_trigger {
            let _ = state.trigger_lockdown(&app, "dead_mans_switch_overdue");
        }
    });
}

#[tauri::command]
pub fn get_dead_mans_switch_status(
    state: State<'_, DeadMansSwitchState>,
) -> Result<DeadMansSwitchStatus> {
    state.status()
}

#[tauri::command]
pub fn configure_dead_mans_switch(
    state: State<'_, DeadMansSwitchState>,
    enabled: bool,
    check_in_days: u32,
    upload_heir_package_to_cloud: bool,
    export_folder: Option<String>,
    dismount_virtual_disks: bool,
    invalidate_extension_sessions: bool,
    lock_vault: bool,
) -> Result<DeadMansSwitchStatus> {
    state.configure(
        enabled,
        check_in_days,
        upload_heir_package_to_cloud,
        export_folder,
        dismount_virtual_disks,
        invalidate_extension_sessions,
        lock_vault,
    )
}

#[tauri::command]
pub fn checkin_dead_mans_switch(
    state: State<'_, DeadMansSwitchState>,
) -> Result<DeadMansSwitchStatus> {
    state.check_in()
}

#[tauri::command]
pub fn trigger_lost_device_lockdown(
    app: AppHandle,
    state: State<'_, DeadMansSwitchState>,
) -> Result<DeadMansSwitchStatus> {
    state.trigger_lockdown(&app, "lost_device_manual")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn overdue_calculation_and_checkin_reset() {
        let dir = std::env::temp_dir().join(format!("yec-dms-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        let state = DeadMansSwitchState::load(dir.clone());
        let st = state
            .configure(true, 7, true, None, true, true, true)
            .unwrap();
        assert!(!st.overdue);
        assert_eq!(st.days_remaining, 7);

        {
            let mut g = state.cfg.lock().unwrap();
            g.last_checkin_unix = now_unix().saturating_sub(8 * 86_400);
        }
        let overdue_st = state.status().unwrap();
        assert!(overdue_st.overdue);
        assert_eq!(overdue_st.days_remaining, 0);

        let reset = state.check_in().unwrap();
        assert!(!reset.overdue);
        assert!(!reset.triggered);
        let _ = fs::remove_dir_all(&dir);
    }
}
