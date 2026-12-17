use std::fs;
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};

use crate::error::{Result, YeCryptError};

const STORAGE_CONFIG_FILE: &str = "storage_config.json";
const PORTABLE_ADJACENT_DIR: &str = "YeCrypt-Vault";

const VAULT_FILES: &[&str] = &[
    "vault_keys.json",
    "signing_keys.json",
    "secure_notes.json",
    "authenticator_vault.json",
    "authenticator_vault.key",
    "master_lock.json",
    "operation_history.json",
];

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
struct StorageConfig {
    custom_vault_dir: Option<String>,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct PortableStatus {
    pub mode: String, // "exe-adjacent" | "custom-folder" | "appdata"
    pub active_dir: String,
    pub default_dir: String,
    pub custom_dir: Option<String>,
    pub restart_required: bool,
}

fn exe_adjacent_vault_dir() -> Option<PathBuf> {
    let exe = std::env::current_exe().ok()?;
    let parent = exe.parent()?;
    let candidate = parent.join(PORTABLE_ADJACENT_DIR);
    if candidate.is_dir() {
        Some(candidate)
    } else {
        None
    }
}

fn read_storage_config(app_data_dir: &Path) -> StorageConfig {
    let cfg_path = app_data_dir.join(STORAGE_CONFIG_FILE);
    if !cfg_path.exists() {
        return StorageConfig::default();
    }
    fs::read_to_string(cfg_path)
        .ok()
        .and_then(|raw| serde_json::from_str::<StorageConfig>(&raw).ok())
        .unwrap_or_default()
}

pub fn resolve_active_vault_dir(app_data_dir: &Path) -> (PathBuf, String, Option<String>) {
    if let Some(adj) = exe_adjacent_vault_dir() {
        return (adj, "exe-adjacent".to_string(), None);
    }
    let cfg = read_storage_config(app_data_dir);
    if let Some(ref custom) = cfg.custom_vault_dir {
        let p = PathBuf::from(custom);
        if fs::create_dir_all(&p).is_ok() {
            return (p, "custom-folder".to_string(), Some(custom.clone()));
        }
    }
    (app_data_dir.to_path_buf(), "appdata".to_string(), None)
}

pub fn get_portable_status_impl(
    app_data_dir: &Path,
    active_dir: &Path,
    mode: &str,
) -> PortableStatus {
    let cfg = read_storage_config(app_data_dir);
    let current_resolved = resolve_active_vault_dir(app_data_dir).0;
    PortableStatus {
        mode: mode.to_string(),
        active_dir: active_dir.display().to_string(),
        default_dir: app_data_dir.display().to_string(),
        custom_dir: cfg.custom_vault_dir,
        restart_required: current_resolved != active_dir,
    }
}

pub fn set_custom_vault_dir_impl(
    app_data_dir: &Path,
    active_dir: &Path,
    new_dir: Option<String>,
    migrate_existing: bool,
) -> Result<PortableStatus> {
    fs::create_dir_all(app_data_dir)?;

    let target_dir = match &new_dir {
        Some(dir_str) if !dir_str.trim().is_empty() => {
            let p = PathBuf::from(dir_str.trim());
            fs::create_dir_all(&p).map_err(|e| {
                YeCryptError::InvalidPath(format!("Cannot access target folder: {e}"))
            })?;
            Some(p)
        }
        _ => None,
    };

    if migrate_existing {
        let dest = target_dir.as_deref().unwrap_or(app_data_dir);
        if dest != active_dir {
            for file in VAULT_FILES {
                let src_file = active_dir.join(file);
                let dst_file = dest.join(file);
                if src_file.is_file() {
                    fs::copy(&src_file, &dst_file)?;
                }
            }
        }
    }

    let cfg = StorageConfig {
        custom_vault_dir: target_dir.as_ref().map(|p| p.display().to_string()),
    };
    let json = serde_json::to_string_pretty(&cfg)
        .map_err(|e| YeCryptError::Serialization(e.to_string()))?;
    fs::write(app_data_dir.join(STORAGE_CONFIG_FILE), json)?;

    let (next_resolved, next_mode, next_custom) = resolve_active_vault_dir(app_data_dir);
    Ok(PortableStatus {
        mode: next_mode,
        active_dir: active_dir.display().to_string(),
        default_dir: app_data_dir.display().to_string(),
        custom_dir: next_custom,
        restart_required: next_resolved != active_dir,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::UNIX_EPOCH;

    #[test]
    fn portable_custom_dir_migration_and_reset() {
        let root = std::env::temp_dir().join(format!(
            "yecrypt_portable_test_{}",
            std::time::SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        let app_data = root.join("appdata");
        let usb_dir = root.join("usb_vault");
        fs::create_dir_all(&app_data).unwrap();
        fs::write(app_data.join("vault_keys.json"), b"[]").unwrap();

        let status = set_custom_vault_dir_impl(
            &app_data,
            &app_data,
            Some(usb_dir.display().to_string()),
            true,
        )
        .unwrap();
        assert!(status.restart_required);
        assert!(usb_dir.join("vault_keys.json").exists());

        let (resolved, mode, _) = resolve_active_vault_dir(&app_data);
        assert_eq!(resolved, usb_dir);
        assert_eq!(mode, "custom-folder");

        // Reset back to AppData
        let reset = set_custom_vault_dir_impl(&app_data, &usb_dir, None, false).unwrap();
        assert!(reset.restart_required);
        let (resolved_default, mode_default, _) = resolve_active_vault_dir(&app_data);
        assert_eq!(resolved_default, app_data);
        assert_eq!(mode_default, "appdata");

        let _ = fs::remove_dir_all(&root);
    }
}
