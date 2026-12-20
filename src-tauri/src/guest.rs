//! Read-only / guest mode: look at the vault, change nothing, export nothing.
//!
//! The switch lives in memory only (a restart is always back to normal), and turning it off needs
//! the Master Lock passphrase, so whoever is looking over your shoulder can't just undo it.
//! It is enforced centrally in the IPC layer (see [`is_blocked`] and `lib.rs`), not per screen, so
//! a new command can't forget to check it.

use std::sync::atomic::{AtomicBool, Ordering};

use serde::Serialize;
use tauri::State;

use crate::error::{Result, YeCryptError};
use crate::lock::MasterLockState;

#[derive(Default)]
pub struct ReadOnlyState(AtomicBool);

impl ReadOnlyState {
    pub fn is_on(&self) -> bool {
        self.0.load(Ordering::SeqCst)
    }
    fn set(&self, on: bool) {
        self.0.store(on, Ordering::SeqCst);
    }
}

/// Commands that stay available in read-only mode even though their name looks like a write.
const ALLOWED: &[&str] = &[
    "generate_secret",       // the password generator, creates nothing in the vault
    "decrypt_secure_note",   // viewing is the point of guest mode
    "decrypt_password_entry",
    "decrypt_env_entry",
    "verify_master_lock",
    "set_screen_locked",
    "set_read_only",
    "unlock_with_biometric",
    "unlock_with_hardware_key",
    "relaunch_app",
    "open_external_url",
];

/// Prefixes of commands that change data, write files or send anything out.
const BLOCKED_PREFIXES: &[&str] = &[
    "save_", "delete_", "clear_", "import_", "export_", "add_", "generate_", "enroll_", "set_",
    "update_", "enable_", "disable_", "activate_", "connect_", "disconnect_", "upload_",
    "download_", "restore_", "sync_", "configure_", "increment_", "switch_", "create_", "shred_",
    "strip_", "stego_embed", "encrypt_", "decrypt_", "split_", "merge_", "ephemeral_", "apply_",
    "enqueue_", "end_", "cancel_", "recover_", "revoke_", "snooze_", "start_", "stop_", "mount_",
    "dismount_", "disk_create", "disk_import", "disk_extract", "disk_delete", "disk_rename",
    "clean_", "run_", "reset_", "rotate_", "restore", "remove_", "rename_", "move_", "write_",
    "register_",
    "refresh_",
    "trust_",
    "forget_",
];

/// Commands that would change or reveal the primary vault's lock and storage. In a decoy session
/// they are refused, so the decoy can't be used to reach, weaken or even discover the real vault.
pub fn decoy_blocked(command: &str) -> bool {
    const EXACT: &[&str] = &[
        "set_master_lock",
        "end_port_process",
        "update_lock_policy",
        "disable_master_lock",
        "set_decoy_lock",
        "set_portable_vault_dir",
        "switch_vault_profile",
        "set_hardware_key_unlock",
        "enable_hardware_key_vault_unlock",
        "disable_hardware_key_vault_unlock",
        "set_memory_lock_minutes_cmd",
        "get_decoy_health",
        "restore_backup_file",
        "test_decoy_vault",
        "refresh_decoy_vault",
        "set_browser_bridge",
        "set_browser_hosts",
        "set_browser_auto_fill",
    ];
    EXACT.contains(&command)
        || ["recovery", "at_rest", "biometric", "hello", "fido"].iter().any(|k| command.contains(k))
}

/// Whether `command` must be refused while read-only mode is on.
pub fn is_blocked(command: &str) -> bool {
    if ALLOWED.contains(&command) {
        return false;
    }
    BLOCKED_PREFIXES.iter().any(|p| command.starts_with(p))
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ReadOnlyStatus {
    pub enabled: bool,
}

#[tauri::command]
pub fn get_read_only(state: State<'_, ReadOnlyState>) -> ReadOnlyStatus {
    ReadOnlyStatus { enabled: state.is_on() }
}

/// Turning it on is free; turning it off needs the Master Lock passphrase (if one is set).
#[tauri::command]
pub fn set_read_only(
    state: State<'_, ReadOnlyState>,
    lock: State<'_, MasterLockState>,
    enabled: bool,
    passphrase: Option<String>,
) -> Result<ReadOnlyStatus> {
    if !enabled && state.is_on() {
        let lock_on = lock.status().map(|s| s.enabled).unwrap_or(false);
        if lock_on {
            let pass = passphrase.unwrap_or_default();
            lock.check_passphrase(&pass)?;
        }
    }
    state.set(enabled);
    Ok(ReadOnlyStatus { enabled })
}

/// Used by background jobs that write on their own (scheduled backups are exempt: they only read).
pub fn deny_if_read_only(state: &ReadOnlyState) -> Result<()> {
    if state.is_on() {
        return Err(YeCryptError::InvalidKey("Read-only mode is on.".into()));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn writes_and_exports_are_blocked_but_viewing_is_not() {
        for c in [
            "save_password_entry", "delete_secure_note", "clear_password_vault", "import_otp_uri",
            "export_vault_backup", "export_passwords", "add_otp_entry", "generate_key",
            "encrypt_target", "decrypt_target", "decrypt_text_message", "set_master_lock",
            "disable_master_lock", "enable_at_rest", "upload_file_to_cloud", "enqueue_job",
            "apply_sync_resolution", "revoke_recovery_key", "ephemeral_open_yec", "shred_target",
            "restore_backup_from_cloud", "run_backup_now", "start_watch_folder",
            "apply_integrity_repair", "restore_integrity_rollback", "clear_integrity_rollback",
        ] {
            assert!(is_blocked(c), "{c} must be blocked");
        }
        for c in [
            "list_password_metadata", "decrypt_password_entry", "decrypt_secure_note",
            "decrypt_env_entry", "get_lock_status", "verify_master_lock", "generate_secret",
            "analyze_password_health", "list_otp_codes", "get_read_only", "set_read_only",
            "check_password_strength", "compare_vault_versions", "get_access_report",
            "verify_vault_integrity", "set_screen_locked", "list_jobs",
        ] {
            assert!(!is_blocked(c), "{c} must stay available");
        }
    }
}
