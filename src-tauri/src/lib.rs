pub mod authenticator;
pub mod backup;
pub mod commands;
pub mod crypto;
pub mod error;
pub mod history;
pub mod lock;
pub mod notes;
pub mod vault;

use std::path::Path;
use std::sync::Mutex;

use authenticator::AuthenticatorVault;
use commands::{LaunchAction, PendingLaunch};
use crypto::signatures::SigningVault;
use history::OperationHistory;
use lock::{BinaryAttemptTracker, MasterLockState};
use notes::NotesVault;
use tauri::Manager;
use vault::KeyVault;

fn parse_launch_action() -> Option<LaunchAction> {
    let args: Vec<String> = std::env::args().skip(1).collect();
    if args.is_empty() {
        return None;
    }

    if args.len() >= 2 && args[0] == "--encrypt" {
        let target = &args[1];
        if Path::new(target).exists() {
            return Some(LaunchAction {
                action: "encrypt".into(),
                path: target.clone(),
            });
        }
    }

    for arg in &args {
        if arg.starts_with('-') {
            continue;
        }
        let p = Path::new(arg);
        if p.exists() {
            let is_yec = p
                .extension()
                .and_then(|e| e.to_str())
                .map(|e| e.eq_ignore_ascii_case("yec"))
                .unwrap_or(false);
            return Some(LaunchAction {
                action: if is_yec { "decrypt" } else { "encrypt" }.into(),
                path: arg.clone(),
            });
        }
    }
    None
}

#[cfg_attr(mobile, tauri::mobile_entry_point)]
pub fn run() {
    tauri::Builder::default()
        .plugin(tauri_plugin_dialog::init())
        .setup(|app| {
            let app_data_dir = app
                .path()
                .app_data_dir()
                .map_err(|e| std::io::Error::new(std::io::ErrorKind::Other, e.to_string()))?;
            let vault = KeyVault::load(app_data_dir.clone())
                .map_err(|e| std::io::Error::new(std::io::ErrorKind::Other, e.to_string()))?;
            let signing_vault = SigningVault::load(app_data_dir.clone())
                .map_err(|e| std::io::Error::new(std::io::ErrorKind::Other, e.to_string()))?;
            let master_lock = MasterLockState::load(app_data_dir.clone())
                .map_err(|e| std::io::Error::new(std::io::ErrorKind::Other, e.to_string()))?;
            let attempt_tracker = BinaryAttemptTracker::load(app_data_dir.clone())
                .map_err(|e| std::io::Error::new(std::io::ErrorKind::Other, e.to_string()))?;
            let notes_vault = NotesVault::load(app_data_dir.clone())
                .map_err(|e| std::io::Error::new(std::io::ErrorKind::Other, e.to_string()))?;
            let auth_vault =
                AuthenticatorVault::load_or_init(app_data_dir.join("authenticator_vault.json"))
                    .map_err(|e| std::io::Error::new(std::io::ErrorKind::Other, e.to_string()))?;
            let op_history =
                OperationHistory::load_or_init(app_data_dir.join("operation_history.json"))
                    .map_err(|e| std::io::Error::new(std::io::ErrorKind::Other, e.to_string()))?;

            app.manage(vault);
            app.manage(signing_vault);
            app.manage(master_lock);
            app.manage(attempt_tracker);
            app.manage(notes_vault);
            app.manage(auth_vault);
            app.manage(op_history);
            app.manage(PendingLaunch(Mutex::new(parse_launch_action())));
            Ok(())
        })
        .invoke_handler(tauri::generate_handler![
            commands::get_path_info,
            commands::encrypt_target,
            commands::decrypt_target,
            commands::inspect_target,
            commands::hash_file,
            commands::export_checksums,
            commands::verify_checksums,
            commands::shred_target,
            commands::generate_secret,
            commands::take_launch_action,
            commands::get_lock_status,
            commands::set_master_lock,
            commands::update_lock_policy,
            commands::disable_master_lock,
            commands::verify_master_lock,
            commands::get_windows_integration_status,
            commands::set_windows_integration,
            commands::list_keys,
            commands::generate_key,
            commands::delete_key,
            commands::export_key,
            commands::import_key,
            commands::list_signing_keys,
            commands::generate_signing_key,
            commands::delete_signing_key,
            commands::sign_file,
            commands::verify_signature,
            commands::list_notes_metadata,
            commands::save_secure_note,
            commands::decrypt_secure_note,
            commands::delete_secure_note,
            commands::shamir_split,
            commands::shamir_combine,
            commands::split_binary,
            commands::merge_binary,
            commands::export_vault_backup,
            commands::import_vault_backup,
            commands::list_otp_codes,
            commands::add_otp_entry,
            commands::add_otp_uri,
            commands::import_otp_uri,
            commands::import_otp_file,
            commands::increment_hotp,
            commands::delete_otp_entry,
            commands::stego_capacity,
            commands::stego_embed,
            commands::stego_extract,
            commands::inspect_metadata,
            commands::strip_metadata,
            commands::get_history_status,
            commands::set_history_enabled,
            commands::clear_history,
            commands::verify_history_item,
        ])
        .run(tauri::generate_context!())
        .expect("error while running YeCrypt Tauri application");
}
