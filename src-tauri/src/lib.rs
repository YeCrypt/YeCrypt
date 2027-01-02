pub mod audit;
pub mod authenticator;
pub mod backup;
pub mod cloud_sync;
pub mod commands;
pub mod crypto;
pub mod env_vault;
pub mod error;
pub mod hardware_key;
pub mod history;
pub mod jobs;
pub mod license;
pub mod lock;
pub mod notes;
pub mod network_audit;
pub mod password_health;
pub mod pwned;
pub mod passwords;
pub mod portable;
pub mod cloud_s3;
pub mod cloud_sftp;
pub mod recovery;
pub mod rotation;
pub mod trace_cleaner;
pub mod transfer;
pub mod access_log;
pub mod at_rest;
pub mod guest;
pub mod integrity;
pub mod integrity_repair;
pub mod notify;
pub mod decoy_seed;
pub mod bridge_core;
pub mod browser_bridge;
pub mod contacts;
pub mod decoys;
pub mod sas_words;
pub mod heir;
pub mod lan_peers;
pub mod lan_sync;
pub mod file_vault;
pub mod fim;
pub mod protected_items;
pub mod trash;
pub mod scheduled_backup;
pub mod context_lock;
pub mod archive_guard;
pub mod benchmark;
pub mod entropy_analyzer;
pub mod folder_diff;
pub mod clean_archive;
pub mod pii_redactor;
pub mod encoding_inspector;
pub mod wipe_verifier;
pub mod ai_privacy;
pub mod forensics;
pub mod automation_hub;
pub mod cold_storage;
pub mod compliance;
pub mod canary;
pub mod git_history_audit;
pub mod travel_mode;
pub mod team_vault;
pub mod link_guard;
pub mod cicd_sync;
pub mod browser_scanner;
pub mod clipboard_guard;
pub mod dead_mans_switch;
pub mod duplicate_scanner;
pub mod passphrase_policy;
pub mod port_monitor;
pub mod panic_hotkey;
pub mod mini_vault;
pub mod proximity;
pub mod passkey;
pub mod ssh_agent;
pub mod startup_audit;
pub mod process_guard;
pub mod sinkhole;
pub mod quarantine;
pub mod yes_spec;
pub mod pre_exec;
pub mod usb_guard;
pub mod secret_runner;
pub mod cert_guard;
pub mod vpn_guard;
pub mod burn_share;
pub mod release_checksums;
pub mod bip39_validator;
pub mod updater;
pub mod hello;
pub mod jwt_studio;
pub mod kube_vault;
pub mod vault_diff;
pub mod vulnscan;
pub mod vault;
pub mod vault_items;
pub mod watcher;
pub mod webdav_mount;
pub mod shell_history;
pub mod rfc3161;
pub mod download_shield;
pub mod lan_scanner;
pub mod dns_guard;
pub mod ssh_audit;
pub mod brand_bundle;
pub mod breach_radar;

use std::path::{Path, PathBuf};
use std::sync::Mutex;

use authenticator::AuthenticatorVault;
use cloud_sync::{AutoSyncManager, CloudSyncStore};
use commands::{EphemeralTracker, LaunchAction, PendingLaunch};
use crypto::signatures::SigningVault;
use env_vault::EnvVault;
use hardware_key::HardwareKeyVault;
use history::OperationHistory;
use license::LicenseStore;
use lock::{BinaryAttemptTracker, MasterLockState};
use notes::NotesVault;
use passwords::PasswordVault;
use portable::resolve_active_vault_dir;
use tauri::menu::{Menu, MenuItem};
use tauri::tray::{MouseButton, MouseButtonState, TrayIconBuilder, TrayIconEvent};
use tauri::{Emitter, Manager, WindowEvent};
use vault::KeyVault;
use watcher::WatchFolderState;
use webdav_mount::MountedDiskManager;

pub struct ActiveVaultPaths {
    pub app_data_dir: PathBuf,
    pub active_dir: PathBuf,
    pub mode: String,
}

fn parse_launch_action() -> Option<LaunchAction> {
    let args: Vec<String> = std::env::args().skip(1).collect();
    if args.is_empty() {
        return None;
    }

    if args.len() >= 2 {
        let action = match args[0].as_str() {
            "--encrypt" => Some("encrypt"),
            "--sign" => Some("sign"),
            "--metadata" => Some("metadata"),
            "--shred" => Some("shred"),
            _ => None,
        };
        if let Some(act) = action {
            let target = &args[1];
            if Path::new(target).exists() {
                return Some(LaunchAction {
                    action: act.into(),
                    path: target.clone(),
                });
            }
        }
    }

    for arg in &args {
        if arg.starts_with('-') {
            continue;
        }
        let p = Path::new(arg);
        if p.exists() {
            let ext = p
                .extension()
                .and_then(|e| e.to_str())
                .map(|e| e.to_ascii_lowercase())
                .unwrap_or_default();
            let action = match ext.as_str() {
                "yec" | "part001" => "decrypt",
                "yec-backup" | "yec-snapshot" => "backup",
                "yec-share" => "share",
                "yec-manifest" => "manifest",
                "yecrypt-key" => "keyvault",
                "yecsig" | "yesig" => "signatures",
                "yes" => "yescript",
                "yecpolicy" => "yecpolicy",
                _ => "encrypt",
            };
            return Some(LaunchAction {
                action: action.into(),
                path: arg.clone(),
            });
        }
    }
    None
}

/// Loads the vault stores and starts their background workers. Runs at startup, or after the
/// passphrase when the vault is encrypted at rest. Safe to call twice.
pub fn build_vault_state(app: &tauri::AppHandle, active_dir: &Path) -> std::result::Result<(), String> {
    if app.try_state::<KeyVault>().is_some() {
        return Ok(());
    }
    let dir = active_dir.to_path_buf();
    let err = |e: error::YeCryptError| e.to_string();

    let vault = KeyVault::load(dir.clone()).map_err(err)?;
    let signing_vault = SigningVault::load(dir.clone()).map_err(err)?;
    let notes_vault = NotesVault::load(dir.clone()).map_err(err)?;
    let vault_item_vault = vault_items::VaultItemVault::load(dir.clone()).map_err(err)?;
    let password_vault = PasswordVault::load(dir.clone()).map_err(err)?;
    let env_vault = EnvVault::load(dir.clone()).map_err(err)?;
    let kube_vault = kube_vault::KubeVault::load(dir.clone()).map_err(err)?;
    let hw_vault = HardwareKeyVault::load(dir.clone()).map_err(err)?;
    let license_store = LicenseStore::load(dir.clone()).map_err(err)?;
    let cloud_store = CloudSyncStore::load(dir.clone()).map_err(err)?;
    let auth_vault =
        AuthenticatorVault::load_or_init(dir.join("authenticator_vault.json")).map_err(err)?;
    let op_history =
        OperationHistory::load_or_init(dir.join("operation_history.json")).map_err(err)?;
    let access_log = access_log::AccessLog::load(dir.clone()).map_err(err)?;
    let trash_store = trash::TrashStore::load(dir.clone()).map_err(err)?;
    let protected = protected_items::ProtectedItems::load(dir.clone()).map_err(err)?;
    let decoys = decoys::DecoyStore::load(dir.clone()).map_err(err)?;
    let file_vault = file_vault::FileVault::load(dir.clone()).map_err(err)?;
    let contacts = contacts::ContactStore::load(dir.clone()).map_err(err)?;
    let heir = heir::HeirStore::load(dir.clone()).map_err(err)?;
    let peers = lan_peers::PeerStore::load(dir.clone()).map_err(err)?;
    access_log.attach_decoys(decoys.clone(), app.clone());
    let backup_scheduler = scheduled_backup::BackupScheduler::load(dir.clone()).map_err(err)?;
    let watch_state = WatchFolderState::new_and_spawn(op_history.clone(), cloud_store.clone());
    let auto_sync = AutoSyncManager::new_and_spawn(cloud_store.clone(), dir, op_history.clone());

    app.manage(vault);
    app.manage(signing_vault);
    app.manage(notes_vault);
    app.manage(vault_item_vault);
    app.manage(password_vault);
    app.manage(env_vault);
    app.manage(kube_vault);
    app.manage(hw_vault);
    app.manage(license_store);
    app.manage(cloud_store);
    app.manage(auth_vault);
    app.manage(op_history);
    app.manage(access_log);
    app.manage(trash_store);
    app.manage(protected);
    app.manage(decoys);
    app.manage(file_vault);
    app.manage(contacts);
    app.manage(heir);
    app.manage(peers.clone());
    lan_peers::resume(app, &peers);
    app.manage(backup_scheduler);
    scheduled_backup::spawn_runner(app.clone());
    app.manage(watch_state);
    app.manage(auto_sync);
    Ok(())
}

/// Wraps the command handler so that, in read-only mode, anything that changes or exports data is
/// refused before it runs.
fn guarded<R: tauri::Runtime>(
    inner: impl Fn(tauri::ipc::Invoke<R>) -> bool + Send + Sync + 'static,
) -> impl Fn(tauri::ipc::Invoke<R>) -> bool + Send + Sync + 'static {
    move |invoke| {
        if let Some(paths) = invoke.message.webview_ref().try_state::<ActiveVaultPaths>() {
            if paths.mode == "profile:decoy" && guest::decoy_blocked(invoke.message.command()) {
                invoke.resolver.reject("This action is not available right now.");
                return true;
            }
        }
        if guest::is_blocked(invoke.message.command()) {
            let on = invoke
                .message
                .webview_ref()
                .try_state::<guest::ReadOnlyState>()
                .map(|s| s.is_on())
                .unwrap_or(false);
            if on {
                invoke
                    .resolver
                    .reject("Read-only mode is on: this action is disabled. Turn it off in Settings.");
                return true;
            }
        }
        inner(invoke)
    }
}

#[cfg_attr(mobile, tauri::mobile_entry_point)]
pub fn run() {
    tauri::Builder::default()
        .plugin(tauri_plugin_dialog::init())
        .plugin(tauri_plugin_notification::init())
        .plugin(panic_hotkey::plugin())
        .plugin(tauri_plugin_updater::Builder::new().build())
        .setup(|app| {
            let app_data_dir = app
                .path()
                .app_data_dir()
                .map_err(|e| std::io::Error::new(std::io::ErrorKind::Other, e.to_string()))?;
            let (active_dir, mode, _) = resolve_active_vault_dir(&app_data_dir);

            // The lock lives with the primary vault. A decoy session reads it from there too, so the
            // lock screen still appears and either passphrase picks the vault to open.
            let lock_dir = if mode == "profile:decoy" { app_data_dir.clone() } else { active_dir.clone() };
            let master_lock = MasterLockState::load(lock_dir)
                .map_err(|e| std::io::Error::new(std::io::ErrorKind::Other, e.to_string()))?;
            let attempt_tracker = BinaryAttemptTracker::load(active_dir.clone())
                .map_err(|e| std::io::Error::new(std::io::ErrorKind::Other, e.to_string()))?;

            // With encryption at rest the stores can't be read until the passphrase is entered;
            // they are loaded then (see `build_vault_state`).
            let encrypted = at_rest::is_enabled(&active_dir);
            if !encrypted {
                build_vault_state(app.handle(), &active_dir)
                    .map_err(|e| std::io::Error::new(std::io::ErrorKind::Other, e))?;
            }
            app.manage(guest::ReadOnlyState::default());
            app.manage(notify::NotifyState::load(app_data_dir.clone()));
            app.manage(network_audit::NetworkAuditState::default());
            network_audit::spawn_monitor(app.handle().clone());
            app.manage(fim::FimState::load(app_data_dir.clone()));
            fim::spawn_monitor(app.handle().clone());
            app.manage(startup_audit::StartupAuditState::load(app_data_dir.clone()));
            startup_audit::spawn_monitor(app.handle().clone());
            app.manage(process_guard::ProcessGuardState::load(app_data_dir.clone()));
            process_guard::spawn_monitor(app.handle().clone());
            app.manage(sinkhole::SinkholeState::load(app_data_dir.clone()));
            app.manage(quarantine::QuarantineState::load(app_data_dir.clone()));
            app.manage(usb_guard::UsbGuardState::load(app_data_dir.clone()));
            let dl_shield = download_shield::DownloadShieldState::load(app_data_dir.clone());
            dl_shield.start_watcher(app.handle().clone());
            app.manage(dl_shield);
            let lan_scan = lan_scanner::LanScannerState::load(app_data_dir.clone());
            lan_scan.start_monitor(app.handle().clone());
            app.manage(lan_scan);
            usb_guard::spawn_monitor(app.handle().clone());
            app.manage(secret_runner::SecretRunnerState::default());
            app.manage(ai_privacy::PromptMapStore::default());
            app.manage(automation_hub::AutomationState::load(app_data_dir.clone()));
            app.manage(compliance::GovernanceState::load(app_data_dir.clone()));
            app.manage(canary::CanaryState::load(app_data_dir.clone()));
            app.manage(travel_mode::TravelModeState::load(app_data_dir.clone()));
            app.manage(team_vault::TeamVaultState::load(app_data_dir.clone()));
            app.manage(cicd_sync::CicdState::load(app_data_dir.clone()));
            app.manage(cert_guard::CertGuardState::load(app_data_dir.clone()));
            cert_guard::spawn_monitor(app.handle().clone());
            app.manage(dns_guard::DnsGuardState::load(app_data_dir.clone()));
            dns_guard::spawn_monitor(app.handle().clone());
            app.manage(vpn_guard::VpnGuardState::load(app_data_dir.clone()));
            vpn_guard::spawn_monitor(app.handle().clone());
            app.manage(browser_scanner::BrowserScanScheduler::load());
            browser_scanner::spawn_scheduler(app.handle().clone());
            let bridge_state = browser_bridge::BridgeState::load(app_data_dir.clone());
            bridge_state.sync_detected();
            app.manage(bridge_state);
            notify::spawn_checker(app.handle().clone());
            vulnscan::watch::spawn_watcher(app.handle().clone());
            app.manage(at_rest::AtRestState::new(active_dir.clone(), !encrypted));
            at_rest::start_memory_lock_watcher(app.handle().clone());

            // Machine-level setting, so it lives next to the app data and not in a vault profile.
            let context_lock = context_lock::ContextLockState::load(app_data_dir.clone());
            {
                let handle = app.handle().clone();
                context_lock::start_monitor(context_lock.clone(), move |reason| {
                    let _ = handle.emit("context-lock", reason);
                });
            }
            app.manage(context_lock);
            let proximity = proximity::ProximityState::load(app_data_dir.clone());
            {
                let handle = app.handle().clone();
                proximity::start_monitor(proximity.clone(), move |reason| {
                    let _ = handle.emit("context-lock", reason);
                });
            }
            app.manage(proximity);
            let hotkey = panic_hotkey::PanicHotkeyState::load(app_data_dir.clone());
            let mini_hotkey = mini_vault::MiniVaultHotkeyState::load(app_data_dir.clone());
            app.manage(hotkey);
            app.manage(mini_hotkey);
            panic_hotkey::apply_all(app.handle());
            mini_vault::init_window(app.handle());
            let port_watcher = port_monitor::PortWatcherState::load(app_data_dir.clone());
            app.manage(port_watcher);
            port_monitor::spawn_watcher(app.handle().clone());
            app.manage(ssh_agent::SshAgentManager::new(app.handle().clone()));
            app.manage(clipboard_guard::ClipboardGuardState::start(
                app.handle().clone(),
                app_data_dir.clone(),
            ));
            let dms = dead_mans_switch::DeadMansSwitchState::load(app_data_dir.clone());
            app.manage(dms);
            dead_mans_switch::spawn_watcher(app.handle().clone());
            app.manage(ActiveVaultPaths {
                app_data_dir,
                active_dir,
                mode,
            });
            app.manage(master_lock);
            app.manage(attempt_tracker);
            app.manage(jobs::JobQueue::default());
            app.manage(MountedDiskManager::new());
            app.manage(EphemeralTracker(Mutex::new(Vec::new())));
            app.manage(PendingLaunch(Mutex::new(parse_launch_action())));

            let show_item = MenuItem::with_id(app, "show", "Open YeCrypt", true, None::<&str>)?;
            let lock_item = MenuItem::with_id(
                app,
                "lock",
                "Lock Vault & Dismount Disks",
                true,
                None::<&str>,
            )?;
            let quit_item = MenuItem::with_id(app, "quit", "Quit YeCrypt", true, None::<&str>)?;
            let tray_menu = Menu::with_items(app, &[&show_item, &lock_item, &quit_item])?;

            let mut tray_builder = TrayIconBuilder::with_id("main")
                .menu(&tray_menu)
                .tooltip("YeCrypt — Post-Quantum Vault")
                .show_menu_on_left_click(false)
                .on_menu_event(|app, event| match event.id.as_ref() {
                    "show" => {
                        if let Some(win) = app.get_webview_window("main") {
                            let _ = win.show();
                            let _ = win.unminimize();
                            let _ = win.set_focus();
                        }
                    }
                    "lock" => {
                        if let Some(disks) = app.try_state::<MountedDiskManager>() {
                            let _ = disks.dismount_all();
                        }
                        if let Some(sync) = app.try_state::<AutoSyncManager>() {
                            sync.clear_session();
                        }
                        let _ = app.emit("tray://lock-vault", ());
                    }
                    "quit" => {
                        let running = app
                            .try_state::<jobs::JobQueue>()
                            .map(|q| q.active_count())
                            .unwrap_or(0);
                        let quit = |app: &tauri::AppHandle| {
                            if let Some(disks) = app.try_state::<MountedDiskManager>() {
                                let _ = disks.dismount_all();
                            }
                            app.exit(0);
                        };
                        if running == 0 {
                            quit(app);
                        } else {
                            // Quitting stops them mid-way, so ask first.
                            use tauri_plugin_dialog::{DialogExt, MessageDialogButtons, MessageDialogKind};
                            let handle = app.clone();
                            app.dialog()
                                .message(format!(
                                    "{running} task{} still running in the background. Quitting now stops {} (a shred or upload cut short can leave partial results).",
                                    if running == 1 { " is" } else { "s are" },
                                    if running == 1 { "it" } else { "them" },
                                ))
                                .title("Quit YeCrypt?")
                                .kind(MessageDialogKind::Warning)
                                .buttons(MessageDialogButtons::OkCancelCustom("Quit anyway".into(), "Keep running".into()))
                                .show(move |confirmed| {
                                    if confirmed {
                                        quit(&handle);
                                    }
                                });
                        }
                    }
                    _ => {}
                })
                .on_tray_icon_event(|tray, event| {
                    if let TrayIconEvent::Click {
                        button: MouseButton::Left,
                        button_state: MouseButtonState::Up,
                        ..
                    } = event
                    {
                        let app = tray.app_handle();
                        if let Some(win) = app.get_webview_window("main") {
                            if win.is_visible().unwrap_or(false) {
                                let _ = win.set_focus();
                            } else {
                                let _ = win.show();
                                let _ = win.unminimize();
                                let _ = win.set_focus();
                            }
                        }
                    }
                });

            if let Some(icon) = app.default_window_icon().cloned() {
                tray_builder = tray_builder.icon(icon);
            }
            tray_builder.build(app)?;

            Ok(())
        })
        .on_window_event(|window, event| {
            if let WindowEvent::CloseRequested { api, .. } = event {
                api.prevent_close();
                let _ = window.hide();
            } else if let WindowEvent::Focused(false) = event {
                if window.label() == mini_vault::MINI_VAULT_LABEL {
                    let _ = window.hide();
                }
            }
        })
        .invoke_handler(guarded(tauri::generate_handler![
            commands::get_path_info,
            commands::encrypt_target,
            commands::decrypt_target,
            commands::list_yec_archive,
            commands::preview_yec_in_memory,
            commands::mount_yec_container,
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
            commands::confirm_master_passphrase,
            commands::get_windows_integration_status,
            commands::set_windows_integration,
            commands::list_keys,
            commands::generate_key,
            commands::delete_key,
            commands::clear_key_vault,
            commands::export_key,
            commands::import_key,
            commands::list_signing_keys,
            commands::generate_signing_key,
            commands::delete_signing_key,
            commands::sign_file,
            commands::verify_signature,
            commands::list_notes_metadata,
            commands::save_secure_note,
            commands::save_item_attachment,
            commands::decrypt_secure_note,
            commands::delete_secure_note,
            commands::clear_secure_notes,
            commands::list_password_metadata,
            commands::save_password_entry,
            commands::decrypt_password_entry,
            commands::delete_password_entry,
            commands::clear_password_vault,
            commands::open_external_url,
            commands::import_passwords_csv,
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
            commands::clear_otp_entries,
            commands::stego_capacity,
            commands::stego_embed,
            commands::stego_extract,
            commands::scan_metadata_paths,
            commands::inspect_metadata,
            commands::strip_metadata,
            commands::get_history_status,
            commands::set_history_enabled,
            commands::clear_history,
            commands::verify_history_item,
            commands::get_portable_status,
            commands::set_portable_vault_dir,
            commands::relaunch_app,
            commands::get_watch_status,
            commands::start_watch_folder,
            commands::suggest_smart_compression,
            commands::stop_watch_folder,
            commands::list_watch_rules,
            commands::start_watch_rule,
            commands::stop_watch_rule,
            commands::remove_watch_rule,
            commands::get_security_audit,
            commands::export_audit_report_cmd,
            commands::create_folder_manifest_cmd,
            commands::verify_folder_manifest_cmd,
            commands::encrypt_text_message,
            commands::inspect_text_message,
            commands::decrypt_text_message,
            commands::check_password_strength,
            commands::list_vault_profiles,
            commands::switch_vault_profile,
            commands::set_decoy_lock,
            commands::ephemeral_open_yec,
            commands::shred_ephemeral_sessions,
            commands::list_ephemeral_sessions,
            commands::save_base64_png,
            commands::scan_os_traces_cmd,
            commands::clean_os_traces_cmd,
            commands::scan_env_files_cmd,
            commands::scan_hardcoded_secrets_cmd,
            commands::list_env_metadata,
            commands::save_env_entry,
            commands::import_env_file_cmd,
            commands::decrypt_env_entry,
            commands::delete_env_entry,
            commands::clear_env_vault,
            commands::list_hardware_keys,
            commands::enroll_hardware_key,
            commands::set_hardware_key_unlock,
            commands::delete_hardware_key,
            commands::unlock_with_hardware_key,
            commands::enable_hardware_key_vault_unlock,
            commands::disable_hardware_key_vault_unlock,
            commands::get_license_status,
            commands::activate_license,
            commands::clear_license,
            commands::create_hidden_disk_cmd,
            commands::mount_hidden_disk,
            commands::dismount_hidden_disk,
            commands::dismount_all_hidden_disks,
            commands::list_mounted_disks,
            commands::disk_list_entries,
            commands::disk_create_dir,
            commands::disk_import_file,
            commands::disk_extract_file,
            commands::disk_delete_entry,
            commands::disk_rename_entry,
            commands::disk_import_folder,
            commands::get_cloud_status,
            commands::set_cloud_client_config,
            commands::biometric_availability,
            at_rest::get_at_rest_status,
            access_log::get_access_report,
            scheduled_backup::get_backup_schedule,
            scheduled_backup::set_backup_schedule,
            scheduled_backup::verify_cloud_replication,
            scheduled_backup::run_backup_now,
            scheduled_backup::verify_backup_file,
            scheduled_backup::restore_backup_file,
            scheduled_backup::clear_backup_schedule,
            integrity::verify_vault_integrity,
            integrity::compare_backup_with_vault,
            integrity_repair::preview_integrity_repair,
            integrity_repair::apply_integrity_repair,
            integrity_repair::get_integrity_rollback,
            integrity_repair::restore_integrity_rollback,
            integrity_repair::clear_integrity_rollback,
            access_log::log_secret_copy,
            access_log::log_bulk_reveal,
            access_log::export_access_log,
            notify::get_notify_config,
            notify::set_notify_config,
            notify::send_test_notification,
            notify::list_in_app_notifications,
            notify::mark_notifications_read,
            notify::clear_in_app_notifications,
            scheduled_backup::run_restore_test_now,
            trash::list_trash,
            protected_items::get_protected_items,
            protected_items::set_item_protected,
            lan_peers::get_lan_trust_status,
            lan_peers::trust_lan_peer,
            lan_peers::trust_lan_host_peer,
            lan_peers::forget_lan_peer,
            lan_peers::set_lan_trust_listening,
            lan_peers::sync_with_lan_peer,
            lan_sync::start_lan_host,
            lan_sync::get_lan_host_status,
            lan_sync::stop_lan_host,
            lan_sync::fetch_lan_vault,
            lan_sync::clear_lan_incoming,
            heir::get_heir_plan,
            heir::create_heir_plan,
            heir::update_heir_days,
            heir::sync_heir_heartbeat,
            heir::delete_heir_plan,
            heir::inspect_heir_package,
            heir::decrypt_heir_package,
            decoy_seed::get_decoy_health,
            decoy_seed::test_decoy_vault,
            decoy_seed::refresh_decoy_vault,
            browser_bridge::get_browser_bridge_status,
            browser_bridge::set_browser_bridge,
            browser_bridge::set_browser_hosts,
            browser_bridge::set_browser_extension_ids,
            browser_bridge::set_browser_auto_fill,
            contacts::list_contacts,
            contacts::set_contact_signing_key,
            contacts::list_contact_groups,
            contacts::save_contact_group,
            contacts::delete_contact_group,
            contacts::list_share_log,
            contacts::set_share_rotated,
            contacts::get_contact_card,
            contacts::add_contact,
            contacts::set_contact_verified,
            contacts::delete_contact,
            contacts::export_shared_item,
            contacts::decrypt_shared_item,
            contacts::inspect_share_file,
            decoys::get_decoy_items,
            decoys::set_item_decoy,
            file_vault::list_file_entries,
            file_vault::list_expiring_files,
            file_vault::save_file_entry,
            file_vault::save_file_bytes_entry,
            file_vault::generate_ssh_key,
            file_vault::import_ssh_key,
            file_vault::decrypt_file_entry,
            file_vault::export_file_entry,
            file_vault::update_file_entry,
            file_vault::delete_file_entry,
            file_vault::run_ssh_agent_add,
            kube_vault::list_kube_metadata,
            kube_vault::save_kube_entry,
            kube_vault::decrypt_kube_entry,
            kube_vault::delete_kube_entry,
            kube_vault::read_default_kube_or_docker,
            ssh_agent::ssh_agent_status,
            ssh_agent::ssh_agent_start,
            ssh_agent::ssh_agent_stop,
            ssh_agent::ssh_agent_load_key,
            ssh_agent::ssh_agent_unload_key,
            ssh_agent::ssh_agent_unload_all,
            ssh_agent::get_git_integration_status,
            ssh_agent::configure_git_ssh_signing,
            ssh_agent::configure_git_credential_helper,
            clipboard_guard::clipboard_guard_status,
            clipboard_guard::clipboard_guard_configure,
            clipboard_guard::clipboard_guard_dismiss,
            clipboard_guard::clipboard_guard_take_pending_secret,
            clipboard_guard::clipboard_guard_clear_now,
            dead_mans_switch::get_dead_mans_switch_status,
            dead_mans_switch::configure_dead_mans_switch,
            dead_mans_switch::checkin_dead_mans_switch,
            dead_mans_switch::trigger_lost_device_lockdown,
            benchmark::run_crypto_benchmark,
            entropy_analyzer::analyze_file_entropy,
            entropy_analyzer::analyze_folder_entropy,
            folder_diff::compare_folders_blake3,
            folder_diff::export_folder_diff_report,
            clean_archive::preview_clean_archive,
            clean_archive::create_clean_archive,
            pii_redactor::redact_text_payload,
            pii_redactor::redact_file_payload,
            encoding_inspector::inspect_encoding_payload,
            wipe_verifier::detect_storage_media,
            wipe_verifier::verify_wipe_artifact,
            wipe_verifier::overwrite_file_for_verification,
            wipe_verifier::finalize_verified_unlink,
            ai_privacy::sanitize_prompt_with_map,
            ai_privacy::rehydrate_ai_response,
            ai_privacy::clear_prompt_session,
            ai_privacy::inspect_dataset_fields,
            ai_privacy::anonymize_dataset,
            forensics::extract_iocs_from_path,
            forensics::get_incident_timeline,
            forensics::export_signed_evidence_bundle,
            automation_hub::get_automation_overview,
            automation_hub::add_yes_schedule,
            automation_hub::toggle_yes_schedule,
            automation_hub::remove_yes_schedule,
            automation_hub::run_yes_schedule_now,
            automation_hub::add_automation_rule,
            automation_hub::toggle_automation_rule,
            automation_hub::remove_automation_rule,
            cold_storage::sign_airgap_qr_payload,
            cold_storage::verify_airgap_qr_payload,
            cold_storage::inspect_fido_devices,
            compliance::evaluate_compliance_scorecards,
            compliance::set_governance_policy,
            canary::get_canary_overview,
            canary::create_canary_file,
            canary::remove_canary_entry,
            canary::detect_leak_watermark,
            git_history_audit::scan_git_history_secrets,
            travel_mode::get_travel_mode_status,
            travel_mode::activate_travel_mode,
            travel_mode::restore_from_travel_mode,
            team_vault::list_team_vaults,
            team_vault::create_team_vault,
            team_vault::add_team_member,
            team_vault::add_team_secret,
            team_vault::decrypt_team_secret,
            team_vault::revoke_team_member_and_rotate,
            team_vault::sync_team_vault_to_cloud,
            team_vault::pull_team_vault_from_cloud,
            link_guard::inspect_url_and_redirects,
            cicd_sync::list_cicd_targets,
            cicd_sync::add_cicd_target,
            cicd_sync::remove_cicd_target,
            cicd_sync::sync_env_entry_to_cicd,
            cicd_sync::sync_api_key_to_cicd,
            duplicate_scanner::get_default_duplicate_folders,
            duplicate_scanner::scan_sensitive_duplicates,
            browser_scanner::scan_browser_history_threats,
            browser_scanner::list_threat_datasets,
            browser_scanner::update_threat_dataset,
            browser_scanner::toggle_threat_dataset,
            browser_scanner::delete_threat_dataset,
            browser_scanner::import_custom_threat_dataset,
            browser_scanner::add_custom_online_dataset,
            browser_scanner::save_browser_scan_report,
            browser_scanner::scan_browser_extensions,
            browser_scanner::get_browser_scan_schedule,
            browser_scanner::set_browser_scan_schedule,
            browser_scanner::run_scheduled_browser_scan_now,
            browser_scanner::clear_browser_scan_history,
            network_audit::run_network_security_audit,
            network_audit::set_arp_monitor,
            network_audit::reset_gateway_pin,
            fim::get_fim_status,
            fim::get_default_fim_folders,
            fim::set_fim_config,
            fim::rebuild_fim_baseline,
            fim::scan_fim_now,
            fim::clear_fim_alerts,
            startup_audit::scan_startup_persistence,
            startup_audit::rebuild_startup_baseline,
            startup_audit::get_startup_audit_status,
            startup_audit::set_startup_audit_config,
            startup_audit::clear_startup_alerts,
            process_guard::scan_process_guard,
            process_guard::get_process_guard_status,
            process_guard::set_process_guard_config,
            process_guard::clear_process_guard_alerts,
            sinkhole::get_sinkhole_status,
            sinkhole::update_sinkhole_config,
            sinkhole::apply_sinkhole,
            sinkhole::rollback_sinkhole,
            quarantine::list_quarantine,
            quarantine::quarantine_file,
            quarantine::restore_quarantined_file,
            quarantine::delete_quarantined_file,
            yes_spec::parse_yes_recipe,
            yes_spec::read_yes_recipe_file,
            yes_spec::save_yes_recipe_file,
            yes_spec::validate_yes_recipe,
            yes_spec::run_yes_recipe,
            pre_exec::get_pre_exec_default_folders,
            pre_exec::scan_pre_exec,
            usb_guard::scan_usb_drives,
            usb_guard::get_usb_guard_status,
            usb_guard::set_usb_guard_config,
            usb_guard::clear_usb_alerts,
            secret_runner::start_secret_runner,
            secret_runner::stop_secret_runner,
            cert_guard::inspect_cert_endpoint,
            cert_guard::inspect_cert_file,
            cert_guard::get_cert_monitor_status,
            cert_guard::add_monitored_cert,
            cert_guard::remove_monitored_cert,
            cert_guard::check_monitored_certs,
            vpn_guard::audit_vpn_guard,
            vpn_guard::get_vpn_guard_status,
            vpn_guard::set_vpn_guard_config,
            vpn_guard::toggle_vpn_killswitch_rule,
            vpn_guard::clear_vpn_alerts,
            burn_share::create_burn_text,
            burn_share::create_burn_file,
            burn_share::create_cloud_drop,
            release_checksums::generate_release_checksums,
            release_checksums::verify_release_checksums,
            bip39_validator::validate_bip39_phrase,
            bip39_validator::generate_bip39_phrase,
            jwt_studio::inspect_jwt,
            jwt_studio::sign_jwt,
            trash::restore_trash_item,
            trash::delete_trash_item,
            trash::clear_trash,
            access_log::clear_access_log,
            access_log::resolve_access_alerts,
            commands::get_password_history,
            commands::restore_password_version,
            commands::clear_password_history,
            guest::get_read_only,
            guest::set_read_only,
            at_rest::set_screen_locked,
            at_rest::set_memory_lock_minutes_cmd,
            at_rest::enable_at_rest,
            at_rest::disable_at_rest,
            updater::check_for_update,
            updater::install_update,
            vault_items::list_vault_item_metadata,
            vault_items::save_vault_item,
            vault_items::decrypt_vault_item,
            vault_items::delete_vault_item,
            vault_items::clear_vault_items,
            panic_hotkey::get_panic_hotkey,
            panic_hotkey::set_panic_hotkey,
            mini_vault::get_mini_vault_hotkey,
            mini_vault::set_mini_vault_hotkey,
            mini_vault::toggle_mini_vault,
            mini_vault::hide_mini_vault,
            mini_vault::get_mini_vault_lock_state,
            commands::get_context_lock,
            commands::set_context_lock,
            archive_guard::inspect_archive,
            passphrase_policy::master_passphrase_rules,
            port_monitor::scan_ports,
            port_monitor::save_port_baseline,
            port_monitor::scan_connections,
            port_monitor::check_signatures,
            port_monitor::end_port_process,
            port_monitor::list_firewall_blocks,
            port_monitor::block_process_firewall,
            port_monitor::unblock_process_firewall,
            port_monitor::export_port_report,
            port_monitor::get_port_monitor_status,
            port_monitor::set_port_monitor_config,
            port_monitor::dismiss_port_alert,
            port_monitor::clear_port_alerts,
            vulnscan::vuln_scan_project,
            vulnscan::vuln_scan_remote_repo,
            vulnscan::vuln_db_status,
            vulnscan::vuln_coverage,
            vulnscan::download_vuln_db,
            vulnscan::remove_vuln_db,
            vulnscan::export_vuln_report,
            vulnscan::vuln_advisory_detail,
            vulnscan::vuln_image_tools,
            vulnscan::vuln_find_images,
            vulnscan::download_and_scan_images,
            vulnscan::watch::vuln_watch_list,
            vulnscan::watch::save_vuln_watch,
            vulnscan::watch::delete_vuln_watch,
            vulnscan::watch::vuln_check_watched,
            archive_guard::inspect_file,
            proximity::get_proximity_lock,
            proximity::set_proximity_lock,
            proximity::list_bluetooth_devices,
            commands::enable_biometric_unlock,
            commands::disable_biometric_unlock,
            commands::unlock_with_biometric,
            commands::save_cloud_provider_settings,
            commands::connect_cloud_provider,
            commands::disconnect_cloud_provider,
            commands::list_cloud_files,
            commands::sync_backup_to_cloud,
            commands::restore_backup_from_cloud,
            commands::upload_file_to_cloud,
            commands::download_file_from_cloud,
            commands::delete_cloud_file,
            commands::get_auto_sync_status,
            commands::configure_auto_sync,
            commands::clear_auto_sync_session,
            password_health::analyze_password_health,
            breach_radar::get_breach_radar_status,
            breach_radar::import_breach_list,
            breach_radar::clear_breach_radar_db,
            breach_radar::scan_breach_radar,
            breach_radar::check_breach_single,
            recovery::generate_recovery_key,
            recovery::recover_master_lock,
            recovery::revoke_recovery_key,
            vault_diff::compare_vault_versions,
            vault_diff::preview_sync_conflicts,
            vault_diff::apply_sync_resolution,
            rotation::get_rotation_status,
            rotation::set_rotation_policy,
            rotation::snooze_rotation,
            transfer::export_passwords,
            transfer::export_otp_uris,
            transfer::export_otp_migration,
            jobs::enqueue_job,
            jobs::list_jobs,
            jobs::cancel_job,
            jobs::cancel_all_jobs,
            jobs::clear_finished_jobs,
            shell_history::scan_shell_histories,
            shell_history::redact_shell_history_lines,
            rfc3161::timestamp_yecsig_file,
            rfc3161::verify_rfc3161_token,
            lock::set_duress_config,
            download_shield::get_download_shield_status,
            download_shield::set_download_shield_config,
            download_shield::scan_downloads_now,
            download_shield::verify_download_checksum,
            download_shield::clear_download_shield_events,
            lan_scanner::get_lan_scanner_status,
            lan_scanner::scan_lan_devices,
            lan_scanner::set_lan_monitor,
            lan_scanner::trust_lan_device,
            lan_scanner::trust_all_lan_devices,
            lan_scanner::scan_lan_device_ports,
            lan_scanner::clear_lan_alerts,
            compliance::export_executive_compliance_report,
            compliance::get_admin_policy_lock,
            compliance::lock_admin_policy,
            compliance::unlock_admin_policy,
            compliance::export_signed_policy_bundle,
            compliance::import_signed_policy_bundle,
            dns_guard::inspect_domain_dns,
            dns_guard::get_dns_guard_status,
            dns_guard::add_monitored_domain,
            dns_guard::remove_monitored_domain,
            dns_guard::accept_dns_baseline,
            dns_guard::check_monitored_domains,
            dns_guard::set_dns_monitor_enabled,
            dns_guard::clear_dns_alerts,
            ssh_audit::audit_ssh_directory,
            ssh_audit::harden_ssh_key_permissions,
            brand_bundle::get_installed_theme,
            brand_bundle::sync_corporate_theme,
        ]))
        .run(tauri::generate_context!())
        .expect("error while running YeCrypt Tauri application");
}
