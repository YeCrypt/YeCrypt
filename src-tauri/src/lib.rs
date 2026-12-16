pub mod commands;
pub mod crypto;
pub mod error;
pub mod vault;

use tauri::Manager;
use vault::KeyVault;

#[cfg_attr(mobile, tauri::mobile_entry_point)]
pub fn run() {
    tauri::Builder::default()
        .plugin(tauri_plugin_dialog::init())
        .setup(|app| {
            let app_data_dir = app
                .path()
                .app_data_dir()
                .map_err(|e| std::io::Error::new(std::io::ErrorKind::Other, e.to_string()))?;
            let vault = KeyVault::load(app_data_dir)
                .map_err(|e| std::io::Error::new(std::io::ErrorKind::Other, e.to_string()))?;
            app.manage(vault);
            Ok(())
        })
        .invoke_handler(tauri::generate_handler![
            commands::get_path_info,
            commands::encrypt_target,
            commands::decrypt_target,
            commands::inspect_target,
            commands::hash_file,
            commands::export_checksums,
            commands::shred_target,
            commands::generate_secret,
            commands::list_keys,
            commands::generate_key,
            commands::delete_key,
            commands::export_key,
            commands::import_key,
        ])
        .run(tauri::generate_context!())
        .expect("error while running YeCrypt Tauri application");
}
