use std::collections::HashMap;
use std::io::{BufRead, BufReader, Read, Write};
use std::net::{TcpListener, TcpStream};
use std::path::Path;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use serde::{Deserialize, Serialize};

use crate::crypto::hidden_disk::{
    normalize_disk_path, unlock_hidden_disk, DiskEntryInfo, DiskVolumeKind, UnlockedDiskVolume,
};
use crate::crypto::types::CipherSuite;
use crate::error::{Result, YeCryptError};

fn now_unix() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct MountedDiskInfo {
    pub mount_id: String,
    pub container_path: String,
    pub kind: DiskVolumeKind,
    pub cipher: CipherSuite,
    pub label: Option<String>,
    pub protect_hidden: bool,
    pub drive_letter: Option<String>,
    pub webdav_url: String,
    pub explorer_mounted: bool,
    pub mount_note: Option<String>,
    pub used_bytes: u64,
    pub writable_bytes: u64,
    pub auto_dismount_minutes: Option<u64>,
    pub expires_at_unix: Option<u64>,
}

struct MountedEntry {
    mount_id: String,
    container_path: String,
    kind: DiskVolumeKind,
    cipher: CipherSuite,
    label: Option<String>,
    protect_hidden: bool,
    drive_letter: Option<String>,
    port: u16,
    explorer_mounted: bool,
    mount_note: Option<String>,
    share_name: String,
    auto_dismount_minutes: Option<u64>,
    last_activity_unix: Arc<AtomicU64>,
    volume: Arc<Mutex<UnlockedDiskVolume>>,
    stop_flag: Arc<AtomicBool>,
}

#[derive(Clone, Default)]
pub struct MountedDiskManager {
    mounts: Arc<Mutex<HashMap<String, MountedEntry>>>,
}

impl MountedDiskManager {
    pub fn new() -> Self {
        #[cfg(target_os = "windows")]
        thread::spawn(|| {
            cleanup_stale_explorer_state(&[]);
        });
        let mgr = Self::default();
        let mounts_ref = Arc::clone(&mgr.mounts);
        thread::spawn(move || loop {
            thread::sleep(Duration::from_secs(5));
            let now = now_unix();
            let expired: Vec<MountedEntry> = {
                let Ok(mut guard) = mounts_ref.lock() else {
                    continue;
                };
                let expired_ids: Vec<String> = guard
                    .iter()
                    .filter_map(|(id, e)| {
                        let mins = e.auto_dismount_minutes?;
                        let last = e.last_activity_unix.load(Ordering::Relaxed);
                        if now.saturating_sub(last) >= mins.saturating_mul(60) {
                            Some(id.clone())
                        } else {
                            None
                        }
                    })
                    .collect();
                expired_ids
                    .into_iter()
                    .filter_map(|id| guard.remove(&id))
                    .collect()
            };
            for entry in expired {
                teardown_entry(entry);
            }
        });
        mgr
    }

    pub fn mount(
        &self,
        container_path: &str,
        passphrase: &str,
        protect_hidden_passphrase: Option<&str>,
        drive_letter: Option<String>,
        auto_dismount_minutes: Option<u64>,
    ) -> Result<MountedDiskInfo> {
        let vol = unlock_hidden_disk(
            Path::new(container_path),
            passphrase,
            protect_hidden_passphrase,
        )?;
        self.mount_volume(container_path, vol, drive_letter, auto_dismount_minutes)
    }

    pub fn mount_yec(
        &self,
        container_path: &str,
        cipher: CipherSuite,
        label: Option<String>,
        files: Vec<(String, Vec<u8>)>,
        capacity_mib: Option<u64>,
        drive_letter: Option<String>,
        auto_dismount_minutes: Option<u64>,
    ) -> Result<MountedDiskInfo> {
        let vol = UnlockedDiskVolume::from_memory_files(
            Path::new(container_path).to_path_buf(),
            cipher,
            label,
            files,
            capacity_mib,
        );
        self.mount_volume(container_path, vol, drive_letter, auto_dismount_minutes)
    }

    fn mount_volume(
        &self,
        container_path: &str,
        vol: UnlockedDiskVolume,
        drive_letter: Option<String>,
        auto_dismount_minutes: Option<u64>,
    ) -> Result<MountedDiskInfo> {
        let kind = vol.kind;
        let cipher = vol.cipher;
        let label = vol.label.clone();
        let protect_hidden = vol.protect_hidden;

        let listener = TcpListener::bind("127.0.0.1:0")
            .map_err(|e| YeCryptError::Io(e))?;
        listener.set_nonblocking(true)?;
        let port = listener.local_addr()?.port();

        let volume = Arc::new(Mutex::new(vol));
        let stop_flag = Arc::new(AtomicBool::new(false));
        let last_activity_unix = Arc::new(AtomicU64::new(now_unix()));
        let mount_id = format!(
            "disk_{}_{}",
            chrono::Utc::now().timestamp_millis(),
            port
        );

        let share_name = sanitize_share_name(label.as_deref(), kind);
        let srv_vol = Arc::clone(&volume);
        let srv_stop = Arc::clone(&stop_flag);
        let srv_act = Arc::clone(&last_activity_unix);
        let srv_share = share_name.clone();
        thread::spawn(move || {
            run_webdav_loop(listener, srv_vol, srv_stop, srv_act, srv_share);
        });

        let normalized_drive = drive_letter
            .map(|d| d.trim().to_uppercase())
            .filter(|d| !d.is_empty())
            .map(|d| if d.ends_with(':') { d } else { format!("{d}:") });

        let display_label = match &label {
            Some(l) if !l.trim().is_empty() => format!("YeCrypt · {}", l.trim()),
            _ => match kind {
                DiskVolumeKind::Outer => "YeCrypt Drive".to_string(),
                DiskVolumeKind::Hidden => "YeCrypt Hidden".to_string(),
            },
        };
        let webdav_url = format!("http://127.0.0.1:{port}/{share_name}/");
        let (explorer_mounted, mount_note) = match &normalized_drive {
            Some(drv) => try_map_windows_drive(&mount_id, drv, &webdav_url, port, &share_name, &display_label),
            None => (false, None),
        };

        let auto_mins = auto_dismount_minutes.filter(|m| *m > 0);

        let entry = MountedEntry {
            mount_id: mount_id.clone(),
            container_path: container_path.to_string(),
            kind,
            cipher,
            label,
            protect_hidden,
            drive_letter: normalized_drive,
            port,
            explorer_mounted,
            mount_note,
            share_name,
            auto_dismount_minutes: auto_mins,
            last_activity_unix,
            volume,
            stop_flag,
        };

        let info = entry_to_info(&entry)?;
        let mut guard = self
            .mounts
            .lock()
            .map_err(|_| YeCryptError::PqcError("Mounted disk manager poisoned".into()))?;
        guard.insert(mount_id, entry);
        Ok(info)
    }

    pub fn list(&self) -> Result<Vec<MountedDiskInfo>> {
        let guard = self
            .mounts
            .lock()
            .map_err(|_| YeCryptError::PqcError("Mounted disk manager poisoned".into()))?;
        let mut out = Vec::new();
        for entry in guard.values() {
            out.push(entry_to_info(entry)?);
        }
        out.sort_by(|a, b| a.mount_id.cmp(&b.mount_id));
        Ok(out)
    }

    pub fn dismount(&self, mount_id: &str) -> Result<()> {
        let (entry, active_mounts) = {
            let mut guard = self
                .mounts
                .lock()
                .map_err(|_| YeCryptError::PqcError("Mounted disk manager poisoned".into()))?;
            let removed = guard.remove(mount_id);
            let active: Vec<(String, Option<String>, u16)> = guard
                .values()
                .map(|e| (e.mount_id.clone(), e.drive_letter.clone(), e.port))
                .collect();
            (removed, active)
        };
        if let Some(e) = entry {
            teardown_entry(e);
        }
        #[cfg(target_os = "windows")]
        cleanup_stale_explorer_state(&active_mounts);
        Ok(())
    }

    pub fn dismount_all(&self) -> Result<usize> {
        let entries: Vec<MountedEntry> = {
            let mut guard = self
                .mounts
                .lock()
                .map_err(|_| YeCryptError::PqcError("Mounted disk manager poisoned".into()))?;
            guard.drain().map(|(_, v)| v).collect()
        };
        let count = entries.len();
        for e in entries {
            teardown_entry(e);
        }
        #[cfg(target_os = "windows")]
        cleanup_stale_explorer_state(&[]);
        Ok(count)
    }

    fn get_volume(&self, mount_id: &str) -> Result<Arc<Mutex<UnlockedDiskVolume>>> {
        let guard = self
            .mounts
            .lock()
            .map_err(|_| YeCryptError::PqcError("Mounted disk manager poisoned".into()))?;
        let entry = guard
            .get(mount_id)
            .ok_or_else(|| YeCryptError::InvalidPath("Mounted disk not found".into()))?;
        entry
            .last_activity_unix
            .store(now_unix(), Ordering::Relaxed);
        Ok(Arc::clone(&entry.volume))
    }

    pub fn list_entries(&self, mount_id: &str, dir_path: &str) -> Result<Vec<DiskEntryInfo>> {
        let vol = self.get_volume(mount_id)?;
        let guard = vol
            .lock()
            .map_err(|_| YeCryptError::PqcError("Disk volume lock poisoned".into()))?;
        guard.list_entries(dir_path)
    }

    pub fn create_dir(&self, mount_id: &str, dir_path: &str) -> Result<()> {
        let vol = self.get_volume(mount_id)?;
        let mut guard = vol
            .lock()
            .map_err(|_| YeCryptError::PqcError("Disk volume lock poisoned".into()))?;
        guard.create_dir(dir_path)
    }

    pub fn import_file(&self, mount_id: &str, host_path: &str, disk_dir: &str) -> Result<DiskEntryInfo> {
        let src = Path::new(host_path);
        if !src.is_file() {
            return Err(YeCryptError::InvalidPath(format!("File not found: {host_path}")));
        }
        let name = src
            .file_name()
            .and_then(|n| n.to_str())
            .ok_or_else(|| YeCryptError::InvalidPath("Invalid filename".into()))?;
        let data = std::fs::read(src)?;
        let base = normalize_disk_path(disk_dir);
        let target = if base == "/" {
            format!("/{name}")
        } else {
            format!("{base}/{name}")
        };

        let vol = self.get_volume(mount_id)?;
        let mut guard = vol
            .lock()
            .map_err(|_| YeCryptError::PqcError("Disk volume lock poisoned".into()))?;
        guard.write_file(&target, data)?;
        guard
            .get_entry(&target)
            .ok_or_else(|| YeCryptError::InvalidPath("Written file missing".into()))
    }

    pub fn extract_file(&self, mount_id: &str, disk_path: &str, host_dest: &str) -> Result<()> {
        let vol = self.get_volume(mount_id)?;
        let data = {
            let guard = vol
                .lock()
                .map_err(|_| YeCryptError::PqcError("Disk volume lock poisoned".into()))?;
            guard.read_file(disk_path)?
        };
        std::fs::write(host_dest, &data)?;
        Ok(())
    }

    pub fn delete_entry(&self, mount_id: &str, disk_path: &str) -> Result<()> {
        let vol = self.get_volume(mount_id)?;
        let mut guard = vol
            .lock()
            .map_err(|_| YeCryptError::PqcError("Disk volume lock poisoned".into()))?;
        guard.delete_entry(disk_path)
    }

    pub fn rename_entry(&self, mount_id: &str, from_path: &str, to_path: &str) -> Result<()> {
        let vol = self.get_volume(mount_id)?;
        let mut guard = vol
            .lock()
            .map_err(|_| YeCryptError::PqcError("Disk volume lock poisoned".into()))?;
        guard.rename_entry(from_path, to_path)
    }

    pub fn import_folder(&self, mount_id: &str, host_dir: &str, disk_dir: &str) -> Result<usize> {
        let vol = self.get_volume(mount_id)?;
        let mut guard = vol
            .lock()
            .map_err(|_| YeCryptError::PqcError("Disk volume lock poisoned".into()))?;
        guard.import_folder(Path::new(host_dir), disk_dir)
    }
}

fn entry_to_info(entry: &MountedEntry) -> Result<MountedDiskInfo> {
    let guard = entry
        .volume
        .lock()
        .map_err(|_| YeCryptError::PqcError("Disk volume lock poisoned".into()))?;
    let last = entry.last_activity_unix.load(Ordering::Relaxed);
    let expires_at_unix = entry
        .auto_dismount_minutes
        .map(|m| last.saturating_add(m.saturating_mul(60)));
    Ok(MountedDiskInfo {
        mount_id: entry.mount_id.clone(),
        container_path: entry.container_path.clone(),
        kind: entry.kind,
        cipher: entry.cipher,
        label: entry.label.clone(),
        protect_hidden: entry.protect_hidden,
        drive_letter: entry.drive_letter.clone(),
        webdav_url: format!("http://127.0.0.1:{}/{}/", entry.port, entry.share_name),
        explorer_mounted: entry.explorer_mounted,
        mount_note: entry.mount_note.clone(),
        used_bytes: guard.used_bytes(),
        writable_bytes: guard.writable_limit,
        auto_dismount_minutes: entry.auto_dismount_minutes,
        expires_at_unix,
    })
}

fn teardown_entry(entry: MountedEntry) {
    #[cfg(target_os = "windows")]
    {
        if let Some(drv) = &entry.drive_letter {
            force_disconnect_drive_letter(drv);
            let url = format!("http://127.0.0.1:{}/{}/", entry.port, entry.share_name);
            let _ = silent_cmd("net")
                .args(["use", &url, "/delete", "/y"])
                .output();
            for mp_key in [
                format!(
                    r"HKCU\Software\Microsoft\Windows\CurrentVersion\Explorer\MountPoints2\##127.0.0.1@{}#{}",
                    entry.port, entry.share_name
                ),
                format!(
                    r"HKCU\Software\Microsoft\Windows\CurrentVersion\Explorer\MountPoints2\##127.0.0.1@{}#DavWWWRoot#{}",
                    entry.port, entry.share_name
                ),
            ] {
                let _ = silent_cmd("reg")
                    .args(["delete", &mp_key, "/f"])
                    .output();
            }
            let letter = drv.trim_end_matches(':');
            let drv_key = format!(
                r"HKCU\Software\Classes\Applications\Explorer.exe\Drives\{letter}"
            );
            let _ = silent_cmd("reg")
                .args(["delete", &drv_key, "/f"])
                .output();
        }
        unregister_explorer_namespace(&entry.mount_id);
    }
    entry.stop_flag.store(true, Ordering::SeqCst);
    let _ = TcpStream::connect(format!("127.0.0.1:{}", entry.port));
}

#[cfg(target_os = "windows")]
fn silent_cmd(program: &str) -> std::process::Command {
    use std::os::windows::process::CommandExt;
    const CREATE_NO_WINDOW: u32 = 0x0800_0000;
    let mut cmd = std::process::Command::new(program);
    cmd.creation_flags(CREATE_NO_WINDOW);
    cmd
}

#[cfg(target_os = "windows")]
fn force_disconnect_drive_letter(drive: &str) {
    use std::ffi::OsStr;
    use std::os::windows::ffi::OsStrExt;

    #[link(name = "mpr")]
    extern "system" {
        fn WNetCancelConnection2W(lp_name: *const u16, dw_flags: u32, f_force: i32) -> u32;
    }
    #[link(name = "shell32")]
    extern "system" {
        fn SHChangeNotify(
            w_event_id: i32,
            u_flags: u32,
            dw_item1: *const core::ffi::c_void,
            dw_item2: *const core::ffi::c_void,
        );
    }

    const CONNECT_UPDATE_PROFILE: u32 = 0x0000_0001;
    const SHCNE_DRIVEREMOVED: i32 = 0x0000_0100;
    const SHCNF_PATHW: u32 = 0x0005;
    const SHCNF_FLUSH: u32 = 0x1000;

    let norm = drive.trim().trim_end_matches('\\').to_uppercase();
    let drv = if norm.ends_with(':') {
        norm
    } else {
        format!("{norm}:")
    };
    let wide_drv: Vec<u16> = OsStr::new(&drv).encode_wide().chain(Some(0)).collect();
    unsafe {
        let _ = WNetCancelConnection2W(wide_drv.as_ptr(), CONNECT_UPDATE_PROFILE, 1);
    }
    let _ = silent_cmd("net")
        .args(["use", &drv, "/delete", "/y"])
        .output();

    let root = format!("{drv}\\");
    let wide_root: Vec<u16> = OsStr::new(&root).encode_wide().chain(Some(0)).collect();
    unsafe {
        SHChangeNotify(
            SHCNE_DRIVEREMOVED,
            SHCNF_PATHW | SHCNF_FLUSH,
            wide_root.as_ptr() as *const core::ffi::c_void,
            std::ptr::null(),
        );
    }
}

#[cfg(target_os = "windows")]
fn notify_explorer_namespace_changed() {
    #[link(name = "shell32")]
    extern "system" {
        fn SHGetSpecialFolderLocation(
            hwnd: isize,
            csidl: i32,
            ppidl: *mut *mut core::ffi::c_void,
        ) -> i32;
        fn SHChangeNotify(
            w_event_id: i32,
            u_flags: u32,
            dw_item1: *const core::ffi::c_void,
            dw_item2: *const core::ffi::c_void,
        );
    }
    #[link(name = "ole32")]
    extern "system" {
        fn CoTaskMemFree(pv: *mut core::ffi::c_void);
    }

    const CSIDL_DESKTOP: i32 = 0x0000;
    const CSIDL_DRIVES: i32 = 0x0011;
    const SHCNE_UPDATEDIR: i32 = 0x0000_1000;
    const SHCNE_ASSOCCHANGED: i32 = 0x0800_0000;
    const SHCNF_IDLIST: u32 = 0x0000;
    const SHCNF_FLUSH: u32 = 0x1000;

    unsafe {
        for csidl in [CSIDL_DESKTOP, CSIDL_DRIVES] {
            let mut pidl: *mut core::ffi::c_void = std::ptr::null_mut();
            if SHGetSpecialFolderLocation(0, csidl, &mut pidl) == 0 && !pidl.is_null() {
                SHChangeNotify(
                    SHCNE_UPDATEDIR,
                    SHCNF_IDLIST | SHCNF_FLUSH,
                    pidl,
                    std::ptr::null(),
                );
                CoTaskMemFree(pidl);
            }
        }
        SHChangeNotify(
            SHCNE_ASSOCCHANGED,
            SHCNF_IDLIST | SHCNF_FLUSH,
            std::ptr::null(),
            std::ptr::null(),
        );
    }
}

#[cfg(target_os = "windows")]
const YECRYPT_CLSID_PREFIX: &str = "{8E4C1B20-4A3D-4F5E-9A10-";

#[cfg(target_os = "windows")]
fn mount_clsid(mount_id: &str) -> String {
    let mut h: u64 = 0xcbf29ce484222325;
    for b in mount_id.as_bytes() {
        h ^= *b as u64;
        h = h.wrapping_mul(0x100000001b3);
    }
    let tail = h & 0xffff_ffff_ffff;
    format!("{YECRYPT_CLSID_PREFIX}{tail:012X}}}")
}

#[cfg(target_os = "windows")]
fn reg_set(key: &str, name: Option<&str>, kind: &str, val: &str) {
    let mut args = vec!["add", key];
    if let Some(n) = name {
        args.push("/v");
        args.push(n);
    } else {
        args.push("/ve");
    }
    args.push("/t");
    args.push(kind);
    args.push("/d");
    args.push(val);
    args.push("/f");
    let _ = silent_cmd("reg").args(&args).output();
}

#[cfg(target_os = "windows")]
fn delete_explorer_clsid(clsid: &str) {
    let clsid_key = format!(r"HKCU\Software\Classes\CLSID\{clsid}");
    let ns_key = format!(
        r"HKCU\Software\Microsoft\Windows\CurrentVersion\Explorer\Desktop\NameSpace\{clsid}"
    );
    let _ = silent_cmd("reg").args(["delete", &ns_key, "/f"]).output();
    let _ = silent_cmd("reg").args(["delete", &clsid_key, "/f"]).output();
}

#[cfg(target_os = "windows")]
fn cleanup_stale_explorer_state(active_mounts: &[(String, Option<String>, u16)]) {
    let active_clsids: std::collections::HashSet<String> = active_mounts
        .iter()
        .map(|(id, _, _)| mount_clsid(id).to_ascii_uppercase())
        .collect();
    let active_drives: std::collections::HashSet<String> = active_mounts
        .iter()
        .filter_map(|(_, d, _)| d.as_ref().map(|s| s.trim().trim_end_matches(':').to_ascii_uppercase()))
        .collect();
    let active_ports: std::collections::HashSet<u16> = active_mounts
        .iter()
        .map(|(_, _, p)| *p)
        .collect();
    let mut removed_any = false;

    if let Ok(out) = silent_cmd("reg")
        .args([
            "query",
            r"HKCU\Software\Microsoft\Windows\CurrentVersion\Explorer\Desktop\NameSpace",
        ])
        .output()
    {
        let stdout = String::from_utf8_lossy(&out.stdout);
        for line in stdout.lines() {
            let trimmed = line.trim();
            if let Some(clsid) = trimmed.rsplit('\\').next() {
                let upper = clsid.to_ascii_uppercase();
                if upper.starts_with(YECRYPT_CLSID_PREFIX) && !active_clsids.contains(&upper) {
                    delete_explorer_clsid(clsid);
                    removed_any = true;
                }
            }
        }
    }

    if let Ok(out) = silent_cmd("reg")
        .args(["query", r"HKCU\Software\Classes\CLSID"])
        .output()
    {
        let stdout = String::from_utf8_lossy(&out.stdout);
        for line in stdout.lines() {
            let trimmed = line.trim();
            if let Some(clsid) = trimmed.rsplit('\\').next() {
                let upper = clsid.to_ascii_uppercase();
                if upper.starts_with(YECRYPT_CLSID_PREFIX) && !active_clsids.contains(&upper) {
                    delete_explorer_clsid(clsid);
                    removed_any = true;
                }
            }
        }
    }

    // Clean stale Explorer drive labels/icons and force-disconnect orphaned YeCrypt network drives.
    if let Ok(out) = silent_cmd("reg")
        .args([
            "query",
            r"HKCU\Software\Classes\Applications\Explorer.exe\Drives",
        ])
        .output()
    {
        let stdout = String::from_utf8_lossy(&out.stdout);
        for line in stdout.lines() {
            let trimmed = line.trim();
            if let Some(letter) = trimmed.rsplit('\\').next() {
                if letter.len() == 1 && letter.chars().all(|c| c.is_ascii_alphabetic()) {
                    let upper_letter = letter.to_ascii_uppercase();
                    if !active_drives.contains(&upper_letter) {
                        let label_key = format!(
                            r"HKCU\Software\Classes\Applications\Explorer.exe\Drives\{letter}\DefaultLabel"
                        );
                        if let Ok(lout) = silent_cmd("reg").args(["query", &label_key, "/ve"]).output() {
                            let ltxt = String::from_utf8_lossy(&lout.stdout);
                            if ltxt.contains("YeCrypt") {
                                let drv = format!("{upper_letter}:");
                                force_disconnect_drive_letter(&drv);
                                let drv_key = format!(
                                    r"HKCU\Software\Classes\Applications\Explorer.exe\Drives\{letter}"
                                );
                                let _ = silent_cmd("reg").args(["delete", &drv_key, "/f"]).output();
                                removed_any = true;
                            }
                        }
                    }
                }
            }
        }
    }

    // Clean any orphaned `net use` WebDAV mappings pointing to 127.0.0.1@<port>.
    if let Ok(out) = silent_cmd("net").args(["use"]).output() {
        let stdout = String::from_utf8_lossy(&out.stdout);
        for line in stdout.lines() {
            if let Some(idx) = line.find(r"\\127.0.0.1@") {
                let after = &line[idx + r"\\127.0.0.1@".len()..];
                let port_str: String = after.chars().take_while(|c| c.is_ascii_digit()).collect();
                let port_num = port_str.parse::<u16>().ok();
                let is_active = port_num.is_some_and(|p| active_ports.contains(&p));
                if !is_active {
                    for tok in line.split_whitespace() {
                        if tok.len() == 2 && tok.ends_with(':') && tok.chars().next().is_some_and(|c| c.is_ascii_alphabetic()) {
                            force_disconnect_drive_letter(tok);
                            removed_any = true;
                        } else if tok.starts_with(r"\\127.0.0.1@") {
                            let _ = silent_cmd("net").args(["use", tok, "/delete", "/y"]).output();
                            removed_any = true;
                        }
                    }
                }
            }
        }
    }

    // Clean stale MountPoints2 keys for 127.0.0.1@<port>.
    if let Ok(out) = silent_cmd("reg")
        .args([
            "query",
            r"HKCU\Software\Microsoft\Windows\CurrentVersion\Explorer\MountPoints2",
        ])
        .output()
    {
        let stdout = String::from_utf8_lossy(&out.stdout);
        for line in stdout.lines() {
            let trimmed = line.trim();
            if let Some(name) = trimmed.rsplit('\\').next() {
                if let Some(rest) = name.strip_prefix("##127.0.0.1@") {
                    let port_str: String = rest.chars().take_while(|c| c.is_ascii_digit()).collect();
                    let is_active = port_str.parse::<u16>().ok().is_some_and(|p| active_ports.contains(&p));
                    if !is_active {
                        let _ = silent_cmd("reg").args(["delete", trimmed, "/f"]).output();
                        removed_any = true;
                    }
                }
            }
        }
    }

    if removed_any {
        notify_explorer_namespace_changed();
    }
}

#[cfg(target_os = "windows")]
fn register_explorer_namespace(mount_id: &str, target_path: &str, display_label: &str) {
    let exe = match std::env::current_exe() {
        Ok(p) => p.display().to_string(),
        Err(_) => return,
    };
    let clsid = mount_clsid(mount_id);
    let clsid_key = format!(r"HKCU\Software\Classes\CLSID\{clsid}");
    reg_set(&clsid_key, None, "REG_SZ", display_label);
    reg_set(&clsid_key, Some("System.IsPinnedToNameSpaceTree"), "REG_DWORD", "1");
    reg_set(&clsid_key, Some("SortOrderIndex"), "REG_DWORD", "66");
    reg_set(&format!(r"{clsid_key}\DefaultIcon"), None, "REG_SZ", &format!("\"{exe}\",0"));
    reg_set(
        &format!(r"{clsid_key}\InProcServer32"),
        None,
        "REG_SZ",
        r"%SystemRoot%\system32\shell32.dll",
    );
    reg_set(
        &format!(r"{clsid_key}\InProcServer32"),
        Some("ThreadingModel"),
        "REG_SZ",
        "Both",
    );
    reg_set(
        &format!(r"{clsid_key}\Instance"),
        Some("CLSID"),
        "REG_SZ",
        "{0E5AAE11-A475-4c5b-AB00-C66DE400274E}",
    );
    reg_set(
        &format!(r"{clsid_key}\Instance\InitPropertyBag"),
        Some("Attributes"),
        "REG_DWORD",
        "17",
    );
    reg_set(
        &format!(r"{clsid_key}\Instance\InitPropertyBag"),
        Some("TargetFolderPath"),
        "REG_SZ",
        target_path,
    );
    reg_set(
        &format!(r"{clsid_key}\ShellFolder"),
        Some("FolderValueFlags"),
        "REG_DWORD",
        "40",
    );
    reg_set(
        &format!(r"{clsid_key}\ShellFolder"),
        Some("Attributes"),
        "REG_DWORD",
        "4034920525",
    );

    let ns_key = format!(
        r"HKCU\Software\Microsoft\Windows\CurrentVersion\Explorer\Desktop\NameSpace\{clsid}"
    );
    reg_set(&ns_key, None, "REG_SZ", display_label);
    let _ = silent_cmd("ie4uinit.exe").arg("-show").output();
    notify_explorer_namespace_changed();
}

#[cfg(target_os = "windows")]
fn unregister_explorer_namespace(mount_id: &str) {
    let clsid = mount_clsid(mount_id);
    delete_explorer_clsid(&clsid);
    let _ = silent_cmd("ie4uinit.exe").arg("-show").output();
    let _ = silent_cmd("rundll32.exe")
        .args(["user32.dll,UpdatePerUserSystemParameters"])
        .output();
    notify_explorer_namespace_changed();
}

fn sanitize_share_name(label: Option<&str>, kind: DiskVolumeKind) -> String {
    let raw = label.unwrap_or("").trim();
    let cleaned: String = raw
        .chars()
        .filter(|c| c.is_ascii_alphanumeric() || *c == '-' || *c == '_')
        .take(24)
        .collect();
    if cleaned.is_empty() {
        match kind {
            DiskVolumeKind::Outer => "YeCryptVault".to_string(),
            DiskVolumeKind::Hidden => "YeCryptHidden".to_string(),
        }
    } else {
        cleaned
    }
}

fn try_map_windows_drive(
    mount_id: &str,
    drive: &str,
    webdav_url: &str,
    port: u16,
    share_name: &str,
    display_label: &str,
) -> (bool, Option<String>) {
    #[cfg(target_os = "windows")]
    {
        let out = silent_cmd("net")
            .args(["use", drive, webdav_url, "/persistent:no"])
            .output();
        match out {
            Ok(res) if res.status.success() => {
                for mp_key in [
                    format!(
                        r"HKCU\Software\Microsoft\Windows\CurrentVersion\Explorer\MountPoints2\##127.0.0.1@{port}#{share_name}"
                    ),
                    format!(
                        r"HKCU\Software\Microsoft\Windows\CurrentVersion\Explorer\MountPoints2\##127.0.0.1@{port}#DavWWWRoot#{share_name}"
                    ),
                ] {
                    reg_set(&mp_key, Some("_LabelFromReg"), "REG_SZ", display_label);
                }
                if let Ok(exe) = std::env::current_exe() {
                    let letter = drive.trim_end_matches(':');
                    let drv_key = format!(
                        r"HKCU\Software\Classes\Applications\Explorer.exe\Drives\{letter}"
                    );
                    reg_set(
                        &format!(r"{drv_key}\DefaultIcon"),
                        None,
                        "REG_SZ",
                        &format!("\"{}\",0", exe.display()),
                    );
                    reg_set(
                        &format!(r"{drv_key}\DefaultLabel"),
                        None,
                        "REG_SZ",
                        display_label,
                    );
                }
                let target_path = format!("{drive}\\");
                register_explorer_namespace(mount_id, &target_path, display_label);
                (true, None)
            }
            Ok(res) => {
                let err = String::from_utf8_lossy(&res.stderr).trim().to_string();
                (
                    false,
                    Some(if err.is_empty() {
                        "Explorer drive mapping unavailable (WebClient service may be disabled). Use the In-App Disk Browser below.".into()
                    } else {
                        format!("In-App Disk Browser active (Explorer net use: {err})")
                    }),
                )
            }
            Err(e) => (
                false,
                Some(format!("In-App Disk Browser active (net use error: {e})")),
            ),
        }
    }
    #[cfg(not(target_os = "windows"))]
    {
        let _ = (drive, webdav_url, port, share_name, display_label);
        (false, Some("Drive letter mapping is Windows-only; use In-App Disk Browser.".into()))
    }
}

fn run_webdav_loop(
    listener: TcpListener,
    volume: Arc<Mutex<UnlockedDiskVolume>>,
    stop_flag: Arc<AtomicBool>,
    last_activity_unix: Arc<AtomicU64>,
    share_name: String,
) {
    while !stop_flag.load(Ordering::SeqCst) {
        match listener.accept() {
            Ok((stream, _)) => {
                if stop_flag.load(Ordering::SeqCst) {
                    break;
                }
                last_activity_unix.store(now_unix(), Ordering::Relaxed);
                let vol = Arc::clone(&volume);
                let share = share_name.clone();
                thread::spawn(move || {
                    let _ = handle_webdav_conn(stream, vol, &share);
                });
            }
            Err(ref e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                thread::sleep(Duration::from_millis(60));
            }
            Err(_) => break,
        }
    }
}

fn url_decode(s: &str) -> String {
    let mut out = Vec::with_capacity(s.len());
    let bytes = s.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%' && i + 2 < bytes.len() {
            if let Ok(hex_str) = std::str::from_utf8(&bytes[i + 1..i + 3]) {
                if let Ok(val) = u8::from_str_radix(hex_str, 16) {
                    out.push(val);
                    i += 3;
                    continue;
                }
            }
        }
        out.push(bytes[i]);
        i += 1;
    }
    String::from_utf8_lossy(&out).to_string()
}

fn strip_share_prefix(decoded_path: &str, share_name: &str) -> String {
    let norm = normalize_disk_path(decoded_path);
    let prefix = format!("/{share_name}");
    if norm == prefix {
        "/".to_string()
    } else if let Some(rest) = norm.strip_prefix(&format!("{prefix}/")) {
        normalize_disk_path(rest)
    } else {
        norm
    }
}

fn handle_webdav_conn(
    mut stream: TcpStream,
    volume: Arc<Mutex<UnlockedDiskVolume>>,
    share_name: &str,
) -> std::io::Result<()> {
    stream.set_nonblocking(false)?;
    let mut reader = BufReader::new(stream.try_clone()?);
    let mut req_line = String::new();
    if reader.read_line(&mut req_line)? == 0 {
        return Ok(());
    }
    let parts: Vec<&str> = req_line.trim_end().split_whitespace().collect();
    if parts.len() < 2 {
        return Ok(());
    }
    let method = parts[0].to_uppercase();
    let raw_target = parts[1].split('?').next().unwrap_or("/");
    let disk_path = strip_share_prefix(&url_decode(raw_target), share_name);

    let mut headers: HashMap<String, String> = HashMap::new();
    loop {
        let mut line = String::new();
        if reader.read_line(&mut line)? == 0 {
            break;
        }
        let trimmed = line.trim_end_matches(&['\r', '\n'][..]);
        if trimmed.is_empty() {
            break;
        }
        if let Some((k, v)) = trimmed.split_once(':') {
            headers.insert(k.trim().to_ascii_lowercase(), v.trim().to_string());
        }
    }

    let expects_continue = headers
        .get("expect")
        .map(|v| v.to_ascii_lowercase().contains("100-continue"))
        .unwrap_or(false);
    if expects_continue {
        stream.write_all(b"HTTP/1.1 100 Continue\r\n\r\n")?;
        stream.flush()?;
    }

    let is_chunked = headers
        .get("transfer-encoding")
        .map(|v| v.to_ascii_lowercase().contains("chunked"))
        .unwrap_or(false);
    const MAX_BODY: usize = 1024 * 1024 * 1024;
    let mut body: Vec<u8> = Vec::new();
    if is_chunked {
        loop {
            let mut size_line = String::new();
            if reader.read_line(&mut size_line)? == 0 {
                break;
            }
            let size_hex = size_line.trim().split(';').next().unwrap_or("0");
            let chunk_size = usize::from_str_radix(size_hex, 16).unwrap_or(0);
            if chunk_size == 0 {
                // consume trailing headers until blank line
                loop {
                    let mut trailer = String::new();
                    if reader.read_line(&mut trailer)? == 0 || trailer.trim().is_empty() {
                        break;
                    }
                }
                break;
            }
            if body.len() + chunk_size > MAX_BODY {
                break;
            }
            let mut chunk = vec![0u8; chunk_size];
            reader.read_exact(&mut chunk)?;
            body.extend_from_slice(&chunk);
            let mut crlf = [0u8; 2];
            let _ = reader.read_exact(&mut crlf);
        }
    } else {
        let content_len: usize = headers
            .get("content-length")
            .and_then(|v| v.parse().ok())
            .unwrap_or(0);
        if content_len > 0 {
            body = vec![0u8; content_len.min(MAX_BODY)];
            reader.read_exact(&mut body)?;
        }
    }

    match method.as_str() {
        "OPTIONS" => {
            let resp = "HTTP/1.1 200 OK\r\nAllow: OPTIONS, GET, HEAD, PUT, DELETE, PROPFIND, PROPPATCH, MKCOL, MOVE, COPY, LOCK, UNLOCK\r\nDAV: 1, 2\r\nMS-Author-Via: DAV\r\nContent-Length: 0\r\nConnection: close\r\n\r\n";
            stream.write_all(resp.as_bytes())?;
        }
        "LOCK" => {
            let token = format!("opaquelocktoken:yecrypt-{}", chrono::Utc::now().timestamp_millis());
            let href = if disk_path == "/" {
                format!("/{share_name}/")
            } else {
                format!("/{share_name}{disk_path}")
            };
            let doc = format!(
                "<?xml version=\"1.0\" encoding=\"utf-8\"?><D:prop xmlns:D=\"DAV:\"><D:lockdiscovery><D:activelock><D:locktype><D:write/></D:locktype><D:lockscope><D:exclusive/></D:lockscope><D:depth>0</D:depth><D:owner><D:href>YeCrypt</D:href></D:owner><D:timeout>Second-3600</D:timeout><D:locktoken><D:href>{token}</D:href></D:locktoken><D:lockroot><D:href>{}</D:href></D:lockroot></D:activelock></D:lockdiscovery></D:prop>",
                xml_escape(&href)
            );
            let hdr = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: application/xml; charset=utf-8\r\nLock-Token: <{token}>\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                doc.len()
            );
            stream.write_all(hdr.as_bytes())?;
            stream.write_all(doc.as_bytes())?;
        }
        "UNLOCK" => {
            stream.write_all(b"HTTP/1.1 204 No Content\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")?;
        }
        "PROPPATCH" => {
            let href = if disk_path == "/" {
                format!("/{share_name}/")
            } else {
                format!("/{share_name}{disk_path}")
            };
            let doc = format!(
                "<?xml version=\"1.0\" encoding=\"utf-8\"?><D:multistatus xmlns:D=\"DAV:\"><D:response><D:href>{}</D:href><D:propstat><D:prop/><D:status>HTTP/1.1 200 OK</D:status></D:propstat></D:response></D:multistatus>",
                xml_escape(&href)
            );
            let hdr = format!(
                "HTTP/1.1 207 Multi-Status\r\nContent-Type: application/xml; charset=utf-8\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                doc.len()
            );
            stream.write_all(hdr.as_bytes())?;
            stream.write_all(doc.as_bytes())?;
        }
        "COPY" => {
            let dest_hdr = headers.get("destination").cloned().unwrap_or_default();
            let dest_path_raw = dest_hdr
                .split("://")
                .nth(1)
                .and_then(|s| s.find('/').map(|idx| &s[idx..]))
                .unwrap_or(&dest_hdr);
            let dest_path = strip_share_prefix(&url_decode(dest_path_raw), share_name);
            let mut guard = volume.lock().unwrap();
            let existed = guard.exists(&dest_path);
            let copy_res = guard
                .read_file(&disk_path)
                .and_then(|data| guard.write_file(&dest_path, data));
            if copy_res.is_ok() {
                let status = if existed { "204 No Content" } else { "201 Created" };
                let resp = format!("HTTP/1.1 {status}\r\nContent-Length: 0\r\nConnection: close\r\n\r\n");
                stream.write_all(resp.as_bytes())?;
            } else {
                stream.write_all(b"HTTP/1.1 507 Insufficient Storage\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")?;
            }
        }
        "PROPFIND" => {
            let depth = headers.get("depth").map(|s| s.as_str()).unwrap_or("1");
            let xml = {
                let guard = volume.lock().unwrap();
                build_propfind_xml(&guard, &disk_path, depth, share_name)
            };
            match xml {
                Some(doc) => {
                    let hdr = format!(
                        "HTTP/1.1 207 Multi-Status\r\nContent-Type: application/xml; charset=utf-8\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                        doc.len()
                    );
                    stream.write_all(hdr.as_bytes())?;
                    stream.write_all(doc.as_bytes())?;
                }
                None => {
                    stream.write_all(b"HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")?;
                }
            }
        }
        "GET" | "HEAD" => {
            let guard = volume.lock().unwrap();
            if let Ok(data) = guard.read_file(&disk_path) {
                let hdr = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: application/octet-stream\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                    data.len()
                );
                stream.write_all(hdr.as_bytes())?;
                if method == "GET" {
                    stream.write_all(&data)?;
                }
            } else {
                stream.write_all(b"HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")?;
            }
        }
        "PUT" => {
            let mut guard = volume.lock().unwrap();
            let existed = guard.exists(&disk_path);
            match guard.write_file(&disk_path, body) {
                Ok(()) => {
                    let status = if existed { "204 No Content" } else { "201 Created" };
                    let resp = format!("HTTP/1.1 {status}\r\nContent-Length: 0\r\nConnection: close\r\n\r\n");
                    stream.write_all(resp.as_bytes())?;
                }
                Err(e) => {
                    let msg = e.to_string();
                    let resp = format!(
                        "HTTP/1.1 507 Insufficient Storage\r\nContent-Type: text/plain\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{msg}",
                        msg.len()
                    );
                    stream.write_all(resp.as_bytes())?;
                }
            }
        }
        "MKCOL" => {
            let mut guard = volume.lock().unwrap();
            if guard.create_dir(&disk_path).is_ok() {
                stream.write_all(b"HTTP/1.1 201 Created\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")?;
            } else {
                stream.write_all(b"HTTP/1.1 403 Forbidden\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")?;
            }
        }
        "DELETE" => {
            let mut guard = volume.lock().unwrap();
            if guard.delete_entry(&disk_path).is_ok() {
                stream.write_all(b"HTTP/1.1 204 No Content\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")?;
            } else {
                stream.write_all(b"HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")?;
            }
        }
        "MOVE" => {
            let dest_hdr = headers.get("destination").cloned().unwrap_or_default();
            let dest_path_raw = dest_hdr
                .split("://")
                .nth(1)
                .and_then(|s| s.find('/').map(|idx| &s[idx..]))
                .unwrap_or(&dest_hdr);
            let dest_path = strip_share_prefix(&url_decode(dest_path_raw), share_name);
            let mut guard = volume.lock().unwrap();
            if guard.rename_entry(&disk_path, &dest_path).is_ok() {
                stream.write_all(b"HTTP/1.1 201 Created\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")?;
            } else {
                stream.write_all(b"HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")?;
            }
        }
        _ => {
            stream.write_all(b"HTTP/1.1 405 Method Not Allowed\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")?;
        }
    }
    Ok(())
}

fn xml_escape(s: &str) -> String {
    s.replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
}

fn build_propfind_xml(
    vol: &UnlockedDiskVolume,
    disk_path: &str,
    depth: &str,
    share_name: &str,
) -> Option<String> {
    let entry = vol.get_entry(disk_path)?;
    let mut items = vec![entry.clone()];
    if depth != "0" && entry.is_dir {
        if let Ok(children) = vol.list_entries(disk_path) {
            items.extend(children);
        }
    }

    let mut xml = String::from(
        r#"<?xml version="1.0" encoding="utf-8"?><D:multistatus xmlns:D="DAV:">"#,
    );
    for item in items {
        let full_path = if item.path == "/" {
            format!("/{share_name}/")
        } else {
            format!("/{share_name}{}", item.path)
        };
        let href = xml_escape(&full_path);
        let res_type = if item.is_dir {
            "<D:resourcetype><D:collection/></D:resourcetype>"
        } else {
            "<D:resourcetype/>"
        };
        let len_tag = if item.is_dir {
            String::new()
        } else {
            format!(
                "<D:getcontentlength>{}</D:getcontentlength><D:getcontenttype>application/octet-stream</D:getcontenttype>",
                item.size
            )
        };
        let ts = chrono::DateTime::from_timestamp(item.modified_unix as i64, 0)
            .unwrap_or_else(|| chrono::DateTime::from_timestamp(0, 0).unwrap());
        let last_mod = ts.format("%a, %d %b %Y %H:%M:%S GMT").to_string();
        let created = ts.format("%Y-%m-%dT%H:%M:%SZ").to_string();
        let display = xml_escape(if item.name == "/" { share_name } else { &item.name });
        let mut extra = String::new();
        if item.path == "/" {
            let used = vol.used_bytes();
            let avail = vol.writable_limit.saturating_sub(used);
            extra.push_str(&format!(
                "<D:quota-available-bytes>{avail}</D:quota-available-bytes><D:quota-used-bytes>{used}</D:quota-used-bytes>"
            ));
        }
        xml.push_str(&format!(
            "<D:response><D:href>{href}</D:href><D:propstat><D:prop><D:displayname>{display}</D:displayname><D:creationdate>{created}</D:creationdate><D:getlastmodified>{last_mod}</D:getlastmodified>{res_type}{len_tag}{extra}<D:supportedlock><D:lockentry><D:lockscope><D:exclusive/></D:lockscope><D:locktype><D:write/></D:locktype></D:lockentry></D:supportedlock></D:prop><D:status>HTTP/1.1 200 OK</D:status></D:propstat></D:response>"
        ));
    }
    xml.push_str("</D:multistatus>");
    Some(xml)
}
