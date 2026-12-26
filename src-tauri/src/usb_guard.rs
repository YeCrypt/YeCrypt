//! USB & Removable Media Guard (Windows).
//!
//! Monitors connected removable drives (USB flash drives, external HDDs) in
//! real time, alerts via the Notification Center when a new removable drive is
//! plugged in, and scans the drive root for `autorun.inf`, suspicious `.lnk`
//! shortcuts, and unsigned executables/scripts.

use std::collections::{HashMap, HashSet};
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::Mutex;
use std::time::Duration;

use serde::{Deserialize, Serialize};
use tauri::{AppHandle, Manager, State};

use crate::error::{Result, YeCryptError};
use crate::startup_audit::{batch_authenticode, hash_blake3};

const STATE_FILE: &str = "usb-guard.json";

const EXEC_EXTS: &[&str] = &[
    "exe", "dll", "msi", "scr", "com", "bat", "cmd", "vbs", "vbe", "ps1", "js", "jse", "hta",
    "wsf", "reg",
];

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct UsbDriveInfo {
    pub drive_letter: String,
    pub label: String,
    pub file_system: String,
    pub total_bytes: u64,
    pub free_bytes: u64,
    pub finding_count: usize,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct UsbFinding {
    pub drive_letter: String,
    pub path: String,
    pub file_name: String,
    pub category: String, // "autorun" | "shortcut" | "executable"
    pub size_bytes: u64,
    pub signature_status: String,
    pub signer: Option<String>,
    pub blake3: Option<String>,
    pub risk_level: String, // "Critical" | "High" | "Medium" | "Low"
    pub reason: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct UsbAlert {
    pub id: String,
    pub detected_at: String,
    pub drive_letter: String,
    pub label: String,
    pub message: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
struct UsbPersisted {
    enabled: bool,
    interval_seconds: u64,
    last_scan_at: Option<String>,
    alerts: Vec<UsbAlert>,
}

impl Default for UsbPersisted {
    fn default() -> Self {
        Self {
            enabled: false,
            interval_seconds: 15,
            last_scan_at: None,
            alerts: Vec::new(),
        }
    }
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct UsbGuardStatus {
    pub enabled: bool,
    pub interval_seconds: u64,
    pub last_scan_at: Option<String>,
    pub alerts: Vec<UsbAlert>,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct UsbScanReport {
    pub scanned_at: String,
    pub drives: Vec<UsbDriveInfo>,
    pub findings: Vec<UsbFinding>,
    pub critical_or_high: usize,
    pub status: UsbGuardStatus,
}

pub struct UsbGuardState {
    path: PathBuf,
    inner: Mutex<UsbPersisted>,
    known_drives: Mutex<HashSet<String>>,
    initialized_drives: Mutex<bool>,
}

impl UsbGuardState {
    pub fn load(dir: PathBuf) -> Self {
        let path = dir.join(STATE_FILE);
        let data: UsbPersisted = fs::read_to_string(&path)
            .ok()
            .and_then(|s| serde_json::from_str(&s).ok())
            .unwrap_or_default();
        Self {
            path,
            inner: Mutex::new(data),
            known_drives: Mutex::new(HashSet::new()),
            initialized_drives: Mutex::new(false),
        }
    }

    fn save_locked(&self, data: &UsbPersisted) {
        if let Some(parent) = self.path.parent() {
            let _ = fs::create_dir_all(parent);
        }
        if let Ok(json) = serde_json::to_string_pretty(data) {
            let _ = fs::write(&self.path, json);
        }
    }

    fn status(&self) -> UsbGuardStatus {
        let g = self.inner.lock().map(|d| d.clone()).unwrap_or_default();
        UsbGuardStatus {
            enabled: g.enabled,
            interval_seconds: g.interval_seconds,
            last_scan_at: g.last_scan_at,
            alerts: g.alerts,
        }
    }
}

#[cfg(windows)]
fn enumerate_removable_drives() -> Vec<UsbDriveInfo> {
    use std::os::windows::process::CommandExt;
    const CREATE_NO_WINDOW: u32 = 0x08000000;

    let ps = "$ErrorActionPreference='SilentlyContinue'; Get-CimInstance Win32_LogicalDisk -Filter 'DriveType=2' | ForEach-Object { [PSCustomObject]@{id=$_.DeviceID;label=[string]$_.VolumeName;fs=[string]$_.FileSystem;size=[uint64]$_.Size;free=[uint64]$_.FreeSpace} } | ConvertTo-Json -Compress";
    let Ok(out) = std::process::Command::new("powershell.exe")
        .args(["-NoProfile", "-NonInteractive", "-Command", ps])
        .creation_flags(CREATE_NO_WINDOW)
        .output()
    else {
        return Vec::new();
    };
    if !out.status.success() {
        return Vec::new();
    }
    let raw = String::from_utf8_lossy(&out.stdout);
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Vec::new();
    }
    let Ok(val) = serde_json::from_str::<serde_json::Value>(trimmed) else {
        return Vec::new();
    };
    let items: Vec<&serde_json::Value> = match val.as_array() {
        Some(arr) => arr.iter().collect(),
        None if val.is_object() => vec![&val],
        _ => Vec::new(),
    };

    items
        .into_iter()
        .filter_map(|item| {
            let id = item.get("id")?.as_str()?.trim().to_string();
            if id.is_empty() {
                return None;
            }
            Some(UsbDriveInfo {
                drive_letter: id,
                label: item
                    .get("label")
                    .and_then(|v| v.as_str())
                    .map(|s| s.trim().to_string())
                    .filter(|s| !s.is_empty())
                    .unwrap_or_else(|| "Removable Drive".into()),
                file_system: item
                    .get("fs")
                    .and_then(|v| v.as_str())
                    .unwrap_or("Unknown")
                    .to_string(),
                total_bytes: item.get("size").and_then(|v| v.as_u64()).unwrap_or(0),
                free_bytes: item.get("free").and_then(|v| v.as_u64()).unwrap_or(0),
                finding_count: 0,
            })
        })
        .collect()
}

#[cfg(not(windows))]
fn enumerate_removable_drives() -> Vec<UsbDriveInfo> {
    Vec::new()
}

#[cfg(windows)]
fn inspect_lnk_targets(lnk_paths: &[String]) -> HashMap<String, String> {
    use std::os::windows::process::CommandExt;
    const CREATE_NO_WINDOW: u32 = 0x08000000;
    let mut map = HashMap::new();
    if lnk_paths.is_empty() {
        return map;
    }
    let joined = lnk_paths
        .iter()
        .take(40)
        .map(|p| format!("'{}'", p.replace('\'', "''")))
        .collect::<Vec<_>>()
        .join(",");
    let ps = format!(
        "$ErrorActionPreference='SilentlyContinue'; $ws=New-Object -ComObject WScript.Shell; @({joined}) | ForEach-Object {{ $s=$ws.CreateShortcut($_); [PSCustomObject]@{{path=$_;target=\"$($s.TargetPath) $($s.Arguments)\".Trim()}} }} | ConvertTo-Json -Compress"
    );
    let Ok(out) = std::process::Command::new("powershell.exe")
        .args(["-NoProfile", "-NonInteractive", "-Command", &ps])
        .creation_flags(CREATE_NO_WINDOW)
        .output()
    else {
        return map;
    };
    if !out.status.success() {
        return map;
    }
    let raw = String::from_utf8_lossy(&out.stdout);
    let Ok(val) = serde_json::from_str::<serde_json::Value>(raw.trim()) else {
        return map;
    };
    let items: Vec<&serde_json::Value> = match val.as_array() {
        Some(arr) => arr.iter().collect(),
        None if val.is_object() => vec![&val],
        _ => Vec::new(),
    };
    for item in items {
        if let (Some(p), Some(t)) = (
            item.get("path").and_then(|v| v.as_str()),
            item.get("target").and_then(|v| v.as_str()),
        ) {
            map.insert(p.to_string(), t.to_string());
        }
    }
    map
}

#[cfg(not(windows))]
fn inspect_lnk_targets(_lnk_paths: &[String]) -> HashMap<String, String> {
    HashMap::new()
}

fn scan_internal(state: &UsbGuardState, app: Option<&AppHandle>) -> UsbScanReport {
    let mut drives = enumerate_removable_drives();
    let current_set: HashSet<String> = drives.iter().map(|d| d.drive_letter.clone()).collect();
    let now_str = chrono::Local::now().format("%Y-%m-%d %H:%M:%S").to_string();

    // Detect newly plugged drives
    let mut newly_plugged: Vec<UsbDriveInfo> = Vec::new();
    {
        let mut init = state.initialized_drives.lock().unwrap();
        let mut known = state.known_drives.lock().unwrap();
        if !*init {
            *known = current_set;
            *init = true;
        } else {
            for d in &drives {
                if !known.contains(&d.drive_letter) {
                    newly_plugged.push(d.clone());
                }
            }
            *known = current_set;
        }
    }

    let mut raw_findings: Vec<(String, PathBuf, String, u64)> = Vec::new();
    let mut exec_paths = Vec::new();
    let mut lnk_paths = Vec::new();

    for d in &drives {
        let root_str = format!("{}\\", d.drive_letter.trim_end_matches('\\'));
        let Ok(rd) = fs::read_dir(&root_str) else {
            continue;
        };
        for entry in rd.flatten() {
            let p = entry.path();
            if !p.is_file() {
                continue;
            }
            let name = p
                .file_name()
                .map(|n| n.to_string_lossy().to_string())
                .unwrap_or_default();
            let lower = name.to_ascii_lowercase();
            let size = entry.metadata().map(|m| m.len()).unwrap_or(0);

            if lower == "autorun.inf" {
                raw_findings.push((d.drive_letter.clone(), p, "autorun".into(), size));
            } else if lower.ends_with(".lnk") {
                lnk_paths.push(p.to_string_lossy().to_string());
                raw_findings.push((d.drive_letter.clone(), p, "shortcut".into(), size));
            } else if let Some(ext) = Path::new(&lower).extension().and_then(|e| e.to_str()) {
                if EXEC_EXTS.contains(&ext) {
                    exec_paths.push(p.to_string_lossy().to_string());
                    raw_findings.push((d.drive_letter.clone(), p, "executable".into(), size));
                }
            }
        }
    }

    let sigs = batch_authenticode(&exec_paths);
    let lnk_targets = inspect_lnk_targets(&lnk_paths);

    let mut findings = Vec::with_capacity(raw_findings.len());
    let mut counts_by_drive: HashMap<String, usize> = HashMap::new();

    for (drive_letter, p, category, size_bytes) in raw_findings {
        let p_str = p.to_string_lossy().to_string();
        let file_name = p
            .file_name()
            .map(|n| n.to_string_lossy().to_string())
            .unwrap_or_default();
        let blake3 = hash_blake3(&p_str);

        let (signature_status, signer, risk_level, reason) = match category.as_str() {
            "autorun" => (
                "Unknown".into(),
                None,
                "Critical".into(),
                "Classic autorun.inf propagation vector found in drive root".into(),
            ),
            "shortcut" => {
                let target = lnk_targets.get(&p_str).cloned().unwrap_or_default();
                let tl = target.to_ascii_lowercase();
                let suspicious = tl.contains("cmd.exe")
                    || tl.contains("powershell")
                    || tl.contains("wscript")
                    || tl.contains("mshta")
                    || tl.contains("rundll32");
                (
                    "Unknown".into(),
                    None,
                    if suspicious { "High" } else { "Medium" }.into(),
                    if target.is_empty() {
                        "Shortcut (.lnk) in USB root".into()
                    } else {
                        format!("Shortcut target: {target}")
                    },
                )
            }
            _ => {
                let (st, sn) = sigs
                    .get(&p_str)
                    .cloned()
                    .unwrap_or_else(|| ("Unknown".into(), None));
                let risk = if st == "Valid" { "Low" } else { "High" };
                let r = if st == "Valid" {
                    "Signed executable in USB root".into()
                } else {
                    format!("Unsigned/unverified executable or script in USB root ({st})")
                };
                (st, sn, risk.into(), r)
            }
        };

        *counts_by_drive.entry(drive_letter.clone()).or_insert(0) += 1;
        findings.push(UsbFinding {
            drive_letter,
            path: p_str,
            file_name,
            category,
            size_bytes,
            signature_status,
            signer,
            blake3,
            risk_level,
            reason,
        });
    }

    for d in &mut drives {
        d.finding_count = *counts_by_drive.get(&d.drive_letter).unwrap_or(&0);
    }

    findings.sort_by(|a, b| {
        let rank = |r: &str| match r {
            "Critical" => 3,
            "High" => 2,
            "Medium" => 1,
            _ => 0,
        };
        rank(&b.risk_level).cmp(&rank(&a.risk_level))
    });

    let critical_or_high = findings
        .iter()
        .filter(|f| f.risk_level == "Critical" || f.risk_level == "High")
        .count();

    let status = {
        let mut g = state.inner.lock().unwrap();
        for d in &newly_plugged {
            let msg = if d.finding_count > 0 {
                format!(
                    "USB drive {} ({}) connected with {} root item(s) to review.",
                    d.drive_letter, d.label, d.finding_count
                )
            } else {
                format!("USB drive {} ({}) connected.", d.drive_letter, d.label)
            };
            g.alerts.insert(
                0,
                UsbAlert {
                    id: format!("usb-{}-{}", chrono::Utc::now().timestamp_millis(), d.drive_letter),
                    detected_at: now_str.clone(),
                    drive_letter: d.drive_letter.clone(),
                    label: d.label.clone(),
                    message: msg.clone(),
                },
            );
            if let Some(app_handle) = app {
                crate::notify::notify(
                    app_handle,
                    crate::notify::Category::UnusualAccess,
                    &format!("usb:{}:{}", d.drive_letter, now_str),
                    "Removable USB Drive Connected",
                    &msg,
                );
            }
        }
        if g.alerts.len() > 50 {
            g.alerts.truncate(50);
        }
        g.last_scan_at = Some(now_str.clone());
        state.save_locked(&g);
        UsbGuardStatus {
            enabled: g.enabled,
            interval_seconds: g.interval_seconds,
            last_scan_at: g.last_scan_at.clone(),
            alerts: g.alerts.clone(),
        }
    };

    UsbScanReport {
        scanned_at: now_str,
        drives,
        findings,
        critical_or_high,
        status,
    }
}

pub fn spawn_monitor(app: AppHandle) {
    std::thread::spawn(move || loop {
        let interval = app
            .try_state::<UsbGuardState>()
            .and_then(|s| s.inner.lock().ok().map(|g| (g.enabled, g.interval_seconds)))
            .unwrap_or((false, 15));
        std::thread::sleep(Duration::from_secs(interval.1.clamp(5, 300)));
        let Some(state) = app.try_state::<UsbGuardState>() else {
            continue;
        };
        let enabled = state.inner.lock().map(|g| g.enabled).unwrap_or(false);
        if !enabled {
            continue;
        }
        let _ = scan_internal(&state, Some(&app));
    });
}

#[tauri::command]
pub async fn scan_usb_drives(app: AppHandle) -> Result<UsbScanReport> {
    tauri::async_runtime::spawn_blocking(move || {
        let state = app
            .try_state::<UsbGuardState>()
            .ok_or_else(|| YeCryptError::InvalidPath("USB guard state not initialized.".into()))?;
        Ok(scan_internal(&state, Some(&app)))
    })
    .await
    .map_err(|e| YeCryptError::InvalidPath(e.to_string()))?
}

#[tauri::command]
pub fn get_usb_guard_status(state: State<'_, UsbGuardState>) -> UsbGuardStatus {
    state.status()
}

#[tauri::command]
pub fn set_usb_guard_config(
    state: State<'_, UsbGuardState>,
    enabled: bool,
    interval_seconds: u64,
) -> Result<UsbGuardStatus> {
    let mut g = state
        .inner
        .lock()
        .map_err(|_| YeCryptError::PqcError("USB guard lock poisoned".into()))?;
    g.enabled = enabled;
    g.interval_seconds = interval_seconds.clamp(5, 300);
    state.save_locked(&g);
    Ok(UsbGuardStatus {
        enabled: g.enabled,
        interval_seconds: g.interval_seconds,
        last_scan_at: g.last_scan_at.clone(),
        alerts: g.alerts.clone(),
    })
}

#[tauri::command]
pub fn clear_usb_alerts(state: State<'_, UsbGuardState>) -> Result<UsbGuardStatus> {
    let mut g = state
        .inner
        .lock()
        .map_err(|_| YeCryptError::PqcError("USB guard lock poisoned".into()))?;
    g.alerts.clear();
    state.save_locked(&g);
    Ok(UsbGuardStatus {
        enabled: g.enabled,
        interval_seconds: g.interval_seconds,
        last_scan_at: g.last_scan_at.clone(),
        alerts: g.alerts.clone(),
    })
}
