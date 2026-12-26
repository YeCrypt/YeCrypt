//! VPN Kill-Switch & DNS Leak Guard (Windows).
//!
//! Detects active VPN/tunnel interfaces, checks for DNS leaks on non-VPN
//! adapters outside the tunnel or DoH, and provides an automatic Windows
//! Firewall Kill-Switch that blocks non-VPN outbound traffic if the VPN drops.

use std::fs;
use std::path::PathBuf;
use std::sync::Mutex;
use std::time::Duration;

use serde::{Deserialize, Serialize};
use tauri::{AppHandle, Manager, State};

use crate::error::{Result, YeCryptError};

const STATE_FILE: &str = "vpn-guard.json";
const FW_KILLSWITCH_RULE: &str = "YeCrypt VPN Kill-Switch (Non-VPN Block)";

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct VpnInterfaceInfo {
    pub name: String,
    pub description: String,
    pub status: String,
    pub is_vpn: bool,
    pub dns_servers: Vec<String>,
    pub has_default_route: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct VpnAlert {
    pub id: String,
    pub detected_at: String,
    pub kind: String, // "vpn_dropped" | "dns_leak" | "killswitch_engaged"
    pub message: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
struct VpnPersisted {
    kill_switch_armed: bool,
    monitor_enabled: bool,
    interval_seconds: u64,
    last_audit_at: Option<String>,
    alerts: Vec<VpnAlert>,
}

impl Default for VpnPersisted {
    fn default() -> Self {
        Self {
            kill_switch_armed: false,
            monitor_enabled: false,
            interval_seconds: 15,
            last_audit_at: None,
            alerts: Vec::new(),
        }
    }
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct VpnGuardStatus {
    pub kill_switch_armed: bool,
    pub kill_switch_rule_active: bool,
    pub monitor_enabled: bool,
    pub interval_seconds: u64,
    pub last_audit_at: Option<String>,
    pub alerts: Vec<VpnAlert>,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct VpnAuditReport {
    pub audited_at: String,
    pub vpn_connected: bool,
    pub active_vpn_names: Vec<String>,
    pub dns_leak_detected: bool,
    pub dns_leak_reasons: Vec<String>,
    pub interfaces: Vec<VpnInterfaceInfo>,
    pub status: VpnGuardStatus,
}

pub struct VpnGuardState {
    path: PathBuf,
    inner: Mutex<VpnPersisted>,
    was_vpn_up: Mutex<bool>,
}

impl VpnGuardState {
    pub fn load(dir: PathBuf) -> Self {
        let path = dir.join(STATE_FILE);
        let data: VpnPersisted = fs::read_to_string(&path)
            .ok()
            .and_then(|s| serde_json::from_str(&s).ok())
            .unwrap_or_default();
        Self {
            path,
            inner: Mutex::new(data),
            was_vpn_up: Mutex::new(false),
        }
    }

    fn save_locked(&self, data: &VpnPersisted) {
        if let Some(parent) = self.path.parent() {
            let _ = fs::create_dir_all(parent);
        }
        if let Ok(json) = serde_json::to_string_pretty(data) {
            let _ = fs::write(&self.path, json);
        }
    }

    fn status(&self) -> VpnGuardStatus {
        let g = self.inner.lock().map(|d| d.clone()).unwrap_or_default();
        VpnGuardStatus {
            kill_switch_armed: g.kill_switch_armed,
            kill_switch_rule_active: is_killswitch_rule_active(),
            monitor_enabled: g.monitor_enabled,
            interval_seconds: g.interval_seconds,
            last_audit_at: g.last_audit_at,
            alerts: g.alerts,
        }
    }
}

fn looks_like_vpn(name: &str, desc: &str) -> bool {
    let hay = format!("{name} {desc}").to_ascii_lowercase();
    [
        "vpn",
        "wireguard",
        "openvpn",
        "wintun",
        "tap-windows",
        "tailscale",
        "mullvad",
        "proton",
        "nordlynx",
        "warp",
        "anyconnect",
        "fortinet",
        "fortissl",
        "tunnel",
        "zerotier",
        "ikev2",
        "l2tp",
    ]
    .iter()
    .any(|kw| hay.contains(kw))
}

#[cfg(windows)]
fn inspect_interfaces() -> Vec<VpnInterfaceInfo> {
    use std::os::windows::process::CommandExt;
    const CREATE_NO_WINDOW: u32 = 0x08000000;

    let ps = r#"$ErrorActionPreference='SilentlyContinue'
$routes = @(Get-NetRoute -DestinationPrefix '0.0.0.0/0','::/0' | Select-Object -ExpandProperty ifIndex -Unique)
Get-NetAdapter | Where-Object { $_.Status -eq 'Up' } | ForEach-Object {
  $idx = $_.ifIndex
  $dns = @(Get-DnsClientServerAddress -InterfaceIndex $idx | ForEach-Object { $_.ServerAddresses } | Where-Object { $_ } | Select-Object -Unique)
  [PSCustomObject]@{
    name = [string]$_.Name
    desc = [string]$_.InterfaceDescription
    status = [string]$_.Status
    dns = $dns
    hasDefault = ($routes -contains $idx)
  }
} | ConvertTo-Json -Depth 3 -Compress"#;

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
        .map(|it| {
            let name = it["name"].as_str().unwrap_or("").to_string();
            let description = it["desc"].as_str().unwrap_or("").to_string();
            let status = it["status"].as_str().unwrap_or("Up").to_string();
            let dns_servers = it["dns"]
                .as_array()
                .map(|a| {
                    a.iter()
                        .filter_map(|v| v.as_str().map(|s| s.to_string()))
                        .collect()
                })
                .unwrap_or_default();
            let has_default_route = it["hasDefault"].as_bool().unwrap_or(false);
            let is_vpn = looks_like_vpn(&name, &description);
            VpnInterfaceInfo {
                name,
                description,
                status,
                is_vpn,
                dns_servers,
                has_default_route,
            }
        })
        .collect()
}

#[cfg(not(windows))]
fn inspect_interfaces() -> Vec<VpnInterfaceInfo> {
    Vec::new()
}

#[cfg(windows)]
fn is_killswitch_rule_active() -> bool {
    use std::os::windows::process::CommandExt;
    const CREATE_NO_WINDOW: u32 = 0x08000000;
    let Ok(out) = std::process::Command::new("netsh")
        .args([
            "advfirewall",
            "firewall",
            "show",
            "rule",
            &format!("name={FW_KILLSWITCH_RULE}"),
        ])
        .creation_flags(CREATE_NO_WINDOW)
        .output()
    else {
        return false;
    };
    out.status.success()
}

#[cfg(not(windows))]
fn is_killswitch_rule_active() -> bool {
    false
}

#[cfg(windows)]
fn set_killswitch_rule(enable: bool, allow_uac: bool) -> std::result::Result<(), String> {
    use std::os::windows::process::CommandExt;
    const CREATE_NO_WINDOW: u32 = 0x08000000;

    let del_args = [
        "advfirewall",
        "firewall",
        "delete",
        "rule",
        &format!("name={FW_KILLSWITCH_RULE}"),
    ];

    if !enable {
        let out = std::process::Command::new("netsh")
            .args(del_args)
            .creation_flags(CREATE_NO_WINDOW)
            .output();
        if let Ok(o) = out {
            if o.status.success() || !is_killswitch_rule_active() {
                return Ok(());
            }
        }
        if !allow_uac {
            return Err("Administrator privileges required to remove Kill-Switch rule.".into());
        }
        let cmd = format!("netsh advfirewall firewall delete rule name=\"{FW_KILLSWITCH_RULE}\"");
        let outer = format!(
            "Start-Process -FilePath 'cmd.exe' -Verb RunAs -Wait -WindowStyle Hidden -ArgumentList '/c','{}'",
            cmd.replace('\'', "''")
        );
        let elev = std::process::Command::new("powershell.exe")
            .args(["-NoProfile", "-NonInteractive", "-Command", &outer])
            .creation_flags(CREATE_NO_WINDOW)
            .output()
            .map_err(|e| format!("UAC failed: {e}"))?;
        if !elev.status.success() {
            return Err("Administrator approval cancelled or failed.".into());
        }
        return Ok(());
    }

    let _ = std::process::Command::new("netsh")
        .args(del_args)
        .creation_flags(CREATE_NO_WINDOW)
        .output();

    let add_args = [
        "advfirewall",
        "firewall",
        "add",
        "rule",
        &format!("name={FW_KILLSWITCH_RULE}"),
        "dir=out",
        "action=block",
        "interfacetype=lan,wireless",
        "enable=yes",
    ];
    let out = std::process::Command::new("netsh")
        .args(add_args)
        .creation_flags(CREATE_NO_WINDOW)
        .output();
    if let Ok(o) = out {
        if o.status.success() {
            return Ok(());
        }
    }
    if !allow_uac {
        return Err("Administrator privileges required to engage Kill-Switch rule.".into());
    }

    let cmd = format!(
        "netsh advfirewall firewall delete rule name=\"{FW_KILLSWITCH_RULE}\" & netsh advfirewall firewall add rule name=\"{FW_KILLSWITCH_RULE}\" dir=out action=block interfacetype=lan,wireless enable=yes"
    );
    let outer = format!(
        "Start-Process -FilePath 'cmd.exe' -Verb RunAs -Wait -WindowStyle Hidden -ArgumentList '/c','{}'",
        cmd.replace('\'', "''")
    );
    let elev = std::process::Command::new("powershell.exe")
        .args(["-NoProfile", "-NonInteractive", "-Command", &outer])
        .creation_flags(CREATE_NO_WINDOW)
        .output()
        .map_err(|e| format!("UAC failed: {e}"))?;
    if !elev.status.success() {
        return Err("Administrator approval cancelled or failed.".into());
    }
    Ok(())
}

#[cfg(not(windows))]
fn set_killswitch_rule(_enable: bool, _allow_uac: bool) -> std::result::Result<(), String> {
    Err("VPN Kill-Switch firewall rules are only supported on Windows.".into())
}

fn is_encrypted_dns_ip(ip: &str) -> bool {
    matches!(
        ip,
        "1.1.1.1" | "1.0.0.1" | "9.9.9.9" | "149.112.112.112" | "8.8.8.8" | "8.8.4.4"
    )
}

fn audit_internal(state: &VpnGuardState, app: Option<&AppHandle>) -> VpnAuditReport {
    let interfaces = inspect_interfaces();
    let active_vpn_names: Vec<String> = interfaces
        .iter()
        .filter(|i| i.is_vpn)
        .map(|i| i.name.clone())
        .collect();
    let vpn_connected = !active_vpn_names.is_empty();

    let mut dns_leak_reasons = Vec::new();
    if vpn_connected {
        for iface in &interfaces {
            if !iface.is_vpn && !iface.dns_servers.is_empty() {
                let non_doh: Vec<&str> = iface
                    .dns_servers
                    .iter()
                    .map(|s| s.as_str())
                    .filter(|s| !is_encrypted_dns_ip(s))
                    .collect();
                if !non_doh.is_empty() {
                    dns_leak_reasons.push(format!(
                        "Non-VPN adapter '{}' has local/ISP DNS configured ({}) while VPN is active",
                        iface.name,
                        non_doh.join(", ")
                    ));
                }
            }
        }
    }
    let dns_leak_detected = !dns_leak_reasons.is_empty();

    let now_str = chrono::Local::now().format("%Y-%m-%d %H:%M:%S").to_string();

    let dropped_from_up = {
        let mut was = state.was_vpn_up.lock().unwrap();
        let dropped = *was && !vpn_connected;
        *was = vpn_connected;
        dropped
    };

    let (armed, _) = state
        .inner
        .lock()
        .map(|g| (g.kill_switch_armed, g.monitor_enabled))
        .unwrap_or((false, false));

    let mut engage_msg: Option<String> = None;
    if armed && dropped_from_up {
        let res = set_killswitch_rule(true, false);
        engage_msg = Some(match res {
            Ok(()) => "VPN connection dropped — Kill-Switch engaged, blocking non-VPN LAN/Wi-Fi outbound traffic.".into(),
            Err(e) => format!("VPN connection dropped — could not auto-apply firewall rule ({e})."),
        });
    }

    let status = {
        let mut g = state.inner.lock().unwrap();
        if let Some(ref msg) = engage_msg {
            g.alerts.insert(
                0,
                VpnAlert {
                    id: format!("vpn-{}", chrono::Utc::now().timestamp_millis()),
                    detected_at: now_str.clone(),
                    kind: "vpn_dropped".into(),
                    message: msg.clone(),
                },
            );
            if let Some(app_handle) = app {
                crate::notify::notify(
                    app_handle,
                    crate::notify::Category::UnusualAccess,
                    &format!("vpn-drop:{now_str}"),
                    "VPN Dropped — Kill-Switch",
                    msg,
                );
            }
        } else if dns_leak_detected {
            if let Some(app_handle) = app {
                crate::notify::notify(
                    app_handle,
                    crate::notify::Category::UnusualAccess,
                    &format!("dns-leak:{}", active_vpn_names.join(",")),
                    "DNS Leak Risk Detected",
                    &dns_leak_reasons[0],
                );
            }
        }
        if g.alerts.len() > 50 {
            g.alerts.truncate(50);
        }
        g.last_audit_at = Some(now_str.clone());
        state.save_locked(&g);
        VpnGuardStatus {
            kill_switch_armed: g.kill_switch_armed,
            kill_switch_rule_active: is_killswitch_rule_active(),
            monitor_enabled: g.monitor_enabled,
            interval_seconds: g.interval_seconds,
            last_audit_at: g.last_audit_at.clone(),
            alerts: g.alerts.clone(),
        }
    };

    VpnAuditReport {
        audited_at: now_str,
        vpn_connected,
        active_vpn_names,
        dns_leak_detected,
        dns_leak_reasons,
        interfaces,
        status,
    }
}

pub fn spawn_monitor(app: AppHandle) {
    std::thread::spawn(move || loop {
        let interval = app
            .try_state::<VpnGuardState>()
            .and_then(|s| s.inner.lock().ok().map(|g| (g.monitor_enabled || g.kill_switch_armed, g.interval_seconds)))
            .unwrap_or((false, 15));
        std::thread::sleep(Duration::from_secs(interval.1.clamp(5, 300)));
        let Some(state) = app.try_state::<VpnGuardState>() else {
            continue;
        };
        let active = state
            .inner
            .lock()
            .map(|g| g.monitor_enabled || g.kill_switch_armed)
            .unwrap_or(false);
        if !active {
            continue;
        }
        let _ = audit_internal(&state, Some(&app));
    });
}

#[tauri::command]
pub async fn audit_vpn_guard(app: AppHandle) -> Result<VpnAuditReport> {
    tauri::async_runtime::spawn_blocking(move || {
        let state = app
            .try_state::<VpnGuardState>()
            .ok_or_else(|| YeCryptError::InvalidPath("VPN guard state not initialized.".into()))?;
        Ok(audit_internal(&state, Some(&app)))
    })
    .await
    .map_err(|e| YeCryptError::InvalidPath(e.to_string()))?
}

#[tauri::command]
pub fn get_vpn_guard_status(state: State<'_, VpnGuardState>) -> VpnGuardStatus {
    state.status()
}

#[tauri::command]
pub fn set_vpn_guard_config(
    state: State<'_, VpnGuardState>,
    kill_switch_armed: bool,
    monitor_enabled: bool,
    interval_seconds: u64,
) -> Result<VpnGuardStatus> {
    let mut g = state
        .inner
        .lock()
        .map_err(|_| YeCryptError::PqcError("VPN guard lock poisoned".into()))?;
    g.kill_switch_armed = kill_switch_armed;
    g.monitor_enabled = monitor_enabled;
    g.interval_seconds = interval_seconds.clamp(5, 300);
    state.save_locked(&g);
    drop(g);
    Ok(state.status())
}

#[tauri::command]
pub async fn toggle_vpn_killswitch_rule(
    app: AppHandle,
    enable: bool,
) -> Result<VpnGuardStatus> {
    tauri::async_runtime::spawn_blocking(move || {
        set_killswitch_rule(enable, true).map_err(YeCryptError::InvalidPath)?;
        let state = app
            .try_state::<VpnGuardState>()
            .ok_or_else(|| YeCryptError::InvalidPath("VPN guard state not initialized.".into()))?;
        Ok(state.status())
    })
    .await
    .map_err(|e| YeCryptError::InvalidPath(e.to_string()))?
}

#[tauri::command]
pub fn clear_vpn_alerts(state: State<'_, VpnGuardState>) -> Result<VpnGuardStatus> {
    let mut g = state
        .inner
        .lock()
        .map_err(|_| YeCryptError::PqcError("VPN guard lock poisoned".into()))?;
    g.alerts.clear();
    state.save_locked(&g);
    drop(g);
    Ok(state.status())
}
