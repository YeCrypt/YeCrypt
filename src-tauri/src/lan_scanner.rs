//! LAN Device & Port Scanner (Shadow IT / Rogue Device Detection).
//!
//! Discovers active devices on the local subnet via ARP + lightweight sweep,
//! resolves hostnames and MAC OUI vendors, alerts via the Notification Center
//! when an unknown/rogue MAC joins the LAN, and scans common open ports per host.

use std::collections::{HashMap, HashSet};
use std::fs;
use std::net::{Ipv4Addr, SocketAddr, TcpStream, UdpSocket};
use std::path::PathBuf;
use std::process::Command;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use chrono::Utc;
use serde::{Deserialize, Serialize};
use tauri::{AppHandle, Emitter, State};

use crate::error::{Result, YeCryptError};

#[cfg(windows)]
use std::os::windows::process::CommandExt;

const STATE_FILE: &str = "lan-scanner.json";

const COMMON_PORTS: &[(u16, &str, &str)] = &[
    (21, "FTP", "Cleartext file transfer"),
    (22, "SSH", "Remote shell"),
    (23, "Telnet", "Unencrypted remote shell (High Risk)"),
    (25, "SMTP", "Mail relay"),
    (53, "DNS", "Local DNS resolver"),
    (80, "HTTP", "Unencrypted web interface"),
    (135, "MSRPC", "Windows RPC"),
    (139, "NetBIOS", "Legacy Windows file sharing"),
    (443, "HTTPS", "Encrypted web interface"),
    (445, "SMB", "Windows file sharing"),
    (554, "RTSP", "IP camera / media stream"),
    (631, "IPP", "Network printer"),
    (1433, "MSSQL", "SQL Server database"),
    (1883, "MQTT", "IoT broker"),
    (3306, "MySQL", "MySQL database"),
    (3389, "RDP", "Remote Desktop"),
    (5000, "UPnP/Web", "NAS / Dev server"),
    (5432, "PostgreSQL", "PostgreSQL database"),
    (5900, "VNC", "Remote desktop (VNC)"),
    (6379, "Redis", "In-memory store (check auth)"),
    (8080, "HTTP-Alt", "Web proxy / admin UI"),
    (8443, "HTTPS-Alt", "Alt HTTPS admin UI"),
    (9100, "JetDirect", "Raw network printer"),
];

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct LanOpenPort {
    pub port: u16,
    pub service: String,
    pub note: String,
    pub risk: String, // "High" | "Medium" | "Low"
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct LanDevice {
    pub ip: String,
    pub mac: String,
    pub vendor: String,
    pub hostname: Option<String>,
    pub entry_type: String,
    pub is_gateway: bool,
    pub trusted: bool,
    pub custom_label: Option<String>,
    pub first_seen_at: String,
    pub last_seen_at: String,
    pub open_ports: Vec<LanOpenPort>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct RogueDeviceAlert {
    pub id: String,
    pub detected_at: String,
    pub ip: String,
    pub mac: String,
    pub vendor: String,
    pub hostname: Option<String>,
    pub message: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct LanScanReport {
    pub scanned_at: String,
    pub subnet_cidr: Option<String>,
    pub gateway_ip: Option<String>,
    pub monitor_enabled: bool,
    pub total_devices: usize,
    pub unknown_devices: usize,
    pub devices: Vec<LanDevice>,
    pub alerts: Vec<RogueDeviceAlert>,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
#[serde(rename_all = "camelCase")]
struct PersistedLanState {
    monitor_enabled: bool,
    trusted_macs: HashMap<String, Option<String>>, // mac -> optional label
    first_seen: HashMap<String, String>,           // mac -> timestamp
    known_ports: HashMap<String, Vec<LanOpenPort>>, // mac -> last scanned ports
    alerts: Vec<RogueDeviceAlert>,
    alerted_macs: HashSet<String>,
    last_devices: Vec<LanDevice>,
    last_scan_at: Option<String>,
    last_subnet: Option<String>,
    last_gateway: Option<String>,
}

pub struct LanScannerState {
    file_path: PathBuf,
    inner: Arc<Mutex<PersistedLanState>>,
}

fn run_hidden(bin: &str, args: &[&str]) -> Option<String> {
    let mut cmd = Command::new(bin);
    cmd.args(args);
    #[cfg(windows)]
    cmd.creation_flags(0x08000000);
    let out = cmd.output().ok()?;
    Some(String::from_utf8_lossy(&out.stdout).to_string())
}

fn lookup_oui_vendor(mac: &str) -> String {
    let clean: String = mac
        .chars()
        .filter(|c| c.is_ascii_hexdigit())
        .collect::<String>()
        .to_ascii_uppercase();
    if clean.len() < 6 {
        return "Unknown".to_string();
    }
    if let Ok(first_byte) = u8::from_str_radix(&clean[0..2], 16) {
        if (first_byte & 0x02) != 0 {
            return "Randomized / Private MAC".to_string();
        }
    }
    match &clean[0..6] {
        "000C29" | "005056" | "000569" => "VMware",
        "080027" => "VirtualBox",
        "00155D" => "Microsoft Hyper-V",
        "525400" => "QEMU / KVM",
        "B827EB" | "DCA632" | "E45F01" | "2CCF67" => "Raspberry Pi",
        "240AC4" | "30AEA4" | "7C9EBD" | "A4CF12" | "C82B96" | "ECFA9B" => "Espressif (IoT)",
        "001788" | "ECB5FA" => "Philips Hue",
        "18B430" | "641666" => "Google Nest",
        "3C5AB4" | "546009" | "F4F5D8" | "A47733" => "Google",
        "F0272D" | "6854FD" | "44650D" | "74C246" => "Amazon",
        "001B63" | "3C0754" | "A483E7" | "F01898" | "28CFDA" | "8C8590" | "ACBC32" => "Apple",
        "001E58" | "50C7BF" | "98DED0" | "C025E9" | "E894F6" | "18D6C7" | "B0BE76" => "TP-Link",
        "0418D6" | "18E829" | "245A4C" | "44D9E7" | "788A20" | "F09FC2" | "FC3497" => "Ubiquiti",
        "001422" | "180373" | "54BF64" | "B82A72" | "D4BE9D" => "Dell",
        "001A4B" | "3C5282" | "6C3BE5" | "9457A5" | "D4C9EF" => "HP",
        "001E68" | "28D244" | "54EE75" | "98FA9B" | "C85B76" => "Lenovo",
        "001FC6" | "10BF48" | "3085A9" | "708BCD" | "AC220B" | "F832E4" => "ASUS",
        "001B21" | "3C970E" | "8086F2" | "A4C494" | "D8FC93" | "F48C50" => "Intel",
        "00E04C" | "52544C" | "00133B" | "B42E99" => "Realtek",
        "0012FB" | "2827BF" | "5C0A5B" | "8C7712" | "CC07AB" | "F47B5E" => "Samsung",
        "286C07" | "640980" | "7C1DD9" | "F0B429" => "Xiaomi",
        "001132" | "9009D0" => "Synology NAS",
        "245EBE" => "QNAP NAS",
        "4C5E0C" | "64D154" | "CC2DE0" | "D4CA6D" => "MikroTik",
        "00E0FC" | "4846FB" | "80B686" | "AC853D" => "Huawei",
        _ => "Unknown Vendor",
    }
    .to_string()
}

fn detect_gateway_and_local_ip() -> (Option<String>, Option<String>) {
    let ps = "Get-NetRoute -DestinationPrefix '0.0.0.0/0' -ErrorAction SilentlyContinue | Sort-Object RouteMetric | Select-Object -First 1 | ForEach-Object { $gw = $_.NextHop; $ip = (Get-NetIPAddress -InterfaceIndex $_.InterfaceIndex -AddressFamily IPv4 -ErrorAction SilentlyContinue | Select-Object -First 1).IPAddress; \"$gw|$ip\" }";
    let Some(out) = run_hidden("powershell", &["-NoProfile", "-Command", ps]) else {
        return (None, None);
    };
    let line = out.trim();
    if line.is_empty() {
        return (None, None);
    }
    let parts: Vec<&str> = line.split('|').collect();
    let gw = parts.first().map(|s| s.trim().to_string()).filter(|s| !s.is_empty());
    let ip = parts.get(1).map(|s| s.trim().to_string()).filter(|s| !s.is_empty());
    (gw, ip)
}

fn sweep_subnet(base_ip: &str) -> Option<String> {
    let addr: Ipv4Addr = base_ip.parse().ok()?;
    let octets = addr.octets();
    let prefix = format!("{}.{}.{}.", octets[0], octets[1], octets[2]);
    let cidr = format!("{}.{}.{}.0/24", octets[0], octets[1], octets[2]);

    // Fast UDP poke on port 9 (discard) to populate Windows ARP cache across /24
    if let Ok(sock) = UdpSocket::bind("0.0.0.0:0") {
        let _ = sock.set_nonblocking(true);
        for host in 1..=254u8 {
            let target = format!("{prefix}{host}:9");
            let _ = sock.send_to(b"", &target);
        }
    }
    std::thread::sleep(Duration::from_millis(250));
    Some(cidr)
}

fn resolve_hostnames(ips: &[String]) -> HashMap<String, String> {
    let mut map = HashMap::new();
    if ips.is_empty() {
        return map;
    }
    let list = ips
        .iter()
        .take(48)
        .map(|ip| format!("'{ip}'"))
        .collect::<Vec<_>>()
        .join(",");
    let ps = format!(
        "@({list}) | ForEach-Object {{ try {{ $h = [System.Net.Dns]::GetHostEntry($_).HostName; if ($h -and $h -ne $_) {{ \"$_|$h\" }} }} catch {{}} }}"
    );
    if let Some(out) = run_hidden("powershell", &["-NoProfile", "-Command", &ps]) {
        for line in out.lines() {
            if let Some((ip, host)) = line.split_once('|') {
                let h = host.trim().to_string();
                if !h.is_empty() {
                    map.insert(ip.trim().to_string(), h);
                }
            }
        }
    }
    map
}

fn read_arp_devices() -> Vec<(String, String, String)> {
    let raw = run_hidden("arp", &["-a"]).unwrap_or_default();
    let mut out = Vec::new();
    let mut seen_macs = HashSet::new();

    for line in raw.lines() {
        let cols: Vec<&str> = line.split_whitespace().collect();
        if cols.len() < 3 {
            continue;
        }
        let ip = cols[0];
        if ip.parse::<Ipv4Addr>().is_err() {
            continue;
        }
        let mac = cols[1].to_ascii_lowercase().replace('-', ":");
        if mac.len() != 17 || !mac.contains(':') {
            continue;
        }
        if mac == "ff:ff:ff:ff:ff:ff"
            || mac.starts_with("01:00:5e:")
            || mac.starts_with("33:33:")
            || ip.ends_with(".255")
            || ip.starts_with("224.")
            || ip.starts_with("239.")
        {
            continue;
        }
        if seen_macs.insert(format!("{ip}|{mac}")) {
            out.push((ip.to_string(), mac, cols[2].to_string()));
        }
    }
    out
}

fn run_scan_internal(
    state: &LanScannerState,
    app: Option<&AppHandle>,
    do_sweep: bool,
) -> LanScanReport {
    let (gateway_ip, local_ip) = detect_gateway_and_local_ip();
    let subnet_cidr = if do_sweep {
        local_ip
            .as_deref()
            .or(gateway_ip.as_deref())
            .and_then(sweep_subnet)
    } else {
        local_ip
            .as_deref()
            .or(gateway_ip.as_deref())
            .and_then(|ip| ip.parse::<Ipv4Addr>().ok())
            .map(|a| {
                let o = a.octets();
                format!("{}.{}.{}.0/24", o[0], o[1], o[2])
            })
    };

    let raw_arp = read_arp_devices();
    let ips: Vec<String> = raw_arp.iter().map(|(ip, _, _)| ip.clone()).collect();
    let hostnames = if do_sweep {
        resolve_hostnames(&ips)
    } else {
        HashMap::new()
    };

    let now = Utc::now().to_rfc3339();
    let mut g = state.inner.lock().unwrap();

    // Auto-trust gateway on very first scan if baseline is empty
    if g.trusted_macs.is_empty() {
        if let Some(gw) = &gateway_ip {
            if let Some((_, mac, _)) = raw_arp.iter().find(|(ip, _, _)| ip == gw) {
                g.trusted_macs.insert(mac.clone(), Some("Default Gateway".to_string()));
            }
        }
    }

    let mut devices = Vec::new();
    for (ip, mac, entry_type) in raw_arp {
        let vendor = lookup_oui_vendor(&mac);
        let hostname = hostnames.get(&ip).cloned();
        let is_gateway = gateway_ip.as_deref() == Some(ip.as_str());
        let first_seen_at = g
            .first_seen
            .entry(mac.clone())
            .or_insert_with(|| now.clone())
            .clone();
        let trusted = g.trusted_macs.contains_key(&mac);
        let custom_label = g.trusted_macs.get(&mac).cloned().flatten();
        let open_ports = g.known_ports.get(&mac).cloned().unwrap_or_default();

        if !trusted && g.alerted_macs.insert(mac.clone()) {
            let msg = format!(
                "Unknown device {} ({}) [{}] detected on LAN{}.",
                ip,
                mac,
                vendor,
                hostname
                    .as_deref()
                    .map(|h| format!(" ({h})"))
                    .unwrap_or_default()
            );
            let alert = RogueDeviceAlert {
                id: format!("rogue-{}-{}", Utc::now().timestamp_millis(), mac),
                detected_at: now.clone(),
                ip: ip.clone(),
                mac: mac.clone(),
                vendor: vendor.clone(),
                hostname: hostname.clone(),
                message: msg.clone(),
            };
            g.alerts.insert(0, alert.clone());
            if let Some(app_handle) = app {
                crate::notify::notify(
                    app_handle,
                    crate::notify::Category::UnusualAccess,
                    &format!("rogue:{mac}"),
                    "Unknown LAN Device Detected",
                    &msg,
                );
                let _ = app_handle.emit("lan-scanner:rogue", &alert);
            }
        }

        devices.push(LanDevice {
            ip,
            mac,
            vendor,
            hostname,
            entry_type,
            is_gateway,
            trusted,
            custom_label,
            first_seen_at,
            last_seen_at: now.clone(),
            open_ports,
        });
    }

    if g.alerts.len() > 60 {
        g.alerts.truncate(60);
    }

    let unknown_devices = devices.iter().filter(|d| !d.trusted).count();
    let total_devices = devices.len();
    g.last_devices = devices.clone();
    g.last_scan_at = Some(now.clone());
    g.last_subnet = subnet_cidr.clone();
    g.last_gateway = gateway_ip.clone();
    state.save_locked(&g);

    LanScanReport {
        scanned_at: now,
        subnet_cidr,
        gateway_ip,
        monitor_enabled: g.monitor_enabled,
        total_devices,
        unknown_devices,
        devices,
        alerts: g.alerts.clone(),
    }
}

impl LanScannerState {
    pub fn load(app_data_dir: PathBuf) -> Self {
        let _ = fs::create_dir_all(&app_data_dir);
        let file_path = app_data_dir.join(STATE_FILE);
        let persisted: PersistedLanState = if file_path.exists() {
            fs::read_to_string(&file_path)
                .ok()
                .and_then(|s| serde_json::from_str(&s).ok())
                .unwrap_or_default()
        } else {
            PersistedLanState::default()
        };
        Self {
            file_path,
            inner: Arc::new(Mutex::new(persisted)),
        }
    }

    fn save_locked(&self, data: &PersistedLanState) {
        if let Ok(json) = serde_json::to_string_pretty(data) {
            let _ = fs::write(&self.file_path, json);
        }
    }

    pub fn start_monitor(&self, app: AppHandle) {
        let inner = Arc::clone(&self.inner);
        let file_path = self.file_path.clone();
        std::thread::spawn(move || {
            let shadow = LanScannerState { file_path, inner };
            loop {
                std::thread::sleep(Duration::from_secs(60));
                let enabled = shadow
                    .inner
                    .lock()
                    .map(|g| g.monitor_enabled)
                    .unwrap_or(false);
                if enabled {
                    let _ = run_scan_internal(&shadow, Some(&app), false);
                }
            }
        });
    }
}

#[tauri::command]
pub fn get_lan_scanner_status(state: State<'_, LanScannerState>) -> Result<LanScanReport> {
    let g = state
        .inner
        .lock()
        .map_err(|_| YeCryptError::InvalidKey("Failed to read LAN scanner state".into()))?;
    let unknown_devices = g.last_devices.iter().filter(|d| !d.trusted).count();
    Ok(LanScanReport {
        scanned_at: g
            .last_scan_at
            .clone()
            .unwrap_or_else(|| Utc::now().to_rfc3339()),
        subnet_cidr: g.last_subnet.clone(),
        gateway_ip: g.last_gateway.clone(),
        monitor_enabled: g.monitor_enabled,
        total_devices: g.last_devices.len(),
        unknown_devices,
        devices: g.last_devices.clone(),
        alerts: g.alerts.clone(),
    })
}

#[tauri::command]
pub async fn scan_lan_devices(
    app: AppHandle,
    state: State<'_, LanScannerState>,
) -> Result<LanScanReport> {
    let inner = Arc::clone(&state.inner);
    let file_path = state.file_path.clone();
    tauri::async_runtime::spawn_blocking(move || {
        let shadow = LanScannerState { file_path, inner };
        run_scan_internal(&shadow, Some(&app), true)
    })
    .await
    .map_err(|e| YeCryptError::InvalidPath(e.to_string()))
}

#[tauri::command]
pub fn set_lan_monitor(state: State<'_, LanScannerState>, enabled: bool) -> Result<bool> {
    let mut g = state
        .inner
        .lock()
        .map_err(|_| YeCryptError::InvalidKey("Failed to update LAN monitor".into()))?;
    g.monitor_enabled = enabled;
    state.save_locked(&g);
    Ok(enabled)
}

#[tauri::command]
pub fn trust_lan_device(
    state: State<'_, LanScannerState>,
    mac: String,
    trusted: bool,
    label: Option<String>,
) -> Result<LanScanReport> {
    let mut g = state
        .inner
        .lock()
        .map_err(|_| YeCryptError::InvalidKey("Failed to update LAN device trust".into()))?;
    let mac_norm = mac.to_ascii_lowercase();
    if trusted {
        let lbl = label.map(|s| s.trim().to_string()).filter(|s| !s.is_empty());
        g.trusted_macs.insert(mac_norm.clone(), lbl.clone());
        for d in &mut g.last_devices {
            if d.mac == mac_norm {
                d.trusted = true;
                d.custom_label = lbl.clone();
            }
        }
    } else {
        g.trusted_macs.remove(&mac_norm);
        for d in &mut g.last_devices {
            if d.mac == mac_norm {
                d.trusted = false;
                d.custom_label = None;
            }
        }
    }
    state.save_locked(&g);
    let unknown_devices = g.last_devices.iter().filter(|d| !d.trusted).count();
    Ok(LanScanReport {
        scanned_at: g
            .last_scan_at
            .clone()
            .unwrap_or_else(|| Utc::now().to_rfc3339()),
        subnet_cidr: g.last_subnet.clone(),
        gateway_ip: g.last_gateway.clone(),
        monitor_enabled: g.monitor_enabled,
        total_devices: g.last_devices.len(),
        unknown_devices,
        devices: g.last_devices.clone(),
        alerts: g.alerts.clone(),
    })
}

#[tauri::command]
pub fn trust_all_lan_devices(state: State<'_, LanScannerState>) -> Result<LanScanReport> {
    let mut g = state
        .inner
        .lock()
        .map_err(|_| YeCryptError::InvalidKey("Failed to trust LAN baseline".into()))?;
    let items: Vec<(String, Option<String>)> = g
        .last_devices
        .iter()
        .map(|d| (d.mac.clone(), d.custom_label.clone().or_else(|| d.hostname.clone())))
        .collect();
    for (mac, lbl) in items {
        g.trusted_macs.entry(mac).or_insert(lbl);
    }
    for d in &mut g.last_devices {
        d.trusted = true;
    }
    state.save_locked(&g);
    Ok(LanScanReport {
        scanned_at: g
            .last_scan_at
            .clone()
            .unwrap_or_else(|| Utc::now().to_rfc3339()),
        subnet_cidr: g.last_subnet.clone(),
        gateway_ip: g.last_gateway.clone(),
        monitor_enabled: g.monitor_enabled,
        total_devices: g.last_devices.len(),
        unknown_devices: 0,
        devices: g.last_devices.clone(),
        alerts: g.alerts.clone(),
    })
}

#[tauri::command]
pub async fn scan_lan_device_ports(
    state: State<'_, LanScannerState>,
    ip: String,
    mac: Option<String>,
) -> Result<Vec<LanOpenPort>> {
    let parsed: Ipv4Addr = ip
        .trim()
        .parse()
        .map_err(|_| YeCryptError::InvalidFormat(format!("Invalid IPv4 address: {ip}")))?;

    let open = tauri::async_runtime::spawn_blocking(move || {
        let mut results = Vec::new();
        let handles: Vec<_> = COMMON_PORTS
            .iter()
            .map(|&(port, service, note)| {
                std::thread::spawn(move || {
                    let addr = SocketAddr::from((parsed, port));
                    if TcpStream::connect_timeout(&addr, Duration::from_millis(280)).is_ok() {
                        let risk = match port {
                            21 | 23 | 139 | 445 | 3389 | 5900 | 6379 => "High",
                            80 | 554 | 1433 | 1883 | 3306 | 5432 | 8080 => "Medium",
                            _ => "Low",
                        };
                        Some(LanOpenPort {
                            port,
                            service: service.to_string(),
                            note: note.to_string(),
                            risk: risk.to_string(),
                        })
                    } else {
                        None
                    }
                })
            })
            .collect();

        for h in handles {
            if let Ok(Some(item)) = h.join() {
                results.push(item);
            }
        }
        results.sort_by_key(|p| p.port);
        results
    })
    .await
    .map_err(|e| YeCryptError::InvalidPath(e.to_string()))?;

    if let Some(m) = mac.map(|s| s.to_ascii_lowercase()) {
        if let Ok(mut g) = state.inner.lock() {
            g.known_ports.insert(m.clone(), open.clone());
            for d in &mut g.last_devices {
                if d.mac == m {
                    d.open_ports = open.clone();
                }
            }
            state.save_locked(&g);
        }
    }

    Ok(open)
}

#[tauri::command]
pub fn clear_lan_alerts(state: State<'_, LanScannerState>) -> Result<()> {
    let mut g = state
        .inner
        .lock()
        .map_err(|_| YeCryptError::InvalidKey("Failed to clear LAN alerts".into()))?;
    g.alerts.clear();
    g.alerted_macs.clear();
    state.save_locked(&g);
    Ok(())
}
