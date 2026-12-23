//! Wi-Fi, DNS Encryption (DoH/DoT), and Local ARP Spoofing Security Audit.

use std::collections::HashMap;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Mutex;
use std::time::Duration;

use serde::Serialize;
use tauri::{AppHandle, Manager, State};

use crate::error::{Result, YeCryptError};

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct WifiSecurityInfo {
    pub connected: bool,
    pub interface_name: String,
    pub ssid: String,
    pub bssid: String,
    pub authentication: String,
    pub cipher: String,
    pub radio_type: String,
    pub signal_percent: Option<u32>,
    pub security_level: String, // "secure" | "weak" | "open" | "disconnected"
    pub summary: String,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct DnsEncryptionInfo {
    pub servers: Vec<String>,
    pub doh_configured_servers: Vec<String>,
    pub auto_doh_enabled: bool,
    pub known_encrypted_provider: Option<String>,
    pub status: String, // "encrypted" | "capable" | "plaintext" | "unknown"
    pub summary: String,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ArpEntry {
    pub ip: String,
    pub mac: String,
    pub entry_type: String,
    pub is_gateway: bool,
    pub duplicate_mac: bool,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ArpAlert {
    pub id: String,
    pub detected_at: String,
    pub gateway_ip: String,
    pub expected_mac: String,
    pub observed_mac: String,
    pub message: String,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct NetworkAuditReport {
    pub scanned_at: String,
    pub wifi: WifiSecurityInfo,
    pub dns: DnsEncryptionInfo,
    pub gateway_ip: Option<String>,
    pub gateway_mac: Option<String>,
    pub pinned_gateway_ip: Option<String>,
    pub pinned_gateway_mac: Option<String>,
    pub arp_monitor_enabled: bool,
    pub duplicate_mac_detected: bool,
    pub arp_entries: Vec<ArpEntry>,
    pub alerts: Vec<ArpAlert>,
}

pub struct NetworkAuditState {
    pinned_gateway: Mutex<Option<(String, String)>>, // (ip, mac)
    alerts: Mutex<Vec<ArpAlert>>,
    monitor_enabled: AtomicBool,
}

impl Default for NetworkAuditState {
    fn default() -> Self {
        Self {
            pinned_gateway: Mutex::new(None),
            alerts: Mutex::new(Vec::new()),
            monitor_enabled: AtomicBool::new(true),
        }
    }
}

fn run_hidden_cmd(program: &str, args: &[&str]) -> Option<String> {
    let mut cmd = std::process::Command::new(program);
    cmd.args(args);
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        cmd.creation_flags(0x08000000);
    }
    let out = cmd.output().ok()?;
    let mut text = String::from_utf8_lossy(&out.stdout).to_string();
    if text.trim().is_empty() {
        text = String::from_utf8_lossy(&out.stderr).to_string();
    }
    Some(text)
}

fn inspect_wifi() -> WifiSecurityInfo {
    let raw = run_hidden_cmd("netsh", &["wlan", "show", "interfaces"]).unwrap_or_default();
    let mut iface = String::new();
    let mut state = String::new();
    let mut ssid = String::new();
    let mut bssid = String::new();
    let mut auth = String::new();
    let mut cipher = String::new();
    let mut radio = String::new();
    let mut signal: Option<u32> = None;

    for line in raw.lines() {
        let Some((k, v)) = line.split_once(':') else {
            continue;
        };
        let key = k.trim().to_ascii_lowercase();
        let val = v.trim().to_string();
        if key == "name" || key == "nome" {
            if iface.is_empty() {
                iface = val;
            }
        } else if key == "state" || key == "estado" {
            state = val;
        } else if key == "ssid" {
            ssid = val;
        } else if key == "ap bssid" || key == "bssid" {
            bssid = val;
        } else if key.starts_with("authentication") || key.starts_with("autentica") {
            auth = val;
        } else if key.starts_with("cipher") || key.starts_with("codifica") {
            cipher = val;
        } else if key.starts_with("radio type") || key.starts_with("tipo de r") {
            radio = val;
        } else if key.starts_with("signal") || key.starts_with("sinal") {
            let digits: String = val.chars().take_while(|c| c.is_ascii_digit()).collect();
            signal = digits.parse::<u32>().ok();
        }
    }

    let state_l = state.to_ascii_lowercase();
    let connected = !ssid.is_empty()
        && (state_l.contains("connected") || state_l.contains("conectado"))
        && !state_l.contains("disconnected")
        && !state_l.contains("desconectado");

    if !connected {
        return WifiSecurityInfo {
            connected: false,
            interface_name: iface,
            ssid: String::new(),
            bssid: String::new(),
            authentication: String::new(),
            cipher: String::new(),
            radio_type: String::new(),
            signal_percent: None,
            security_level: "disconnected".into(),
            summary: "No active Wi-Fi connection (using Ethernet or offline).".into(),
        };
    }

    let auth_l = auth.to_ascii_lowercase();
    let cipher_l = cipher.to_ascii_lowercase();
    let (security_level, summary) = if auth_l.contains("open")
        || auth_l.contains("abert")
        || cipher_l == "none"
        || cipher_l == "nenhum"
    {
        (
            "open",
            "Open Wi-Fi network without encryption — local traffic can be sniffed.",
        )
    } else if auth_l.contains("wep") || cipher_l.contains("wep") || cipher_l.contains("tkip") {
        (
            "weak",
            "Legacy WEP/TKIP Wi-Fi encryption detected — vulnerable to key recovery.",
        )
    } else if auth_l.contains("wpa3") {
        (
            "secure",
            "Protected with modern WPA3 encryption (SAE / GCMP / CCMP).",
        )
    } else if auth_l.contains("wpa2") && (cipher_l.contains("ccmp") || cipher_l.contains("gcmp")) {
        ("secure", "Protected with WPA2-AES (CCMP) encryption.")
    } else {
        ("weak", "Weak or unrecognized Wi-Fi authentication/cipher.")
    };

    WifiSecurityInfo {
        connected: true,
        interface_name: iface,
        ssid,
        bssid,
        authentication: auth,
        cipher,
        radio_type: radio,
        signal_percent: signal,
        security_level: security_level.into(),
        summary: summary.into(),
    }
}

fn known_doh_provider(ip: &str) -> Option<&'static str> {
    match ip {
        "1.1.1.1" | "1.0.0.1" | "1.1.1.2" | "1.0.0.2" | "1.1.1.3" | "1.0.0.3" => {
            Some("Cloudflare DNS (DoH/DoT supported)")
        }
        "9.9.9.9" | "149.112.112.112" | "9.9.9.11" | "149.112.112.11" => {
            Some("Quad9 DNS (DoH/DoT supported)")
        }
        "8.8.8.8" | "8.8.4.4" => Some("Google Public DNS (DoH/DoT supported)"),
        "94.140.14.14" | "94.140.15.15" => Some("AdGuard DNS (DoH/DoT supported)"),
        "45.90.28.0" | "45.90.30.0" => Some("NextDNS (DoH/DoT supported)"),
        "76.76.2.0" | "76.76.10.0" => Some("Control D (DoH/DoT supported)"),
        _ => None,
    }
}

fn is_ipv4_str(s: &str) -> bool {
    let parts: Vec<&str> = s.split('.').collect();
    parts.len() == 4 && parts.iter().all(|p| p.parse::<u8>().is_ok())
}

fn inspect_dns() -> DnsEncryptionInfo {
    let dns_raw = run_hidden_cmd("netsh", &["interface", "ip", "show", "dnsservers"]).unwrap_or_default();
    let mut servers = Vec::new();
    for token in dns_raw.split_whitespace() {
        let clean = token.trim_matches(|c: char| !c.is_ascii_digit() && c != '.');
        if is_ipv4_str(clean) && !servers.contains(&clean.to_string()) {
            servers.push(clean.to_string());
        }
    }

    let enc_raw = run_hidden_cmd("netsh", &["dns", "show", "encryption"]).unwrap_or_default();
    let mut doh_servers = Vec::new();
    let mut auto_doh_enabled = false;
    for line in enc_raw.lines() {
        let l = line.trim();
        let ll = l.to_ascii_lowercase();
        if (ll.contains("doh") || ll.contains("dns-over-https")) && (ll.contains("auto") || ll.contains("yes") || ll.contains("sim") || ll.contains("enabled")) {
            auto_doh_enabled = true;
        }
        for tok in l.split_whitespace() {
            let clean = tok.trim_matches(|c: char| !c.is_ascii_digit() && c != '.');
            if is_ipv4_str(clean) && !doh_servers.contains(&clean.to_string()) {
                doh_servers.push(clean.to_string());
            }
        }
    }

    let matching_doh = servers.iter().any(|s| doh_servers.contains(s));
    let known = servers.iter().find_map(|s| known_doh_provider(s)).map(String::from);

    let (status, summary) = if servers.is_empty() {
        ("unknown", "No IPv4 DNS servers detected.")
    } else if matching_doh || auto_doh_enabled && known.is_some() {
        (
            "encrypted",
            "DNS-over-HTTPS (DoH) encryption is active for your configured resolver.",
        )
    } else if known.is_some() {
        (
            "capable",
            "Resolver supports DoH/DoT, but Windows DoH encryption was not explicitly confirmed.",
        )
    } else {
        (
            "plaintext",
            "Using router/ISP DNS over plaintext UDP/TCP (port 53) without DoH encryption.",
        )
    };

    DnsEncryptionInfo {
        servers,
        doh_configured_servers: doh_servers,
        auto_doh_enabled,
        known_encrypted_provider: known,
        status: status.into(),
        summary: summary.into(),
    }
}

fn default_gateway_ipv4() -> Option<String> {
    let raw = run_hidden_cmd("route", &["print", "0.0.0.0"])?;
    for line in raw.lines() {
        let cols: Vec<&str> = line.split_whitespace().collect();
        if cols.len() >= 4 && cols[0] == "0.0.0.0" && cols[1] == "0.0.0.0" && is_ipv4_str(cols[2]) {
            return Some(cols[2].to_string());
        }
    }
    None
}

fn read_arp_table(gateway_ip: Option<&str>) -> (Vec<ArpEntry>, bool) {
    let raw = run_hidden_cmd("arp", &["-a"]).unwrap_or_default();
    let mut entries = Vec::new();
    let mut mac_counts: HashMap<String, usize> = HashMap::new();

    for line in raw.lines() {
        let cols: Vec<&str> = line.split_whitespace().collect();
        if cols.len() >= 3 && is_ipv4_str(cols[0]) {
            let ip = cols[0].to_string();
            let mac = cols[1].to_ascii_lowercase().replace('-', ":");
            let raw_type = cols[2].to_ascii_lowercase();
            let entry_type = if raw_type.starts_with("din") || raw_type.starts_with("dyn") {
                "Dynamic".to_string()
            } else if raw_type.starts_with("est") || raw_type.starts_with("sta") {
                "Static".to_string()
            } else {
                cols[2].to_string()
            };
            if mac == "ff:ff:ff:ff:ff:ff" || mac.starts_with("01:00:5e:") || mac.starts_with("33:33:") {
                continue;
            }
            *mac_counts.entry(mac.clone()).or_insert(0) += 1;
            let is_gateway = gateway_ip.is_some_and(|gw| gw == ip);
            entries.push(ArpEntry {
                ip,
                mac,
                entry_type,
                is_gateway,
                duplicate_mac: false,
            });
        }
    }

    let mut dup_found = false;
    for e in &mut entries {
        if mac_counts.get(&e.mac).copied().unwrap_or(0) > 1 {
            e.duplicate_mac = true;
            dup_found = true;
        }
    }
    (entries, dup_found)
}

fn check_gateway_arp(
    state: &NetworkAuditState,
    app: Option<&AppHandle>,
) -> (Option<String>, Option<String>, Option<(String, String)>, Vec<ArpEntry>, bool) {
    let gw_ip = default_gateway_ipv4();
    let (entries, dup_found) = read_arp_table(gw_ip.as_deref());
    let gw_mac = gw_ip
        .as_ref()
        .and_then(|ip| entries.iter().find(|e| &e.ip == ip).map(|e| e.mac.clone()));

    let mut pinned_snapshot = None;
    if let (Some(ip), Some(mac)) = (gw_ip.as_ref(), gw_mac.as_ref()) {
        if let Ok(mut pinned) = state.pinned_gateway.lock() {
            match pinned.as_ref() {
                None => {
                    *pinned = Some((ip.clone(), mac.clone()));
                }
                Some((prev_ip, prev_mac)) if prev_ip == ip && prev_mac != mac => {
                    let alert = ArpAlert {
                        id: format!("arp-{}", chrono::Utc::now().timestamp_millis()),
                        detected_at: chrono::Local::now().format("%Y-%m-%d %H:%M:%S").to_string(),
                        gateway_ip: ip.clone(),
                        expected_mac: prev_mac.clone(),
                        observed_mac: mac.clone(),
                        message: format!(
                            "Gateway {ip} MAC address changed from {prev_mac} to {mac} (possible ARP spoofing)."
                        ),
                    };
                    if let Ok(mut alerts) = state.alerts.lock() {
                        alerts.insert(0, alert.clone());
                        if alerts.len() > 50 {
                            alerts.truncate(50);
                        }
                    }
                    if let Some(app_handle) = app {
                        crate::notify::notify(
                            app_handle,
                            crate::notify::Category::PortAlert,
                            &format!("arp-spoof:{ip}:{mac}"),
                            "Possible ARP Spoofing Detected",
                            &format!(
                                "Default gateway ({ip}) MAC changed from {prev_mac} to {mac}."
                            ),
                        );
                    }
                    *pinned = Some((ip.clone(), mac.clone()));
                }
                Some((prev_ip, _)) if prev_ip != ip => {
                    // Switched network / gateway IP
                    *pinned = Some((ip.clone(), mac.clone()));
                }
                _ => {}
            }
            pinned_snapshot = pinned.clone();
        }
    } else if let Ok(pinned) = state.pinned_gateway.lock() {
        pinned_snapshot = pinned.clone();
    }

    (gw_ip, gw_mac, pinned_snapshot, entries, dup_found)
}

pub fn spawn_monitor(app: AppHandle) {
    std::thread::spawn(move || loop {
        std::thread::sleep(Duration::from_secs(15));
        let Some(state) = app.try_state::<NetworkAuditState>() else {
            continue;
        };
        if !state.monitor_enabled.load(Ordering::Relaxed) {
            continue;
        }
        let _ = check_gateway_arp(&state, Some(&app));
    });
}

#[tauri::command]
pub async fn run_network_security_audit(app: AppHandle) -> Result<NetworkAuditReport> {
    tauri::async_runtime::spawn_blocking(move || {
        let state = app
            .try_state::<NetworkAuditState>()
            .ok_or_else(|| YeCryptError::InvalidPath("Network audit state not initialized.".into()))?;
        let wifi = inspect_wifi();
        let dns = inspect_dns();
        let (gateway_ip, gateway_mac, pinned, arp_entries, duplicate_mac_detected) =
            check_gateway_arp(&state, Some(&app));
        let alerts = state.alerts.lock().map(|a| a.clone()).unwrap_or_default();

        Ok(NetworkAuditReport {
            scanned_at: chrono::Local::now().format("%Y-%m-%d %H:%M:%S").to_string(),
            wifi,
            dns,
            gateway_ip,
            gateway_mac,
            pinned_gateway_ip: pinned.as_ref().map(|(ip, _)| ip.clone()),
            pinned_gateway_mac: pinned.map(|(_, mac)| mac),
            arp_monitor_enabled: state.monitor_enabled.load(Ordering::Relaxed),
            duplicate_mac_detected,
            arp_entries,
            alerts,
        })
    })
    .await
    .map_err(|e| YeCryptError::InvalidPath(e.to_string()))?
}

#[tauri::command]
pub fn set_arp_monitor(state: State<'_, NetworkAuditState>, enabled: bool) -> bool {
    state.monitor_enabled.store(enabled, Ordering::Relaxed);
    enabled
}

#[tauri::command]
pub fn reset_gateway_pin(state: State<'_, NetworkAuditState>) {
    if let Ok(mut p) = state.pinned_gateway.lock() {
        *p = None;
    }
    if let Ok(mut a) = state.alerts.lock() {
        a.clear();
    }
}
