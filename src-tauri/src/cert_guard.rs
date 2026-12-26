//! TLS/SSL Certificate Inspector & Expiry Monitor.
//!
//! Inspects `.pem`, `.crt`, `.cer`, `.der`, `.pfx`/`.p12` files and live HTTPS
//! endpoints (trust chain, signature/key algorithm, SANs, SHA-256 fingerprint,
//! validity window) and integrates expiring certificates with Notification Center
//! and Rotation Reminders.

use std::fs;
use std::path::{Path, PathBuf};
use std::sync::Mutex;
use std::time::Duration;

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use tauri::{AppHandle, Manager, State};

use crate::error::{Result, YeCryptError};
use crate::rotation::{KeyRotationItem, RotationPolicy, RotationState};

const STATE_FILE: &str = "cert-monitor.json";

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CertChainItem {
    pub subject: String,
    pub issuer: String,
    pub sha256: String,
    pub not_after: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CertInfo {
    pub target: String,
    pub kind: String, // "https" | "file"
    pub subject: String,
    pub issuer: String,
    pub serial_number: String,
    pub sha256_fingerprint: String,
    pub thumbprint_sha1: String,
    pub signature_algorithm: String,
    pub public_key_algo: String,
    pub key_bits: u32,
    pub not_before: String,
    pub not_after: String,
    pub days_remaining: i64,
    pub chain_trusted: bool,
    pub chain_status: String,
    pub sans: Vec<String>,
    pub chain: Vec<CertChainItem>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct MonitoredCert {
    pub id: String,
    pub label: String,
    pub target: String,
    pub kind: String, // "https" | "file"
    pub last_checked_at: String,
    pub info: CertInfo,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
struct CertMonitorPersisted {
    enabled: bool,
    warn_days: i64,
    last_check_unix: i64,
    last_check_at: Option<String>,
    certs: Vec<MonitoredCert>,
}

impl Default for CertMonitorPersisted {
    fn default() -> Self {
        Self {
            enabled: true,
            warn_days: 30,
            last_check_unix: 0,
            last_check_at: None,
            certs: Vec::new(),
        }
    }
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct CertMonitorStatus {
    pub enabled: bool,
    pub warn_days: i64,
    pub last_check_at: Option<String>,
    pub certs: Vec<MonitoredCert>,
}

pub struct CertGuardState {
    path: PathBuf,
    inner: Mutex<CertMonitorPersisted>,
}

impl CertGuardState {
    pub fn load(dir: PathBuf) -> Self {
        let path = dir.join(STATE_FILE);
        let data: CertMonitorPersisted = fs::read_to_string(&path)
            .ok()
            .and_then(|s| serde_json::from_str(&s).ok())
            .unwrap_or_default();
        Self {
            path,
            inner: Mutex::new(data),
        }
    }

    fn save_locked(&self, data: &CertMonitorPersisted) {
        if let Some(parent) = self.path.parent() {
            let _ = fs::create_dir_all(parent);
        }
        if let Ok(json) = serde_json::to_string_pretty(data) {
            let _ = fs::write(&self.path, json);
        }
    }

    fn status(&self) -> CertMonitorStatus {
        let g = self.inner.lock().map(|d| d.clone()).unwrap_or_default();
        CertMonitorStatus {
            enabled: g.enabled,
            warn_days: g.warn_days,
            last_check_at: g.last_check_at,
            certs: g.certs,
        }
    }
}

pub(crate) fn rotation_items(app_data_dir: &Path, policy: &RotationPolicy) -> Vec<KeyRotationItem> {
    let path = app_data_dir.join(STATE_FILE);
    let Ok(raw) = fs::read_to_string(&path) else {
        return Vec::new();
    };
    let Ok(data) = serde_json::from_str::<CertMonitorPersisted>(&raw) else {
        return Vec::new();
    };
    let now = Utc::now();
    let warn = data.warn_days.max(policy.warn_before_days as i64);

    data.certs
        .into_iter()
        .map(|c| {
            let days_left = DateTime::parse_from_rfc3339(&c.info.not_after)
                .map(|dt| (dt.with_timezone(&Utc) - now).num_days())
                .unwrap_or(c.info.days_remaining);
            let snooze_key = format!("tls:{}", c.id);
            let snoozed_until = policy
                .snoozed_until
                .get(&snooze_key)
                .and_then(|s| DateTime::parse_from_rfc3339(s).ok())
                .filter(|dt| dt.with_timezone(&Utc) > now)
                .map(|dt| dt.to_rfc3339());
            let state = if snoozed_until.is_some() {
                RotationState::Snoozed
            } else if days_left <= 0 {
                RotationState::Overdue
            } else if days_left <= warn {
                RotationState::Soon
            } else {
                RotationState::Ok
            };

            KeyRotationItem {
                id: snooze_key,
                kind: "tls".into(),
                label: format!("{} ({})", c.label, c.kind.to_uppercase()),
                algorithm: format!("{} ({}b)", c.info.public_key_algo, c.info.key_bits),
                created_at: c.info.not_before.clone(),
                age_days: 0,
                due_in_days: days_left,
                state,
                snoozed_until,
                passwords_using: 0,
            }
        })
        .collect()
}

fn parse_https_host_port(raw: &str) -> Result<(String, u16)> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err(YeCryptError::InvalidPath("Endpoint cannot be empty.".into()));
    }
    let no_scheme = trimmed
        .strip_prefix("https://")
        .or_else(|| trimmed.strip_prefix("http://"))
        .unwrap_or(trimmed);
    let authority = no_scheme.split(['/', '?', '#']).next().unwrap_or("").trim();
    if authority.is_empty() {
        return Err(YeCryptError::InvalidPath("Invalid HTTPS endpoint.".into()));
    }
    if let Some((h, p_str)) = authority.rsplit_once(':') {
        if let Ok(port) = p_str.parse::<u16>() {
            return Ok((h.trim_matches(['[', ']']).to_string(), port));
        }
    }
    Ok((authority.trim_matches(['[', ']']).to_string(), 443))
}

#[cfg(windows)]
fn ps_inspect_cert(ps_script: &str, target: &str, kind: &str) -> Result<CertInfo> {
    use std::os::windows::process::CommandExt;
    const CREATE_NO_WINDOW: u32 = 0x08000000;

    let out = std::process::Command::new("powershell.exe")
        .args(["-NoProfile", "-NonInteractive", "-Command", ps_script])
        .creation_flags(CREATE_NO_WINDOW)
        .output()
        .map_err(|e| YeCryptError::InvalidPath(format!("PowerShell failed: {e}")))?;

    if !out.status.success() {
        let err = String::from_utf8_lossy(&out.stderr).trim().to_string();
        return Err(YeCryptError::InvalidPath(if err.is_empty() {
            format!("Failed to inspect certificate: {target}")
        } else {
            err
        }));
    }

    let raw = String::from_utf8_lossy(&out.stdout);
    let val: serde_json::Value = serde_json::from_str(raw.trim()).map_err(|e| {
        YeCryptError::InvalidFormat(format!("Failed to parse certificate metadata: {e}"))
    })?;

    if let Some(err) = val.get("error").and_then(|v| v.as_str()).filter(|s| !s.is_empty()) {
        return Err(YeCryptError::InvalidPath(err.to_string()));
    }

    let not_after = val["notAfter"].as_str().unwrap_or("").to_string();
    let days_remaining = DateTime::parse_from_rfc3339(&not_after)
        .map(|dt| (dt.with_timezone(&Utc) - Utc::now()).num_days())
        .unwrap_or_else(|_| val["daysRemaining"].as_i64().unwrap_or(0));

    let sans = val["sans"]
        .as_array()
        .map(|arr| {
            arr.iter()
                .filter_map(|v| v.as_str().map(|s| s.to_string()))
                .collect()
        })
        .unwrap_or_default();

    let chain = val["chain"]
        .as_array()
        .map(|arr| {
            arr.iter()
                .map(|c| CertChainItem {
                    subject: c["subject"].as_str().unwrap_or("").to_string(),
                    issuer: c["issuer"].as_str().unwrap_or("").to_string(),
                    sha256: c["sha256"].as_str().unwrap_or("").to_string(),
                    not_after: c["notAfter"].as_str().unwrap_or("").to_string(),
                })
                .collect()
        })
        .unwrap_or_default();

    Ok(CertInfo {
        target: target.to_string(),
        kind: kind.to_string(),
        subject: val["subject"].as_str().unwrap_or("").to_string(),
        issuer: val["issuer"].as_str().unwrap_or("").to_string(),
        serial_number: val["serialNumber"].as_str().unwrap_or("").to_string(),
        sha256_fingerprint: val["sha256"].as_str().unwrap_or("").to_string(),
        thumbprint_sha1: val["thumbprint"].as_str().unwrap_or("").to_string(),
        signature_algorithm: val["sigAlgo"].as_str().unwrap_or("").to_string(),
        public_key_algo: val["pubAlgo"].as_str().unwrap_or("").to_string(),
        key_bits: val["keyBits"].as_u64().unwrap_or(0) as u32,
        not_before: val["notBefore"].as_str().unwrap_or("").to_string(),
        not_after,
        days_remaining,
        chain_trusted: val["chainTrusted"].as_bool().unwrap_or(false),
        chain_status: val["chainStatus"].as_str().unwrap_or("Unknown").to_string(),
        sans,
        chain,
    })
}

#[cfg(windows)]
fn ps_cert_extract_helper() -> &'static str {
    r#"
function Format-CertInfo($cert, $chainTrustedOverride) {
  $sha = [System.Security.Cryptography.HashAlgorithmName]::SHA256
  $fp = ($cert.GetCertHash($sha) | ForEach-Object { $_.ToString('x2') }) -join ''
  $chain = New-Object System.Security.Cryptography.X509Certificates.X509Chain
  $chain.ChainPolicy.RevocationMode = [System.Security.Cryptography.X509Certificates.X509RevocationMode]::NoCheck
  $ok = $chain.Build($cert)
  $statusText = if ($ok) { 'Trusted' } else { ($chain.ChainStatus | ForEach-Object { $_.Status.ToString() }) -join ', ' }
  $chainItems = @()
  foreach ($el in $chain.ChainElements) {
    $efp = ($el.Certificate.GetCertHash($sha) | ForEach-Object { $_.ToString('x2') }) -join ''
    $chainItems += [PSCustomObject]@{
      subject = $el.Certificate.Subject
      issuer = $el.Certificate.Issuer
      sha256 = $efp
      notAfter = $el.Certificate.NotAfter.ToUniversalTime().ToString('yyyy-MM-ddTHH:mm:ssZ')
    }
  }
  $sans = @()
  foreach ($ext in $cert.Extensions) {
    if ($ext.Oid.Value -eq '2.5.29.17') {
      $fmt = $ext.Format($true)
      foreach ($ln in ($fmt -split "`r?`n")) {
        $t = $ln.Trim()
        if ($t) { $sans += $t }
      }
    }
  }
  $bits = 0
  try { $bits = $cert.PublicKey.Key.KeySize } catch {
    try { $bits = $cert.GetRSAPublicKey().KeySize } catch {
      try { $bits = $cert.GetECDsaPublicKey().KeySize } catch {}
    }
  }
  [PSCustomObject]@{
    error = ''
    subject = $cert.Subject
    issuer = $cert.Issuer
    serialNumber = $cert.SerialNumber
    sha256 = $fp
    thumbprint = $cert.Thumbprint
    sigAlgo = $cert.SignatureAlgorithm.FriendlyName
    pubAlgo = $cert.PublicKey.Oid.FriendlyName
    keyBits = [int]$bits
    notBefore = $cert.NotBefore.ToUniversalTime().ToString('yyyy-MM-ddTHH:mm:ssZ')
    notAfter = $cert.NotAfter.ToUniversalTime().ToString('yyyy-MM-ddTHH:mm:ssZ')
    daysRemaining = [int][Math]::Floor(($cert.NotAfter.ToUniversalTime() - [DateTime]::UtcNow).TotalDays)
    chainTrusted = [bool]$ok
    chainStatus = if ($statusText) { $statusText } else { 'Untrusted' }
    sans = $sans
    chain = $chainItems
  }
}
"#
}

#[cfg(windows)]
fn inspect_https_sync(endpoint: &str) -> Result<CertInfo> {
    let (host, port) = parse_https_host_port(endpoint)?;
    let host_esc = host.replace('\'', "''");
    let helper = ps_cert_extract_helper();
    let ps = format!(
        r#"$ErrorActionPreference='Stop'
{helper}
try {{
  $tcp = New-Object System.Net.Sockets.TcpClient
  $iar = $tcp.BeginConnect('{host_esc}', {port}, $null, $null)
  if (-not $iar.AsyncWaitHandle.WaitOne(7000, $false)) {{ throw 'TCP connection timed out' }}
  $tcp.EndConnect($iar)
  $cb = [System.Net.Security.RemoteCertificateValidationCallback]{{ param($s,$c,$ch,$e) return $true }}
  $ssl = New-Object System.Net.Security.SslStream($tcp.GetStream(), $false, $cb)
  $ssl.AuthenticateAsClient('{host_esc}')
  $cert = New-Object System.Security.Cryptography.X509Certificates.X509Certificate2($ssl.RemoteCertificate)
  $res = Format-CertInfo $cert $null
  $ssl.Close(); $tcp.Close()
  $res | ConvertTo-Json -Depth 5 -Compress
}} catch {{
  [PSCustomObject]@{{ error = $_.Exception.Message }} | ConvertTo-Json -Compress
}}"#
    );
    ps_inspect_cert(&ps, &format!("{host}:{port}"), "https")
}

#[cfg(windows)]
fn inspect_file_sync(path: &str, pfx_password: Option<&str>) -> Result<CertInfo> {
    let p = Path::new(path);
    if !p.is_file() {
        return Err(YeCryptError::InvalidPath(format!(
            "Certificate file not found: {path}"
        )));
    }
    let path_esc = path.replace('\'', "''");
    let pw_esc = pfx_password.unwrap_or("").replace('\'', "''");
    let helper = ps_cert_extract_helper();
    let ps = format!(
        r#"$ErrorActionPreference='Stop'
{helper}
try {{
  $pw = '{pw_esc}'
  $cert = if ($pw) {{
    New-Object System.Security.Cryptography.X509Certificates.X509Certificate2('{path_esc}', $pw)
  }} else {{
    New-Object System.Security.Cryptography.X509Certificates.X509Certificate2('{path_esc}')
  }}
  $res = Format-CertInfo $cert $null
  $res | ConvertTo-Json -Depth 5 -Compress
}} catch {{
  [PSCustomObject]@{{ error = $_.Exception.Message }} | ConvertTo-Json -Compress
}}"#
    );
    ps_inspect_cert(&ps, path, "file")
}

#[cfg(not(windows))]
fn inspect_https_sync(_endpoint: &str) -> Result<CertInfo> {
    Err(YeCryptError::InvalidPath(
        "Certificate inspection is only supported on Windows in this build.".into(),
    ))
}

#[cfg(not(windows))]
fn inspect_file_sync(_path: &str, _pfx_password: Option<&str>) -> Result<CertInfo> {
    Err(YeCryptError::InvalidPath(
        "Certificate inspection is only supported on Windows in this build.".into(),
    ))
}

fn check_all_internal(state: &CertGuardState, app: Option<&AppHandle>) -> CertMonitorStatus {
    let certs_snapshot = state
        .inner
        .lock()
        .map(|g| g.certs.clone())
        .unwrap_or_default();
    let warn_days = state.inner.lock().map(|g| g.warn_days).unwrap_or(30);
    let now_str = chrono::Local::now().format("%Y-%m-%d %H:%M:%S").to_string();
    let now_unix = Utc::now().timestamp();

    let mut updated = Vec::with_capacity(certs_snapshot.len());
    let mut expiring = Vec::new();

    for mut c in certs_snapshot {
        let fresh = if c.kind == "https" {
            inspect_https_sync(&c.target)
        } else {
            inspect_file_sync(&c.target, None)
        };
        if let Ok(info) = fresh {
            c.last_checked_at = now_str.clone();
            if info.days_remaining <= warn_days {
                expiring.push((c.label.clone(), info.days_remaining));
            }
            c.info = info;
        }
        updated.push(c);
    }

    if !expiring.is_empty() {
        if let Some(app_handle) = app {
            let (first_label, days) = &expiring[0];
            crate::notify::notify(
                app_handle,
                crate::notify::Category::UnusualAccess,
                &format!("cert-expiry:{}:{}", now_str, expiring.len()),
                "TLS/SSL Certificate Expiring",
                &format!(
                    "{} monitored certificate(s) expiring soon or expired (e.g. '{}' in {} day(s)).",
                    expiring.len(),
                    first_label,
                    days
                ),
            );
        }
    }

    let mut g = state.inner.lock().unwrap();
    g.certs = updated;
    g.last_check_unix = now_unix;
    g.last_check_at = Some(now_str);
    state.save_locked(&g);
    CertMonitorStatus {
        enabled: g.enabled,
        warn_days: g.warn_days,
        last_check_at: g.last_check_at.clone(),
        certs: g.certs.clone(),
    }
}

pub fn spawn_monitor(app: AppHandle) {
    std::thread::spawn(move || loop {
        std::thread::sleep(Duration::from_secs(3600));
        let Some(state) = app.try_state::<CertGuardState>() else {
            continue;
        };
        let should_run = state
            .inner
            .lock()
            .map(|g| {
                g.enabled
                    && !g.certs.is_empty()
                    && (Utc::now().timestamp() - g.last_check_unix) >= 86_400
            })
            .unwrap_or(false);
        if should_run {
            let _ = check_all_internal(&state, Some(&app));
        }
    });
}

#[tauri::command]
pub async fn inspect_cert_endpoint(endpoint: String) -> Result<CertInfo> {
    tauri::async_runtime::spawn_blocking(move || inspect_https_sync(&endpoint))
        .await
        .map_err(|e| YeCryptError::InvalidPath(e.to_string()))?
}

#[tauri::command]
pub async fn inspect_cert_file(path: String, password: Option<String>) -> Result<CertInfo> {
    tauri::async_runtime::spawn_blocking(move || inspect_file_sync(&path, password.as_deref()))
        .await
        .map_err(|e| YeCryptError::InvalidPath(e.to_string()))?
}

#[tauri::command]
pub fn get_cert_monitor_status(state: State<'_, CertGuardState>) -> CertMonitorStatus {
    state.status()
}

#[tauri::command]
pub async fn add_monitored_cert(
    app: AppHandle,
    target: String,
    kind: String,
    label: Option<String>,
    password: Option<String>,
) -> Result<CertMonitorStatus> {
    tauri::async_runtime::spawn_blocking(move || {
        let info = if kind == "https" {
            inspect_https_sync(&target)?
        } else {
            inspect_file_sync(&target, password.as_deref())?
        };
        let state = app
            .try_state::<CertGuardState>()
            .ok_or_else(|| YeCryptError::InvalidPath("Cert guard state not initialized.".into()))?;
        let now_str = chrono::Local::now().format("%Y-%m-%d %H:%M:%S").to_string();
        let entry = MonitoredCert {
            id: format!("cert-{}", chrono::Utc::now().timestamp_millis()),
            label: label
                .map(|s| s.trim().to_string())
                .filter(|s| !s.is_empty())
                .unwrap_or_else(|| info.target.clone()),
            target: info.target.clone(),
            kind,
            last_checked_at: now_str,
            info,
        };
        let mut g = state
            .inner
            .lock()
            .map_err(|_| YeCryptError::PqcError("Cert guard lock poisoned".into()))?;
        g.certs.retain(|c| c.target != entry.target);
        g.certs.insert(0, entry);
        state.save_locked(&g);
        Ok(CertMonitorStatus {
            enabled: g.enabled,
            warn_days: g.warn_days,
            last_check_at: g.last_check_at.clone(),
            certs: g.certs.clone(),
        })
    })
    .await
    .map_err(|e| YeCryptError::InvalidPath(e.to_string()))?
}

#[tauri::command]
pub fn remove_monitored_cert(
    state: State<'_, CertGuardState>,
    id: String,
) -> Result<CertMonitorStatus> {
    let mut g = state
        .inner
        .lock()
        .map_err(|_| YeCryptError::PqcError("Cert guard lock poisoned".into()))?;
    g.certs.retain(|c| c.id != id);
    state.save_locked(&g);
    Ok(CertMonitorStatus {
        enabled: g.enabled,
        warn_days: g.warn_days,
        last_check_at: g.last_check_at.clone(),
        certs: g.certs.clone(),
    })
}

#[tauri::command]
pub async fn check_monitored_certs(
    app: AppHandle,
    warn_days: Option<i64>,
) -> Result<CertMonitorStatus> {
    tauri::async_runtime::spawn_blocking(move || {
        let state = app
            .try_state::<CertGuardState>()
            .ok_or_else(|| YeCryptError::InvalidPath("Cert guard state not initialized.".into()))?;
        if let Some(wd) = warn_days {
            if let Ok(mut g) = state.inner.lock() {
                g.warn_days = wd.clamp(1, 365);
                state.save_locked(&g);
            }
        }
        Ok(check_all_internal(&state, Some(&app)))
    })
    .await
    .map_err(|e| YeCryptError::InvalidPath(e.to_string()))?
}
