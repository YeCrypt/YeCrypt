//! Domain & DNS Security Monitor (SPF / DMARC / DNSSEC & Hijack Guard).
//!
//! Queries DNS-over-HTTPS (`cloudflare-dns.com` with `dns.google` fallback)
//! to inspect DNSSEC (`AD` flag), `A`/`AAAA`/`NS`/`MX` records, SPF, and DMARC
//! policies, and monitors pinned domains for unexpected `A`, `NS`, or `MX`
//! changes (DNS hijack detection) via the Notification Center.

use std::fs;
use std::path::PathBuf;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use chrono::Utc;
use serde::{Deserialize, Serialize};
use tauri::{AppHandle, Emitter, Manager, State};

use crate::error::{Result, YeCryptError};

const STATE_FILE: &str = "dns-guard.json";

#[derive(Debug, Clone, Deserialize)]
struct DohAnswer {
    #[serde(default)]
    data: String,
    #[serde(rename = "type", default)]
    rtype: u16,
}

#[derive(Debug, Clone, Deserialize)]
struct DohResponse {
    #[serde(rename = "AD", default)]
    ad: bool,
    #[serde(rename = "Answer", default)]
    answer: Vec<DohAnswer>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct DnsInspectionReport {
    pub domain: String,
    pub checked_at: String,
    pub dnssec_valid: bool,
    pub a_records: Vec<String>,
    pub aaaa_records: Vec<String>,
    pub ns_records: Vec<String>,
    pub mx_records: Vec<String>,
    pub spf_record: Option<String>,
    pub spf_status: String,
    pub dmarc_record: Option<String>,
    pub dmarc_status: String,
    pub security_score: u8,
    pub findings: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct MonitoredDomainEntry {
    pub domain: String,
    pub added_at: String,
    pub last_checked_at: String,
    pub baseline_a: Vec<String>,
    pub baseline_ns: Vec<String>,
    pub baseline_mx: Vec<String>,
    pub latest: DnsInspectionReport,
    pub drift_detected: bool,
    pub drift_details: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct DnsHijackAlert {
    pub id: String,
    pub detected_at: String,
    pub domain: String,
    pub record_type: String,
    pub message: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct DnsGuardStatus {
    pub monitor_enabled: bool,
    pub domains: Vec<MonitoredDomainEntry>,
    pub alerts: Vec<DnsHijackAlert>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
struct PersistedDnsGuard {
    monitor_enabled: bool,
    domains: Vec<MonitoredDomainEntry>,
    alerts: Vec<DnsHijackAlert>,
}

impl Default for PersistedDnsGuard {
    fn default() -> Self {
        Self {
            monitor_enabled: true,
            domains: Vec::new(),
            alerts: Vec::new(),
        }
    }
}

pub struct DnsGuardState {
    file_path: PathBuf,
    inner: Arc<Mutex<PersistedDnsGuard>>,
}

fn normalize_domain(raw: &str) -> Result<String> {
    let d = raw
        .trim()
        .trim_start_matches("https://")
        .trim_start_matches("http://")
        .split('/')
        .next()
        .unwrap_or("")
        .trim_end_matches('.')
        .to_ascii_lowercase();
    if d.is_empty() || !d.contains('.') || d.contains(char::is_whitespace) {
        return Err(YeCryptError::InvalidFormat(format!(
            "Invalid domain name: {raw}"
        )));
    }
    Ok(d)
}

fn query_doh(client: &reqwest::blocking::Client, name: &str, rtype: &str) -> Result<DohResponse> {
    let cf_url = format!("https://cloudflare-dns.com/dns-query?name={name}&type={rtype}&do=1");
    if let Ok(resp) = client
        .get(&cf_url)
        .header("Accept", "application/dns-json")
        .send()
    {
        if resp.status().is_success() {
            if let Ok(parsed) = resp.json::<DohResponse>() {
                return Ok(parsed);
            }
        }
    }

    let google_url = format!("https://dns.google/resolve?name={name}&type={rtype}&do=1");
    let resp = client
        .get(&google_url)
        .header("Accept", "application/dns-json")
        .send()
        .map_err(|e| YeCryptError::Network(format!("DoH query failed for {name}: {e}")))?;

    if !resp.status().is_success() {
        return Err(YeCryptError::Network(format!(
            "DoH resolver returned HTTP {} for {name}",
            resp.status()
        )));
    }

    resp.json::<DohResponse>()
        .map_err(|e| YeCryptError::Serialization(format!("Invalid DoH JSON: {e}")))
}

fn clean_txt(raw: &str) -> String {
    raw.trim().trim_matches('"').replace("\" \"", "")
}

fn inspect_domain_sync(domain: &str) -> Result<DnsInspectionReport> {
    let domain = normalize_domain(domain)?;
    let client = reqwest::blocking::Client::builder()
        .timeout(Duration::from_secs(8))
        .build()
        .map_err(|e| YeCryptError::Network(e.to_string()))?;

    let a_resp = query_doh(&client, &domain, "A")?;
    let aaaa_resp = query_doh(&client, &domain, "AAAA").ok();
    let ns_resp = query_doh(&client, &domain, "NS").ok();
    let mx_resp = query_doh(&client, &domain, "MX").ok();
    let txt_resp = query_doh(&client, &domain, "TXT").ok();
    let dmarc_resp = query_doh(&client, &format!("_dmarc.{domain}"), "TXT").ok();

    let dnssec_valid = a_resp.ad
        || ns_resp.as_ref().map(|r| r.ad).unwrap_or(false);

    let mut a_records: Vec<String> = a_resp
        .answer
        .into_iter()
        .filter(|a| a.rtype == 1)
        .map(|a| a.data.trim().to_string())
        .collect();
    a_records.sort();
    a_records.dedup();

    let mut aaaa_records: Vec<String> = aaaa_resp
        .map(|r| {
            r.answer
                .into_iter()
                .filter(|a| a.rtype == 28)
                .map(|a| a.data.trim().to_string())
                .collect()
        })
        .unwrap_or_default();
    aaaa_records.sort();
    aaaa_records.dedup();

    let mut ns_records: Vec<String> = ns_resp
        .map(|r| {
            r.answer
                .into_iter()
                .filter(|a| a.rtype == 2)
                .map(|a| a.data.trim().trim_end_matches('.').to_ascii_lowercase())
                .collect()
        })
        .unwrap_or_default();
    ns_records.sort();
    ns_records.dedup();

    let mut mx_records: Vec<String> = mx_resp
        .map(|r| {
            r.answer
                .into_iter()
                .filter(|a| a.rtype == 15)
                .map(|a| a.data.trim().trim_end_matches('.').to_ascii_lowercase())
                .collect()
        })
        .unwrap_or_default();
    mx_records.sort();
    mx_records.dedup();

    let spf_record = txt_resp.and_then(|r| {
        r.answer
            .into_iter()
            .filter(|a| a.rtype == 16)
            .map(|a| clean_txt(&a.data))
            .find(|t| t.to_ascii_lowercase().starts_with("v=spf1"))
    });

    let spf_status = match spf_record.as_deref() {
        Some(s) if s.contains("-all") => "Strict (-all)".to_string(),
        Some(s) if s.contains("~all") => "SoftFail (~all)".to_string(),
        Some(_) => "Permissive (?all/+all)".to_string(),
        None => "Missing".to_string(),
    };

    let dmarc_record = dmarc_resp.and_then(|r| {
        r.answer
            .into_iter()
            .filter(|a| a.rtype == 16)
            .map(|a| clean_txt(&a.data))
            .find(|t| t.to_ascii_lowercase().starts_with("v=dmarc1"))
    });

    let dmarc_status = match dmarc_record.as_deref() {
        Some(s) if s.to_ascii_lowercase().contains("p=reject") => "Enforced (reject)".to_string(),
        Some(s) if s.to_ascii_lowercase().contains("p=quarantine") => "Quarantine".to_string(),
        Some(_) => "Monitor (none)".to_string(),
        None => "Missing".to_string(),
    };

    let mut score: i32 = 100;
    let mut findings = Vec::new();
    if !dnssec_valid {
        score -= 25;
        findings.push("DNSSEC not validated (AD=false). Vulnerable to DNS spoofing.".to_string());
    }
    if spf_record.is_none() {
        score -= 25;
        findings.push("Missing SPF TXT record (v=spf1).".to_string());
    } else if spf_status.starts_with("Permissive") {
        score -= 10;
        findings.push("SPF policy is permissive; prefer -all or ~all.".to_string());
    }
    if dmarc_record.is_none() {
        score -= 25;
        findings.push("Missing _dmarc TXT record (v=DMARC1).".to_string());
    } else if dmarc_status.starts_with("Monitor") {
        score -= 10;
        findings.push("DMARC policy is p=none (monitoring only).".to_string());
    }
    if ns_records.len() < 2 {
        score -= 10;
        findings.push("Fewer than 2 NS records detected.".to_string());
    }

    Ok(DnsInspectionReport {
        domain,
        checked_at: Utc::now().to_rfc3339(),
        dnssec_valid,
        a_records,
        aaaa_records,
        ns_records,
        mx_records,
        spf_record,
        spf_status,
        dmarc_record,
        dmarc_status,
        security_score: score.clamp(0, 100) as u8,
        findings,
    })
}

fn check_all_domains_internal(state: &DnsGuardState, app: Option<&AppHandle>) -> DnsGuardStatus {
    let domains_list: Vec<String> = {
        let Ok(g) = state.inner.lock() else {
            return DnsGuardStatus {
                monitor_enabled: true,
                domains: Vec::new(),
                alerts: Vec::new(),
            };
        };
        g.domains.iter().map(|d| d.domain.clone()).collect()
    };

    let mut refreshed = Vec::new();
    for dom in domains_list {
        if let Ok(rep) = inspect_domain_sync(&dom) {
            refreshed.push(rep);
        }
    }

    let mut g = state.inner.lock().unwrap();
    let now = Utc::now().to_rfc3339();
    for rep in refreshed {
        if let Some(entry) = g.domains.iter_mut().find(|d| d.domain == rep.domain) {
            let mut drifts = Vec::new();
            if entry.baseline_a != rep.a_records {
                drifts.push(format!(
                    "A records changed: {:?} -> {:?}",
                    entry.baseline_a, rep.a_records
                ));
            }
            if entry.baseline_ns != rep.ns_records {
                drifts.push(format!(
                    "NS records changed: {:?} -> {:?}",
                    entry.baseline_ns, rep.ns_records
                ));
            }
            if entry.baseline_mx != rep.mx_records {
                drifts.push(format!(
                    "MX records changed: {:?} -> {:?}",
                    entry.baseline_mx, rep.mx_records
                ));
            }

            let was_drifted = entry.drift_detected;
            entry.drift_detected = !drifts.is_empty();
            entry.drift_details = drifts.clone();
            entry.last_checked_at = now.clone();
            entry.latest = rep.clone();

            if !drifts.is_empty() && !was_drifted {
                let msg = format!("{}: {}", rep.domain, drifts.join(" | "));
                let alert = DnsHijackAlert {
                    id: format!("dns-{}-{}", Utc::now().timestamp_millis(), rep.domain),
                    detected_at: now.clone(),
                    domain: rep.domain.clone(),
                    record_type: "A/NS/MX".to_string(),
                    message: msg.clone(),
                };
                g.alerts.insert(0, alert.clone());
                if let Some(app_handle) = app {
                    crate::notify::notify(
                        app_handle,
                        crate::notify::Category::UnusualAccess,
                        &format!("dns-drift:{}", rep.domain),
                        "DNS Record Change Detected",
                        &msg,
                    );
                    let _ = app_handle.emit("dns-guard:alert", &alert);
                }
            }
        }
    }
    if g.alerts.len() > 60 {
        g.alerts.truncate(60);
    }
    state.save_locked(&g);

    DnsGuardStatus {
        monitor_enabled: g.monitor_enabled,
        domains: g.domains.clone(),
        alerts: g.alerts.clone(),
    }
}

impl DnsGuardState {
    pub fn load(app_data_dir: PathBuf) -> Self {
        let _ = fs::create_dir_all(&app_data_dir);
        let file_path = app_data_dir.join(STATE_FILE);
        let persisted: PersistedDnsGuard = if file_path.exists() {
            fs::read_to_string(&file_path)
                .ok()
                .and_then(|s| serde_json::from_str(&s).ok())
                .unwrap_or_default()
        } else {
            PersistedDnsGuard::default()
        };
        Self {
            file_path,
            inner: Arc::new(Mutex::new(persisted)),
        }
    }

    fn save_locked(&self, data: &PersistedDnsGuard) {
        if let Ok(json) = serde_json::to_string_pretty(data) {
            let _ = fs::write(&self.file_path, json);
        }
    }
}

pub fn spawn_monitor(app: AppHandle) {
    std::thread::spawn(move || loop {
        std::thread::sleep(Duration::from_secs(900));
        if let Some(state) = app.try_state::<DnsGuardState>() {
            let enabled = state
                .inner
                .lock()
                .map(|g| g.monitor_enabled && !g.domains.is_empty())
                .unwrap_or(false);
            if enabled {
                let _ = check_all_domains_internal(&state, Some(&app));
            }
        }
    });
}

#[tauri::command]
pub async fn inspect_domain_dns(domain: String) -> Result<DnsInspectionReport> {
    tokio::task::spawn_blocking(move || inspect_domain_sync(&domain))
        .await
        .map_err(|e| YeCryptError::Network(e.to_string()))?
}

#[tauri::command]
pub fn get_dns_guard_status(state: State<'_, DnsGuardState>) -> Result<DnsGuardStatus> {
    let g = state
        .inner
        .lock()
        .map_err(|_| YeCryptError::InvalidKey("Failed to read DNS Guard state".into()))?;
    Ok(DnsGuardStatus {
        monitor_enabled: g.monitor_enabled,
        domains: g.domains.clone(),
        alerts: g.alerts.clone(),
    })
}

#[tauri::command]
pub async fn add_monitored_domain(
    state: State<'_, DnsGuardState>,
    domain: String,
) -> Result<DnsGuardStatus> {
    let d_norm = normalize_domain(&domain)?;
    let report = tokio::task::spawn_blocking(move || inspect_domain_sync(&d_norm))
        .await
        .map_err(|e| YeCryptError::Network(e.to_string()))??;

    let mut g = state
        .inner
        .lock()
        .map_err(|_| YeCryptError::InvalidKey("Failed to update DNS Guard".into()))?;
    let now = Utc::now().to_rfc3339();

    if let Some(existing) = g.domains.iter_mut().find(|d| d.domain == report.domain) {
        existing.baseline_a = report.a_records.clone();
        existing.baseline_ns = report.ns_records.clone();
        existing.baseline_mx = report.mx_records.clone();
        existing.latest = report;
        existing.last_checked_at = now;
        existing.drift_detected = false;
        existing.drift_details.clear();
    } else {
        g.domains.push(MonitoredDomainEntry {
            domain: report.domain.clone(),
            added_at: now.clone(),
            last_checked_at: now,
            baseline_a: report.a_records.clone(),
            baseline_ns: report.ns_records.clone(),
            baseline_mx: report.mx_records.clone(),
            latest: report,
            drift_detected: false,
            drift_details: Vec::new(),
        });
    }
    state.save_locked(&g);

    Ok(DnsGuardStatus {
        monitor_enabled: g.monitor_enabled,
        domains: g.domains.clone(),
        alerts: g.alerts.clone(),
    })
}

#[tauri::command]
pub fn remove_monitored_domain(
    state: State<'_, DnsGuardState>,
    domain: String,
) -> Result<DnsGuardStatus> {
    let mut g = state
        .inner
        .lock()
        .map_err(|_| YeCryptError::InvalidKey("Failed to update DNS Guard".into()))?;
    let norm = domain.trim().to_ascii_lowercase();
    g.domains.retain(|d| d.domain != norm);
    state.save_locked(&g);
    Ok(DnsGuardStatus {
        monitor_enabled: g.monitor_enabled,
        domains: g.domains.clone(),
        alerts: g.alerts.clone(),
    })
}

#[tauri::command]
pub fn accept_dns_baseline(
    state: State<'_, DnsGuardState>,
    domain: String,
) -> Result<DnsGuardStatus> {
    let mut g = state
        .inner
        .lock()
        .map_err(|_| YeCryptError::InvalidKey("Failed to update DNS baseline".into()))?;
    let norm = domain.trim().to_ascii_lowercase();
    if let Some(entry) = g.domains.iter_mut().find(|d| d.domain == norm) {
        entry.baseline_a = entry.latest.a_records.clone();
        entry.baseline_ns = entry.latest.ns_records.clone();
        entry.baseline_mx = entry.latest.mx_records.clone();
        entry.drift_detected = false;
        entry.drift_details.clear();
    }
    state.save_locked(&g);
    Ok(DnsGuardStatus {
        monitor_enabled: g.monitor_enabled,
        domains: g.domains.clone(),
        alerts: g.alerts.clone(),
    })
}

#[tauri::command]
pub async fn check_monitored_domains(
    app: AppHandle,
    state: State<'_, DnsGuardState>,
) -> Result<DnsGuardStatus> {
    let inner = Arc::clone(&state.inner);
    let file_path = state.file_path.clone();
    tokio::task::spawn_blocking(move || {
        let shadow = DnsGuardState { file_path, inner };
        check_all_domains_internal(&shadow, Some(&app))
    })
    .await
    .map_err(|e| YeCryptError::Network(e.to_string()))
}

#[tauri::command]
pub fn set_dns_monitor_enabled(state: State<'_, DnsGuardState>, enabled: bool) -> Result<bool> {
    let mut g = state
        .inner
        .lock()
        .map_err(|_| YeCryptError::InvalidKey("Failed to toggle DNS monitor".into()))?;
    g.monitor_enabled = enabled;
    state.save_locked(&g);
    Ok(enabled)
}

#[tauri::command]
pub fn clear_dns_alerts(state: State<'_, DnsGuardState>) -> Result<()> {
    let mut g = state
        .inner
        .lock()
        .map_err(|_| YeCryptError::InvalidKey("Failed to clear DNS alerts".into()))?;
    g.alerts.clear();
    state.save_locked(&g);
    Ok(())
}
