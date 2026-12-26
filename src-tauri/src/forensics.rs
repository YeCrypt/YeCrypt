//! Forensics & Incident Response: IoC Extractor, Unified Incident Timeline,
//! and ML-DSA-87 Signed Evidence Bundles.

use std::collections::BTreeSet;
use std::fs;
use std::path::Path;
use std::sync::OnceLock;

use regex::Regex;
use serde::{Deserialize, Serialize};
use tauri::{AppHandle, Manager};

use crate::browser_scanner::LoadedDatasets;
use crate::crypto::signatures::{sign_file_hybrid, SigningVault};
use crate::error::{Result, YeCryptError};
use crate::history::OperationHistory;
use crate::notify::{list_in_app_notifications, NotifyState};
use crate::quarantine::{list_quarantine, QuarantineState};

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct IocHit {
    pub kind: String,
    pub value: String,
    pub matched_threat: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct IocExtractReport {
    pub path: String,
    pub size_bytes: u64,
    pub blake3: String,
    pub sha256: String,
    pub ips: Vec<IocHit>,
    pub urls: Vec<IocHit>,
    pub domains: Vec<IocHit>,
    pub hashes: Vec<IocHit>,
    pub threat_matches: usize,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct IncidentTimelineItem {
    pub timestamp: String,
    pub source: String,
    pub title: String,
    pub detail: String,
    pub severity: String,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct EvidenceBundleResult {
    pub bundle_path: String,
    pub signature_path: String,
    pub blake3: String,
    pub item_count: usize,
}

fn ip_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(r"\b(?:(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)\.){3}(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)\b").unwrap()
    })
}

fn url_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r"https?://[^\s\x00-\x1f\x22\x27<>]+").unwrap())
}

fn domain_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(r"\b(?:[a-zA-Z0-9-]{2,}\.)+(?:com|net|org|io|ru|cn|xyz|top|tk|info|biz|onion|de|uk|br)\b").unwrap()
    })
}

fn hash_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r"\b(?:[a-fA-F0-9]{64}|[a-fA-F0-9]{32})\b").unwrap())
}

#[tauri::command]
pub async fn extract_iocs_from_path(path: String) -> Result<IocExtractReport> {
    tauri::async_runtime::spawn_blocking(move || {
        let p = Path::new(path.trim());
        if !p.is_file() {
            return Err(YeCryptError::InvalidPath(format!("File not found: {path}")));
        }
        let bytes = fs::read(p)?;
        let size_bytes = bytes.len() as u64;
        let blake3 = blake3::hash(&bytes).to_hex().to_string();
        use sha2::{Digest, Sha256};
        let sha256 = hex::encode(Sha256::digest(&bytes));

        let text = String::from_utf8_lossy(&bytes);
        let datasets = LoadedDatasets::load_enabled();

        let mut ips_set = BTreeSet::new();
        for m in ip_re().find_iter(&text) {
            ips_set.insert(m.as_str().to_string());
        }
        let mut urls_set = BTreeSet::new();
        for m in url_re().find_iter(&text) {
            urls_set.insert(m.as_str().to_string());
        }
        let mut dom_set = BTreeSet::new();
        for m in domain_re().find_iter(&text) {
            dom_set.insert(m.as_str().to_ascii_lowercase());
        }
        let mut hash_set = BTreeSet::new();
        for m in hash_re().find_iter(&text) {
            hash_set.insert(m.as_str().to_ascii_lowercase());
        }

        let mut threat_matches = 0usize;
        let mut check_threat = |val: &str, is_url: bool| -> Option<String> {
            let low = val.to_ascii_lowercase();
            let hit = if is_url {
                let host = low
                    .split("://")
                    .nth(1)
                    .unwrap_or(&low)
                    .split('/')
                    .next()
                    .unwrap_or("")
                    .split(':')
                    .next()
                    .unwrap_or("");
                datasets.match_entry(&low, host)
            } else {
                datasets.match_entry("", &low)
            };
            hit.map(|(matched_on, feed, cat)| {
                threat_matches += 1;
                format!("{feed} ({cat} · {matched_on})")
            })
        };

        let ips = ips_set
            .into_iter()
            .take(150)
            .map(|v| {
                let matched = check_threat(&v, false);
                IocHit {
                    kind: "IP".into(),
                    value: v,
                    matched_threat: matched,
                }
            })
            .collect();

        let urls = urls_set
            .into_iter()
            .take(150)
            .map(|v| {
                let matched = check_threat(&v, true);
                IocHit {
                    kind: "URL".into(),
                    value: v,
                    matched_threat: matched,
                }
            })
            .collect();

        let domains = dom_set
            .into_iter()
            .take(150)
            .map(|v| {
                let matched = check_threat(&v, false);
                IocHit {
                    kind: "Domain".into(),
                    value: v,
                    matched_threat: matched,
                }
            })
            .collect();

        let hashes = hash_set
            .into_iter()
            .take(100)
            .map(|v| IocHit {
                kind: if v.len() == 64 { "SHA-256".into() } else { "MD5".into() },
                value: v,
                matched_threat: None,
            })
            .collect();

        Ok(IocExtractReport {
            path,
            size_bytes,
            blake3,
            sha256,
            ips,
            urls,
            domains,
            hashes,
            threat_matches,
        })
    })
    .await
    .map_err(|e| YeCryptError::InvalidPath(e.to_string()))?
}

#[tauri::command]
pub fn get_incident_timeline(app: AppHandle) -> Vec<IncidentTimelineItem> {
    let mut items = Vec::new();

    if let Some(notify) = app.try_state::<NotifyState>() {
        for n in list_in_app_notifications(notify).into_iter().take(60) {
            items.push(IncidentTimelineItem {
                timestamp: n.created_at,
                source: "Notification Center".into(),
                title: n.title,
                detail: n.body,
                severity: if n.read { "info".into() } else { "warn".into() },
            });
        }
    }

    if let Some(q) = app.try_state::<QuarantineState>() {
        for e in list_quarantine(q).into_iter().take(40) {
            items.push(IncidentTimelineItem {
                timestamp: e.quarantined_at,
                source: "Quarantine".into(),
                title: format!("Isolated {}", e.original_path),
                detail: format!("{} · {}", e.reason, e.original_path),
                severity: "high".into(),
            });
        }
    }

    if let Some(h) = app.try_state::<OperationHistory>() {
        if let Ok(snap) = h.snapshot() {
            for e in snap.entries.into_iter().take(60) {
                items.push(IncidentTimelineItem {
                    timestamp: e.timestamp,
                    source: e.operation,
                    title: e.target_name,
                    detail: e.details,
                    severity: "info".into(),
                });
            }
        }
    }

    items.sort_by(|a, b| b.timestamp.cmp(&a.timestamp));
    items.truncate(120);
    items
}

#[tauri::command]
pub fn export_signed_evidence_bundle(
    app: AppHandle,
    signing_vault: tauri::State<'_, SigningVault>,
    signing_key_id: String,
    key_passphrase: Option<String>,
    output_path: String,
    ioc_report: Option<IocExtractReport>,
) -> Result<EvidenceBundleResult> {
    let timeline = get_incident_timeline(app);
    let item_count = timeline.len();
    let payload = serde_json::json!({
        "format": "yecrypt-evidence-bundle-v1",
        "generatedAt": chrono::Utc::now().to_rfc3339(),
        "timelineCount": item_count,
        "timeline": timeline,
        "iocReport": ioc_report,
    });
    let bytes = serde_json::to_vec_pretty(&payload)
        .map_err(|e| YeCryptError::InvalidFormat(e.to_string()))?;
    let blake3 = blake3::hash(&bytes).to_hex().to_string();

    fs::write(output_path.trim(), &bytes)?;

    let record = signing_vault.get(&signing_key_id)?;
    let sig_path = format!("{}.yecsig", output_path.trim());
    sign_file_hybrid(
        output_path.trim(),
        &sig_path,
        &record,
        key_passphrase.as_deref(),
    )?;

    Ok(EvidenceBundleResult {
        bundle_path: output_path,
        signature_path: sig_path,
        blake3,
        item_count,
    })
}
