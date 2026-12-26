//! Pre-Execution Binary & Script Inspector.
//!
//! Inspects recently downloaded files (Downloads, %TEMP%) or user-selected
//! binaries/scripts before execution: checks Authenticode signatures, computes
//! BLAKE3 hashes, detects double/masqueraded extensions and Unicode RLO tricks,
//! extracts embedded URLs/IPs (ASCII & UTF-16LE), and cross-checks them against
//! local Threat Intelligence datasets (YecBot Catalog, URLhaus, OpenPhish, etc.).

use std::collections::HashSet;
use std::fs::{self, File};
use std::io::Read;
use std::net::Ipv4Addr;
use std::path::{Path, PathBuf};
use std::time::{Duration, SystemTime};

use regex::Regex;
use serde::Serialize;

use crate::browser_scanner::LoadedDatasets;
use crate::error::{Result, YeCryptError};
use crate::startup_audit::{batch_authenticode, hash_blake3};

const MAX_READ_BYTES: usize = 8 * 1024 * 1024;
const MAX_FILES_PER_SCAN: usize = 150;

const EXEC_OR_SCRIPT_EXTS: &[&str] = &[
    "exe", "dll", "msi", "msix", "scr", "com", "cpl", "ps1", "psm1", "bat", "cmd", "vbs", "vbe",
    "js", "jse", "wsf", "wsh", "hta", "lnk", "py", "sh", "reg",
];

const DECOY_EXTS: &[&str] = &[
    "pdf", "doc", "docx", "xls", "xlsx", "ppt", "pptx", "txt", "rtf", "jpg", "jpeg", "png",
    "gif", "webp", "mp3", "mp4", "zip", "rar", "7z", "csv", "html",
];

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct PreExecThreatHit {
    pub indicator: String,
    pub feed_name: String,
    pub threat_type: String,
    pub matched_on: String,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct PreExecFinding {
    pub path: String,
    pub file_name: String,
    pub extension: String,
    pub size_bytes: u64,
    pub modified_at: String,
    pub blake3: Option<String>,
    pub signature_status: String, // "Valid" | "NotSigned" | "Invalid" | "Unknown"
    pub signer: Option<String>,
    pub double_extension: Option<String>,
    pub rlo_spoof: bool,
    pub extracted_urls: Vec<String>,
    pub extracted_ips: Vec<String>,
    pub threat_hits: Vec<PreExecThreatHit>,
    pub risk_level: String, // "Critical" | "High" | "Medium" | "Low"
    pub reasons: Vec<String>,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct PreExecReport {
    pub scanned_at: String,
    pub scanned_folders: Vec<String>,
    pub total_files: usize,
    pub critical_count: usize,
    pub high_count: usize,
    pub threat_hit_files: usize,
    pub double_ext_count: usize,
    pub dataset_entries: usize,
    pub findings: Vec<PreExecFinding>,
}

fn default_folders() -> Vec<PathBuf> {
    let mut out = Vec::new();
    if let Ok(home) = std::env::var("USERPROFILE").or_else(|_| std::env::var("HOME")) {
        let dl = PathBuf::from(&home).join("Downloads");
        if dl.is_dir() {
            out.push(dl);
        }
    }
    let tmp = std::env::temp_dir();
    if tmp.is_dir() && !out.contains(&tmp) {
        out.push(tmp);
    }
    out
}

fn detect_double_extension(file_name: &str) -> Option<String> {
    let parts: Vec<&str> = file_name.split('.').collect();
    if parts.len() < 3 {
        return None;
    }
    let last = parts.last()?.to_ascii_lowercase();
    let prev = parts[parts.len() - 2].to_ascii_lowercase();
    if EXEC_OR_SCRIPT_EXTS.contains(&last.as_str()) && DECOY_EXTS.contains(&prev.as_str()) {
        return Some(format!(".{prev}.{last}"));
    }
    None
}

fn has_rlo_char(name: &str) -> bool {
    name.chars().any(|c| c == '\u{202E}' || c == '\u{202D}' || c == '\u{202A}')
}

fn extract_ascii_and_utf16le_strings(bytes: &[u8]) -> String {
    let mut out = String::with_capacity((bytes.len() / 4).min(1024 * 1024));

    // 1. ASCII printable runs >= 7 chars
    let mut run = Vec::with_capacity(128);
    for &b in bytes {
        if (0x20..=0x7E).contains(&b) {
            run.push(b);
        } else {
            if run.len() >= 7 {
                out.push_str(&String::from_utf8_lossy(&run));
                out.push('\n');
            }
            run.clear();
        }
    }
    if run.len() >= 7 {
        out.push_str(&String::from_utf8_lossy(&run));
        out.push('\n');
    }

    // 2. UTF-16LE printable runs >= 7 chars (common in Windows PE binaries)
    let mut u16_run = Vec::with_capacity(128);
    let mut i = 0;
    while i + 1 < bytes.len() {
        let lo = bytes[i];
        let hi = bytes[i + 1];
        if hi == 0 && (0x20..=0x7E).contains(&lo) {
            u16_run.push(lo);
            i += 2;
        } else {
            if u16_run.len() >= 7 {
                out.push_str(&String::from_utf8_lossy(&u16_run));
                out.push('\n');
            }
            u16_run.clear();
            i += 2;
        }
    }
    if u16_run.len() >= 7 {
        out.push_str(&String::from_utf8_lossy(&u16_run));
        out.push('\n');
    }

    out
}

fn is_public_ipv4(ip: Ipv4Addr) -> bool {
    !ip.is_private()
        && !ip.is_loopback()
        && !ip.is_link_local()
        && !ip.is_multicast()
        && !ip.is_broadcast()
        && !ip.is_unspecified()
        && ip.octets()[0] != 0
}

fn extract_indicators(path: &Path, url_re: &Regex, ip_re: &Regex) -> (Vec<String>, Vec<String>) {
    let Ok(mut f) = File::open(path) else {
        return (Vec::new(), Vec::new());
    };
    let mut buf = vec![0u8; MAX_READ_BYTES];
    let n = f.read(&mut buf).unwrap_or(0);
    if n == 0 {
        return (Vec::new(), Vec::new());
    }
    let corpus = extract_ascii_and_utf16le_strings(&buf[..n]);

    let mut urls = Vec::new();
    let mut seen_urls = HashSet::new();
    for m in url_re.find_iter(&corpus) {
        let u = m
            .as_str()
            .trim_end_matches(|c: char| matches!(c, '"' | '\'' | ')' | ']' | '>' | ',' | ';'));
        if u.len() > 10 && seen_urls.insert(u.to_ascii_lowercase()) {
            urls.push(u.to_string());
            if urls.len() >= 40 {
                break;
            }
        }
    }

    let mut ips = Vec::new();
    let mut seen_ips = HashSet::new();
    for m in ip_re.find_iter(&corpus) {
        let s = m.as_str();
        if let Ok(ip) = s.parse::<Ipv4Addr>() {
            if is_public_ipv4(ip) && seen_ips.insert(s.to_string()) {
                ips.push(s.to_string());
                if ips.len() >= 30 {
                    break;
                }
            }
        }
    }

    (urls, ips)
}

fn url_host(url: &str) -> String {
    url.split_once("://")
        .map(|(_, r)| r)
        .unwrap_or(url)
        .split(['/', '?', '#'])
        .next()
        .unwrap_or("")
        .split('@')
        .next_back()
        .unwrap_or("")
        .split(':')
        .next()
        .unwrap_or("")
        .to_ascii_lowercase()
}

fn scan_internal(paths: Option<Vec<String>>, days_back: u64) -> Result<PreExecReport> {
    let cutoff = SystemTime::now()
        .checked_sub(Duration::from_secs(days_back.max(1) * 86400))
        .unwrap_or(SystemTime::UNIX_EPOCH);

    let mut target_files: Vec<(PathBuf, u64, SystemTime)> = Vec::new();
    let mut scanned_folders = Vec::new();
    let explicit = paths.unwrap_or_default();

    if explicit.is_empty() {
        for dir in default_folders() {
            scanned_folders.push(dir.to_string_lossy().to_string());
            let Ok(rd) = fs::read_dir(&dir) else {
                continue;
            };
            for entry in rd.flatten() {
                let p = entry.path();
                if !p.is_file() {
                    continue;
                }
                let ext = p
                    .extension()
                    .and_then(|e| e.to_str())
                    .map(|e| e.to_ascii_lowercase())
                    .unwrap_or_default();
                if !EXEC_OR_SCRIPT_EXTS.contains(&ext.as_str()) {
                    continue;
                }
                let Ok(meta) = entry.metadata() else {
                    continue;
                };
                let modified = meta.modified().unwrap_or(SystemTime::UNIX_EPOCH);
                if modified >= cutoff {
                    target_files.push((p, meta.len(), modified));
                }
            }
        }
    } else {
        for raw in explicit {
            let p = PathBuf::from(&raw);
            if p.is_file() {
                if let Ok(meta) = fs::metadata(&p) {
                    target_files.push((
                        p,
                        meta.len(),
                        meta.modified().unwrap_or(SystemTime::UNIX_EPOCH),
                    ));
                }
            } else if p.is_dir() {
                scanned_folders.push(p.to_string_lossy().to_string());
                if let Ok(rd) = fs::read_dir(&p) {
                    for entry in rd.flatten() {
                        let fp = entry.path();
                        if !fp.is_file() {
                            continue;
                        }
                        let ext = fp
                            .extension()
                            .and_then(|e| e.to_str())
                            .map(|e| e.to_ascii_lowercase())
                            .unwrap_or_default();
                        if !EXEC_OR_SCRIPT_EXTS.contains(&ext.as_str()) {
                            continue;
                        }
                        if let Ok(meta) = entry.metadata() {
                            target_files.push((
                                fp,
                                meta.len(),
                                meta.modified().unwrap_or(SystemTime::UNIX_EPOCH),
                            ));
                        }
                    }
                }
            }
        }
    }

    // Newest first, capped for responsiveness
    target_files.sort_by(|a, b| b.2.cmp(&a.2));
    target_files.truncate(MAX_FILES_PER_SCAN);

    let path_strings: Vec<String> = target_files
        .iter()
        .map(|(p, _, _)| p.to_string_lossy().to_string())
        .collect();
    let sigs = batch_authenticode(&path_strings);
    let datasets = LoadedDatasets::load_enabled();

    let url_re = Regex::new(r#"https?://[A-Za-z0-9._~:/?#\[\]@!$&'()*+,;=%-]{4,}"#)
        .map_err(|e| YeCryptError::InvalidFormat(e.to_string()))?;
    let ip_re = Regex::new(r"\b(?:\d{1,3}\.){3}\d{1,3}\b")
        .map_err(|e| YeCryptError::InvalidFormat(e.to_string()))?;

    let mut findings = Vec::with_capacity(target_files.len());
    let mut critical_count = 0usize;
    let mut high_count = 0usize;
    let mut threat_hit_files = 0usize;
    let mut double_ext_count = 0usize;

    for (p, size_bytes, modified) in target_files {
        let p_str = p.to_string_lossy().to_string();
        let file_name = p
            .file_name()
            .map(|n| n.to_string_lossy().to_string())
            .unwrap_or_default();
        let extension = p
            .extension()
            .and_then(|e| e.to_str())
            .map(|e| e.to_ascii_lowercase())
            .unwrap_or_default();
        let modified_dt: chrono::DateTime<chrono::Local> = modified.into();
        let modified_at = modified_dt.format("%Y-%m-%d %H:%M:%S").to_string();

        let (signature_status, signer) = sigs
            .get(&p_str)
            .cloned()
            .unwrap_or_else(|| ("Unknown".into(), None));
        let blake3 = hash_blake3(&p_str);
        let double_extension = detect_double_extension(&file_name);
        let rlo_spoof = has_rlo_char(&file_name);

        let (extracted_urls, extracted_ips) = extract_indicators(&p, &url_re, &ip_re);

        let mut threat_hits = Vec::new();
        let mut seen_hits = HashSet::new();
        for u in &extracted_urls {
            let host = url_host(u);
            if let Some((matched_on, feed_name, threat_type)) =
                datasets.match_entry(&u.to_ascii_lowercase(), &host)
            {
                if seen_hits.insert(u.clone()) {
                    threat_hits.push(PreExecThreatHit {
                        indicator: u.clone(),
                        feed_name,
                        threat_type,
                        matched_on: matched_on.to_string(),
                    });
                }
            }
        }
        for ip in &extracted_ips {
            if let Some((matched_on, feed_name, threat_type)) = datasets.match_entry("", ip) {
                if seen_hits.insert(ip.clone()) {
                    threat_hits.push(PreExecThreatHit {
                        indicator: ip.clone(),
                        feed_name,
                        threat_type,
                        matched_on: matched_on.to_string(),
                    });
                }
            }
        }

        let mut reasons = Vec::new();
        if !threat_hits.is_empty() {
            reasons.push(format!(
                "{} embedded indicator(s) matched local threat datasets",
                threat_hits.len()
            ));
        }
        if rlo_spoof {
            reasons.push("Unicode Right-to-Left Override (RLO) filename spoofing".into());
        }
        if let Some(ref dbl) = double_extension {
            reasons.push(format!("Masqueraded double extension ({dbl})"));
        }
        if signature_status == "NotSigned" || signature_status == "Invalid" {
            reasons.push(format!("Authenticode status: {signature_status}"));
        }
        if !extracted_urls.is_empty() || !extracted_ips.is_empty() {
            reasons.push(format!(
                "Embedded network indicators: {} URL(s), {} public IP(s)",
                extracted_urls.len(),
                extracted_ips.len()
            ));
        }

        let is_unsigned = signature_status == "NotSigned" || signature_status == "Invalid";
        let risk_level = if !threat_hits.is_empty() || rlo_spoof {
            "Critical"
        } else if double_extension.is_some()
            || (is_unsigned && (!extracted_urls.is_empty() || !extracted_ips.is_empty()))
        {
            "High"
        } else if is_unsigned || !extracted_urls.is_empty() || !extracted_ips.is_empty() {
            "Medium"
        } else {
            "Low"
        }
        .to_string();

        if risk_level == "Critical" {
            critical_count += 1;
        } else if risk_level == "High" {
            high_count += 1;
        }
        if !threat_hits.is_empty() {
            threat_hit_files += 1;
        }
        if double_extension.is_some() {
            double_ext_count += 1;
        }

        findings.push(PreExecFinding {
            path: p_str,
            file_name,
            extension,
            size_bytes,
            modified_at,
            blake3,
            signature_status,
            signer,
            double_extension,
            rlo_spoof,
            extracted_urls,
            extracted_ips,
            threat_hits,
            risk_level,
            reasons,
        });
    }

    findings.sort_by(|a, b| {
        let rank = |r: &str| match r {
            "Critical" => 3,
            "High" => 2,
            "Medium" => 1,
            _ => 0,
        };
        rank(&b.risk_level)
            .cmp(&rank(&a.risk_level))
            .then_with(|| b.modified_at.cmp(&a.modified_at))
    });

    Ok(PreExecReport {
        scanned_at: chrono::Local::now().format("%Y-%m-%d %H:%M:%S").to_string(),
        scanned_folders,
        total_files: findings.len(),
        critical_count,
        high_count,
        threat_hit_files,
        double_ext_count,
        dataset_entries: datasets.total_entries,
        findings,
    })
}

#[tauri::command]
pub fn get_pre_exec_default_folders() -> Vec<String> {
    default_folders()
        .into_iter()
        .map(|p| p.to_string_lossy().to_string())
        .collect()
}

#[tauri::command]
pub async fn scan_pre_exec(
    paths: Option<Vec<String>>,
    days_back: Option<u64>,
) -> Result<PreExecReport> {
    let days = days_back.unwrap_or(30);
    tauri::async_runtime::spawn_blocking(move || scan_internal(paths, days))
        .await
        .map_err(|e| YeCryptError::InvalidPath(e.to_string()))?
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn detects_masqueraded_double_extensions() {
        assert_eq!(
            detect_double_extension("invoice_2026.pdf.exe").as_deref(),
            Some(".pdf.exe")
        );
        assert_eq!(
            detect_double_extension("report.docx.ps1").as_deref(),
            Some(".docx.ps1")
        );
        assert_eq!(detect_double_extension("installer.exe"), None);
    }
}
