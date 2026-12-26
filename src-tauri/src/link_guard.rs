//! QR Code & Suspicious Link Verifier (Firewall / Privacy).
//!
//! Analyzes decoded QR payloads or pasted URLs, safely expands HTTP redirects
//! hop-by-hop without executing scripts or rendering HTML, checks for homograph
//! (Punycode `xn--`), embedded credentials (`user:pass@`), raw IP hosts, and
//! matches every hop + final destination against local threat datasets
//! (YecBot Catalog, URLhaus, OpenPhish, etc.).

use std::time::Duration;

use reqwest::blocking::Client;
use reqwest::redirect::Policy;
use serde::Serialize;
use tauri::AppHandle;

use crate::browser_scanner::LoadedDatasets;
use crate::error::{Result, YeCryptError};

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct RedirectHop {
    pub step: usize,
    pub status_code: Option<u16>,
    pub url: String,
    pub host: String,
    pub threat_match: Option<String>,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct LinkInspectionReport {
    pub input: String,
    pub scheme: String,
    pub final_url: String,
    pub final_host: String,
    pub hop_count: usize,
    pub hops: Vec<RedirectHop>,
    pub threat_matches: Vec<String>,
    pub warnings: Vec<String>,
    /// "safe" | "suspicious" | "malicious"
    pub risk_level: String,
    pub dataset_entries: usize,
}

fn extract_host(url: &str) -> String {
    url.split("://")
        .nth(1)
        .unwrap_or(url)
        .split('/')
        .next()
        .unwrap_or("")
        .split('@')
        .last()
        .unwrap_or("")
        .split(':')
        .next()
        .unwrap_or("")
        .to_ascii_lowercase()
}

fn resolve_location(base_url: &str, location: &str) -> String {
    let loc = location.trim();
    if loc.starts_with("http://") || loc.starts_with("https://") {
        return loc.to_string();
    }
    if loc.starts_with("//") {
        let scheme = base_url.split("://").next().unwrap_or("https");
        return format!("{scheme}:{loc}");
    }
    let scheme = base_url.split("://").next().unwrap_or("https");
    let authority = base_url
        .split("://")
        .nth(1)
        .unwrap_or("")
        .split('/')
        .next()
        .unwrap_or("");
    if loc.starts_with('/') {
        format!("{scheme}://{authority}{loc}")
    } else {
        format!("{scheme}://{authority}/{loc}")
    }
}

fn check_host_heuristics(url: &str, host: &str, warnings: &mut Vec<String>) {
    let low = url.to_ascii_lowercase();
    if low.starts_with("javascript:") || low.starts_with("data:text/html") {
        warnings.push("Dangerous executable URI scheme (javascript: / data:text/html).".into());
    }
    if host.contains("xn--") {
        warnings.push(format!("Punycode / IDN homograph domain detected ({host})."));
    }
    if let Some(after_scheme) = url.split("://").nth(1) {
        let auth = after_scheme.split('/').next().unwrap_or("");
        if auth.contains('@') {
            warnings.push("URL contains embedded userinfo (@) — common phishing obfuscation.".into());
        }
    }
    if !host.is_empty() && host.chars().all(|c| c.is_ascii_digit() || c == '.') {
        warnings.push(format!("Raw IPv4 address host ({host}) instead of a domain name."));
    }
    if low.starts_with("http://") {
        warnings.push("Unencrypted HTTP link (no TLS).".into());
    }
}

#[tauri::command]
pub async fn inspect_url_and_redirects(
    app: AppHandle,
    raw_input: String,
    expand_redirects: bool,
) -> Result<LinkInspectionReport> {
    tauri::async_runtime::spawn_blocking(move || {
        let trimmed = raw_input.trim().to_string();
        if trimmed.is_empty() {
            return Err(YeCryptError::InvalidFormat("Enter a URL or decode a QR code first.".into()));
        }

        let datasets = LoadedDatasets::load_enabled();
        let scheme = trimmed
            .split(':')
            .next()
            .unwrap_or("unknown")
            .to_ascii_lowercase();

        let mut hops = Vec::new();
        let mut threat_matches = Vec::new();
        let mut warnings = Vec::new();

        let initial_host = extract_host(&trimmed);
        check_host_heuristics(&trimmed, &initial_host, &mut warnings);

        let initial_hit = datasets
            .match_entry(&trimmed.to_ascii_lowercase(), &initial_host)
            .map(|(matched_on, feed, cat)| format!("{feed} ({cat} · {matched_on})"));
        if let Some(ref h) = initial_hit {
            threat_matches.push(format!("{trimmed}: {h}"));
        }

        let mut current_url = trimmed.clone();
        if expand_redirects && (scheme == "http" || scheme == "https") {
            let client = Client::builder()
                .redirect(Policy::none())
                .timeout(Duration::from_secs(6))
                .user_agent("YeCrypt-LinkGuard/1.0")
                .build()
                .map_err(|e| YeCryptError::PqcError(format!("HTTP client error: {e}")))?;

            for step in 0..10 {
                let host = extract_host(&current_url);
                let resp = client.head(&current_url).send().or_else(|_| client.get(&current_url).send());
                match resp {
                    Ok(r) => {
                        let code = r.status().as_u16();
                        let loc = r
                            .headers()
                            .get(reqwest::header::LOCATION)
                            .and_then(|v| v.to_str().ok())
                            .map(|s| s.to_string());

                        let hit = datasets
                            .match_entry(&current_url.to_ascii_lowercase(), &host)
                            .map(|(matched_on, feed, cat)| format!("{feed} ({cat} · {matched_on})"));
                        if let Some(ref h) = hit {
                            let msg = format!("{current_url}: {h}");
                            if !threat_matches.contains(&msg) {
                                threat_matches.push(msg);
                            }
                        }

                        hops.push(RedirectHop {
                            step,
                            status_code: Some(code),
                            url: current_url.clone(),
                            host,
                            threat_match: hit,
                        });

                        if (300..400).contains(&code) {
                            if let Some(next_loc) = loc {
                                let next_url = resolve_location(&current_url, &next_loc);
                                if next_url == current_url {
                                    break;
                                }
                                current_url = next_url;
                                continue;
                            }
                        }
                        break;
                    }
                    Err(e) => {
                        warnings.push(format!("Network probe stopped at hop {step}: {e}"));
                        hops.push(RedirectHop {
                            step,
                            status_code: None,
                            url: current_url.clone(),
                            host,
                            threat_match: initial_hit.clone(),
                        });
                        break;
                    }
                }
            }
        } else {
            hops.push(RedirectHop {
                step: 0,
                status_code: None,
                url: trimmed.clone(),
                host: initial_host.clone(),
                threat_match: initial_hit,
            });
        }

        let final_url = hops
            .last()
            .map(|h| h.url.clone())
            .unwrap_or_else(|| trimmed.clone());
        let final_host = extract_host(&final_url);
        if final_url != trimmed {
            check_host_heuristics(&final_url, &final_host, &mut warnings);
        }

        let risk_level = if !threat_matches.is_empty() {
            crate::notify::notify(
                &app,
                crate::notify::Category::VulnFound,
                &format!("link-guard:{final_host}"),
                "Malicious Link / QR Blocked",
                &format!("{} matched local threat datasets.", final_url),
            );
            "malicious".to_string()
        } else if !warnings.is_empty() {
            "suspicious".to_string()
        } else {
            "safe".to_string()
        };

        Ok(LinkInspectionReport {
            input: trimmed,
            scheme,
            final_url,
            final_host,
            hop_count: hops.len(),
            hops,
            threat_matches,
            warnings,
            risk_level,
            dataset_entries: datasets.total_entries,
        })
    })
    .await
    .map_err(|e| YeCryptError::InvalidPath(e.to_string()))?
}
