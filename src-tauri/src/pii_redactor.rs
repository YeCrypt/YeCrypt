//! Offline PII & Secret Redactor for `.log`, `.txt`, `.json`, and `.csv`.
//!
//! Masks API keys, Bearer tokens, JWTs, private/public IPv4 addresses, emails,
//! and Luhn-validated payment card numbers 100% locally before sharing logs or
//! datasets with support, teammates, or LLMs.

use std::collections::HashMap;
use std::fs;
use std::path::Path;
use std::sync::OnceLock;

use regex::{Captures, Regex};
use serde::{Deserialize, Serialize};

use crate::error::{Result, YeCryptError};
use crate::history::OperationHistory;

#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct RedactionOptions {
    pub redact_api_keys: bool,
    pub redact_jwt: bool,
    pub redact_private_ips: bool,
    #[serde(default)]
    pub redact_all_ips: bool,
    pub redact_emails: bool,
    pub redact_cards: bool,
    /// When true, replaces identical secrets with deterministic `[TYPE_xxxxxx]` tags.
    #[serde(default = "yes")]
    pub deterministic_tokens: bool,
}

fn yes() -> bool {
    true
}

#[derive(Debug, Clone, Default, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct RedactionCounts {
    pub api_keys: usize,
    pub jwts: usize,
    pub ips: usize,
    pub emails: usize,
    pub cards: usize,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct RedactionFinding {
    pub category: String,
    pub replacement: String,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct RedactionReport {
    pub redacted_text: String,
    pub total_redactions: usize,
    pub counts: RedactionCounts,
    pub findings: Vec<RedactionFinding>,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct FileRedactionResult {
    pub output_path: String,
    pub output_size: u64,
    pub blake3: String,
    pub total_redactions: usize,
    pub counts: RedactionCounts,
}

fn jwt_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(r"\beyJ[A-Za-z0-9_-]{8,}\.eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\b").unwrap()
    })
}

fn api_key_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(
            r"\b(?:sk-(?:proj-|live-|test-)?[A-Za-z0-9_-]{16,}|(?:pk|rk)_(?:live|test)_[A-Za-z0-9]{16,}|gh[pousr]_[A-Za-z0-9]{20,}|github_pat_[A-Za-z0-9_]{20,}|glpat-[A-Za-z0-9_-]{16,}|AIza[0-9A-Za-z_-]{30,}|A[KS]IA[0-9A-Z]{16}|xox[baprs]-[0-9A-Za-z-]{16,})\b"
        )
        .unwrap()
    })
}

fn bearer_kv_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(
            r#"(?i)\b(authorization\s*[:=]\s*bearer\s+|(?:api[_-]?key|access[_-]?token|secret[_-]?key|client[_-]?secret|password|passwd|pwd)\s*[:=]\s*["']?)([A-Za-z0-9._~+/=-]{8,})(["']?)"#
        )
        .unwrap()
    })
}

fn email_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b").unwrap()
    })
}

fn ipv4_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(r"\b(?:(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)\.){3}(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)\b").unwrap()
    })
}

fn card_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r"\b(?:\d[ -]*?){13,19}\b").unwrap())
}

fn is_private_ipv4(ip: &str) -> bool {
    let parts: Vec<u8> = ip.split('.').filter_map(|p| p.parse::<u8>().ok()).collect();
    if parts.len() != 4 {
        return false;
    }
    parts[0] == 10
        || parts[0] == 127
        || (parts[0] == 172 && (16..=31).contains(&parts[1]))
        || (parts[0] == 192 && parts[1] == 168)
        || (parts[0] == 169 && parts[1] == 254)
}

fn luhn_valid(raw: &str) -> bool {
    let digits: Vec<u32> = raw.chars().filter_map(|c| c.to_digit(10)).collect();
    if !(13..=19).contains(&digits.len()) {
        return false;
    }
    let mut sum = 0u32;
    let mut double = false;
    for &d in digits.iter().rev() {
        let mut v = d;
        if double {
            v *= 2;
            if v > 9 {
                v -= 9;
            }
        }
        sum += v;
        double = !double;
    }
    sum % 10 == 0
}

fn make_token(
    tag: &str,
    original: &str,
    deterministic: bool,
    cache: &mut HashMap<String, String>,
) -> String {
    if !deterministic {
        return format!("[REDACTED_{tag}]");
    }
    let key = format!("{tag}:{original}");
    if let Some(existing) = cache.get(&key) {
        return existing.clone();
    }
    let hash = blake3::hash(original.as_bytes()).to_hex();
    let token = format!("[{tag}_{}]", &hash[..6]);
    cache.insert(key, token.clone());
    token
}

pub fn redact_text_internal(input: &str, opts: &RedactionOptions) -> RedactionReport {
    let mut text = input.to_string();
    let mut counts = RedactionCounts::default();
    let mut findings = Vec::new();
    let mut cache = HashMap::new();

    if opts.redact_jwt {
        text = jwt_re()
            .replace_all(&text, |caps: &Captures| {
                counts.jwts += 1;
                let rep = make_token("JWT", &caps[0], opts.deterministic_tokens, &mut cache);
                if findings.len() < 50 {
                    findings.push(RedactionFinding {
                        category: "JWT".into(),
                        replacement: rep.clone(),
                    });
                }
                rep
            })
            .into_owned();
    }

    if opts.redact_api_keys {
        text = api_key_re()
            .replace_all(&text, |caps: &Captures| {
                counts.api_keys += 1;
                let rep = make_token("KEY", &caps[0], opts.deterministic_tokens, &mut cache);
                if findings.len() < 50 {
                    findings.push(RedactionFinding {
                        category: "API Key".into(),
                        replacement: rep.clone(),
                    });
                }
                rep
            })
            .into_owned();

        text = bearer_kv_re()
            .replace_all(&text, |caps: &Captures| {
                counts.api_keys += 1;
                let rep = make_token("SECRET", &caps[2], opts.deterministic_tokens, &mut cache);
                if findings.len() < 50 {
                    findings.push(RedactionFinding {
                        category: "Credential".into(),
                        replacement: rep.clone(),
                    });
                }
                format!("{}{rep}{}", &caps[1], &caps[3])
            })
            .into_owned();
    }

    if opts.redact_emails {
        text = email_re()
            .replace_all(&text, |caps: &Captures| {
                counts.emails += 1;
                let rep = make_token("EMAIL", &caps[0], opts.deterministic_tokens, &mut cache);
                if findings.len() < 50 {
                    findings.push(RedactionFinding {
                        category: "Email".into(),
                        replacement: rep.clone(),
                    });
                }
                rep
            })
            .into_owned();
    }

    if opts.redact_private_ips || opts.redact_all_ips {
        text = ipv4_re()
            .replace_all(&text, |caps: &Captures| {
                let ip = &caps[0];
                if !opts.redact_all_ips && !is_private_ipv4(ip) {
                    return ip.to_string();
                }
                counts.ips += 1;
                let rep = make_token("IP", ip, opts.deterministic_tokens, &mut cache);
                if findings.len() < 50 {
                    findings.push(RedactionFinding {
                        category: "IPv4".into(),
                        replacement: rep.clone(),
                    });
                }
                rep
            })
            .into_owned();
    }

    if opts.redact_cards {
        text = card_re()
            .replace_all(&text, |caps: &Captures| {
                let raw = &caps[0];
                if !luhn_valid(raw) {
                    return raw.to_string();
                }
                counts.cards += 1;
                let rep = make_token("CARD", raw, opts.deterministic_tokens, &mut cache);
                if findings.len() < 50 {
                    findings.push(RedactionFinding {
                        category: "Card".into(),
                        replacement: rep.clone(),
                    });
                }
                rep
            })
            .into_owned();
    }

    let total_redactions =
        counts.api_keys + counts.jwts + counts.ips + counts.emails + counts.cards;

    RedactionReport {
        redacted_text: text,
        total_redactions,
        counts,
        findings,
    }
}

#[tauri::command]
pub fn redact_text_payload(text: String, options: RedactionOptions) -> Result<RedactionReport> {
    if text.is_empty() {
        return Err(YeCryptError::InvalidFormat("Input text cannot be empty.".into()));
    }
    Ok(redact_text_internal(&text, &options))
}

#[tauri::command]
pub async fn redact_file_payload(
    history: tauri::State<'_, OperationHistory>,
    input_path: String,
    output_path: Option<String>,
    options: RedactionOptions,
) -> Result<FileRedactionResult> {
    let hist = history.inner().clone();
    tauri::async_runtime::spawn_blocking(move || {
        let inp = Path::new(input_path.trim());
        if !inp.is_file() {
            return Err(YeCryptError::InvalidPath(format!(
                "File not found: {input_path}"
            )));
        }
        let raw = fs::read_to_string(inp).map_err(|_| {
            YeCryptError::InvalidFormat("Only UTF-8 text files (.log, .txt, .json, .csv) are supported.".into())
        })?;
        let rep = redact_text_internal(&raw, &options);

        let out = output_path
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty())
            .unwrap_or_else(|| {
                let stem = inp.file_stem().and_then(|s| s.to_str()).unwrap_or("redacted");
                let ext = inp.extension().and_then(|e| e.to_str()).unwrap_or("txt");
                let parent = inp.parent().unwrap_or_else(|| Path::new("."));
                parent
                    .join(format!("{stem}.redacted.{ext}"))
                    .display()
                    .to_string()
            });

        fs::write(&out, rep.redacted_text.as_bytes())?;
        let blake3 = blake3::hash(rep.redacted_text.as_bytes()).to_hex().to_string();
        let output_size = rep.redacted_text.len() as u64;

        hist.record(
            "PII Redactor",
            inp.file_name().and_then(|n| n.to_str()).unwrap_or("log"),
            Some(&out),
            &format!("{} redaction(s)", rep.total_redactions),
        );

        Ok(FileRedactionResult {
            output_path: out,
            output_size,
            blake3,
            total_redactions: rep.total_redactions,
            counts: rep.counts,
        })
    })
    .await
    .map_err(|e| YeCryptError::InvalidPath(e.to_string()))?
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn redacts_secrets_ips_emails_and_jwts() {
        let sample = "user=alice@example.com ip=192.168.1.45 key=sk_live_1234567890abcdef1234";
        let rep = redact_text_internal(
            sample,
            &RedactionOptions {
                redact_api_keys: true,
                redact_jwt: true,
                redact_private_ips: true,
                redact_all_ips: false,
                redact_emails: true,
                redact_cards: true,
                deterministic_tokens: true,
            },
        );
        assert_eq!(rep.counts.emails, 1);
        assert_eq!(rep.counts.ips, 1);
        assert_eq!(rep.counts.api_keys, 1);
        assert!(!rep.redacted_text.contains("alice@example.com"));
        assert!(!rep.redacted_text.contains("192.168.1.45"));
        assert!(!rep.redacted_text.contains("sk_live_"));
    }
}
