//! AI & Data Privacy: Prompt Sanitizer with Local Re-Hydration + Format-Preserving
//! Dataset Anonymizer (CSV / JSON).
//!
//! All sanitization, token mapping, and re-hydration happen 100% locally in memory
//! so secrets never leave the machine when prompting LLMs or sharing datasets.

use std::collections::{BTreeSet, HashMap};
use std::fs;
use std::path::Path;
use std::sync::{Mutex, OnceLock};

use regex::{Captures, Regex};
use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::error::{Result, YeCryptError};
use crate::history::OperationHistory;

#[derive(Default)]
pub struct PromptMapStore {
    /// session_id -> (placeholder -> original_value)
    sessions: Mutex<HashMap<String, HashMap<String, String>>>,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PromptSanitizeOptions {
    pub mask_secrets: bool,
    pub mask_emails: bool,
    pub mask_ips: bool,
    pub mask_paths: bool,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct PromptMappingEntry {
    pub placeholder: String,
    pub category: String,
    pub masked_preview: String,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct PromptSanitizeResult {
    pub session_id: String,
    pub sanitized_prompt: String,
    pub replacement_count: usize,
    pub mappings: Vec<PromptMappingEntry>,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct PromptRehydrateResult {
    pub rehydrated_text: String,
    pub restored_count: usize,
}

fn secret_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(
            r"\b(?:eyJ[A-Za-z0-9_-]{8,}\.eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}|sk-(?:proj-|live-|test-)?[A-Za-z0-9_-]{16,}|(?:pk|rk)_(?:live|test)_[A-Za-z0-9]{16,}|gh[pousr]_[A-Za-z0-9]{20,}|github_pat_[A-Za-z0-9_]{20,}|glpat-[A-Za-z0-9_-]{16,}|AIza[0-9A-Za-z_-]{30,}|A[KS]IA[0-9A-Z]{16}|xox[baprs]-[0-9A-Za-z-]{16,})\b"
        )
        .unwrap()
    })
}

fn kv_secret_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(
            r#"(?i)\b((?:api[_-]?key|access[_-]?token|secret[_-]?key|client[_-]?secret|password|passwd|bearer)\s*[:=\s]\s*["']?)([A-Za-z0-9._~+/=-]{8,})(["']?)"#
        )
        .unwrap()
    })
}

fn email_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b").unwrap())
}

fn ip_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(r"\b(?:(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)\.){3}(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)\b").unwrap()
    })
}

fn path_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(r"(?:[A-Za-z]:\\Users\\[^\\\s/:*?<>|]+|/home/[^/\s]+|/Users/[^/\s]+)").unwrap()
    })
}

fn mask_preview(raw: &str) -> String {
    let chars: Vec<char> = raw.chars().collect();
    if chars.len() <= 6 {
        return "***".into();
    }
    let head: String = chars.iter().take(3).collect();
    let tail: String = chars[chars.len() - 2..].iter().collect();
    format!("{head}…{tail}")
}

fn register_token(
    tag: &str,
    original: &str,
    category: &str,
    rev_cache: &mut HashMap<String, String>,
    placeholder_map: &mut HashMap<String, String>,
    entries: &mut Vec<PromptMappingEntry>,
) -> String {
    if let Some(existing) = rev_cache.get(original) {
        return existing.clone();
    }
    let h = blake3::hash(original.as_bytes()).to_hex();
    let placeholder = format!("__{tag}_{}__", &h[..6]);
    rev_cache.insert(original.to_string(), placeholder.clone());
    placeholder_map.insert(placeholder.clone(), original.to_string());
    entries.push(PromptMappingEntry {
        placeholder: placeholder.clone(),
        category: category.into(),
        masked_preview: mask_preview(original),
    });
    placeholder
}

#[tauri::command]
pub fn sanitize_prompt_with_map(
    store: tauri::State<'_, PromptMapStore>,
    prompt: String,
    session_id: Option<String>,
    options: PromptSanitizeOptions,
) -> Result<PromptSanitizeResult> {
    if prompt.trim().is_empty() {
        return Err(YeCryptError::InvalidFormat("Prompt text cannot be empty.".into()));
    }

    let sid = session_id
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| format!("sess_{}", &blake3::hash(prompt.as_bytes()).to_hex()[..8]));

    let mut placeholder_map: HashMap<String, String> = {
        let guard = store.sessions.lock().unwrap();
        guard.get(&sid).cloned().unwrap_or_default()
    };
    let mut rev_cache: HashMap<String, String> = placeholder_map
        .iter()
        .map(|(k, v)| (v.clone(), k.clone()))
        .collect();
    let mut entries = Vec::new();
    let mut count = 0usize;
    let mut out = prompt;

    if options.mask_secrets {
        out = secret_re()
            .replace_all(&out, |caps: &Captures| {
                count += 1;
                register_token(
                    "SECRET",
                    &caps[0],
                    "Token / Key",
                    &mut rev_cache,
                    &mut placeholder_map,
                    &mut entries,
                )
            })
            .into_owned();

        out = kv_secret_re()
            .replace_all(&out, |caps: &Captures| {
                count += 1;
                let ph = register_token(
                    "CRED",
                    &caps[2],
                    "Credential",
                    &mut rev_cache,
                    &mut placeholder_map,
                    &mut entries,
                );
                format!("{}{ph}{}", &caps[1], &caps[3])
            })
            .into_owned();
    }

    if options.mask_emails {
        out = email_re()
            .replace_all(&out, |caps: &Captures| {
                count += 1;
                register_token(
                    "EMAIL",
                    &caps[0],
                    "Email",
                    &mut rev_cache,
                    &mut placeholder_map,
                    &mut entries,
                )
            })
            .into_owned();
    }

    if options.mask_ips {
        out = ip_re()
            .replace_all(&out, |caps: &Captures| {
                count += 1;
                register_token(
                    "IP",
                    &caps[0],
                    "IPv4",
                    &mut rev_cache,
                    &mut placeholder_map,
                    &mut entries,
                )
            })
            .into_owned();
    }

    if options.mask_paths {
        out = path_re()
            .replace_all(&out, |caps: &Captures| {
                count += 1;
                register_token(
                    "PATH",
                    &caps[0],
                    "User Path",
                    &mut rev_cache,
                    &mut placeholder_map,
                    &mut entries,
                )
            })
            .into_owned();
    }

    {
        let mut guard = store.sessions.lock().unwrap();
        guard.insert(sid.clone(), placeholder_map);
    }

    Ok(PromptSanitizeResult {
        session_id: sid,
        sanitized_prompt: out,
        replacement_count: count,
        mappings: entries,
    })
}

#[tauri::command]
pub fn rehydrate_ai_response(
    store: tauri::State<'_, PromptMapStore>,
    session_id: String,
    response_text: String,
) -> Result<PromptRehydrateResult> {
    let map = {
        let guard = store.sessions.lock().unwrap();
        guard
            .get(session_id.trim())
            .cloned()
            .ok_or_else(|| YeCryptError::InvalidKey("Session map not found. Sanitize a prompt first.".into()))?
    };

    let mut out = response_text;
    let mut restored_count = 0usize;
    for (placeholder, original) in map {
        if out.contains(&placeholder) {
            let occurrences = out.matches(&placeholder).count();
            restored_count += occurrences;
            out = out.replace(&placeholder, &original);
        }
    }

    Ok(PromptRehydrateResult {
        rehydrated_text: out,
        restored_count,
    })
}

#[tauri::command]
pub fn clear_prompt_session(store: tauri::State<'_, PromptMapStore>, session_id: String) {
    let mut guard = store.sessions.lock().unwrap();
    guard.remove(session_id.trim());
}

// ───────────────────── Format-Preserving Dataset Anonymizer ─────────────────────

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct DatasetInspectResult {
    pub format: String,
    pub fields: Vec<String>,
    pub suggested_sensitive: Vec<String>,
    pub row_count: usize,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct DatasetAnonymizeResult {
    pub output_path: Option<String>,
    pub preview_text: String,
    pub format: String,
    pub rows_processed: usize,
    pub cells_anonymized: usize,
}

fn is_sensitive_field_name(name: &str) -> bool {
    let l = name.to_ascii_lowercase();
    [
        "email", "mail", "name", "full_name", "first_name", "last_name", "user", "username",
        "phone", "tel", "mobile", "ip", "ip_address", "cpf", "cnpj", "ssn", "tax_id", "card",
        "token", "secret", "api_key", "address",
    ]
    .iter()
    .any(|kw| l.contains(kw))
}

fn format_preserving_anonymize(field_name: &str, value: &str, salt: &str) -> String {
    let trimmed = value.trim();
    if trimmed.is_empty() {
        return value.to_string();
    }
    let digest = blake3::hash(format!("{salt}:{field_name}:{trimmed}").as_bytes());
    let b = digest.as_bytes();
    let hex_short = &digest.to_hex()[..6];
    let lower_field = field_name.to_ascii_lowercase();

    // Email format preservation
    if trimmed.contains('@') && trimmed.contains('.') {
        let domain_tag = format!("domain-{}.invalid", &digest.to_hex()[6..10]);
        return format!("user_{hex_short}@{domain_tag}");
    }

    // IPv4 format preservation (RFC1918 10.x.y.z)
    if ip_re().is_match(trimmed) && trimmed.split('.').count() == 4 {
        return format!("10.{}.{}.{}", b[0], b[1], (b[2] % 253) + 1);
    }

    // Numeric / Phone / Card / CPF-like digit preservation
    let digit_count = trimmed.chars().filter(|c| c.is_ascii_digit()).count();
    if digit_count >= 6 && digit_count * 2 >= trimmed.len() {
        let mut idx = 0usize;
        return trimmed
            .chars()
            .map(|c| {
                if c.is_ascii_digit() {
                    let d = (b[idx % 32] % 10) as u8;
                    idx += 1;
                    (b'0' + d) as char
                } else {
                    c
                }
            })
            .collect();
    }

    if lower_field.contains("name") || lower_field.contains("user") {
        return format!("Anon_{hex_short}");
    }

    format!("anon_{hex_short}")
}

fn split_csv_line(line: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut cur = String::new();
    let mut in_quotes = false;
    let mut chars = line.chars().peekable();
    while let Some(c) = chars.next() {
        match c {
            '"' => {
                if in_quotes && chars.peek() == Some(&'"') {
                    cur.push('"');
                    chars.next();
                } else {
                    in_quotes = !in_quotes;
                }
            }
            ',' if !in_quotes => {
                out.push(cur.clone());
                cur.clear();
            }
            _ => cur.push(c),
        }
    }
    out.push(cur);
    out
}

fn escape_csv_cell(s: &str) -> String {
    if s.contains(',') || s.contains('"') || s.contains('\n') {
        format!("\"{}\"", s.replace('"', "\"\""))
    } else {
        s.to_string()
    }
}

fn anonymize_json_value(
    val: &mut Value,
    selected: &BTreeSet<String>,
    salt: &str,
    cells_anonymized: &mut usize,
) {
    match val {
        Value::Object(map) => {
            for (k, v) in map.iter_mut() {
                if selected.contains(k) {
                    match v {
                        Value::String(s) => {
                            *s = format_preserving_anonymize(k, s, salt);
                            *cells_anonymized += 1;
                        }
                        Value::Number(n) => {
                            let s = format_preserving_anonymize(k, &n.to_string(), salt);
                            if let Ok(num) = s.parse::<i64>() {
                                *v = Value::Number(num.into());
                            } else {
                                *v = Value::String(s);
                            }
                            *cells_anonymized += 1;
                        }
                        _ => anonymize_json_value(v, selected, salt, cells_anonymized),
                    }
                } else {
                    anonymize_json_value(v, selected, salt, cells_anonymized);
                }
            }
        }
        Value::Array(arr) => {
            for item in arr.iter_mut() {
                anonymize_json_value(item, selected, salt, cells_anonymized);
            }
        }
        _ => {}
    }
}

#[tauri::command]
pub fn inspect_dataset_fields(
    input_path: Option<String>,
    raw_text: Option<String>,
) -> Result<DatasetInspectResult> {
    let text = match (input_path.as_deref(), raw_text.as_deref()) {
        (Some(p), _) if !p.trim().is_empty() => fs::read_to_string(p.trim())?,
        (_, Some(t)) if !t.trim().is_empty() => t.to_string(),
        _ => return Err(YeCryptError::InvalidFormat("Provide a dataset file or text.".into())),
    };

    let trimmed = text.trim_start();
    if trimmed.starts_with('[') || trimmed.starts_with('{') {
        let val: Value = serde_json::from_str(trimmed)
            .map_err(|e| YeCryptError::InvalidFormat(format!("Invalid JSON: {e}")))?;
        let mut fields = BTreeSet::new();
        let row_count = match &val {
            Value::Array(arr) => {
                for item in arr.iter().take(50) {
                    if let Value::Object(m) = item {
                        for k in m.keys() {
                            fields.insert(k.clone());
                        }
                    }
                }
                arr.len()
            }
            Value::Object(m) => {
                for k in m.keys() {
                    fields.insert(k.clone());
                }
                1
            }
            _ => 0,
        };
        let fields_vec: Vec<String> = fields.into_iter().collect();
        let suggested_sensitive = fields_vec
            .iter()
            .filter(|f| is_sensitive_field_name(f))
            .cloned()
            .collect();
        return Ok(DatasetInspectResult {
            format: "json".into(),
            fields: fields_vec,
            suggested_sensitive,
            row_count,
        });
    }

    let lines: Vec<&str> = text.lines().filter(|l| !l.trim().is_empty()).collect();
    if lines.is_empty() {
        return Err(YeCryptError::InvalidFormat("CSV dataset is empty.".into()));
    }
    let fields = split_csv_line(lines[0]);
    let suggested_sensitive = fields
        .iter()
        .filter(|f| is_sensitive_field_name(f))
        .cloned()
        .collect();
    Ok(DatasetInspectResult {
        format: "csv".into(),
        fields,
        suggested_sensitive,
        row_count: lines.len().saturating_sub(1),
    })
}

#[tauri::command]
pub fn anonymize_dataset(
    history: tauri::State<'_, OperationHistory>,
    input_path: Option<String>,
    raw_text: Option<String>,
    output_path: Option<String>,
    selected_fields: Vec<String>,
    salt: Option<String>,
) -> Result<DatasetAnonymizeResult> {
    let text = match (input_path.as_deref(), raw_text.as_deref()) {
        (Some(p), _) if !p.trim().is_empty() => fs::read_to_string(p.trim())?,
        (_, Some(t)) if !t.trim().is_empty() => t.to_string(),
        _ => return Err(YeCryptError::InvalidFormat("Provide a dataset file or text.".into())),
    };

    let selected: BTreeSet<String> = selected_fields.into_iter().collect();
    let salt_use = salt.unwrap_or_else(|| "yecrypt-anon-v1".into());
    let trimmed = text.trim_start();

    let (result_text, format, rows_processed, cells_anonymized) =
        if trimmed.starts_with('[') || trimmed.starts_with('{') {
            let mut val: Value = serde_json::from_str(trimmed)
                .map_err(|e| YeCryptError::InvalidFormat(format!("Invalid JSON: {e}")))?;
            let mut cells = 0usize;
            anonymize_json_value(&mut val, &selected, &salt_use, &mut cells);
            let rows = match &val {
                Value::Array(a) => a.len(),
                _ => 1,
            };
            let pretty = serde_json::to_string_pretty(&val)
                .map_err(|e| YeCryptError::InvalidFormat(e.to_string()))?;
            (pretty, "json".to_string(), rows, cells)
        } else {
            let lines: Vec<&str> = text.lines().collect();
            if lines.is_empty() {
                return Err(YeCryptError::InvalidFormat("CSV dataset is empty.".into()));
            }
            let headers = split_csv_line(lines[0]);
            let mut out_lines = vec![lines[0].to_string()];
            let mut rows = 0usize;
            let mut cells = 0usize;

            for line in lines.iter().skip(1) {
                if line.trim().is_empty() {
                    continue;
                }
                rows += 1;
                let cols = split_csv_line(line);
                let mut new_cols = Vec::with_capacity(cols.len());
                for (i, col) in cols.into_iter().enumerate() {
                    if let Some(h) = headers.get(i) {
                        if selected.contains(h) {
                            cells += 1;
                            new_cols.push(escape_csv_cell(&format_preserving_anonymize(
                                h, &col, &salt_use,
                            )));
                            continue;
                        }
                    }
                    new_cols.push(escape_csv_cell(&col));
                }
                out_lines.push(new_cols.join(","));
            }
            (out_lines.join("\n"), "csv".to_string(), rows, cells)
        };

    let saved_path = if let Some(out) = output_path.filter(|s| !s.trim().is_empty()) {
        fs::write(out.trim(), result_text.as_bytes())?;
        history.record(
            "Dataset Anonymizer",
            Path::new(out.trim())
                .file_name()
                .and_then(|n| n.to_str())
                .unwrap_or("dataset"),
            Some(out.trim()),
            &format!("{format} · {rows_processed} rows, {cells_anonymized} cells"),
        );
        Some(out)
    } else {
        None
    };

    let preview_text = result_text.lines().take(60).collect::<Vec<_>>().join("\n");

    Ok(DatasetAnonymizeResult {
        output_path: saved_path,
        preview_text,
        format,
        rows_processed,
        cells_anonymized,
    })
}
