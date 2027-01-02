//! Breach Radar: audits vault passwords & emails against HIBP k-Anonymity (5-char SHA-1 prefix)
//! and imported offline breach databases, producing a prioritized remediation queue.

use std::collections::{HashMap, HashSet};
use std::fs;
use std::path::Path;

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use sha1::{Digest as Sha1Digest, Sha1};
use sha2::Sha256;
use tauri::{AppHandle, Emitter, State};

use crate::crypto::password_check::check_password_offline;
use crate::crypto::pqc::StoredKeyRecord;
use crate::error::{Result, YeCryptError};
use crate::passwords::{DecryptedPasswordEntry, PasswordVault};
use crate::pwned;
use crate::vault::KeyVault;
use crate::ActiveVaultPaths;

const DB_FILE: &str = "breach_radar_db.json";

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct BreachSourceInfo {
    pub id: String,
    pub name: String,
    pub kind: String,
    pub entry_count: usize,
    pub imported_at: String,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
struct BreachRadarDb {
    #[serde(default)]
    sources: Vec<BreachSourceInfo>,
    /// Uppercase 40-char SHA-1 -> source name.
    #[serde(default)]
    password_sha1s: HashMap<String, String>,
    /// Lowercase email -> source name.
    #[serde(default)]
    emails: HashMap<String, String>,
    /// Lowercase domain -> source name.
    #[serde(default)]
    domains: HashMap<String, String>,
    #[serde(default)]
    last_scan_at: Option<String>,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct BreachRadarDbStatus {
    pub password_hash_count: usize,
    pub email_count: usize,
    pub domain_count: usize,
    pub sources: Vec<BreachSourceInfo>,
    pub last_scan_at: Option<String>,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct BreachImportResult {
    pub source: BreachSourceInfo,
    pub added_hashes: usize,
    pub added_emails: usize,
    pub added_domains: usize,
    pub skipped_lines: usize,
    pub status: BreachRadarDbStatus,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct BreachRadarFinding {
    pub id: String,
    pub service: String,
    pub username: String,
    pub url: String,
    pub updated_at: String,
    pub age_days: i64,
    pub hibp_count: u64,
    pub offline_password_source: Option<String>,
    pub offline_email_source: Option<String>,
    pub offline_domain_source: Option<String>,
    pub is_common_pattern: bool,
    pub reuse_count: usize,
    pub password_score: u8,
    pub priority: String,
    pub priority_score: u8,
    pub reasons: Vec<String>,
    pub recommended_action: String,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct BreachRadarReport {
    pub total_entries: usize,
    pub analyzed: usize,
    pub skipped: usize,
    pub hibp_enabled: bool,
    pub hibp_checked: usize,
    pub hibp_failed: usize,
    pub hibp_error: Option<String>,
    pub critical_count: usize,
    pub high_count: usize,
    pub medium_count: usize,
    pub breached_passwords_count: usize,
    pub breached_emails_count: usize,
    pub reused_compromised_count: usize,
    pub scanned_at: String,
    pub queue: Vec<BreachRadarFinding>,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct SingleBreachCheckResult {
    pub kind: String,
    pub hibp_count: u64,
    pub hibp_checked: bool,
    pub hibp_error: Option<String>,
    pub offline_source: Option<String>,
    pub is_common_pattern: bool,
    pub password_score: Option<u8>,
}

#[derive(Clone, Serialize)]
#[serde(rename_all = "camelCase")]
struct BreachProgress {
    done: usize,
    total: usize,
    phase: String,
}

fn db_path(active_dir: &Path) -> PathBufWrapper {
    PathBufWrapper(active_dir.join(DB_FILE))
}

struct PathBufWrapper(std::path::PathBuf);

fn load_db(active_dir: &Path) -> BreachRadarDb {
    let p = db_path(active_dir).0;
    let Ok(raw) = fs::read_to_string(p) else {
        return BreachRadarDb::default();
    };
    serde_json::from_str(&raw).unwrap_or_default()
}

fn save_db(active_dir: &Path, db: &BreachRadarDb) -> Result<()> {
    let p = db_path(active_dir).0;
    if let Some(parent) = p.parent() {
        fs::create_dir_all(parent)?;
    }
    let json = serde_json::to_string_pretty(db)
        .map_err(|e| YeCryptError::PqcError(format!("Failed to serialize breach DB: {e}")))?;
    fs::write(p, json)?;
    Ok(())
}

fn db_status(db: &BreachRadarDb) -> BreachRadarDbStatus {
    BreachRadarDbStatus {
        password_hash_count: db.password_sha1s.len(),
        email_count: db.emails.len(),
        domain_count: db.domains.len(),
        sources: db.sources.clone(),
        last_scan_at: db.last_scan_at.clone(),
    }
}

fn is_hex_sha1(s: &str) -> bool {
    s.len() == 40 && s.bytes().all(|b| b.is_ascii_hexdigit())
}

fn sha1_upper(value: &str) -> String {
    hex::encode_upper(Sha1::digest(value.as_bytes()))
}

fn extract_email_domain(username: &str) -> Option<String> {
    let (_, dom) = username.trim().split_once('@')?;
    let dom = dom.trim().to_ascii_lowercase();
    if dom.contains('.') && !dom.contains(' ') {
        Some(dom)
    } else {
        None
    }
}

fn extract_url_host(url: &str) -> Option<String> {
    let trimmed = url.trim();
    if trimmed.is_empty() {
        return None;
    }
    let without_scheme = trimmed
        .strip_prefix("https://")
        .or_else(|| trimmed.strip_prefix("http://"))
        .unwrap_or(trimmed);
    let host_port = without_scheme.split(['/', '?', '#']).next()?;
    let host = host_port.split(':').next()?.trim().to_ascii_lowercase();
    let host = host.strip_prefix("www.").unwrap_or(&host).to_string();
    if host.contains('.') && !host.contains(' ') {
        Some(host)
    } else {
        None
    }
}

fn parse_and_insert(
    db: &mut BreachRadarDb,
    content: &str,
    source_name: &str,
    mode: &str,
) -> (usize, usize, usize, usize) {
    let mut added_hashes = 0usize;
    let mut added_emails = 0usize;
    let mut added_domains = 0usize;
    let mut skipped = 0usize;

    for raw_line in content.lines() {
        let line = raw_line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }

        // Handle CSV or HIBP `HASH:COUNT` lines cleanly.
        let primary = if let Some((left, _)) = line.split_once(',') {
            left.trim().trim_matches('"')
        } else if let Some((left, right)) = line.split_once(':') {
            if is_hex_sha1(left.trim()) && right.trim().chars().all(|c| c.is_ascii_digit()) {
                left.trim()
            } else {
                line
            }
        } else {
            line
        };

        if primary.is_empty() {
            skipped += 1;
            continue;
        }

        match mode {
            "hashes" => {
                if is_hex_sha1(primary) {
                    let h = primary.to_ascii_uppercase();
                    if !db.password_sha1s.contains_key(&h) {
                        added_hashes += 1;
                    }
                    db.password_sha1s.insert(h, source_name.to_string());
                } else {
                    skipped += 1;
                }
            }
            "passwords" => {
                let h = sha1_upper(primary);
                if !db.password_sha1s.contains_key(&h) {
                    added_hashes += 1;
                }
                db.password_sha1s.insert(h, source_name.to_string());
            }
            "emails" => {
                let email = primary.to_ascii_lowercase();
                if email.contains('@') && email.contains('.') && !email.contains(' ') {
                    if !db.emails.contains_key(&email) {
                        added_emails += 1;
                    }
                    db.emails.insert(email, source_name.to_string());
                } else {
                    skipped += 1;
                }
            }
            "domains" => {
                let dom = primary
                    .trim_start_matches("http://")
                    .trim_start_matches("https://")
                    .split('/')
                    .next()
                    .unwrap_or(primary)
                    .trim_start_matches("www.")
                    .to_ascii_lowercase();
                if dom.contains('.') && !dom.contains(' ') && !dom.contains('@') {
                    if !db.domains.contains_key(&dom) {
                        added_domains += 1;
                    }
                    db.domains.insert(dom, source_name.to_string());
                } else {
                    skipped += 1;
                }
            }
            _ => {
                // "auto": SHA-1 hash -> email -> plaintext password (hashed immediately)
                if is_hex_sha1(primary) {
                    let h = primary.to_ascii_uppercase();
                    if !db.password_sha1s.contains_key(&h) {
                        added_hashes += 1;
                    }
                    db.password_sha1s.insert(h, source_name.to_string());
                } else if primary.contains('@')
                    && primary.split_once('@').is_some_and(|(_, d)| d.contains('.'))
                    && !primary.contains(' ')
                {
                    let email = primary.to_ascii_lowercase();
                    if !db.emails.contains_key(&email) {
                        added_emails += 1;
                    }
                    db.emails.insert(email, source_name.to_string());
                } else {
                    let h = sha1_upper(primary);
                    if !db.password_sha1s.contains_key(&h) {
                        added_hashes += 1;
                    }
                    db.password_sha1s.insert(h, source_name.to_string());
                }
            }
        }
    }

    (added_hashes, added_emails, added_domains, skipped)
}

fn build_report(
    decrypted: &[DecryptedPasswordEntry],
    total_entries: usize,
    db: &BreachRadarDb,
    hibp_outcome: Option<&pwned::BreachOutcome>,
    now: DateTime<Utc>,
) -> BreachRadarReport {
    let mut reuse_groups: HashMap<[u8; 32], usize> = HashMap::new();
    for e in decrypted {
        if !e.password.is_empty() {
            let digest: [u8; 32] = Sha256::digest(e.password.as_bytes()).into();
            *reuse_groups.entry(digest).or_insert(0) += 1;
        }
    }

    let hibp_map: HashMap<&str, u64> = hibp_outcome
        .map(|o| {
            o.breached
                .iter()
                .map(|(id, count)| (id.as_str(), *count))
                .collect()
        })
        .unwrap_or_default();

    let mut queue = Vec::new();
    let mut breached_passwords_count = 0usize;
    let mut breached_emails_count = 0usize;
    let mut reused_compromised_count = 0usize;

    for e in decrypted {
        let sha1 = if e.password.is_empty() {
            String::new()
        } else {
            sha1_upper(&e.password)
        };
        let hibp_count = hibp_map.get(e.id.as_str()).copied().unwrap_or(0);
        let offline_password_source = if !sha1.is_empty() {
            db.password_sha1s.get(&sha1).cloned()
        } else {
            None
        };

        let username_lower = e.username.trim().to_ascii_lowercase();
        let offline_email_source = if !username_lower.is_empty() {
            db.emails.get(&username_lower).cloned()
        } else {
            None
        };

        let offline_domain_source = extract_email_domain(&e.username)
            .and_then(|d| db.domains.get(&d).cloned())
            .or_else(|| extract_url_host(&e.url).and_then(|h| db.domains.get(&h).cloned()));

        let check = check_password_offline(&e.password);
        let is_common_pattern = check.is_common_breach;

        let reuse_count = if e.password.is_empty() {
            1
        } else {
            let digest: [u8; 32] = Sha256::digest(e.password.as_bytes()).into();
            reuse_groups.get(&digest).copied().unwrap_or(1)
        };

        let has_breach_signal = hibp_count > 0
            || offline_password_source.is_some()
            || offline_email_source.is_some()
            || offline_domain_source.is_some()
            || is_common_pattern;

        if !has_breach_signal {
            continue;
        }

        let age_days = DateTime::parse_from_rfc3339(&e.updated_at)
            .map(|dt| (now - dt.with_timezone(&Utc)).num_days().max(0))
            .unwrap_or(0);

        let mut score: u16 = 0;
        let mut reasons = Vec::new();

        if hibp_count > 0 {
            breached_passwords_count += 1;
            score += 45;
            if hibp_count >= 10_000 {
                score += 20;
            } else if hibp_count >= 100 {
                score += 10;
            }
            reasons.push(format!("Password seen {hibp_count}x in HIBP breaches"));
        }

        if let Some(src) = &offline_password_source {
            if hibp_count == 0 {
                breached_passwords_count += 1;
            }
            score += 45;
            reasons.push(format!("Password matched offline list ({src})"));
        }

        if let Some(src) = &offline_email_source {
            breached_emails_count += 1;
            score += 30;
            reasons.push(format!("Account email found in offline breach ({src})"));
        }

        if let Some(src) = &offline_domain_source {
            score += 15;
            reasons.push(format!("Domain listed in offline breach ({src})"));
        }

        if is_common_pattern {
            score += 20;
            reasons.push("Matches common leaked password pattern".to_string());
        }

        if reuse_count > 1 {
            reused_compromised_count += 1;
            score += 20;
            reasons.push(format!("Reused across {reuse_count} vault accounts"));
        }

        if age_days > 180 {
            score += 5;
            reasons.push(format!("Password unchanged for {age_days} days"));
        }

        let priority_score = score.min(100) as u8;
        let priority = if priority_score >= 75 {
            "critical"
        } else if priority_score >= 45 {
            "high"
        } else if priority_score >= 20 {
            "medium"
        } else {
            "low"
        }
        .to_string();

        let recommended_action = if (hibp_count > 0 || offline_password_source.is_some())
            && reuse_count > 1
        {
            format!(
                "Rotate immediately with a unique password and replace it on all {reuse_count} reusing accounts."
            )
        } else if hibp_count > 0 || offline_password_source.is_some() {
            "Rotate this compromised password immediately and enable 2FA if available.".to_string()
        } else if offline_email_source.is_some() {
            "Email appeared in a breach list: rotate password if old and watch for credential stuffing.".to_string()
        } else if is_common_pattern {
            "Replace common leaked pattern with a generated 20+ char passphrase.".to_string()
        } else {
            "Review account security and rotate credentials proactively.".to_string()
        };

        queue.push(BreachRadarFinding {
            id: e.id.clone(),
            service: e.service.clone(),
            username: e.username.clone(),
            url: e.url.clone(),
            updated_at: e.updated_at.clone(),
            age_days,
            hibp_count,
            offline_password_source,
            offline_email_source,
            offline_domain_source,
            is_common_pattern,
            reuse_count,
            password_score: check.score,
            priority,
            priority_score,
            reasons,
            recommended_action,
        });
    }

    queue.sort_by(|a, b| {
        b.priority_score
            .cmp(&a.priority_score)
            .then_with(|| b.hibp_count.cmp(&a.hibp_count))
            .then_with(|| a.service.cmp(&b.service))
    });

    let critical_count = queue.iter().filter(|f| f.priority == "critical").count();
    let high_count = queue.iter().filter(|f| f.priority == "high").count();
    let medium_count = queue.iter().filter(|f| f.priority == "medium").count();

    BreachRadarReport {
        total_entries,
        analyzed: decrypted.len(),
        skipped: total_entries.saturating_sub(decrypted.len()),
        hibp_enabled: hibp_outcome.is_some(),
        hibp_checked: hibp_outcome.map(|o| o.checked).unwrap_or(0),
        hibp_failed: hibp_outcome.map(|o| o.failed).unwrap_or(0),
        hibp_error: hibp_outcome.and_then(|o| o.error.clone()),
        critical_count,
        high_count,
        medium_count,
        breached_passwords_count,
        breached_emails_count,
        reused_compromised_count,
        scanned_at: now.to_rfc3339(),
        queue,
    }
}

#[tauri::command]
pub fn get_breach_radar_status(paths: State<'_, ActiveVaultPaths>) -> BreachRadarDbStatus {
    let db = load_db(&paths.active_dir);
    db_status(&db)
}

#[tauri::command]
pub fn import_breach_list(
    paths: State<'_, ActiveVaultPaths>,
    source_name: String,
    mode: String,
    file_path: Option<String>,
    raw_text: Option<String>,
) -> Result<BreachImportResult> {
    let content = if let Some(path) = file_path.as_deref().filter(|s| !s.trim().is_empty()) {
        fs::read_to_string(path).map_err(|e| YeCryptError::PqcError(format!("Failed to read breach file: {e}")))?
    } else if let Some(text) = raw_text {
        text
    } else {
        return Err(YeCryptError::PqcError(
            "Provide either a breach list file or pasted entries.".into(),
        ));
    };

    let clean_name = if source_name.trim().is_empty() {
        "Imported Breach List".to_string()
    } else {
        source_name.trim().to_string()
    };

    let mut db = load_db(&paths.active_dir);
    let (added_hashes, added_emails, added_domains, skipped_lines) =
        parse_and_insert(&mut db, &content, &clean_name, mode.trim());

    let total_added = added_hashes + added_emails + added_domains;
    let source = BreachSourceInfo {
        id: format!("src-{}-{}", Utc::now().timestamp_millis(), db.sources.len() + 1),
        name: clean_name,
        kind: mode,
        entry_count: total_added,
        imported_at: Utc::now().to_rfc3339(),
    };
    db.sources.insert(0, source.clone());
    save_db(&paths.active_dir, &db)?;

    Ok(BreachImportResult {
        source,
        added_hashes,
        added_emails,
        added_domains,
        skipped_lines,
        status: db_status(&db),
    })
}

#[tauri::command]
pub fn clear_breach_radar_db(paths: State<'_, ActiveVaultPaths>) -> Result<BreachRadarDbStatus> {
    let db = BreachRadarDb::default();
    save_db(&paths.active_dir, &db)?;
    Ok(db_status(&db))
}

#[tauri::command]
pub async fn scan_breach_radar(
    app: AppHandle,
    keys: State<'_, KeyVault>,
    passwords: State<'_, PasswordVault>,
    paths: State<'_, ActiveVaultPaths>,
    key_passphrases: HashMap<String, String>,
    entry_passphrase: String,
    use_hibp_online: bool,
) -> Result<BreachRadarReport> {
    let metadata = passwords.list_metadata()?;
    let mut records: HashMap<String, StoredKeyRecord> = HashMap::new();
    for k in keys.list()? {
        records.insert(k.id.clone(), keys.get(&k.id)?);
    }

    let vault = (*passwords).clone();
    let active_dir = paths.active_dir.clone();

    tokio::task::spawn_blocking(move || {
        let total = metadata.len();
        let mut decrypted = Vec::with_capacity(total);
        for (i, m) in metadata.iter().enumerate() {
            if let Some(record) = records.get(&m.key_id) {
                let key_pass = key_passphrases.get(&m.key_id).map(String::as_str);
                if let Ok(entry) = vault.decrypt_entry(&m.id, record, key_pass, &entry_passphrase) {
                    decrypted.push(entry);
                }
            }
            let _ = app.emit(
                "breach-radar://progress",
                BreachProgress {
                    done: i + 1,
                    total,
                    phase: "decrypting".to_string(),
                },
            );
        }

        let hibp_outcome = if use_hibp_online && !decrypted.is_empty() {
            let _ = app.emit(
                "breach-radar://progress",
                BreachProgress {
                    done: total,
                    total,
                    phase: "hibp".to_string(),
                },
            );
            let mut seen = HashSet::new();
            let items: Vec<(String, String)> = decrypted
                .iter()
                .filter(|e| !e.password.is_empty() && seen.insert(e.id.clone()))
                .map(|e| (e.id.clone(), e.password.clone()))
                .collect();
            Some(pwned::check_passwords(&items, pwned::fetch_range))
        } else {
            None
        };

        let mut db = load_db(&active_dir);
        let now = Utc::now();
        let report = build_report(&decrypted, total, &db, hibp_outcome.as_ref(), now);
        db.last_scan_at = Some(report.scanned_at.clone());
        let _ = save_db(&active_dir, &db);
        Ok(report)
    })
    .await
    .map_err(|e| YeCryptError::PqcError(e.to_string()))?
}

#[tauri::command]
pub async fn check_breach_single(
    paths: State<'_, ActiveVaultPaths>,
    value: String,
    kind: String,
    use_hibp_online: bool,
) -> Result<SingleBreachCheckResult> {
    let active_dir = paths.active_dir.clone();
    let trimmed = value.trim().to_string();
    if trimmed.is_empty() {
        return Err(YeCryptError::PqcError("Enter a password or email to check.".into()));
    }

    tokio::task::spawn_blocking(move || {
        let db = load_db(&active_dir);
        if kind == "email" {
            let lower = trimmed.to_ascii_lowercase();
            let offline_source = db.emails.get(&lower).cloned().or_else(|| {
                extract_email_domain(&lower).and_then(|d| db.domains.get(&d).cloned())
            });
            return Ok(SingleBreachCheckResult {
                kind: "email".to_string(),
                hibp_count: 0,
                hibp_checked: false,
                hibp_error: None,
                offline_source,
                is_common_pattern: false,
                password_score: None,
            });
        }

        let sha1 = sha1_upper(&value);
        let offline_source = db.password_sha1s.get(&sha1).cloned();
        let check = check_password_offline(&value);

        let (hibp_count, hibp_checked, hibp_error) = if use_hibp_online {
            let items = vec![("single".to_string(), value.clone())];
            let outcome = pwned::check_passwords(&items, pwned::fetch_range);
            let count = outcome
                .breached
                .first()
                .map(|(_, c)| *c)
                .unwrap_or(0);
            (count, outcome.checked > 0, outcome.error)
        } else {
            (0, false, None)
        };

        Ok(SingleBreachCheckResult {
            kind: "password".to_string(),
            hibp_count,
            hibp_checked,
            hibp_error,
            offline_source,
            is_common_pattern: check.is_common_breach,
            password_score: Some(check.score),
        })
    })
    .await
    .map_err(|e| YeCryptError::PqcError(e.to_string()))?
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_entry(id: &str, service: &str, username: &str, password: &str) -> DecryptedPasswordEntry {
        DecryptedPasswordEntry {
            id: id.into(),
            key_id: "k1".into(),
            service: service.into(),
            username: username.into(),
            password: password.into(),
            url: format!("https://{service}"),
            category: "Login".into(),
            notes: String::new(),
            attachments: Vec::new(),
            created_at: Utc::now().to_rfc3339(),
            updated_at: Utc::now().to_rfc3339(),
        }
    }

    #[test]
    fn offline_import_hashes_plaintext_and_matches_vault_entries() {
        let mut db = BreachRadarDb::default();
        let input = "hunter2\nalice@acme.com\n5BAA61E4C9B93F3F0682250B6CF8331B7EE68FD8:1234";
        let (h, e, d, s) = parse_and_insert(&mut db, input, "LeakPack-2026", "auto");
        assert_eq!(h, 2);
        assert_eq!(e, 1);
        assert_eq!(d, 0);
        assert_eq!(s, 0);

        let entries = vec![
            sample_entry("1", "github.com", "alice@acme.com", "hunter2"),
            sample_entry("2", "gitlab.com", "alice@acme.com", "hunter2"),
            sample_entry("3", "safe.dev", "bob@safe.dev", "X9!vQ2#pL8$zR4@wN7&m"),
        ];

        let report = build_report(&entries, 3, &db, None, Utc::now());
        assert_eq!(report.queue.len(), 2);
        assert_eq!(report.critical_count, 2);
        assert_eq!(report.breached_passwords_count, 2);
        assert_eq!(report.breached_emails_count, 2);
        assert_eq!(report.reused_compromised_count, 2);
    }
}
