//! Password health report: weak, reused and stale passwords, plus 2FA (TOTP) accounts that
//! no backup covers yet.
//!
//! The report never contains a password. Reuse is detected by grouping SHA-256 digests of the
//! decrypted passwords inside the process, and only the entry labels leave this module.

use std::collections::HashMap;

use chrono::{DateTime, Utc};
use serde::Serialize;
use sha2::{Digest, Sha256};
use tauri::{AppHandle, Emitter, State};

use crate::audit::read_last_backup_timestamp;
use crate::authenticator::{AuthenticatorVault, OtpCodeView};
use crate::crypto::password_check::check_password_offline;
use crate::crypto::pqc::StoredKeyRecord;
use crate::error::{Result, YeCryptError};
use crate::passwords::{DecryptedPasswordEntry, PasswordVault};
use crate::pwned::{self, BreachOutcome};
use crate::vault::KeyVault;
use crate::ActiveVaultPaths;

/// Passwords scoring below this (0-100, see `password_check`) are reported as weak.
const WEAK_SCORE_BELOW: u8 = 50;

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct EntryRef {
    pub id: String,
    pub service: String,
    pub username: String,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct WeakEntry {
    #[serde(flatten)]
    pub entry: EntryRef,
    pub score: u8,
    pub verdict: String,
    pub warnings: Vec<String>,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct BreachedEntry {
    #[serde(flatten)]
    pub entry: EntryRef,
    /// How many times this password appears in known breaches.
    pub times_seen: u64,
}

/// What the optional breach lookup did. `performed: false` means it was not requested.
#[derive(Debug, Clone, Default, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct BreachCheck {
    pub performed: bool,
    pub checked: usize,
    /// Passwords that could not be looked up; they are not claimed to be safe.
    pub failed: usize,
    pub error: Option<String>,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ReuseGroup {
    pub entries: Vec<EntryRef>,
}

/// A login for a site that supports passkeys, with no passkey stored for that site yet.
#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct PasskeyReady {
    #[serde(flatten)]
    pub entry: EntryRef,
    /// The site's name, as the built-in list knows it.
    pub site: String,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct OldEntry {
    #[serde(flatten)]
    pub entry: EntryRef,
    pub age_days: i64,
    pub updated_at: String,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct TotpRef {
    pub id: String,
    pub issuer: String,
    pub account: String,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct TotpBackupStatus {
    pub total: usize,
    /// Accounts added after the last backup (or all of them if there was never a backup).
    pub unbacked: Vec<TotpRef>,
    pub last_backup_at: Option<String>,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct PasswordHealthReport {
    pub total_entries: usize,
    /// Entries that could be decrypted and checked.
    pub analyzed: usize,
    /// Entries that could not be decrypted with the supplied passphrases.
    pub skipped: usize,
    pub score: u8,
    pub verdict: String,
    pub max_age_days: u32,
    pub weak: Vec<WeakEntry>,
    pub reused: Vec<ReuseGroup>,
    pub old: Vec<OldEntry>,
    /// Suggestions only: they do not change the score.
    pub passkey_ready: Vec<PasskeyReady>,
    pub totp: TotpBackupStatus,
    pub breached: Vec<BreachedEntry>,
    pub breach_check: BreachCheck,
}

fn entry_ref(e: &DecryptedPasswordEntry) -> EntryRef {
    EntryRef {
        id: e.id.clone(),
        service: e.service.clone(),
        username: e.username.clone(),
    }
}

fn parse_time(s: &str) -> Option<DateTime<Utc>> {
    DateTime::parse_from_rfc3339(s).ok().map(|d| d.with_timezone(&Utc))
}

fn totp_status(otps: &[OtpCodeView], last_backup: Option<&str>) -> TotpBackupStatus {
    let backup_time = last_backup.and_then(parse_time);
    let unbacked = otps
        .iter()
        .filter(|o| match (backup_time, parse_time(&o.created_at)) {
            (Some(backup), Some(created)) => created > backup,
            // No backup yet, or an unreadable timestamp: do not claim it is covered.
            _ => true,
        })
        .map(|o| TotpRef {
            id: o.id.clone(),
            issuer: o.issuer.clone(),
            account: o.account.clone(),
        })
        .collect();
    TotpBackupStatus {
        total: otps.len(),
        unbacked,
        last_backup_at: last_backup.map(str::to_string),
    }
}

/// Pure analysis step (no I/O), so it can be tested without a vault.
pub fn analyze(
    entries: &[DecryptedPasswordEntry],
    total_entries: usize,
    otps: &[OtpCodeView],
    last_backup: Option<&str>,
    now: DateTime<Utc>,
    max_age_days: u32,
) -> PasswordHealthReport {
    analyze_with_breaches(entries, total_entries, otps, last_backup, now, max_age_days, None)
}

/// Same as [`analyze`], folding in the result of an optional breach lookup.
pub fn analyze_with_breaches(
    entries: &[DecryptedPasswordEntry],
    total_entries: usize,
    otps: &[OtpCodeView],
    last_backup: Option<&str>,
    now: DateTime<Utc>,
    max_age_days: u32,
    breach: Option<&BreachOutcome>,
) -> PasswordHealthReport {
    let mut weak = Vec::new();
    let mut old = Vec::new();
    let mut by_digest: HashMap<[u8; 32], Vec<&DecryptedPasswordEntry>> = HashMap::new();

    for e in entries {
        let check = check_password_offline(&e.password);
        if check.score < WEAK_SCORE_BELOW || check.is_common_breach {
            weak.push(WeakEntry {
                entry: entry_ref(e),
                score: check.score,
                verdict: check.verdict,
                warnings: check.warnings,
            });
        }

        let stamp = if e.updated_at.is_empty() { &e.created_at } else { &e.updated_at };
        if let Some(changed) = parse_time(stamp) {
            let age_days = (now - changed).num_days();
            if age_days >= max_age_days as i64 {
                old.push(OldEntry {
                    entry: entry_ref(e),
                    age_days,
                    updated_at: stamp.clone(),
                });
            }
        }

        if !e.password.is_empty() {
            let digest: [u8; 32] = Sha256::digest(e.password.as_bytes()).into();
            by_digest.entry(digest).or_default().push(e);
        }
    }

    let mut reused: Vec<ReuseGroup> = by_digest
        .into_values()
        .filter(|g| g.len() > 1)
        .map(|g| ReuseGroup {
            entries: g.into_iter().map(entry_ref).collect(),
        })
        .collect();
    reused.sort_by(|a, b| b.entries.len().cmp(&a.entries.len()));

    weak.sort_by_key(|w| w.score);
    let passkey_ready = passkey_ready(entries);
    old.sort_by(|a, b| b.age_days.cmp(&a.age_days));

    let totp = totp_status(otps, last_backup);

    let breached: Vec<BreachedEntry> = breach
        .map(|b| {
            b.breached
                .iter()
                .filter_map(|(id, n)| {
                    entries.iter().find(|e| &e.id == id).map(|e| BreachedEntry {
                        entry: entry_ref(e),
                        times_seen: *n,
                    })
                })
                .collect()
        })
        .unwrap_or_default();
    let breach_check = breach
        .map(|b| BreachCheck {
            performed: true,
            checked: b.checked,
            failed: b.failed,
            error: b.error.clone(),
        })
        .unwrap_or_default();

    let analyzed = entries.len();
    let reused_entries: usize = reused.iter().map(|g| g.entries.len()).sum();
    let score: u8 = if analyzed == 0 && totp.unbacked.is_empty() {
        100
    } else {
        let n = analyzed.max(1) as f64;
        let mut s = 100.0;
        s -= 40.0 * weak.len() as f64 / n;
        s -= 30.0 * reused_entries as f64 / n;
        s -= 15.0 * old.len() as f64 / n;
        s -= 35.0 * breached.len() as f64 / n;
        if !totp.unbacked.is_empty() {
            s -= 15.0;
        }
        s.round().clamp(0.0, 100.0) as u8
    };

    let verdict = match score {
        0..=49 => "At risk",
        50..=74 => "Needs attention",
        75..=89 => "Good",
        _ => "Excellent",
    }
    .to_string();

    PasswordHealthReport {
        total_entries,
        analyzed,
        skipped: total_entries.saturating_sub(analyzed),
        score,
        verdict,
        max_age_days,
        weak,
        reused,
        old,
        passkey_ready,
        totp,
        breached,
        breach_check,
    }
}

/// Logins on sites that offer passkeys where this vault holds no passkey for the site yet. A login
/// that is itself a stored passkey is never suggested.
fn passkey_ready(entries: &[DecryptedPasswordEntry]) -> Vec<PasskeyReady> {
    use crate::passkey::{known_passkey_site, site_of, CATEGORY};
    let have: std::collections::HashSet<String> = entries
        .iter()
        .filter(|e| e.category == CATEGORY)
        .filter_map(|e| site_of(&e.url))
        .collect();
    let mut out: Vec<PasskeyReady> = entries
        .iter()
        .filter(|e| e.category != CATEGORY && !e.password.is_empty())
        .filter_map(|e| {
            let site = known_passkey_site(&e.url)?;
            if have.contains(&site_of(&e.url)?) {
                return None;
            }
            Some(PasskeyReady { entry: entry_ref(e), site: site.to_string() })
        })
        .collect();
    out.sort_by(|a, b| a.site.cmp(&b.site).then_with(|| a.entry.username.cmp(&b.entry.username)));
    out
}

#[derive(Clone, Serialize)]
#[serde(rename_all = "camelCase")]
struct HealthProgress {
    done: usize,
    total: usize,
}

#[tauri::command]
pub async fn analyze_password_health(
    app: AppHandle,
    keys: State<'_, KeyVault>,
    passwords: State<'_, PasswordVault>,
    auth: State<'_, AuthenticatorVault>,
    paths: State<'_, ActiveVaultPaths>,
    key_passphrases: HashMap<String, String>,
    entry_passphrase: String,
    max_age_days: u32,
    check_breaches: Option<bool>,
) -> Result<PasswordHealthReport> {
    let metadata = passwords.list_metadata()?;

    let mut records: HashMap<String, StoredKeyRecord> = HashMap::new();
    for k in keys.list()? {
        records.insert(k.id.clone(), keys.get(&k.id)?);
    }

    let otps = auth.list_codes(None)?;
    let last_backup = read_last_backup_timestamp(&paths.active_dir);
    let vault = (*passwords).clone();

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
                "health://progress",
                HealthProgress { done: i + 1, total },
            );
        }
        // Opt-in: this is the only part of the report that touches the network.
        let breach = if check_breaches.unwrap_or(false) {
            let items: Vec<(String, String)> = decrypted
                .iter()
                .map(|e| (e.id.clone(), e.password.clone()))
                .collect();
            Some(pwned::check_passwords(&items, pwned::fetch_range))
        } else {
            None
        };
        Ok(analyze_with_breaches(
            &decrypted,
            total,
            &otps,
            last_backup.as_deref(),
            Utc::now(),
            max_age_days.max(1),
            breach.as_ref(),
        ))
    })
    .await
    .map_err(|e| YeCryptError::PqcError(e.to_string()))?
}

#[cfg(test)]
mod tests {
    use super::*;
    use chrono::Duration;

    fn entry(id: &str, service: &str, password: &str, updated: DateTime<Utc>) -> DecryptedPasswordEntry {
        DecryptedPasswordEntry {
            id: id.into(),
            key_id: "k".into(),
            service: service.into(),
            username: "me".into(),
            password: password.into(),
            url: String::new(),
            category: "Login".into(),
            notes: String::new(),
            attachments: Vec::new(),
            created_at: updated.to_rfc3339(),
            updated_at: updated.to_rfc3339(),
        }
    }

    #[test]
    fn suggests_passkeys_only_where_the_site_supports_them_and_none_is_stored() {
        let now = Utc::now();
        let mk = |id: &str, url: &str, category: &str| {
            let mut e = entry(id, "x", "Str0ng-and-long-enough-1!", now);
            e.url = url.into();
            e.category = category.into();
            e
        };
        let entries = vec![
            mk("a", "https://github.com/login", "Login"),
            mk("b", "https://accounts.google.com", "Login"),
            mk("c", "https://google.com", "Passkey"),
            mk("d", "https://example.org", "Login"),
            mk("e", "", "Login"),
        ];
        let r = analyze(&entries, 5, &[], None, now, 180);
        let sites: Vec<&str> = r.passkey_ready.iter().map(|p| p.site.as_str()).collect();
        assert_eq!(sites, vec!["GitHub"], "Google already has a passkey; example.org and no url are unknown");
    }

    fn otp(id: &str, created: DateTime<Utc>) -> OtpCodeView {
        use crate::authenticator::{OtpAlgorithm, OtpType};
        OtpCodeView {
            id: id.into(),
            issuer: "GitHub".into(),
            account: "me".into(),
            category: "General".into(),
            otp_type: OtpType::Totp,
            algorithm: OtpAlgorithm::Sha1,
            digits: 6,
            period: 30,
            counter: 0,
            code: "000000".into(),
            remaining_seconds: 10,
            otpauth_uri: String::new(),
            created_at: created.to_rfc3339(),
        }
    }

    #[test]
    fn detects_weak_reused_and_old_without_leaking_passwords() {
        let now = Utc::now();
        let strong = "Tr0ub4dor&3-horse-staple-Zq9!";
        let entries = vec![
            entry("1", "Bank", "123456", now),
            entry("2", "Mail", strong, now - Duration::days(400)),
            entry("3", "Shop", strong, now - Duration::days(10)),
            entry("4", "Blog", "Unique-Passphrase-77!x#Kd", now),
        ];
        let r = analyze(&entries, 5, &[], None, now, 180);

        assert_eq!(r.analyzed, 4);
        assert_eq!(r.skipped, 1);
        assert_eq!(r.weak.len(), 1);
        assert_eq!(r.weak[0].entry.service, "Bank");
        assert_eq!(r.reused.len(), 1);
        let mut names: Vec<_> = r.reused[0].entries.iter().map(|e| e.service.as_str()).collect();
        names.sort();
        assert_eq!(names, ["Mail", "Shop"]);
        assert_eq!(r.old.len(), 1);
        assert_eq!(r.old[0].entry.service, "Mail");
        assert!(r.old[0].age_days >= 399);

        let json = serde_json::to_string(&r).unwrap();
        assert!(!json.contains(strong) && !json.contains("123456"), "report must not contain passwords");
    }

    #[test]
    fn breach_results_lower_the_score_and_never_leak_passwords() {
        let now = Utc::now();
        let pw = "Alpha-Passphrase-91!x#Kd";
        let entries = vec![
            entry("1", "A", pw, now),
            entry("2", "B", "Bravo-Passphrase-42@y$Le", now),
        ];
        let clean = analyze_with_breaches(&entries, 2, &[], None, now, 180, None);
        assert!(!clean.breach_check.performed && clean.breached.is_empty());

        let outcome = BreachOutcome {
            breached: vec![("1".into(), 1234)],
            checked: 2,
            failed: 0,
            error: None,
        };
        let r = analyze_with_breaches(&entries, 2, &[], None, now, 180, Some(&outcome));
        assert!(r.breach_check.performed && r.breach_check.checked == 2);
        assert_eq!(r.breached.len(), 1);
        assert_eq!((r.breached[0].entry.service.as_str(), r.breached[0].times_seen), ("A", 1234));
        assert!(r.score < clean.score);
        assert!(!serde_json::to_string(&r).unwrap().contains(pw));

        let failed = BreachOutcome { breached: vec![], checked: 0, failed: 2, error: Some("offline".into()) };
        let r = analyze_with_breaches(&entries, 2, &[], None, now, 180, Some(&failed));
        assert_eq!((r.breach_check.failed, r.score), (2, clean.score), "a failed lookup changes nothing");
    }

    #[test]
    fn totp_backup_coverage() {
        let now = Utc::now();
        let backup = now - Duration::days(5);
        let otps = vec![otp("old", now - Duration::days(30)), otp("new", now - Duration::days(1))];

        let covered = analyze(&[], 0, &otps, Some(&backup.to_rfc3339()), now, 180);
        assert_eq!(covered.totp.total, 2);
        assert_eq!(covered.totp.unbacked.len(), 1);
        assert_eq!(covered.totp.unbacked[0].id, "new");

        let never = analyze(&[], 0, &otps, None, now, 180);
        assert_eq!(never.totp.unbacked.len(), 2);
        assert!(never.score < 100);
    }

    #[test]
    fn clean_vault_scores_100() {
        let now = Utc::now();
        let entries = vec![
            entry("1", "A", "Alpha-Passphrase-91!x#Kd", now),
            entry("2", "B", "Bravo-Passphrase-42@y$Le", now),
        ];
        let r = analyze(&entries, 2, &[], None, now, 180);
        assert_eq!((r.score, r.verdict.as_str()), (100, "Excellent"));
        assert_eq!(analyze(&[], 0, &[], None, now, 180).score, 100);
    }
}
