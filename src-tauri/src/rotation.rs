//! Expiration and rotation reminders for old passwords and PQC / signing keys.
//!
//! Everything here works from creation/update timestamps only, so no passphrase is needed and
//! nothing is decrypted. The policy (and per-item snoozes) live in `rotation_policy.json`.

use std::collections::HashMap;
use std::path::Path;

use chrono::{DateTime, Duration, Utc};
use serde::{Deserialize, Serialize};
use tauri::State;

use crate::crypto::signatures::SigningVault;
use crate::error::{Result, YeCryptError};
use crate::passwords::PasswordVault;
use crate::vault::KeyVault;
use crate::ActiveVaultPaths;

const POLICY_FILE: &str = "rotation_policy.json";
/// Id used to snooze the whole "old passwords" group.
pub const PASSWORDS_ID: &str = "passwords";

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct RotationPolicy {
    pub enabled: bool,
    pub password_max_age_days: u32,
    pub key_max_age_days: u32,
    /// Items become "soon" this many days before they are due.
    pub warn_before_days: u32,
    /// item id -> RFC 3339 time until which reminders for it are hidden.
    #[serde(default)]
    pub snoozed_until: HashMap<String, String>,
}

impl Default for RotationPolicy {
    fn default() -> Self {
        Self {
            enabled: true,
            password_max_age_days: 180,
            key_max_age_days: 365,
            warn_before_days: 14,
            snoozed_until: HashMap::new(),
        }
    }
}

impl RotationPolicy {
    fn validate(&self) -> Result<()> {
        let ok = |d: u32| (1..=3650).contains(&d);
        if !ok(self.password_max_age_days) || !ok(self.key_max_age_days) {
            return Err(YeCryptError::InvalidFormat(
                "Maximum ages must be between 1 and 3650 days.".into(),
            ));
        }
        if self.warn_before_days > 365 {
            return Err(YeCryptError::InvalidFormat(
                "The warning window can be at most 365 days.".into(),
            ));
        }
        Ok(())
    }
}

pub fn load_policy(dir: &Path) -> RotationPolicy {
    crate::at_rest::read_to_string(&dir.join(POLICY_FILE))
        .ok()
        .and_then(|raw| serde_json::from_str(&raw).ok())
        .unwrap_or_default()
}

fn save_policy(dir: &Path, policy: &RotationPolicy) -> Result<()> {
    let json = serde_json::to_string_pretty(policy)
        .map_err(|e| YeCryptError::InvalidFormat(e.to_string()))?;
    crate::at_rest::write(&dir.join(POLICY_FILE), json)?;
    Ok(())
}

#[derive(Debug, Clone, Copy, Serialize, PartialEq, Eq)]
#[serde(rename_all = "lowercase")]
pub enum RotationState {
    Ok,
    Soon,
    Overdue,
    Snoozed,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct KeyRotationItem {
    pub id: String,
    /// "pqc" or "signing"
    pub kind: String,
    pub label: String,
    pub algorithm: String,
    pub created_at: String,
    pub age_days: i64,
    /// Days until the key is due; negative once overdue.
    pub due_in_days: i64,
    pub state: RotationState,
    pub snoozed_until: Option<String>,
    /// Password entries encrypted to this key (they must be re-encrypted when rotating a PQC key).
    pub passwords_using: usize,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct PasswordRotationSummary {
    pub total: usize,
    pub overdue: usize,
    pub soon: usize,
    pub oldest_age_days: i64,
    pub state: RotationState,
    pub snoozed_until: Option<String>,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct RotationStatus {
    pub policy: RotationPolicy,
    pub keys: Vec<KeyRotationItem>,
    pub passwords: PasswordRotationSummary,
    /// Overdue + soon items (the password group counts once). Drives the sidebar badge.
    pub attention: usize,
    pub overdue: usize,
}

/// The inputs `evaluate` needs, decoupled from the vault types so it is easy to test.
pub struct KeyInfo {
    pub id: String,
    pub kind: &'static str,
    pub label: String,
    pub algorithm: String,
    pub created_at: String,
}

pub struct PasswordInfo {
    pub key_id: String,
    pub updated_at: String,
}

fn parse(ts: &str) -> Option<DateTime<Utc>> {
    DateTime::parse_from_rfc3339(ts).ok().map(|d| d.with_timezone(&Utc))
}

fn snooze_of(policy: &RotationPolicy, id: &str, now: DateTime<Utc>) -> Option<String> {
    policy
        .snoozed_until
        .get(id)
        .filter(|ts| parse(ts).is_some_and(|t| t > now))
        .cloned()
}

fn classify(due_in_days: i64, warn_before: u32, snoozed: bool) -> RotationState {
    if snoozed {
        RotationState::Snoozed
    } else if due_in_days < 0 {
        RotationState::Overdue
    } else if due_in_days <= warn_before as i64 {
        RotationState::Soon
    } else {
        RotationState::Ok
    }
}

pub fn evaluate(
    policy: &RotationPolicy,
    keys: &[KeyInfo],
    passwords: &[PasswordInfo],
    now: DateTime<Utc>,
) -> RotationStatus {
    let mut key_items: Vec<KeyRotationItem> = keys
        .iter()
        .map(|k| {
            let created = parse(&k.created_at).unwrap_or(now);
            let age = (now - created).num_days().max(0);
            let due_in = policy.key_max_age_days as i64 - age;
            let snoozed = snooze_of(policy, &k.id, now);
            KeyRotationItem {
                id: k.id.clone(),
                kind: k.kind.to_string(),
                label: k.label.clone(),
                algorithm: k.algorithm.clone(),
                created_at: k.created_at.clone(),
                age_days: age,
                due_in_days: due_in,
                state: classify(due_in, policy.warn_before_days, snoozed.is_some()),
                snoozed_until: snoozed,
                passwords_using: if k.kind == "pqc" {
                    passwords.iter().filter(|p| p.key_id == k.id).count()
                } else {
                    0
                },
            }
        })
        .collect();
    // Most urgent first.
    key_items.sort_by_key(|k| k.due_in_days);

    let max_age = policy.password_max_age_days as i64;
    let (mut overdue, mut soon, mut oldest) = (0usize, 0usize, 0i64);
    for p in passwords {
        let age = (now - parse(&p.updated_at).unwrap_or(now)).num_days().max(0);
        oldest = oldest.max(age);
        let due_in = max_age - age;
        if due_in < 0 {
            overdue += 1;
        } else if due_in <= policy.warn_before_days as i64 {
            soon += 1;
        }
    }
    let pw_snooze = snooze_of(policy, PASSWORDS_ID, now);
    let pw_state = if pw_snooze.is_some() {
        RotationState::Snoozed
    } else if overdue > 0 {
        RotationState::Overdue
    } else if soon > 0 {
        RotationState::Soon
    } else {
        RotationState::Ok
    };

    let counts = |s: RotationState| {
        key_items.iter().filter(|k| k.state == s).count() + usize::from(pw_state == s)
    };
    let (n_overdue, n_soon) = (counts(RotationState::Overdue), counts(RotationState::Soon));

    RotationStatus {
        policy: policy.clone(),
        keys: key_items,
        passwords: PasswordRotationSummary {
            total: passwords.len(),
            overdue,
            soon,
            oldest_age_days: oldest,
            state: pw_state,
            snoozed_until: pw_snooze,
        },
        attention: if policy.enabled { n_overdue + n_soon } else { 0 },
        overdue: if policy.enabled { n_overdue } else { 0 },
    }
}

/// For the notification checker, which holds plain references and not Tauri `State`.
pub fn status_for(
    paths: &ActiveVaultPaths,
    keys: &KeyVault,
    signing: &SigningVault,
    passwords: &PasswordVault,
) -> Result<RotationStatus> {
    build_status(paths, keys, signing, passwords)
}

fn build_status(
    paths: &ActiveVaultPaths,
    keys: &KeyVault,
    signing: &SigningVault,
    passwords: &PasswordVault,
) -> Result<RotationStatus> {
    let policy = load_policy(&paths.active_dir);
    let mut infos: Vec<KeyInfo> = keys
        .list()?
        .into_iter()
        .map(|k| KeyInfo {
            id: k.id,
            kind: "pqc",
            label: k.label,
            algorithm: k.algorithm,
            created_at: k.created_at,
        })
        .collect();
    infos.extend(signing.list()?.into_iter().map(|k| KeyInfo {
        id: k.id,
        kind: "signing",
        label: k.label,
        algorithm: k.algorithm,
        created_at: k.created_at,
    }));
    let pw: Vec<PasswordInfo> = passwords
        .list_metadata()?
        .into_iter()
        .map(|m| PasswordInfo {
            key_id: m.key_id,
            updated_at: m.updated_at,
        })
        .collect();
    let mut report = evaluate(&policy, &infos, &pw, Utc::now());
    let tls_items = crate::cert_guard::rotation_items(&paths.app_data_dir, &policy);
    for t in tls_items {
        if matches!(t.state, RotationState::Overdue) {
            report.overdue += 1;
            report.attention += 1;
        } else if matches!(t.state, RotationState::Soon) {
            report.attention += 1;
        }
        report.keys.push(t);
    }
    Ok(report)
}

#[tauri::command]
pub fn get_rotation_status(
    paths: State<'_, ActiveVaultPaths>,
    keys: State<'_, KeyVault>,
    signing: State<'_, SigningVault>,
    passwords: State<'_, PasswordVault>,
) -> Result<RotationStatus> {
    build_status(&paths, &keys, &signing, &passwords)
}

#[tauri::command]
pub fn set_rotation_policy(
    paths: State<'_, ActiveVaultPaths>,
    keys: State<'_, KeyVault>,
    signing: State<'_, SigningVault>,
    passwords: State<'_, PasswordVault>,
    enabled: bool,
    password_max_age_days: u32,
    key_max_age_days: u32,
    warn_before_days: u32,
) -> Result<RotationStatus> {
    let mut policy = load_policy(&paths.active_dir);
    policy.enabled = enabled;
    policy.password_max_age_days = password_max_age_days;
    policy.key_max_age_days = key_max_age_days;
    policy.warn_before_days = warn_before_days;
    policy.validate()?;
    save_policy(&paths.active_dir, &policy)?;
    build_status(&paths, &keys, &signing, &passwords)
}

/// Hides the reminder for one key (or `"passwords"`) for `days` days; `0` clears the snooze.
#[tauri::command]
pub fn snooze_rotation(
    paths: State<'_, ActiveVaultPaths>,
    keys: State<'_, KeyVault>,
    signing: State<'_, SigningVault>,
    passwords: State<'_, PasswordVault>,
    id: String,
    days: u32,
) -> Result<RotationStatus> {
    if days > 365 {
        return Err(YeCryptError::InvalidFormat("Snooze for at most 365 days.".into()));
    }
    let mut policy = load_policy(&paths.active_dir);
    if days == 0 {
        policy.snoozed_until.remove(&id);
    } else {
        policy
            .snoozed_until
            .insert(id, (Utc::now() + Duration::days(days as i64)).to_rfc3339());
    }
    // Forget snoozes that already expired so the file stays small.
    let now = Utc::now();
    policy
        .snoozed_until
        .retain(|_, ts| parse(ts).is_some_and(|t| t > now));
    save_policy(&paths.active_dir, &policy)?;
    build_status(&paths, &keys, &signing, &passwords)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;

    fn now() -> DateTime<Utc> {
        DateTime::parse_from_rfc3339("2026-12-01T00:00:00Z").unwrap().with_timezone(&Utc)
    }

    fn ago(days: i64) -> String {
        (now() - Duration::days(days)).to_rfc3339()
    }

    fn key(id: &str, kind: &'static str, age: i64) -> KeyInfo {
        KeyInfo {
            id: id.into(),
            kind,
            label: id.into(),
            algorithm: "alg".into(),
            created_at: ago(age),
        }
    }

    fn pw(key: &str, age: i64) -> PasswordInfo {
        PasswordInfo { key_id: key.into(), updated_at: ago(age) }
    }

    #[test]
    fn classifies_keys_by_age_and_orders_by_urgency() {
        let policy = RotationPolicy::default(); // 365 days, warn 14
        let keys = [key("fresh", "pqc", 10), key("soon", "pqc", 360), key("old", "signing", 500)];
        let s = evaluate(&policy, &keys, &[pw("soon", 1), pw("soon", 2), pw("fresh", 3)], now());
        let by = |id: &str| s.keys.iter().find(|k| k.id == id).unwrap();
        assert_eq!(by("fresh").state, RotationState::Ok);
        assert_eq!(by("soon").state, RotationState::Soon);
        assert_eq!(by("soon").due_in_days, 5);
        assert_eq!(by("old").state, RotationState::Overdue);
        assert_eq!(by("old").due_in_days, -135);
        assert_eq!(s.keys[0].id, "old", "most overdue first");
        assert_eq!(by("soon").passwords_using, 2);
        assert_eq!(by("old").passwords_using, 0, "signing keys do not own passwords");
        assert_eq!((s.overdue, s.attention), (1, 2));
    }

    #[test]
    fn password_group_counts_once_and_tracks_oldest() {
        let policy = RotationPolicy { password_max_age_days: 90, ..Default::default() };
        let s = evaluate(&policy, &[], &[pw("k", 200), pw("k", 100), pw("k", 80), pw("k", 5)], now());
        assert_eq!(s.passwords.total, 4);
        assert_eq!((s.passwords.overdue, s.passwords.soon), (2, 1));
        assert_eq!(s.passwords.oldest_age_days, 200);
        assert_eq!(s.passwords.state, RotationState::Overdue);
        assert_eq!(s.attention, 1);
    }

    #[test]
    fn snooze_hides_until_it_expires_and_disabled_policy_silences_badge() {
        let mut policy = RotationPolicy::default();
        policy.snoozed_until.insert("old".into(), (now() + Duration::days(7)).to_rfc3339());
        policy.snoozed_until.insert("gone".into(), (now() - Duration::days(1)).to_rfc3339());
        let keys = [key("old", "pqc", 500), key("gone", "pqc", 500)];
        let s = evaluate(&policy, &keys, &[], now());
        let by = |id: &str| s.keys.iter().find(|k| k.id == id).unwrap();
        assert_eq!(by("old").state, RotationState::Snoozed);
        assert_eq!(by("gone").state, RotationState::Overdue, "expired snooze no longer applies");
        assert_eq!(s.attention, 1);

        policy.enabled = false;
        assert_eq!(evaluate(&policy, &keys, &[], now()).attention, 0);
    }

    #[test]
    fn policy_validation_and_persistence() {
        let mut p = RotationPolicy::default();
        assert!(p.validate().is_ok());
        p.password_max_age_days = 0;
        assert!(p.validate().is_err());
        p.password_max_age_days = 90;
        p.warn_before_days = 400;
        assert!(p.validate().is_err());

        let dir = std::env::temp_dir().join(format!("yec-rot-{}", std::process::id()));
        fs::create_dir_all(&dir).unwrap();
        assert_eq!(load_policy(&dir), RotationPolicy::default(), "missing file -> defaults");
        let saved = RotationPolicy { key_max_age_days: 30, ..Default::default() };
        save_policy(&dir, &saved).unwrap();
        assert_eq!(load_policy(&dir), saved);
        let _ = fs::remove_dir_all(&dir);
    }
}
