//! Who looked at what, and when: a log of secrets that were revealed or copied, plus a report that
//! points out unusual use (bursts, many reads in an hour, access in the small hours).
//!
//! The log holds item names and times, never a secret. It sits in `access_log.json`, which is
//! encrypted with the rest of the vault when encryption at rest is on.

use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};

use chrono::{DateTime, Duration, Local, Timelike, Utc};
use serde::{Deserialize, Serialize};
use tauri::{AppHandle, Manager, State};

use crate::error::Result;
use crate::lock::MasterLockState;

const FILE: &str = "access_log.json";
/// Reveals made by the browser extension host while this app may not be running. The app merges them.
const EXTERNAL_FILE: &str = "access_external.json";
/// Failed unlocks from the host, written in the clear because the vault is locked at that point.
/// Holds no secret: a time and a fixed label.
const EXTERNAL_FAILED_FILE: &str = "access_failed_ext.json";
const MAX_EXTERNAL: usize = 1000;
const MAX_EVENTS: usize = 5000;

/// Failed unlocks that happen before the vault state exists (a cold start with encrypted files)
/// wait here and are written into the log as soon as it is loaded.
static PENDING_FAILED: Mutex<Vec<AccessEvent>> = Mutex::new(Vec::new());

/// Failed unlocks in this window are worth a warning.
const FAILED_UNLOCK_COUNT: usize = 3;

/// Reads of one item in this window count as a burst.
const BURST_WINDOW_MIN: i64 = 10;
const BURST_COUNT: usize = 8;
/// Reads of anything in an hour that count as unusual volume.
const VOLUME_PER_HOUR: usize = 40;

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct AccessEvent {
    pub at: String,
    /// "password", "note", "env" or "otp".
    pub kind: String,
    pub item_id: String,
    pub label: String,
    /// "reveal" or "copy".
    pub action: String,
    /// The item was flagged as a decoy when it was read.
    #[serde(default)]
    pub decoy: bool,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ItemAccessStat {
    pub kind: String,
    pub item_id: String,
    pub label: String,
    pub reveals: usize,
    pub copies: usize,
    pub last_at: String,
    pub last_action: String,
    pub decoy: bool,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct AccessAlert {
    /// "warn" or "info".
    pub severity: String,
    pub title: String,
    pub detail: String,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct AccessReport {
    pub window_days: u32,
    pub total_events: usize,
    pub reveals: usize,
    pub copies: usize,
    pub items: Vec<ItemAccessStat>,
    pub alerts: Vec<AccessAlert>,
    pub recent: Vec<AccessEvent>,
    pub logged_since: Option<String>,
    /// Wrong passphrases and failed Hello / security-key attempts in the window, newest first.
    pub failed_unlock_count: usize,
    pub failed_unlocks: Vec<AccessEvent>,
}

/// What is stored in `access_log.json`. Older files were a bare list of events.
#[derive(Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
struct Stored {
    events: Vec<AccessEvent>,
    /// Alerts only consider events after this time (the user marked earlier ones as resolved).
    #[serde(default)]
    resolved_at: Option<String>,
}

#[derive(Clone)]
pub struct AccessLog {
    path: PathBuf,
    events: Arc<Mutex<Vec<AccessEvent>>>,
    resolved_at: Arc<Mutex<Option<String>>>,
    /// Set once the vault state is built: lets `record` recognise decoys and warn at once.
    decoys: Arc<std::sync::OnceLock<(crate::decoys::DecoyStore, AppHandle)>>,
}

impl AccessLog {
    /// Appends one event from a process that is not the app (the browser extension host). Never
    /// fails the caller. The app folds these into its log the next time it reads or writes it.
    pub fn append_external(dir: &Path, kind: &str, item_id: &str, label: &str, action: &str) {
        let failed = kind == "unlock";
        let path = dir.join(if failed { EXTERNAL_FAILED_FILE } else { EXTERNAL_FILE });
        let mut events: Vec<AccessEvent> = crate::at_rest::read_to_string(&path)
            .ok()
            .and_then(|raw| serde_json::from_str(&raw).ok())
            .unwrap_or_default();
        events.push(AccessEvent {
            at: Utc::now().to_rfc3339(),
            kind: kind.to_string(),
            item_id: item_id.to_string(),
            label: label.chars().take(120).collect(),
            action: action.to_string(),
            decoy: false,
        });
        let excess = events.len().saturating_sub(MAX_EXTERNAL);
        events.drain(..excess);
        let Ok(json) = serde_json::to_string(&events) else { return };
        let _ = if failed { std::fs::write(&path, json) } else { crate::at_rest::write(&path, json) };
    }

    /// Folds what the extension host logged into this log.
    fn drain_external(&self) {
        let Some(dir) = self.path.parent() else { return };
        let mut incoming: Vec<AccessEvent> = Vec::new();
        for name in [EXTERNAL_FILE, EXTERNAL_FAILED_FILE] {
            let p = dir.join(name);
            if !p.exists() {
                continue;
            }
            let Ok(raw) = crate::at_rest::read_to_string(&p) else { continue };
            if let Ok(mut v) = serde_json::from_str::<Vec<AccessEvent>>(&raw) {
                incoming.append(&mut v);
            }
            let _ = std::fs::remove_file(&p);
        }
        if incoming.is_empty() {
            return;
        }
        incoming.sort_by(|a, b| a.at.cmp(&b.at));
        if let Ok(mut g) = self.events.lock() {
            g.extend(incoming);
            g.sort_by(|a, b| a.at.cmp(&b.at));
            let excess = g.len().saturating_sub(MAX_EVENTS);
            g.drain(..excess);
            self.persist(&g);
        }
    }

    pub fn attach_decoys(&self, store: crate::decoys::DecoyStore, app: AppHandle) {
        let _ = self.decoys.set((store, app));
    }

    pub fn load(dir: PathBuf) -> Result<Self> {
        Self::load_inner(dir, true)
    }

    /// `take_pending` is false only in tests, which run in parallel and must not steal each
    /// other's entries from the process-wide queue of early failed unlocks.
    fn load_inner(dir: PathBuf, take_pending: bool) -> Result<Self> {
        std::fs::create_dir_all(&dir)?;
        let path = dir.join(FILE);
        let stored = if path.exists() {
            let raw = crate::at_rest::read_to_string(&path)?;
            serde_json::from_str::<Stored>(&raw)
                .or_else(|_| {
                    serde_json::from_str::<Vec<AccessEvent>>(&raw)
                        .map(|events| Stored { events, resolved_at: None })
                })
                .unwrap_or_default()
        } else {
            Stored::default()
        };
        let mut events = stored.events;
        let pending: Vec<AccessEvent> = if take_pending {
            PENDING_FAILED.lock().map(|mut p| std::mem::take(&mut *p)).unwrap_or_default()
        } else {
            Vec::new()
        };
        let had_pending = !pending.is_empty();
        events.extend(pending);
        let log = Self {
            path,
            events: Arc::new(Mutex::new(events)),
            resolved_at: Arc::new(Mutex::new(stored.resolved_at)),
            decoys: Arc::new(std::sync::OnceLock::new()),
        };
        if had_pending {
            if let Ok(g) = log.events.lock() {
                log.persist(&g);
            }
        }
        Ok(log)
    }

    fn persist(&self, events: &[AccessEvent]) {
        let resolved_at = self.resolved_at.lock().map(|g| g.clone()).unwrap_or_default();
        let stored = Stored { events: events.to_vec(), resolved_at };
        if let Ok(json) = serde_json::to_string(&stored) {
            let _ = crate::at_rest::write(&self.path, json);
        }
    }

    /// Marks everything logged so far as reviewed: the alerts start again from now.
    pub fn resolve_alerts(&self) {
        if let Ok(mut r) = self.resolved_at.lock() {
            *r = Some(Utc::now().to_rfc3339());
        }
        if let Ok(g) = self.events.lock() {
            self.persist(&g);
        }
    }

    /// Records one access. Never fails the caller: a log problem must not block opening a secret.
    pub fn record(&self, kind: &str, item_id: &str, label: &str, action: &str) {
        let decoy = self.decoys.get().is_some_and(|(s, _)| s.contains(kind, item_id));
        self.drain_external();
        let Ok(mut g) = self.events.lock() else { return };
        g.push(AccessEvent {
            at: Utc::now().to_rfc3339(),
            kind: kind.to_string(),
            item_id: item_id.to_string(),
            label: label.chars().take(120).collect(),
            action: action.to_string(),
            decoy,
        });
        let excess = g.len().saturating_sub(MAX_EVENTS);
        g.drain(..excess);
        self.persist(&g);
        drop(g);
        if decoy {
            if let Some((_, app)) = self.decoys.get() {
                crate::notify::decoy_opened(app, label);
            }
        }
    }

    /// Events inside the window, oldest first.
    pub fn events_within(&self, window_days: u32) -> Vec<AccessEvent> {
        self.drain_external();
        let since = Utc::now() - Duration::days(i64::from(window_days.clamp(1, 3650)));
        self.events
            .lock()
            .map(|g| g.iter().filter(|e| parse(&e.at).is_some_and(|t| t >= since)).cloned().collect())
            .unwrap_or_default()
    }

    pub fn clear(&self) -> usize {
        self.drain_external();
        let Ok(mut g) = self.events.lock() else { return 0 };
        let n = g.len();
        g.clear();
        self.persist(&g);
        n
    }

    pub fn report(&self, window_days: u32) -> AccessReport {
        self.drain_external();
        let events = self.events.lock().map(|g| g.clone()).unwrap_or_default();
        let hour = |t: &DateTime<Utc>| t.with_timezone(&Local).hour();
        let mut report = build_report(&events, window_days, Utc::now(), &hour);
        let resolved = self.resolved_at.lock().ok().and_then(|g| g.clone());
        if let Some(cut) = resolved.as_deref().and_then(parse) {
            // Totals keep showing everything; alerts only look at what happened after the review.
            let fresh: Vec<AccessEvent> = events
                .iter()
                .filter(|e| parse(&e.at).is_some_and(|t| t > cut))
                .cloned()
                .collect();
            report.alerts = build_report(&fresh, window_days, Utc::now(), &hour).alerts;
        }
        report
    }
}

fn parse(at: &str) -> Option<DateTime<Utc>> {
    DateTime::parse_from_rfc3339(at).ok().map(|d| d.with_timezone(&Utc))
}

/// Pure so it can be tested with fixed times. `local_hour` maps a time to the wall-clock hour.
pub fn build_report(
    events: &[AccessEvent],
    window_days: u32,
    now: DateTime<Utc>,
    local_hour: &dyn Fn(&DateTime<Utc>) -> u32,
) -> AccessReport {
    let since = now - Duration::days(i64::from(window_days.clamp(1, 365)));
    let all_within: Vec<(&AccessEvent, DateTime<Utc>)> = events
        .iter()
        .filter_map(|e| parse(&e.at).map(|t| (e, t)))
        .filter(|(_, t)| *t >= since)
        .collect();
    // Failed unlocks are not reads of a secret: they get their own section and alerts.
    let (unlocks, within): (Vec<_>, Vec<_>) =
        all_within.into_iter().partition(|(e, _)| e.kind == "unlock");

    let mut stats: HashMap<(String, String), ItemAccessStat> = HashMap::new();
    for (e, _) in &within {
        let s = stats
            .entry((e.kind.clone(), e.item_id.clone()))
            .or_insert_with(|| ItemAccessStat {
                kind: e.kind.clone(),
                item_id: e.item_id.clone(),
                label: e.label.clone(),
                reveals: 0,
                copies: 0,
                last_at: e.at.clone(),
                last_action: e.action.clone(),
                decoy: e.decoy,
            });
        if e.action == "copy" {
            s.copies += 1;
        } else {
            s.reveals += 1;
        }
        // Events are in order, so the last one wins; keep the newest label too.
        s.last_at = e.at.clone();
        s.last_action = e.action.clone();
        s.label = e.label.clone();
    }
    let mut items: Vec<ItemAccessStat> = stats.into_values().collect();
    items.sort_by(|a, b| {
        (b.reveals + b.copies)
            .cmp(&(a.reveals + a.copies))
            .then_with(|| b.last_at.cmp(&a.last_at))
    });

    let mut alerts = Vec::new();

    // Decoys come first: nobody has a reason to open them.
    for item in items.iter().filter(|i| i.decoy) {
        alerts.push(AccessAlert {
            severity: "warn".into(),
            title: format!("Decoy \"{}\" was opened", item.label),
            detail: "This item exists only to catch snooping. If it wasn't you, assume the vault was open to someone else: change the Master Lock passphrase and rotate what they could have seen.".into(),
        });
    }

    // Burst: many reads of one item in a short window.
    let mut by_item: HashMap<(&str, &str), Vec<DateTime<Utc>>> = HashMap::new();
    for (e, t) in &within {
        by_item.entry((e.kind.as_str(), e.item_id.as_str())).or_default().push(*t);
    }
    let mut flagged: Vec<(String, usize)> = Vec::new();
    for ((kind, id), times) in &mut by_item {
        times.sort();
        let mut best = 0usize;
        let mut lo = 0usize;
        for hi in 0..times.len() {
            while times[hi] - times[lo] > Duration::minutes(BURST_WINDOW_MIN) {
                lo += 1;
            }
            best = best.max(hi - lo + 1);
        }
        if best >= BURST_COUNT {
            let label = items
                .iter()
                .find(|i| i.kind == *kind && i.item_id == *id)
                .map(|i| i.label.clone())
                .unwrap_or_else(|| (*id).to_string());
            flagged.push((label, best));
        }
    }
    flagged.sort_by(|a, b| b.1.cmp(&a.1));
    for (label, n) in flagged {
        alerts.push(AccessAlert {
            severity: "warn".into(),
            title: format!("\"{label}\" was opened {n} times within {BURST_WINDOW_MIN} minutes"),
            detail: "Repeated reads of one secret in a short time can mean something is scraping it, or a script is looping.".into(),
        });
    }

    // Volume: lots of different reads in one hour.
    let mut times: Vec<DateTime<Utc>> = within.iter().map(|(_, t)| *t).collect();
    times.sort();
    let mut worst = 0usize;
    let mut lo = 0usize;
    for hi in 0..times.len() {
        while times[hi] - times[lo] > Duration::hours(1) {
            lo += 1;
        }
        worst = worst.max(hi - lo + 1);
    }
    if worst >= VOLUME_PER_HOUR {
        alerts.push(AccessAlert {
            severity: "warn".into(),
            title: format!("{worst} secrets were revealed or copied within one hour"),
            detail: "That is far above normal use. If it wasn't you, change the Master Lock passphrase and rotate what was exposed.".into(),
        });
    }

    // Failed unlock attempts: a handful in a few minutes looks like someone guessing.
    if !unlocks.is_empty() {
        let mut times: Vec<DateTime<Utc>> = unlocks.iter().map(|(_, t)| *t).collect();
        times.sort();
        let mut worst = 0usize;
        let mut lo = 0usize;
        for hi in 0..times.len() {
            while times[hi] - times[lo] > Duration::minutes(BURST_WINDOW_MIN) {
                lo += 1;
            }
            worst = worst.max(hi - lo + 1);
        }
        if worst >= FAILED_UNLOCK_COUNT {
            alerts.push(AccessAlert {
                severity: "warn".into(),
                title: format!("{worst} failed unlock attempts within {BURST_WINDOW_MIN} minutes"),
                detail: "Someone may be guessing the passphrase. If it wasn't you, change the Master Lock passphrase.".into(),
            });
        } else {
            let mut methods: Vec<&str> = unlocks.iter().map(|(e, _)| e.label.as_str()).collect();
            methods.sort();
            methods.dedup();
            alerts.push(AccessAlert {
                severity: "info".into(),
                title: format!("{} failed unlock attempt(s)", unlocks.len()),
                detail: format!("Method: {}. A typo is normal; look closer if you don't remember them.", methods.join(", ")),
            });
        }
    }

    // Small hours.
    let night: Vec<&(&AccessEvent, DateTime<Utc>)> =
        within.iter().filter(|(_, t)| local_hour(t) < 5).collect();
    if !night.is_empty() {
        let mut names: Vec<&str> = night.iter().map(|(e, _)| e.label.as_str()).collect();
        names.sort();
        names.dedup();
        let shown: Vec<&str> = names.iter().take(4).copied().collect();
        alerts.push(AccessAlert {
            severity: "info".into(),
            title: format!("{} access(es) between 00:00 and 05:00", night.len()),
            detail: format!(
                "Items: {}{}. Ignore this if you were working late.",
                shown.join(", "),
                if names.len() > shown.len() { ", …" } else { "" }
            ),
        });
    }

    let reveals = within.iter().filter(|(e, _)| e.action != "copy").count();
    let copies = within.len() - reveals;
    let mut recent: Vec<AccessEvent> =
        within.iter().rev().take(60).map(|(e, _)| (*e).clone()).collect();
    recent.shrink_to_fit();

    AccessReport {
        window_days,
        total_events: within.len(),
        reveals,
        copies,
        items,
        alerts,
        recent,
        logged_since: events.first().map(|e| e.at.clone()),
        failed_unlock_count: unlocks.len(),
        failed_unlocks: unlocks.iter().rev().take(50).map(|(e, _)| (*e).clone()).collect(),
    }
}

/// Logs a wrong passphrase / failed Hello / failed security key. Works before the vault state
/// exists (the attempt is kept in memory and written when the log loads).
pub fn record_failed_unlock(app: &AppHandle, method: &str) {
    if let Some(log) = app.try_state::<AccessLog>() {
        log.record("unlock", "", method, "failed");
    } else if let Ok(mut p) = PENDING_FAILED.lock() {
        p.push(AccessEvent {
            at: Utc::now().to_rfc3339(),
            kind: "unlock".into(),
            item_id: String::new(),
            label: method.to_string(),
            action: "failed".into(),
            decoy: false,
        });
    }
    crate::notify::failed_unlock(app);
}

#[tauri::command]
pub fn get_access_report(log: State<'_, AccessLog>, days: Option<u32>) -> AccessReport {
    log.report(days.unwrap_or(30))
}

/// The frontend reports copies (the clipboard is its business). Reveals are logged by the
/// decrypt commands themselves.
#[tauri::command]
pub fn log_secret_copy(log: State<'_, AccessLog>, kind: String, item_id: String, label: String) {
    if matches!(kind.as_str(), "password" | "note" | "env" | "otp") {
        log.record(&kind, &item_id, &label, "copy");
    }
}

/// One CSV cell. Names come from the user's own entries, so neutralise spreadsheet formulas.
fn csv_cell(v: &str) -> String {
    let v = if v.starts_with(['=', '+', '-', '@', '\t', '\r']) { format!("'{v}") } else { v.to_string() };
    format!("\"{}\"", v.replace('"', "\"\""))
}

pub fn render_export(events: &[AccessEvent], csv: bool) -> Result<String> {
    if csv {
        let mut out = String::from("time,kind,action,item,item_id\n");
        for e in events {
            out.push_str(&format!(
                "{},{},{},{},{}\n",
                csv_cell(&e.at),
                csv_cell(&e.kind),
                csv_cell(&e.action),
                csv_cell(&e.label),
                csv_cell(&e.item_id)
            ));
        }
        Ok(out)
    } else {
        serde_json::to_string_pretty(events)
            .map_err(|e| crate::error::YeCryptError::InvalidKey(e.to_string()))
    }
}

/// Saves the log (names and times, no secrets) as CSV or JSON, chosen by the file extension.
/// Returns how many events were written.
#[tauri::command]
pub fn export_access_log(
    log: State<'_, AccessLog>,
    dest: String,
    days: Option<u32>,
) -> Result<usize> {
    let events = log.events_within(days.unwrap_or(3650));
    let csv = dest.to_lowercase().ends_with(".csv");
    std::fs::write(&dest, render_export(&events, csv)?)?;
    Ok(events.len())
}

/// One event for an "Unlock all": the entries were decrypted quietly, so a bulk unlock shows up
/// once instead of looking like thousands of separate reads.
#[tauri::command]
pub fn log_bulk_reveal(log: State<'_, AccessLog>, kind: String, count: usize) {
    if matches!(kind.as_str(), "password" | "note" | "env" | "otp") && count > 0 {
        log.record(&kind, "*bulk*", &format!("Unlock all ({count} entries)"), "reveal");
    }
}

/// "Mark as resolved": the user reviewed the alerts, so only newer activity raises new ones.
#[tauri::command]
pub fn resolve_access_alerts(log: State<'_, AccessLog>) {
    log.resolve_alerts();
}

/// Wiping the log would hide evidence, so it needs the Master Lock passphrase.
#[tauri::command]
pub fn clear_access_log(
    log: State<'_, AccessLog>,
    lock: State<'_, MasterLockState>,
    passphrase: Option<String>,
) -> Result<usize> {
    if lock.status().map(|s| s.enabled).unwrap_or(false) {
        lock.check_passphrase(&passphrase.unwrap_or_default())?;
    }
    Ok(log.clear())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ev(at: DateTime<Utc>, kind: &str, id: &str, label: &str, action: &str) -> AccessEvent {
        AccessEvent {
            at: at.to_rfc3339(),
            kind: kind.into(),
            item_id: id.into(),
            label: label.into(),
            action: action.into(),
            decoy: false,
        }
    }

    #[test]
    fn opening_a_decoy_raises_a_warning_first() {
        let now = noon();
        let mut e = ev(now - Duration::hours(1), "password", "d", "Binance", "reveal");
        e.decoy = true;
        let events = vec![ev(now - Duration::hours(2), "note", "n", "Wifi", "reveal"), e];
        let r = build_report(&events, 7, now, &|_| 12);
        assert_eq!(r.alerts[0].severity, "warn");
        assert!(r.alerts[0].title.contains("Binance"));
        assert!(r.items.iter().any(|i| i.decoy && i.label == "Binance"));
        assert!(r.items.iter().all(|i| i.label == "Binance" || !i.decoy));
    }

    fn noon() -> DateTime<Utc> {
        DateTime::parse_from_rfc3339("2026-12-18T12:00:00Z").unwrap().with_timezone(&Utc)
    }

    #[test]
    fn counts_per_item_and_ignores_events_outside_the_window() {
        let now = noon();
        let events = vec![
            ev(now - Duration::days(90), "password", "a", "Old", "reveal"),
            ev(now - Duration::hours(3), "password", "a", "GitHub", "reveal"),
            ev(now - Duration::hours(2), "password", "a", "GitHub", "copy"),
            ev(now - Duration::hours(1), "note", "n", "Wifi", "reveal"),
        ];
        let r = build_report(&events, 30, now, &|_| 12);
        assert_eq!(r.total_events, 3);
        assert_eq!((r.reveals, r.copies), (2, 1));
        assert_eq!(r.items[0].label, "GitHub");
        assert_eq!((r.items[0].reveals, r.items[0].copies), (1, 1));
        assert!(r.alerts.is_empty());
        assert_eq!(r.recent[0].label, "Wifi", "newest first");
    }

    #[test]
    fn flags_a_burst_on_one_item() {
        let now = noon();
        let events: Vec<_> = (0..9)
            .map(|i| ev(now - Duration::minutes(30 - i), "password", "a", "Bank", "reveal"))
            .collect();
        let r = build_report(&events, 7, now, &|_| 12);
        assert!(r.alerts.iter().any(|a| a.severity == "warn" && a.title.contains("Bank")));

        // The same reads spread over hours are fine.
        let spread: Vec<_> = (0..9)
            .map(|i| ev(now - Duration::hours(i * 2), "password", "a", "Bank", "reveal"))
            .collect();
        assert!(build_report(&spread, 7, now, &|_| 12).alerts.is_empty());
    }

    #[test]
    fn flags_unusual_volume_and_night_access() {
        let now = noon();
        let events: Vec<_> = (0..45)
            .map(|i| ev(now - Duration::minutes(i), "password", &format!("id{i}"), &format!("Svc{i}"), "reveal"))
            .collect();
        let r = build_report(&events, 7, now, &|_| 12);
        assert!(r.alerts.iter().any(|a| a.title.contains("within one hour")));

        let night = vec![ev(now, "env", "e", "prod.env", "reveal")];
        let r = build_report(&night, 7, now, &|_| 3);
        let a = r.alerts.iter().find(|a| a.severity == "info").unwrap();
        assert!(a.title.contains("00:00") && a.detail.contains("prod.env"));
    }

    #[test]
    fn log_persists_caps_and_clears() {
        let dir = std::env::temp_dir().join(format!("yec-access-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let log = AccessLog::load_inner(dir.clone(), false).unwrap();
        log.record("password", "a", "GitHub", "reveal");
        log.record("note", "n", "Wifi", "copy");

        let again = AccessLog::load_inner(dir.clone(), false).unwrap();
        let r = again.report(30);
        assert_eq!(r.total_events, 2);
        // The log keeps names and times only, never a secret.
        let raw = std::fs::read_to_string(dir.join(FILE)).unwrap();
        assert!(raw.contains("GitHub") && !raw.contains("password\":\""));

        assert_eq!(again.clear(), 2);
        assert_eq!(AccessLog::load_inner(dir.clone(), false).unwrap().report(30).total_events, 0);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn resolving_alerts_keeps_totals_and_loads_old_files() {
        let dir = std::env::temp_dir().join(format!("yec-access-resolve-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let log = AccessLog::load_inner(dir.clone(), false).unwrap();
        for _ in 0..50 {
            log.record("password", "a", "Bulk", "reveal");
        }
        assert!(!log.report(7).alerts.is_empty());
        log.resolve_alerts();
        let r = log.report(7);
        assert!(r.alerts.is_empty(), "resolved alerts are gone");
        assert_eq!(r.total_events, 50, "totals are untouched");
        let again = AccessLog::load_inner(dir.clone(), false).unwrap();
        assert!(again.report(7).alerts.is_empty(), "resolution survives a restart");
        // The previous format was a bare list.
        std::fs::write(dir.join(FILE), r#"[{"at":"2026-01-01T00:00:00Z","kind":"note","itemId":"n","label":"L","action":"copy"}]"#).unwrap();
        assert_eq!(AccessLog::load_inner(dir.clone(), false).unwrap().report(3650).total_events, 1);
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn a_bulk_unlock_is_one_quiet_event() {
        let dir = std::env::temp_dir().join(format!("yec-access-bulk-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let log = AccessLog::load_inner(dir.clone(), false).unwrap();
        log.record("password", "*bulk*", "Unlock all (2310 entries)", "reveal");
        let r = log.report(7);
        assert_eq!(r.total_events, 1);
        // The night-use alert depends on the clock the test runs at; only volume matters here.
        assert!(!r.alerts.iter().any(|a| a.title.contains("was opened") || a.title.contains("were revealed")), "no volume alert for one bulk event: {:?}", r.alerts.iter().map(|a| &a.title).collect::<Vec<_>>());
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn export_renders_csv_safely_and_json() {
        let e = vec![ev(noon(), "password", "id1", "=HYPERLINK(\"x\"), \"q\"", "reveal")];
        let csv = render_export(&e, true).unwrap();
        assert!(csv.starts_with("time,kind,action,item,item_id\n"));
        assert!(csv.contains("\"'=HYPERLINK(\"\"x\"\"), \"\"q\"\"\""), "formula neutralised, quotes escaped: {csv}");
        let json = render_export(&e, false).unwrap();
        assert!(json.contains("\"itemId\": \"id1\""));
    }

    #[test]
    fn failed_unlocks_have_their_own_section_and_alerts() {
        let now = noon();
        let mut events = vec![ev(now - Duration::hours(1), "password", "a", "GitHub", "reveal")];
        for m in [4, 3, 1] {
            events.push(ev(now - Duration::minutes(m), "unlock", "", "Passphrase", "failed"));
        }
        let r = build_report(&events, 7, now, &|_| 12);
        assert_eq!(r.total_events, 1, "failed unlocks are not secret reads");
        assert_eq!((r.reveals, r.copies), (1, 0));
        assert_eq!(r.failed_unlock_count, 3);
        assert_eq!(r.failed_unlocks.len(), 3);
        assert!(r.items.iter().all(|i| i.kind != "unlock"));
        assert!(r.alerts.iter().any(|a| a.severity == "warn" && a.title.contains("failed unlock")));

        let one = build_report(&events[..2], 7, now, &|_| 12);
        assert_eq!(one.failed_unlock_count, 1);
        assert!(one.alerts.iter().any(|a| a.severity == "info" && a.title.contains("failed unlock")));
        assert!(!one.alerts.iter().any(|a| a.severity == "warn"));
    }

    #[test]
    fn failed_unlocks_before_the_log_exists_are_kept_and_written_on_load() {
        let dir = std::env::temp_dir().join(format!("yec-access-pending-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        PENDING_FAILED.lock().unwrap().push(ev(Utc::now(), "unlock", "", "Security key", "failed"));
        let log = AccessLog::load(dir.clone()).unwrap();
        let r = log.report(1);
        assert_eq!(r.failed_unlock_count, 1);
        assert!(PENDING_FAILED.lock().unwrap().is_empty());
        let again = AccessLog::load(dir.clone()).unwrap();
        assert_eq!(again.report(1).failed_unlock_count, 1, "persisted to disk");
        let _ = std::fs::remove_dir_all(dir);
    }
}
