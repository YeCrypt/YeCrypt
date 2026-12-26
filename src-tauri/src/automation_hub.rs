//! Automation & Workflows: YeScript (.yes) Scheduler & If-This-Then-That Rules.

use std::fs;
use std::path::PathBuf;
use std::sync::Mutex;

use serde::{Deserialize, Serialize};
use tauri::AppHandle;

use crate::error::{Result, YeCryptError};
use crate::history::OperationHistory;
use crate::yes_spec::execute_yes_spec;

const SCHED_FILE: &str = "yes_schedules.json";
const RULES_FILE: &str = "automation_rules.json";

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct YesScheduleEntry {
    pub id: String,
    pub name: String,
    pub yes_path: String,
    /// "hourly" | "daily" | "weekly"
    pub cadence: String,
    pub enabled: bool,
    pub last_run_at: Option<String>,
    pub last_status: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct AutomationRule {
    pub id: String,
    pub name: String,
    /// "watch_file" | "usb_connected" | "threat_detected" | "schedule_daily"
    pub trigger: String,
    /// "encrypt_yec" | "upload_cloud" | "quarantine" | "notify"
    pub action: String,
    pub target_param: String,
    pub enabled: bool,
    pub trigger_count: u64,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct AutomationOverview {
    pub schedules: Vec<YesScheduleEntry>,
    pub rules: Vec<AutomationRule>,
}

pub struct AutomationState {
    dir: PathBuf,
    schedules: Mutex<Vec<YesScheduleEntry>>,
    rules: Mutex<Vec<AutomationRule>>,
}

impl AutomationState {
    pub fn load(dir: PathBuf) -> Self {
        let sched_path = dir.join(SCHED_FILE);
        let schedules = fs::read_to_string(&sched_path)
            .ok()
            .and_then(|s| serde_json::from_str(&s).ok())
            .unwrap_or_default();

        let rules_path = dir.join(RULES_FILE);
        let rules = fs::read_to_string(&rules_path)
            .ok()
            .and_then(|s| serde_json::from_str(&s).ok())
            .unwrap_or_default();

        Self {
            dir,
            schedules: Mutex::new(schedules),
            rules: Mutex::new(rules),
        }
    }

    fn save_schedules(&self, list: &[YesScheduleEntry]) {
        if let Ok(json) = serde_json::to_string_pretty(list) {
            let _ = fs::write(self.dir.join(SCHED_FILE), json);
        }
    }

    fn save_rules(&self, list: &[AutomationRule]) {
        if let Ok(json) = serde_json::to_string_pretty(list) {
            let _ = fs::write(self.dir.join(RULES_FILE), json);
        }
    }

    pub fn overview(&self) -> AutomationOverview {
        AutomationOverview {
            schedules: self.schedules.lock().unwrap().clone(),
            rules: self.rules.lock().unwrap().clone(),
        }
    }
}

#[tauri::command]
pub fn get_automation_overview(state: tauri::State<'_, AutomationState>) -> AutomationOverview {
    state.overview()
}

#[tauri::command]
pub fn add_yes_schedule(
    state: tauri::State<'_, AutomationState>,
    name: String,
    yes_path: String,
    cadence: String,
) -> Result<AutomationOverview> {
    if !PathBuf::from(yes_path.trim()).is_file() {
        return Err(YeCryptError::InvalidPath(format!(
            "YeScript file not found: {yes_path}"
        )));
    }
    let id = format!("ys_{}", chrono::Utc::now().timestamp_millis());
    let mut guard = state.schedules.lock().unwrap();
    guard.push(YesScheduleEntry {
        id,
        name: if name.trim().is_empty() {
            "Scheduled YeScript".into()
        } else {
            name.trim().to_string()
        },
        yes_path: yes_path.trim().to_string(),
        cadence,
        enabled: true,
        last_run_at: None,
        last_status: None,
    });
    state.save_schedules(&guard);
    drop(guard);
    Ok(state.overview())
}

#[tauri::command]
pub fn toggle_yes_schedule(
    state: tauri::State<'_, AutomationState>,
    id: String,
) -> AutomationOverview {
    let mut guard = state.schedules.lock().unwrap();
    if let Some(s) = guard.iter_mut().find(|x| x.id == id) {
        s.enabled = !s.enabled;
    }
    state.save_schedules(&guard);
    drop(guard);
    state.overview()
}

#[tauri::command]
pub fn remove_yes_schedule(
    state: tauri::State<'_, AutomationState>,
    id: String,
) -> AutomationOverview {
    let mut guard = state.schedules.lock().unwrap();
    guard.retain(|x| x.id != id);
    state.save_schedules(&guard);
    drop(guard);
    state.overview()
}

#[tauri::command]
pub async fn run_yes_schedule_now(
    app: AppHandle,
    state: tauri::State<'_, AutomationState>,
    history: tauri::State<'_, OperationHistory>,
    id: String,
    passphrase: Option<String>,
) -> Result<AutomationOverview> {
    let yes_path = {
        let guard = state.schedules.lock().unwrap();
        guard
            .iter()
            .find(|x| x.id == id)
            .map(|x| x.yes_path.clone())
            .ok_or_else(|| YeCryptError::InvalidKey("Schedule not found.".into()))?
    };

    let hist = history.inner().clone();
    let vault_dir = state.dir.clone();
    let res_msg = tauri::async_runtime::spawn_blocking(move || {
        let raw = fs::read_to_string(&yes_path)?;
        let report = execute_yes_spec(&raw, &vault_dir, passphrase, None, false)?;
        let msg = format!("{} job(s) executed", report.len());
        hist.record("YeScript Scheduler", &yes_path, None, &msg);
        Ok::<String, YeCryptError>(msg)
    })
    .await
    .map_err(|e| YeCryptError::InvalidPath(e.to_string()))?;

    let now = chrono::Local::now().format("%Y-%m-%d %H:%M:%S").to_string();
    {
        let mut guard = state.schedules.lock().unwrap();
        if let Some(s) = guard.iter_mut().find(|x| x.id == id) {
            s.last_run_at = Some(now.clone());
            s.last_status = Some(match &res_msg {
                Ok(m) => m.clone(),
                Err(e) => format!("Error: {e}"),
            });
        }
        state.save_schedules(&guard);
    }

    if let Ok(m) = &res_msg {
        crate::notify::notify(
            &app,
            crate::notify::Category::JobsFinished,
            &format!("yes-sched:{id}:{now}"),
            "YeScript Schedule Completed",
            m,
        );
    } else if let Err(e) = res_msg {
        return Err(e);
    }

    Ok(state.overview())
}

#[tauri::command]
pub fn add_automation_rule(
    state: tauri::State<'_, AutomationState>,
    name: String,
    trigger: String,
    action: String,
    target_param: String,
) -> AutomationOverview {
    let mut guard = state.rules.lock().unwrap();
    guard.push(AutomationRule {
        id: format!("ar_{}", chrono::Utc::now().timestamp_millis()),
        name: if name.trim().is_empty() {
            "If-This-Then-That Rule".into()
        } else {
            name.trim().to_string()
        },
        trigger,
        action,
        target_param: target_param.trim().to_string(),
        enabled: true,
        trigger_count: 0,
    });
    state.save_rules(&guard);
    drop(guard);
    state.overview()
}

#[tauri::command]
pub fn toggle_automation_rule(
    state: tauri::State<'_, AutomationState>,
    id: String,
) -> AutomationOverview {
    let mut guard = state.rules.lock().unwrap();
    if let Some(r) = guard.iter_mut().find(|x| x.id == id) {
        r.enabled = !r.enabled;
    }
    state.save_rules(&guard);
    drop(guard);
    state.overview()
}

#[tauri::command]
pub fn remove_automation_rule(
    state: tauri::State<'_, AutomationState>,
    id: String,
) -> AutomationOverview {
    let mut guard = state.rules.lock().unwrap();
    guard.retain(|x| x.id != id);
    state.save_rules(&guard);
    drop(guard);
    state.overview()
}
