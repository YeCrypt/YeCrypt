//! Compliance & Governance: LGPD / GDPR / SOC 2 / ISO 27001 Scorecards
//! & Corporate Vault Policies.

use std::fs;
use std::path::PathBuf;
use std::sync::Mutex;

use serde::{Deserialize, Serialize};
use tauri::{AppHandle, Manager};

use crate::at_rest::AtRestState;
use crate::fim::{get_fim_status, FimState};
use crate::notify::NotifyState;
use crate::scheduled_backup::BackupScheduler;
use crate::sinkhole::{get_sinkhole_status, SinkholeState};
use crate::vault::KeyVault;
use crate::MasterLockState;

const POLICY_FILE: &str = "governance_policy.json";

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct GovernancePolicy {
    pub max_autolock_minutes: u64,
    pub require_vault_at_rest: bool,
    pub require_scheduled_backup: bool,
    pub require_multi_cloud_321: bool,
    pub require_fim_armed: bool,
    pub require_sinkhole_or_dns: bool,
}

impl Default for GovernancePolicy {
    fn default() -> Self {
        Self {
            max_autolock_minutes: 5,
            require_vault_at_rest: true,
            require_scheduled_backup: true,
            require_multi_cloud_321: false,
            require_fim_armed: true,
            require_sinkhole_or_dns: false,
        }
    }
}

pub struct GovernanceState {
    dir: PathBuf,
    policy: Mutex<GovernancePolicy>,
}

impl GovernanceState {
    pub fn load(dir: PathBuf) -> Self {
        let p = dir.join(POLICY_FILE);
        let policy = fs::read_to_string(&p)
            .ok()
            .and_then(|s| serde_json::from_str(&s).ok())
            .unwrap_or_default();
        Self {
            dir,
            policy: Mutex::new(policy),
        }
    }

    pub fn get(&self) -> GovernancePolicy {
        self.policy.lock().unwrap().clone()
    }

    pub fn set(&self, policy: GovernancePolicy) -> GovernancePolicy {
        if let Ok(json) = serde_json::to_string_pretty(&policy) {
            let _ = fs::write(self.dir.join(POLICY_FILE), json);
        }
        *self.policy.lock().unwrap() = policy.clone();
        policy
    }
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct PolicyCheckItem {
    pub id: String,
    pub label: String,
    pub passed: bool,
    pub required: bool,
    pub detail: String,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct FrameworkScorecard {
    pub id: String,
    pub name: String,
    pub score_percent: u8,
    pub passed_controls: usize,
    pub total_controls: usize,
    pub controls: Vec<PolicyCheckItem>,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ComplianceReport {
    pub generated_at: String,
    pub policy: GovernancePolicy,
    pub policy_compliant: bool,
    pub policy_checks: Vec<PolicyCheckItem>,
    pub frameworks: Vec<FrameworkScorecard>,
}

#[tauri::command]
pub fn evaluate_compliance_scorecards(app: AppHandle) -> ComplianceReport {
    let policy = app
        .try_state::<GovernanceState>()
        .map(|s| s.get())
        .unwrap_or_default();

    let lock_mins = app
        .try_state::<MasterLockState>()
        .and_then(|s| s.status().ok())
        .map(|c| if c.enabled { c.timeout_minutes as u64 } else { 999 })
        .unwrap_or(999);

    let at_rest_ok = app
        .try_state::<AtRestState>()
        .map(|s| crate::at_rest::status(&s).enabled)
        .unwrap_or(false);

    let (sched_enabled, multi_cloud_ok) = app
        .try_state::<BackupScheduler>()
        .map(|s| {
            let cfg = s.get();
            (cfg.enabled, cfg.cloud_providers.len() >= 2)
        })
        .unwrap_or((false, false));

    let fim_armed = app
        .try_state::<FimState>()
        .map(|s| get_fim_status(s).enabled)
        .unwrap_or(false);

    let sinkhole_ok = app
        .try_state::<SinkholeState>()
        .map(|s| get_sinkhole_status(s).enabled)
        .unwrap_or(false);

    let pqc_keys_ok = app
        .try_state::<KeyVault>()
        .and_then(|s| s.list().ok())
        .map(|v| !v.is_empty())
        .unwrap_or(false);

    let notify_ok = app.try_state::<NotifyState>().is_some();

    let autolock_ok = lock_mins <= policy.max_autolock_minutes;

    let policy_checks = vec![
        PolicyCheckItem {
            id: "autolock".into(),
            label: format!("Master Autolock ≤ {} min", policy.max_autolock_minutes),
            passed: autolock_ok,
            required: true,
            detail: if lock_mins >= 999 {
                "Autolock disabled".into()
            } else {
                format!("Current: {lock_mins} min")
            },
        },
        PolicyCheckItem {
            id: "at_rest".into(),
            label: "Vault Encryption At-Rest".into(),
            passed: at_rest_ok,
            required: policy.require_vault_at_rest,
            detail: if at_rest_ok { "Encrypted at rest".into() } else { "Not enabled".into() },
        },
        PolicyCheckItem {
            id: "backup".into(),
            label: "Scheduled Automated Backups".into(),
            passed: sched_enabled,
            required: policy.require_scheduled_backup,
            detail: if sched_enabled { "Schedule active".into() } else { "Schedule off".into() },
        },
        PolicyCheckItem {
            id: "cloud321".into(),
            label: "3-2-1 Multi-Cloud Replication (2+ providers)".into(),
            passed: multi_cloud_ok,
            required: policy.require_multi_cloud_321,
            detail: if multi_cloud_ok { "2+ providers configured".into() } else { "< 2 cloud targets".into() },
        },
        PolicyCheckItem {
            id: "fim".into(),
            label: "File Integrity Monitor (FIM) Watchdog".into(),
            passed: fim_armed,
            required: policy.require_fim_armed,
            detail: if fim_armed { "FIM monitoring active".into() } else { "FIM paused".into() },
        },
        PolicyCheckItem {
            id: "sinkhole".into(),
            label: "System-Wide Hosts / Firewall Sinkhole".into(),
            passed: sinkhole_ok,
            required: policy.require_sinkhole_or_dns,
            detail: if sinkhole_ok { "Active block rules".into() } else { "No sinkhole rules".into() },
        },
    ];

    let policy_compliant = policy_checks
        .iter()
        .filter(|c| c.required)
        .all(|c| c.passed);

    let make_framework = |id: &str, name: &str, controls: Vec<PolicyCheckItem>| {
        let total = controls.len();
        let passed = controls.iter().filter(|c| c.passed).count();
        let score = if total == 0 {
            100
        } else {
            ((passed * 100) / total) as u8
        };
        FrameworkScorecard {
            id: id.into(),
            name: name.into(),
            score_percent: score,
            passed_controls: passed,
            total_controls: total,
            controls,
        }
    };

    let c_pqc = PolicyCheckItem {
        id: "pqc".into(),
        label: "Strong Cryptography (ML-KEM-1024 / XChaCha20)".into(),
        passed: pqc_keys_ok,
        required: true,
        detail: if pqc_keys_ok { "PQC keys initialized".into() } else { "No PQC keys yet".into() },
    };
    let c_notify = PolicyCheckItem {
        id: "notify".into(),
        label: "Security Alerting & Breach Monitoring".into(),
        passed: notify_ok,
        required: true,
        detail: if notify_ok { "Alerts armed".into() } else { "Alerts disabled".into() },
    };

    let frameworks = vec![
        make_framework(
            "lgpd",
            "LGPD (Art. 46 — Segurança & Sigilo)",
            vec![policy_checks[1].clone(), policy_checks[0].clone(), policy_checks[2].clone(), c_pqc.clone()],
        ),
        make_framework(
            "gdpr",
            "GDPR (Art. 32 — Data Protection)",
            vec![policy_checks[1].clone(), c_pqc.clone(), policy_checks[2].clone(), c_notify.clone()],
        ),
        make_framework(
            "soc2",
            "SOC 2 Type II (Security & Availability)",
            vec![policy_checks[0].clone(), policy_checks[4].clone(), policy_checks[2].clone(), c_notify.clone()],
        ),
        make_framework(
            "iso27001",
            "ISO/IEC 27001:2022 (Annex A Controls)",
            vec![policy_checks[1].clone(), policy_checks[4].clone(), policy_checks[5].clone(), c_pqc],
        ),
    ];

    ComplianceReport {
        generated_at: chrono::Local::now().format("%Y-%m-%d %H:%M:%S").to_string(),
        policy,
        policy_compliant,
        policy_checks,
        frameworks,
    }
}

#[tauri::command]
pub fn set_governance_policy(
    app: AppHandle,
    state: tauri::State<'_, GovernanceState>,
    policy: GovernancePolicy,
) -> ComplianceReport {
    state.set(policy);
    evaluate_compliance_scorecards(app)
}
