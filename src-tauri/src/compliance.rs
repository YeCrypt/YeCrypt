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
const ADMIN_LOCK_FILE: &str = "admin_policy_lock.json";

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

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct AdminPolicyLockPublic {
    pub locked: bool,
    pub locked_at: Option<String>,
    pub locked_by: Option<String>,
    pub lock_fim: bool,
    pub lock_download_shield: bool,
    pub lock_master_lock: bool,
    pub lock_sinkhole: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
#[serde(rename_all = "camelCase")]
struct AdminPolicyLockStored {
    locked: bool,
    locked_at: Option<String>,
    locked_by: Option<String>,
    pin_salt_hex: Option<String>,
    pin_hash_hex: Option<String>,
    lock_fim: bool,
    lock_download_shield: bool,
    lock_master_lock: bool,
    lock_sinkhole: bool,
}

pub struct GovernanceState {
    dir: PathBuf,
    policy: Mutex<GovernancePolicy>,
    admin_lock: Mutex<AdminPolicyLockStored>,
}

fn hash_admin_pin(salt_hex: &str, pin: &str) -> String {
    use sha2::{Digest, Sha256};
    let mut h = Sha256::new();
    h.update(b"YeCryptAdminPolicyLockV1:");
    h.update(salt_hex.as_bytes());
    h.update(b":");
    h.update(pin.as_bytes());
    hex::encode(h.finalize())
}

impl GovernanceState {
    pub fn load(dir: PathBuf) -> Self {
        let p = dir.join(POLICY_FILE);
        let policy = fs::read_to_string(&p)
            .ok()
            .and_then(|s| serde_json::from_str(&s).ok())
            .unwrap_or_default();
        let lock_path = dir.join(ADMIN_LOCK_FILE);
        let admin_lock = fs::read_to_string(&lock_path)
            .ok()
            .and_then(|s| serde_json::from_str(&s).ok())
            .unwrap_or_default();
        Self {
            dir,
            policy: Mutex::new(policy),
            admin_lock: Mutex::new(admin_lock),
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

    fn save_admin_lock(&self, st: &AdminPolicyLockStored) {
        if let Ok(json) = serde_json::to_string_pretty(st) {
            let _ = fs::write(self.dir.join(ADMIN_LOCK_FILE), json);
        }
    }

    pub fn admin_lock_status(&self) -> AdminPolicyLockPublic {
        let g = self.admin_lock.lock().unwrap();
        AdminPolicyLockPublic {
            locked: g.locked,
            locked_at: g.locked_at.clone(),
            locked_by: g.locked_by.clone(),
            lock_fim: g.lock_fim,
            lock_download_shield: g.lock_download_shield,
            lock_master_lock: g.lock_master_lock,
            lock_sinkhole: g.lock_sinkhole,
        }
    }

    pub fn is_control_locked(&self, control: &str) -> bool {
        let g = self.admin_lock.lock().unwrap();
        if !g.locked {
            return false;
        }
        match control {
            "fim" => g.lock_fim,
            "download_shield" => g.lock_download_shield,
            "master_lock" => g.lock_master_lock,
            "sinkhole" => g.lock_sinkhole,
            _ => false,
        }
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
            "LGPD (Article 46 — Security & Confidentiality)",
            vec![policy_checks[1].clone(), policy_checks[0].clone(), policy_checks[2].clone(), c_pqc.clone()],
        ),
        make_framework(
            "gdpr",
            "GDPR (Article 32 — Data Protection)",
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
) -> crate::error::Result<ComplianceReport> {
    if state.admin_lock_status().locked {
        return Err(crate::error::YeCryptError::InvalidKey(
            "Governance policy is locked by Administrator. Unlock with Admin PIN first.".into(),
        ));
    }
    state.set(policy);
    Ok(evaluate_compliance_scorecards(app))
}

#[tauri::command]
pub fn get_admin_policy_lock(state: tauri::State<'_, GovernanceState>) -> AdminPolicyLockPublic {
    state.admin_lock_status()
}

#[tauri::command]
pub fn lock_admin_policy(
    state: tauri::State<'_, GovernanceState>,
    admin_pin: String,
    locked_by: Option<String>,
    lock_fim: bool,
    lock_download_shield: bool,
    lock_master_lock: bool,
    lock_sinkhole: bool,
) -> crate::error::Result<AdminPolicyLockPublic> {
    let pin = admin_pin.trim();
    if pin.len() < 6 {
        return Err(crate::error::YeCryptError::InvalidKey(
            "Admin PIN / passphrase must be at least 6 characters.".into(),
        ));
    }
    let mut salt = [0u8; 16];
    rand_core::Rng::fill_bytes(&mut rand_core::UnwrapErr(rand::rngs::SysRng), &mut salt);
    let salt_hex = hex::encode(salt);
    let hash_hex = hash_admin_pin(&salt_hex, pin);

    let mut g = state.admin_lock.lock().unwrap();
    g.locked = true;
    g.locked_at = Some(chrono::Utc::now().to_rfc3339());
    g.locked_by = locked_by
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty());
    g.pin_salt_hex = Some(salt_hex);
    g.pin_hash_hex = Some(hash_hex);
    g.lock_fim = lock_fim;
    g.lock_download_shield = lock_download_shield;
    g.lock_master_lock = lock_master_lock;
    g.lock_sinkhole = lock_sinkhole;
    state.save_admin_lock(&g);
    drop(g);
    Ok(state.admin_lock_status())
}

#[tauri::command]
pub fn unlock_admin_policy(
    state: tauri::State<'_, GovernanceState>,
    admin_pin: String,
) -> crate::error::Result<AdminPolicyLockPublic> {
    let mut g = state.admin_lock.lock().unwrap();
    if !g.locked {
        return Ok(AdminPolicyLockPublic {
            locked: false,
            locked_at: g.locked_at.clone(),
            locked_by: g.locked_by.clone(),
            lock_fim: g.lock_fim,
            lock_download_shield: g.lock_download_shield,
            lock_master_lock: g.lock_master_lock,
            lock_sinkhole: g.lock_sinkhole,
        });
    }
    let (Some(salt), Some(expected)) = (&g.pin_salt_hex, &g.pin_hash_hex) else {
        return Err(crate::error::YeCryptError::AuthenticationFailed);
    };
    let actual = hash_admin_pin(salt, admin_pin.trim());
    let mut diff = 0u8;
    for (a, b) in actual.bytes().zip(expected.bytes()) {
        diff |= a ^ b;
    }
    if diff != 0 || actual.len() != expected.len() {
        return Err(crate::error::YeCryptError::AuthenticationFailed);
    }
    g.locked = false;
    state.save_admin_lock(&g);
    drop(g);
    Ok(state.admin_lock_status())
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
struct SignedPolicyBundle {
    version: u8,
    exported_at: String,
    policy: GovernancePolicy,
    admin_lock: AdminPolicyLockStored,
}

#[tauri::command]
pub async fn export_signed_policy_bundle(
    state: tauri::State<'_, GovernanceState>,
    signing_vault: tauri::State<'_, crate::crypto::signatures::SigningVault>,
    output_path: String,
    signing_key_id: String,
    key_passphrase: Option<String>,
) -> crate::error::Result<String> {
    let policy = state.get();
    let admin_lock = state.admin_lock.lock().unwrap().clone();
    let bundle = SignedPolicyBundle {
        version: 1,
        exported_at: chrono::Utc::now().to_rfc3339(),
        policy,
        admin_lock,
    };
    let json = serde_json::to_string_pretty(&bundle)
        .map_err(|e| crate::error::YeCryptError::Serialization(e.to_string()))?;
    fs::write(&output_path, json.as_bytes())?;

    let record = signing_vault.get(&signing_key_id)?;
    let sig_path = format!("{output_path}.yesig");
    let out_c = output_path.clone();
    let sig_c = sig_path.clone();
    tokio::task::spawn_blocking(move || {
        crate::crypto::signatures::sign_file_hybrid(
            &out_c,
            &sig_c,
            &record,
            key_passphrase.as_deref(),
        )
    })
    .await
    .map_err(|e| crate::error::YeCryptError::PqcError(e.to_string()))??;

    Ok(sig_path)
}

#[tauri::command]
pub async fn import_signed_policy_bundle(
    state: tauri::State<'_, GovernanceState>,
    bundle_path: String,
    sig_path: Option<String>,
) -> crate::error::Result<AdminPolicyLockPublic> {
    let resolved_sig = sig_path
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| format!("{bundle_path}.yesig"));

    if !std::path::Path::new(&resolved_sig).exists() {
        return Err(crate::error::YeCryptError::InvalidPath(format!(
            "Detached ML-DSA-87 signature (.yesig) required to apply Admin Policy: {resolved_sig}"
        )));
    }

    let bp = bundle_path.clone();
    let sp = resolved_sig.clone();
    let report = tokio::task::spawn_blocking(move || {
        crate::crypto::signatures::verify_file_hybrid(&bp, &sp)
    })
    .await
    .map_err(|e| crate::error::YeCryptError::PqcError(e.to_string()))??;

    if !report.valid {
        return Err(crate::error::YeCryptError::AuthenticationFailed);
    }

    let raw = fs::read_to_string(&bundle_path)?;
    let bundle: SignedPolicyBundle = serde_json::from_str(&raw)
        .map_err(|e| crate::error::YeCryptError::Serialization(e.to_string()))?;

    state.set(bundle.policy);
    {
        let mut g = state.admin_lock.lock().unwrap();
        *g = bundle.admin_lock;
        state.save_admin_lock(&g);
    }
    Ok(state.admin_lock_status())
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ExecutiveReportResult {
    pub html_path: String,
    pub signature_path: Option<String>,
    pub sha256: String,
    pub blake3: String,
    pub overall_score: u8,
    pub rfc3161_stamped_at: Option<String>,
    pub rfc3161_tsa_url: Option<String>,
    pub timestamp_warning: Option<String>,
}

fn html_escape(s: &str) -> String {
    s.replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;")
}

#[tauri::command]
pub async fn export_executive_compliance_report(
    app: AppHandle,
    signing_vault: tauri::State<'_, crate::crypto::signatures::SigningVault>,
    output_path: String,
    organization: Option<String>,
    signing_key_id: Option<String>,
    key_passphrase: Option<String>,
    attach_rfc3161: bool,
    tsa_url: Option<String>,
) -> crate::error::Result<ExecutiveReportResult> {
    use sha2::{Digest, Sha256};

    let report = evaluate_compliance_scorecards(app.clone());
    let org_name = organization
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| "YeCrypt Protected Environment".to_string());

    let fim_armed = report
        .policy_checks
        .iter()
        .find(|c| c.id == "fim")
        .map(|c| c.passed)
        .unwrap_or(false);
    let dl_shield_info = app
        .try_state::<crate::download_shield::DownloadShieldState>()
        .and_then(|d| crate::download_shield::get_download_shield_status(d).ok());
    let lan_info = app
        .try_state::<crate::lan_scanner::LanScannerState>()
        .and_then(|l| crate::lan_scanner::get_lan_scanner_status(l).ok());
    let sinkhole_armed = report
        .policy_checks
        .iter()
        .find(|c| c.id == "sinkhole")
        .map(|c| c.passed)
        .unwrap_or(false);

    let overall_score: u8 = if report.frameworks.is_empty() {
        0
    } else {
        let sum: u32 = report.frameworks.iter().map(|f| f.score_percent as u32).sum();
        (sum / report.frameworks.len() as u32) as u8
    };

    let mut fw_cards = String::new();
    for fw in &report.frameworks {
        let color = if fw.score_percent >= 80 {
            "#059669"
        } else if fw.score_percent >= 50 {
            "#d97706"
        } else {
            "#e11d48"
        };
        let mut checks_html = String::new();
        for c in &fw.controls {
            let badge = if c.passed {
                "<span class='badge pass'>PASS</span>"
            } else {
                "<span class='badge fail'>ACTION</span>"
            };
            checks_html.push_str(&format!(
                "<li>{badge} <strong>{}</strong> &mdash; <span>{}</span></li>",
                html_escape(&c.label),
                html_escape(&c.detail)
            ));
        }
        fw_cards.push_str(&format!(
            "<div class='card'><div class='card-head'><h3>{}</h3><span class='score' style='color:{color}'>{}%</span></div><ul class='checks'>{checks_html}</ul></div>",
            html_escape(&fw.name),
            fw.score_percent
        ));
    }

    let mut policy_rows = String::new();
    for p in &report.policy_checks {
        let badge = if p.passed {
            "<span class='badge pass'>COMPLIANT</span>"
        } else {
            "<span class='badge fail'>NON-COMPLIANT</span>"
        };
        policy_rows.push_str(&format!(
            "<tr><td>{}</td><td>{}</td><td>{badge}</td></tr>",
            html_escape(&p.label),
            html_escape(&p.detail)
        ));
    }

    let dl_status = match &dl_shield_info {
        Some(d) if d.enabled => format!("Armed ({} inspected)", d.events.len()),
        Some(_) => "Paused".to_string(),
        None => "Not initialized".to_string(),
    };
    let lan_status = match &lan_info {
        Some(l) => format!(
            "{} ({} hosts, {} unknown)",
            if l.monitor_enabled { "Monitor Armed" } else { "Manual" },
            l.total_devices,
            l.unknown_devices
        ),
        None => "Not scanned".to_string(),
    };

    let signer_note = signing_key_id
        .as_deref()
        .filter(|s| !s.is_empty())
        .map(|id| format!("Detached ML-DSA-87 + Ed25519 signature (.yesig) generated with key {id}"))
        .unwrap_or_else(|| "Unsigned export (no signing key selected)".to_string());

    let html = format!(
        r#"<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8" />
<meta name="viewport" content="width=device-width, initial-scale=1.0" />
<title>YeCrypt Executive Compliance Report — {org}</title>
<style>
  :root {{ --bg:#09090d; --card:#11131a; --border:#27272a; --text:#f4f4f5; --muted:#a1a1aa; --accent:#06b6d4; }}
  * {{ box-sizing:border-box; }}
  body {{ margin:0; padding:32px; font-family:-apple-system,BlinkMacSystemFont,"Segoe UI",Roboto,sans-serif; background:var(--bg); color:var(--text); line-height:1.5; }}
  .container {{ max-width:980px; margin:0 auto; }}
  header {{ display:flex; justify-content:space-between; align-items:flex-start; gap:16px; border-bottom:1px solid var(--border); padding-bottom:20px; margin-bottom:24px; }}
  h1 {{ margin:0; font-size:24px; }}
  .sub {{ color:var(--muted); font-size:13px; margin-top:4px; }}
  .overall {{ text-align:right; background:var(--card); border:1px solid var(--border); border-radius:12px; padding:12px 18px; }}
  .overall .num {{ font-size:28px; font-weight:800; color:var(--accent); }}
  .grid {{ display:grid; grid-template-columns:repeat(2,minmax(0,1fr)); gap:16px; margin-bottom:24px; }}
  @media (max-width:640px) {{ .grid {{ grid-template-columns:1fr; }} }}
  .card {{ background:var(--card); border:1px solid var(--border); border-radius:12px; padding:16px; }}
  .card-head {{ display:flex; justify-content:space-between; align-items:center; margin-bottom:10px; }}
  .card-head h3 {{ margin:0; font-size:15px; }}
  .score {{ font-size:20px; font-weight:800; }}
  .checks {{ list-style:none; padding:0; margin:0; font-size:12px; color:var(--muted); }}
  .checks li {{ margin-bottom:6px; }}
  .checks strong {{ color:var(--text); }}
  .badge {{ display:inline-block; padding:2px 7px; border-radius:999px; font-size:10px; font-weight:700; margin-right:4px; }}
  .badge.pass {{ background:#05966922; color:#34d399; border:1px solid #05966955; }}
  .badge.fail {{ background:#e11d4822; color:#fb7185; border:1px solid #e11d4855; }}
  table {{ width:100%; border-collapse:collapse; background:var(--card); border:1px solid var(--border); border-radius:12px; overflow:hidden; margin-bottom:24px; font-size:13px; }}
  th, td {{ padding:10px 14px; border-bottom:1px solid var(--border); text-align:left; }}
  th {{ background:#161922; color:var(--muted); font-size:11px; text-transform:uppercase; letter-spacing:.05em; }}
  footer {{ border-top:1px solid var(--border); padding-top:16px; font-size:12px; color:var(--muted); }}
  @media print {{
    body {{ background:#fff; color:#111827; padding:16px; }}
    .card, table, .overall {{ background:#fff; border-color:#d4d4d8; }}
    th {{ background:#f4f4f5; color:#3f3f46; }}
    .sub, .checks, footer {{ color:#52525b; }}
    .checks strong {{ color:#111827; }}
  }}
</style>
</head>
<body>
<div class="container">
  <header>
    <div>
      <h1>Executive Security &amp; Compliance Report</h1>
      <div class="sub">Organization: <strong>{org}</strong> &bull; Generated: {generated}</div>
      <div class="sub">Post-Quantum Posture: ML-KEM-1024 &bull; ML-DSA-87 &bull; XChaCha20-Poly1305 &bull; BLAKE3</div>
    </div>
    <div class="overall">
      <div style="font-size:11px;text-transform:uppercase;color:var(--muted)">Overall Readiness</div>
      <div class="num">{overall_score}%</div>
    </div>
  </header>

  <h2 style="font-size:15px;margin-bottom:12px;">1. Regulatory &amp; Framework Scorecards</h2>
  <div class="grid">{fw_cards}</div>

  <h2 style="font-size:15px;margin-bottom:12px;">2. Active Watchdogs &amp; 3-2-1 Resilience</h2>
  <table>
    <thead><tr><th>Control / Watchdog</th><th>Live Status</th></tr></thead>
    <tbody>
      <tr><td>File Integrity Monitor (FIM)</td><td>{fim}</td></tr>
      <tr><td>Real-Time Download Shield</td><td>{dl_status}</td></tr>
      <tr><td>LAN Device &amp; Rogue Scanner</td><td>{lan_status}</td></tr>
      <tr><td>Hosts &amp; Firewall Sinkhole</td><td>{sinkhole}</td></tr>
    </tbody>
  </table>

  <h2 style="font-size:15px;margin-bottom:12px;">3. Corporate Governance Policy Checks</h2>
  <table>
    <thead><tr><th>Policy Requirement</th><th>Observed Detail</th><th>Status</th></tr></thead>
    <tbody>{policy_rows}</tbody>
  </table>

  <footer>
    <p><strong>Cryptographic Attestation:</strong> {signer_note}</p>
    <p>To print or save as PDF, open this file in your browser and press <strong>Ctrl + P</strong> &rarr; <em>Save as PDF</em>.</p>
  </footer>
</div>
</body>
</html>"#,
        org = html_escape(&org_name),
        generated = html_escape(&report.generated_at),
        overall_score = overall_score,
        fw_cards = fw_cards,
        fim = if fim_armed { "Armed" } else { "Not Armed" },
        dl_status = html_escape(&dl_status),
        lan_status = html_escape(&lan_status),
        sinkhole = if sinkhole_armed { "Active Rules Applied" } else { "Standby" },
        policy_rows = policy_rows,
        signer_note = html_escape(&signer_note),
    );

    let out_p = std::path::PathBuf::from(&output_path);
    if let Some(parent) = out_p.parent() {
        std::fs::create_dir_all(parent)?;
    }
    std::fs::write(&out_p, html.as_bytes())?;

    let sha256 = hex::encode(Sha256::digest(html.as_bytes()));
    let blake3 = blake3::hash(html.as_bytes()).to_hex().to_string();

    let mut signature_path = None;
    let mut rfc3161_stamped_at = None;
    let mut rfc3161_tsa_url = None;
    let mut timestamp_warning = None;

    if let Some(kid) = signing_key_id.filter(|s| !s.trim().is_empty()) {
        let record = signing_vault.get(&kid)?;
        let sig_p = format!("{output_path}.yesig");
        let out_clone = output_path.clone();
        let sig_clone = sig_p.clone();
        tokio::task::spawn_blocking(move || {
            crate::crypto::signatures::sign_file_hybrid(
                &out_clone,
                &sig_clone,
                &record,
                key_passphrase.as_deref(),
            )
        })
        .await
        .map_err(|e| crate::error::YeCryptError::PqcError(e.to_string()))??;
        signature_path = Some(sig_p.clone());

        if attach_rfc3161 {
            let tsa_arg = tsa_url.clone();
            let sig_for_ts = sig_p.clone();
            match tokio::task::spawn_blocking(move || {
                crate::rfc3161::timestamp_yecsig_file(sig_for_ts, tsa_arg)
            })
            .await
            {
                Ok(Ok(ts)) => {
                    rfc3161_stamped_at = Some(ts.stamped_at);
                    rfc3161_tsa_url = Some(ts.tsa_url);
                }
                Ok(Err(e)) => {
                    timestamp_warning = Some(format!("Signed, but RFC 3161 TSA failed: {e}"));
                }
                Err(e) => {
                    timestamp_warning = Some(format!("Signed, but RFC 3161 task failed: {e}"));
                }
            }
        }
    }

    Ok(ExecutiveReportResult {
        html_path: output_path,
        signature_path,
        sha256,
        blake3,
        overall_score,
        rfc3161_stamped_at,
        rfc3161_tsa_url,
        timestamp_warning,
    })
}
