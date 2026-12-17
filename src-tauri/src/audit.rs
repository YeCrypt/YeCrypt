use std::fs;
use std::path::Path;

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};

use crate::authenticator::{AuthenticatorVault, OtpAlgorithm};
use crate::crypto::signatures::SigningVault;
use crate::error::Result;
use crate::lock::MasterLockState;
use crate::vault::KeyVault;

const BACKUP_META_FILE: &str = "backup_meta.json";

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
struct BackupMeta {
    last_backup_at: String,
}

pub fn record_backup_timestamp(active_dir: &Path) {
    let meta = BackupMeta {
        last_backup_at: Utc::now().to_rfc3339(),
    };
    if let Ok(json) = serde_json::to_string_pretty(&meta) {
        let _ = fs::write(active_dir.join(BACKUP_META_FILE), json);
    }
}

pub fn read_last_backup_timestamp(active_dir: &Path) -> Option<String> {
    let p = active_dir.join(BACKUP_META_FILE);
    let raw = fs::read_to_string(p).ok()?;
    serde_json::from_str::<BackupMeta>(&raw)
        .ok()
        .map(|m| m.last_backup_at)
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct AuditCheck {
    pub id: String,
    pub title: String,
    pub status: String, // "pass" | "warn" | "fail"
    pub points_earned: u8,
    pub max_points: u8,
    pub summary: String,
    pub recommendation: String,
    pub action_route: String,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct SecurityAuditReport {
    pub score: u8,
    pub grade: String,
    pub pqc_total: usize,
    pub pqc_unprotected: usize,
    pub sig_total: usize,
    pub sig_unprotected: usize,
    pub otp_total: usize,
    pub otp_sha1_count: usize,
    pub master_lock_enabled: bool,
    pub self_destroy_enabled: bool,
    pub last_backup_at: Option<String>,
    pub days_since_backup: Option<i64>,
    pub checks: Vec<AuditCheck>,
}

pub fn run_security_audit(
    active_dir: &Path,
    vault: &KeyVault,
    signing: &SigningVault,
    auth: &AuthenticatorVault,
    lock: &MasterLockState,
) -> Result<SecurityAuditReport> {
    let pqc_keys = vault.list()?;
    let pqc_total = pqc_keys.len();
    let pqc_unprotected = pqc_keys.iter().filter(|k| !k.has_passphrase).count();

    let sig_keys = signing.list()?;
    let sig_total = sig_keys.len();
    let sig_unprotected = sig_keys.iter().filter(|k| !k.has_passphrase).count();

    let otp_codes = auth.list_codes(None)?;
    let otp_total = otp_codes.len();
    let otp_sha1_count = otp_codes
        .iter()
        .filter(|c| c.algorithm == OtpAlgorithm::Sha1)
        .count();

    let lock_cfg = lock.status()?;
    let last_backup_at = read_last_backup_timestamp(active_dir);
    let days_since_backup = last_backup_at.as_deref().and_then(|ts| {
        DateTime::parse_from_rfc3339(ts)
            .ok()
            .map(|dt| (Utc::now() - dt.with_timezone(&Utc)).num_days().max(0))
    });

    let mut checks = Vec::new();

    // 1. PQC Encryption Keys (20 pts)
    let (pqc_status, pqc_pts, pqc_sum, pqc_rec) = if pqc_total == 0 {
        (
            "warn",
            5u8,
            "No ML-KEM-1024 encryption keypairs generated yet.".to_string(),
            "Generate a post-quantum keypair with an Argon2id passphrase in PQC Key Vault.".to_string(),
        )
    } else if pqc_unprotected == 0 {
        (
            "pass",
            20,
            format!("All {pqc_total} PQC encryption key(s) are passphrase-protected."),
            "No action needed.".to_string(),
        )
    } else {
        (
            "warn",
            10,
            format!("{pqc_unprotected} of {pqc_total} PQC key(s) have no passphrase lock."),
            "Regenerate or replace unprotected keys with an Argon2id private key passphrase.".to_string(),
        )
    };
    checks.push(AuditCheck {
        id: "pqc-keys".into(),
        title: "PQC Encryption Keys (ML-KEM-1024)".into(),
        status: pqc_status.into(),
        points_earned: pqc_pts,
        max_points: 20,
        summary: pqc_sum,
        recommendation: pqc_rec,
        action_route: "/keys".into(),
    });

    // 2. Signing Keys (15 pts)
    let (sig_status, sig_pts, sig_sum, sig_rec) = if sig_total == 0 {
        (
            "warn",
            5u8,
            "No ML-DSA-87 signing keypairs created yet.".to_string(),
            "Create a passphrase-protected signing keypair in Signatures.".to_string(),
        )
    } else if sig_unprotected == 0 {
        (
            "pass",
            15,
            format!("All {sig_total} signing key(s) are passphrase-protected."),
            "No action needed.".to_string(),
        )
    } else {
        (
            "warn",
            8,
            format!("{sig_unprotected} of {sig_total} signing key(s) have no passphrase lock."),
            "Protect signing private keys with a strong Argon2id passphrase.".to_string(),
        )
    };
    checks.push(AuditCheck {
        id: "signing-keys".into(),
        title: "Digital Signing Keys (ML-DSA-87)".into(),
        status: sig_status.into(),
        points_earned: sig_pts,
        max_points: 15,
        summary: sig_sum,
        recommendation: sig_rec,
        action_route: "/signatures".into(),
    });

    // 3. 2FA Hash Strength (15 pts)
    let (otp_status, otp_pts, otp_sum, otp_rec) = if otp_total == 0 {
        (
            "pass",
            15u8,
            "No weak 2FA algorithms detected (0 accounts stored).".to_string(),
            "Prefer SHA-256 or SHA-512 when adding 2FA services that support it.".to_string(),
        )
    } else if otp_sha1_count == 0 {
        (
            "pass",
            15,
            format!("All {otp_total} 2FA account(s) use SHA-256 or SHA-512."),
            "No action needed.".to_string(),
        )
    } else {
        (
            "warn",
            8,
            format!("{otp_sha1_count} of {otp_total} 2FA account(s) use legacy SHA-1."),
            "Where supported by the provider, upgrade 2FA secrets to SHA-256.".to_string(),
        )
    };
    checks.push(AuditCheck {
        id: "otp-algos".into(),
        title: "Authenticator (2FA) Hash Strength".into(),
        status: otp_status.into(),
        points_earned: otp_pts,
        max_points: 15,
        summary: otp_sum,
        recommendation: otp_rec,
        action_route: "/authenticator".into(),
    });

    // 4. Master Lock & Auto-Lock (20 pts)
    let (lock_status, lock_pts, lock_sum, lock_rec) = if !lock_cfg.enabled {
        (
            "fail",
            0u8,
            "Master Lock & Inactivity Auto-Lock are disabled.".to_string(),
            "Enable Master Lock in Settings with a 1-15 minute inactivity timeout.".to_string(),
        )
    } else if lock_cfg.timeout_minutes <= 15 {
        (
            "pass",
            20,
            format!(
                "Master Lock is armed (auto-lock after {} min).",
                lock_cfg.timeout_minutes
            ),
            "Use Ctrl+Shift+L anytime for instant panic lock.".to_string(),
        )
    } else {
        (
            "warn",
            14,
            format!(
                "Master Lock is enabled, but timeout is {} min (> 15 min).",
                lock_cfg.timeout_minutes
            ),
            "Lower the inactivity timeout to 5-15 minutes in Settings.".to_string(),
        )
    };
    checks.push(AuditCheck {
        id: "master-lock".into(),
        title: "Master Lock & Auto-Lock".into(),
        status: lock_status.into(),
        points_earned: lock_pts,
        max_points: 20,
        summary: lock_sum,
        recommendation: lock_rec,
        action_route: "/settings".into(),
    });

    // 5. Self-Destroy Protection (15 pts)
    let (sd_status, sd_pts, sd_sum, sd_rec) = if lock_cfg.enabled && lock_cfg.self_destroy_enabled
    {
        (
            "pass",
            15u8,
            format!(
                "Vault Self-Destroy is armed ({} max failed attempts).",
                lock_cfg.max_attempts
            ),
            "Keep a .yec-backup offline before testing unlock thresholds.".to_string(),
        )
    } else {
        (
            "fail",
            0,
            "Vault Self-Destroy protection is not armed.".to_string(),
            "Enable Self-Destroy in Settings to shred keys after repeated wrong unlock attempts.".to_string(),
        )
    };
    checks.push(AuditCheck {
        id: "self-destroy".into(),
        title: "Vault Self-Destroy Protection".into(),
        status: sd_status.into(),
        points_earned: sd_pts,
        max_points: 15,
        summary: sd_sum,
        recommendation: sd_rec,
        action_route: "/settings".into(),
    });

    // 6. Full Vault Backup Recency (15 pts)
    let (bk_status, bk_pts, bk_sum, bk_rec) = match days_since_backup {
        Some(days) if days <= 30 => (
            "pass",
            15u8,
            format!("Last .yec-backup exported {days} day(s) ago."),
            "Store your .yec-backup on an offline USB or secondary drive.".to_string(),
        ),
        Some(days) if days <= 90 => (
            "warn",
            8,
            format!("Last .yec-backup was exported {days} days ago (> 30 days)."),
            "Export a fresh .yec-backup in Settings to cover recent keys and 2FA codes.".to_string(),
        ),
        Some(days) => (
            "fail",
            0,
            format!("Last .yec-backup is {days} days old (stale)."),
            "Export a new .yec-backup immediately in Settings.".to_string(),
        ),
        None => (
            "fail",
            0,
            "No .yec-backup export recorded on this vault yet.".to_string(),
            "Export an encrypted .yec-backup in Settings to prevent permanent key loss.".to_string(),
        ),
    };
    checks.push(AuditCheck {
        id: "vault-backup".into(),
        title: "Full Vault Backup (.yec-backup)".into(),
        status: bk_status.into(),
        points_earned: bk_pts,
        max_points: 15,
        summary: bk_sum,
        recommendation: bk_rec,
        action_route: "/settings".into(),
    });

    let score: u8 = checks.iter().map(|c| c.points_earned).sum();
    let grade = match score {
        90..=100 => "A+",
        80..=89 => "A",
        65..=79 => "B",
        50..=64 => "C",
        _ => "D",
    }
    .to_string();

    Ok(SecurityAuditReport {
        score,
        grade,
        pqc_total,
        pqc_unprotected,
        sig_total,
        sig_unprotected,
        otp_total,
        otp_sha1_count,
        master_lock_enabled: lock_cfg.enabled,
        self_destroy_enabled: lock_cfg.self_destroy_enabled,
        last_backup_at,
        days_since_backup,
        checks,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::crypto::pqc::generate_hybrid_keypair;
    use std::time::UNIX_EPOCH;

    #[test]
    fn security_audit_computes_score_and_backup_recency() {
        let dir = std::env::temp_dir().join(format!(
            "yecrypt_audit_test_{}",
            std::time::SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        fs::create_dir_all(&dir).unwrap();

        let vault = KeyVault::load(dir.clone()).unwrap();
        let signing = SigningVault::load(dir.clone()).unwrap();
        let auth = AuthenticatorVault::load_or_init(dir.join("authenticator_vault.json")).unwrap();
        let lock = MasterLockState::load(dir.clone()).unwrap();

        // Add unprotected PQC key
        let kp = generate_hybrid_keypair("NoPass", None).unwrap();
        vault.add(kp).unwrap();

        let rep1 = run_security_audit(&dir, &vault, &signing, &auth, &lock).unwrap();
        assert_eq!(rep1.pqc_unprotected, 1);
        assert!(rep1.last_backup_at.is_none());
        assert!(rep1.score < 60);

        // Record backup + enable lock + self-destroy -> score jumps
        record_backup_timestamp(&dir);
        lock.set_lock("AuditMaster99", 5, true, 5).unwrap();

        let rep2 = run_security_audit(&dir, &vault, &signing, &auth, &lock).unwrap();
        assert!(rep2.last_backup_at.is_some());
        assert_eq!(rep2.days_since_backup, Some(0));
        assert!(rep2.score > rep1.score);

        let _ = fs::remove_dir_all(&dir);
    }
}
