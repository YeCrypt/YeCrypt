//! ~/.ssh & Key Permissions Auditor (Developer Tools).
//!
//! Inspects `~/.ssh/config`, `authorized_keys`, and local private keys:
//! - Detects unencrypted keys (missing passphrase)
//! - Flags weak algorithms (DSA, RSA < 2048 bits, insecure SSH config ciphers/options)
//! - Checks Windows ACLs via `icacls` for overly broad read permissions
//! - Provides 1-click Windows ACL hardening (`icacls /inheritance:r`) and
//!   direct import into the YeCrypt PQC Vault (`import_ssh_key`).

use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;

use base64::engine::general_purpose::STANDARD as B64;
use base64::Engine;
use serde::{Deserialize, Serialize};

use crate::error::{Result, YeCryptError};

#[cfg(windows)]
use std::os::windows::process::CommandExt;

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SshKeyAuditItem {
    pub file_name: String,
    pub path: String,
    pub algorithm: String,
    pub bits: Option<u32>,
    pub has_passphrase: bool,
    pub weak_algorithm: bool,
    pub permissions_ok: bool,
    pub permissions_detail: String,
    pub risk_level: String, // "Critical" | "High" | "Medium" | "Low"
    pub issues: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SshAuthorizedKeyItem {
    pub line_number: usize,
    pub key_type: String,
    pub comment: String,
    pub weak_algorithm: bool,
    pub preview: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SshConfigIssue {
    pub line_number: usize,
    pub directive: String,
    pub severity: String,
    pub detail: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SshAuditReport {
    pub ssh_dir: String,
    pub exists: bool,
    pub keys: Vec<SshKeyAuditItem>,
    pub authorized_keys_count: usize,
    pub authorized_keys: Vec<SshAuthorizedKeyItem>,
    pub config_exists: bool,
    pub config_host_count: usize,
    pub config_issues: Vec<SshConfigIssue>,
    pub security_score: u8,
    pub summary_findings: Vec<String>,
}

fn run_hidden(bin: &str, args: &[&str]) -> Option<String> {
    let mut cmd = Command::new(bin);
    cmd.args(args);
    #[cfg(windows)]
    cmd.creation_flags(0x08000000);
    let out = cmd.output().ok()?;
    let stdout = String::from_utf8_lossy(&out.stdout).to_string();
    if stdout.trim().is_empty() {
        Some(String::from_utf8_lossy(&out.stderr).to_string())
    } else {
        Some(stdout)
    }
}

fn default_ssh_dir() -> PathBuf {
    if let Ok(home) = std::env::var("USERPROFILE").or_else(|_| std::env::var("HOME")) {
        return PathBuf::from(home).join(".ssh");
    }
    PathBuf::from(".ssh")
}

fn detect_openssh_encrypted(content: &str) -> Option<bool> {
    if !content.contains("BEGIN OPENSSH PRIVATE KEY") {
        return None;
    }
    let body: String = content
        .lines()
        .filter(|l| !l.starts_with("-----"))
        .map(str::trim)
        .collect();
    let bytes = B64.decode(body).ok()?;
    // OpenSSH key magic: "openssh-key-v1\0" (15 bytes) followed by u32 ciphername length + ciphername
    let magic = b"openssh-key-v1\0";
    if bytes.len() < magic.len() + 4 || &bytes[..magic.len()] != magic {
        return None;
    }
    let mut off = magic.len();
    let len = u32::from_be_bytes([bytes[off], bytes[off + 1], bytes[off + 2], bytes[off + 3]]) as usize;
    off += 4;
    if bytes.len() < off + len {
        return None;
    }
    let cipher = std::str::from_utf8(&bytes[off..off + len]).ok()?;
    Some(cipher != "none")
}

fn detect_passphrase(content: &str) -> bool {
    if let Some(enc) = detect_openssh_encrypted(content) {
        return enc;
    }
    if content.contains("BEGIN ENCRYPTED PRIVATE KEY")
        || content.contains("Proc-Type: 4,ENCRYPTED")
    {
        return true;
    }
    false
}

fn inspect_key_algo_bits(path: &Path, content: &str) -> (String, Option<u32>) {
    let p_str = path.to_string_lossy().to_string();
    if let Some(out) = run_hidden("ssh-keygen", &["-l", "-f", &p_str]) {
        // Format: "256 SHA256:... comment (ED25519)"
        let line = out.lines().next().unwrap_or("").trim();
        let bits = line
            .split_whitespace()
            .next()
            .and_then(|w| w.parse::<u32>().ok());
        if let Some(start) = line.rfind('(') {
            if let Some(end) = line.rfind(')') {
                if end > start + 1 {
                    return (line[start + 1..end].to_string(), bits);
                }
            }
        }
    }

    if content.contains("BEGIN RSA PRIVATE KEY") {
        ("RSA".to_string(), None)
    } else if content.contains("BEGIN DSA PRIVATE KEY") {
        ("DSA".to_string(), None)
    } else if content.contains("BEGIN EC PRIVATE KEY") {
        ("ECDSA".to_string(), None)
    } else if content.contains("BEGIN OPENSSH PRIVATE KEY") {
        ("OpenSSH".to_string(), None)
    } else {
        ("Unknown".to_string(), None)
    }
}

fn check_windows_permissions(path: &Path) -> (bool, String) {
    let p_str = path.to_string_lossy().to_string();
    let Some(out) = run_hidden("icacls", &[&p_str]) else {
        return (true, "Unable to query ACLs".to_string());
    };
    let lower = out.to_ascii_lowercase();
    let risky_principals = [
        "everyone",
        "builtin\\users",
        "authenticated users",
        "todos",
        "usuários",
    ];
    let mut found = Vec::new();
    for p in risky_principals {
        if lower.contains(p) {
            found.push(p);
        }
    }
    if found.is_empty() {
        (true, "Restricted to owner / Administrators".to_string())
    } else {
        (
            false,
            format!("Broad access granted to: {}", found.join(", ")),
        )
    }
}

fn audit_ssh_config(path: &Path) -> (bool, usize, Vec<SshConfigIssue>) {
    if !path.is_file() {
        return (false, 0, Vec::new());
    }
    let Ok(raw) = fs::read_to_string(path) else {
        return (true, 0, Vec::new());
    };
    let mut hosts = 0usize;
    let mut issues = Vec::new();

    for (idx, line) in raw.lines().enumerate() {
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        let lower = trimmed.to_ascii_lowercase();
        if lower.starts_with("host ") {
            hosts += 1;
        } else if lower.contains("stricthostkeychecking") && lower.contains("no") {
            issues.push(SshConfigIssue {
                line_number: idx + 1,
                directive: trimmed.to_string(),
                severity: "High".to_string(),
                detail: "StrictHostKeyChecking no disables MITM host key verification.".to_string(),
            });
        } else if lower.contains("userknownhostsfile") && lower.contains("/dev/null") {
            issues.push(SshConfigIssue {
                line_number: idx + 1,
                directive: trimmed.to_string(),
                severity: "High".to_string(),
                detail: "Discarding known_hosts disables host fingerprint pinning.".to_string(),
            });
        } else if lower.contains("forwardagent") && lower.contains("yes") {
            issues.push(SshConfigIssue {
                line_number: idx + 1,
                directive: trimmed.to_string(),
                severity: "Medium".to_string(),
                detail: "ForwardAgent yes exposes local SSH agent to remote hosts.".to_string(),
            });
        } else if lower.starts_with("ciphers ") && (lower.contains("cbc") || lower.contains("arcfour")) {
            issues.push(SshConfigIssue {
                line_number: idx + 1,
                directive: trimmed.to_string(),
                severity: "Medium".to_string(),
                detail: "Legacy CBC/RC4 cipher configured.".to_string(),
            });
        }
    }

    (true, hosts, issues)
}

fn audit_authorized_keys(path: &Path) -> Vec<SshAuthorizedKeyItem> {
    let Ok(raw) = fs::read_to_string(path) else {
        return Vec::new();
    };
    let mut items = Vec::new();
    for (idx, line) in raw.lines().enumerate() {
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        let parts: Vec<&str> = trimmed.split_whitespace().collect();
        if parts.len() < 2 {
            continue;
        }
        let key_type = parts[0].to_string();
        let key_blob = parts[1];
        let comment = if parts.len() > 2 {
            parts[2..].join(" ")
        } else {
            "(no comment)".to_string()
        };
        let weak_algorithm = key_type == "ssh-dss" || key_type == "ssh-rsa";
        let preview = if key_blob.len() > 24 {
            format!("{}...{}", &key_blob[..12], &key_blob[key_blob.len() - 8..])
        } else {
            key_blob.to_string()
        };
        items.push(SshAuthorizedKeyItem {
            line_number: idx + 1,
            key_type,
            comment,
            weak_algorithm,
            preview,
        });
    }
    items
}

#[tauri::command]
pub async fn audit_ssh_directory(custom_dir: Option<String>) -> Result<SshAuditReport> {
    tokio::task::spawn_blocking(move || {
        let dir = custom_dir
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty())
            .map(PathBuf::from)
            .unwrap_or_else(default_ssh_dir);

        let dir_str = dir.to_string_lossy().to_string();
        if !dir.is_dir() {
            return Ok(SshAuditReport {
                ssh_dir: dir_str,
                exists: false,
                keys: Vec::new(),
                authorized_keys_count: 0,
                authorized_keys: Vec::new(),
                config_exists: false,
                config_host_count: 0,
                config_issues: Vec::new(),
                security_score: 100,
                summary_findings: vec!["~/.ssh directory does not exist on this system.".to_string()],
            });
        }

        let mut keys = Vec::new();
        if let Ok(entries) = fs::read_dir(&dir) {
            for entry in entries.flatten() {
                let path = entry.path();
                if !path.is_file() {
                    continue;
                }
                let file_name = path
                    .file_name()
                    .map(|s| s.to_string_lossy().to_string())
                    .unwrap_or_default();
                if file_name.ends_with(".pub")
                    || file_name == "known_hosts"
                    || file_name == "known_hosts.old"
                    || file_name == "authorized_keys"
                    || file_name == "config"
                {
                    continue;
                }
                let Ok(content) = fs::read_to_string(&path) else {
                    continue;
                };
                if !content.contains("PRIVATE KEY") {
                    continue;
                }

                let has_passphrase = detect_passphrase(&content);
                let (algorithm, bits) = inspect_key_algo_bits(&path, &content);
                let weak_algorithm = algorithm.eq_ignore_ascii_case("DSA")
                    || (algorithm.eq_ignore_ascii_case("RSA") && bits.map(|b| b < 2048).unwrap_or(false));
                let (permissions_ok, permissions_detail) = check_windows_permissions(&path);

                let mut issues = Vec::new();
                if !has_passphrase {
                    issues.push("No passphrase protecting private key".to_string());
                }
                if weak_algorithm {
                    issues.push(format!("Weak algorithm ({algorithm} {} bits)", bits.unwrap_or(0)));
                }
                if !permissions_ok {
                    issues.push(permissions_detail.clone());
                }

                let risk_level = if weak_algorithm && !has_passphrase {
                    "Critical"
                } else if !has_passphrase || weak_algorithm {
                    "High"
                } else if !permissions_ok {
                    "Medium"
                } else {
                    "Low"
                }
                .to_string();

                keys.push(SshKeyAuditItem {
                    file_name,
                    path: path.to_string_lossy().to_string(),
                    algorithm,
                    bits,
                    has_passphrase,
                    weak_algorithm,
                    permissions_ok,
                    permissions_detail,
                    risk_level,
                    issues,
                });
            }
        }

        let (config_exists, config_host_count, config_issues) = audit_ssh_config(&dir.join("config"));
        let authorized_keys = audit_authorized_keys(&dir.join("authorized_keys"));
        let authorized_keys_count = authorized_keys.len();

        let mut score: i32 = 100;
        let mut summary = Vec::new();
        let unencrypted = keys.iter().filter(|k| !k.has_passphrase).count();
        let weak = keys.iter().filter(|k| k.weak_algorithm).count();
        let bad_perms = keys.iter().filter(|k| !k.permissions_ok).count();

        if unencrypted > 0 {
            score -= (unencrypted as i32 * 20).min(40);
            summary.push(format!("{unencrypted} private key(s) have no passphrase."));
        }
        if weak > 0 {
            score -= (weak as i32 * 20).min(30);
            summary.push(format!("{weak} key(s) use weak/deprecated algorithms (DSA or RSA < 2048)."));
        }
        if bad_perms > 0 {
            score -= (bad_perms as i32 * 10).min(20);
            summary.push(format!("{bad_perms} key(s) have overly permissive Windows ACLs."));
        }
        if !config_issues.is_empty() {
            score -= (config_issues.len() as i32 * 10).min(20);
            summary.push(format!("{} insecure directive(s) in ~/.ssh/config.", config_issues.len()));
        }

        Ok(SshAuditReport {
            ssh_dir: dir_str,
            exists: true,
            keys,
            authorized_keys_count,
            authorized_keys,
            config_exists,
            config_host_count,
            config_issues,
            security_score: score.clamp(0, 100) as u8,
            summary_findings: summary,
        })
    })
    .await
    .map_err(|e| YeCryptError::InvalidPath(e.to_string()))?
}

#[tauri::command]
pub fn harden_ssh_key_permissions(file_path: String) -> Result<String> {
    let path = Path::new(&file_path);
    if !path.is_file() {
        return Err(YeCryptError::InvalidPath(format!(
            "SSH key not found: {file_path}"
        )));
    }
    let user = std::env::var("USERNAME")
        .or_else(|_| std::env::var("USER"))
        .map_err(|_| YeCryptError::InvalidPath("Could not determine current username".into()))?;
    let grant = format!("{user}:F");
    let mut cmd = Command::new("icacls");
    cmd.args([&file_path, "/inheritance:r", "/grant:r", &grant]);
    #[cfg(windows)]
    cmd.creation_flags(0x08000000);
    let out = cmd.output()?;
    if !out.status.success() {
        let err = String::from_utf8_lossy(&out.stderr);
        return Err(YeCryptError::InvalidPath(format!("icacls failed: {err}")));
    }
    Ok(format!("Restricted ACLs on {file_path} to {user} only."))
}
