//! Git History Secret Leak Auditor (Developer Tools / Forensics & IR).
//!
//! Walks historical commits in a local `.git` repository (`git log -p`) using
//! YeCrypt's secret detectors to uncover forgotten keys, tokens, JWTs, PEM
//! private keys, and `.env` commits, and generates a ready-to-run remediation
//! plan (`git filter-repo` commands + key rotation checklist).

use std::collections::BTreeSet;
use std::path::Path;
use std::process::Command;
use std::sync::OnceLock;

use regex::Regex;
use serde::Serialize;

use crate::error::{Result, YeCryptError};

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct GitSecretFinding {
    pub commit_hash: String,
    pub short_hash: String,
    pub author: String,
    pub date: String,
    pub file_path: String,
    pub category: String,
    pub masked_preview: String,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct GitHistoryAuditReport {
    pub repo_dir: String,
    pub commits_scanned: usize,
    pub total_findings: usize,
    pub affected_files: Vec<String>,
    pub findings: Vec<GitSecretFinding>,
    pub filter_repo_commands: Vec<String>,
    pub rotation_checklist: Vec<String>,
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
            r#"(?i)\b(?:api[_-]?key|access[_-]?token|secret[_-]?key|client[_-]?secret|password|passwd|private[_-]?key)\s*[:=]\s*["']?([A-Za-z0-9._~+/=-]{10,})["']?"#
        )
        .unwrap()
    })
}

fn pem_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----").unwrap())
}

fn mask_val(raw: &str) -> String {
    let chars: Vec<char> = raw.chars().collect();
    if chars.len() <= 8 {
        return "***".into();
    }
    let head: String = chars.iter().take(4).collect();
    let tail: String = chars[chars.len() - 3..].iter().collect();
    format!("{head}…{tail}")
}

#[tauri::command]
pub async fn scan_git_history_secrets(
    repo_dir: String,
    max_commits: Option<usize>,
) -> Result<GitHistoryAuditReport> {
    tauri::async_runtime::spawn_blocking(move || {
        let dir = Path::new(repo_dir.trim());
        if !dir.is_dir() {
            return Err(YeCryptError::InvalidPath(format!(
                "Repository folder not found: {repo_dir}"
            )));
        }

        let limit = max_commits.unwrap_or(200).clamp(1, 2000);
        let mut cmd = Command::new("git");
        cmd.args([
            "-C",
            repo_dir.trim(),
            "log",
            "-n",
            &limit.to_string(),
            "--all",
            "-p",
            "--no-color",
        ]);
        #[cfg(target_os = "windows")]
        {
            use std::os::windows::process::CommandExt;
            cmd.creation_flags(0x0800_0000);
        }

        let out = cmd
            .output()
            .map_err(|e| YeCryptError::InvalidPath(format!("Failed to execute git: {e}")))?;
        if !out.status.success() {
            let err = String::from_utf8_lossy(&out.stderr).trim().to_string();
            return Err(YeCryptError::InvalidPath(if err.is_empty() {
                "Not a valid Git repository.".into()
            } else {
                err
            }));
        }

        let diff_text = String::from_utf8_lossy(&out.stdout);
        let mut commits_scanned = 0usize;
        let mut cur_commit = String::new();
        let mut cur_author = String::new();
        let mut cur_date = String::new();
        let mut cur_file = String::new();

        let mut findings = Vec::new();
        let mut affected_files_set = BTreeSet::new();
        let mut categories_seen = BTreeSet::new();
        let mut seen_keys = BTreeSet::new();

        for line in diff_text.lines() {
            if let Some(rest) = line.strip_prefix("commit ") {
                let hash = rest.split_whitespace().next().unwrap_or("").to_string();
                if hash.len() >= 7 && hash.chars().all(|c| c.is_ascii_hexdigit()) {
                    commits_scanned += 1;
                    cur_commit = hash;
                    cur_author.clear();
                    cur_date.clear();
                    cur_file.clear();
                    continue;
                }
            }
            if let Some(a) = line.strip_prefix("Author: ") {
                cur_author = a.trim().to_string();
                continue;
            }
            if let Some(d) = line.strip_prefix("Date:   ") {
                cur_date = d.trim().to_string();
                continue;
            }
            if let Some(f) = line.strip_prefix("+++ b/") {
                cur_file = f.trim().to_string();
                let lower = cur_file.to_ascii_lowercase();
                if (lower == ".env" || lower.ends_with("/.env") || lower.ends_with(".pem") || lower.ends_with(".key"))
                    && !cur_commit.is_empty()
                {
                    let dedup = format!("{cur_commit}:{cur_file}:sensitive_file");
                    if seen_keys.insert(dedup) {
                        affected_files_set.insert(cur_file.clone());
                        categories_seen.insert("Sensitive File (.env / Key)".to_string());
                        findings.push(GitSecretFinding {
                            commit_hash: cur_commit.clone(),
                            short_hash: cur_commit.chars().take(8).collect(),
                            author: cur_author.clone(),
                            date: cur_date.clone(),
                            file_path: cur_file.clone(),
                            category: "Sensitive File (.env / Key)".into(),
                            masked_preview: cur_file.clone(),
                        });
                    }
                }
                continue;
            }

            if !line.starts_with('+') || line.starts_with("+++") || cur_commit.is_empty() {
                continue;
            }
            let added = &line[1..];

            if pem_re().is_match(added) {
                let dedup = format!("{cur_commit}:{cur_file}:pem");
                if seen_keys.insert(dedup) {
                    affected_files_set.insert(cur_file.clone());
                    categories_seen.insert("Private Key (PEM)".to_string());
                    findings.push(GitSecretFinding {
                        commit_hash: cur_commit.clone(),
                        short_hash: cur_commit.chars().take(8).collect(),
                        author: cur_author.clone(),
                        date: cur_date.clone(),
                        file_path: cur_file.clone(),
                        category: "Private Key (PEM)".into(),
                        masked_preview: "-----BEGIN PRIVATE KEY-----".into(),
                    });
                }
            }

            for m in secret_re().find_iter(added) {
                let val = m.as_str();
                let cat = if val.starts_with("eyJ") { "JWT Token" } else { "API Key / Token" };
                let dedup = format!("{cur_commit}:{cur_file}:{val}");
                if seen_keys.insert(dedup) {
                    affected_files_set.insert(cur_file.clone());
                    categories_seen.insert(cat.to_string());
                    findings.push(GitSecretFinding {
                        commit_hash: cur_commit.clone(),
                        short_hash: cur_commit.chars().take(8).collect(),
                        author: cur_author.clone(),
                        date: cur_date.clone(),
                        file_path: cur_file.clone(),
                        category: cat.into(),
                        masked_preview: mask_val(val),
                    });
                }
            }

            for caps in kv_secret_re().captures_iter(added) {
                if let Some(m) = caps.get(1) {
                    let val = m.as_str();
                    if val.contains("example") || val.contains("changeme") || val.contains("__") {
                        continue;
                    }
                    let dedup = format!("{cur_commit}:{cur_file}:{val}");
                    if seen_keys.insert(dedup) {
                        affected_files_set.insert(cur_file.clone());
                        categories_seen.insert("Hardcoded Credential".to_string());
                        findings.push(GitSecretFinding {
                            commit_hash: cur_commit.clone(),
                            short_hash: cur_commit.chars().take(8).collect(),
                            author: cur_author.clone(),
                            date: cur_date.clone(),
                            file_path: cur_file.clone(),
                            category: "Hardcoded Credential".into(),
                            masked_preview: mask_val(val),
                        });
                    }
                }
            }
        }

        let affected_files: Vec<String> = affected_files_set.into_iter().collect();
        let mut filter_repo_commands = Vec::new();
        if !affected_files.is_empty() {
            for f in affected_files.iter().take(10) {
                let lower = f.to_ascii_lowercase();
                if lower.ends_with(".env") || lower.ends_with(".pem") || lower.ends_with(".key") {
                    filter_repo_commands.push(format!(
                        "git filter-repo --path \"{f}\" --invert-paths"
                    ));
                }
            }
            filter_repo_commands.push(
                "git filter-repo --replace-text replacements.txt  # replace leaked tokens across all commits".into(),
            );
            filter_repo_commands.push(
                "git push --force --all && git push --force --tags".into(),
            );
        }

        let mut rotation_checklist: Vec<String> = categories_seen
            .into_iter()
            .map(|c| format!("Revoke & rotate all exposed {c} secrets immediately (rewriting history does not invalidate already-fetched clones)."))
            .collect();
        if !rotation_checklist.is_empty() {
            rotation_checklist.push("Store rotated secrets inside YeCrypt Env Vault or Password Vault and run via Secret Runner.".into());
        }

        Ok(GitHistoryAuditReport {
            repo_dir,
            commits_scanned,
            total_findings: findings.len(),
            affected_files,
            findings,
            filter_repo_commands,
            rotation_checklist,
        })
    })
    .await
    .map_err(|e| YeCryptError::InvalidPath(e.to_string()))?
}
