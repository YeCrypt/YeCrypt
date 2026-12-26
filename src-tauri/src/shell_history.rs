use crate::error::YeCryptError;
use regex::Regex;
use serde::{Deserialize, Serialize};
use std::collections::HashSet;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;

#[cfg(windows)]
use std::os::windows::process::CommandExt;

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ShellHistoryFileInfo {
    pub source: String,
    pub path: String,
    pub exists: bool,
    pub total_lines: usize,
    pub findings_count: usize,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ShellHistoryFinding {
    pub id: String,
    pub source: String,
    pub file_path: String,
    pub line_number: usize,
    pub severity: String,
    pub category: String,
    pub preview: String,
    pub matched_pattern: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ShellHistoryScanResult {
    pub scanned_files: Vec<ShellHistoryFileInfo>,
    pub findings: Vec<ShellHistoryFinding>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ShellHistoryRedactResult {
    pub file_path: String,
    pub modified_lines: usize,
    pub mode: String,
}

struct SecretRule {
    name: &'static str,
    category: &'static str,
    severity: &'static str,
    regex: Regex,
}

fn build_rules() -> Vec<SecretRule> {
    vec![
        SecretRule {
            name: "AWS Access Key",
            category: "Cloud Credential",
            severity: "critical",
            regex: Regex::new(r"AKIA[0-9A-Z]{16}").unwrap(),
        },
        SecretRule {
            name: "GitHub Token",
            category: "API Token",
            severity: "critical",
            regex: Regex::new(r"(?:ghp_[A-Za-z0-9]{36}|github_pat_[A-Za-z0-9_]{20,})").unwrap(),
        },
        SecretRule {
            name: "API Key (sk-/AIza/xox)",
            category: "API Key",
            severity: "critical",
            regex: Regex::new(r"(?:sk-[A-Za-z0-9_-]{20,}|AIza[0-9A-Za-z_-]{35}|xox[baprs]-[A-Za-z0-9-]{10,})").unwrap(),
        },
        SecretRule {
            name: "Database URI with Password",
            category: "Connection String",
            severity: "critical",
            regex: Regex::new(r"(?i)(?:postgres|postgresql|mysql|mongodb|redis)://[^:\s]+:[^@\s]+@[^\s]+").unwrap(),
        },
        SecretRule {
            name: "JWT Bearer Token",
            category: "Auth Token",
            severity: "high",
            regex: Regex::new(r"eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}").unwrap(),
        },
        SecretRule {
            name: "YeCrypt Passphrase / Env",
            category: "Vault Secret",
            severity: "high",
            regex: Regex::new(r#"(?i)(?:YEC_PASSPHRASE|YEC_KEY|YEC_SECRET|--passphrase)\s*[= ]\s*['"]?[^\s'"]{4,}['"]?"#).unwrap(),
        },
        SecretRule {
            name: "Sensitive Env Assignment",
            category: "Environment Variable",
            severity: "high",
            regex: Regex::new(r#"(?i)(?:export\s+|\$env:)?[A-Z0-9_]*(?:PASSWORD|PASSWD|SECRET|TOKEN|API_KEY|PRIVATE_KEY|ACCESS_KEY)\s*=\s*['"]?[^\s'"]{4,}['"]?"#).unwrap(),
        },
        SecretRule {
            name: "CLI Secret Flag",
            category: "CLI Argument",
            severity: "medium",
            regex: Regex::new(r#"(?i)(?:--password|--token|--secret|--api-key)\s+['"]?[^\s'"]{4,}['"]?"#).unwrap(),
        },
    ]
}

fn mask_line(line: &str, rules: &[SecretRule]) -> String {
    let mut masked = line.trim().to_string();
    for rule in rules {
        masked = rule
            .regex
            .replace_all(&masked, |caps: &regex::Captures| {
                let m = &caps[0];
                if let Some(eq_idx) = m.find('=') {
                    let prefix = &m[..=eq_idx];
                    format!("{prefix}[REDACTED]")
                } else if m.len() > 8 {
                    format!("{}***", &m[..4])
                } else {
                    "[REDACTED]".to_string()
                }
            })
            .to_string();
    }
    if masked.len() > 140 {
        format!("{}...", &masked[..137])
    } else {
        masked
    }
}

fn discover_wsl_distros() -> Vec<String> {
    let mut cmd = Command::new("wsl.exe");
    cmd.args(["-l", "-q"]);
    #[cfg(windows)]
    cmd.creation_flags(0x08000000);

    let Ok(out) = cmd.output() else {
        return Vec::new();
    };
    if !out.status.success() {
        return Vec::new();
    }

    // wsl.exe -l -q often outputs UTF-16LE on Windows
    let text = if out.stdout.len() >= 2 && out.stdout[1] == 0 {
        let u16s: Vec<u16> = out
            .stdout
            .chunks_exact(2)
            .map(|c| u16::from_le_bytes([c[0], c[1]]))
            .collect();
        String::from_utf16_lossy(&u16s)
    } else {
        String::from_utf8_lossy(&out.stdout).to_string()
    };

    text.lines()
        .map(|l| l.trim().trim_matches('\0').to_string())
        .filter(|l| !l.is_empty())
        .collect()
}

fn collect_history_targets() -> Vec<(String, PathBuf)> {
    let mut targets: Vec<(String, PathBuf)> = Vec::new();
    let mut seen: HashSet<String> = HashSet::new();

    let mut push_unique = |source: String, path: PathBuf| {
        let key = path.to_string_lossy().to_lowercase();
        if seen.insert(key) {
            targets.push((source, path));
        }
    };

    if let Ok(appdata) = std::env::var("APPDATA") {
        push_unique(
            "PowerShell (PSReadLine)".to_string(),
            PathBuf::from(&appdata)
                .join("Microsoft")
                .join("Windows")
                .join("PowerShell")
                .join("PSReadLine")
                .join("ConsoleHost_history.txt"),
        );
    }

    if let Ok(profile) = std::env::var("USERPROFILE") {
        let home = PathBuf::from(&profile);
        push_unique("Bash (.bash_history)".to_string(), home.join(".bash_history"));
        push_unique("Zsh (.zsh_history)".to_string(), home.join(".zsh_history"));
    }

    for distro in discover_wsl_distros() {
        let base_roots = [
            PathBuf::from(format!(r"\\wsl.localhost\{distro}")),
            PathBuf::from(format!(r"\\wsl$\{distro}")),
        ];
        for root in base_roots {
            if !root.exists() {
                continue;
            }
            let home_dir = root.join("home");
            if let Ok(entries) = fs::read_dir(&home_dir) {
                for entry in entries.flatten() {
                    let user_dir = entry.path();
                    if user_dir.is_dir() {
                        let bash = user_dir.join(".bash_history");
                        if bash.exists() {
                            push_unique(format!("WSL ({distro}) Bash"), bash);
                        }
                        let zsh = user_dir.join(".zsh_history");
                        if zsh.exists() {
                            push_unique(format!("WSL ({distro}) Zsh"), zsh);
                        }
                    }
                }
            }
            let root_bash = root.join("root").join(".bash_history");
            if root_bash.exists() {
                push_unique(format!("WSL ({distro}) root Bash"), root_bash);
            }
            break;
        }
    }

    targets
}

#[tauri::command]
pub fn scan_shell_histories() -> Result<ShellHistoryScanResult, YeCryptError> {
    let rules = build_rules();
    let targets = collect_history_targets();
    let mut scanned_files = Vec::new();
    let mut findings = Vec::new();

    for (source, path) in targets {
        let path_str = path.to_string_lossy().to_string();
        if !path.exists() {
            scanned_files.push(ShellHistoryFileInfo {
                source,
                path: path_str,
                exists: false,
                total_lines: 0,
                findings_count: 0,
            });
            continue;
        }

        let bytes = match fs::read(&path) {
            Ok(b) => b,
            Err(_) => {
                scanned_files.push(ShellHistoryFileInfo {
                    source,
                    path: path_str,
                    exists: false,
                    total_lines: 0,
                    findings_count: 0,
                });
                continue;
            }
        };
        let content = String::from_utf8_lossy(&bytes);
        let lines: Vec<&str> = content.lines().collect();
        let total_lines = lines.len();
        let mut file_findings = 0usize;

        for (idx, line) in lines.iter().enumerate() {
            let trimmed = line.trim();
            if trimmed.is_empty() || trimmed.starts_with("# [REDACTED") {
                continue;
            }
            for rule in &rules {
                if rule.regex.is_match(trimmed) {
                    file_findings += 1;
                    findings.push(ShellHistoryFinding {
                        id: format!("{}:{}", path_str, idx + 1),
                        source: source.clone(),
                        file_path: path_str.clone(),
                        line_number: idx + 1,
                        severity: rule.severity.to_string(),
                        category: rule.category.to_string(),
                        preview: mask_line(trimmed, &rules),
                        matched_pattern: rule.name.to_string(),
                    });
                    break;
                }
            }
        }

        scanned_files.push(ShellHistoryFileInfo {
            source,
            path: path_str,
            exists: true,
            total_lines,
            findings_count: file_findings,
        });
    }

    Ok(ShellHistoryScanResult {
        scanned_files,
        findings,
    })
}

#[tauri::command]
pub fn redact_shell_history_lines(
    file_path: String,
    line_numbers: Vec<usize>,
    mode: String,
) -> Result<ShellHistoryRedactResult, YeCryptError> {
    let path = Path::new(&file_path);
    if !path.exists() {
        return Err(YeCryptError::InvalidPath(format!(
            "Shell history file not found: {file_path}"
        )));
    }

    let bytes = fs::read(path)?;
    let content = String::from_utf8_lossy(&bytes);
    let target_set: HashSet<usize> = line_numbers.into_iter().collect();
    let rules = build_rules();
    let remove_mode = mode == "remove";

    let mut new_lines: Vec<String> = Vec::new();
    let mut modified_lines = 0usize;

    for (idx, line) in content.lines().enumerate() {
        let line_no = idx + 1;
        if target_set.contains(&line_no) {
            modified_lines += 1;
            if remove_mode {
                continue;
            }
            let mut redacted = line.to_string();
            for rule in &rules {
                redacted = rule
                    .regex
                    .replace_all(&redacted, |caps: &regex::Captures| {
                        let m = &caps[0];
                        if let Some(eq_idx) = m.find('=') {
                            format!("{}=[REDACTED]", &m[..eq_idx])
                        } else {
                            "[REDACTED]".to_string()
                        }
                    })
                    .to_string();
            }
            if redacted == line {
                redacted = "# [REDACTED by YeCrypt]".to_string();
            }
            new_lines.push(redacted);
        } else {
            new_lines.push(line.to_string());
        }
    }

    let mut out = new_lines.join("\n");
    if content.ends_with('\n') && !out.is_empty() {
        out.push('\n');
    }
    fs::write(path, out.as_bytes())?;

    Ok(ShellHistoryRedactResult {
        file_path,
        modified_lines,
        mode: if remove_mode {
            "remove".to_string()
        } else {
            "redact".to_string()
        },
    })
}
