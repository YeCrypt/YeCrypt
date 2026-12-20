//! Scriptable / CI-friendly CLI commands: `hash`, `notes`, `passwords`, `env`, `totp`.
//!
//! Secrets can be supplied with flags, but flags are visible in the process list, so every
//! secret also has an environment-variable fallback (and `--stdin` for payloads):
//!   YEC_KEY         PQC key id | label | fingerprint prefix (optional if the vault has one key)
//!   YEC_KEY_PASS    PQC private key unlock passphrase
//!   YEC_ENTRY_PASS  per-entry passphrase for notes / passwords / env entries

use std::collections::{HashMap, HashSet};
use std::io::{BufRead, BufReader, Read, Write};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

use yecrypt_lib::authenticator::AuthenticatorVault;
use yecrypt_lib::crypto::hasher::{compute_file_hashes, verify_checksum_manifest};
use yecrypt_lib::crypto::pqc::StoredKeyRecord;
use yecrypt_lib::env_vault::EnvVault;
use yecrypt_lib::error::{Result, YeCryptError};
use yecrypt_lib::kube_vault::{DecryptedKubeEntry, KubeVault};
use yecrypt_lib::notes::NotesVault;
use yecrypt_lib::passwords::PasswordVault;
use yecrypt_lib::vault::KeyVault;

use super::find_pqc_key;

// ───────────────────────────── argument parsing ─────────────────────────────

#[derive(Default)]
struct Args {
    pos: Vec<String>,
    opts: HashMap<String, String>,
    flags: HashSet<String>,
    /// Everything after a bare `--`.
    rest: Vec<String>,
}

impl Args {
    fn opt(&self, name: &str) -> Option<&str> {
        self.opts.get(name).map(String::as_str)
    }
    fn flag(&self, name: &str) -> bool {
        self.flags.contains(name)
    }
    fn pos(&self, idx: usize, what: &str) -> Result<&str> {
        self.pos
            .get(idx)
            .map(String::as_str)
            .ok_or_else(|| YeCryptError::InvalidPath(format!("Missing {what}")))
    }
}

fn alias(arg: &str) -> &str {
    match arg {
        "-k" => "--key",
        "-p" => "--entry-pass",
        "-o" => "--output",
        other => other,
    }
}

fn parse(args: &[String], values: &[&str], flags: &[&str]) -> Result<Args> {
    let mut out = Args::default();
    let mut i = 0;
    while i < args.len() {
        let raw = args[i].as_str();
        if raw == "--" {
            out.rest = args[i + 1..].to_vec();
            break;
        }
        let name = alias(raw);
        if values.contains(&name) {
            i += 1;
            let v = args
                .get(i)
                .ok_or_else(|| YeCryptError::InvalidPath(format!("Missing value for {raw}")))?;
            out.opts.insert(name.to_string(), v.clone());
        } else if flags.contains(&name) {
            out.flags.insert(name.to_string());
        } else if raw.starts_with('-') && raw.len() > 1 {
            return Err(YeCryptError::InvalidPath(format!("Unknown argument: {raw}")));
        } else {
            out.pos.push(raw.to_string());
        }
        i += 1;
    }
    Ok(out)
}

fn read_stdin() -> Result<String> {
    let mut buf = String::new();
    std::io::stdin().read_to_string(&mut buf)?;
    Ok(buf)
}

fn env_nonempty(name: &str) -> Option<String> {
    std::env::var(name).ok().filter(|v| !v.is_empty())
}

fn json<T: serde::Serialize>(value: &T) -> Result<String> {
    serde_json::to_string_pretty(value).map_err(|e| YeCryptError::Serialization(e.to_string()))
}

// ───────────────────────────── shared context ─────────────────────────────

struct Ctx {
    vault_dir: PathBuf,
    key_query: Option<String>,
    key_pass: Option<String>,
    entry_pass: Option<String>,
}

impl Ctx {
    fn new(a: &Args, vault_dir: &PathBuf) -> Self {
        Ctx {
            vault_dir: vault_dir.clone(),
            key_query: a.opt("--key").map(str::to_string).or_else(|| env_nonempty("YEC_KEY")),
            key_pass: a
                .opt("--key-pass")
                .map(str::to_string)
                .or_else(|| env_nonempty("YEC_KEY_PASS")),
            entry_pass: a
                .opt("--entry-pass")
                .map(str::to_string)
                .or_else(|| env_nonempty("YEC_ENTRY_PASS")),
        }
    }

    fn key_record(&self) -> Result<StoredKeyRecord> {
        let kv = KeyVault::load(self.vault_dir.clone())?;
        if let Some(q) = &self.key_query {
            return find_pqc_key(&kv, q);
        }
        let keys = kv.list()?;
        match keys.as_slice() {
            [only] => kv.get(&only.id),
            [] => Err(YeCryptError::InvalidKey("The vault has no PQC keys".into())),
            _ => Err(YeCryptError::InvalidKey(
                "Several PQC keys exist: pass --key <id|label> or set YEC_KEY".into(),
            )),
        }
    }

    fn entry_pass(&self) -> Result<&str> {
        self.entry_pass.as_deref().ok_or_else(|| {
            YeCryptError::InvalidKey("Missing --entry-pass (or YEC_ENTRY_PASS)".into())
        })
    }

    fn key_pass(&self) -> Option<&str> {
        self.key_pass.as_deref()
    }
}

/// Resolve an exact id or a unique id prefix.
fn resolve_id(ids: &[String], query: &str) -> Result<String> {
    let q = query.trim().to_ascii_lowercase();
    if let Some(id) = ids.iter().find(|id| id.to_ascii_lowercase() == q) {
        return Ok(id.clone());
    }
    let hits: Vec<&String> = ids
        .iter()
        .filter(|id| id.to_ascii_lowercase().starts_with(&q))
        .collect();
    match hits.as_slice() {
        [one] => Ok((*one).clone()),
        [] => Err(YeCryptError::InvalidPath(format!("No entry matches '{query}'"))),
        _ => Err(YeCryptError::InvalidPath(format!(
            "'{query}' is ambiguous ({} entries match); use a longer id",
            hits.len()
        ))),
    }
}

const COMMON_VALUES: &[&str] = &["--key", "--key-pass", "--entry-pass"];

fn values_with<'a>(extra: &[&'a str]) -> Vec<&'a str> {
    let mut v: Vec<&'a str> = COMMON_VALUES.to_vec();
    v.extend_from_slice(extra);
    v
}

// ───────────────────────────── dispatch ─────────────────────────────

pub fn run(cmd: &str, args: &[String], vault_dir: &PathBuf) -> Result<()> {
    match cmd {
        "hash" => cmd_hash(args),
        "notes" => cmd_notes(args, vault_dir),
        "passwords" => cmd_passwords(args, vault_dir),
        "env" => cmd_env(args, vault_dir),
        "totp" => cmd_totp(args, vault_dir),
        "git-credential" => cmd_git_credential(args, vault_dir),
        "shell" => cmd_shell(args, vault_dir),
        "kube" => cmd_kube(args, vault_dir),
        other => Err(YeCryptError::InvalidPath(format!("Unknown command '{other}'"))),
    }
}

fn sub_and_rest<'a>(args: &'a [String], group: &str) -> Result<(&'a str, &'a [String])> {
    match args.split_first() {
        Some((sub, rest)) => Ok((sub.as_str(), rest)),
        None => Err(YeCryptError::InvalidPath(format!(
            "Missing '{group}' subcommand. Run 'yec --help' for usage."
        ))),
    }
}

// ───────────────────────────── hash ─────────────────────────────

fn normalize_algo(name: &str) -> String {
    name.chars()
        .filter(|c| c.is_ascii_alphanumeric())
        .collect::<String>()
        .to_ascii_lowercase()
}

fn cmd_hash(args: &[String]) -> Result<()> {
    let a = parse(args, &["--algo", "--check"], &["--json"])?;
    let as_json = a.flag("--json");

    if let Some(manifest) = a.opt("--check") {
        let report = verify_checksum_manifest(manifest, |_| {})?;
        if as_json {
            println!("{}", json(&report)?);
        } else {
            for r in &report.results {
                let label = match r.status.as_str() {
                    "match" => "OK",
                    "missing" => "MISSING",
                    _ => "FAILED",
                };
                println!("{}: {label}", r.file_name);
            }
            println!(
                "{} checked: {} ok, {} failed, {} missing",
                report.total_entries, report.passed_count, report.failed_count, report.missing_count
            );
        }
        if report.failed_count + report.missing_count > 0 {
            return Err(YeCryptError::InvalidFormat(format!(
                "Checksum verification failed ({} mismatched, {} missing)",
                report.failed_count, report.missing_count
            )));
        }
        return Ok(());
    }

    if a.pos.is_empty() {
        return Err(YeCryptError::InvalidPath(
            "Usage: yec hash <file...> [--algo sha256,blake3|all] [--json]  |  yec hash --check <manifest>".into(),
        ));
    }

    let algo_arg = a.opt("--algo").unwrap_or("sha256");
    let all = algo_arg.eq_ignore_ascii_case("all");
    let wanted: Vec<String> = algo_arg.split(',').map(normalize_algo).collect();

    let mut json_out = Vec::new();
    for file in &a.pos {
        let mut report = compute_file_hashes(file, |_| {})?;
        if !all {
            report.hashes.retain(|h| wanted.contains(&normalize_algo(&h.algorithm)));
            if report.hashes.is_empty() {
                return Err(YeCryptError::InvalidPath(format!(
                    "No known algorithm matches '{algo_arg}'. Use e.g. sha256, sha3-256, blake3, or 'all'."
                )));
            }
        }
        if as_json {
            json_out.push(report);
        } else if report.hashes.len() == 1 {
            // sha256sum-compatible: "<digest>  <file>"
            println!("{}  {}", report.hashes[0].digest, file);
        } else {
            for h in &report.hashes {
                println!("{:<12} {}  {}", h.algorithm, h.digest, file);
            }
        }
    }
    if as_json {
        println!("{}", json(&json_out)?);
    }
    Ok(())
}

// ───────────────────────────── notes ─────────────────────────────

fn cmd_notes(args: &[String], vault_dir: &PathBuf) -> Result<()> {
    let (sub, rest) = sub_and_rest(args, "notes")?;
    let vault = NotesVault::load(vault_dir.clone())?;
    let ids = || -> Result<Vec<String>> {
        Ok(vault.list_metadata()?.into_iter().map(|m| m.id).collect())
    };

    match sub {
        "list" => {
            let a = parse(rest, &values_with(&[]), &["--json", "--titles"])?;
            let ctx = Ctx::new(&a, vault_dir);
            let meta = vault.list_metadata()?;
            if a.flag("--titles") {
                let key = ctx.key_record()?;
                let pass = ctx.entry_pass()?;
                let mut notes = Vec::new();
                for m in &meta {
                    if let Ok(n) = vault.decrypt_note(&m.id, &key, ctx.key_pass(), pass) {
                        notes.push(n);
                    }
                }
                if a.flag("--json") {
                    let slim: Vec<_> = notes
                        .iter()
                        .map(|n| serde_json::json!({"id": n.id, "title": n.title, "category": n.category, "updatedAt": n.updated_at}))
                        .collect();
                    println!("{}", json(&slim)?);
                } else {
                    for n in notes {
                        println!("{}  {}  [{}]  {}", n.id, n.updated_at, n.category, n.title);
                    }
                }
            } else if a.flag("--json") {
                println!("{}", json(&meta)?);
            } else {
                for m in meta {
                    println!("{}  {}", m.id, m.updated_at);
                }
            }
        }
        "get" => {
            let a = parse(rest, &values_with(&["--field"]), &["--json"])?;
            let ctx = Ctx::new(&a, vault_dir);
            let id = resolve_id(&ids()?, a.pos(0, "<id>")?)?;
            let n = vault.decrypt_note(&id, &ctx.key_record()?, ctx.key_pass(), ctx.entry_pass()?)?;
            match a.opt("--field") {
                Some("title") => println!("{}", n.title),
                Some("category") => println!("{}", n.category),
                Some("content") => print!("{}", n.content),
                Some(other) => {
                    return Err(YeCryptError::InvalidPath(format!(
                        "Unknown field '{other}' (title|category|content)"
                    )))
                }
                None if a.flag("--json") => println!("{}", json(&n)?),
                None => print!("{}", n.content),
            }
        }
        "add" => {
            let a = parse(
                rest,
                &values_with(&["--title", "--category", "--content", "--file"]),
                &["--stdin"],
            )?;
            let ctx = Ctx::new(&a, vault_dir);
            let title = a
                .opt("--title")
                .ok_or_else(|| YeCryptError::InvalidPath("Missing --title".into()))?;
            let content = if let Some(c) = a.opt("--content") {
                c.to_string()
            } else if let Some(f) = a.opt("--file") {
                std::fs::read_to_string(f)?
            } else if a.flag("--stdin") {
                read_stdin()?
            } else {
                return Err(YeCryptError::InvalidPath(
                    "Provide the note body with --content, --file or --stdin".into(),
                ));
            };
            let note = vault.save_note(
                &ctx.key_record()?,
                ctx.entry_pass()?,
                None,
                title,
                a.opt("--category").unwrap_or("General"),
                &content,
            )?;
            println!("{}", note.id);
        }
        "rm" => {
            let a = parse(rest, &[], &[])?;
            let id = resolve_id(&ids()?, a.pos(0, "<id>")?)?;
            vault.delete_note(&id)?;
            println!("Removed note {id}");
        }
        other => {
            return Err(YeCryptError::InvalidPath(format!(
                "Unknown notes subcommand '{other}' (list|get|add|rm)"
            )))
        }
    }
    Ok(())
}

// ───────────────────────────── passwords ─────────────────────────────

fn cmd_passwords(args: &[String], vault_dir: &PathBuf) -> Result<()> {
    let (sub, rest) = sub_and_rest(args, "passwords")?;
    let vault = PasswordVault::load(vault_dir.clone())?;
    let ids = || -> Result<Vec<String>> {
        Ok(vault.list_metadata()?.into_iter().map(|m| m.id).collect())
    };

    match sub {
        "list" => {
            let a = parse(rest, &values_with(&[]), &["--json", "--titles"])?;
            let ctx = Ctx::new(&a, vault_dir);
            let meta = vault.list_metadata()?;
            if a.flag("--titles") {
                let key = ctx.key_record()?;
                let pass = ctx.entry_pass()?;
                let mut rows = Vec::new();
                for m in &meta {
                    if let Ok(e) = vault.decrypt_entry(&m.id, &key, ctx.key_pass(), pass) {
                        rows.push(e);
                    }
                }
                if a.flag("--json") {
                    // Never include the password in a listing.
                    let slim: Vec<_> = rows
                        .iter()
                        .map(|e| serde_json::json!({"id": e.id, "service": e.service, "username": e.username, "url": e.url, "category": e.category, "updatedAt": e.updated_at}))
                        .collect();
                    println!("{}", json(&slim)?);
                } else {
                    for e in rows {
                        println!("{}  [{}]  {}  {}", e.id, e.category, e.service, e.username);
                    }
                }
            } else if a.flag("--json") {
                println!("{}", json(&meta)?);
            } else {
                for m in meta {
                    println!("{}  {}", m.id, m.updated_at);
                }
            }
        }
        "get" => {
            let a = parse(rest, &values_with(&["--field"]), &["--json"])?;
            let ctx = Ctx::new(&a, vault_dir);
            let id = resolve_id(&ids()?, a.pos(0, "<id>")?)?;
            let e = vault.decrypt_entry(&id, &ctx.key_record()?, ctx.key_pass(), ctx.entry_pass()?)?;
            match a.opt("--field").unwrap_or(if a.flag("--json") { "" } else { "password" }) {
                "" => println!("{}", json(&e)?),
                "password" => println!("{}", e.password),
                "username" => println!("{}", e.username),
                "service" => println!("{}", e.service),
                "url" => println!("{}", e.url),
                "category" => println!("{}", e.category),
                "notes" => println!("{}", e.notes),
                other => {
                    return Err(YeCryptError::InvalidPath(format!(
                        "Unknown field '{other}' (password|username|service|url|category|notes)"
                    )))
                }
            }
        }
        "add" => {
            let a = parse(
                rest,
                &values_with(&["--service", "--username", "--password", "--url", "--category", "--notes"]),
                &["--stdin"],
            )?;
            let ctx = Ctx::new(&a, vault_dir);
            let service = a
                .opt("--service")
                .ok_or_else(|| YeCryptError::InvalidPath("Missing --service".into()))?;
            let password = if let Some(p) = a.opt("--password") {
                p.to_string()
            } else if a.flag("--stdin") {
                read_stdin()?.trim_end_matches(['\r', '\n']).to_string()
            } else {
                return Err(YeCryptError::InvalidPath(
                    "Provide the secret with --stdin (preferred) or --password".into(),
                ));
            };
            let meta = vault.save_entry(
                &ctx.key_record()?,
                ctx.entry_pass()?,
                None,
                service,
                a.opt("--username").unwrap_or(""),
                &password,
                a.opt("--url").unwrap_or(""),
                a.opt("--category").unwrap_or("General"),
                a.opt("--notes").unwrap_or(""),
            )?;
            println!("{}", meta.id);
        }
        "rm" => {
            let a = parse(rest, &[], &[])?;
            let id = resolve_id(&ids()?, a.pos(0, "<id>")?)?;
            vault.delete_entry(&id)?;
            println!("Removed password entry {id}");
        }
        other => {
            return Err(YeCryptError::InvalidPath(format!(
                "Unknown passwords subcommand '{other}' (list|get|add|rm)"
            )))
        }
    }
    Ok(())
}

// ───────────────────────────── env ─────────────────────────────

/// Minimal dotenv parser: `KEY=VALUE`, optional `export`, quotes, `#` comments.
fn parse_dotenv(content: &str) -> Vec<(String, String)> {
    let mut out = Vec::new();
    for line in content.lines() {
        let line = line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let line = line.strip_prefix("export ").unwrap_or(line).trim_start();
        let Some((key, value)) = line.split_once('=') else {
            continue;
        };
        let key = key.trim();
        if key.is_empty() || key.contains(char::is_whitespace) {
            continue;
        }
        let value = value.trim();
        let value = match value.chars().next() {
            Some(q @ ('"' | '\'')) if value.len() >= 2 && value.ends_with(q) => {
                value[1..value.len() - 1].to_string()
            }
            _ => match value.find(" #") {
                Some(i) => value[..i].trim_end().to_string(),
                None => value.to_string(),
            },
        };
        out.push((key.to_string(), value));
    }
    out
}

/// Chooses an entry by `project` or `project/environment` (case-insensitive). When a project has
/// several environments and none was asked for, the match is ambiguous rather than guessed.
fn pick_env_entry(
    entries: Vec<yecrypt_lib::env_vault::DecryptedEnvEntry>,
    query: &str,
    environment: Option<&str>,
) -> Result<yecrypt_lib::env_vault::DecryptedEnvEntry> {
    let (project, env_from_query) = match query.split_once('/') {
        Some((p, e)) => (p, Some(e)),
        None => (query, None),
    };
    let wanted_env = env_from_query.or(environment).map(str::to_ascii_lowercase);
    let project = project.trim().to_ascii_lowercase();
    let mut hits: Vec<_> = entries
        .into_iter()
        .filter(|e| e.project_name.to_ascii_lowercase() == project)
        .filter(|e| wanted_env.as_ref().map_or(true, |w| e.environment.to_ascii_lowercase() == *w))
        .collect();
    match hits.len() {
        0 => Err(YeCryptError::InvalidPath(format!("No .env entry matches '{query}'"))),
        1 => Ok(hits.remove(0)),
        _ => {
            let envs: Vec<String> = hits.iter().map(|e| e.environment.clone()).collect();
            Err(YeCryptError::InvalidPath(format!(
                "'{query}' has several environments ({}); pass --environment or use project/environment",
                envs.join(", ")
            )))
        }
    }
}

#[derive(Default, Clone, Debug)]
struct EnvProfileConfig {
    project: Option<String>,
    environment: Option<String>,
    key: Option<String>,
    mask: Option<bool>,
    only: Option<Vec<String>>,
    kube: Option<String>,
    docker: Option<String>,
}

fn unquote_toml_val(raw: &str) -> String {
    let trimmed = raw.trim();
    if (trimmed.starts_with('"') && trimmed.ends_with('"') && trimmed.len() >= 2)
        || (trimmed.starts_with('\'') && trimmed.ends_with('\'') && trimmed.len() >= 2)
    {
        trimmed[1..trimmed.len() - 1].to_string()
    } else {
        trimmed.to_string()
    }
}

fn parse_toml_string_array(raw: &str) -> Vec<String> {
    let trimmed = raw.trim();
    let inner = trimmed
        .strip_prefix('[')
        .and_then(|s| s.strip_suffix(']'))
        .unwrap_or(trimmed);
    inner
        .split(',')
        .map(unquote_toml_val)
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .collect()
}

fn parse_yec_env_toml(content: &str, profile: Option<&str>) -> Result<EnvProfileConfig> {
    let mut base = EnvProfileConfig::default();
    let mut profiles: HashMap<String, EnvProfileConfig> = HashMap::new();
    let mut current_section: Option<String> = None;

    for raw_line in content.lines() {
        let line = raw_line.split('#').next().unwrap_or("").trim();
        if line.is_empty() {
            continue;
        }
        if line.starts_with('[') && line.ends_with(']') {
            let sec = line[1..line.len() - 1].trim();
            if let Some(p) = sec.strip_prefix("profiles.") {
                let p_name = unquote_toml_val(p);
                current_section = Some(p_name.clone());
                profiles.entry(p_name).or_default();
            } else if let Some(p) = sec.strip_prefix("profile.") {
                let p_name = unquote_toml_val(p);
                current_section = Some(p_name.clone());
                profiles.entry(p_name).or_default();
            } else if sec == "default" {
                current_section = None;
            } else {
                current_section = Some(sec.to_string());
                profiles.entry(sec.to_string()).or_default();
            }
            continue;
        }
        let Some((k, v)) = line.split_once('=') else {
            continue;
        };
        let key = k.trim();
        let val = v.trim();
        let target = match &current_section {
            Some(sec) => profiles.entry(sec.clone()).or_default(),
            None => &mut base,
        };
        match key {
            "project" | "group" => target.project = Some(unquote_toml_val(val)),
            "environment" | "env" => target.environment = Some(unquote_toml_val(val)),
            "key" => target.key = Some(unquote_toml_val(val)),
            "mask" => {
                if let Ok(b) = val.parse::<bool>() {
                    target.mask = Some(b);
                }
            }
            "only" => {
                let items = parse_toml_string_array(val);
                if !items.is_empty() {
                    target.only = Some(items);
                }
            }
            "kube" | "kubeconfig" => target.kube = Some(unquote_toml_val(val)),
            "docker" => target.docker = Some(unquote_toml_val(val)),
            _ => {}
        }
    }

    if let Some(p) = profile {
        let prof = profiles.remove(p).ok_or_else(|| {
            YeCryptError::InvalidPath(format!("Profile '{p}' not found in .yec-env.toml"))
        })?;
        Ok(EnvProfileConfig {
            project: prof.project.or(base.project),
            environment: prof.environment.or(base.environment),
            key: prof.key.or(base.key),
            mask: prof.mask.or(base.mask),
            only: prof.only.or(base.only),
            kube: prof.kube.or(base.kube),
            docker: prof.docker.or(base.docker),
        })
    } else {
        Ok(base)
    }
}

fn find_yec_env_toml(explicit: Option<&str>) -> Result<Option<PathBuf>> {
    if let Some(p) = explicit {
        let pb = PathBuf::from(p);
        if !pb.exists() {
            return Err(YeCryptError::InvalidPath(format!(
                "Config file not found: {}",
                pb.display()
            )));
        }
        return Ok(Some(pb));
    }
    let mut dir: Option<&Path> = None;
    let cwd = std::env::current_dir().ok();
    if let Some(ref c) = cwd {
        dir = Some(c.as_path());
    }
    while let Some(d) = dir {
        let candidate = d.join(".yec-env.toml");
        if candidate.is_file() {
            return Ok(Some(candidate));
        }
        dir = d.parent();
    }
    Ok(None)
}

fn mask_secrets_in_line(line: &str, secrets: &[String]) -> String {
    let mut out = line.to_string();
    for secret in secrets {
        if secret.len() >= 4 && out.contains(secret.as_str()) {
            out = out.replace(secret.as_str(), "***REDACTED***");
        }
    }
    out
}

#[cfg(target_os = "windows")]
fn spawn_dotenv_named_pipe(dotenv_bytes: Vec<u8>) -> Result<(String, std::thread::JoinHandle<()>)> {
    use std::ffi::OsStr;
    use std::os::windows::ffi::OsStrExt;

    #[link(name = "kernel32")]
    extern "system" {
        fn CreateNamedPipeW(
            lpName: *const u16,
            dwOpenMode: u32,
            dwPipeMode: u32,
            nMaxInstances: u32,
            nOutBufferSize: u32,
            nInBufferSize: u32,
            nDefaultTimeOut: u32,
            lpSecurityAttributes: *mut core::ffi::c_void,
        ) -> isize;
        fn ConnectNamedPipe(hNamedPipe: isize, lpOverlapped: *mut core::ffi::c_void) -> i32;
        fn WriteFile(
            hFile: isize,
            lpBuffer: *const u8,
            nNumberOfBytesToWrite: u32,
            lpNumberOfBytesWritten: *mut u32,
            lpOverlapped: *mut core::ffi::c_void,
        ) -> i32;
        fn FlushFileBuffers(hFile: isize) -> i32;
        fn DisconnectNamedPipe(hNamedPipe: isize) -> i32;
        fn CloseHandle(hObject: isize) -> i32;
        fn GetLastError() -> u32;
    }

    const PIPE_ACCESS_OUTBOUND: u32 = 0x00000002;
    const PIPE_TYPE_BYTE: u32 = 0x00000000;
    const PIPE_WAIT: u32 = 0x00000000;
    const INVALID_HANDLE_VALUE: isize = -1;
    const ERROR_PIPE_CONNECTED: u32 = 535;

    let pipe_name = format!(
        r"\\.\pipe\yec-env-{}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0)
    );
    let wide: Vec<u16> = OsStr::new(&pipe_name).encode_wide().chain(Some(0)).collect();
    let handle = unsafe {
        CreateNamedPipeW(
            wide.as_ptr(),
            PIPE_ACCESS_OUTBOUND,
            PIPE_TYPE_BYTE | PIPE_WAIT,
            1,
            dotenv_bytes.len().max(4096) as u32,
            0,
            0,
            std::ptr::null_mut(),
        )
    };
    if handle == INVALID_HANDLE_VALUE {
        return Err(YeCryptError::Io(std::io::Error::last_os_error()));
    }

    let handle_val = handle as usize;
    let jh = std::thread::spawn(move || {
        let h = handle_val as isize;
        let connected = unsafe { ConnectNamedPipe(h, std::ptr::null_mut()) };
        if connected != 0 || unsafe { GetLastError() } == ERROR_PIPE_CONNECTED {
            let mut written: u32 = 0;
            let mut offset = 0;
            while offset < dotenv_bytes.len() {
                let chunk = &dotenv_bytes[offset..];
                let ok = unsafe {
                    WriteFile(
                        h,
                        chunk.as_ptr(),
                        chunk.len() as u32,
                        &mut written,
                        std::ptr::null_mut(),
                    )
                };
                if ok == 0 || written == 0 {
                    break;
                }
                offset += written as usize;
            }
            unsafe {
                FlushFileBuffers(h);
                DisconnectNamedPipe(h);
            }
        }
        unsafe {
            CloseHandle(h);
        }
    });

    Ok((pipe_name, jh))
}

fn cmd_git_credential(args: &[String], vault_dir: &PathBuf) -> Result<()> {
    let (sub, rest) = sub_and_rest(args, "git-credential")?;
    match sub {
        "get" => {
            let a = parse(rest, COMMON_VALUES, &[])?;
            let stdin_data = read_stdin()?;
            let mut host = String::new();
            let mut username = String::new();
            for line in stdin_data.lines() {
                let line = line.trim();
                if line.is_empty() {
                    break;
                }
                if let Some((k, v)) = line.split_once('=') {
                    match k.trim() {
                        "host" => host = v.trim().to_ascii_lowercase(),
                        "username" => username = v.trim().to_ascii_lowercase(),
                        _ => {}
                    }
                }
            }
            if host.is_empty() {
                return Ok(());
            }
            let ctx = Ctx::new(&a, vault_dir);
            let Ok(key) = ctx.key_record() else {
                return Ok(());
            };
            let Ok(entry_pass) = ctx.entry_pass() else {
                return Ok(());
            };
            let vault = PasswordVault::load(vault_dir.clone())?;
            for m in vault.list_metadata()? {
                let Ok(entry) = vault.decrypt_entry(&m.id, &key, ctx.key_pass(), entry_pass) else {
                    continue;
                };
                let url_l = entry.url.to_ascii_lowercase();
                let svc_l = entry.service.to_ascii_lowercase();
                let host_match = url_l.contains(&host) || svc_l.contains(&host);
                let user_match = username.is_empty() || entry.username.to_ascii_lowercase() == username;
                if host_match && user_match && !entry.password.is_empty() {
                    println!("username={}", entry.username);
                    println!("password={}", entry.password);
                    break;
                }
            }
            Ok(())
        }
        "store" | "erase" => Ok(()),
        other => Err(YeCryptError::InvalidPath(format!(
            "Unknown git-credential action '{other}'. Expected: get, store, erase"
        ))),
    }
}

fn find_default_shell() -> String {
    if cfg!(target_os = "windows") {
        if Command::new("pwsh").arg("--version").output().map(|o| o.status.success()).unwrap_or(false) {
            "pwsh".to_string()
        } else {
            "powershell.exe".to_string()
        }
    } else {
        std::env::var("SHELL").unwrap_or_else(|_| "/bin/sh".to_string())
    }
}

fn resolve_kube_entry(
    vault_dir: &PathBuf,
    ctx: &Ctx,
    query: &str,
    wanted_kind: &str,
) -> Result<DecryptedKubeEntry> {
    let vault = KubeVault::load(vault_dir.clone())?;
    let key = ctx.key_record()?;
    let entry_pass = ctx.entry_pass()?;
    let metas = vault.list_metadata()?;
    let ids: Vec<String> = metas.iter().map(|m| m.id.clone()).collect();
    if let Ok(id) = resolve_id(&ids, query) {
        return vault.decrypt_entry(&id, &key, ctx.key_pass(), entry_pass);
    }
    let q = query.trim().to_ascii_lowercase();
    let mut hits = Vec::new();
    for m in metas {
        if let Ok(e) = vault.decrypt_entry(&m.id, &key, ctx.key_pass(), entry_pass) {
            if e.kind == wanted_kind && e.name.to_ascii_lowercase() == q {
                hits.push(e);
            }
        }
    }
    match hits.len() {
        0 => Err(YeCryptError::InvalidPath(format!(
            "No {wanted_kind} context matches '{query}'"
        ))),
        1 => Ok(hits.remove(0)),
        _ => Err(YeCryptError::InvalidPath(format!(
            "Several {wanted_kind} contexts match '{query}'; pass the entry ID"
        ))),
    }
}

fn cmd_kube(args: &[String], vault_dir: &PathBuf) -> Result<()> {
    let (sub, rest) = sub_and_rest(args, "kube")?;
    let vault = KubeVault::load(vault_dir.clone())?;
    match sub {
        "list" => {
            let a = parse(rest, COMMON_VALUES, &["--json"])?;
            let metas = vault.list_metadata()?;
            let ctx = Ctx::new(&a, vault_dir);
            if ctx.entry_pass().is_ok() {
                if let Ok(key) = ctx.key_record() {
                    let ep = ctx.entry_pass()?;
                    let mut rows = Vec::new();
                    for m in &metas {
                        if let Ok(e) = vault.decrypt_entry(&m.id, &key, ctx.key_pass(), ep) {
                            rows.push(e);
                        }
                    }
                    if a.flag("--json") {
                        println!("{}", json(&rows)?);
                    } else {
                        for r in rows {
                            println!("{}  [{}] {} ({})", r.id, r.kind, r.name, r.target);
                        }
                    }
                    return Ok(());
                }
            }
            if a.flag("--json") {
                println!("{}", json(&metas)?);
            } else {
                for m in metas {
                    println!("{}  {}", m.id, m.updated_at);
                }
            }
        }
        "add" => {
            let a = parse(
                rest,
                &values_with(&["--name", "--kind", "--target", "--file"]),
                &["--stdin", "--shred"],
            )?;
            let ctx = Ctx::new(&a, vault_dir);
            let name = a
                .opt("--name")
                .ok_or_else(|| YeCryptError::InvalidPath("Missing --name".into()))?;
            let kind = a.opt("--kind").unwrap_or("kubeconfig");
            let target = a.opt("--target").unwrap_or("");
            let (content, source) = if let Some(f) = a.opt("--file") {
                (std::fs::read_to_string(f)?, f.to_string())
            } else if a.flag("--stdin") {
                (read_stdin()?, String::new())
            } else {
                return Err(YeCryptError::InvalidPath(
                    "Provide context content via --file or --stdin".into(),
                ));
            };
            let meta = vault.save_entry(
                &ctx.key_record()?,
                ctx.entry_pass()?,
                None,
                name,
                kind,
                target,
                &source,
                &content,
                a.flag("--shred"),
            )?;
            println!("{}", meta.id);
        }
        "get" => {
            let a = parse(rest, COMMON_VALUES, &["--json"])?;
            let ctx = Ctx::new(&a, vault_dir);
            let ids: Vec<String> = vault.list_metadata()?.into_iter().map(|m| m.id).collect();
            let id = resolve_id(&ids, a.pos(0, "<id>")?)?;
            let e = vault.decrypt_entry(&id, &ctx.key_record()?, ctx.key_pass(), ctx.entry_pass()?)?;
            if a.flag("--json") {
                println!("{}", json(&e)?);
            } else {
                print!("{}", e.content);
            }
        }
        "rm" => {
            let a = parse(rest, &[], &[])?;
            let ids: Vec<String> = vault.list_metadata()?.into_iter().map(|m| m.id).collect();
            let id = resolve_id(&ids, a.pos(0, "<id>")?)?;
            vault.delete_entry(&id)?;
            println!("Removed {id}");
        }
        other => {
            return Err(YeCryptError::InvalidPath(format!(
                "Unknown kube subcommand '{other}'. Expected: list, add, get, rm"
            )));
        }
    }
    Ok(())
}

fn cmd_shell(args: &[String], vault_dir: &PathBuf) -> Result<()> {
    let a = parse(
        args,
        &values_with(&[
            "--environment",
            "--only",
            "--profile",
            "--config",
            "--shell",
            "--ssh-pipe",
            "--kube",
            "--docker",
        ]),
        &["--clean-env", "--no-ssh", "--env-pipe"],
    )?;

    let config_path = find_yec_env_toml(a.opt("--config"))?;
    let profile_name = a.opt("--profile");
    let profile_cfg = if let Some(ref cfg_path) = config_path {
        let raw = std::fs::read_to_string(cfg_path)?;
        parse_yec_env_toml(&raw, profile_name)?
    } else if let Some(p) = profile_name {
        return Err(YeCryptError::InvalidPath(format!(
            "--profile '{p}' requested but no .yec-env.toml was found"
        )));
    } else {
        EnvProfileConfig::default()
    };

    let mut vars: Vec<(String, String)> = Vec::new();
    let query_opt = a.pos.first().cloned().or_else(|| profile_cfg.project.clone());
    if let Some(ref query) = query_opt {
        let mut ctx = Ctx::new(&a, vault_dir);
        if ctx.key_query.is_none() {
            ctx.key_query = profile_cfg.key.clone();
        }
        let vault = EnvVault::load(vault_dir.clone())?;
        let ids: Vec<String> = vault.list_metadata()?.into_iter().map(|m| m.id).collect();
        let key = ctx.key_record()?;
        let entry_pass = ctx.entry_pass()?;
        let env_filter = a.opt("--environment").or(profile_cfg.environment.as_deref());
        let e = match resolve_id(&ids, query) {
            Ok(id) => vault.decrypt_entry(&id, &key, ctx.key_pass(), entry_pass)?,
            Err(_) => {
                let mut all = Vec::new();
                for m in vault.list_metadata()? {
                    if let Ok(entry) = vault.decrypt_entry(&m.id, &key, ctx.key_pass(), entry_pass) {
                        all.push(entry);
                    }
                }
                pick_env_entry(all, query, env_filter)?
            }
        };
        let only: Option<Vec<String>> = a
            .opt("--only")
            .map(|v| v.split(',').map(|k| k.trim().to_string()).filter(|k| !k.is_empty()).collect())
            .or(profile_cfg.only);
        vars = parse_dotenv(&e.content)
            .into_iter()
            .filter(|(k, _)| only.as_ref().map_or(true, |o| o.iter().any(|n| n == k)))
            .collect();
    }

    let temp_dir = std::env::temp_dir().join(format!(
        "yec-shell-{}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0)
    ));
    std::fs::create_dir_all(&temp_dir)?;

    let mut pipe_path: Option<String> = None;
    #[cfg(target_os = "windows")]
    let mut _pipe_thread: Option<std::thread::JoinHandle<()>> = None;
    if a.flag("--env-pipe") && !vars.is_empty() {
        let mut dotenv_buf = String::new();
        for (k, v) in &vars {
            let escaped = v.replace('\\', "\\\\").replace('"', "\\\"").replace('\n', "\\n");
            dotenv_buf.push_str(&format!("{k}=\"{escaped}\"\n"));
        }
        #[cfg(target_os = "windows")]
        {
            let (p, jh) = spawn_dotenv_named_pipe(dotenv_buf.into_bytes())?;
            pipe_path = Some(p);
            _pipe_thread = Some(jh);
        }
    }

    let mut kube_pipe_path: Option<String> = None;
    #[cfg(target_os = "windows")]
    let mut _kube_pipe_thread: Option<std::thread::JoinHandle<()>> = None;
    let kube_query = a.opt("--kube").map(str::to_string).or_else(|| profile_cfg.kube.clone());
    if let Some(ref kq) = kube_query {
        let mut kctx = Ctx::new(&a, vault_dir);
        if kctx.key_query.is_none() {
            kctx.key_query = profile_cfg.key.clone();
        }
        let kentry = resolve_kube_entry(vault_dir, &kctx, kq, "kubeconfig")?;
        #[cfg(target_os = "windows")]
        {
            let (p, jh) = spawn_dotenv_named_pipe(kentry.content.into_bytes())?;
            kube_pipe_path = Some(p);
            _kube_pipe_thread = Some(jh);
        }
        #[cfg(not(target_os = "windows"))]
        {
            let kf = temp_dir.join("kubeconfig");
            std::fs::write(&kf, kentry.content.as_bytes())?;
            kube_pipe_path = Some(kf.display().to_string());
        }
    }

    let mut docker_dir: Option<PathBuf> = None;
    let docker_query = a.opt("--docker").map(str::to_string).or_else(|| profile_cfg.docker.clone());
    if let Some(ref dq) = docker_query {
        let mut dctx = Ctx::new(&a, vault_dir);
        if dctx.key_query.is_none() {
            dctx.key_query = profile_cfg.key.clone();
        }
        let dentry = resolve_kube_entry(vault_dir, &dctx, dq, "docker")?;
        let ddir = temp_dir.join("docker");
        std::fs::create_dir_all(&ddir)?;
        std::fs::write(ddir.join("config.json"), dentry.content.as_bytes())?;
        docker_dir = Some(ddir);
    }

    let shell_bin = a.opt("--shell").map(str::to_string).unwrap_or_else(find_default_shell);
    let shell_lower = shell_bin.to_ascii_lowercase();
    let mut command = Command::new(&shell_bin);
    if shell_lower.contains("pwsh") || shell_lower.contains("powershell") {
        command.args([
            "-NoLogo",
            "-NoExit",
            "-Command",
            "Set-PSReadLineOption -HistorySaveStyle SaveNothing -ErrorAction SilentlyContinue; function prompt { '[yec-isolated] ' + (Get-Location) + '> ' }",
        ]);
    } else if shell_lower.contains("cmd") {
        command.args(["/K", "prompt [yec-isolated] $P$G"]);
    }

    if a.flag("--clean-env") {
        command.env_clear();
        for keep in ["PATH", "PATHEXT", "SystemRoot", "SYSTEMROOT", "TEMP", "TMP", "HOME", "USERPROFILE"] {
            if let Some(v) = std::env::var_os(keep) {
                command.env(keep, v);
            }
        }
    }
    for (k, v) in &vars {
        command.env(k, v);
    }
    if let Some(ref p) = pipe_path {
        command.env("YEC_ENV_FILE", p);
    }
    if let Some(ref kp) = kube_pipe_path {
        command.env("KUBECONFIG", kp);
    }
    if let Some(ref dd) = docker_dir {
        command.env("DOCKER_CONFIG", dd);
    }
    if !a.flag("--no-ssh") {
        let ssh_pipe = a
            .opt("--ssh-pipe")
            .unwrap_or(r"\\.\pipe\openssh-ssh-agent");
        command.env("SSH_AUTH_SOCK", ssh_pipe);
    }
    command.env("YEC_ISOLATED_SHELL", "1");
    command.env("HISTFILE", temp_dir.join("empty_hist"));
    command.env("HISTSIZE", "0");
    command.env("SAVEHIST", "0");
    for secret in ["YEC_KEY_PASS", "YEC_ENTRY_PASS", "YEC_VAULT_PASSPHRASE"] {
        command.env_remove(secret);
    }

    eprintln!(
        "Starting isolated YeCrypt shell ({}) — {} env var(s), SSH_AUTH_SOCK={}, history disabled.",
        shell_bin,
        vars.len(),
        if a.flag("--no-ssh") { "off" } else { a.opt("--ssh-pipe").unwrap_or(r"\\.\pipe\openssh-ssh-agent") }
    );
    let status = command.status()?;
    let _ = std::fs::remove_dir_all(&temp_dir);
    std::process::exit(status.code().unwrap_or(1));
}

fn cmd_env(args: &[String], vault_dir: &PathBuf) -> Result<()> {
    let (sub, rest) = sub_and_rest(args, "env")?;
    let vault = EnvVault::load(vault_dir.clone())?;
    let ids = || -> Result<Vec<String>> {
        Ok(vault.list_metadata()?.into_iter().map(|m| m.id).collect())
    };

    match sub {
        "list" => {
            let a = parse(rest, &values_with(&[]), &["--json", "--titles"])?;
            let ctx = Ctx::new(&a, vault_dir);
            let meta = vault.list_metadata()?;
            if a.flag("--titles") {
                let key = ctx.key_record()?;
                let pass = ctx.entry_pass()?;
                let mut rows = Vec::new();
                for m in &meta {
                    if let Ok(e) = vault.decrypt_entry(&m.id, &key, ctx.key_pass(), pass) {
                        rows.push(e);
                    }
                }
                if a.flag("--json") {
                    // Never include the .env contents in a listing.
                    let slim: Vec<_> = rows
                        .iter()
                        .map(|e| serde_json::json!({"id": e.id, "projectName": e.project_name, "environment": e.environment, "sourcePath": e.source_path, "updatedAt": e.updated_at}))
                        .collect();
                    println!("{}", json(&slim)?);
                } else {
                    for e in rows {
                        println!("{}  {} / {}", e.id, e.project_name, e.environment);
                    }
                }
            } else if a.flag("--json") {
                println!("{}", json(&meta)?);
            } else {
                for m in meta {
                    println!("{}  {}", m.id, m.updated_at);
                }
            }
        }
        "get" => {
            let a = parse(rest, &values_with(&["--output"]), &["--json"])?;
            let ctx = Ctx::new(&a, vault_dir);
            let id = resolve_id(&ids()?, a.pos(0, "<id>")?)?;
            let e = vault.decrypt_entry(&id, &ctx.key_record()?, ctx.key_pass(), ctx.entry_pass()?)?;
            if let Some(out) = a.opt("--output") {
                std::fs::write(out, &e.content)?;
                println!("Wrote {} ({} bytes)", out, e.content.len());
            } else if a.flag("--json") {
                println!("{}", json(&e)?);
            } else {
                print!("{}", e.content);
            }
        }
        "add" => {
            let a = parse(
                rest,
                &values_with(&["--project", "--environment", "--file"]),
                &["--stdin"],
            )?;
            let ctx = Ctx::new(&a, vault_dir);
            let project = a
                .opt("--project")
                .ok_or_else(|| YeCryptError::InvalidPath("Missing --project".into()))?;
            let (content, source) = if let Some(f) = a.opt("--file") {
                (std::fs::read_to_string(f)?, f.to_string())
            } else if a.flag("--stdin") {
                (read_stdin()?, String::new())
            } else {
                return Err(YeCryptError::InvalidPath(
                    "Provide the .env content with --file or --stdin".into(),
                ));
            };
            let meta = vault.save_entry(
                &ctx.key_record()?,
                ctx.entry_pass()?,
                None,
                project,
                a.opt("--environment").unwrap_or("development"),
                &source,
                &content,
            )?;
            println!("{}", meta.id);
        }
        "run" => {
            // yec env run [<id | project[/environment]>] [--profile <name>] [--config <path>] [--only A,B] [--mask|--no-mask] [--env-pipe] [--kube <id|name>] [--docker <id|name>] [--clean-env] [--dry-run] -- <command> [args...]
            let a = parse(
                rest,
                &values_with(&["--environment", "--only", "--profile", "--config", "--kube", "--docker"]),
                &["--clean-env", "--dry-run", "--mask", "--no-mask", "--env-pipe"],
            )?;
            let config_path = find_yec_env_toml(a.opt("--config"))?;
            let profile_name = a.opt("--profile");
            let profile_cfg = if let Some(ref cfg_path) = config_path {
                let raw = std::fs::read_to_string(cfg_path)?;
                parse_yec_env_toml(&raw, profile_name)?
            } else if let Some(p) = profile_name {
                return Err(YeCryptError::InvalidPath(format!(
                    "--profile '{p}' requested but no .yec-env.toml was found"
                )));
            } else {
                EnvProfileConfig::default()
            };

            let mut ctx = Ctx::new(&a, vault_dir);
            if ctx.key_query.is_none() {
                ctx.key_query = profile_cfg.key.clone();
            }
            let query_owned = a
                .pos
                .first()
                .cloned()
                .or_else(|| profile_cfg.project.clone())
                .ok_or_else(|| {
                    YeCryptError::InvalidPath(
                        "Missing <id|project> (and no project found in .yec-env.toml)".into(),
                    )
                })?;
            let query = query_owned.as_str();
            let env_filter = a.opt("--environment").or(profile_cfg.environment.as_deref());

            let key = ctx.key_record()?;
            let entry_pass = ctx.entry_pass()?;
            let e = match resolve_id(&ids()?, query) {
                Ok(id) => vault.decrypt_entry(&id, &key, ctx.key_pass(), entry_pass)?,
                Err(_) => {
                    let mut all = Vec::new();
                    for m in vault.list_metadata()? {
                        if let Ok(e) = vault.decrypt_entry(&m.id, &key, ctx.key_pass(), entry_pass) {
                            all.push(e);
                        }
                    }
                    pick_env_entry(all, query, env_filter)?
                }
            };
            let only: Option<Vec<String>> = a
                .opt("--only")
                .map(|v| v.split(',').map(|k| k.trim().to_string()).filter(|k| !k.is_empty()).collect())
                .or(profile_cfg.only);
            let vars: Vec<(String, String)> = parse_dotenv(&e.content)
                .into_iter()
                .filter(|(k, _)| only.as_ref().map_or(true, |o| o.iter().any(|n| n == k)))
                .collect();
            if let Some(o) = &only {
                for name in o {
                    if !vars.iter().any(|(k, _)| k == name) {
                        return Err(YeCryptError::InvalidPath(format!(
                            "'{name}' is not defined in {} / {}",
                            e.project_name, e.environment
                        )));
                    }
                }
            }
            if a.flag("--dry-run") {
                // Names only: never print the values.
                eprintln!("{} / {}: {} variable(s)", e.project_name, e.environment, vars.len());
                for (k, _) in &vars {
                    println!("{k}");
                }
                return Ok(());
            }
            let (program, program_args) = a.rest.split_first().ok_or_else(|| {
                YeCryptError::InvalidPath("Usage: yec env run [<id|project>] -- <command> [args...]".into())
            })?;

            let use_pipe = a.flag("--env-pipe");
            let mut pipe_path: Option<String> = None;
            #[cfg(target_os = "windows")]
            let mut _pipe_thread: Option<std::thread::JoinHandle<()>> = None;

            if use_pipe {
                let mut dotenv_buf = String::new();
                for (k, v) in &vars {
                    let escaped = v.replace('\\', "\\\\").replace('"', "\\\"").replace('\n', "\\n");
                    dotenv_buf.push_str(&format!("{k}=\"{escaped}\"\n"));
                }
                #[cfg(target_os = "windows")]
                {
                    let (p, jh) = spawn_dotenv_named_pipe(dotenv_buf.into_bytes())?;
                    pipe_path = Some(p);
                    _pipe_thread = Some(jh);
                }
                #[cfg(not(target_os = "windows"))]
                {
                    return Err(YeCryptError::InvalidPath(
                        "--env-pipe named pipe mode is only supported on Windows".into(),
                    ));
                }
            }

            let resolved_args: Vec<String> = program_args
                .iter()
                .map(|arg| {
                    if let Some(ref p) = pipe_path {
                        arg.replace("{env_file}", p)
                    } else {
                        arg.clone()
                    }
                })
                .collect();

            let mut command = Command::new(program);
            command.args(&resolved_args);
            if a.flag("--clean-env") {
                command.env_clear();
                // Keep the bare minimum a process needs to locate programs and temp space.
                for keep in ["PATH", "PATHEXT", "SystemRoot", "SYSTEMROOT", "TEMP", "TMP", "HOME", "USERPROFILE"] {
                    if let Some(v) = std::env::var_os(keep) {
                        command.env(keep, v);
                    }
                }
            }
            for (k, v) in &vars {
                command.env(k, v);
            }
            if let Some(ref p) = pipe_path {
                command.env("YEC_ENV_FILE", p);
            }
            #[cfg(target_os = "windows")]
            let mut _kube_pipe_thread: Option<std::thread::JoinHandle<()>> = None;
            let kube_query = a.opt("--kube").map(str::to_string).or_else(|| profile_cfg.kube.clone());
            if let Some(ref kq) = kube_query {
                let kentry = resolve_kube_entry(vault_dir, &ctx, kq, "kubeconfig")?;
                #[cfg(target_os = "windows")]
                {
                    let (p, jh) = spawn_dotenv_named_pipe(kentry.content.into_bytes())?;
                    command.env("KUBECONFIG", &p);
                    _kube_pipe_thread = Some(jh);
                }
            }
            let mut docker_temp_dir: Option<PathBuf> = None;
            let docker_query = a.opt("--docker").map(str::to_string).or_else(|| profile_cfg.docker.clone());
            if let Some(ref dq) = docker_query {
                let dentry = resolve_kube_entry(vault_dir, &ctx, dq, "docker")?;
                let ddir = std::env::temp_dir().join(format!(
                    "yec-docker-{}-{}",
                    std::process::id(),
                    std::time::SystemTime::now()
                        .duration_since(std::time::UNIX_EPOCH)
                        .map(|d| d.as_nanos())
                        .unwrap_or(0)
                ));
                std::fs::create_dir_all(&ddir)?;
                std::fs::write(ddir.join("config.json"), dentry.content.as_bytes())?;
                command.env("DOCKER_CONFIG", &ddir);
                docker_temp_dir = Some(ddir);
            }
            // The child must not inherit the vault credentials it does not need.
            for secret in ["YEC_KEY_PASS", "YEC_ENTRY_PASS", "YEC_VAULT_PASSPHRASE"] {
                command.env_remove(secret);
            }

            let should_mask = if a.flag("--no-mask") {
                false
            } else if a.flag("--mask") {
                true
            } else {
                profile_cfg.mask.unwrap_or(false)
            };

            let exit_code = if should_mask {
                let mut secrets: Vec<String> = vars
                    .iter()
                    .map(|(_, v)| v.clone())
                    .filter(|v| v.len() >= 4)
                    .collect();
                secrets.sort_by(|a, b| b.len().cmp(&a.len()));
                secrets.dedup();

                command.stdout(Stdio::piped()).stderr(Stdio::piped());
                let mut child = command.spawn()?;
                let stdout = child.stdout.take();
                let stderr = child.stderr.take();

                let secrets_out = secrets.clone();
                let t_out = stdout.map(|out| {
                    std::thread::spawn(move || {
                        let reader = BufReader::new(out);
                        let mut handle = std::io::stdout().lock();
                        for line in reader.lines().map_while(std::result::Result::ok) {
                            let masked = mask_secrets_in_line(&line, &secrets_out);
                            let _ = writeln!(handle, "{masked}");
                        }
                    })
                });
                let t_err = stderr.map(|err| {
                    std::thread::spawn(move || {
                        let reader = BufReader::new(err);
                        let mut handle = std::io::stderr().lock();
                        for line in reader.lines().map_while(std::result::Result::ok) {
                            let masked = mask_secrets_in_line(&line, &secrets);
                            let _ = writeln!(handle, "{masked}");
                        }
                    })
                });

                let status = child.wait()?;
                if let Some(t) = t_out {
                    let _ = t.join();
                }
                if let Some(t) = t_err {
                    let _ = t.join();
                }
                status.code().unwrap_or(1)
            } else {
                let status = command.status()?;
                status.code().unwrap_or(1)
            };
            if let Some(dd) = docker_temp_dir {
                let _ = std::fs::remove_dir_all(dd);
            }
            std::process::exit(exit_code);
        }
        "rm" => {
            let a = parse(rest, &[], &[])?;
            let id = resolve_id(&ids()?, a.pos(0, "<id>")?)?;
            vault.delete_entry(&id)?;
            println!("Removed env entry {id}");
        }
        other => {
            return Err(YeCryptError::InvalidPath(format!(
                "Unknown env subcommand '{other}' (list|get|add|run|rm)"
            )))
        }
    }
    Ok(())
}

// ───────────────────────────── totp ─────────────────────────────

fn cmd_totp(args: &[String], vault_dir: &PathBuf) -> Result<()> {
    let (sub, rest) = sub_and_rest(args, "totp")?;
    let vault = AuthenticatorVault::load_or_init(vault_dir.join("authenticator_vault.json"))?;
    let codes = vault.list_codes(None)?;

    match sub {
        "list" => {
            let a = parse(rest, &[], &["--json"])?;
            if a.flag("--json") {
                println!("{}", json(&codes)?);
            } else {
                for c in codes {
                    println!(
                        "{}  {:<8} {}  {}s  {} ({})",
                        c.id, c.code, c.issuer, c.remaining_seconds, c.account, c.category
                    );
                }
            }
        }
        "code" => {
            let a = parse(rest, &[], &["--json"])?;
            let q = a.pos(0, "<id|issuer|account>")?.to_ascii_lowercase();
            let exact: Vec<_> = codes
                .iter()
                .filter(|c| {
                    c.id.to_ascii_lowercase() == q
                        || c.issuer.to_ascii_lowercase() == q
                        || c.account.to_ascii_lowercase() == q
                })
                .collect();
            let hits = if exact.is_empty() {
                codes
                    .iter()
                    .filter(|c| {
                        c.id.to_ascii_lowercase().starts_with(&q)
                            || c.issuer.to_ascii_lowercase().contains(&q)
                            || c.account.to_ascii_lowercase().contains(&q)
                    })
                    .collect()
            } else {
                exact
            };
            match hits.as_slice() {
                [c] => {
                    if a.flag("--json") {
                        println!("{}", json(c)?);
                    } else {
                        println!("{}", c.code);
                    }
                }
                [] => {
                    return Err(YeCryptError::InvalidPath(format!("No TOTP account matches '{q}'")))
                }
                many => {
                    return Err(YeCryptError::InvalidPath(format!(
                        "'{q}' matches {} accounts; use the id from 'yec totp list'",
                        many.len()
                    )))
                }
            }
        }
        other => {
            return Err(YeCryptError::InvalidPath(format!(
                "Unknown totp subcommand '{other}' (list|code)"
            )))
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::{normalize_algo, parse, parse_dotenv, resolve_id};

    fn s(v: &[&str]) -> Vec<String> {
        v.iter().map(|x| x.to_string()).collect()
    }

    #[test]
    fn dotenv_parsing() {
        let parsed = parse_dotenv(
            "# comment\nA=1\nexport B=\"two words\"\nC='x' \nD=val # trailing\nbad line\nE=\n",
        );
        assert_eq!(
            parsed,
            vec![
                ("A".into(), "1".into()),
                ("B".into(), "two words".into()),
                ("C".into(), "x".into()),
                ("D".into(), "val".into()),
                ("E".into(), "".into()),
            ]
        );
    }

    #[test]
    fn id_resolution() {
        let ids = vec!["abc123".to_string(), "abd999".to_string()];
        assert_eq!(resolve_id(&ids, "abc").unwrap(), "abc123");
        assert!(resolve_id(&ids, "ab").is_err());
        assert!(resolve_id(&ids, "zzz").is_err());
    }

    #[test]
    fn arg_parsing_and_terminator() {
        let a = parse(
            &s(&["id1", "-k", "mykey", "--json", "--", "echo", "-n", "hi"]),
            &["--key"],
            &["--json"],
        )
        .unwrap();
        assert_eq!(a.pos, vec!["id1"]);
        assert_eq!(a.opt("--key"), Some("mykey"));
        assert!(a.flag("--json"));
        assert_eq!(a.rest, vec!["echo", "-n", "hi"]);
        assert!(parse(&s(&["--nope"]), &[], &[]).is_err());
    }

    #[test]
    fn algo_normalization() {
        assert_eq!(normalize_algo("SHA-256"), "sha256");
        assert_eq!(normalize_algo("blake2b-256"), "blake2b256");
    }
}

#[cfg(test)]
mod env_pick_tests {
    use super::pick_env_entry;
    use yecrypt_lib::env_vault::DecryptedEnvEntry;

    fn entry(project: &str, environment: &str) -> DecryptedEnvEntry {
        DecryptedEnvEntry {
            id: format!("{project}-{environment}"),
            key_id: String::new(),
            project_name: project.into(),
            environment: environment.into(),
            source_path: String::new(),
            content: String::new(),
            created_at: String::new(),
            updated_at: String::new(),
        }
    }

    #[test]
    fn picks_by_project_and_environment() {
        let all = || vec![entry("Shop", "dev"), entry("Shop", "prod"), entry("Blog", "dev")];
        assert_eq!(pick_env_entry(all(), "blog", None).unwrap().id, "Blog-dev");
        assert_eq!(pick_env_entry(all(), "shop/PROD", None).unwrap().id, "Shop-prod");
        assert_eq!(pick_env_entry(all(), "shop", Some("dev")).unwrap().id, "Shop-dev");
        // Several environments and none asked for: refuse instead of guessing.
        assert!(pick_env_entry(all(), "shop", None).is_err());
        assert!(pick_env_entry(all(), "nope", None).is_err());
    }

    #[test]
    fn parses_yec_env_toml_profiles() {
        let toml = r#"
project = "web-app"
mask = true

[profiles.prod]
environment = "production"
key = "prod-key"
only = ["DB_URL", "API_KEY"]
"#;
        let base = super::parse_yec_env_toml(toml, None).unwrap();
        assert_eq!(base.project.as_deref(), Some("web-app"));
        assert_eq!(base.mask, Some(true));

        let prod = super::parse_yec_env_toml(toml, Some("prod")).unwrap();
        assert_eq!(prod.project.as_deref(), Some("web-app"));
        assert_eq!(prod.environment.as_deref(), Some("production"));
        assert_eq!(prod.key.as_deref(), Some("prod-key"));
        assert_eq!(prod.mask, Some(true));
        assert_eq!(prod.only, Some(vec!["DB_URL".into(), "API_KEY".into()]));

        assert!(super::parse_yec_env_toml(toml, Some("missing")).is_err());
    }

    #[test]
    fn masks_secrets_in_output_lines() {
        let secrets = vec!["super_secret_token".to_string(), "abc".to_string()];
        let masked = super::mask_secrets_in_line("Connecting with token=super_secret_token and abc", &secrets);
        assert_eq!(masked, "Connecting with token=***REDACTED*** and abc");
    }
}
