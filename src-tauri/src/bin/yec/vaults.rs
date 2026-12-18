//! Scriptable / CI-friendly CLI commands: `hash`, `notes`, `passwords`, `env`, `totp`.
//!
//! Secrets can be supplied with flags, but flags are visible in the process list, so every
//! secret also has an environment-variable fallback (and `--stdin` for payloads):
//!   YEC_KEY         PQC key id | label | fingerprint prefix (optional if the vault has one key)
//!   YEC_KEY_PASS    PQC private key unlock passphrase
//!   YEC_ENTRY_PASS  per-entry passphrase for notes / passwords / env entries

use std::collections::{HashMap, HashSet};
use std::io::Read;
use std::path::PathBuf;
use std::process::Command;

use yecrypt_lib::authenticator::AuthenticatorVault;
use yecrypt_lib::crypto::hasher::{compute_file_hashes, verify_checksum_manifest};
use yecrypt_lib::crypto::pqc::StoredKeyRecord;
use yecrypt_lib::env_vault::EnvVault;
use yecrypt_lib::error::{Result, YeCryptError};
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
            // yec env run <id | project[/environment]> [--only A,B] [--clean-env] [--dry-run] -- <command> [args...]
            let a = parse(rest, &values_with(&["--environment", "--only"]), &["--clean-env", "--dry-run"])?;
            let ctx = Ctx::new(&a, vault_dir);
            let query = a.pos(0, "<id|project>")?;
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
                    pick_env_entry(all, query, a.opt("--environment"))?
                }
            };
            let only: Option<Vec<String>> = a
                .opt("--only")
                .map(|v| v.split(',').map(|k| k.trim().to_string()).filter(|k| !k.is_empty()).collect());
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
                YeCryptError::InvalidPath("Usage: yec env run <id|project> -- <command> [args...]".into())
            })?;
            let mut command = Command::new(program);
            command.args(program_args);
            if a.flag("--clean-env") {
                command.env_clear();
                // Keep the bare minimum a process needs to locate programs and temp space.
                for keep in ["PATH", "PATHEXT", "SystemRoot", "SYSTEMROOT", "TEMP", "TMP", "HOME", "USERPROFILE"] {
                    if let Some(v) = std::env::var_os(keep) {
                        command.env(keep, v);
                    }
                }
            }
            for (k, v) in vars {
                command.env(k, v);
            }
            // The child must not inherit the vault credentials it does not need.
            for secret in ["YEC_KEY_PASS", "YEC_ENTRY_PASS", "YEC_VAULT_PASSPHRASE"] {
                command.env_remove(secret);
            }
            let status = command.status()?;
            std::process::exit(status.code().unwrap_or(1));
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
}
