use std::env;
use std::path::{Path, PathBuf};
use std::process;

use yecrypt_lib::audit::record_backup_timestamp;
use yecrypt_lib::authenticator::AuthenticatorVault;
use yecrypt_lib::backup::export_full_backup;
use yecrypt_lib::crypto::container::{decrypt_from_binary, encrypt_to_binary, inspect_binary};
use yecrypt_lib::crypto::hidden_disk::{
    create_hidden_disk, normalize_disk_path, unlock_hidden_disk,
};
use yecrypt_lib::crypto::shredder::shred_path;
use yecrypt_lib::crypto::signatures::{sign_file_hybrid, verify_file_hybrid, SigningVault};
use yecrypt_lib::crypto::types::{
    CipherSuite, CompressionAlgo, DecryptRequest, EncryptRequest, KdfPreset, KeyMode, ZstdLevel,
};
use yecrypt_lib::env_vault::EnvVault;
use yecrypt_lib::error::{Result, YeCryptError};
use yecrypt_lib::license::{generate_vendor_keypair, issue_signed_license, LicenseTier};
use yecrypt_lib::notes::NotesVault;
use yecrypt_lib::passwords::PasswordVault;
use yecrypt_lib::portable::resolve_active_vault_dir;
use yecrypt_lib::vault::KeyVault;

#[path = "yec/vaults.rs"]
mod vaults;
#[path = "yec/spec_runner.rs"]
mod spec_runner;

fn default_app_data_dir() -> PathBuf {
    #[cfg(target_os = "windows")]
    {
        if let Some(appdata) = env::var_os("APPDATA") {
            return PathBuf::from(appdata).join("com.yecrypt.app");
        }
    }
    if let Some(home) = env::var_os("HOME") {
        return PathBuf::from(home).join(".yecrypt");
    }
    PathBuf::from(".yecrypt")
}

fn resolve_vault_dir(override_dir: Option<&str>) -> PathBuf {
    if let Some(dir) = override_dir {
        return PathBuf::from(dir);
    }
    let app_data = default_app_data_dir();
    let (active_dir, _, _) = resolve_active_vault_dir(&app_data);
    active_dir
}

fn print_help() {
    println!(
        r#"yec v0.1.0 — YeCrypt Post-Quantum Headless CLI

USAGE:
  yec [--vault-dir <dir>] <COMMAND> [OPTIONS]

COMMANDS:
  encrypt <input>       Encrypt a file or folder into a .yec container
    -o, --output <path>       Output .yec path (default: <input>.yec)
    -p, --pass <passphrase>   Passphrase (Argon2id)
    -k, --key <id|label>      PQC Keypair ID, label, or fingerprint prefix
    --keyfile <path>          Optional 3FA physical keyfile
    --cipher <xchacha|aes>    AEAD cipher (default: xchacha)
    --zstd <fast|balanced|max|deflate|xz|bzip2|brotli|lz4|none>  Compression (default: balanced zstd)
    --compress <name>         Same as --zstd
    --blind                   Anonymize internal name and zero timestamps
    --shred                   Shred original source after encryption (3-pass)
    --expire-hours <hours>    Time-locked expiration deadline in hours

  decrypt <input.yec>   Decrypt and authenticate a .yec container
    -o, --output <dir>        Destination folder (default: current directory)
    -p, --pass <passphrase>   Container passphrase
    -k, --key <id|label>      PQC private key ID, label, or fingerprint prefix
    --key-pass <pass>         Private key unlock passphrase
    --keyfile <path>          Optional 3FA physical keyfile
    --allow-extreme-ratio     Skip the decompression-bomb check (trusted files only)

  run <file.yes>        Execute a declarative encryption/decryption recipe (.yes)
    --dry-run                 Validate spec, keys, paths & smart compression without writing
    -p, --pass <passphrase>   Passphrase (or set YEC_PASSPHRASE)
    --key-pass <pass>         Private/signing key passphrase (or set YEC_KEY_PASSPHRASE)
    --json                    Machine-readable output

  inspect <input.yec>   Inspect unencrypted YECR header & recipients
  inspect-archive <file>  Check a ZIP/TAR/gz/zst/xz/bz2/lz4/br file for decompression bombs
                          without extracting it (exit code 3 when it looks dangerous)
  vuln <folder>         Scan a project's lockfiles for known vulnerable dependencies (offline, OSV)
    --fail-on <level>         critical|high|moderate|low|any|never (default: high); exit code 2 when hit
    --runtime-only            Ignore dev-only dependencies
    --online                  Ask osv.dev instead of the local databases (SENDS package names and versions)
    --containers              Also scan Docker / Compose images found in the project
    --engine <builtin|trivy|grype>  Container image scanner engine (default: builtin)
    --json                    Machine-readable output
    --report <file.md|.json>  Also write a report file
    --db-dir <dir>            Database folder (default: app data folder)
  vuln db <status|update|remove> [ecosystem...]   Manage offline databases (update downloads from osv.dev)

  sign <file>           Sign a file with ML-DSA-87 + Ed25519
    -k, --key <id|label>      Signing key ID or label (required)
    -o, --output <sig>        Output .yecsig path (default: <file>.yecsig)
    --key-pass <pass>         Signing key unlock passphrase

  verify <file> <sig>   Verify a .yecsig detached signature
  backup <dest>         Export encrypted full .yec-backup archive
    -p, --pass <passphrase>   Backup passphrase (min. 8 chars, required)

  shred <path>          Irreversibly shred a file or folder
    --passes <1|3|7>          Overwrite passes (default: 3)

  keys                  List PQC & Signing keys in the active vault
  vault-clear <vault>   Permanently clear a vault (keys|passwords|envs|totp|notes)
    --yes                     Required confirmation flag

  disk <subcommand>     Manage VeraCrypt-style deniable hidden virtual disks
    create <container>        --size <MB> --outer-pass <p> [--hidden-pass <p>]
                              [--hidden-pct <15..70>] [--outer-label <name>]
                              [--hidden-label <name>] [--cipher <xchacha|aes>]
    ls <container>            -p <pass> [--dir </path>]
    add <container> <file>    -p <pass> [--protect-hidden <p>] [--dir </path>]
    add-folder <c> <dir>      -p <pass> [--protect-hidden <p>] [--dir </path>]
    extract <c> <src> <dest>  -p <pass>
    mkdir <c> <disk_dir>      -p <pass> [--protect-hidden <p>]
    mv <c> <from> <to>        -p <pass> [--protect-hidden <p>]
    rm <c> <disk_path>        -p <pass> [--protect-hidden <p>]

  git-credential <get|store|erase>  Git credential helper backed by Password Vault
  kube <list|add|get|rm>  Manage encrypted kubeconfig & Docker registry contexts
  shell [<id|project>]  Launch an isolated terminal with .yec-env.toml vars, SSH_AUTH_SOCK & no history
    --profile <name>          Profile from .yec-env.toml
    --config <path>           Explicit .yec-env.toml path
    --kube <id|name>          Inject KUBECONFIG from KubeVault via Named Pipe
    --docker <id|name>        Inject DOCKER_CONFIG for the session (cleaned on exit)
    --shell <exe>             Shell binary (pwsh, powershell, cmd)
    --ssh-pipe <pipe>         Override SSH_AUTH_SOCK pipe (default: \\.\pipe\openssh-ssh-agent)
    --no-ssh                  Do not set SSH_AUTH_SOCK
    --env-pipe                Expose YEC_ENV_FILE via Windows Named Pipe
    --clean-env               Strip inherited host env vars

  hash <file...>        Hash files (default sha256, sha256sum-compatible output)
    --algo <a,b|all>          sha256, sha3-256, blake3, md5, crc32, ... or 'all'
    --json                    Machine-readable output
    --check <manifest>        Verify a checksum manifest; exits 1 on mismatch/missing

  notes <list|get|add|rm>        Secure notes   (list [--titles] | get <id> | add --title ..)
  passwords <list|get|add|rm>    Password vault (get <id> [--field password|username|url])
  env <list|get|add|run|rm>      .env vault     (run <id|project[/env]> [--only A,B] [--clean-env] [--dry-run] -- <cmd>)
  totp <list|code>               2FA codes      (code <id|issuer|account> prints one code)
    Vault entries are unlocked with a PQC key and an entry passphrase:
      -k, --key <id|label>      PQC key (or YEC_KEY; optional when the vault has one key)
      --key-pass <pass>         Key unlock passphrase (or YEC_KEY_PASS)
      -p, --entry-pass <pass>   Entry passphrase (or YEC_ENTRY_PASS)
    add: --stdin / --file / --content provide the payload; --json formats output.
    Prefer the YEC_* environment variables in scripts: flags show up in process lists.

  license-keygen <out>  Generate a YeDawa Ed25519 vendor signing keypair
  license-issue         Issue a signed offline YeDawa license key (YEDW1...)
    --vendor-key <path>       Vendor signing key JSON (required)
    --tier <Personal|Pro|Business>  License tier (default: Pro)
    --holder <name>           License holder name (required)
    --email <email>           License holder email
    --seats <n>               Number of seats (default: 1)
    --days <n>                Validity in days, 0 = lifetime (default: 0)

  redact                Redact PII & secrets from stdin pipe or --file
    -f, --file <path>         Read from file instead of stdin
    --all-ips                 Also redact public IPv4s
    --no-deterministic        Use static [REDACTED_*] instead of [TAG_xxxxxx]
    --json                    Machine-readable JSON output

  entropy <file>        Compute Shannon entropy & detect hidden payloads
    --blocks <n>              Number of heatmap blocks (default: 64)
    --json                    Machine-readable JSON output

  completion <shell>    Generate shell completion script (powershell|bash|zsh)

  git-audit <repo>      Scan Git commit history for leaked secrets & generate filter-repo plan
    --max-commits <n>         Max commits to inspect (default: 200)
    --json                    Machine-readable JSON output

  diff <left> <right>   Compare two folders via BLAKE3 digests (detects bit-rot)
    --no-recursive            Top-level files only
    --json                    Machine-readable JSON output

  iocs <file>           Extract IPs, URLs, domains & hashes and check local threat feeds
    --json                    Machine-readable JSON output

  clean-archive <dir>   Sanitize project (.env, .git, keys, node_modules) & pack archive
    -o, --output <path>       Destination archive path (required)
    --format <zip|tar.zst|yec>  Archive format (default: zip)
    -p, --pass <passphrase>   Passphrase when --format yec

  encoding <input>      Convert & inspect UTF-8 / Hex / Base64 / Base64URL / Bech32
    --format <auto|utf8|hex|base64|base64url|bech32>  Input encoding (default: auto)
    --hrp <prefix>            Bech32 HRP prefix (default: yec)
    --json                    Machine-readable JSON output

  wipe-verify <file>    Inspect file bytes for residual plaintext / post-shred verification
    --json                    Machine-readable JSON output
"#
    );
}

fn find_pqc_key(vault: &KeyVault, query: &str) -> Result<yecrypt_lib::crypto::pqc::StoredKeyRecord> {
    let q = query.trim().to_ascii_lowercase();
    let summaries = vault.list()?;
    let matched = summaries
        .into_iter()
        .find(|k| {
            k.id.eq_ignore_ascii_case(&q)
                || k.label.to_ascii_lowercase() == q
                || k.fingerprint_hex.to_ascii_lowercase().starts_with(&q)
        })
        .ok_or_else(|| YeCryptError::InvalidKey(format!("PQC key not found: {query}")))?;
    vault.get(&matched.id)
}

fn find_signing_key(
    vault: &SigningVault,
    query: &str,
) -> Result<yecrypt_lib::crypto::signatures::StoredSigningKeyRecord> {
    let q = query.trim().to_ascii_lowercase();
    let summaries = vault.list()?;
    let matched = summaries
        .into_iter()
        .find(|k| {
            k.id.eq_ignore_ascii_case(&q)
                || k.label.to_ascii_lowercase() == q
                || k.fingerprint_hex.to_ascii_lowercase().starts_with(&q)
        })
        .ok_or_else(|| YeCryptError::InvalidKey(format!("Signing key not found: {query}")))?;
    vault.get(&matched.id)
}

/// `yec vuln <folder>` scans a project's dependencies; `yec vuln db <status|update|remove> [eco...]`
/// manages the offline databases. Exit code 2 means findings at or above `--fail-on` were found,
/// so a CI job can gate on it.
fn cmd_vuln(args: &[String]) -> Result<()> {
    use yecrypt_lib::vulnscan as vs;
    let mut db_dir: Option<PathBuf> = None;
    let mut rest: Vec<&String> = Vec::new();
    let mut fail_on = "high".to_string();
    let mut engine = "builtin".to_string();
    let (mut json, mut online, mut runtime_only, mut containers, mut md) =
        (false, false, false, false, None::<String>);
    let mut j = 0;
    while j < args.len() {
        match args[j].as_str() {
            "--db-dir" => db_dir = Some(PathBuf::from(take_opt_val(args, &mut j, "--db-dir")?)),
            "--fail-on" => fail_on = take_opt_val(args, &mut j, "--fail-on")?.to_ascii_lowercase(),
            "--engine" => engine = take_opt_val(args, &mut j, "--engine")?.to_ascii_lowercase(),
            "--report" => md = Some(take_opt_val(args, &mut j, "--report")?),
            "--json" => json = true,
            "--online" => online = true,
            "--runtime-only" => runtime_only = true,
            "--containers" | "--docker" => containers = true,
            _ => rest.push(&args[j]),
        }
        j += 1;
    }
    let dir = db_dir.unwrap_or_else(|| default_app_data_dir().join("osv"));

    if rest.first().map(|s| s.as_str()) == Some("db") {
        let action = rest.get(1).map(|s| s.as_str()).unwrap_or("status");
        let ids: Vec<&str> = rest.iter().skip(2).map(|s| s.as_str()).collect();
        let chosen: Vec<&vs::Ecosystem> = if ids.is_empty() || ids == ["all"] {
            vs::ECOSYSTEMS.iter().filter(|e| action != "update" || ids == ["all"] || vs::osv::meta(&dir, e.id).is_some()).collect()
        } else {
            ids.iter()
                .map(|id| vs::ecosystem(id).ok_or_else(|| YeCryptError::InvalidPath(format!("Unknown ecosystem: {id}"))))
                .collect::<Result<_>>()?
        };
        match action {
            "status" => {
                for e in vs::ECOSYSTEMS {
                    let s = vs::status_of(&dir, e);
                    if s.ready {
                        println!("{:<16} {:>9} advisories  updated {}", e.id, s.advisories, s.updated.unwrap_or_default());
                    } else {
                        println!("{:<16} not downloaded", e.id);
                    }
                }
            }
            "update" => {
                if chosen.is_empty() {
                    return Err(YeCryptError::InvalidPath(
                        "Nothing to update. Name the ecosystems (e.g. `yec vuln db update npm crates.io`) or use `all`.".into(),
                    ));
                }
                for e in chosen {
                    let meta = vs::update_db(&dir, e.id, |stage, pct, detail| {
                        if stage == "done" || stage == "error" {
                            eprintln!("{}: {detail}", e.id);
                        } else if pct % 25 == 0 && stage == "downloading" {
                            eprintln!("{}: {stage} {pct}% {detail}", e.id);
                        }
                    })?;
                    println!("{}: {} advisories", e.id, meta.advisories);
                }
            }
            "remove" => {
                for e in chosen {
                    vs::osv::remove(&dir, e.id)?;
                    println!("{}: removed", e.id);
                }
            }
            other => return Err(YeCryptError::InvalidPath(format!("Unknown action `{other}`: use status, update or remove"))),
        }
        return Ok(());
    }

    let root = rest.first().map(|s| s.as_str()).unwrap_or(".");
    let mut report = vs::scan_project_with(Path::new(root), &dir, online)?;
    if runtime_only {
        report.findings.retain(|f| f.dev != Some(true));
    }
    let image_scan = if containers {
        let (found_imgs, _notes) = vs::containers::find_images(Path::new(root))?;
        if found_imgs.is_empty() {
            None
        } else {
            Some(vs::containers::scan_images(&engine, &found_imgs, &dir)?)
        }
    } else {
        None
    };
    let threshold: u8 = match fail_on.as_str() {
        "critical" => 4,
        "high" => 3,
        "moderate" | "medium" => 2,
        "low" => 1,
        "any" => 0,
        "never" | "none" => u8::MAX,
        other => return Err(YeCryptError::InvalidPath(format!("--fail-on takes critical, high, moderate, low, any or never, not `{other}`"))),
    };
    #[derive(serde::Serialize)]
    #[serde(rename_all = "camelCase")]
    struct CombinedCliVuln<'a> {
        #[serde(flatten)]
        report: &'a vs::VulnReport,
        #[serde(skip_serializing_if = "Option::is_none")]
        image_scan: &'a Option<vs::containers::ImageScan>,
    }
    if let Some(path) = md {
        let body = if path.ends_with(".md") {
            vs::markdown_with_images(&report, image_scan.as_ref())
        } else {
            serde_json::to_string_pretty(&CombinedCliVuln {
                report: &report,
                image_scan: &image_scan,
            })
            .map_err(|e| YeCryptError::Serialization(e.to_string()))?
        };
        std::fs::write(&path, body)?;
    }
    if json {
        println!(
            "{}",
            serde_json::to_string_pretty(&CombinedCliVuln {
                report: &report,
                image_scan: &image_scan,
            })
            .map_err(|e| YeCryptError::Serialization(e.to_string()))?
        );
    } else {
        println!("Scanned {} files, {} packages", report.files.len(), report.packages_total);
        for e in report.ecosystems.iter().filter(|e| !e.db_ready) {
            println!("  ! no database for {} ({} packages not checked). Run: yec vuln db update {}", e.label, e.packages, e.id);
        }
        for f in &report.findings {
            let tag = if f.malware { "MALWARE".to_string() } else { f.severity.to_uppercase() };
            let scope = match f.dev { Some(true) => " dev", _ => "" };
            let fixed = if f.fixed_in.is_empty() { String::new() } else { format!("  fix: {}", f.fixed_in.join(", ")) };
            println!("  [{tag}] {}@{} ({}{scope}) {}{fixed}", f.package, f.version, f.ecosystem, f.cves.first().unwrap_or(&f.id));
        }
        for n in &report.notes {
            println!("  - {n}");
        }
        println!("{} vulnerable package(s), {} finding(s)", report.vulnerable_packages, report.findings.len());
        if let Some(ref img) = image_scan {
            println!("Container scan ({}): {} finding(s) across {} image(s)", img.engine, img.findings.len(), img.results.len());
            for r in &img.results {
                if r.ok {
                    println!("  [{}] {} finding(s) ({})", r.reference, r.findings, r.detail.as_deref().unwrap_or("scanned"));
                } else {
                    println!("  [{}] error: {}", r.reference, r.error.as_deref().unwrap_or("failed"));
                }
            }
        }
    }
    let hit = report
        .findings
        .iter()
        .chain(image_scan.iter().flat_map(|i| i.findings.iter()))
        .any(|f| f.malware || vs::severity_rank(&f.severity) >= threshold);
    if hit && threshold != u8::MAX {
        process::exit(2);
    }
    Ok(())
}

fn take_opt_val(args: &[String], idx: &mut usize, flag: &str) -> Result<String> {
    *idx += 1;
    args.get(*idx)
        .cloned()
        .ok_or_else(|| YeCryptError::InvalidPath(format!("Missing value for {flag}")))
}

pub fn run_cli(args: &[String]) -> Result<()> {
    if args.is_empty() || args.iter().any(|a| a == "-h" || a == "--help") {
        print_help();
        return Ok(());
    }
    if args.iter().any(|a| a == "-V" || a == "--version") {
        println!("yec 0.1.0");
        return Ok(());
    }

    let mut vault_override: Option<String> = None;
    let mut rest: Vec<String> = Vec::new();
    let mut i = 0;
    while i < args.len() {
        if args[i] == "--vault-dir" {
            vault_override = Some(take_opt_val(args, &mut i, "--vault-dir")?);
        } else {
            rest.push(args[i].clone());
        }
        i += 1;
    }

    if rest.is_empty() {
        print_help();
        return Ok(());
    }

    let cmd = rest[0].as_str();
    let sub_args = &rest[1..];
    let vault_dir = resolve_vault_dir(vault_override.as_deref());

    // A vault encrypted at rest needs its Master Lock passphrase; scripts pass it in the environment.
    if yecrypt_lib::at_rest::is_enabled(&vault_dir) {
        match env::var("YEC_VAULT_PASSPHRASE") {
            Ok(p) => yecrypt_lib::at_rest::unlock(&vault_dir, "passphrase", p.as_bytes())
                .map_err(|_| {
                    yecrypt_lib::error::YeCryptError::InvalidKey(
                        "YEC_VAULT_PASSPHRASE does not open this vault.".into(),
                    )
                })?,
            Err(_) if matches!(cmd, "keys" | "sign" | "backup" | "vault-clear" | "notes" | "passwords" | "env" | "totp" | "encrypt" | "decrypt" | "run") => {
                eprintln!("note: this vault is encrypted at rest; set YEC_VAULT_PASSPHRASE to the Master Lock passphrase to use vault data.");
            }
            Err(_) => {}
        }
    }

    match cmd {
        "keys" => {
            let pqc = KeyVault::load(vault_dir.clone())?;
            let sig = SigningVault::load(vault_dir.clone())?;
            println!("Active vault: {}", vault_dir.display());
            println!("\n[PQC Keys (ML-KEM-1024 + X25519)]");
            for k in pqc.list()? {
                println!(
                    "  {} | {} | FP: {}",
                    k.id,
                    k.label,
                    &k.fingerprint_hex[..k.fingerprint_hex.len().min(16)]
                );
            }
            println!("\n[Signing Keys (ML-DSA-87 + Ed25519)]");
            for s in sig.list()? {
                println!(
                    "  {} | {} | FP: {}",
                    s.id,
                    s.label,
                    &s.fingerprint_hex[..s.fingerprint_hex.len().min(16)]
                );
            }
        }
        "run" => spec_runner::run_spec_command(sub_args, &vault_dir)?,
        "encrypt" => {
            let mut input_path: Option<String> = None;
            let mut output_path: Option<String> = None;
            let mut pass: Option<String> = None;
            let mut key_query: Option<String> = None;
            let mut keyfile: Option<String> = None;
            let mut cipher = CipherSuite::XChaCha20Poly1305;
            let mut compression_algo = CompressionAlgo::Zstd;
            let mut zstd_level = ZstdLevel::Balanced;
            let mut blind = false;
            let mut shred = false;
            let mut expire_hours: u64 = 0;

            let mut j = 0;
            while j < sub_args.len() {
                match sub_args[j].as_str() {
                    "-o" | "--output" => output_path = Some(take_opt_val(sub_args, &mut j, "--output")?),
                    "-p" | "--pass" => pass = Some(take_opt_val(sub_args, &mut j, "--pass")?),
                    "-k" | "--key" => key_query = Some(take_opt_val(sub_args, &mut j, "--key")?),
                    "--keyfile" => keyfile = Some(take_opt_val(sub_args, &mut j, "--keyfile")?),
                    "--cipher" => {
                        let v = take_opt_val(sub_args, &mut j, "--cipher")?;
                        cipher = match v.to_ascii_lowercase().as_str() {
                            "aes" | "aes256" | "aes-gcm" => CipherSuite::Aes256Gcm,
                            _ => CipherSuite::XChaCha20Poly1305,
                        };
                    }
                    "--zstd" | "--compress" => {
                        let v = take_opt_val(sub_args, &mut j, "--zstd")?;
                        match v.to_ascii_lowercase().as_str() {
                            "fast" => {
                                compression_algo = CompressionAlgo::Zstd;
                                zstd_level = ZstdLevel::Fast;
                            }
                            "max" => {
                                compression_algo = CompressionAlgo::Zstd;
                                zstd_level = ZstdLevel::Max;
                            }
                            "deflate" => compression_algo = CompressionAlgo::Deflate,
                            "none" | "off" => compression_algo = CompressionAlgo::None,
                            other => {
                                compression_algo = yecrypt_lib::crypto::compress::from_name(other).unwrap_or(CompressionAlgo::Zstd);
                                zstd_level = ZstdLevel::Balanced;
                            }
                        }
                    }
                    "--blind" => blind = true,
                    "--shred" => shred = true,
                    "--expire-hours" => {
                        let v = take_opt_val(sub_args, &mut j, "--expire-hours")?;
                        expire_hours = v.parse::<u64>().unwrap_or(0);
                    }
                    other if !other.starts_with('-') && input_path.is_none() => {
                        input_path = Some(other.to_string());
                    }
                    other => {
                        return Err(YeCryptError::InvalidPath(format!("Unknown argument: {other}")));
                    }
                }
                j += 1;
            }

            let inp = input_path
                .ok_or_else(|| YeCryptError::InvalidPath("Missing <input> path".into()))?;
            let out = output_path.unwrap_or_else(|| format!("{inp}.yec"));

            let mut recipients = Vec::new();
            if let Some(ref kq) = key_query {
                let kv = KeyVault::load(vault_dir)?;
                recipients.push(find_pqc_key(&kv, kq)?.public_key_b64);
            }

            let key_mode = match (!recipients.is_empty(), pass.is_some()) {
                (true, true) => KeyMode::DualFactor,
                (true, false) => KeyMode::PqcHybrid,
                (false, true) => KeyMode::Passphrase,
                (false, false) => {
                    return Err(YeCryptError::InvalidKey(
                        "Provide --pass and/or --key to encrypt".into(),
                    ));
                }
            };

            let expires_at_unix = if expire_hours > 0 {
                let now = std::time::SystemTime::now()
                    .duration_since(std::time::UNIX_EPOCH)
                    .map(|d| d.as_secs())
                    .unwrap_or(0);
                now + expire_hours * 3600
            } else {
                0
            };

            let res = encrypt_to_binary(
                &EncryptRequest {
                    input_path: inp,
                    output_path: out,
                    cipher,
                    key_mode,
                    kdf_preset: KdfPreset::Standard,
                    compress: compression_algo != CompressionAlgo::None,
                    compression_algo: Some(compression_algo),
                    zstd_level: Some(zstd_level),
                    passphrase: pass,
                    recipient_public_keys_b64: recipients,
                    keyfile_path: keyfile,
                    shred_original: shred,
                    shred_passes: 3,
                    max_failed_attempts: 0,
                    expires_at_unix,
                    shred_on_expiry: false,
                    anonymize_metadata: blind,
                },
                |_| {},
            )?;
            println!(
                "Encrypted -> {} ({} bytes in {} ms)",
                res.output_path, res.output_size, res.duration_ms
            );
        }
        "decrypt" => {
            let mut input_path: Option<String> = None;
            let mut output_dir = ".".to_string();
            let mut pass: Option<String> = None;
            let mut key_query: Option<String> = None;
            let mut key_pass: Option<String> = None;
            let mut keyfile: Option<String> = None;
            let mut allow_extreme = false;

            let mut j = 0;
            while j < sub_args.len() {
                match sub_args[j].as_str() {
                    "--allow-extreme-ratio" => allow_extreme = true,
                    "-o" | "--output" => output_dir = take_opt_val(sub_args, &mut j, "--output")?,
                    "-p" | "--pass" => pass = Some(take_opt_val(sub_args, &mut j, "--pass")?),
                    "-k" | "--key" => key_query = Some(take_opt_val(sub_args, &mut j, "--key")?),
                    "--key-pass" => key_pass = Some(take_opt_val(sub_args, &mut j, "--key-pass")?),
                    "--keyfile" => keyfile = Some(take_opt_val(sub_args, &mut j, "--keyfile")?),
                    other if !other.starts_with('-') && input_path.is_none() => {
                        input_path = Some(other.to_string());
                    }
                    other => {
                        return Err(YeCryptError::InvalidPath(format!("Unknown argument: {other}")));
                    }
                }
                j += 1;
            }

            let inp = input_path
                .ok_or_else(|| YeCryptError::InvalidPath("Missing <input.yec> path".into()))?;
            let key_rec = if let Some(ref kq) = key_query {
                let kv = KeyVault::load(vault_dir)?;
                Some(find_pqc_key(&kv, kq)?)
            } else {
                None
            };

            let res = decrypt_from_binary(
                &DecryptRequest {
                    input_path: inp,
                    output_dir,
                    passphrase: pass,
                    key_id: key_rec.as_ref().map(|k| k.id.clone()),
                    key_passphrase: key_pass,
                    keyfile_path: keyfile,
                    selected_paths: None,
                    allow_extreme_ratio: allow_extreme,
                },
                key_rec.as_ref(),
                |_| {},
            )?;
            println!(
                "Decrypted -> {} ({} items in {} ms)",
                res.restored_path, res.item_count, res.duration_ms
            );
        }
        "inspect" => {
            let inp = sub_args
                .first()
                .ok_or_else(|| YeCryptError::InvalidPath("Missing <input.yec> path".into()))?;
            let rep = inspect_binary(inp)?;
            println!("File: {}", rep.file_path);
            println!("Version: v{} | Cipher: {} | Mode: {}", rep.version, rep.cipher, rep.key_mode);
            println!("Source: {} | Compression: {}", rep.source_kind, rep.compression_label);
            println!("Recipients: {} | Keyfile 3FA: {}", rep.recipient_count, rep.has_keyfile);
            println!("Header SHA3-256: {}", rep.header_hash_hex);
        }
        "inspect-archive" => {
            let inp = sub_args
                .first()
                .ok_or_else(|| YeCryptError::InvalidPath("Missing <file> path".into()))?;
            let rep = yecrypt_lib::archive_guard::inspect_archive_file(Path::new(inp))?;
            println!("File: {}", rep.path);
            println!("Format: {} | Verdict: {}", rep.format, rep.verdict.to_uppercase());
            println!(
                "Compressed: {} | Declared: {} | Measured: {}{}",
                yecrypt_lib::crypto::compress::human(rep.compressed_size),
                rep.declared_size.map(yecrypt_lib::crypto::compress::human).unwrap_or_else(|| "n/a".into()),
                yecrypt_lib::crypto::compress::human(rep.measured_size),
                if rep.complete { "" } else { " (scan stopped early)" }
            );
            if let Some(r) = rep.ratio {
                println!("Expansion: {r}:1 | Entries: {} | Nested archives: {}", rep.entries, rep.nested_archives);
            }
            for f in &rep.findings {
                println!("  [{:?}] {}", f.severity, f.message);
            }
            if rep.verdict == "dangerous" {
                process::exit(3);
            }
        }
        "vuln" => cmd_vuln(sub_args)?,
        "sign" => {
            let mut file_path: Option<String> = None;
            let mut out_sig: Option<String> = None;
            let mut key_query: Option<String> = None;
            let mut key_pass: Option<String> = None;
            let mut j = 0;
            while j < sub_args.len() {
                match sub_args[j].as_str() {
                    "-o" | "--output" => out_sig = Some(take_opt_val(sub_args, &mut j, "--output")?),
                    "-k" | "--key" => key_query = Some(take_opt_val(sub_args, &mut j, "--key")?),
                    "--key-pass" => key_pass = Some(take_opt_val(sub_args, &mut j, "--key-pass")?),
                    other if !other.starts_with('-') && file_path.is_none() => {
                        file_path = Some(other.to_string());
                    }
                    other => {
                        return Err(YeCryptError::InvalidPath(format!("Unknown argument: {other}")));
                    }
                }
                j += 1;
            }
            let fp = file_path
                .ok_or_else(|| YeCryptError::InvalidPath("Missing <file> path".into()))?;
            let kq = key_query
                .ok_or_else(|| YeCryptError::InvalidKey("Missing --key <id|label>".into()))?;
            let sig_path = out_sig.unwrap_or_else(|| format!("{fp}.yecsig"));
            let sv = SigningVault::load(vault_dir)?;
            let rec = find_signing_key(&sv, &kq)?;
            let res = sign_file_hybrid(&fp, &sig_path, &rec, key_pass.as_deref())?;
            println!("Signed -> {} (signer: {})", res.signature_path, res.signer_label);
        }
        "verify" => {
            if sub_args.len() < 2 {
                return Err(YeCryptError::InvalidPath("Usage: yec verify <file> <sig.yecsig>".into()));
            }
            let rep = verify_file_hybrid(&sub_args[0], &sub_args[1])?;
            if rep.valid {
                println!("VALID signature by {} (FP: {})", rep.signer_label, rep.signer_fingerprint_hex);
            } else {
                return Err(YeCryptError::AuthenticationFailed);
            }
        }
        "backup" => {
            let mut dest: Option<String> = None;
            let mut pass: Option<String> = None;
            let mut j = 0;
            while j < sub_args.len() {
                match sub_args[j].as_str() {
                    "-p" | "--pass" => pass = Some(take_opt_val(sub_args, &mut j, "--pass")?),
                    other if !other.starts_with('-') && dest.is_none() => {
                        dest = Some(other.to_string());
                    }
                    other => {
                        return Err(YeCryptError::InvalidPath(format!("Unknown argument: {other}")));
                    }
                }
                j += 1;
            }
            let dest_path = dest
                .ok_or_else(|| YeCryptError::InvalidPath("Missing <dest.yec-backup>".into()))?;
            let pw = pass
                .ok_or_else(|| YeCryptError::InvalidKey("Missing --pass <passphrase>".into()))?;

            let kv = KeyVault::load(vault_dir.clone())?;
            let sv = SigningVault::load(vault_dir.clone())?;
            let nv = NotesVault::load(vault_dir.clone())?;
            let av = AuthenticatorVault::load_or_init(vault_dir.join("authenticator_vault.json"))?;
            let pv = PasswordVault::load(vault_dir.clone())?;
            let ev = EnvVault::load(vault_dir.clone())?;
            let fv = yecrypt_lib::file_vault::FileVault::load(vault_dir.clone())?;

            let res = export_full_backup(&kv, &sv, &nv, &av, &pv, &ev, &fv, &dest_path, &pw)?;
            record_backup_timestamp(&vault_dir);
            println!(
                "Backup exported -> {} ({} bytes | {} PQC, {} Sig, {} PW, {} Env, {} OTP)",
                res.output_path,
                res.file_size,
                res.pqc_key_count,
                res.signing_key_count,
                res.password_count,
                res.env_count,
                res.otp_count
            );
        }
        "shred" => {
            let mut target: Option<String> = None;
            let mut passes: u8 = 3;
            let mut j = 0;
            while j < sub_args.len() {
                match sub_args[j].as_str() {
                    "--passes" => {
                        let v = take_opt_val(sub_args, &mut j, "--passes")?;
                        passes = v.parse::<u8>().unwrap_or(3).clamp(1, 7);
                    }
                    other if !other.starts_with('-') && target.is_none() => {
                        target = Some(other.to_string());
                    }
                    other => {
                        return Err(YeCryptError::InvalidPath(format!("Unknown argument: {other}")));
                    }
                }
                j += 1;
            }
            let p = target
                .ok_or_else(|| YeCryptError::InvalidPath("Missing <path> to shred".into()))?;
            let bytes = shred_path(Path::new(&p), passes)?;
            println!("Shredded {} ({} bytes overwritten, {passes}-pass)", p, bytes);
        }
        "license-keygen" => {
            let out = sub_args
                .first()
                .ok_or_else(|| YeCryptError::InvalidPath("Missing <out_vendor_key.json>".into()))?;
            let pub_b64 = generate_vendor_keypair(Path::new(out))?;
            println!("Vendor keypair saved -> {out}");
            println!("Build with YEDAWA_LICENSE_PUBKEY={pub_b64}");
        }
        "license-issue" => {
            let mut vk_path: Option<String> = None;
            let mut tier = LicenseTier::Pro;
            let mut holder: Option<String> = None;
            let mut email = String::new();
            let mut seats: u32 = 1;
            let mut days: u64 = 0;

            let mut j = 0;
            while j < sub_args.len() {
                match sub_args[j].as_str() {
                    "--vendor-key" => vk_path = Some(take_opt_val(sub_args, &mut j, "--vendor-key")?),
                    "--tier" => {
                        let v = take_opt_val(sub_args, &mut j, "--tier")?;
                        tier = match v.to_ascii_lowercase().as_str() {
                            "personal" => LicenseTier::Personal,
                            "business" => LicenseTier::Business,
                            _ => LicenseTier::Pro,
                        };
                    }
                    "--holder" => holder = Some(take_opt_val(sub_args, &mut j, "--holder")?),
                    "--email" => email = take_opt_val(sub_args, &mut j, "--email")?,
                    "--seats" => {
                        seats = take_opt_val(sub_args, &mut j, "--seats")?
                            .parse::<u32>()
                            .unwrap_or(1);
                    }
                    "--days" => {
                        days = take_opt_val(sub_args, &mut j, "--days")?
                            .parse::<u64>()
                            .unwrap_or(0);
                    }
                    other => {
                        return Err(YeCryptError::InvalidPath(format!("Unknown argument: {other}")));
                    }
                }
                j += 1;
            }
            let vk = vk_path
                .ok_or_else(|| YeCryptError::InvalidPath("Missing --vendor-key <path>".into()))?;
            let h = holder
                .ok_or_else(|| YeCryptError::InvalidPath("Missing --holder <name>".into()))?;
            let token = issue_signed_license(Path::new(&vk), tier, &h, &email, seats, days)?;
            println!("{token}");
        }
        "vault-clear" => {
            let mut target: Option<String> = None;
            let mut confirmed = false;
            let mut j = 0;
            while j < sub_args.len() {
                match sub_args[j].as_str() {
                    "--yes" | "--confirm" => confirmed = true,
                    other if !other.starts_with('-') && target.is_none() => {
                        target = Some(other.to_ascii_lowercase());
                    }
                    other => {
                        return Err(YeCryptError::InvalidPath(format!("Unknown argument: {other}")));
                    }
                }
                j += 1;
            }
            let kind = target.ok_or_else(|| {
                YeCryptError::InvalidPath(
                    "Missing vault name: keys | passwords | envs | totp | notes".into(),
                )
            })?;
            if !confirmed {
                return Err(YeCryptError::InvalidKey(
                    "Refusing to clear vault without --yes confirmation.".into(),
                ));
            }
            let removed = match kind.as_str() {
                "keys" => KeyVault::load(vault_dir)?.clear_all()?,
                "passwords" => PasswordVault::load(vault_dir)?.clear_all()?,
                "envs" => EnvVault::load(vault_dir)?.clear_all()?,
                "totp" => AuthenticatorVault::load_or_init(vault_dir.join("authenticator_vault.json"))?
                    .clear_entries()?,
                "notes" => NotesVault::load(vault_dir)?.clear_all()?,
                other => {
                    return Err(YeCryptError::InvalidPath(format!(
                        "Unknown vault '{other}'. Expected: keys, passwords, envs, totp, notes"
                    )));
                }
            };
            println!("Cleared {removed} record(s) from {kind} vault.");
        }
        "disk" => {
            run_disk_cli(sub_args)?;
        }
        "hash" | "notes" | "passwords" | "env" | "totp" | "git-credential" | "shell" | "kube" => {
            vaults::run(cmd, sub_args, &vault_dir)?;
        }
        "redact" => {
            use std::io::Read;
            let mut file_path: Option<String> = None;
            let mut all_ips = false;
            let mut deterministic = true;
            let mut json_out = false;
            let mut j = 0;
            while j < sub_args.len() {
                match sub_args[j].as_str() {
                    "-f" | "--file" => file_path = Some(take_opt_val(sub_args, &mut j, "--file")?),
                    "--all-ips" => all_ips = true,
                    "--no-deterministic" => deterministic = false,
                    "--json" => json_out = true,
                    other if !other.starts_with('-') && file_path.is_none() => {
                        file_path = Some(other.to_string());
                    }
                    other => {
                        return Err(YeCryptError::InvalidPath(format!("Unknown argument: {other}")));
                    }
                }
                j += 1;
            }
            let input = if let Some(fp) = file_path {
                std::fs::read_to_string(&fp)?
            } else {
                let mut buf = String::new();
                std::io::stdin().read_to_string(&mut buf)?;
                buf
            };
            let rep = yecrypt_lib::pii_redactor::redact_text_internal(
                &input,
                &yecrypt_lib::pii_redactor::RedactionOptions {
                    redact_api_keys: true,
                    redact_jwt: true,
                    redact_private_ips: true,
                    redact_all_ips: all_ips,
                    redact_emails: true,
                    redact_cards: true,
                    deterministic_tokens: deterministic,
                },
            );
            if json_out {
                println!(
                    "{}",
                    serde_json::to_string_pretty(&rep)
                        .map_err(|e| YeCryptError::InvalidFormat(e.to_string()))?
                );
            } else {
                print!("{}", rep.redacted_text);
                if !rep.redacted_text.ends_with('\n') {
                    println!();
                }
            }
        }
        "entropy" => {
            let mut target: Option<String> = None;
            let mut blocks = 64usize;
            let mut json_out = false;
            let mut j = 0;
            while j < sub_args.len() {
                match sub_args[j].as_str() {
                    "--blocks" => {
                        let v = take_opt_val(sub_args, &mut j, "--blocks")?;
                        blocks = v.parse::<usize>().map_err(|_| {
                            YeCryptError::InvalidFormat("Invalid --blocks count".into())
                        })?;
                    }
                    "--json" => json_out = true,
                    other if !other.starts_with('-') && target.is_none() => {
                        target = Some(other.to_string());
                    }
                    other => {
                        return Err(YeCryptError::InvalidPath(format!("Unknown argument: {other}")));
                    }
                }
                j += 1;
            }
            let path = target.ok_or_else(|| YeCryptError::InvalidPath("Usage: yec entropy <file>".into()))?;
            let rep = yecrypt_lib::entropy_analyzer::analyze_file_internal(Path::new(&path), blocks)?;
            if json_out {
                println!(
                    "{}",
                    serde_json::to_string_pretty(&rep)
                        .map_err(|e| YeCryptError::InvalidFormat(e.to_string()))?
                );
            } else {
                println!("File: {}", rep.file_name);
                println!("Global Entropy: {:.3} / 8.000 bits/byte", rep.global_entropy);
                println!("Head -> Tail:   {:.2} -> {:.2} bits/byte", rep.head_entropy, rep.tail_entropy);
                println!("Classification: {} ({})", rep.classification, rep.magic_hint);
                println!("BLAKE3:         {}", rep.blake3);
                println!("Verdict:        {}", rep.verdict);
                for a in &rep.anomalies {
                    println!("  [!] {a}");
                }
            }
        }
        "completion" => {
            let shell = sub_args
                .first()
                .map(|s| s.to_ascii_lowercase())
                .unwrap_or_else(|| "powershell".into());
            let cmds = "encrypt decrypt run inspect inspect-archive vuln sign verify backup shred keys vault-clear disk hash notes passwords env totp git-credential kube shell redact entropy completion git-audit diff iocs clean-archive encoding wipe-verify license-keygen license-issue";
            match shell.as_str() {
                "powershell" | "pwsh" => {
                    println!(
                        "Register-ArgumentCompleter -Native -CommandName yec,yec.exe -ScriptBlock {{\n\
                        \tparam($wordToComplete, $commandAst, $cursorPosition)\n\
                        \t$cmds = '{cmds}'.Split(' ')\n\
                        \t$cmds | Where-Object {{ $_ -like \"$wordToComplete*\" }} | ForEach-Object {{\n\
                        \t\t[System.Management.Automation.CompletionResult]::new($_, $_, 'ParameterValue', $_)\n\
                        \t}}\n\
                        }}"
                    );
                }
                "bash" => {
                    println!(
                        "_yec_completions() {{\n\
                        \tlocal cur=\"${{COMP_WORDS[COMP_CWORD]}}\"\n\
                        \tif [ \"$COMP_CWORD\" -eq 1 ]; then\n\
                        \t\tCOMPREPLY=( $(compgen -W \"{cmds}\" -- \"$cur\") )\n\
                        \tfi\n\
                        }}\n\
                        complete -F _yec_completions yec"
                    );
                }
                "zsh" => {
                    println!(
                        "#compdef yec\n\
                        _yec() {{\n\
                        \tlocal -a cmds\n\
                        \tcmds=({cmds})\n\
                        \t_describe 'command' cmds\n\
                        }}\n\
                        compdef _yec yec"
                    );
                }
                other => {
                    return Err(YeCryptError::InvalidFormat(format!(
                        "Unsupported shell '{other}'. Use powershell, bash, or zsh."
                    )));
                }
            }
        }
        "git-audit" => {
            let mut repo: Option<String> = None;
            let mut max_commits = 200usize;
            let mut json_out = false;
            let mut j = 0;
            while j < sub_args.len() {
                match sub_args[j].as_str() {
                    "--max-commits" => {
                        let v = take_opt_val(sub_args, &mut j, "--max-commits")?;
                        max_commits = v.parse::<usize>().map_err(|_| {
                            YeCryptError::InvalidFormat("Invalid --max-commits value".into())
                        })?;
                    }
                    "--json" => json_out = true,
                    other if !other.starts_with('-') && repo.is_none() => repo = Some(other.to_string()),
                    other => return Err(YeCryptError::InvalidPath(format!("Unknown argument: {other}"))),
                }
                j += 1;
            }
            let dir = repo.ok_or_else(|| YeCryptError::InvalidPath("Usage: yec git-audit <repo_dir>".into()))?;
            let rep = yecrypt_lib::git_history_audit::scan_git_history_internal(&dir, max_commits)?;
            if json_out {
                println!(
                    "{}",
                    serde_json::to_string_pretty(&rep)
                        .map_err(|e| YeCryptError::InvalidFormat(e.to_string()))?
                );
            } else {
                println!(
                    "Scanned {} commit(s) in {}: {} finding(s) across {} file(s)",
                    rep.commits_scanned, rep.repo_dir, rep.total_findings, rep.affected_files.len()
                );
                for f in &rep.findings {
                    println!("  [{}] {} | {} | {} ({})", f.short_hash, f.file_path, f.category, f.masked_preview, f.author);
                }
                if !rep.filter_repo_commands.is_empty() {
                    println!("\nRemediation (git filter-repo):");
                    for c in &rep.filter_repo_commands {
                        println!("  {c}");
                    }
                }
            }
        }
        "diff" => {
            let mut left: Option<String> = None;
            let mut right: Option<String> = None;
            let mut recursive = true;
            let mut json_out = false;
            let mut j = 0;
            while j < sub_args.len() {
                match sub_args[j].as_str() {
                    "--no-recursive" => recursive = false,
                    "--json" => json_out = true,
                    other if !other.starts_with('-') => {
                        if left.is_none() {
                            left = Some(other.to_string());
                        } else if right.is_none() {
                            right = Some(other.to_string());
                        } else {
                            return Err(YeCryptError::InvalidPath(format!("Unexpected argument: {other}")));
                        }
                    }
                    other => return Err(YeCryptError::InvalidPath(format!("Unknown argument: {other}"))),
                }
                j += 1;
            }
            let l = left.ok_or_else(|| YeCryptError::InvalidPath("Usage: yec diff <left_dir> <right_dir>".into()))?;
            let r = right.ok_or_else(|| YeCryptError::InvalidPath("Usage: yec diff <left_dir> <right_dir>".into()))?;
            let rep = yecrypt_lib::folder_diff::compare_folders_internal(Path::new(&l), Path::new(&r), recursive)?;
            if json_out {
                println!(
                    "{}",
                    serde_json::to_string_pretty(&rep)
                        .map_err(|e| YeCryptError::InvalidFormat(e.to_string()))?
                );
            } else {
                println!(
                    "Identical: {} | Modified: {} | Bit-Rot Suspects: {} | Only Left: {} | Only Right: {}",
                    rep.identical_count, rep.modified_count, rep.bit_rot_count, rep.only_left_count, rep.only_right_count
                );
                for e in rep.entries.iter().filter(|x| x.status != "identical") {
                    println!("  [{}] {}", e.status, e.relative_path);
                }
            }
        }
        "iocs" => {
            let mut target: Option<String> = None;
            let mut json_out = false;
            let mut j = 0;
            while j < sub_args.len() {
                match sub_args[j].as_str() {
                    "--json" => json_out = true,
                    other if !other.starts_with('-') && target.is_none() => target = Some(other.to_string()),
                    other => return Err(YeCryptError::InvalidPath(format!("Unknown argument: {other}"))),
                }
                j += 1;
            }
            let p = target.ok_or_else(|| YeCryptError::InvalidPath("Usage: yec iocs <file>".into()))?;
            let rep = yecrypt_lib::forensics::extract_iocs_internal(&p)?;
            if json_out {
                println!(
                    "{}",
                    serde_json::to_string_pretty(&rep)
                        .map_err(|e| YeCryptError::InvalidFormat(e.to_string()))?
                );
            } else {
                println!(
                    "IoCs in {} (BLAKE3: {}): {} URL(s), {} domain(s), {} IP(s), {} hash(es), {} threat match(es)",
                    rep.path, &rep.blake3[..16], rep.urls.len(), rep.domains.len(), rep.ips.len(), rep.hashes.len(), rep.threat_matches
                );
                for h in rep.urls.iter().chain(rep.domains.iter()).chain(rep.ips.iter()) {
                    if let Some(ref m) = h.matched_threat {
                        println!("  [MATCH: {m}] {}: {}", h.kind, h.value);
                    }
                }
            }
        }
        "clean-archive" => {
            let mut src: Option<String> = None;
            let mut out: Option<String> = None;
            let mut fmt = "zip".to_string();
            let mut pass: Option<String> = None;
            let mut j = 0;
            while j < sub_args.len() {
                match sub_args[j].as_str() {
                    "-o" | "--output" => out = Some(take_opt_val(sub_args, &mut j, "--output")?),
                    "--format" => fmt = take_opt_val(sub_args, &mut j, "--format")?,
                    "-p" | "--pass" => pass = Some(take_opt_val(sub_args, &mut j, "--pass")?),
                    other if !other.starts_with('-') && src.is_none() => src = Some(other.to_string()),
                    other => return Err(YeCryptError::InvalidPath(format!("Unknown argument: {other}"))),
                }
                j += 1;
            }
            let s = src.ok_or_else(|| YeCryptError::InvalidPath("Usage: yec clean-archive <dir> -o <out>".into()))?;
            let o = out.ok_or_else(|| YeCryptError::InvalidPath("Missing required -o <output_path>".into()))?;
            let res = yecrypt_lib::clean_archive::create_clean_archive_internal(
                &s,
                &o,
                &fmt,
                &yecrypt_lib::clean_archive::SanitizeOptions {
                    exclude_secrets: true,
                    exclude_vcs: true,
                    exclude_os_junk: true,
                    exclude_deps: true,
                    keep_env_examples: true,
                    custom_patterns: Vec::new(),
                },
                pass,
                Vec::new(),
            )?;
            println!(
                "Created {} ({} bytes, BLAKE3: {}): {} kept, {} stripped",
                res.output_path, res.output_size, &res.blake3[..16], res.included_count, res.excluded_count
            );
        }
        "encoding" => {
            let mut input: Option<String> = None;
            let mut fmt = "auto".to_string();
            let mut hrp = "yec".to_string();
            let mut json_out = false;
            let mut j = 0;
            while j < sub_args.len() {
                match sub_args[j].as_str() {
                    "--format" => fmt = take_opt_val(sub_args, &mut j, "--format")?,
                    "--hrp" => hrp = take_opt_val(sub_args, &mut j, "--hrp")?,
                    "--json" => json_out = true,
                    other if !other.starts_with('-') && input.is_none() => input = Some(other.to_string()),
                    other => return Err(YeCryptError::InvalidPath(format!("Unknown argument: {other}"))),
                }
                j += 1;
            }
            let val = input.ok_or_else(|| YeCryptError::InvalidPath("Usage: yec encoding <input>".into()))?;
            let rep = yecrypt_lib::encoding_inspector::inspect_encoding_internal(&val, &fmt, &hrp)?;
            if json_out {
                println!(
                    "{}",
                    serde_json::to_string_pretty(&rep)
                        .map_err(|e| YeCryptError::InvalidFormat(e.to_string()))?
                );
            } else {
                println!("Detected:  {} ({} bytes)", rep.detected_format, rep.byte_length);
                println!("UTF-8:     {}", rep.utf8_text);
                println!("Hex:       {}", rep.hex);
                println!("Base64:    {}", rep.base64);
                println!("Base64URL: {}", rep.base64_url);
                println!("Bech32:    {}", rep.bech32);
                println!("BLAKE3:    {}", rep.blake3);
            }
        }
        "wipe-verify" => {
            let mut target: Option<String> = None;
            let mut json_out = false;
            let mut j = 0;
            while j < sub_args.len() {
                match sub_args[j].as_str() {
                    "--json" => json_out = true,
                    other if !other.starts_with('-') && target.is_none() => target = Some(other.to_string()),
                    other => return Err(YeCryptError::InvalidPath(format!("Unknown argument: {other}"))),
                }
                j += 1;
            }
            let p = target.ok_or_else(|| YeCryptError::InvalidPath("Usage: yec wipe-verify <file>".into()))?;
            let rep = yecrypt_lib::wipe_verifier::verify_wipe_internal(Path::new(&p))?;
            if json_out {
                println!(
                    "{}",
                    serde_json::to_string_pretty(&rep)
                        .map_err(|e| YeCryptError::InvalidFormat(e.to_string()))?
                );
            } else {
                println!("Status:   {} (verified={})", rep.status, rep.wipe_verified);
                println!("Entropy:  {:.3} b/B | Zeros: {:.1}% | ASCII: {:.1}% | Max ASCII run: {}",
                    rep.entropy, rep.zero_ratio * 100.0, rep.ascii_ratio * 100.0, rep.longest_printable_run);
                println!("Verdict:  {}", rep.verdict);
            }
        }
        other => {
            return Err(YeCryptError::InvalidPath(format!(
                "Unknown command '{other}'. Run 'yec --help' for usage."
            )));
        }
    }

    Ok(())
}

fn main() {
    let args: Vec<String> = env::args().skip(1).collect();
    if let Err(err) = run_cli(&args) {
        eprintln!("yec error: {err}");
        process::exit(1);
    }
}

#[cfg(test)]
mod tests {
    use super::run_cli;
    use std::fs;

    #[test]
    fn yec_cli_encrypt_decrypt_backup_and_shred() {
        let dir = std::env::temp_dir().join(format!("yec_cli_test_{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();

        let src = dir.join("payload.txt");
        let yec_file = dir.join("payload.txt.yec");
        let out_dir = dir.join("restored");
        let bk_file = dir.join("auto.yec-backup");
        fs::write(&src, b"Automated backup CLI payload").unwrap();

        let vdir = dir.display().to_string();

        run_cli(&[
            "--vault-dir".into(),
            vdir.clone(),
            "encrypt".into(),
            src.display().to_string(),
            "-o".into(),
            yec_file.display().to_string(),
            "--pass".into(),
            "CliPassphrase99!".into(),
            "--zstd".into(),
            "fast".into(),
        ])
        .unwrap();
        assert!(yec_file.is_file());

        run_cli(&[
            "--vault-dir".into(),
            vdir.clone(),
            "inspect".into(),
            yec_file.display().to_string(),
        ])
        .unwrap();

        run_cli(&[
            "--vault-dir".into(),
            vdir.clone(),
            "decrypt".into(),
            yec_file.display().to_string(),
            "-o".into(),
            out_dir.display().to_string(),
            "--pass".into(),
            "CliPassphrase99!".into(),
        ])
        .unwrap();
        assert_eq!(
            fs::read(out_dir.join("payload.txt")).unwrap(),
            b"Automated backup CLI payload"
        );

        run_cli(&[
            "--vault-dir".into(),
            vdir.clone(),
            "backup".into(),
            bk_file.display().to_string(),
            "--pass".into(),
            "BackupCliPass99!".into(),
        ])
        .unwrap();
        assert!(bk_file.is_file());

        run_cli(&[
            "shred".into(),
            src.display().to_string(),
            "--passes".into(),
            "1".into(),
        ])
        .unwrap();
        assert!(!src.exists());

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn yec_cli_hash_and_vault_commands() {
        use yecrypt_lib::crypto::pqc::generate_hybrid_keypair;
        use yecrypt_lib::notes::NotesVault;
        use yecrypt_lib::passwords::PasswordVault;
        use yecrypt_lib::vault::KeyVault;

        let dir = std::env::temp_dir().join(format!("yec_cli_vaults_{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        let vdir = dir.display().to_string();

        let kv = KeyVault::load(dir.clone()).unwrap();
        kv.add(generate_hybrid_keypair("CLI Test Key", None).unwrap()).unwrap();

        let cli = |extra: &[&str]| {
            let mut args: Vec<String> = vec!["--vault-dir".into(), vdir.clone()];
            args.extend(extra.iter().map(|s| s.to_string()));
            run_cli(&args)
        };

        // hash + checksum manifest
        let file = dir.join("data.txt");
        fs::write(&file, b"hello").unwrap();
        cli(&["hash", &file.display().to_string(), "--algo", "sha256,blake3"]).unwrap();
        assert!(cli(&["hash", &file.display().to_string(), "--algo", "nope"]).is_err());
        let manifest = dir.join("data.sha256");
        fs::write(
            &manifest,
            "2cf24dba5fb0a30e26e83b2ac5b9e29e1b161e5c1fa7425e73043362938b9824  data.txt\n",
        )
        .unwrap();
        cli(&["hash", "--check", &manifest.display().to_string()]).unwrap();
        fs::write(&file, b"tampered").unwrap();
        assert!(cli(&["hash", "--check", &manifest.display().to_string()]).is_err());

        // notes (single key is picked automatically)
        cli(&[
            "notes", "add", "--title", "T1", "--content", "body text", "-p", "entry-pass-1",
        ])
        .unwrap();
        let nv = NotesVault::load(dir.clone()).unwrap();
        let note_id = nv.list_metadata().unwrap()[0].id.clone();
        cli(&["notes", "get", &note_id[..8], "--field", "content", "-p", "entry-pass-1"]).unwrap();
        assert!(cli(&["notes", "get", &note_id, "-p", "wrong-pass"]).is_err());
        cli(&["notes", "list", "--titles", "-p", "entry-pass-1"]).unwrap();
        cli(&["notes", "rm", &note_id]).unwrap();
        assert!(NotesVault::load(dir.clone()).unwrap().list_metadata().unwrap().is_empty());

        // passwords
        cli(&[
            "passwords", "add", "--service", "GitHub", "--username", "me", "--password", "s3cret!",
            "-p", "entry-pass-1",
        ])
        .unwrap();
        let pv = PasswordVault::load(dir.clone()).unwrap();
        let pw_id = pv.list_metadata().unwrap()[0].id.clone();
        cli(&["passwords", "get", &pw_id, "--field", "username", "-p", "entry-pass-1"]).unwrap();
        assert!(cli(&["passwords", "get", &pw_id, "--field", "bogus", "-p", "entry-pass-1"]).is_err());
        cli(&["passwords", "rm", &pw_id]).unwrap();

        // env
        let envfile = dir.join(".env");
        fs::write(&envfile, "API_KEY=abc\n").unwrap();
        cli(&[
            "env", "add", "--project", "demo", "--file", &envfile.display().to_string(), "-p",
            "entry-pass-1",
        ])
        .unwrap();
        let ev = yecrypt_lib::env_vault::EnvVault::load(dir.clone()).unwrap();
        let env_id = ev.list_metadata().unwrap()[0].id.clone();
        let restored = dir.join("restored.env");
        cli(&[
            "env", "get", &env_id, "-o", &restored.display().to_string(), "-p", "entry-pass-1",
        ])
        .unwrap();
        assert_eq!(fs::read_to_string(&restored).unwrap(), "API_KEY=abc\n");

        // totp on an empty vault
        cli(&["totp", "list"]).unwrap();
        assert!(cli(&["totp", "code", "nothing"]).is_err());

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn yec_cli_hidden_disk_roundtrip() {
        let dir = std::env::temp_dir().join(format!("yec_cli_disk_{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();

        let disk = dir.join("vault.dat");
        let src = dir.join("secret.txt");
        let extracted = dir.join("out.txt");
        fs::write(&src, b"cli-hidden-disk-payload").unwrap();

        run_cli(&[
            "disk".into(),
            "create".into(),
            disk.display().to_string(),
            "--size".into(),
            "8".into(),
            "--outer-pass".into(),
            "outer-cli-123".into(),
            "--hidden-pass".into(),
            "hidden-cli-999".into(),
            "--hidden-label".into(),
            "CLI Secret".into(),
            "--cipher".into(),
            "aes".into(),
        ])
        .unwrap();
        assert!(disk.is_file());

        run_cli(&[
            "disk".into(),
            "add".into(),
            disk.display().to_string(),
            src.display().to_string(),
            "-p".into(),
            "hidden-cli-999".into(),
        ])
        .unwrap();

        run_cli(&[
            "disk".into(),
            "extract".into(),
            disk.display().to_string(),
            "/secret.txt".into(),
            extracted.display().to_string(),
            "-p".into(),
            "hidden-cli-999".into(),
        ])
        .unwrap();
        assert_eq!(fs::read(&extracted).unwrap(), b"cli-hidden-disk-payload");

        let _ = fs::remove_dir_all(&dir);
    }
}

fn run_disk_cli(args: &[String]) -> Result<()> {
    if args.is_empty() {
        return Err(YeCryptError::InvalidPath(
            "Missing disk subcommand (create|ls|add|add-folder|extract|mkdir|mv|rm)".into(),
        ));
    }
    let sub = args[0].as_str();
    let rest = &args[1..];

    match sub {
        "create" => {
            let mut pos: Vec<String> = Vec::new();
            let mut size_mb: u64 = 64;
            let mut outer_pass: Option<String> = None;
            let mut hidden_pass: Option<String> = None;
            let mut hidden_pct: u8 = 40;
            let mut outer_label: Option<String> = None;
            let mut hidden_label: Option<String> = None;
            let mut cipher = CipherSuite::XChaCha20Poly1305;

            let mut j = 0;
            while j < rest.len() {
                match rest[j].as_str() {
                    "--size" => {
                        size_mb = take_opt_val(rest, &mut j, "--size")?
                            .parse::<u64>()
                            .map_err(|_| YeCryptError::InvalidPath("Invalid --size".into()))?;
                    }
                    "--outer-pass" => {
                        outer_pass = Some(take_opt_val(rest, &mut j, "--outer-pass")?);
                    }
                    "--hidden-pass" => {
                        hidden_pass = Some(take_opt_val(rest, &mut j, "--hidden-pass")?);
                    }
                    "--hidden-pct" => {
                        hidden_pct = take_opt_val(rest, &mut j, "--hidden-pct")?
                            .parse::<u8>()
                            .unwrap_or(40);
                    }
                    "--outer-label" => {
                        outer_label = Some(take_opt_val(rest, &mut j, "--outer-label")?);
                    }
                    "--hidden-label" => {
                        hidden_label = Some(take_opt_val(rest, &mut j, "--hidden-label")?);
                    }
                    "--cipher" => {
                        let v = take_opt_val(rest, &mut j, "--cipher")?;
                        cipher = match v.to_ascii_lowercase().as_str() {
                            "aes" | "aes-256-gcm" => CipherSuite::Aes256Gcm,
                            _ => CipherSuite::XChaCha20Poly1305,
                        };
                    }
                    other if !other.starts_with('-') => pos.push(other.to_string()),
                    other => {
                        return Err(YeCryptError::InvalidPath(format!("Unknown argument: {other}")));
                    }
                }
                j += 1;
            }
            let container = pos
                .first()
                .ok_or_else(|| YeCryptError::InvalidPath("Missing <container> path".into()))?;
            let op = outer_pass
                .ok_or_else(|| YeCryptError::InvalidKey("Missing --outer-pass <pass>".into()))?;

            let res = create_hidden_disk(
                Path::new(container),
                size_mb,
                &op,
                hidden_pass.as_deref(),
                hidden_pct,
                outer_label.as_deref(),
                hidden_label.as_deref(),
                cipher,
            )?;
            println!(
                "Created {} ({} MB, {:?}{})",
                res.container_path,
                size_mb,
                cipher,
                if res.hidden_capacity_bytes.is_some() {
                    " + Hidden Volume"
                } else {
                    ""
                }
            );
        }
        "ls" | "add" | "add-folder" | "extract" | "mkdir" | "mv" | "rm" => {
            let mut pos: Vec<String> = Vec::new();
            let mut pass: Option<String> = None;
            let mut protect_hidden: Option<String> = None;
            let mut dir = "/".to_string();

            let mut j = 0;
            while j < rest.len() {
                match rest[j].as_str() {
                    "-p" | "--pass" => pass = Some(take_opt_val(rest, &mut j, "--pass")?),
                    "--protect-hidden" => {
                        protect_hidden = Some(take_opt_val(rest, &mut j, "--protect-hidden")?);
                    }
                    "--dir" => dir = take_opt_val(rest, &mut j, "--dir")?,
                    other if !other.starts_with('-') => pos.push(other.to_string()),
                    other => {
                        return Err(YeCryptError::InvalidPath(format!("Unknown argument: {other}")));
                    }
                }
                j += 1;
            }
            let container = pos
                .first()
                .ok_or_else(|| YeCryptError::InvalidPath("Missing <container> path".into()))?;
            let p = pass.ok_or_else(|| YeCryptError::InvalidKey("Missing -p/--pass".into()))?;
            let mut vol = unlock_hidden_disk(
                Path::new(container),
                &p,
                protect_hidden.as_deref(),
            )?;

            match sub {
                "ls" => {
                    let entries = vol.list_entries(&dir)?;
                    println!(
                        "Volume: {:?} ({:?}){}",
                        vol.kind,
                        vol.cipher,
                        vol.label
                            .as_deref()
                            .map(|l| format!(" · \"{l}\""))
                            .unwrap_or_default()
                    );
                    for e in entries {
                        if e.is_dir {
                            println!("  [DIR]  {}", e.path);
                        } else {
                            println!("  {:>8} B  {}", e.size, e.path);
                        }
                    }
                }
                "add" => {
                    let host_file = pos
                        .get(1)
                        .ok_or_else(|| YeCryptError::InvalidPath("Missing <host_file>".into()))?;
                    let src = Path::new(host_file);
                    let name = src
                        .file_name()
                        .and_then(|n| n.to_str())
                        .ok_or_else(|| YeCryptError::InvalidPath("Invalid filename".into()))?;
                    let data = std::fs::read(src)?;
                    let base = normalize_disk_path(&dir);
                    let target = if base == "/" {
                        format!("/{name}")
                    } else {
                        format!("{base}/{name}")
                    };
                    vol.write_file(&target, data)?;
                    println!("Added {target}");
                }
                "add-folder" => {
                    let host_dir = pos
                        .get(1)
                        .ok_or_else(|| YeCryptError::InvalidPath("Missing <host_dir>".into()))?;
                    let count = vol.import_folder(Path::new(host_dir), &dir)?;
                    println!("Imported {count} file(s) into {dir}");
                }
                "extract" => {
                    let disk_file = pos
                        .get(1)
                        .ok_or_else(|| YeCryptError::InvalidPath("Missing <disk_file>".into()))?;
                    let dest_file = pos
                        .get(2)
                        .ok_or_else(|| YeCryptError::InvalidPath("Missing <dest_file>".into()))?;
                    let data = vol.read_file(disk_file)?;
                    std::fs::write(dest_file, &data)?;
                    println!("Extracted {disk_file} -> {dest_file}");
                }
                "mkdir" => {
                    let disk_dir = pos
                        .get(1)
                        .ok_or_else(|| YeCryptError::InvalidPath("Missing <disk_dir>".into()))?;
                    vol.create_dir(disk_dir)?;
                    println!("Created directory {disk_dir}");
                }
                "mv" => {
                    let from = pos
                        .get(1)
                        .ok_or_else(|| YeCryptError::InvalidPath("Missing <from>".into()))?;
                    let to = pos
                        .get(2)
                        .ok_or_else(|| YeCryptError::InvalidPath("Missing <to>".into()))?;
                    vol.rename_entry(from, to)?;
                    println!("Moved {from} -> {to}");
                }
                "rm" => {
                    let disk_path = pos
                        .get(1)
                        .ok_or_else(|| YeCryptError::InvalidPath("Missing <disk_path>".into()))?;
                    vol.delete_entry(disk_path)?;
                    println!("Removed {disk_path}");
                }
                _ => {}
            }
        }
        other => {
            return Err(YeCryptError::InvalidPath(format!(
                "Unknown disk subcommand: {other}"
            )));
        }
    }
    Ok(())
}
