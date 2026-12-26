//! CLI wrapper for `yec run <file.yes>` delegating to `yecrypt_lib::yes_spec`.

use std::env;
use std::fs;
use std::path::Path;

use yecrypt_lib::error::{Result, YeCryptError};
use yecrypt_lib::yes_spec::execute_yes_spec;

pub fn run_spec_command(args: &[String], vault_dir: &Path) -> Result<()> {
    let mut spec_path: Option<String> = None;
    let mut dry_run = false;
    let mut json_out = false;
    let mut pass = env::var("YEC_PASSPHRASE").ok().filter(|s| !s.is_empty());
    let mut key_pass = env::var("YEC_KEY_PASSPHRASE").ok().filter(|s| !s.is_empty());

    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--dry-run" => dry_run = true,
            "--json" => json_out = true,
            "-p" | "--pass" => {
                i += 1;
                pass = Some(args.get(i).cloned().ok_or_else(|| {
                    YeCryptError::InvalidPath("Missing value for --pass".into())
                })?);
            }
            "--key-pass" => {
                i += 1;
                key_pass = Some(args.get(i).cloned().ok_or_else(|| {
                    YeCryptError::InvalidPath("Missing value for --key-pass".into())
                })?);
            }
            other if !other.starts_with('-') && spec_path.is_none() => {
                spec_path = Some(other.to_string());
            }
            other => {
                return Err(YeCryptError::InvalidPath(format!(
                    "Unknown argument for 'run': {other}"
                )));
            }
        }
        i += 1;
    }

    let path_str = spec_path.ok_or_else(|| {
        YeCryptError::InvalidPath("Usage: yec run <file.yes> [--dry-run] [--json]".into())
    })?;
    let raw = fs::read_to_string(&path_str)
        .map_err(|e| YeCryptError::InvalidPath(format!("Failed to read {path_str}: {e}")))?;

    let outcomes = execute_yes_spec(&raw, vault_dir, pass, key_pass, dry_run)?;

    if json_out {
        println!("{}", serde_json::to_string_pretty(&outcomes).unwrap_or_default());
    } else {
        for o in &outcomes {
            if o.dry_run {
                println!(
                    "[DRY-RUN #{idx}] {act} {inp} -> {out} | compression={comp}{sig}",
                    idx = o.index,
                    act = o.action,
                    inp = o.input,
                    out = o.output,
                    comp = o.compression,
                    sig = o
                        .signed_path
                        .as_deref()
                        .map(|s| format!(" | sign={s}"))
                        .unwrap_or_default(),
                );
            } else {
                println!(
                    "[Job #{idx}] {act} {inp} -> {out} ({bytes} bytes in {ms} ms){sig}",
                    idx = o.index,
                    act = o.action,
                    inp = o.input,
                    out = o.output,
                    bytes = o.output_size.unwrap_or(0),
                    ms = o.duration_ms.unwrap_or(0),
                    sig = o
                        .signed_path
                        .as_deref()
                        .map(|s| format!(" + signed {s}"))
                        .unwrap_or_default(),
                );
            }
        }
    }

    Ok(())
}
