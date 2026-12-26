//! Declarative encryption/decryption recipe runner (`yec run <file.yes>`).

use std::env;
use std::fs;
use std::path::Path;
use std::time::{SystemTime, UNIX_EPOCH};

use serde::Serialize;
use yecrypt_lib::crypto::container::{
    decrypt_from_binary, encrypt_to_binary, resolve_smart_compression,
};
use yecrypt_lib::crypto::signatures::{sign_file_hybrid, SigningVault};
use yecrypt_lib::crypto::types::{
    CipherSuite, CompressionAlgo, DecryptRequest, EncryptRequest, KdfPreset, KeyMode, ZstdLevel,
};
use yecrypt_lib::error::{Result, YeCryptError};
use yecrypt_lib::vault::KeyVault;

#[derive(Debug, Clone)]
pub struct YesSpec {
    pub version: u32,
    pub cipher: CipherSuite,
    pub kdf: KdfPreset,
    pub mode: Option<String>,
    pub recipients: Vec<String>,
    pub keyfile: Option<String>,
    pub smart_compress: bool,
    pub compress_algo: CompressionAlgo,
    pub zstd_level: ZstdLevel,
    pub anonymize_metadata: bool,
    pub shred_original: bool,
    pub shred_passes: u8,
    pub max_failed_attempts: u8,
    pub expires_in_days: u64,
    pub expires_in_hours: u64,
    pub shred_on_expiry: bool,
    pub sign_with: Option<String>,
    pub jobs: Vec<YesJob>,
}

#[derive(Debug, Clone)]
pub struct YesJob {
    pub action: String, // "encrypt" | "decrypt"
    pub input: String,
    pub output: Option<String>,
    pub allow_extreme_ratio: bool,
}

impl Default for YesSpec {
    fn default() -> Self {
        Self {
            version: 1,
            cipher: CipherSuite::XChaCha20Poly1305,
            kdf: KdfPreset::Standard,
            mode: None,
            recipients: Vec::new(),
            keyfile: None,
            smart_compress: true,
            compress_algo: CompressionAlgo::Zstd,
            zstd_level: ZstdLevel::Balanced,
            anonymize_metadata: false,
            shred_original: false,
            shred_passes: 3,
            max_failed_attempts: 0,
            expires_in_days: 0,
            expires_in_hours: 0,
            shred_on_expiry: false,
            sign_with: None,
            jobs: Vec::new(),
        }
    }
}

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
struct JobOutcome {
    index: usize,
    action: String,
    input: String,
    output: String,
    compression: String,
    signed_path: Option<String>,
    dry_run: bool,
    output_size: Option<u64>,
    duration_ms: Option<u64>,
}

fn strip_comment(line: &str) -> &str {
    let mut in_dq = false;
    let mut in_sq = false;
    let bytes = line.as_bytes();
    for i in 0..bytes.len() {
        match bytes[i] {
            b'"' if !in_sq => in_dq = !in_dq,
            b'\'' if !in_dq => in_sq = !in_sq,
            b'#' if !in_dq && !in_sq => return &line[..i],
            _ => {}
        }
    }
    line
}

fn unquote(val: &str) -> String {
    let t = val.trim();
    if (t.starts_with('"') && t.ends_with('"') && t.len() >= 2)
        || (t.starts_with('\'') && t.ends_with('\'') && t.len() >= 2)
    {
        t[1..t.len() - 1].to_string()
    } else {
        t.to_string()
    }
}

fn parse_bool(val: &str, key: &str) -> Result<bool> {
    match val.trim().to_ascii_lowercase().as_str() {
        "true" => Ok(true),
        "false" => Ok(false),
        _ => Err(YeCryptError::InvalidFormat(format!(
            "Invalid boolean for '{key}': {val}"
        ))),
    }
}

fn parse_string_array(val: &str) -> Result<Vec<String>> {
    let t = val.trim();
    if !t.starts_with('[') || !t.ends_with(']') {
        return Err(YeCryptError::InvalidFormat(format!(
            "Expected array [...], got: {val}"
        )));
    }
    let inner = &t[1..t.len() - 1];
    let mut out = Vec::new();
    for part in inner.split(',') {
        let item = unquote(part);
        if !item.trim().is_empty() {
            out.push(item.trim().to_string());
        }
    }
    Ok(out)
}

pub fn parse_yes_spec(raw: &str) -> Result<YesSpec> {
    let mut spec = YesSpec::default();
    let mut section = String::new();
    let mut current_job: Option<YesJob> = None;

    for (line_idx, raw_line) in raw.lines().enumerate() {
        let line = strip_comment(raw_line).trim();
        if line.is_empty() {
            continue;
        }

        if line == "[[job]]" || line == "[[jobs]]" {
            if let Some(j) = current_job.take() {
                spec.jobs.push(j);
            }
            section = "job".into();
            current_job = Some(YesJob {
                action: "encrypt".into(),
                input: String::new(),
                output: None,
                allow_extreme_ratio: false,
            });
            continue;
        }

        if line.starts_with('[') && line.ends_with(']') {
            let name = line[1..line.len() - 1].trim().to_ascii_lowercase();
            if name == "job" {
                if let Some(j) = current_job.take() {
                    spec.jobs.push(j);
                }
                current_job = Some(YesJob {
                    action: "encrypt".into(),
                    input: String::new(),
                    output: None,
                    allow_extreme_ratio: false,
                });
            }
            section = name;
            continue;
        }

        let Some((k_raw, v_raw)) = line.split_once('=') else {
            return Err(YeCryptError::InvalidFormat(format!(
                "Syntax error on line {}: expected key = value",
                line_idx + 1
            )));
        };
        let key = k_raw.trim().to_ascii_lowercase();
        let val = v_raw.trim();

        match section.as_str() {
            "" => {
                if key == "version" {
                    spec.version = val.parse::<u32>().map_err(|_| {
                        YeCryptError::InvalidFormat(format!("Invalid version: {val}"))
                    })?;
                }
            }
            "crypto" => match key.as_str() {
                "cipher" => {
                    spec.cipher = match unquote(val).to_ascii_lowercase().as_str() {
                        "aes" | "aes256" | "aes-gcm" | "aes-256-gcm" => CipherSuite::Aes256Gcm,
                        _ => CipherSuite::XChaCha20Poly1305,
                    };
                }
                "kdf" => {
                    spec.kdf = match unquote(val).to_ascii_lowercase().as_str() {
                        "high" => KdfPreset::High,
                        "paranoid" => KdfPreset::Paranoid,
                        _ => KdfPreset::Standard,
                    };
                }
                "mode" => spec.mode = Some(unquote(val).to_ascii_lowercase()),
                "recipients" => spec.recipients = parse_string_array(val)?,
                "keyfile" => {
                    let s = unquote(val);
                    if !s.is_empty() {
                        spec.keyfile = Some(s);
                    }
                }
                _ => {}
            },
            "compression" => match key.as_str() {
                "smart" => spec.smart_compress = parse_bool(val, &key)?,
                "algo" => {
                    spec.compress_algo = match unquote(val).to_ascii_lowercase().as_str() {
                        "none" | "off" => CompressionAlgo::None,
                        "deflate" => CompressionAlgo::Deflate,
                        "lz4" => CompressionAlgo::Lz4,
                        "brotli" => CompressionAlgo::Brotli,
                        "xz" | "lzma" => CompressionAlgo::Xz,
                        _ => CompressionAlgo::Zstd,
                    };
                }
                "level" => {
                    spec.zstd_level = match unquote(val).to_ascii_lowercase().as_str() {
                        "fast" => ZstdLevel::Fast,
                        "max" => ZstdLevel::Max,
                        _ => ZstdLevel::Balanced,
                    };
                }
                _ => {}
            },
            "security" => match key.as_str() {
                "anonymize_metadata" | "blind" => {
                    spec.anonymize_metadata = parse_bool(val, &key)?;
                }
                "shred_original" | "shred" => spec.shred_original = parse_bool(val, &key)?,
                "shred_passes" => {
                    spec.shred_passes = val.parse::<u8>().unwrap_or(3).clamp(1, 7);
                }
                "max_failed_attempts" => {
                    spec.max_failed_attempts = val.parse::<u8>().unwrap_or(0);
                }
                "expires_in_days" => {
                    spec.expires_in_days = val.parse::<u64>().unwrap_or(0);
                }
                "expires_in_hours" => {
                    spec.expires_in_hours = val.parse::<u64>().unwrap_or(0);
                }
                "shred_on_expiry" => spec.shred_on_expiry = parse_bool(val, &key)?,
                "sign_with" => {
                    let s = unquote(val);
                    if !s.is_empty() {
                        spec.sign_with = Some(s);
                    }
                }
                _ => {}
            },
            "job" => {
                if let Some(ref mut j) = current_job {
                    match key.as_str() {
                        "action" => j.action = unquote(val).to_ascii_lowercase(),
                        "input" => j.input = unquote(val),
                        "output" => j.output = Some(unquote(val)),
                        "allow_extreme_ratio" => j.allow_extreme_ratio = parse_bool(val, &key)?,
                        _ => {}
                    }
                }
            }
            _ => {}
        }
    }

    if let Some(j) = current_job.take() {
        spec.jobs.push(j);
    }

    if spec.jobs.is_empty() {
        return Err(YeCryptError::InvalidFormat(
            "No [[job]] or [job] entries found in .yes file.".into(),
        ));
    }
    for (idx, job) in spec.jobs.iter().enumerate() {
        if job.input.trim().is_empty() {
            return Err(YeCryptError::InvalidFormat(format!(
                "Job #{} is missing 'input'.",
                idx + 1
            )));
        }
    }
    Ok(spec)
}

fn expand_placeholders(s: &str) -> String {
    let now = chrono::Local::now();
    let unix = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);
    s.replace("{{date}}", &now.format("%Y-%m-%d").to_string())
        .replace("{{datetime}}", &now.format("%Y-%m-%d_%H%M%S").to_string())
        .replace("{{timestamp}}", &unix.to_string())
}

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
    let spec = parse_yes_spec(&raw)?;

    let mut recipient_pks = Vec::new();
    let mut first_recipient_id: Option<String> = None;
    if !spec.recipients.is_empty() {
        let kv = KeyVault::load(vault_dir.to_path_buf())?;
        for r in &spec.recipients {
            let rec = super::find_pqc_key(&kv, r)?;
            if first_recipient_id.is_none() {
                first_recipient_id = Some(rec.id.clone());
            }
            recipient_pks.push(rec.public_key_b64);
        }
    }

    let signing_record = if let Some(ref sk) = spec.sign_with {
        let sv = SigningVault::load(vault_dir.to_path_buf())?;
        Some(super::find_signing_key(&sv, sk)?)
    } else {
        None
    };

    let has_encrypt = spec.jobs.iter().any(|j| j.action == "encrypt");
    if has_encrypt && recipient_pks.is_empty() && pass.is_none() && !dry_run {
        return Err(YeCryptError::InvalidKey(
            "Provide [crypto].recipients in the .yes file or pass YEC_PASSPHRASE / --pass.".into(),
        ));
    }

    let key_mode = match spec.mode.as_deref() {
        Some("dual") => KeyMode::DualFactor,
        Some("pqc") => KeyMode::PqcHybrid,
        Some("passphrase") => KeyMode::Passphrase,
        _ => match (!recipient_pks.is_empty(), pass.is_some()) {
            (true, true) => KeyMode::DualFactor,
            (true, false) => KeyMode::PqcHybrid,
            _ => KeyMode::Passphrase,
        },
    };

    let expires_at_unix = if spec.expires_in_days > 0 || spec.expires_in_hours > 0 {
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_secs())
            .unwrap_or(0);
        now + spec.expires_in_days * 86400 + spec.expires_in_hours * 3600
    } else {
        0
    };

    let mut outcomes = Vec::with_capacity(spec.jobs.len());

    for (idx, job) in spec.jobs.iter().enumerate() {
        let input_path = expand_placeholders(&job.input);
        if !Path::new(&input_path).exists() {
            return Err(YeCryptError::InvalidPath(format!(
                "Job #{} input does not exist: {input_path}",
                idx + 1
            )));
        }

        if job.action == "decrypt" {
            let out_dir = job
                .output
                .as_deref()
                .map(expand_placeholders)
                .unwrap_or_else(|| ".".into());
            if dry_run {
                outcomes.push(JobOutcome {
                    index: idx + 1,
                    action: "decrypt".into(),
                    input: input_path,
                    output: out_dir,
                    compression: "auto".into(),
                    signed_path: None,
                    dry_run: true,
                    output_size: None,
                    duration_ms: None,
                });
                continue;
            }
            let res = decrypt_from_binary(
                &DecryptRequest {
                    input_path: input_path.clone(),
                    output_dir: out_dir.clone(),
                    passphrase: pass.clone(),
                    key_id: first_recipient_id.clone(),
                    key_passphrase: key_pass.clone(),
                    keyfile_path: spec.keyfile.clone(),
                    selected_paths: None,
                    allow_extreme_ratio: job.allow_extreme_ratio,
                },
                None,
                |_| {},
            )?;
            outcomes.push(JobOutcome {
                index: idx + 1,
                action: "decrypt".into(),
                input: input_path,
                output: res.restored_path,
                compression: "auto".into(),
                signed_path: None,
                dry_run: false,
                output_size: Some(res.original_size),
                duration_ms: Some(res.duration_ms),
            });
            continue;
        }

        let out_path = job
            .output
            .as_deref()
            .map(expand_placeholders)
            .unwrap_or_else(|| format!("{input_path}.yec"));

        let (effective_algo, comp_reason) = if spec.smart_compress {
            resolve_smart_compression(Path::new(&input_path), spec.compress_algo)
        } else {
            (spec.compress_algo, "Explicit configuration".into())
        };

        if dry_run {
            outcomes.push(JobOutcome {
                index: idx + 1,
                action: "encrypt".into(),
                input: input_path,
                output: out_path.clone(),
                compression: format!("{effective_algo:?} ({comp_reason})"),
                signed_path: signing_record.as_ref().map(|_| format!("{out_path}.yecsig")),
                dry_run: true,
                output_size: None,
                duration_ms: None,
            });
            continue;
        }

        let res = encrypt_to_binary(
            &EncryptRequest {
                input_path: input_path.clone(),
                output_path: out_path.clone(),
                cipher: spec.cipher,
                key_mode,
                kdf_preset: spec.kdf,
                compress: effective_algo != CompressionAlgo::None,
                compression_algo: Some(effective_algo),
                zstd_level: Some(spec.zstd_level),
                passphrase: pass.clone(),
                recipient_public_keys_b64: recipient_pks.clone(),
                keyfile_path: spec.keyfile.clone(),
                shred_original: spec.shred_original,
                shred_passes: spec.shred_passes,
                max_failed_attempts: spec.max_failed_attempts,
                expires_at_unix,
                shred_on_expiry: spec.shred_on_expiry,
                anonymize_metadata: spec.anonymize_metadata,
            },
            |_| {},
        )?;

        let signed_path = if let Some(ref srec) = signing_record {
            let sig_out = format!("{}.yecsig", res.output_path);
            sign_file_hybrid(&res.output_path, &sig_out, srec, key_pass.as_deref())?;
            Some(sig_out)
        } else {
            None
        };

        outcomes.push(JobOutcome {
            index: idx + 1,
            action: "encrypt".into(),
            input: input_path,
            output: res.output_path,
            compression: format!("{effective_algo:?}"),
            signed_path,
            dry_run: false,
            output_size: Some(res.output_size),
            duration_ms: Some(res.duration_ms),
        });
    }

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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_declarative_yes_spec_correctly() {
        let src = r#"
version = 1

[crypto]
cipher = "aes-256-gcm"
kdf = "paranoid"
mode = "pqc"
recipients = ["work-key", "backup-key"]

[compression]
smart = false
algo = "lz4"
level = "max"

[security]
anonymize_metadata = true
shred_original = true
shred_passes = 5
expires_in_days = 14
sign_with = "release-sig"

[[job]]
input = "./src"
output = "./dist/src-{{date}}.yec"
"#;
        let spec = parse_yes_spec(src).expect("should parse .yes spec");
        assert_eq!(spec.cipher, CipherSuite::Aes256Gcm);
        assert_eq!(spec.kdf, KdfPreset::Paranoid);
        assert_eq!(spec.recipients, vec!["work-key", "backup-key"]);
        assert!(!spec.smart_compress);
        assert_eq!(spec.compress_algo, CompressionAlgo::Lz4);
        assert_eq!(spec.zstd_level, ZstdLevel::Max);
        assert!(spec.anonymize_metadata);
        assert!(spec.shred_original);
        assert_eq!(spec.shred_passes, 5);
        assert_eq!(spec.expires_in_days, 14);
        assert_eq!(spec.sign_with.as_deref(), Some("release-sig"));
        assert_eq!(spec.jobs.len(), 1);
        assert_eq!(spec.jobs[0].input, "./src");
    }
}
