use std::env;
use std::path::{Path, PathBuf};
use std::process;

use yecrypt_lib::audit::record_backup_timestamp;
use yecrypt_lib::authenticator::AuthenticatorVault;
use yecrypt_lib::backup::export_full_backup;
use yecrypt_lib::crypto::container::{decrypt_from_binary, encrypt_to_binary, inspect_binary};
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
    --zstd <fast|balanced|max|deflate|none>  Compression (default: balanced)
    --blind                   Anonymize internal name and zero timestamps
    --shred                   Shred original source after encryption (3-pass)
    --expire-hours <hours>    Time-locked expiration deadline in hours

  decrypt <input.yec>   Decrypt and authenticate a .yec container
    -o, --output <dir>        Destination folder (default: current directory)
    -p, --pass <passphrase>   Container passphrase
    -k, --key <id|label>      PQC private key ID, label, or fingerprint prefix
    --key-pass <pass>         Private key unlock passphrase
    --keyfile <path>          Optional 3FA physical keyfile

  inspect <input.yec>   Inspect unencrypted YECR header & recipients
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
  license-keygen <out>  Generate a YeDawa Ed25519 vendor signing keypair
  license-issue         Issue a signed offline YeDawa license key (YEDW1...)
    --vendor-key <path>       Vendor signing key JSON (required)
    --tier <Personal|Pro|Business>  License tier (default: Pro)
    --holder <name>           License holder name (required)
    --email <email>           License holder email
    --seats <n>               Number of seats (default: 1)
    --days <n>                Validity in days, 0 = lifetime (default: 0)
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
                    "--zstd" => {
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
                            _ => {
                                compression_algo = CompressionAlgo::Zstd;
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

            let mut j = 0;
            while j < sub_args.len() {
                match sub_args[j].as_str() {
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

            let res = export_full_backup(&kv, &sv, &nv, &av, &pv, &ev, &dest_path, &pw)?;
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
}
