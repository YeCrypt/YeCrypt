//! Vault integrity check: reads every vault file and says which are intact, damaged, tampered
//! with or still locked, and compares the vault with a backup so you can see what a restore
//! would bring back.
//!
//! Nothing here changes the vault. Restoring is the existing backup import (merge mode).

use std::fs;
use std::path::Path;

use serde::Serialize;
use serde_json::Value;
use tauri::State;

use crate::backup::{build_payload, decrypt_backup_bytes, VaultBackupPayload};
use crate::error::{Result, YeCryptError};

/// Which part of a backup holds the contents of each vault file.
fn backup_category(file: &str) -> Option<&'static str> {
    Some(match file {
        "vault_keys.json" => "PQC keys",
        "signing_keys.json" => "Signing keys",
        "secure_notes.json" => "Secure notes",
        "passwords_vault.json" => "Passwords",
        "env_vault.json" => ".env entries",
        "authenticator_vault.json" => "2FA codes",
        _ => return None,
    })
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct IntegrityFile {
    pub name: String,
    pub size: u64,
    pub encrypted: bool,
    /// "ok", "corrupt", "locked", "plaintext" (should be encrypted) or "warning".
    pub status: String,
    pub detail: String,
    /// Where a backup would bring this file's content back from, when it can.
    pub restorable_from_backup: Option<String>,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct IntegrityReport {
    pub checked_at: String,
    pub at_rest_enabled: bool,
    pub key_loaded: bool,
    pub files: Vec<IntegrityFile>,
    pub leftovers: Vec<String>,
    pub ok: usize,
    pub problems: usize,
    pub locked: usize,
}

fn entry_count(v: &Value) -> Option<usize> {
    match v {
        Value::Array(a) => Some(a.len()),
        Value::Object(o) => o
            .values()
            .find_map(|x| x.as_array().map(Vec::len))
            .or(Some(o.len())),
        _ => None,
    }
}

fn check_file(dir: &Path, name: &str, at_rest: bool, key_loaded: bool) -> Option<IntegrityFile> {
    let path = dir.join(name);
    if !path.is_file() {
        return None;
    }
    let raw = match fs::read(&path) {
        Ok(r) => r,
        Err(e) => {
            return Some(IntegrityFile {
                name: name.into(),
                size: 0,
                encrypted: false,
                status: "corrupt".into(),
                detail: format!("Can't be read: {e}"),
                restorable_from_backup: backup_category(name).map(String::from),
            })
        }
    };
    let size = raw.len() as u64;
    let encrypted = crate::at_rest::looks_encrypted(&raw);
    let restorable = backup_category(name).map(String::from);
    let mk = |status: &str, detail: String| IntegrityFile {
        name: name.into(),
        size,
        encrypted,
        status: status.into(),
        detail,
        restorable_from_backup: if status == "corrupt" { restorable.clone() } else { None },
    };

    if encrypted && !key_loaded {
        return Some(mk("locked", "Encrypted; unlock the vault to check its contents.".into()));
    }
    let plain = match crate::at_rest::read(&path) {
        Ok(p) => p,
        Err(e) => {
            let detail = if encrypted {
                "Fails authentication: the file was damaged or changed after it was written.".to_string()
            } else {
                format!("Can't be read: {e}")
            };
            return Some(mk("corrupt", detail));
        }
    };

    if name.ends_with(".key") {
        let text = String::from_utf8_lossy(&plain);
        let ok = plain.len() == 32 || (text.trim().len() == 44 && text.trim().ends_with('='));
        return Some(if ok {
            mk("ok", "Key file has the expected size.".into())
        } else {
            mk("corrupt", format!("Key file is {} bytes, expected 32.", plain.len()))
        });
    }

    match serde_json::from_slice::<Value>(&plain) {
        Err(e) => Some(mk("corrupt", format!("Not valid JSON ({e}). Loading it would start from an empty list."))),
        Ok(v) => {
            if at_rest && !encrypted {
                return Some(mk(
                    "plaintext",
                    "Readable without the key although encryption at rest is on (an interrupted migration). Unlock once to finish it.".into(),
                ));
            }
            let detail = match entry_count(&v) {
                Some(n) => format!("{n} item{}", if n == 1 { "" } else { "s" }),
                None => "Parsed".into(),
            };
            Some(mk("ok", detail))
        }
    }
}

pub fn check_vault(dir: &Path) -> IntegrityReport {
    let at_rest = crate::at_rest::is_enabled(dir);
    let key_loaded = !at_rest || crate::at_rest::is_unlocked(dir);

    let mut files = Vec::new();
    if at_rest {
        files.push(match crate::at_rest::envelope_kinds(dir) {
            Ok(kinds) => IntegrityFile {
                name: "vault_envelope.json".into(),
                size: fs::metadata(dir.join("vault_envelope.json")).map(|m| m.len()).unwrap_or(0),
                encrypted: false,
                status: "ok".into(),
                detail: format!("Vault key wrapped for: {}", kinds.join(", ")),
                restorable_from_backup: None,
            },
            Err(e) => IntegrityFile {
                name: "vault_envelope.json".into(),
                size: 0,
                encrypted: false,
                status: "corrupt".into(),
                detail: format!("{e}. Without it the encrypted files can't be opened; restore it from a copy of the vault folder."),
                restorable_from_backup: None,
            },
        });
    }
    if let Some(f) = fs::read(dir.join("master_lock.json")).ok().map(|raw| {
        let ok = serde_json::from_slice::<Value>(&raw)
            .map(|v| v.get("hash_b64").is_some() || v.get("enabled").is_some())
            .unwrap_or(false);
        IntegrityFile {
            name: "master_lock.json".into(),
            size: raw.len() as u64,
            encrypted: false,
            status: if ok { "ok" } else { "corrupt" }.into(),
            detail: if ok { "Master Lock settings".into() } else { "Not valid Master Lock settings".into() },
            restorable_from_backup: None,
        }
    }) {
        files.push(f);
    }
    for name in crate::at_rest::PROTECTED_FILES {
        if let Some(f) = check_file(dir, name, at_rest, key_loaded) {
            files.push(f);
        }
    }

    // Half-written temporary files left by a crash.
    let leftovers: Vec<String> = fs::read_dir(dir)
        .map(|rd| {
            rd.filter_map(|e| e.ok())
                .map(|e| e.file_name().to_string_lossy().into_owned())
                .filter(|n| n.ends_with(".json.tmp") || n.ends_with(".key.tmp"))
                .collect()
        })
        .unwrap_or_default();

    let ok = files.iter().filter(|f| f.status == "ok").count();
    let locked = files.iter().filter(|f| f.status == "locked").count();
    let problems = files.iter().filter(|f| matches!(f.status.as_str(), "corrupt" | "plaintext")).count()
        + usize::from(!leftovers.is_empty());

    IntegrityReport {
        checked_at: chrono::Utc::now().to_rfc3339(),
        at_rest_enabled: at_rest,
        key_loaded,
        files,
        leftovers,
        ok,
        problems,
        locked,
    }
}

// ───────────────────────────── backup comparison ─────────────────────────────

#[derive(Debug, Clone, Serialize, PartialEq)]
#[serde(rename_all = "camelCase")]
pub struct CategoryDiff {
    pub category: String,
    pub in_backup: usize,
    pub in_vault: usize,
    /// In the backup but not in the vault: a merge restore would bring these back.
    pub missing_in_vault: usize,
    /// Only in the vault: created after the backup.
    pub only_in_vault: usize,
    /// In both, but the backup holds an older or newer saved version.
    pub changed: usize,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct BackupComparison {
    pub exported_at: String,
    pub categories: Vec<CategoryDiff>,
    pub restorable: usize,
    pub identical: bool,
}

fn index(v: &Value) -> Vec<(String, String)> {
    v.as_array()
        .map(|a| {
            a.iter()
                .filter_map(|x| {
                    let id = x.get("id")?.as_str()?.to_string();
                    let ver = x
                        .get("updated_at")
                        .or_else(|| x.get("updatedAt"))
                        .or_else(|| x.get("created_at"))
                        .and_then(Value::as_str)
                        .unwrap_or("")
                        .to_string();
                    Some((id, ver))
                })
                .collect()
        })
        .unwrap_or_default()
}

pub fn compare_payloads(backup: &VaultBackupPayload, current: &VaultBackupPayload) -> Result<BackupComparison> {
    let b = serde_json::to_value(backup).map_err(|e| YeCryptError::Serialization(e.to_string()))?;
    let c = serde_json::to_value(current).map_err(|e| YeCryptError::Serialization(e.to_string()))?;
    let cats = [
        ("pqc_keys", "PQC keys"),
        ("signing_keys", "Signing keys"),
        ("secure_notes", "Secure notes"),
        ("otp_entries", "2FA codes"),
        ("password_entries", "Passwords"),
        ("env_entries", ".env entries"),
    ];
    let mut out = Vec::new();
    for (field, label) in cats {
        let bi = index(&b[field]);
        let ci = index(&c[field]);
        let missing = bi.iter().filter(|(id, _)| !ci.iter().any(|(cid, _)| cid == id)).count();
        let only = ci.iter().filter(|(id, _)| !bi.iter().any(|(bid, _)| bid == id)).count();
        let changed = bi
            .iter()
            .filter(|(id, ver)| ci.iter().any(|(cid, cver)| cid == id && cver != ver))
            .count();
        out.push(CategoryDiff {
            category: label.into(),
            in_backup: bi.len(),
            in_vault: ci.len(),
            missing_in_vault: missing,
            only_in_vault: only,
            changed,
        });
    }
    let restorable = out.iter().map(|d| d.missing_in_vault).sum();
    let identical = out.iter().all(|d| d.missing_in_vault == 0 && d.only_in_vault == 0 && d.changed == 0);
    Ok(BackupComparison {
        exported_at: backup.exported_at.clone(),
        categories: out,
        restorable,
        identical,
    })
}

#[tauri::command]
pub fn verify_vault_integrity(paths: State<'_, crate::ActiveVaultPaths>) -> IntegrityReport {
    check_vault(&paths.active_dir)
}

/// Opens a backup (without touching the vault) and says how it differs from the vault right now.
#[tauri::command]
pub async fn compare_backup_with_vault(
    vault: State<'_, crate::vault::KeyVault>,
    signing: State<'_, crate::crypto::signatures::SigningVault>,
    notes: State<'_, crate::notes::NotesVault>,
    auth: State<'_, crate::authenticator::AuthenticatorVault>,
    passwords: State<'_, crate::passwords::PasswordVault>,
    envs: State<'_, crate::env_vault::EnvVault>,
    files: State<'_, crate::file_vault::FileVault>,
    src_path: String,
    passphrase: String,
) -> Result<BackupComparison> {
    let current = build_payload(&vault, &signing, &notes, &auth, &passwords, &envs, &files)?;
    tokio::task::spawn_blocking(move || {
        let raw = fs::read(&src_path)?;
        let backup = decrypt_backup_bytes(&raw, &passphrase)?;
        compare_payloads(&backup, &current)
    })
    .await
    .map_err(|e| YeCryptError::PqcError(e.to_string()))?
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::PathBuf;

    fn temp_dir(tag: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!("yec-integrity-{tag}-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        dir
    }

    fn status<'a>(r: &'a IntegrityReport, name: &str) -> &'a IntegrityFile {
        r.files.iter().find(|f| f.name == name).unwrap_or_else(|| panic!("{name} missing"))
    }

    #[test]
    fn plain_vault_reports_ok_and_catches_invalid_json() {
        let dir = temp_dir("plain");
        fs::write(dir.join("vault_keys.json"), "[1,2,3]").unwrap();
        fs::write(dir.join("passwords_vault.json"), "[{\"id\":\"a\"}").unwrap(); // truncated
        fs::write(dir.join("rotation_policy.json"), "{\"a\":1}").unwrap();
        fs::write(dir.join("cloud_sync.key"), [7u8; 32]).unwrap();
        fs::write(dir.join("authenticator_vault.key"), [7u8; 5]).unwrap();
        fs::write(dir.join("env_vault.json.tmp"), "half").unwrap();

        let r = check_vault(&dir);
        assert_eq!(status(&r, "vault_keys.json").status, "ok");
        assert_eq!(status(&r, "vault_keys.json").detail, "3 items");
        let pw = status(&r, "passwords_vault.json");
        assert_eq!(pw.status, "corrupt");
        assert_eq!(pw.restorable_from_backup.as_deref(), Some("Passwords"));
        assert_eq!(status(&r, "cloud_sync.key").status, "ok");
        assert_eq!(status(&r, "authenticator_vault.key").status, "corrupt");
        assert_eq!(r.leftovers, vec!["env_vault.json.tmp"]);
        assert_eq!(r.problems, 3);
        assert!(!r.at_rest_enabled && r.key_loaded);
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn encrypted_vault_detects_tampering_and_reports_locked() {
        let dir = temp_dir("enc");
        crate::at_rest::write(&dir.join("vault_keys.json"), b"[1]").unwrap();
        crate::at_rest::write(&dir.join("secure_notes.json"), b"[]").unwrap();
        crate::at_rest::enroll(&dir, "correct horse battery").unwrap();

        let r = check_vault(&dir);
        assert_eq!(status(&r, "vault_envelope.json").status, "ok");
        assert!(status(&r, "vault_envelope.json").detail.contains("passphrase"));
        assert_eq!(status(&r, "vault_keys.json").status, "ok");
        assert!(status(&r, "vault_keys.json").encrypted);
        assert_eq!(r.problems, 0);

        // Flip a byte inside one encrypted file.
        let p = dir.join("secure_notes.json");
        let mut bytes = fs::read(&p).unwrap();
        let last = bytes.len() - 1;
        bytes[last] ^= 0x55;
        fs::write(&p, bytes).unwrap();
        let r = check_vault(&dir);
        assert_eq!(status(&r, "secure_notes.json").status, "corrupt");
        assert!(status(&r, "secure_notes.json").detail.contains("authentication"));
        assert_eq!(status(&r, "secure_notes.json").restorable_from_backup.as_deref(), Some("Secure notes"));
        assert_eq!(status(&r, "vault_keys.json").status, "ok", "other files unaffected");

        // A plaintext file in an encrypted vault is flagged.
        fs::write(dir.join("rotation_policy.json"), "{}").unwrap();
        assert_eq!(status(&check_vault(&dir), "rotation_policy.json").status, "plaintext");

        // Without the key nothing can be judged, and nothing is called corrupt by mistake.
        crate::at_rest::lock_memory(&dir);
        let r = check_vault(&dir);
        assert!(!r.key_loaded);
        assert_eq!(status(&r, "vault_keys.json").status, "locked");
        assert_eq!(status(&r, "secure_notes.json").status, "locked");
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn damaged_envelope_is_reported() {
        let dir = temp_dir("env");
        crate::at_rest::enroll(&dir, "correct horse battery").unwrap();
        fs::write(dir.join("vault_envelope.json"), "{ broken").unwrap();
        let r = check_vault(&dir);
        assert_eq!(status(&r, "vault_envelope.json").status, "corrupt");
        let _ = fs::remove_dir_all(&dir);
    }

    fn pw(id: &str, updated: &str) -> crate::passwords::EncryptedPasswordRecord {
        crate::passwords::EncryptedPasswordRecord {
            id: id.into(),
            key_id: "k".into(),
            created_at: "2026-01-01T00:00:00Z".into(),
            updated_at: updated.into(),
            ml_kem_ct_b64: String::new(),
            ephemeral_x25519_pk_b64: String::new(),
            salt_b64: String::new(),
            nonce_b64: String::new(),
            ciphertext_b64: String::new(),
            history: Vec::new(),
        }
    }

    fn payload(passwords: Vec<crate::passwords::EncryptedPasswordRecord>) -> VaultBackupPayload {
        VaultBackupPayload {
            version: 1,
            exported_at: "2026-12-01T00:00:00Z".into(),
            pqc_keys: vec![],
            signing_keys: vec![],
            secure_notes: vec![],
            otp_entries: vec![],
            password_entries: passwords,
            env_entries: vec![],
            file_entries: vec![],
        }
    }

    #[test]
    fn compares_a_backup_with_the_vault() {
        let backup = payload(vec![pw("a", "1"), pw("b", "1"), pw("c", "1")]);
        let vault = payload(vec![pw("a", "1"), pw("b", "2"), pw("d", "1")]);
        let r = compare_payloads(&backup, &vault).unwrap();
        let d = r.categories.iter().find(|d| d.category == "Passwords").unwrap();
        assert_eq!((d.in_backup, d.in_vault), (3, 3));
        assert_eq!((d.missing_in_vault, d.only_in_vault, d.changed), (1, 1, 1));
        assert_eq!(r.restorable, 1);
        assert!(!r.identical);

        let same = compare_payloads(&backup, &payload(vec![pw("a", "1"), pw("b", "1"), pw("c", "1")])).unwrap();
        assert!(same.identical && same.restorable == 0);
    }
}
