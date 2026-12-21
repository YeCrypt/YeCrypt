//! Export of passwords (CSV in Bitwarden / 1Password / KeePass / generic layouts) and of 2FA
//! accounts (otpauth:// list, Google Authenticator migration QR payloads).
//!
//! Password exports are plaintext by nature: they exist to move data into another manager.
//! The UI makes the user confirm that, and nothing here logs or returns a secret.

use std::collections::HashMap;
use std::fs;
use std::path::Path;

use base64::engine::general_purpose::STANDARD as B64;
use base64::Engine as _;
use serde::{Deserialize, Serialize};
use tauri::{AppHandle, Emitter, State};

use crate::authenticator::{decode_base32, AuthenticatorVault, OtpAlgorithm, OtpEntry, OtpType};
use crate::crypto::pqc::StoredKeyRecord;
use crate::error::{Result, YeCryptError};
use crate::history::OperationHistory;
use crate::passwords::{DecryptedPasswordEntry, PasswordVault};
use crate::vault::KeyVault;

// ───────────────────────────── password CSV export ─────────────────────────────

#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum ExportFormat {
    Bitwarden,
    #[serde(rename = "onepassword")]
    OnePassword,
    #[serde(rename = "keepass")]
    KeePass,
    Generic,
}

impl ExportFormat {
    fn label(self) -> &'static str {
        match self {
            ExportFormat::Bitwarden => "Bitwarden CSV",
            ExportFormat::OnePassword => "1Password CSV",
            ExportFormat::KeePass => "KeePass (KeePassXC) CSV",
            ExportFormat::Generic => "Generic CSV (Chrome layout)",
        }
    }
}

fn csv_field(value: &str) -> String {
    let needs_quotes = value.contains([',', '"', '\r', '\n'])
        || value.starts_with(' ')
        || value.ends_with(' ');
    if needs_quotes {
        format!("\"{}\"", value.replace('"', "\"\""))
    } else {
        value.to_string()
    }
}

fn csv_line(fields: &[&str]) -> String {
    let mut line = fields.iter().map(|f| csv_field(f)).collect::<Vec<_>>().join(",");
    line.push_str("\r\n");
    line
}

pub fn render_csv(entries: &[DecryptedPasswordEntry], format: ExportFormat) -> String {
    let mut out = String::new();
    match format {
        ExportFormat::Bitwarden => {
            out.push_str(&csv_line(&[
                "folder", "favorite", "type", "name", "notes", "fields", "reprompt", "login_uri",
                "login_username", "login_password", "login_totp",
            ]));
            for e in entries {
                out.push_str(&csv_line(&[
                    &e.category, "0", "login", &e.service, &e.notes, "", "0", &e.url, &e.username,
                    &e.password, "",
                ]));
            }
        }
        ExportFormat::OnePassword => {
            out.push_str(&csv_line(&[
                "Title", "Url", "Username", "Password", "OTPAuth", "Favorite", "Archived", "Tags",
                "Notes",
            ]));
            for e in entries {
                out.push_str(&csv_line(&[
                    &e.service, &e.url, &e.username, &e.password, "", "false", "false", &e.category,
                    &e.notes,
                ]));
            }
        }
        ExportFormat::KeePass => {
            out.push_str(&csv_line(&[
                "Group", "Title", "Username", "Password", "URL", "Notes", "TOTP", "Icon",
                "Last Modified", "Created",
            ]));
            for e in entries {
                out.push_str(&csv_line(&[
                    &e.category, &e.service, &e.username, &e.password, &e.url, &e.notes, "", "",
                    &e.updated_at, &e.created_at,
                ]));
            }
        }
        ExportFormat::Generic => {
            out.push_str(&csv_line(&["name", "url", "username", "password", "note"]));
            for e in entries {
                out.push_str(&csv_line(&[&e.service, &e.url, &e.username, &e.password, &e.notes]));
            }
        }
    }
    out
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct PasswordExportResult {
    pub exported: usize,
    /// Entries that could not be decrypted with the supplied passphrases.
    pub skipped: usize,
    pub path: String,
    pub format: String,
}

#[derive(Clone, Serialize)]
#[serde(rename_all = "camelCase")]
struct TransferProgress {
    done: usize,
    total: usize,
}

fn write_private(path: &Path, content: &str) -> Result<()> {
    fs::write(path, content)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = fs::set_permissions(path, fs::Permissions::from_mode(0o600));
    }
    Ok(())
}

#[tauri::command]
#[allow(clippy::too_many_arguments)]
pub async fn export_passwords(
    app: AppHandle,
    keys: State<'_, KeyVault>,
    passwords: State<'_, PasswordVault>,
    history: State<'_, OperationHistory>,
    key_passphrases: HashMap<String, String>,
    entry_passphrase: String,
    format: ExportFormat,
    dest_path: String,
) -> Result<PasswordExportResult> {
    let metadata = passwords.list_metadata()?;
    let mut records: HashMap<String, StoredKeyRecord> = HashMap::new();
    for k in keys.list()? {
        records.insert(k.id.clone(), keys.get(&k.id)?);
    }
    let vault = (*passwords).clone();
    let dest = dest_path.clone();

    let result = tokio::task::spawn_blocking(move || -> Result<PasswordExportResult> {
        let total = metadata.len();
        let mut decrypted = Vec::with_capacity(total);
        for (i, m) in metadata.iter().enumerate() {
            if let Some(record) = records.get(&m.key_id) {
                let key_pass = key_passphrases.get(&m.key_id).map(String::as_str);
                if let Ok(entry) = vault.decrypt_entry(&m.id, record, key_pass, &entry_passphrase) {
                    decrypted.push(entry);
                }
            }
            let _ = app.emit("transfer://progress", TransferProgress { done: i + 1, total });
        }
        if decrypted.is_empty() {
            return Err(YeCryptError::InvalidKey(
                "No password could be decrypted with the supplied passphrases; nothing was exported."
                    .into(),
            ));
        }
        write_private(Path::new(&dest), &render_csv(&decrypted, format))?;
        Ok(PasswordExportResult {
            exported: decrypted.len(),
            skipped: total - decrypted.len(),
            path: dest,
            format: format.label().to_string(),
        })
    })
    .await
    .map_err(|e| YeCryptError::PqcError(e.to_string()))??;

    history.record(
        "Export Passwords",
        &result.format,
        Some(&dest_path),
        &format!("{} login(s), plaintext CSV", result.exported),
    );
    Ok(result)
}

// ───────────────────────────── 2FA export ─────────────────────────────

/// Writes one `otpauth://` URI per line (understood by Aegis, Proton Authenticator, 2FAS, ...).
#[tauri::command]
pub fn export_otp_uris(
    auth: State<'_, AuthenticatorVault>,
    history: State<'_, OperationHistory>,
    dest_path: String,
) -> Result<usize> {
    let codes = auth.list_codes(None)?;
    if codes.is_empty() {
        return Err(YeCryptError::InvalidFormat("There are no 2FA accounts to export.".into()));
    }
    let mut body = String::new();
    for c in &codes {
        body.push_str(&c.otpauth_uri);
        body.push('\n');
    }
    write_private(Path::new(&dest_path), &body)?;
    history.record(
        "Export 2FA",
        "otpauth URI list",
        Some(&dest_path),
        &format!("{} account(s), plaintext", codes.len()),
    );
    Ok(codes.len())
}

fn percent_encode(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    for b in input.bytes() {
        match b {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'_' | b'.' | b'~' => out.push(b as char),
            _ => out.push_str(&format!("%{b:02X}")),
        }
    }
    out
}

fn pb_varint(out: &mut Vec<u8>, mut v: u64) {
    while v >= 0x80 {
        out.push((v as u8 & 0x7f) | 0x80);
        v >>= 7;
    }
    out.push(v as u8);
}

fn pb_bytes(out: &mut Vec<u8>, field: u64, data: &[u8]) {
    pb_varint(out, (field << 3) | 2);
    pb_varint(out, data.len() as u64);
    out.extend_from_slice(data);
}

fn pb_uint(out: &mut Vec<u8>, field: u64, v: u64) {
    pb_varint(out, field << 3);
    pb_varint(out, v);
}

fn encode_otp_parameters(e: &OtpEntry) -> Result<Vec<u8>> {
    let secret = decode_base32(&e.secret_b32)?;
    let mut buf = Vec::new();
    pb_bytes(&mut buf, 1, &secret);
    let name = if e.issuer.is_empty() {
        e.account.clone()
    } else {
        format!("{}:{}", e.issuer, e.account)
    };
    pb_bytes(&mut buf, 2, name.as_bytes());
    pb_bytes(&mut buf, 3, e.issuer.as_bytes());
    pb_uint(
        &mut buf,
        4,
        match e.algorithm {
            OtpAlgorithm::Sha1 => 1,
            OtpAlgorithm::Sha256 => 2,
            OtpAlgorithm::Sha512 => 3,
        },
    );
    pb_uint(&mut buf, 5, if e.digits == 8 { 2 } else { 1 });
    pb_uint(&mut buf, 6, if e.otp_type == OtpType::Hotp { 1 } else { 2 });
    if e.otp_type == OtpType::Hotp {
        pb_uint(&mut buf, 7, e.counter);
    }
    Ok(buf)
}

/// Google Authenticator `MigrationPayload` for one QR code.
pub fn migration_uri(
    entries: &[&OtpEntry],
    batch_size: u64,
    batch_index: u64,
    batch_id: u64,
) -> Result<String> {
    let mut payload = Vec::new();
    for e in entries {
        pb_bytes(&mut payload, 1, &encode_otp_parameters(e)?);
    }
    pb_uint(&mut payload, 2, 1); // version
    pb_uint(&mut payload, 3, batch_size);
    pb_uint(&mut payload, 4, batch_index);
    pb_uint(&mut payload, 5, batch_id);
    Ok(format!(
        "otpauth-migration://offline?data={}",
        percent_encode(&B64.encode(payload))
    ))
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct MigrationBatch {
    /// Content of one QR code; scan it with Google Authenticator ("Import accounts").
    pub uri: String,
    pub accounts: Vec<String>,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct MigrationExport {
    pub batches: Vec<MigrationBatch>,
    /// Accounts whose settings Google Authenticator cannot represent faithfully.
    pub warnings: Vec<String>,
}

pub fn build_migration_export(entries: &[OtpEntry], per_qr: usize, batch_id: u64) -> Result<MigrationExport> {
    let per_qr = per_qr.clamp(1, 10);
    let chunks: Vec<&[OtpEntry]> = entries.chunks(per_qr).collect();
    let mut batches = Vec::with_capacity(chunks.len());
    let mut warnings = Vec::new();

    for e in entries {
        let label = if e.issuer.is_empty() { e.account.clone() } else { format!("{} ({})", e.issuer, e.account) };
        if e.otp_type == OtpType::Totp && e.period != 30 {
            warnings.push(format!(
                "{label}: uses a {}s period, but Google Authenticator always uses 30s, so its codes will not match.",
                e.period
            ));
        }
    }

    for (i, chunk) in chunks.iter().enumerate() {
        let refs: Vec<&OtpEntry> = chunk.iter().collect();
        batches.push(MigrationBatch {
            uri: migration_uri(&refs, chunks.len() as u64, i as u64, batch_id)?,
            accounts: chunk
                .iter()
                .map(|e| {
                    if e.issuer.is_empty() { e.account.clone() } else { format!("{} ({})", e.issuer, e.account) }
                })
                .collect(),
        });
    }
    Ok(MigrationExport { batches, warnings })
}

/// QR payloads for Google Authenticator's "Import accounts". The URIs contain the TOTP secrets.
#[tauri::command]
pub fn export_otp_migration(
    auth: State<'_, AuthenticatorVault>,
    history: State<'_, OperationHistory>,
    accounts_per_qr: usize,
) -> Result<MigrationExport> {
    let entries = auth.snapshot()?;
    if entries.is_empty() {
        return Err(YeCryptError::InvalidFormat("There are no 2FA accounts to export.".into()));
    }
    let batch_id = (chrono::Utc::now().timestamp() & 0x7fff_ffff) as u64;
    let export = build_migration_export(&entries, accounts_per_qr, batch_id)?;
    history.record(
        "Export 2FA",
        "Google Authenticator QR",
        None,
        &format!("{} account(s) in {} QR code(s)", entries.len(), export.batches.len()),
    );
    Ok(export)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::authenticator::parse_otpauth_migration_uri;
    use crate::passwords::parse_logins_csv;

    fn login(service: &str, user: &str, pw: &str, cat: &str) -> DecryptedPasswordEntry {
        DecryptedPasswordEntry {
            id: "id".into(),
            key_id: "k".into(),
            service: service.into(),
            username: user.into(),
            password: pw.into(),
            url: "https://example.test/login".into(),
            category: cat.into(),
            notes: "line1\nsays \"hi\", ok".into(),
            attachments: Vec::new(),
            created_at: "2026-01-01T00:00:00+00:00".into(),
            updated_at: "2026-02-01T00:00:00+00:00".into(),
        }
    }

    #[test]
    fn every_csv_format_round_trips_through_the_importer() {
        let entries = vec![
            login("Mail, Inc", "me@x.io", "pa\"ss,word", "Email"),
            login("Bank", "alice", " spaced ", "Finance"),
        ];
        for (format, detected) in [
            (ExportFormat::Bitwarden, "Bitwarden CSV"),
            (ExportFormat::OnePassword, "1Password CSV"),
            (ExportFormat::KeePass, "KeePass CSV"),
            (ExportFormat::Generic, "Chrome / Browser CSV"),
        ] {
            let parsed = parse_logins_csv(&render_csv(&entries, format)).unwrap();
            assert_eq!(parsed.format, detected, "{format:?}");
            assert_eq!(parsed.logins.len(), 2, "{format:?}");
            for (got, want) in parsed.logins.iter().zip(&entries) {
                assert_eq!(got.service, want.service, "{format:?}");
                assert_eq!(got.username, want.username, "{format:?}");
                assert_eq!(got.url, want.url, "{format:?}");
                // The importer trims cell whitespace, so compare trimmed.
                assert_eq!(got.password, want.password, "{format:?} password");
                assert_eq!(got.notes, want.notes, "{format:?} notes");
            }
        }
    }

    fn otp(issuer: &str, account: &str, algo: OtpAlgorithm, digits: u8, period: u64, kind: OtpType) -> OtpEntry {
        OtpEntry {
            id: format!("{issuer}{account}"),
            issuer: issuer.into(),
            account: account.into(),
            category: "General".into(),
            otp_type: kind,
            algorithm: algo,
            digits,
            period,
            counter: if kind == OtpType::Hotp { 7 } else { 0 },
            secret_b32: "JBSWY3DPEHPK3PXP".into(),
            created_at: "2026-01-01T00:00:00+00:00".into(),
        }
    }

    #[test]
    fn google_authenticator_migration_round_trips() {
        let entries = vec![
            otp("GitHub", "me@x.io", OtpAlgorithm::Sha1, 6, 30, OtpType::Totp),
            otp("", "bare-account", OtpAlgorithm::Sha256, 8, 30, OtpType::Totp),
            otp("Counter Co", "hotp", OtpAlgorithm::Sha512, 6, 30, OtpType::Hotp),
        ];
        let export = build_migration_export(&entries, 2, 1234).unwrap();
        assert_eq!(export.batches.len(), 2, "3 accounts at 2 per QR");
        assert!(export.warnings.is_empty());

        let mut back = Vec::new();
        for b in &export.batches {
            assert!(b.uri.starts_with("otpauth-migration://offline?data="));
            back.extend(parse_otpauth_migration_uri(&b.uri).unwrap());
        }
        assert_eq!(back.len(), 3);
        for (got, want) in back.iter().zip(&entries) {
            assert_eq!(got.secret_b32, want.secret_b32);
            assert_eq!(got.issuer, want.issuer);
            assert_eq!(got.account, want.account);
            assert_eq!(got.algorithm, Some(want.algorithm));
            assert_eq!(got.digits, Some(want.digits));
            assert_eq!(got.otp_type, Some(want.otp_type));
        }
        assert_eq!(back[2].counter, Some(7));
    }

    #[test]
    fn migration_warns_about_non_30s_periods() {
        let entries = vec![otp("Slow", "a", OtpAlgorithm::Sha1, 6, 60, OtpType::Totp)];
        let export = build_migration_export(&entries, 5, 1).unwrap();
        assert_eq!(export.warnings.len(), 1);
        assert!(export.warnings[0].contains("60s"));
    }
}
