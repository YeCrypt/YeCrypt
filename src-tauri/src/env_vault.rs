use std::fs;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};

use base64::{engine::general_purpose::STANDARD as B64, Engine as _};
use chacha20poly1305::{
    aead::{Aead, KeyInit, Payload},
    XChaCha20Poly1305, XNonce,
};
use hkdf::SimpleHkdf;
use rand::rngs::SysRng;
use rand_core::{Rng as _, UnwrapErr};
use serde::{Deserialize, Serialize};
use sha3::Sha3_512;
use walkdir::{DirEntry, WalkDir};
use zeroize::Zeroizing;

use crate::crypto::kdf::derive_argon2id;
use crate::crypto::pqc::{hybrid_decapsulate, hybrid_encapsulate, StoredKeyRecord};
use crate::crypto::shredder::shred_path;
use crate::error::{Result, YeCryptError};

#[derive(Debug, Clone, Serialize, Deserialize)]
struct PlainEnvPayload {
    project_name: String,
    environment: String,
    source_path: String,
    content: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct EncryptedEnvRecord {
    pub id: String,
    pub key_id: String,
    pub created_at: String,
    pub updated_at: String,
    pub ml_kem_ct_b64: String,
    pub ephemeral_x25519_pk_b64: String,
    pub salt_b64: String,
    pub nonce_b64: String,
    pub ciphertext_b64: String,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct EnvEntryMetadata {
    pub id: String,
    pub key_id: String,
    pub created_at: String,
    pub updated_at: String,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct DecryptedEnvEntry {
    pub id: String,
    pub key_id: String,
    pub project_name: String,
    pub environment: String,
    pub source_path: String,
    pub content: String,
    pub created_at: String,
    pub updated_at: String,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct EnvScanItem {
    pub path: String,
    pub project_name: String,
    pub environment: String,
    pub file_name: String,
    pub file_size: u64,
    pub var_count: usize,
    pub sensitive_keys: Vec<String>,
    pub is_template: bool,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct HardcodedSecretFinding {
    pub file_path: String,
    pub relative_path: String,
    pub line_number: usize,
    pub line_content: String,
    pub rule: String,
    pub severity: String,
    pub variable_hint: String,
    pub masked_preview: String,
    pub extracted_value: String,
}

#[derive(Clone)]
pub struct EnvVault {
    file_path: PathBuf,
    records: Arc<Mutex<Vec<EncryptedEnvRecord>>>,
}

fn derive_env_entry_key(
    ml_kem_ss: &[u8; 32],
    x25519_ss: &[u8; 32],
    passphrase_key: Option<&[u8; 32]>,
    entry_id: &str,
) -> Result<Zeroizing<[u8; 32]>> {
    let mut ikm = Zeroizing::new(Vec::with_capacity(96));
    ikm.extend_from_slice(ml_kem_ss);
    ikm.extend_from_slice(x25519_ss);
    if let Some(pk) = passphrase_key {
        ikm.extend_from_slice(pk);
    }

    let hk = SimpleHkdf::<Sha3_512>::new(Some(b"YeCrypt-EnvVault-v1"), &ikm);
    let mut key = Zeroizing::new([0u8; 32]);
    hk.expand(entry_id.as_bytes(), &mut *key)
        .map_err(|e| YeCryptError::KdfError(e.to_string()))?;
    Ok(key)
}

fn is_ignored_dir(entry: &DirEntry) -> bool {
    if !entry.file_type().is_dir() {
        return false;
    }
    let name = entry.file_name().to_string_lossy();
    matches!(
        name.as_ref(),
        "node_modules" | "target" | ".git" | "dist" | "build" | ".next" | "venv" | ".venv" | "__pycache__"
    )
}

fn infer_env_name(file_name: &str) -> (&'static str, bool) {
    let lower = file_name.to_ascii_lowercase();
    if lower.contains("example") || lower.contains("sample") || lower.contains("template") {
        return ("Template", true);
    }
    if lower.contains("prod") {
        return ("Production", false);
    }
    if lower.contains("stag") {
        return ("Staging", false);
    }
    if lower.contains("dev") {
        return ("Development", false);
    }
    if lower.contains("test") {
        return ("Test", false);
    }
    if lower.contains("local") {
        return ("Local", false);
    }
    ("Default", false)
}

fn inspect_env_content(raw: &str) -> (usize, Vec<String>) {
    let mut count = 0usize;
    let mut sensitive = Vec::new();
    for line in raw.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        let cleaned = trimmed.strip_prefix("export ").unwrap_or(trimmed);
        if let Some((k, v)) = cleaned.split_once('=') {
            let key = k.trim();
            if key.is_empty() {
                continue;
            }
            count += 1;
            let val = v.trim();
            if val.is_empty() || val == "\"\"" || val == "''" {
                continue;
            }
            let upper = key.to_ascii_uppercase();
            let is_sensitive = [
                "KEY",
                "SECRET",
                "TOKEN",
                "PASS",
                "PWD",
                "AUTH",
                "PRIVATE",
                "URL",
                "DSN",
                "CREDENTIAL",
                "JWT",
                "SALT",
                "SIGNING",
                "STRIPE",
                "AWS",
                "OPENAI",
            ]
            .iter()
            .any(|pat| upper.contains(pat));
            if is_sensitive && sensitive.len() < 12 {
                sensitive.push(key.to_string());
            }
        }
    }
    (count, sensitive)
}

pub fn scan_env_files(root_dir: &str) -> Result<Vec<EnvScanItem>> {
    let root = Path::new(root_dir);
    if !root.is_dir() {
        return Err(YeCryptError::InvalidPath(format!(
            "Not a valid folder: {root_dir}"
        )));
    }

    let mut items = Vec::new();
    for entry in WalkDir::new(root)
        .into_iter()
        .filter_entry(|e| !is_ignored_dir(e))
        .filter_map(|e| e.ok())
    {
        let p = entry.path();
        if !p.is_file() {
            continue;
        }
        let file_name = p
            .file_name()
            .and_then(|n| n.to_str())
            .unwrap_or_default()
            .to_string();
        let lower = file_name.to_ascii_lowercase();
        if lower != ".env" && !lower.starts_with(".env.") {
            continue;
        }

        let content = fs::read_to_string(p).unwrap_or_default();
        let file_size = fs::metadata(p).map(|m| m.len()).unwrap_or(0);
        let (var_count, sensitive_keys) = inspect_env_content(&content);
        let (env_label, is_template) = infer_env_name(&file_name);

        let project_name = p
            .parent()
            .and_then(|par| par.file_name())
            .map(|n| n.to_string_lossy().to_string())
            .unwrap_or_else(|| "Project".to_string());

        items.push(EnvScanItem {
            path: p.display().to_string(),
            project_name,
            environment: env_label.to_string(),
            file_name,
            file_size,
            var_count,
            sensitive_keys,
            is_template,
        });
    }

    Ok(items)
}

fn is_code_scan_ignored_dir(entry: &DirEntry) -> bool {
    if !entry.file_type().is_dir() {
        return false;
    }
    let name = entry.file_name().to_string_lossy();
    matches!(
        name.as_ref(),
        "node_modules"
            | "target"
            | ".git"
            | "dist"
            | "build"
            | ".next"
            | "venv"
            | ".venv"
            | "__pycache__"
            | "coverage"
            | "vendor"
            | ".idea"
            | ".vscode"
    )
}

fn is_scannable_source_file(path: &Path) -> bool {
    let fname = path
        .file_name()
        .and_then(|n| n.to_str())
        .map(|s| s.to_ascii_lowercase())
        .unwrap_or_default();
    if fname == ".env"
        || fname.starts_with(".env.")
        || fname.ends_with(".lock")
        || fname == "cargo.lock"
        || fname == "package-lock.json"
        || fname == "yarn.lock"
        || fname == "pnpm-lock.yaml"
        || fname == "go.sum"
    {
        return false;
    }
    let ext = path
        .extension()
        .and_then(|e| e.to_str())
        .map(|s| s.to_ascii_lowercase())
        .unwrap_or_default();
    // Skip known binary/media/archive formats; scan all text & 200+ programming/config languages
    !matches!(
        ext.as_str(),
        "png" | "jpg" | "jpeg" | "gif" | "webp" | "ico" | "bmp" | "tiff" | "avif" | "psd"
            | "mp3" | "wav" | "flac" | "ogg" | "aac" | "m4a" | "mp4" | "mkv" | "avi" | "mov" | "webm"
            | "zip" | "tar" | "gz" | "bz2" | "xz" | "zst" | "7z" | "rar"
            | "exe" | "dll" | "so" | "dylib" | "bin" | "o" | "a" | "lib" | "pdb" | "wasm"
            | "class" | "jar" | "war" | "pyc" | "pyo" | "pdf" | "doc" | "docx" | "xls" | "xlsx" | "ppt" | "pptx"
            | "woff" | "woff2" | "ttf" | "otf" | "eot"
            | "sqlite" | "sqlite3" | "db" | "yec" | "yecsig" | "yec-backup" | "min"
    )
}

fn mask_secret(val: &str) -> String {
    let chars: Vec<char> = val.chars().collect();
    if chars.len() <= 8 {
        return "••••••••".to_string();
    }
    let head: String = chars.iter().take(4).collect();
    let tail: String = chars.iter().skip(chars.len() - 4).collect();
    format!("{head}••••{tail}")
}

fn extract_quoted_literal(rhs: &str) -> Option<String> {
    let trimmed = rhs.trim();
    let quote = trimmed.chars().next()?;
    if quote != '"' && quote != '\'' && quote != '`' {
        return None;
    }
    let rest = &trimmed[quote.len_utf8()..];
    let mut out = String::new();
    let mut escaped = false;
    for c in rest.chars() {
        if escaped {
            out.push(c);
            escaped = false;
            continue;
        }
        if c == '\\' {
            escaped = true;
            continue;
        }
        if c == quote {
            return Some(out);
        }
        out.push(c);
    }
    None
}

fn is_placeholder_value(val: &str) -> bool {
    let lower = val.to_ascii_lowercase();
    lower.is_empty()
        || lower.len() < 8
        || lower.contains("example")
        || lower.contains("changeme")
        || lower.contains("placeholder")
        || lower.contains("your_")
        || lower.contains("your-")
        || lower.contains("<")
        || lower.contains("${")
        || lower.chars().all(|c| c == '*' || c == 'x' || c == 'X' || c == '.')
}

fn to_env_var_hint(raw_ident: &str) -> String {
    let mut out = String::new();
    let mut prev_lower = false;
    for c in raw_ident.chars() {
        if c.is_ascii_alphanumeric() {
            if c.is_ascii_uppercase() && prev_lower && !out.ends_with('_') {
                out.push('_');
            }
            out.push(c.to_ascii_uppercase());
            prev_lower = c.is_ascii_lowercase();
        } else if !out.is_empty() && !out.ends_with('_') {
            out.push('_');
            prev_lower = false;
        }
    }
    let trimmed = out.trim_matches('_').to_string();
    if trimmed.is_empty() {
        "APP_SECRET".to_string()
    } else {
        trimmed
    }
}

fn scan_line_for_secrets(line: &str) -> Option<(String, String, String, String)> {
    const PREFIX_RULES: &[(&str, &str, &str, &str)] = &[
        ("AKIA", "AWS Access Key ID", "critical", "AWS_ACCESS_KEY_ID"),
        ("ASIA", "AWS Temporary Key ID", "critical", "AWS_ACCESS_KEY_ID"),
        ("sk_live_", "Stripe Live Secret Key", "critical", "STRIPE_SECRET_KEY"),
        ("rk_live_", "Stripe Restricted Key", "critical", "STRIPE_RESTRICTED_KEY"),
        ("sk-proj-", "OpenAI Project API Key", "critical", "OPENAI_API_KEY"),
        ("sk-ant-", "Anthropic API Key", "critical", "ANTHROPIC_API_KEY"),
        ("ghp_", "GitHub Personal Access Token", "critical", "GITHUB_TOKEN"),
        ("github_pat_", "GitHub Fine-Grained PAT", "critical", "GITHUB_TOKEN"),
        ("AIza", "Google / Firebase API Key", "critical", "GOOGLE_API_KEY"),
        ("xoxb-", "Slack Bot Token", "critical", "SLACK_BOT_TOKEN"),
        ("xoxp-", "Slack User Token", "critical", "SLACK_USER_TOKEN"),
    ];

    for (prefix, rule, sev, hint) in PREFIX_RULES {
        if let Some(pos) = line.find(prefix) {
            let token: String = line[pos..]
                .chars()
                .take_while(|c| c.is_ascii_alphanumeric() || *c == '_' || *c == '-')
                .collect();
            if token.len() >= 16 {
                return Some((
                    (*rule).to_string(),
                    (*sev).to_string(),
                    (*hint).to_string(),
                    token,
                ));
            }
        }
    }

    if line.contains("-----BEGIN ") && line.contains("PRIVATE KEY-----") {
        return Some((
            "Private Key PEM Block".into(),
            "critical".into(),
            "PRIVATE_KEY".into(),
            "-----BEGIN PRIVATE KEY-----".into(),
        ));
    }

    for scheme in ["postgres://", "postgresql://", "mysql://", "mongodb://", "mongodb+srv://", "redis://", "amqp://"] {
        if let Some(pos) = line.find(scheme) {
            let uri: String = line[pos..]
                .chars()
                .take_while(|c| !c.is_whitespace() && *c != '"' && *c != '\'' && *c != '`')
                .collect();
            if uri.contains('@') && uri[scheme.len()..].contains(':') {
                let hint = if scheme.starts_with("redis") {
                    "REDIS_URL"
                } else {
                    "DATABASE_URL"
                };
                return Some((
                    "Database URI with Credentials".into(),
                    "critical".into(),
                    hint.into(),
                    uri,
                ));
            }
        }
    }

    // Assignment pattern: ident = "literal" or ident: "literal"
    let trimmed = line.trim();
    if trimmed.starts_with("//") || trimmed.starts_with('#') || trimmed.starts_with('*') {
        return None;
    }
    let sep_pos = trimmed.find('=').or_else(|| trimmed.find(':'))?;
    let lhs = trimmed[..sep_pos].trim();
    let rhs = trimmed[sep_pos + 1..].trim();
    if rhs.contains("process.env")
        || rhs.contains("import.meta.env")
        || rhs.contains("std::env")
        || rhs.contains("os.getenv")
        || rhs.contains("os.environ")
    {
        return None;
    }

    let ident = lhs
        .split(|c: char| !c.is_ascii_alphanumeric() && c != '_')
        .filter(|s| !s.is_empty())
        .last()?;
    let upper_ident = ident.to_ascii_uppercase();
    let looks_sensitive = [
        "API_KEY",
        "APIKEY",
        "SECRET",
        "TOKEN",
        "PASSWORD",
        "PASSWD",
        "PRIVATE_KEY",
        "PRIVATEKEY",
        "AUTH_KEY",
        "ACCESS_KEY",
        "CLIENT_SECRET",
        "JWT_SECRET",
        "SIGNING_KEY",
    ]
    .iter()
    .any(|kw| upper_ident.contains(kw));

    if !looks_sensitive {
        return None;
    }

    let val = extract_quoted_literal(rhs)?;
    if is_placeholder_value(&val) {
        return None;
    }

    Some((
        "Hardcoded Secret Assignment".into(),
        "high".into(),
        to_env_var_hint(ident),
        val,
    ))
}

pub fn scan_hardcoded_secrets(root_dir: &str) -> Result<Vec<HardcodedSecretFinding>> {
    let root = Path::new(root_dir);
    if !root.is_dir() {
        return Err(YeCryptError::InvalidPath(format!(
            "Not a valid folder: {root_dir}"
        )));
    }

    let mut findings = Vec::new();
    for entry in WalkDir::new(root)
        .into_iter()
        .filter_entry(|e| !is_code_scan_ignored_dir(e))
        .filter_map(|e| e.ok())
    {
        let p = entry.path();
        if !p.is_file() || !is_scannable_source_file(p) {
            continue;
        }
        let size = fs::metadata(p).map(|m| m.len()).unwrap_or(0);
        if size == 0 || size > 1_048_576 {
            continue;
        }
        let Ok(raw_bytes) = fs::read(p) else {
            continue;
        };
        if raw_bytes[..raw_bytes.len().min(4096)].contains(&0) {
            continue;
        }
        let Ok(content) = String::from_utf8(raw_bytes) else {
            continue;
        };
        let rel = p
            .strip_prefix(root)
            .unwrap_or(p)
            .display()
            .to_string()
            .replace('\\', "/");

        for (idx, line) in content.lines().enumerate() {
            if let Some((rule, severity, variable_hint, raw_val)) = scan_line_for_secrets(line) {
                let snippet: String = line.trim().chars().take(200).collect();
                findings.push(HardcodedSecretFinding {
                    file_path: p.display().to_string(),
                    relative_path: rel.clone(),
                    line_number: idx + 1,
                    line_content: snippet,
                    rule,
                    severity,
                    variable_hint,
                    masked_preview: mask_secret(&raw_val),
                    extracted_value: raw_val,
                });
                if findings.len() >= 500 {
                    return Ok(findings);
                }
            }
        }
    }

    Ok(findings)
}

impl EnvVault {
    pub fn load(app_data_dir: PathBuf) -> Result<Self> {
        fs::create_dir_all(&app_data_dir)?;
        let file_path = app_data_dir.join("env_vault.json");
        let records = if file_path.exists() {
            let raw = crate::at_rest::read_to_string(&file_path)?;
            serde_json::from_str(&raw).unwrap_or_default()
        } else {
            Vec::new()
        };
        Ok(Self {
            file_path,
            records: Arc::new(Mutex::new(records)),
        })
    }

    fn persist(&self, records: &[EncryptedEnvRecord]) -> Result<()> {
        let json = serde_json::to_string_pretty(records)
            .map_err(|e| YeCryptError::Serialization(e.to_string()))?;
        crate::at_rest::write(&self.file_path, json)?;
        Ok(())
    }

    pub fn list_metadata(&self) -> Result<Vec<EnvEntryMetadata>> {
        let guard = self
            .records
            .lock()
            .map_err(|_| YeCryptError::PqcError("Env vault lock poisoned".into()))?;
        Ok(guard
            .iter()
            .map(|r| EnvEntryMetadata {
                id: r.id.clone(),
                key_id: r.key_id.clone(),
                created_at: r.created_at.clone(),
                updated_at: r.updated_at.clone(),
            })
            .collect())
    }

    pub fn save_entry(
        &self,
        key_record: &StoredKeyRecord,
        entry_passphrase: &str,
        id_opt: Option<String>,
        project_name: &str,
        environment: &str,
        source_path: &str,
        content: &str,
    ) -> Result<EnvEntryMetadata> {
        if project_name.trim().is_empty() || content.trim().is_empty() {
            return Err(YeCryptError::InvalidPath(
                "Project name and .env content are required".into(),
            ));
        }

        let mut rng = UnwrapErr(SysRng);
        let now = chrono::Utc::now().to_rfc3339();
        let entry_id = id_opt.filter(|s| !s.trim().is_empty()).unwrap_or_else(|| {
            let mut id_bytes = [0u8; 8];
            rng.fill_bytes(&mut id_bytes);
            hex::encode(id_bytes)
        });

        let encap = hybrid_encapsulate(&key_record.public_key_b64)?;

        let mut salt = [0u8; 32];
        rng.fill_bytes(&mut salt);
        let pw_key = if entry_passphrase.is_empty() {
            None
        } else {
            Some(derive_argon2id(entry_passphrase, &salt, 65_536, 3, 4)?)
        };

        let aead_key = derive_env_entry_key(
            &encap.ml_kem_ss,
            &encap.x25519_ss,
            pw_key.as_deref(),
            &entry_id,
        )?;
        let cipher = XChaCha20Poly1305::new((&*aead_key).into());

        let mut nonce_bytes = [0u8; 24];
        rng.fill_bytes(&mut nonce_bytes);
        let nonce = XNonce::try_from(nonce_bytes.as_slice())
            .map_err(|_| YeCryptError::PqcError("Invalid nonce".into()))?;

        let payload = PlainEnvPayload {
            project_name: project_name.trim().to_string(),
            environment: environment.trim().to_string(),
            source_path: source_path.trim().to_string(),
            content: content.to_string(),
        };
        let plain_bytes = Zeroizing::new(
            serde_json::to_vec(&payload).map_err(|e| YeCryptError::Serialization(e.to_string()))?,
        );

        let ct = cipher
            .encrypt(
                &nonce,
                Payload {
                    msg: plain_bytes.as_slice(),
                    aad: entry_id.as_bytes(),
                },
            )
            .map_err(|_| YeCryptError::AuthenticationFailed)?;

        let mut guard = self
            .records
            .lock()
            .map_err(|_| YeCryptError::PqcError("Env vault lock poisoned".into()))?;

        let created_at = guard
            .iter()
            .find(|r| r.id == entry_id)
            .map(|r| r.created_at.clone())
            .unwrap_or_else(|| now.clone());

        let record = EncryptedEnvRecord {
            id: entry_id.clone(),
            key_id: key_record.id.clone(),
            created_at: created_at.clone(),
            updated_at: now.clone(),
            ml_kem_ct_b64: B64.encode(&encap.ml_kem_ct),
            ephemeral_x25519_pk_b64: B64.encode(encap.ephemeral_x25519_pk),
            salt_b64: B64.encode(salt),
            nonce_b64: B64.encode(nonce_bytes),
            ciphertext_b64: B64.encode(ct),
        };

        if let Some(pos) = guard.iter().position(|r| r.id == entry_id) {
            guard[pos] = record;
        } else {
            guard.insert(0, record);
        }
        self.persist(&guard)?;

        Ok(EnvEntryMetadata {
            id: entry_id,
            key_id: key_record.id.clone(),
            created_at,
            updated_at: now,
        })
    }

    pub fn import_file(
        &self,
        key_record: &StoredKeyRecord,
        entry_passphrase: &str,
        file_path: &str,
        project_name: &str,
        environment: &str,
        shred_source: bool,
    ) -> Result<(EnvEntryMetadata, bool)> {
        let p = Path::new(file_path);
        if !p.is_file() {
            return Err(YeCryptError::InvalidPath(file_path.to_string()));
        }
        let content = fs::read_to_string(p)?;
        let meta = self.save_entry(
            key_record,
            entry_passphrase,
            None,
            project_name,
            environment,
            file_path,
            &content,
        )?;
        let shredded = if shred_source {
            shred_path(p, 3).is_ok()
        } else {
            false
        };
        Ok((meta, shredded))
    }

    pub fn decrypt_entry(
        &self,
        entry_id: &str,
        key_record: &StoredKeyRecord,
        key_passphrase: Option<&str>,
        entry_passphrase: &str,
    ) -> Result<DecryptedEnvEntry> {
        let rec = {
            let guard = self
                .records
                .lock()
                .map_err(|_| YeCryptError::PqcError("Env vault lock poisoned".into()))?;
            guard
                .iter()
                .find(|r| r.id == entry_id)
                .cloned()
                .ok_or_else(|| YeCryptError::InvalidPath("Env entry not found".into()))?
        };

        let ml_kem_ct = B64
            .decode(&rec.ml_kem_ct_b64)
            .map_err(|e| YeCryptError::InvalidFormat(e.to_string()))?;
        let eph_pk_vec = B64
            .decode(&rec.ephemeral_x25519_pk_b64)
            .map_err(|e| YeCryptError::InvalidFormat(e.to_string()))?;
        let salt_vec = B64
            .decode(&rec.salt_b64)
            .map_err(|e| YeCryptError::InvalidFormat(e.to_string()))?;
        let nonce_vec = B64
            .decode(&rec.nonce_b64)
            .map_err(|e| YeCryptError::InvalidFormat(e.to_string()))?;
        let ct = B64
            .decode(&rec.ciphertext_b64)
            .map_err(|e| YeCryptError::InvalidFormat(e.to_string()))?;

        if eph_pk_vec.len() != 32 || salt_vec.len() != 32 || nonce_vec.len() != 24 {
            return Err(YeCryptError::InvalidFormat(
                "Corrupted env entry header".into(),
            ));
        }

        let mut eph_pk = [0u8; 32];
        eph_pk.copy_from_slice(&eph_pk_vec);
        let mut salt = [0u8; 32];
        salt.copy_from_slice(&salt_vec);

        let (ml_ss, x_ss) = hybrid_decapsulate(key_record, key_passphrase, &ml_kem_ct, &eph_pk)?;
        let pw_key = if entry_passphrase.is_empty() {
            None
        } else {
            Some(derive_argon2id(entry_passphrase, &salt, 65_536, 3, 4)?)
        };

        let aead_key = derive_env_entry_key(&ml_ss, &x_ss, pw_key.as_deref(), &rec.id)?;
        let cipher = XChaCha20Poly1305::new((&*aead_key).into());
        let nonce = XNonce::try_from(nonce_vec.as_slice())
            .map_err(|_| YeCryptError::InvalidFormat("Invalid nonce".into()))?;

        let plain = Zeroizing::new(
            cipher
                .decrypt(
                    &nonce,
                    Payload {
                        msg: ct.as_slice(),
                        aad: rec.id.as_bytes(),
                    },
                )
                .map_err(|_| YeCryptError::AuthenticationFailed)?,
        );

        let payload: PlainEnvPayload = serde_json::from_slice(&plain)
            .map_err(|e| YeCryptError::Serialization(e.to_string()))?;

        Ok(DecryptedEnvEntry {
            id: rec.id,
            key_id: rec.key_id,
            project_name: payload.project_name,
            environment: payload.environment,
            source_path: payload.source_path,
            content: payload.content,
            created_at: rec.created_at,
            updated_at: rec.updated_at,
        })
    }

    /// The stored (still encrypted) record, for the trash.
    pub fn export_record(&self, id: &str) -> Result<Option<serde_json::Value>> {
        let guard = self.records.lock().map_err(|_| YeCryptError::PqcError("Vault lock poisoned".into()))?;
        guard
            .iter()
            .find(|r| r.id == id)
            .map(|r| serde_json::to_value(r).map_err(|e| YeCryptError::Serialization(e.to_string())))
            .transpose()
    }

    /// Puts a record back (from the trash). Refuses if the id is already in use.
    pub fn import_record(&self, value: serde_json::Value) -> Result<()> {
        let rec: EncryptedEnvRecord =
            serde_json::from_value(value).map_err(|e| YeCryptError::Serialization(e.to_string()))?;
        let mut guard = self.records.lock().map_err(|_| YeCryptError::PqcError("Vault lock poisoned".into()))?;
        if guard.iter().any(|r| r.id == rec.id) {
            return Err(YeCryptError::InvalidPath("An entry with this id already exists.".into()));
        }
        guard.push(rec);
        self.persist(&guard)
    }

    pub fn delete_entry(&self, entry_id: &str) -> Result<()> {
        let mut guard = self
            .records
            .lock()
            .map_err(|_| YeCryptError::PqcError("Env vault lock poisoned".into()))?;
        guard.retain(|r| r.id != entry_id);
        self.persist(&guard)
    }

    pub fn clear_all(&self) -> Result<usize> {
        let mut guard = self
            .records
            .lock()
            .map_err(|_| YeCryptError::PqcError("Env vault lock poisoned".into()))?;
        let count = guard.len();
        guard.clear();
        self.persist(&guard)?;
        Ok(count)
    }

    pub fn snapshot(&self) -> Result<Vec<EncryptedEnvRecord>> {
        let guard = self
            .records
            .lock()
            .map_err(|_| YeCryptError::PqcError("Env vault lock poisoned".into()))?;
        Ok(guard.clone())
    }

    pub fn restore(&self, incoming: Vec<EncryptedEnvRecord>, merge: bool) -> Result<()> {
        let mut guard = self
            .records
            .lock()
            .map_err(|_| YeCryptError::PqcError("Env vault lock poisoned".into()))?;
        if merge {
            for rec in incoming {
                if !guard.iter().any(|existing| existing.id == rec.id) {
                    guard.push(rec);
                }
            }
        } else {
            *guard = incoming;
        }
        self.persist(&guard)
    }
}

#[cfg(test)]
mod tests {
    use super::{scan_env_files, EnvVault};
    use crate::crypto::pqc::generate_hybrid_keypair;
    use std::fs;

    #[test]
    fn roundtrip_env_vault_and_scanner() {
        let root = std::env::temp_dir().join(format!("yecrypt_env_{}", std::process::id()));
        let _ = fs::remove_dir_all(&root);
        let proj = root.join("my_api");
        let ignored = proj.join("node_modules/pkg");
        fs::create_dir_all(&ignored).unwrap();

        let env_prod = proj.join(".env.production");
        fs::write(
            &env_prod,
            "DATABASE_URL=postgres://user:pass@localhost/db\nSTRIPE_SECRET_KEY=sk_live_12345\nPORT=8080\n",
        )
        .unwrap();
        fs::write(ignored.join(".env"), "IGNORED_KEY=1\n").unwrap();

        let found = scan_env_files(&root.display().to_string()).unwrap();
        assert_eq!(found.len(), 1);
        assert_eq!(found[0].project_name, "my_api");
        assert_eq!(found[0].environment, "Production");
        assert_eq!(found[0].var_count, 3);
        assert!(found[0].sensitive_keys.contains(&"STRIPE_SECRET_KEY".to_string()));

        let kp = generate_hybrid_keypair("Env Key", Some("kp-pass")).unwrap();
        let vault = EnvVault::load(root.clone()).unwrap();
        let (meta, shredded) = vault
            .import_file(
                &kp,
                "env-secret",
                &env_prod.display().to_string(),
                "my_api",
                "Production",
                true,
            )
            .unwrap();
        assert!(shredded);
        assert!(!env_prod.exists());

        let disk_raw = fs::read_to_string(root.join("env_vault.json")).unwrap();
        assert!(!disk_raw.contains("sk_live_12345"));

        let dec = vault
            .decrypt_entry(&meta.id, &kp, Some("kp-pass"), "env-secret")
            .unwrap();
        assert_eq!(dec.project_name, "my_api");
        assert!(dec.content.contains("STRIPE_SECRET_KEY=sk_live_12345"));

        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn scan_code_finds_hardcoded_secrets_and_skips_env_lookups() {
        use super::scan_hardcoded_secrets;

        let root = std::env::temp_dir().join(format!("yecrypt_code_scan_{}", std::process::id()));
        let _ = fs::remove_dir_all(&root);
        let src = root.join("src");
        let nm = root.join("node_modules/lib");
        fs::create_dir_all(&src).unwrap();
        fs::create_dir_all(&nm).unwrap();

        fs::write(
            src.join("config.ts"),
            r#"
const stripeKey = "sk_live_51AbCdEfGhIjKlMnOpQrSt";
const safeKey = process.env.STRIPE_SECRET_KEY;
const dbUrl = "postgres://admin:S3cretPass@db.internal:5432/prod";
const jwtSecret = "super_hardcoded_jwt_signing_secret_99";
const exampleToken = "your_api_token_here";
"#,
        )
        .unwrap();
        fs::write(nm.join("ignored.js"), "const k = \"sk_live_999999999999999999\";\n").unwrap();

        let findings = scan_hardcoded_secrets(&root.display().to_string()).unwrap();
        assert_eq!(findings.len(), 3);
        assert!(findings.iter().any(|f| f.variable_hint == "STRIPE_SECRET_KEY" && f.line_content.contains("sk_live_")));
        assert!(findings.iter().any(|f| f.variable_hint == "DATABASE_URL"));
        assert!(findings.iter().any(|f| f.variable_hint == "JWT_SECRET"));

        let _ = fs::remove_dir_all(&root);
    }
}
