//! A trash bin for the vaults: deleting a password, note, .env project or 2FA account moves the
//! (still encrypted) record here for 30 days instead of destroying it.
//!
//! The records are stored exactly as the vault stored them, so the trash adds nothing readable:
//! passwords, notes and .env entries keep their names encrypted, and 2FA names are as visible
//! here as they are in the vault. The file is protected by encryption at rest like the vaults.

use std::path::PathBuf;
use std::sync::{Arc, Mutex};

use chrono::{DateTime, Duration, Utc};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use tauri::State;

use crate::authenticator::AuthenticatorVault;
use crate::env_vault::EnvVault;
use crate::error::{Result, YeCryptError};
use crate::notes::NotesVault;
use crate::passwords::PasswordVault;

const FILE: &str = "vault_trash.json";
pub const RETENTION_DAYS: i64 = 30;

#[derive(Debug, Clone, Serialize, Deserialize)]
struct TrashItem {
    /// Id of the trash entry (not of the record).
    id: String,
    /// "password", "note", "env" or "otp".
    kind: String,
    deleted_at: String,
    /// Readable hint. Never a secret: encrypted kinds only get their dates.
    label: String,
    record: Value,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct TrashView {
    pub id: String,
    pub kind: String,
    pub label: String,
    pub deleted_at: String,
    pub days_left: i64,
}

#[derive(Clone)]
pub struct TrashStore {
    file: PathBuf,
    items: Arc<Mutex<Vec<TrashItem>>>,
}

fn record_id(record: &Value) -> String {
    record.get("id").and_then(Value::as_str).unwrap_or_default().to_string()
}

fn label_for(kind: &str, record: &Value) -> String {
    let text = |k: &str| record.get(k).and_then(Value::as_str).unwrap_or("").to_string();
    if kind == "otp" {
        let (issuer, account) = (text("issuer"), text("account"));
        return match (issuer.is_empty(), account.is_empty()) {
            (false, false) => format!("{issuer} · {account}"),
            (false, true) => issuer,
            (true, false) => account,
            _ => "2FA account".into(),
        };
    }
    let id = record_id(record);
    let short = id.get(..8).unwrap_or(&id);
    let day = text("created_at");
    let day = day.get(..10).unwrap_or("");
    // Attachments and SSH keys carry a label the person typed, so it can be shown.
    if kind == "file" || kind == "ssh" {
        let label = text("label");
        let what = if kind == "ssh" { "SSH key" } else { "Attachment" };
        return format!("{what}: {label}");
    }
    if kind == "vault_item" {
        let sub = match text("kind").as_str() {
            "card" => "Card",
            "document" => "Document",
            "api_key" => "API Key",
            "identity" => "Identity",
            _ => "Structured item",
        };
        return format!("{sub} created {day} ({short})");
    }
    let what = match kind {
        "password" => "Login",
        "note" => "Note",
        _ => ".env project",
    };
    format!("{what} created {day} ({short})")
}

impl TrashStore {
    pub fn load(dir: PathBuf) -> Result<Self> {
        std::fs::create_dir_all(&dir)?;
        let file = dir.join(FILE);
        let items = if file.exists() {
            let raw = crate::at_rest::read_to_string(&file)?;
            serde_json::from_str(&raw).unwrap_or_default()
        } else {
            Vec::new()
        };
        let store = Self { file, items: Arc::new(Mutex::new(items)) };
        store.purge_expired(Utc::now())?;
        Ok(store)
    }

    fn persist(&self, items: &[TrashItem]) -> Result<()> {
        let json = serde_json::to_string(items).map_err(|e| YeCryptError::Serialization(e.to_string()))?;
        crate::at_rest::write(&self.file, json)?;
        Ok(())
    }

    fn lock(&self) -> Result<std::sync::MutexGuard<'_, Vec<TrashItem>>> {
        self.items.lock().map_err(|_| YeCryptError::InvalidPath("Trash lock poisoned".into()))
    }

    /// Moves a record into the trash. Failing here must stop the delete, so nothing is lost.
    pub fn put(&self, kind: &str, record: Value) -> Result<()> {
        let mut g = self.lock()?;
        let item = TrashItem {
            id: format!("{}-{}", Utc::now().timestamp_micros(), g.len()),
            kind: kind.to_string(),
            deleted_at: Utc::now().to_rfc3339(),
            label: label_for(kind, &record),
            record,
        };
        g.push(item);
        self.persist(&g)
    }

    fn purge_expired(&self, now: DateTime<Utc>) -> Result<usize> {
        let mut g = self.lock()?;
        let before = g.len();
        g.retain(|i| {
            DateTime::parse_from_rfc3339(&i.deleted_at)
                .map(|d| now - d.with_timezone(&Utc) < Duration::days(RETENTION_DAYS))
                .unwrap_or(true)
        });
        let removed = before - g.len();
        if removed > 0 {
            self.persist(&g)?;
        }
        Ok(removed)
    }

    fn views(&self, now: DateTime<Utc>) -> Result<Vec<TrashView>> {
        let g = self.lock()?;
        let mut out: Vec<TrashView> = g
            .iter()
            .map(|i| {
                let age = DateTime::parse_from_rfc3339(&i.deleted_at)
                    .map(|d| (now - d.with_timezone(&Utc)).num_days())
                    .unwrap_or(0);
                TrashView {
                    id: i.id.clone(),
                    kind: i.kind.clone(),
                    label: i.label.clone(),
                    deleted_at: i.deleted_at.clone(),
                    days_left: (RETENTION_DAYS - age).max(0),
                }
            })
            .collect();
        out.sort_by(|a, b| b.deleted_at.cmp(&a.deleted_at));
        Ok(out)
    }

    fn take(&self, id: &str) -> Result<Option<TrashItem>> {
        let g = self.lock()?;
        Ok(g.iter().find(|i| i.id == id).cloned())
    }

    fn remove(&self, id: &str) -> Result<()> {
        let mut g = self.lock()?;
        g.retain(|i| i.id != id);
        self.persist(&g)
    }

    fn clear(&self) -> Result<usize> {
        let mut g = self.lock()?;
        let n = g.len();
        g.clear();
        self.persist(&g)?;
        Ok(n)
    }
}

// ───────────────────────────── commands ─────────────────────────────

#[tauri::command]
pub fn list_trash(trash: State<'_, TrashStore>) -> Result<Vec<TrashView>> {
    trash.purge_expired(Utc::now())?;
    trash.views(Utc::now())
}

/// Puts a trash entry back in its vault. Fails (and keeps the entry) if the vault already has a
/// record with that id.
#[tauri::command]
pub fn restore_trash_item(
    trash: State<'_, TrashStore>,
    passwords: State<'_, PasswordVault>,
    notes: State<'_, NotesVault>,
    envs: State<'_, EnvVault>,
    auth: State<'_, AuthenticatorVault>,
    files: State<'_, crate::file_vault::FileVault>,
    vault_items: State<'_, crate::vault_items::VaultItemVault>,
    id: String,
) -> Result<String> {
    let item = trash
        .take(&id)?
        .ok_or_else(|| YeCryptError::InvalidPath("That item is no longer in the trash.".into()))?;
    match item.kind.as_str() {
        "password" => passwords.import_record(item.record)?,
        "note" => notes.import_record(item.record)?,
        "env" => envs.import_record(item.record)?,
        "otp" => auth.import_record(item.record)?,
        "file" | "ssh" => files.import_record(item.record)?,
        "vault_item" => vault_items.import_record(item.record)?,
        other => return Err(YeCryptError::InvalidFormat(format!("Unknown trash kind: {other}"))),
    }
    trash.remove(&id)?;
    Ok(item.kind)
}

/// Destroys one trash entry for good.
#[tauri::command]
pub fn delete_trash_item(trash: State<'_, TrashStore>, id: String) -> Result<()> {
    trash.remove(&id)
}

/// Destroys everything in the trash for good.
#[tauri::command]
pub fn clear_trash(trash: State<'_, TrashStore>) -> Result<usize> {
    trash.clear()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn store(tag: &str) -> TrashStore {
        let dir = std::env::temp_dir().join(format!("yec-trash-{tag}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        TrashStore::load(dir).unwrap()
    }

    fn rec(id: &str) -> Value {
        serde_json::json!({"id": id, "created_at": "2026-01-02T03:04:05Z"})
    }

    #[test]
    fn items_are_kept_listed_and_survive_a_reload() {
        let s = store("keep");
        s.put("password", rec("aaaaaaaa-1111")).unwrap();
        let v = s.views(Utc::now()).unwrap();
        assert_eq!(v.len(), 1);
        assert_eq!(v[0].days_left, RETENTION_DAYS);
        assert!(v[0].label.contains("2026-01-02") && v[0].label.contains("aaaaaaaa"));
        let dir = s.file.parent().unwrap().to_path_buf();
        assert_eq!(TrashStore::load(dir).unwrap().views(Utc::now()).unwrap().len(), 1);
    }

    #[test]
    fn only_old_items_expire() {
        let s = store("expire");
        s.put("note", rec("n1")).unwrap();
        assert_eq!(s.purge_expired(Utc::now()).unwrap(), 0);
        assert_eq!(s.purge_expired(Utc::now() + Duration::days(RETENTION_DAYS + 1)).unwrap(), 1);
        assert!(s.views(Utc::now()).unwrap().is_empty());
    }

    #[test]
    fn otp_label_shows_the_account_and_encrypted_kinds_show_no_names() {
        let otp = serde_json::json!({"id": "x", "issuer": "GitHub", "account": "me@x.io"});
        assert_eq!(label_for("otp", &otp), "GitHub · me@x.io");
        assert!(label_for("env", &rec("abcdefgh-1")).starts_with(".env project created"));
    }

    #[test]
    fn remove_and_clear_empty_the_trash() {
        let s = store("clear");
        s.put("password", rec("a")).unwrap();
        s.put("env", rec("b")).unwrap();
        let first = s.views(Utc::now()).unwrap()[0].id.clone();
        s.remove(&first).unwrap();
        assert_eq!(s.views(Utc::now()).unwrap().len(), 1);
        assert_eq!(s.clear().unwrap(), 1);
    }
}
