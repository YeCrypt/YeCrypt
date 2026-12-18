//! Version history and sync conflicts: compares two states of the vault (a backup file, a cloud
//! version, or the current vault) item by item, and resolves differences between two machines.
//!
//! Comparisons never expose secrets. Encrypted records are compared by fingerprint and shown as
//! "encrypted content changed"; only non-secret metadata (labels, issuer, timestamps, ...) is
//! shown as values. For three-way sync the vault keeps `sync_base.json`: item fingerprints as of
//! the last successful sync, which is what tells a deletion apart from an addition.

use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::fs;
use std::path::Path;

use serde::{Deserialize, Serialize};
use serde_json::Value;
use sha2::{Digest, Sha256};
use tauri::State;

use crate::authenticator::AuthenticatorVault;
use crate::backup::{build_payload, decrypt_backup_bytes, export_full_backup, VaultBackupPayload};
use crate::cloud_sync::{download_bytes_from_cloud, CloudProvider, CloudSyncStore};
use crate::crypto::signatures::SigningVault;
use crate::env_vault::EnvVault;
use crate::error::{Result, YeCryptError};
use crate::history::OperationHistory;
use crate::notes::NotesVault;
use crate::passwords::PasswordVault;
use crate::vault::KeyVault;
use crate::ActiveVaultPaths;

const BASE_FILE: &str = "sync_base.json";

pub const CATEGORIES: [(&str, &str); 7] = [
    ("pqcKeys", "PQC keys"),
    ("signingKeys", "Signing keys"),
    ("notes", "Secure notes"),
    ("otp", "2FA accounts"),
    ("passwords", "Passwords"),
    ("env", "Env variables"),
    ("files", "Encrypted files & SSH keys"),
];

/// Fields whose values are safe to show. Everything else is reported only as "changed".
const SAFE_FIELDS: &[&str] = &[
    "label",
    "issuer",
    "account",
    "category",
    "otp_type",
    "algorithm",
    "digits",
    "period",
    "counter",
    "has_passphrase",
    "fingerprint_hex",
    "created_at",
    "updated_at",
];

fn snake(key: &str) -> String {
    let mut out = String::with_capacity(key.len() + 2);
    for c in key.chars() {
        if c.is_ascii_uppercase() {
            out.push('_');
            out.push(c.to_ascii_lowercase());
        } else {
            out.push(c);
        }
    }
    out
}

fn is_secret_field(snake_key: &str) -> bool {
    snake_key.contains("secret")
}

type Items = BTreeMap<String, Value>;

/// Every record of a vault state, keyed by category and id.
#[derive(Debug, Clone, Default)]
pub struct Snapshot {
    pub cats: BTreeMap<String, Items>,
    pub exported_at: String,
}

fn index<T: Serialize>(items: &[T]) -> Result<Items> {
    let mut out = Items::new();
    for item in items {
        let v = serde_json::to_value(item).map_err(|e| YeCryptError::Serialization(e.to_string()))?;
        let id = v
            .get("id")
            .and_then(Value::as_str)
            .ok_or_else(|| YeCryptError::InvalidFormat("A vault record has no id".into()))?
            .to_string();
        out.insert(id, v);
    }
    Ok(out)
}

impl Snapshot {
    pub fn from_payload(p: &VaultBackupPayload) -> Result<Self> {
        let mut cats = BTreeMap::new();
        cats.insert("pqcKeys".to_string(), index(&p.pqc_keys)?);
        cats.insert("signingKeys".to_string(), index(&p.signing_keys)?);
        cats.insert("notes".to_string(), index(&p.secure_notes)?);
        cats.insert("otp".to_string(), index(&p.otp_entries)?);
        cats.insert("passwords".to_string(), index(&p.password_entries)?);
        cats.insert("env".to_string(), index(&p.env_entries)?);
        cats.insert("files".to_string(), index(&p.file_entries)?);
        Ok(Self {
            cats,
            exported_at: p.exported_at.clone(),
        })
    }

    fn items(&self, cat: &str) -> Option<&Items> {
        self.cats.get(cat)
    }

    /// Fingerprints in `category:id` form, as stored in `sync_base.json`.
    pub fn fingerprints(&self) -> BTreeMap<String, String> {
        let mut out = BTreeMap::new();
        for (cat, items) in &self.cats {
            for (id, v) in items {
                out.insert(format!("{cat}:{id}"), fingerprint(v));
            }
        }
        out
    }

    /// Label of the PQC key an encrypted record belongs to.
    fn key_label(&self, key_id: &str) -> Option<String> {
        self.items("pqcKeys")?
            .get(key_id)
            .and_then(|k| k.get("label"))
            .and_then(Value::as_str)
            .map(str::to_string)
    }

    fn describe(&self, cat: &str, v: &Value) -> String {
        let s = |k: &str| v.get(k).and_then(Value::as_str).unwrap_or("").to_string();
        match cat {
            "pqcKeys" | "signingKeys" => s("label"),
            "otp" => {
                let (issuer, account) = (s("issuer"), s("account"));
                match (issuer.is_empty(), account.is_empty()) {
                    (false, false) => format!("{issuer} ({account})"),
                    (false, true) => issuer,
                    _ => account,
                }
            }
            _ => {
                let id = s("id");
                let short = &id[..id.len().min(8)];
                let kind = match cat {
                    "notes" => "Note",
                    "passwords" => "Login",
                    _ => "Env set",
                };
                match self.key_label(&s("key_id")) {
                    Some(k) => format!("{kind} {short} · key {k}"),
                    None => format!("{kind} {short}"),
                }
            }
        }
    }
}

pub fn fingerprint(v: &Value) -> String {
    // serde_json maps are ordered by key, so this is stable.
    let bytes = serde_json::to_vec(v).unwrap_or_default();
    hex::encode(Sha256::digest(&bytes))
}

fn updated_at(v: &Value) -> Option<String> {
    v.get("updated_at")
        .or_else(|| v.get("updatedAt"))
        .or_else(|| v.get("created_at"))
        .or_else(|| v.get("createdAt"))
        .and_then(Value::as_str)
        .map(str::to_string)
}

// ───────────────────────────── two-way diff (version history) ─────────────────────────────

#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct FieldChange {
    pub field: String,
    pub from: Option<String>,
    pub to: Option<String>,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ItemRef {
    pub id: String,
    pub label: String,
    pub updated_at: Option<String>,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ChangedItem {
    pub id: String,
    pub label: String,
    pub changes: Vec<FieldChange>,
    pub a_updated_at: Option<String>,
    pub b_updated_at: Option<String>,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct CategoryDiff {
    pub key: String,
    pub label: String,
    pub added: Vec<ItemRef>,
    pub removed: Vec<ItemRef>,
    pub changed: Vec<ChangedItem>,
    pub unchanged: usize,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct VaultDiff {
    pub categories: Vec<CategoryDiff>,
    pub total_added: usize,
    pub total_removed: usize,
    pub total_changed: usize,
    pub a_label: String,
    pub b_label: String,
    pub a_exported_at: String,
    pub b_exported_at: String,
}

fn display(v: &Value) -> String {
    match v {
        Value::String(s) => s.clone(),
        other => other.to_string(),
    }
}

/// Field-level changes between two versions of one record. Secrets and ciphertext are never
/// shown: they collapse into one "encrypted content" entry (or "secret" for 2FA seeds).
pub fn field_changes(a: &Value, b: &Value) -> Vec<FieldChange> {
    let (Some(ao), Some(bo)) = (a.as_object(), b.as_object()) else {
        return Vec::new();
    };
    let keys: BTreeSet<&String> = ao.keys().chain(bo.keys()).collect();
    let mut out = Vec::new();
    let (mut encrypted, mut secret) = (false, false);
    for k in keys {
        let (av, bv) = (ao.get(k), bo.get(k));
        if av == bv {
            continue;
        }
        let sk = snake(k);
        if SAFE_FIELDS.contains(&sk.as_str()) {
            out.push(FieldChange {
                field: sk,
                from: av.map(display),
                to: bv.map(display),
            });
        } else if is_secret_field(&sk) {
            secret = true;
        } else {
            encrypted = true;
        }
    }
    if secret {
        out.push(FieldChange {
            field: "secret".into(),
            from: None,
            to: None,
        });
    }
    if encrypted {
        out.push(FieldChange {
            field: "encrypted content".into(),
            from: None,
            to: None,
        });
    }
    out
}

pub fn diff_snapshots(a: &Snapshot, b: &Snapshot, a_label: &str, b_label: &str) -> VaultDiff {
    let empty = Items::new();
    let mut categories = Vec::new();
    let (mut ta, mut tr, mut tc) = (0, 0, 0);
    for (key, label) in CATEGORIES {
        let (ia, ib) = (a.items(key).unwrap_or(&empty), b.items(key).unwrap_or(&empty));
        let mut cd = CategoryDiff {
            key: key.into(),
            label: label.into(),
            added: Vec::new(),
            removed: Vec::new(),
            changed: Vec::new(),
            unchanged: 0,
        };
        for (id, vb) in ib {
            match ia.get(id) {
                None => cd.added.push(ItemRef {
                    id: id.clone(),
                    label: b.describe(key, vb),
                    updated_at: updated_at(vb),
                }),
                Some(va) if fingerprint(va) == fingerprint(vb) => cd.unchanged += 1,
                Some(va) => cd.changed.push(ChangedItem {
                    id: id.clone(),
                    label: b.describe(key, vb),
                    changes: field_changes(va, vb),
                    a_updated_at: updated_at(va),
                    b_updated_at: updated_at(vb),
                }),
            }
        }
        for (id, va) in ia {
            if !ib.contains_key(id) {
                cd.removed.push(ItemRef {
                    id: id.clone(),
                    label: a.describe(key, va),
                    updated_at: updated_at(va),
                });
            }
        }
        ta += cd.added.len();
        tr += cd.removed.len();
        tc += cd.changed.len();
        categories.push(cd);
    }
    VaultDiff {
        categories,
        total_added: ta,
        total_removed: tr,
        total_changed: tc,
        a_label: a_label.into(),
        b_label: b_label.into(),
        a_exported_at: a.exported_at.clone(),
        b_exported_at: b.exported_at.clone(),
    }
}

// ───────────────────────────── three-way sync ─────────────────────────────

#[derive(Debug, Default, Serialize, Deserialize)]
struct SyncBase {
    updated_at: String,
    items: BTreeMap<String, String>,
}

pub fn load_base(dir: &Path) -> Option<BTreeMap<String, String>> {
    let raw = crate::at_rest::read_to_string(&dir.join(BASE_FILE)).ok()?;
    serde_json::from_str::<SyncBase>(&raw).ok().map(|b| b.items)
}

pub fn save_base(dir: &Path, snap: &Snapshot) -> Result<()> {
    let base = SyncBase {
        updated_at: chrono::Utc::now().to_rfc3339(),
        items: snap.fingerprints(),
    };
    let json = serde_json::to_string_pretty(&base)
        .map_err(|e| YeCryptError::Serialization(e.to_string()))?;
    crate::at_rest::write(&dir.join(BASE_FILE), json)?;
    Ok(())
}

#[derive(Debug, Clone, Copy, Serialize, PartialEq, Eq)]
#[serde(rename_all = "lowercase")]
pub enum SyncKind {
    /// Both machines changed the item differently since the last sync.
    Conflict,
    /// Only the other machine changed it.
    Remote,
    /// Only this machine changed it.
    Local,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct SideInfo {
    pub label: String,
    pub updated_at: Option<String>,
    /// Non-secret fields of this side, for side-by-side display.
    pub fields: Vec<FieldChange>,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct SyncItem {
    /// `category:id`, the key used in resolutions.
    pub key: String,
    pub category: String,
    pub category_label: String,
    pub id: String,
    pub label: String,
    pub kind: SyncKind,
    /// `None` means the item does not exist on that side (added elsewhere or deleted).
    pub local: Option<SideInfo>,
    pub remote: Option<SideInfo>,
    /// What differs between the two sides.
    pub differences: Vec<FieldChange>,
    /// What happens if the user does not choose: "local" or "remote"; `None` for conflicts.
    pub default_choice: Option<String>,
    /// For conflicts: the side with the later timestamp.
    pub newer: Option<String>,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct SyncPreview {
    pub items: Vec<SyncItem>,
    pub conflicts: usize,
    pub remote_changes: usize,
    pub local_changes: usize,
    /// False when this vault has never synced: deletions cannot be told apart from additions.
    pub has_base: bool,
    pub remote_exported_at: String,
}

fn side(snap: &Snapshot, cat: &str, v: &Value) -> SideInfo {
    let fields = v
        .as_object()
        .map(|o| {
            o.iter()
                .filter(|(k, _)| SAFE_FIELDS.contains(&snake(k).as_str()))
                .map(|(k, val)| FieldChange {
                    field: snake(k),
                    from: None,
                    to: Some(display(val)),
                })
                .collect()
        })
        .unwrap_or_default();
    SideInfo {
        label: snap.describe(cat, v),
        updated_at: updated_at(v),
        fields,
    }
}

pub fn preview_sync(
    base: Option<&BTreeMap<String, String>>,
    local: &Snapshot,
    remote: &Snapshot,
) -> SyncPreview {
    let empty = Items::new();
    let mut items = Vec::new();
    for (cat, cat_label) in CATEGORIES {
        let (li, ri) = (
            local.items(cat).unwrap_or(&empty),
            remote.items(cat).unwrap_or(&empty),
        );
        let ids: BTreeSet<&String> = li.keys().chain(ri.keys()).collect();
        for id in ids {
            let (lv, rv) = (li.get(id), ri.get(id));
            let (lf, rf) = (lv.map(fingerprint), rv.map(fingerprint));
            if lf == rf {
                continue;
            }
            let key = format!("{cat}:{id}");
            let kind = match base {
                Some(b) => {
                    let bf = b.get(&key);
                    if lf.as_ref() == bf {
                        SyncKind::Remote
                    } else if rf.as_ref() == bf {
                        SyncKind::Local
                    } else {
                        SyncKind::Conflict
                    }
                }
                // Without history, an item that exists on one side only is an addition.
                None => match (lv, rv) {
                    (Some(_), Some(_)) => SyncKind::Conflict,
                    (None, Some(_)) => SyncKind::Remote,
                    _ => SyncKind::Local,
                },
            };
            let (default_choice, newer) = match kind {
                SyncKind::Remote => (Some("remote".to_string()), None),
                SyncKind::Local => (Some("local".to_string()), None),
                SyncKind::Conflict => {
                    let n = match (lv.and_then(updated_at), rv.and_then(updated_at)) {
                        (Some(l), Some(r)) if l > r => Some("local".to_string()),
                        (Some(l), Some(r)) if r > l => Some("remote".to_string()),
                        _ => None,
                    };
                    (None, n)
                }
            };
            let differences = match (lv, rv) {
                (Some(l), Some(r)) => field_changes(l, r),
                _ => Vec::new(),
            };
            let label = rv
                .map(|v| remote.describe(cat, v))
                .or_else(|| lv.map(|v| local.describe(cat, v)))
                .unwrap_or_default();
            items.push(SyncItem {
                key,
                category: cat.into(),
                category_label: cat_label.into(),
                id: id.clone(),
                label,
                kind,
                local: lv.map(|v| side(local, cat, v)),
                remote: rv.map(|v| side(remote, cat, v)),
                differences,
                default_choice,
                newer,
            });
        }
    }
    let count = |k: SyncKind| items.iter().filter(|i| i.kind == k).count();
    SyncPreview {
        conflicts: count(SyncKind::Conflict),
        remote_changes: count(SyncKind::Remote),
        local_changes: count(SyncKind::Local),
        has_base: base.is_some(),
        remote_exported_at: remote.exported_at.clone(),
        items,
    }
}

/// The side chosen for an item: the user's pick, else the default. `None` = still undecided.
fn choice_for<'a>(item: &'a SyncItem, choices: &'a HashMap<String, String>) -> Option<&'a str> {
    choices
        .get(&item.key)
        .map(String::as_str)
        .or(item.default_choice.as_deref())
}

/// Builds the merged state: for every differing item the user's choice (or the default) decides
/// which side's record survives; a side that lacks the item means it is removed.
pub fn resolve(
    preview: &SyncPreview,
    local: &Snapshot,
    remote: &Snapshot,
    choices: &HashMap<String, String>,
) -> Result<Snapshot> {
    let mut out = local.clone();
    for item in &preview.items {
        let choice = choice_for(item, choices).ok_or_else(|| {
            YeCryptError::InvalidFormat(format!(
                "Choose which version to keep for: {} ({})",
                item.label, item.category_label
            ))
        })?;
        let source = match choice {
            "local" => local,
            "remote" => remote,
            other => {
                return Err(YeCryptError::InvalidFormat(format!(
                    "Unknown choice '{other}'"
                )))
            }
        };
        let cat = out.cats.entry(item.category.clone()).or_default();
        match source.items(&item.category).and_then(|m| m.get(&item.id)) {
            Some(v) => {
                cat.insert(item.id.clone(), v.clone());
            }
            None => {
                cat.remove(&item.id);
            }
        }
    }
    Ok(out)
}

fn typed<T: serde::de::DeserializeOwned>(items: Option<&Items>) -> Result<Vec<T>> {
    items
        .map(|m| {
            m.values()
                .map(|v| {
                    serde_json::from_value(v.clone())
                        .map_err(|e| YeCryptError::Serialization(e.to_string()))
                })
                .collect()
        })
        .unwrap_or_else(|| Ok(Vec::new()))
}

// ───────────────────────────── commands ─────────────────────────────

#[derive(Debug, Clone, Deserialize)]
#[serde(tag = "kind", rename_all = "camelCase")]
pub enum BackupSource {
    Current,
    File {
        path: String,
    },
    #[serde(rename_all = "camelCase")]
    Cloud {
        provider: CloudProvider,
        remote_id: String,
    },
}

fn source_label(s: &BackupSource) -> String {
    match s {
        BackupSource::Current => "Current vault".into(),
        BackupSource::File { path } => Path::new(path)
            .file_name()
            .map(|n| n.to_string_lossy().into_owned())
            .unwrap_or_else(|| path.clone()),
        BackupSource::Cloud { remote_id, .. } => remote_id
            .rsplit('/')
            .next()
            .unwrap_or(remote_id)
            .to_string(),
    }
}

/// Fetches the (still encrypted) bytes of a non-current source without blocking the UI thread.
async fn fetch_bytes(cloud: &CloudSyncStore, src: &BackupSource) -> Result<Option<Vec<u8>>> {
    match src {
        BackupSource::Current => Ok(None),
        BackupSource::File { path } => Ok(Some(fs::read(path)?)),
        BackupSource::Cloud {
            provider,
            remote_id,
        } => {
            let (store, provider, rid) = (cloud.clone(), *provider, remote_id.clone());
            let bytes = tokio::task::spawn_blocking(move || {
                download_bytes_from_cloud(&store, provider, &rid)
            })
            .await
            .map_err(|e| YeCryptError::PqcError(e.to_string()))??;
            Ok(Some(bytes))
        }
    }
}

#[allow(clippy::too_many_arguments)]
fn snapshot_of(
    bytes: Option<Vec<u8>>,
    passphrase: &str,
    vault: &KeyVault,
    signing: &SigningVault,
    notes: &NotesVault,
    auth: &AuthenticatorVault,
    passwords: &PasswordVault,
    envs: &EnvVault,
    files: &crate::file_vault::FileVault,
) -> Result<Snapshot> {
    let payload = match bytes {
        Some(b) => decrypt_backup_bytes(&b, passphrase)?,
        None => build_payload(vault, signing, notes, auth, passwords, envs, files)?,
    };
    Snapshot::from_payload(&payload)
}

/// Compares two versions (backup file, cloud version or the current vault) item by item.
#[tauri::command]
#[allow(clippy::too_many_arguments)]
pub async fn compare_vault_versions(
    cloud: State<'_, CloudSyncStore>,
    vault: State<'_, KeyVault>,
    signing: State<'_, SigningVault>,
    notes: State<'_, NotesVault>,
    auth: State<'_, AuthenticatorVault>,
    passwords: State<'_, PasswordVault>,
    envs: State<'_, EnvVault>,
    files: State<'_, crate::file_vault::FileVault>,
    a: BackupSource,
    passphrase_a: String,
    b: BackupSource,
    passphrase_b: String,
) -> Result<VaultDiff> {
    let (bytes_a, bytes_b) = (fetch_bytes(&cloud, &a).await?, fetch_bytes(&cloud, &b).await?);
    let sa = snapshot_of(bytes_a, &passphrase_a, &vault, &signing, &notes, &auth, &passwords, &envs, &files)?;
    let sb = snapshot_of(bytes_b, &passphrase_b, &vault, &signing, &notes, &auth, &passwords, &envs, &files)?;
    Ok(diff_snapshots(&sa, &sb, &source_label(&a), &source_label(&b)))
}

/// Shows what differs between this machine and a backup from another machine, before merging.
#[tauri::command]
#[allow(clippy::too_many_arguments)]
pub async fn preview_sync_conflicts(
    paths: State<'_, ActiveVaultPaths>,
    cloud: State<'_, CloudSyncStore>,
    vault: State<'_, KeyVault>,
    signing: State<'_, SigningVault>,
    notes: State<'_, NotesVault>,
    auth: State<'_, AuthenticatorVault>,
    passwords: State<'_, PasswordVault>,
    envs: State<'_, EnvVault>,
    files: State<'_, crate::file_vault::FileVault>,
    remote: BackupSource,
    passphrase: String,
) -> Result<SyncPreview> {
    let bytes = fetch_bytes(&cloud, &remote).await?;
    if bytes.is_none() {
        return Err(YeCryptError::InvalidFormat(
            "Pick a backup file or a cloud version to merge.".into(),
        ));
    }
    let r = snapshot_of(bytes, &passphrase, &vault, &signing, &notes, &auth, &passwords, &envs, &files)?;
    let l = snapshot_of(None, "", &vault, &signing, &notes, &auth, &passwords, &envs, &files)?;
    let base = load_base(&paths.active_dir);
    Ok(preview_sync(base.as_ref(), &l, &r))
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct SyncApplyResult {
    pub kept_local: usize,
    pub took_remote: usize,
    /// Safety copy of this machine's vault written before anything changed.
    pub safety_backup: String,
}

/// Applies the user's per-item choices. A safety backup of the current vault is written first.
#[tauri::command]
#[allow(clippy::too_many_arguments)]
pub async fn apply_sync_resolution(
    paths: State<'_, ActiveVaultPaths>,
    cloud: State<'_, CloudSyncStore>,
    history: State<'_, OperationHistory>,
    vault: State<'_, KeyVault>,
    signing: State<'_, SigningVault>,
    notes: State<'_, NotesVault>,
    auth: State<'_, AuthenticatorVault>,
    passwords: State<'_, PasswordVault>,
    envs: State<'_, EnvVault>,
    files: State<'_, crate::file_vault::FileVault>,
    remote: BackupSource,
    passphrase: String,
    choices: HashMap<String, String>,
) -> Result<SyncApplyResult> {
    let bytes = fetch_bytes(&cloud, &remote).await?;
    let r = snapshot_of(bytes, &passphrase, &vault, &signing, &notes, &auth, &passwords, &envs, &files)?;
    let l = snapshot_of(None, "", &vault, &signing, &notes, &auth, &passwords, &envs, &files)?;
    let base = load_base(&paths.active_dir);
    let preview = preview_sync(base.as_ref(), &l, &r);
    let merged = resolve(&preview, &l, &r, &choices)?;

    // Safety net: a restorable copy of this machine's state, written before anything changes.
    let dir = paths.active_dir.join("pre-sync-backups");
    fs::create_dir_all(&dir)?;
    let safety = dir.join(format!(
        "pre-sync-{}.yec-backup",
        chrono::Utc::now().format("%Y%m%d-%H%M%S")
    ));
    let safety_str = safety.display().to_string();
    export_full_backup(&vault, &signing, &notes, &auth, &passwords, &envs, &files, &safety_str, &passphrase)?;

    let c = &merged.cats;
    vault.restore(typed(c.get("pqcKeys"))?, false)?;
    signing.restore(typed(c.get("signingKeys"))?, false)?;
    notes.restore(typed(c.get("notes"))?, false)?;
    auth.restore(typed(c.get("otp"))?, false)?;
    passwords.restore(typed(c.get("passwords"))?, false)?;
    envs.restore(typed(c.get("env"))?, false)?;
    files.restore(typed(c.get("files"))?, false)?;
    save_base(&paths.active_dir, &merged)?;

    let took_remote = preview
        .items
        .iter()
        .filter(|i| choice_for(i, &choices) == Some("remote"))
        .count();
    history.record(
        "Vault Sync Merge",
        &source_label(&remote),
        None,
        &format!(
            "{} item(s) from the other copy, {} kept",
            took_remote,
            preview.items.len() - took_remote
        ),
    );
    Ok(SyncApplyResult {
        kept_local: preview.items.len() - took_remote,
        took_remote,
        safety_backup: safety_str,
    })
}

/// Records the given vault state as "in sync" (called after a successful upload).
pub fn record_synced_state(dir: &Path, payload: &VaultBackupPayload) {
    if let Ok(snap) = Snapshot::from_payload(payload) {
        let _ = save_base(dir, &snap);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn snap(entries: &[(&str, &str, Value)]) -> Snapshot {
        let mut s = Snapshot::default();
        for (cat, id, v) in entries {
            let mut v = v.clone();
            v["id"] = json!(id);
            s.cats
                .entry((*cat).to_string())
                .or_default()
                .insert((*id).to_string(), v);
        }
        s
    }

    fn pw(updated: &str, ct: &str) -> Value {
        json!({"key_id":"k1","created_at":"2026-01-01","updated_at":updated,"ciphertext_b64":ct,"nonce_b64":"n"})
    }

    fn otp(issuer: &str, secret: &str) -> Value {
        json!({"issuer":issuer,"account":"me","secretB32":secret,"period":30,"createdAt":"2026-01-01"})
    }

    #[test]
    fn diff_reports_added_removed_changed_without_leaking_secrets() {
        let a = snap(&[
            ("passwords", "p1", pw("2026-01-01", "AAA")),
            ("passwords", "p2", pw("2026-01-01", "BBB")),
            ("otp", "o1", otp("GitHub", "SECRETONE")),
            ("pqcKeys", "k1", json!({"label":"Main","created_at":"2026-01-01"})),
        ]);
        let b = snap(&[
            ("passwords", "p1", pw("2026-03-01", "CCC")), // changed
            ("passwords", "p3", pw("2026-02-01", "DDD")), // added; p2 removed
            ("otp", "o1", otp("GitHub Inc", "SECRETTWO")), // issuer + secret changed
            ("pqcKeys", "k1", json!({"label":"Main","created_at":"2026-01-01"})),
        ]);
        let d = diff_snapshots(&a, &b, "A", "B");
        assert_eq!((d.total_added, d.total_removed, d.total_changed), (1, 1, 2));

        let pws = d.categories.iter().find(|c| c.key == "passwords").unwrap();
        assert_eq!(pws.added[0].id, "p3");
        assert_eq!(pws.removed[0].id, "p2");
        let ch = &pws.changed[0];
        assert!(ch.changes.iter().any(|c| c.field == "encrypted content" && c.from.is_none()));
        assert!(ch
            .changes
            .iter()
            .any(|c| c.field == "updated_at" && c.to.as_deref() == Some("2026-03-01")));

        let otps = d.categories.iter().find(|c| c.key == "otp").unwrap();
        let oc = &otps.changed[0];
        assert!(oc.changes.iter().any(|c| c.field == "issuer"
            && c.from.as_deref() == Some("GitHub")
            && c.to.as_deref() == Some("GitHub Inc")));
        assert!(oc.changes.iter().any(|c| c.field == "secret"));

        let json = serde_json::to_string(&d).unwrap();
        for leak in ["SECRETONE", "SECRETTWO", "AAA", "CCC", "BBB", "DDD"] {
            assert!(!json.contains(leak), "diff leaked {leak}");
        }
        assert_eq!(
            d.categories.iter().find(|c| c.key == "pqcKeys").unwrap().unchanged,
            1
        );
    }

    #[test]
    fn three_way_tells_conflicts_from_one_sided_changes_and_deletions() {
        let base_state = snap(&[
            ("passwords", "same", pw("t0", "S")),
            ("passwords", "mine", pw("t0", "M0")),
            ("passwords", "theirs", pw("t0", "T0")),
            ("passwords", "both", pw("t0", "B0")),
            ("passwords", "theirs_deleted", pw("t0", "X")),
            ("passwords", "mine_deleted_theirs_edited", pw("t0", "Y0")),
        ]);
        let base = base_state.fingerprints();
        let local = snap(&[
            ("passwords", "same", pw("t0", "S")),
            ("passwords", "mine", pw("t1", "M1")),
            ("passwords", "theirs", pw("t0", "T0")),
            ("passwords", "both", pw("t2", "B-local")),
            ("passwords", "theirs_deleted", pw("t0", "X")),
            ("passwords", "new_local", pw("t1", "NL")),
        ]);
        let remote = snap(&[
            ("passwords", "same", pw("t0", "S")),
            ("passwords", "mine", pw("t0", "M0")),
            ("passwords", "theirs", pw("t1", "T1")),
            ("passwords", "both", pw("t3", "B-remote")),
            ("passwords", "mine_deleted_theirs_edited", pw("t1", "Y1")),
            ("passwords", "new_remote", pw("t1", "NR")),
        ]);
        let p = preview_sync(Some(&base), &local, &remote);
        let kind = |id: &str| p.items.iter().find(|i| i.id == id).map(|i| i.kind);
        assert_eq!(kind("same"), None);
        assert_eq!(kind("mine"), Some(SyncKind::Local));
        assert_eq!(kind("theirs"), Some(SyncKind::Remote));
        assert_eq!(kind("both"), Some(SyncKind::Conflict));
        assert_eq!(kind("theirs_deleted"), Some(SyncKind::Remote), "remote deleted, local untouched");
        assert_eq!(kind("mine_deleted_theirs_edited"), Some(SyncKind::Conflict));
        assert_eq!(kind("new_local"), Some(SyncKind::Local));
        assert_eq!(kind("new_remote"), Some(SyncKind::Remote));
        assert_eq!((p.conflicts, p.remote_changes, p.local_changes), (2, 3, 2));
        assert!(p.has_base);

        let both = p.items.iter().find(|i| i.id == "both").unwrap();
        assert_eq!(both.newer.as_deref(), Some("remote"), "t3 > t2");
        assert_eq!(both.default_choice, None);
        assert!(both.local.is_some() && both.remote.is_some());
    }

    #[test]
    fn without_a_base_one_sided_items_are_additions_never_deletions() {
        let local = snap(&[("passwords", "a", pw("t0", "A")), ("passwords", "c", pw("t0", "C1"))]);
        let remote = snap(&[("passwords", "b", pw("t0", "B")), ("passwords", "c", pw("t1", "C2"))]);
        let p = preview_sync(None, &local, &remote);
        assert!(!p.has_base);
        let kind = |id: &str| p.items.iter().find(|i| i.id == id).unwrap().kind;
        assert_eq!(kind("a"), SyncKind::Local);
        assert_eq!(kind("b"), SyncKind::Remote);
        assert_eq!(kind("c"), SyncKind::Conflict);

        // A conflict needs an explicit pick.
        assert!(resolve(&p, &local, &remote, &HashMap::new()).is_err());
        let mut choices = HashMap::new();
        choices.insert("passwords:c".to_string(), "remote".to_string());
        let merged = resolve(&p, &local, &remote, &choices).unwrap();
        let ids: Vec<_> = merged.cats["passwords"].keys().cloned().collect();
        assert_eq!(ids, ["a", "b", "c"]);
        assert_eq!(merged.cats["passwords"]["c"]["ciphertext_b64"], "C2");

        choices.insert("passwords:c".to_string(), "local".to_string());
        let merged = resolve(&p, &local, &remote, &choices).unwrap();
        assert_eq!(merged.cats["passwords"]["c"]["ciphertext_b64"], "C1");
        choices.insert("passwords:c".to_string(), "bogus".to_string());
        assert!(resolve(&p, &local, &remote, &choices).is_err());
    }

    #[test]
    fn accepting_a_remote_deletion_removes_the_item() {
        let base = snap(&[("passwords", "gone", pw("t0", "X"))]).fingerprints();
        let local = snap(&[("passwords", "gone", pw("t0", "X"))]);
        let remote = snap(&[]);
        let p = preview_sync(Some(&base), &local, &remote);
        assert_eq!(p.items[0].kind, SyncKind::Remote);
        let merged = resolve(&p, &local, &remote, &HashMap::new()).unwrap();
        assert!(merged.cats["passwords"].is_empty());
    }

    #[test]
    fn base_file_round_trips() {
        let dir = std::env::temp_dir().join(format!("yec-base-{}", std::process::id()));
        fs::create_dir_all(&dir).unwrap();
        assert!(load_base(&dir).is_none());
        let s = snap(&[("passwords", "p1", pw("t0", "A"))]);
        save_base(&dir, &s).unwrap();
        assert_eq!(load_base(&dir).unwrap(), s.fingerprints());
        let _ = fs::remove_dir_all(&dir);
    }
}
