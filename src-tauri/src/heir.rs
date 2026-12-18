//! Heir / emergency access.
//!
//! The owner picks a trusted contact and a number of days. YeCrypt makes a fresh recovery key,
//! seals it to the contact's public key and writes the sealed package to a file the owner hands
//! over (or puts in a shared folder). A second small file, the heartbeat, holds the date of the
//! owner's last unlock; every time the owner unlocks the app it is rewritten.
//!
//! The heir's YeCrypt opens the package only once the heartbeat is more than N days old, and only
//! shows the key then. This is a courtesy lock, not cryptography: the package is already sealed to
//! the heir's key, so a heir willing to tamper with their own copy of the app, or with the
//! heartbeat file, could read it early. Pick an heir you trust that far.
//!
//! A program that is not running can not release anything on its own, which is why the release is
//! checked by the heir's app and not pushed out by the owner's.

use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};

use chrono::{DateTime, Duration, Utc};
use serde::{Deserialize, Serialize};
use tauri::{AppHandle, Manager, State};

use crate::contacts::{inspect_signature, open_share, seal_share, share_recipients, ContactStore, SignatureInfo};
use crate::crypto::signatures::SigningVault;
use sha3::{Digest, Sha3_256};
use crate::error::{Result, YeCryptError};
use crate::lock::MasterLockState;
use crate::vault::KeyVault;

const FILE: &str = "heir_plan.json";
const PACKAGE_KIND: &str = "recovery";
const MIN_DAYS: u32 = 7;
const MAX_DAYS: u32 = 3650;

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct HeirPlan {
    pub contact_id: String,
    pub contact_name: String,
    pub package_id: String,
    pub days: u32,
    pub created_at: String,
    pub last_checkin: String,
    #[serde(default)]
    pub heartbeat_path: Option<String>,
    #[serde(default)]
    pub package_path: Option<String>,
    /// Authenticates the heartbeat. It also travels, sealed, inside the heir's package.
    #[serde(default)]
    pub heartbeat_key: String,
}

#[derive(Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
struct Heartbeat {
    package_id: String,
    last_checkin: String,
    days: u32,
    /// Keyed hash over the fields above, so that only the owner's app (and the heir, once the
    /// package is open) can produce a heartbeat the heir's app will accept.
    #[serde(default)]
    mac: String,
}

fn heartbeat_mac(key: &str, package_id: &str, last_checkin: &str, days: u32) -> String {
    let mut h = Sha3_256::new();
    h.update(b"yec-heartbeat-v1");
    for part in [key.as_bytes(), package_id.as_bytes(), last_checkin.as_bytes(), &days.to_be_bytes()] {
        h.update((part.len() as u32).to_be_bytes());
        h.update(part);
    }
    hex::encode(h.finalize())
}

#[derive(Clone)]
pub struct HeirStore {
    file: PathBuf,
    plan: Arc<Mutex<Option<HeirPlan>>>,
}

impl HeirStore {
    pub fn load(dir: PathBuf) -> Result<Self> {
        std::fs::create_dir_all(&dir)?;
        let file = dir.join(FILE);
        let plan = if file.exists() {
            serde_json::from_str(&crate::at_rest::read_to_string(&file)?).ok()
        } else {
            None
        };
        Ok(Self { file, plan: Arc::new(Mutex::new(plan)) })
    }

    fn lock(&self) -> Result<std::sync::MutexGuard<'_, Option<HeirPlan>>> {
        self.plan.lock().map_err(|_| YeCryptError::InvalidPath("Heir plan lock poisoned".into()))
    }

    fn persist(&self, plan: &Option<HeirPlan>) -> Result<()> {
        match plan {
            Some(p) => {
                let json = serde_json::to_string(p).map_err(|e| YeCryptError::Serialization(e.to_string()))?;
                Ok(crate::at_rest::write(&self.file, json)?)
            }
            None => {
                let _ = std::fs::remove_file(&self.file);
                Ok(())
            }
        }
    }

    pub fn get(&self) -> Result<Option<HeirPlan>> {
        Ok(self.lock()?.clone())
    }

    /// Records that the owner is here and refreshes the heartbeat file. Failures to write the
    /// file (a disconnected drive) must not stop the unlock, so they are returned, not raised.
    pub fn checkin(&self) -> Result<()> {
        let mut g = self.lock()?;
        let Some(plan) = g.as_mut() else { return Ok(()) };
        plan.last_checkin = Utc::now().to_rfc3339();
        let plan = plan.clone();
        self.persist(&g)?;
        drop(g);
        write_heartbeat(&plan)
    }
}

fn write_heartbeat(plan: &HeirPlan) -> Result<()> {
    let Some(path) = plan.heartbeat_path.as_deref() else { return Ok(()) };
    let mac = heartbeat_mac(&plan.heartbeat_key, &plan.package_id, &plan.last_checkin, plan.days);
    let hb = Heartbeat { package_id: plan.package_id.clone(), last_checkin: plan.last_checkin.clone(), days: plan.days, mac };
    let json = serde_json::to_vec_pretty(&hb).map_err(|e| YeCryptError::Serialization(e.to_string()))?;
    std::fs::write(path, json)?;
    Ok(())
}

/// Called after every successful unlock. Never fails the unlock.
pub fn checkin(app: &AppHandle) {
    if let Some(store) = app.try_state::<HeirStore>() {
        if store.checkin().is_err() {
            crate::notify::notify(
                app,
                crate::notify::Category::RotationDue,
                &format!("heir-heartbeat:{}", Utc::now().format("%Y-%m-%d")),
                "Your heir's heartbeat file could not be updated",
                "Open Contacts & Sharing → Emergency access and choose a reachable location, or your heir may be able to open the key early.",
            );
        }
    }
}

/// Days until the heir could open the package, if a plan exists.
fn days_left(plan: &HeirPlan, now: DateTime<Utc>) -> Option<i64> {
    let last = DateTime::parse_from_rfc3339(&plan.last_checkin).ok()?.with_timezone(&Utc);
    Some((last + Duration::days(plan.days as i64) - now).num_days())
}

/// Daily reminder when the owner has been away long enough that the heir is close to access.
pub fn warn_if_close(app: &AppHandle) {
    let Some(store) = app.try_state::<HeirStore>() else { return };
    let Ok(Some(plan)) = store.get() else { return };
    if let Some(left) = days_left(&plan, Utc::now()) {
        if left <= 7 {
            crate::notify::notify(
                app,
                crate::notify::Category::RotationDue,
                &format!("heir-close:{}", Utc::now().format("%Y-%m-%d")),
                "Your heir can soon open your recovery key",
                &if left <= 0 {
                    format!("{} can already open it. Unlock YeCrypt to reset the countdown.", plan.contact_name)
                } else {
                    format!("In {left} day(s) {} can open it. Unlock YeCrypt to reset the countdown.", plan.contact_name)
                },
            );
        }
    }
}

fn random_id() -> String {
    use rand::rngs::SysRng;
    use rand_core::{Rng as _, UnwrapErr};
    let mut b = [0u8; 12];
    UnwrapErr(SysRng).fill_bytes(&mut b);
    hex::encode(b)
}

// ───────────────────────────── owner commands ─────────────────────────────

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct HeirPlanCreated {
    pub plan: HeirPlan,
    /// The new recovery key, shown to the owner once as well.
    pub key: String,
}

#[tauri::command]
pub fn get_heir_plan(store: State<'_, HeirStore>) -> Result<Option<HeirPlan>> {
    Ok(store.get()?.map(hide_key))
}

fn hide_key(mut p: HeirPlan) -> HeirPlan {
    p.heartbeat_key.clear();
    p
}

/// Makes a new recovery key (replacing the old one), seals it to the contact and writes both files.
#[tauri::command]
pub fn create_heir_plan(
    paths: State<'_, crate::ActiveVaultPaths>,
    lock: State<'_, MasterLockState>,
    contacts: State<'_, ContactStore>,
    signing: State<'_, SigningVault>,
    store: State<'_, HeirStore>,
    contact_id: String,
    passphrase: String,
    days: u32,
    package_path: String,
    heartbeat_path: String,
    signing_key_id: Option<String>,
    signing_passphrase: Option<String>,
) -> Result<HeirPlanCreated> {
    if !(MIN_DAYS..=MAX_DAYS).contains(&days) {
        return Err(YeCryptError::InvalidKey(format!("Choose between {MIN_DAYS} and {MAX_DAYS} days.")));
    }
    if !lock.status()?.enabled {
        return Err(YeCryptError::InvalidKey("Enable the Master Lock first: the heir receives its recovery key.".into()));
    }
    lock.check_passphrase(&passphrase)?;
    let contact = contacts.get(&contact_id)?;
    if package_path == heartbeat_path {
        return Err(YeCryptError::InvalidPath("The package and the heartbeat must be different files.".into()));
    }

    let canonical = crate::recovery::generate_canonical_key();
    let formatted = crate::recovery::format_key(&canonical);
    let package_id = random_id();
    let heartbeat_key = format!("{}{}", random_id(), random_id());
    let now = Utc::now().to_rfc3339();
    let owner = "Vault owner";
    let signer_record = signing_key_id.filter(|s| !s.is_empty()).map(|id| signing.get(&id)).transpose()?;
    let signer = signer_record.as_ref().map(|r| (r, signing_passphrase.as_deref().filter(|p| !p.is_empty())));
    let bytes = seal_share(
        &[contact.public_key_b64.as_str()],
        owner,
        PACKAGE_KIND,
        "Emergency recovery key",
        serde_json::json!({ "key": formatted, "packageId": package_id, "heartbeatKey": heartbeat_key }),
        signer,
    )?;
    std::fs::write(Path::new(&package_path), bytes)?;

    // Only now is the old key replaced: a failure above leaves the previous one working.
    if crate::at_rest::is_enabled(&paths.active_dir) {
        crate::at_rest::add_wrap(&paths.active_dir, "recovery", canonical.as_bytes())?;
    }
    lock.set_recovery_secret(&canonical, now.clone())?;

    let plan = HeirPlan {
        contact_id: contact.id,
        contact_name: contact.name,
        package_id,
        days,
        created_at: now.clone(),
        last_checkin: now,
        heartbeat_path: Some(heartbeat_path),
        package_path: Some(package_path),
        heartbeat_key,
    };
    write_heartbeat(&plan)?;
    let mut g = store.lock()?;
    *g = Some(plan.clone());
    store.persist(&g)?;
    Ok(HeirPlanCreated { plan: hide_key(plan), key: formatted })
}

#[tauri::command]
pub fn update_heir_days(store: State<'_, HeirStore>, days: u32) -> Result<HeirPlan> {
    if !(MIN_DAYS..=MAX_DAYS).contains(&days) {
        return Err(YeCryptError::InvalidKey(format!("Choose between {MIN_DAYS} and {MAX_DAYS} days.")));
    }
    let mut g = store.lock()?;
    let plan = g.as_mut().ok_or_else(|| YeCryptError::InvalidKey("There is no heir plan.".into()))?;
    plan.days = days;
    let out = plan.clone();
    store.persist(&g)?;
    drop(g);
    write_heartbeat(&out)?;
    Ok(hide_key(out))
}

/// Rewrites the heartbeat file now (for example after pointing it at a new folder).
#[tauri::command]
pub fn sync_heir_heartbeat(store: State<'_, HeirStore>) -> Result<HeirPlan> {
    store.checkin()?;
    store.get()?.map(hide_key).ok_or_else(|| YeCryptError::InvalidKey("There is no heir plan.".into()))
}

/// Ends the plan. The recovery key already handed over keeps working until a new one is made.
#[tauri::command]
pub fn delete_heir_plan(store: State<'_, HeirStore>) -> Result<()> {
    let mut g = store.lock()?;
    if let Some(plan) = g.as_ref() {
        if let Some(p) = &plan.heartbeat_path {
            let _ = std::fs::remove_file(p);
        }
    }
    *g = None;
    store.persist(&g)
}

// ───────────────────────────── heir commands ─────────────────────────────

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct HeirStatus {
    /// "waiting" until the date passes, then "released".
    pub state: String,
    pub last_checkin: String,
    pub opens_at: String,
    pub days: u32,
    pub days_left: i64,
    /// Only present once released.
    pub key: Option<String>,
    /// Who sealed the package, when it was signed.
    pub signature: Option<SignatureInfo>,
}

/// Which of the heir's keys the package needs, so the screen can ask for its passphrase.
#[tauri::command]
pub fn inspect_heir_package(
    vault: State<'_, KeyVault>,
    package_path: String,
) -> Result<Option<crate::crypto::types::KeyPairSummary>> {
    let raw = std::fs::read(&package_path)?;
    let fps = share_recipients(&raw)?;
    Ok(vault.list()?.into_iter().find(|k| fps.iter().any(|f| f.eq_ignore_ascii_case(&k.fingerprint_hex))))
}

pub fn evaluate(
    raw: &[u8],
    heartbeat_raw: &[u8],
    key_record: &crate::crypto::pqc::StoredKeyRecord,
    key_passphrase: Option<&str>,
    now: DateTime<Utc>,
) -> Result<HeirStatus> {
    let item = open_share(raw, key_record, key_passphrase)?;
    if item.kind != PACKAGE_KIND {
        return Err(YeCryptError::InvalidFormat("That file is not an emergency package.".into()));
    }
    let package_id = item.data.get("packageId").and_then(|v| v.as_str()).unwrap_or_default();
    let hb: Heartbeat = serde_json::from_slice(heartbeat_raw)
        .map_err(|_| YeCryptError::InvalidFormat("That is not a heartbeat file.".into()))?;
    if hb.package_id != package_id {
        return Err(YeCryptError::InvalidFormat("This heartbeat belongs to a different package.".into()));
    }
    let hb_key = item.data.get("heartbeatKey").and_then(|v| v.as_str()).unwrap_or_default();
    let expected = heartbeat_mac(hb_key, &hb.package_id, &hb.last_checkin, hb.days);
    if hb_key.is_empty() || !crate::lan_sync::same_bytes(expected.as_bytes(), hb.mac.as_bytes()) {
        return Err(YeCryptError::InvalidFormat(
            "The heartbeat file was not written by the owner's YeCrypt, or was changed.".into(),
        ));
    }
    let last = DateTime::parse_from_rfc3339(&hb.last_checkin)
        .map_err(|_| YeCryptError::InvalidFormat("The heartbeat date is unreadable.".into()))?
        .with_timezone(&Utc);
    let opens = last + Duration::days(hb.days as i64);
    let released = now >= opens;
    let key = released.then(|| item.data.get("key").and_then(|v| v.as_str()).map(str::to_string)).flatten();
    Ok(HeirStatus {
        state: if released { "released" } else { "waiting" }.into(),
        last_checkin: hb.last_checkin,
        opens_at: opens.to_rfc3339(),
        days: hb.days,
        days_left: if released { 0 } else { (opens - now).num_days() + 1 },
        key,
        signature: None,
    })
}

#[tauri::command]
pub async fn decrypt_heir_package(
    vault: State<'_, KeyVault>,
    contacts: State<'_, ContactStore>,
    package_path: String,
    heartbeat_path: String,
    key_passphrase: Option<String>,
) -> Result<HeirStatus> {
    let raw = std::fs::read(&package_path)?;
    let hb = std::fs::read(&heartbeat_path)?;
    let fps = share_recipients(&raw)?;
    let key = vault
        .list()?
        .into_iter()
        .find(|k| fps.iter().any(|f| f.eq_ignore_ascii_case(&k.fingerprint_hex)))
        .ok_or_else(|| YeCryptError::InvalidKey("None of your keys can open this package.".into()))?;
    let record = vault.get(&key.id)?;
    let signature = inspect_signature(&raw, &contacts.list()?)?;
    let mut status = tokio::task::spawn_blocking(move || evaluate(&raw, &hb, &record, key_passphrase.as_deref(), Utc::now()))
        .await
        .map_err(|e| YeCryptError::PqcError(e.to_string()))??;
    status.signature = signature;
    Ok(status)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::crypto::pqc::generate_hybrid_keypair;

    fn package(heir: &crate::crypto::pqc::StoredKeyRecord, id: &str) -> Vec<u8> {
        seal_share(
            &[heir.public_key_b64.as_str()],
            "Vault owner",
            PACKAGE_KIND,
            "Emergency recovery key",
            serde_json::json!({ "key": "ABCDE-FGHIJ", "packageId": id, "heartbeatKey": HB_KEY }),
            None,
        )
        .unwrap()
    }

    const HB_KEY: &str = "0123456789abcdef0123456789abcdef";

    fn beat_with(key: &str, id: &str, last: DateTime<Utc>, days: u32) -> Vec<u8> {
        let l = last.to_rfc3339();
        let mac = heartbeat_mac(key, id, &l, days);
        serde_json::to_vec(&Heartbeat { package_id: id.into(), last_checkin: l, days, mac }).unwrap()
    }

    fn beat(id: &str, last: DateTime<Utc>, days: u32) -> Vec<u8> {
        beat_with(HB_KEY, id, last, days)
    }

    #[test]
    fn key_is_held_back_until_the_owner_has_been_away_long_enough() {
        let heir = generate_hybrid_keypair("Heir", None).unwrap();
        let pkg = package(&heir, "p1");
        let now = Utc::now();

        let early = evaluate(&pkg, &beat("p1", now - Duration::days(10), 30), &heir, None, now).unwrap();
        assert_eq!(early.state, "waiting");
        assert!(early.key.is_none());
        assert_eq!(early.days_left, 21);

        let late = evaluate(&pkg, &beat("p1", now - Duration::days(31), 30), &heir, None, now).unwrap();
        assert_eq!(late.state, "released");
        assert_eq!(late.key.as_deref(), Some("ABCDE-FGHIJ"));
    }

    #[test]
    fn rejects_a_heartbeat_for_another_package_and_other_keys() {
        let heir = generate_hybrid_keypair("Heir", None).unwrap();
        let other = generate_hybrid_keypair("Other", None).unwrap();
        let pkg = package(&heir, "p1");
        let now = Utc::now();
        assert!(evaluate(&pkg, &beat("p2", now - Duration::days(99), 30), &heir, None, now).is_err());
        assert!(evaluate(&pkg, &beat("p1", now, 30), &other, None, now).is_err());
        assert!(evaluate(&pkg, b"not json", &heir, None, now).is_err());
    }

    #[test]
    fn a_forged_or_edited_heartbeat_is_refused() {
        let heir = generate_hybrid_keypair("Heir", None).unwrap();
        let pkg = package(&heir, "p1");
        let now = Utc::now();
        // Someone who does not know the key can't make an old heartbeat.
        let forged = beat_with("ffffffffffffffffffffffffffffffff", "p1", now - Duration::days(400), 30);
        assert!(evaluate(&pkg, &forged, &heir, None, now).is_err());
        // Editing the date of a genuine heartbeat breaks its mac.
        let mut hb: Heartbeat = serde_json::from_slice(&beat("p1", now, 30)).unwrap();
        hb.last_checkin = (now - Duration::days(400)).to_rfc3339();
        assert!(evaluate(&pkg, &serde_json::to_vec(&hb).unwrap(), &heir, None, now).is_err());
        // A heartbeat without a mac (the first format) is refused too.
        hb.mac.clear();
        assert!(evaluate(&pkg, &serde_json::to_vec(&hb).unwrap(), &heir, None, now).is_err());
    }

    #[test]
    fn plan_survives_a_restart_and_checkin_rewrites_the_heartbeat() {
        let dir = std::env::temp_dir().join(format!("yec-heir-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let hb_path = dir.join("hb.json");
        let store = HeirStore::load(dir.clone()).unwrap();
        let old = (Utc::now() - Duration::days(5)).to_rfc3339();
        let plan = HeirPlan {
            contact_id: "c".into(),
            contact_name: "Ana".into(),
            package_id: "p1".into(),
            days: 30,
            created_at: old.clone(),
            last_checkin: old.clone(),
            heartbeat_path: Some(hb_path.display().to_string()),
            package_path: None,
            heartbeat_key: HB_KEY.into(),
        };
        {
            let mut g = store.lock().unwrap();
            *g = Some(plan);
            store.persist(&g).unwrap();
        }
        store.checkin().unwrap();
        let again = HeirStore::load(dir.clone()).unwrap().get().unwrap().unwrap();
        assert_ne!(again.last_checkin, old);
        let hb: Heartbeat = serde_json::from_slice(&std::fs::read(&hb_path).unwrap()).unwrap();
        assert_eq!(hb.last_checkin, again.last_checkin);
        assert_eq!(hb.package_id, "p1");
        let _ = std::fs::remove_dir_all(dir);
    }
}
