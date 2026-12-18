//! Decoy items (honeytokens): ordinary-looking logins, notes or `.env` files that nobody should
//! ever open. They are flagged here by id only; the access log treats any read of a flagged item
//! as an intrusion signal and raises an alert and a notification straight away.

use std::collections::{BTreeSet, HashMap};
use std::path::PathBuf;
use std::sync::{Arc, Mutex};

use tauri::State;

use crate::error::{Result, YeCryptError};

const FILE: &str = "decoy_items.json";
const KINDS: &[&str] = &["password", "note", "env", "ssh", "attachment"];

#[derive(Clone)]
pub struct DecoyStore {
    file: PathBuf,
    /// kind -> ids
    map: Arc<Mutex<HashMap<String, BTreeSet<String>>>>,
}

impl DecoyStore {
    pub fn load(dir: PathBuf) -> Result<Self> {
        std::fs::create_dir_all(&dir)?;
        let file = dir.join(FILE);
        let map = if file.exists() {
            let raw = crate::at_rest::read_to_string(&file)?;
            serde_json::from_str(&raw).unwrap_or_default()
        } else {
            HashMap::new()
        };
        Ok(Self { file, map: Arc::new(Mutex::new(map)) })
    }

    fn lock(&self) -> Result<std::sync::MutexGuard<'_, HashMap<String, BTreeSet<String>>>> {
        self.map.lock().map_err(|_| YeCryptError::InvalidPath("Decoy items lock poisoned".into()))
    }

    /// Never fails: a broken lock must not stop a secret from opening.
    pub fn contains(&self, kind: &str, id: &str) -> bool {
        self.map.lock().map(|g| g.get(kind).is_some_and(|s| s.contains(id))).unwrap_or(false)
    }

    fn view(&self) -> Result<HashMap<String, Vec<String>>> {
        Ok(self.lock()?.iter().map(|(k, v)| (k.clone(), v.iter().cloned().collect())).collect())
    }

    fn set(&self, kind: &str, id: &str, decoy: bool) -> Result<()> {
        if !KINDS.contains(&kind) {
            return Err(YeCryptError::InvalidFormat(format!("Unknown kind: {kind}")));
        }
        let mut g = self.lock()?;
        let set = g.entry(kind.to_string()).or_default();
        let changed = if decoy { set.insert(id.to_string()) } else { set.remove(id) };
        if changed {
            let json = serde_json::to_string(&*g).map_err(|e| YeCryptError::Serialization(e.to_string()))?;
            crate::at_rest::write(&self.file, json)?;
        }
        Ok(())
    }
}

#[tauri::command]
pub fn get_decoy_items(store: State<'_, DecoyStore>) -> Result<HashMap<String, Vec<String>>> {
    store.view()
}

#[tauri::command]
pub fn set_item_decoy(store: State<'_, DecoyStore>, kind: String, id: String, decoy: bool) -> Result<()> {
    store.set(&kind, &id, decoy)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn flagging_persists_and_is_queryable() {
        let dir = std::env::temp_dir().join(format!("yec-decoy-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let s = DecoyStore::load(dir.clone()).unwrap();
        s.set("password", "a", true).unwrap();
        assert!(s.contains("password", "a"));
        assert!(!s.contains("note", "a"));
        let again = DecoyStore::load(dir.clone()).unwrap();
        assert!(again.contains("password", "a"));
        again.set("password", "a", false).unwrap();
        assert!(!again.contains("password", "a"));
        assert!(again.set("bogus", "x", true).is_err());
        let _ = std::fs::remove_dir_all(dir);
    }
}
