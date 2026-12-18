//! Items marked as sensitive: revealing one asks for the master passphrase again, even though
//! the app is already unlocked. Only ids are stored, never names or contents.

use std::collections::{BTreeSet, HashMap};
use std::path::PathBuf;
use std::sync::{Arc, Mutex};

use tauri::State;

use crate::error::{Result, YeCryptError};

const FILE: &str = "protected_items.json";
const KINDS: &[&str] = &["password", "note", "env", "ssh", "attachment"];

#[derive(Clone)]
pub struct ProtectedItems {
    file: PathBuf,
    /// kind -> ids
    map: Arc<Mutex<HashMap<String, BTreeSet<String>>>>,
}

impl ProtectedItems {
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
        self.map.lock().map_err(|_| YeCryptError::InvalidPath("Protected items lock poisoned".into()))
    }

    fn view(&self) -> Result<HashMap<String, Vec<String>>> {
        Ok(self.lock()?.iter().map(|(k, v)| (k.clone(), v.iter().cloned().collect())).collect())
    }

    fn set(&self, kind: &str, id: &str, protected: bool) -> Result<()> {
        if !KINDS.contains(&kind) {
            return Err(YeCryptError::InvalidFormat(format!("Unknown kind: {kind}")));
        }
        let mut g = self.lock()?;
        let set = g.entry(kind.to_string()).or_default();
        let changed = if protected { set.insert(id.to_string()) } else { set.remove(id) };
        if changed {
            let json = serde_json::to_string(&*g).map_err(|e| YeCryptError::Serialization(e.to_string()))?;
            crate::at_rest::write(&self.file, json)?;
        }
        Ok(())
    }
}

#[tauri::command]
pub fn get_protected_items(store: State<'_, ProtectedItems>) -> Result<HashMap<String, Vec<String>>> {
    store.view()
}

#[tauri::command]
pub fn set_item_protected(store: State<'_, ProtectedItems>, kind: String, id: String, protected: bool) -> Result<()> {
    store.set(&kind, &id, protected)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn marking_persists_and_unmarking_removes() {
        let dir = std::env::temp_dir().join(format!("yec-prot-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let s = ProtectedItems::load(dir.clone()).unwrap();
        s.set("password", "a", true).unwrap();
        s.set("note", "b", true).unwrap();
        let again = ProtectedItems::load(dir).unwrap();
        assert_eq!(again.view().unwrap()["password"], vec!["a"]);
        again.set("password", "a", false).unwrap();
        assert!(again.view().unwrap()["password"].is_empty());
        assert!(again.set("bogus", "x", true).is_err());
    }
}
