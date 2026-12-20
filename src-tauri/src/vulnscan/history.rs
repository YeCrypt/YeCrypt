//! What the last scan of a project found, so the next one can say what is new.
//!
//! A snapshot holds only finding keys (ecosystem, package, version, advisory), never code or
//! paths beyond the project folder the person chose.

use std::collections::HashSet;
use std::fs;
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use super::{Finding, VulnReport};
use crate::error::{Result, YeCryptError};

#[derive(Debug, Default, Serialize, Deserialize)]
struct Snapshot {
    root: String,
    scanned_at: String,
    /// Ecosystems whose database was present for that scan. A finding in any other ecosystem could
    /// not have been seen, so it is not "new" when the database arrives later.
    #[serde(default)]
    ready: Vec<String>,
    #[serde(default)]
    keys: Vec<String>,
}

pub fn finding_key(f: &Finding) -> String {
    format!("{}|{}|{}|{}", f.ecosystem, f.package, f.version, f.id)
}

/// A stable, file-name-safe identity for a project folder.
pub fn root_id(root: &str) -> String {
    let norm = root.replace('\\', "/").trim_end_matches('/').to_lowercase();
    hex::encode(&Sha256::digest(norm.as_bytes())[..16])
}

fn path_of(dir: &Path, root: &str) -> PathBuf {
    dir.join("history").join(format!("{}.json", root_id(root)))
}

fn eco_of(key: &str) -> &str {
    key.split('|').next().unwrap_or("")
}

/// Marks what is new compared with the previous scan of the same folder, then stores this scan as
/// the new reference.
pub fn apply(report: &mut VulnReport, dir: &Path) -> Result<()> {
    let path = path_of(dir, &report.root);
    let previous: Option<Snapshot> = fs::read(&path).ok().and_then(|b| serde_json::from_slice(&b).ok());
    let ready_now: Vec<String> = report.ecosystems.iter().filter(|e| e.db_ready).map(|e| e.id.clone()).collect();

    let current: HashSet<String> = report.findings.iter().map(finding_key).collect();
    if let Some(prev) = &previous {
        let prev_keys: HashSet<&str> = prev.keys.iter().map(String::as_str).collect();
        for f in report.findings.iter_mut() {
            let was_checked = prev.ready.contains(&f.ecosystem);
            f.is_new = was_checked && !prev_keys.contains(finding_key(f).as_str());
        }
        report.resolved = prev
            .keys
            .iter()
            .filter(|k| ready_now.iter().any(|r| r == eco_of(k)) && !current.contains(*k))
            .count();
        report.previous_scan = Some(prev.scanned_at.clone());
    }
    report.new_count = report.findings.iter().filter(|f| f.is_new).count();

    // Keep what an ecosystem without a database could not tell us this time, so it is not lost.
    let mut keys: Vec<String> = current.into_iter().collect();
    if let Some(prev) = &previous {
        keys.extend(prev.keys.iter().filter(|k| !ready_now.iter().any(|r| r == eco_of(k))).cloned());
    }
    keys.sort();
    keys.dedup();
    let mut ready = ready_now;
    if let Some(prev) = &previous {
        for r in &prev.ready {
            if !ready.contains(r) && !report.ecosystems.iter().any(|e| &e.id == r) {
                ready.push(r.clone());
            }
        }
    }
    let snap = Snapshot { root: report.root.clone(), scanned_at: report.scanned_at.clone(), ready, keys };
    let ctx = |what: &str, e: std::io::Error| YeCryptError::InvalidPath(format!("{what} {}: {e}", path.display()));
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent).map_err(|e| ctx("Could not create", e))?;
    }
    fs::write(&path, serde_json::to_vec(&snap).map_err(|e| YeCryptError::Serialization(e.to_string()))?)
        .map_err(|e| ctx("Could not save the scan history to", e))?;
    Ok(())
}

pub fn forget(dir: &Path, root: &str) {
    let _ = fs::remove_file(path_of(dir, root));
}
