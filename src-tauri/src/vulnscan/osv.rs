//! The offline vulnerability database, built from the public OSV dumps.
//!
//! OSV (osv.dev) publishes one zip per ecosystem with every advisory as a JSON file: GitHub
//! advisories, RustSec, PyPA, Go, the OSSF malicious-package reports and more. Downloading that zip
//! once and reducing it to a compact index means a scan needs no network at all, and no package
//! name from the person's projects ever leaves the machine. The download is started only by the
//! person, one ecosystem at a time.

use std::collections::HashMap;
use std::fs::{self, File};
use std::io::{BufReader, BufWriter, Read, Write};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::{Duration, SystemTime};

use serde::{Deserialize, Serialize};
use serde_json::Value;

use super::version;
use crate::error::{Result, YeCryptError};

const DUMP_BASE: &str = "https://osv-vulnerabilities.storage.googleapis.com";
/// One advisory file is a few kilobytes; anything past this is not an advisory.
const MAX_RECORD_BYTES: u64 = 16 * 1024 * 1024;
const MAX_RECORDS: usize = 3_000_000;

/// One advisory as it applies to one package.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct Adv {
    pub id: String,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub aliases: Vec<String>,
    pub summary: String,
    /// `low`, `moderate`, `high`, `critical` or `unknown`.
    pub severity: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cvss: Option<f32>,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub malware: bool,
    /// Per range, its events in file order: `(0, v)` introduced, `(1, v)` fixed, `(2, v)` last affected.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub ranges: Vec<Vec<(u8, String)>>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub versions: Vec<String>,
    /// Publication date as OSV gives it (RFC 3339).
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub published: String,
    /// Weakness ids such as `CWE-79`.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub cwes: Vec<String>,
    /// The CVSS vector string, e.g. `CVSS:3.1/AV:N/...`.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub vector: String,
    /// A few links `(kind, url)`: the advisory itself, fixes, write-ups.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub refs: Vec<(String, String)>,
}

#[derive(Debug, Default, Serialize, Deserialize)]
pub struct Index {
    pub ecosystem: String,
    pub fetched_at: String,
    pub advisories: usize,
    pub packages: HashMap<String, Vec<Adv>>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct DbMeta {
    pub ecosystem: String,
    pub fetched_at: String,
    pub advisories: usize,
    pub packages: usize,
    pub bytes: u64,
}

// ───── the OSV record, only the fields that matter here ─────

#[derive(Deserialize)]
struct OsvRecord {
    id: String,
    #[serde(default)]
    aliases: Vec<String>,
    /// Debian, Ubuntu and Alpine name the CVE they repackage here instead of in `aliases`.
    #[serde(default)]
    upstream: Vec<String>,
    #[serde(default)]
    summary: Option<String>,
    #[serde(default)]
    details: Option<String>,
    #[serde(default)]
    withdrawn: Option<String>,
    #[serde(default)]
    published: Option<String>,
    #[serde(default)]
    references: Vec<OsvRef>,
    #[serde(default)]
    severity: Vec<OsvSeverity>,
    #[serde(default)]
    affected: Vec<OsvAffected>,
    #[serde(default)]
    database_specific: Option<Value>,
}

#[derive(Deserialize)]
pub struct OsvSeverity {
    #[serde(default)]
    score: String,
}

#[derive(Deserialize)]
struct OsvRef {
    #[serde(rename = "type", default)]
    kind: String,
    #[serde(default)]
    url: String,
}

#[derive(Deserialize)]
struct OsvAffected {
    package: Option<OsvPackage>,
    #[serde(default)]
    ranges: Vec<OsvRange>,
    #[serde(default)]
    versions: Vec<String>,
    #[serde(default)]
    database_specific: Option<Value>,
}

#[derive(Deserialize)]
struct OsvPackage {
    ecosystem: String,
    name: String,
}

#[derive(Deserialize)]
struct OsvRange {
    #[serde(rename = "type")]
    kind: String,
    #[serde(default)]
    events: Vec<Value>,
}

// ───── names, URLs and paths ─────

/// Linux distributions have one dump each, holding one ecosystem per release (`Debian:12`).
pub fn is_distro(ecosystem: &str) -> bool {
    matches!(ecosystem, "Debian" | "Alpine" | "Ubuntu")
}

/// The release part of an OSV ecosystem such as `Debian:12`, `Alpine:v3.19` or `Ubuntu:22.04:LTS`.
/// `None` for entries that do not belong to a plain release (Ubuntu Pro).
fn release_of(dump: &str, osv_ecosystem: &str) -> Option<String> {
    let rest = osv_ecosystem.strip_prefix(dump)?;
    if rest.is_empty() {
        return Some(String::new());
    }
    let rest = rest.strip_prefix(':')?;
    if rest.starts_with("Pro") || rest.starts_with("FIPS") {
        return None;
    }
    Some(rest.split(':').next().unwrap_or("").to_string())
}

/// The key a distribution package is stored under: `release|name`.
pub fn distro_key(release: &str, name: &str) -> String {
    format!("{release}|{name}")
}

/// The form a package name is stored and looked up under.
pub fn normalize(ecosystem: &str, name: &str) -> String {
    match ecosystem {
        // PEP 503: runs of `-`, `_` and `.` are one dash, and case does not matter.
        "PyPI" => {
            let mut out = String::with_capacity(name.len());
            let mut dash = false;
            for ch in name.chars() {
                if matches!(ch, '-' | '_' | '.') {
                    dash = true;
                } else {
                    if dash && !out.is_empty() {
                        out.push('-');
                    }
                    dash = false;
                    out.extend(ch.to_lowercase());
                }
            }
            out
        }
        "NuGet" | "Packagist" | "Hackage" => name.to_lowercase(),
        _ => name.to_string(),
    }
}

pub fn dump_url(ecosystem: &str) -> String {
    format!("{DUMP_BASE}/{}/all.zip", ecosystem.replace(' ', "%20"))
}

/// A file-name-safe form of the ecosystem (`GitHub Actions` has a space).
fn stem(ecosystem: &str) -> String {
    ecosystem.replace(' ', "_")
}

fn index_path(dir: &Path, ecosystem: &str) -> PathBuf {
    dir.join(format!("{}.json", stem(ecosystem)))
}
fn meta_path(dir: &Path, ecosystem: &str) -> PathBuf {
    dir.join(format!("{}.meta.json", stem(ecosystem)))
}
pub fn zip_part_path(dir: &Path, ecosystem: &str) -> PathBuf {
    dir.join(format!("{}.zip.part", stem(ecosystem)))
}

// ───── severity ─────

fn cvss3_base(vector: &str) -> Option<f32> {
    if !vector.starts_with("CVSS:3") {
        return None;
    }
    let get = |key: &str| -> Option<&str> {
        vector.split('/').find_map(|p| p.strip_prefix(key).and_then(|v| v.strip_prefix(':')))
    };
    let scope_changed = get("S")? == "C";
    let av = match get("AV")? {
        "N" => 0.85,
        "A" => 0.62,
        "L" => 0.55,
        "P" => 0.2,
        _ => return None,
    };
    let ac = match get("AC")? {
        "L" => 0.77,
        "H" => 0.44,
        _ => return None,
    };
    let pr = match (get("PR")?, scope_changed) {
        ("N", _) => 0.85,
        ("L", false) => 0.62,
        ("L", true) => 0.68,
        ("H", false) => 0.27,
        ("H", true) => 0.5,
        _ => return None,
    };
    let ui = match get("UI")? {
        "N" => 0.85,
        "R" => 0.62,
        _ => return None,
    };
    let cia = |k: &str| -> Option<f32> {
        Some(match get(k)? {
            "H" => 0.56,
            "L" => 0.22,
            "N" => 0.0,
            _ => return None,
        })
    };
    let (c, i, a) = (cia("C")?, cia("I")?, cia("A")?);
    let iss = 1.0 - (1.0 - c) * (1.0 - i) * (1.0 - a);
    let impact = if scope_changed {
        7.52 * (iss - 0.029) - 3.25 * (iss - 0.02).powi(15)
    } else {
        6.42 * iss
    };
    if impact <= 0.0 {
        return Some(0.0);
    }
    let exploit = 8.22 * av * ac * pr * ui;
    let raw = if scope_changed { (1.08 * (impact + exploit)).min(10.0) } else { (impact + exploit).min(10.0) };
    Some((raw * 10.0).ceil() / 10.0)
}

fn bucket(score: f32) -> &'static str {
    if score >= 9.0 {
        "critical"
    } else if score >= 7.0 {
        "high"
    } else if score >= 4.0 {
        "moderate"
    } else if score > 0.0 {
        "low"
    } else {
        "unknown"
    }
}

fn label_from_text(s: &str) -> Option<&'static str> {
    match s.to_ascii_lowercase().as_str() {
        "critical" => Some("critical"),
        "high" | "important" => Some("high"),
        "moderate" | "medium" => Some("moderate"),
        "low" => Some("low"),
        _ => None,
    }
}

fn severity_of(rec: &OsvRecord, affected: &OsvAffected) -> (String, Option<f32>) {
    let score = rec.severity.iter().find_map(|s| cvss3_base(&s.score));
    let named = [rec.database_specific.as_ref(), affected.database_specific.as_ref()]
        .into_iter()
        .flatten()
        .find_map(|v| v.get("severity").and_then(Value::as_str).and_then(label_from_text));
    let label = named.or_else(|| score.map(bucket)).unwrap_or("unknown");
    (label.to_string(), score)
}

// ───── turning a record into index entries ─────

fn parse_events(events: &[Value]) -> Vec<(u8, String)> {
    events
        .iter()
        .filter_map(|e| {
            let o = e.as_object()?;
            if let Some(v) = o.get("introduced").and_then(Value::as_str) {
                Some((0, v.to_string()))
            } else if let Some(v) = o.get("fixed").and_then(Value::as_str) {
                Some((1, v.to_string()))
            } else {
                o.get("last_affected").and_then(Value::as_str).map(|v| (2, v.to_string()))
            }
        })
        .collect()
}

/// Weakness ids from the record or the affected entry (`database_specific.cwe_ids`).
pub fn cwes_of(values: &[Option<&Value>]) -> Vec<String> {
    let mut out: Vec<String> = values
        .iter()
        .flatten()
        .filter_map(|v| v.get("cwe_ids").and_then(Value::as_array))
        .flatten()
        .filter_map(Value::as_str)
        .filter(|c| c.len() <= 20 && c.to_ascii_uppercase().starts_with("CWE-"))
        .map(|c| c.to_ascii_uppercase())
        .collect();
    out.sort();
    out.dedup();
    out.truncate(8);
    out
}

/// The first CVSS vector the record carries, preferring version 3.
pub fn vector_of(severities: &[OsvSeverity]) -> String {
    severities
        .iter()
        .map(|s| s.score.as_str())
        .find(|s| s.starts_with("CVSS:3"))
        .or_else(|| severities.first().map(|s| s.score.as_str()))
        .filter(|s| s.len() <= 120)
        .unwrap_or("")
        .to_string()
}

/// Up to six web links, the advisory first, then fixes and write-ups.
fn refs_of(refs: &[OsvRef]) -> Vec<(String, String)> {
    let rank = |k: &str| match k {
        "ADVISORY" => 0,
        "FIX" => 1,
        "REPORT" | "ARTICLE" => 2,
        "WEB" => 3,
        _ => 4,
    };
    let mut v: Vec<&OsvRef> = refs
        .iter()
        .filter(|r| (r.url.starts_with("https://") || r.url.starts_with("http://")) && r.url.len() <= 300)
        .collect();
    v.sort_by_key(|r| rank(&r.kind));
    let mut seen = Vec::new();
    v.into_iter()
        .filter(|r| {
            let new = !seen.contains(&r.url);
            seen.push(r.url.clone());
            new
        })
        .take(6)
        .map(|r| (r.kind.clone(), r.url.clone()))
        .collect()
}

fn short(s: &str) -> String {
    let line = s.lines().find(|l| !l.trim().is_empty()).unwrap_or("").trim();
    let mut out: String = line.chars().take(240).collect();
    if line.chars().count() > 240 {
        out.push('…');
    }
    out
}

fn entries_of(rec: &OsvRecord, ecosystem: &str) -> Vec<(String, Adv)> {
    if rec.withdrawn.is_some() {
        return Vec::new();
    }
    let malware = rec.id.starts_with("MAL-");
    let summary = rec
        .summary
        .as_deref()
        .filter(|s| !s.trim().is_empty())
        .map(short)
        .or_else(|| rec.details.as_deref().map(short))
        .unwrap_or_default();
    let mut out = Vec::new();
    for a in &rec.affected {
        let Some(pkg) = &a.package else { continue };
        let key = if is_distro(ecosystem) {
            match release_of(ecosystem, &pkg.ecosystem) {
                Some(release) => distro_key(&release, &pkg.name),
                None => continue,
            }
        } else if pkg.ecosystem == ecosystem {
            normalize(ecosystem, &pkg.name)
        } else {
            continue;
        };
        let ranges: Vec<Vec<(u8, String)>> = a
            .ranges
            .iter()
            .filter(|r| r.kind == "SEMVER" || r.kind == "ECOSYSTEM")
            .map(|r| parse_events(&r.events))
            .filter(|e| !e.is_empty())
            .collect();
        if ranges.is_empty() && a.versions.is_empty() {
            continue; // only git commit ranges: nothing a version can be compared with
        }
        let (severity, cvss) = if malware { ("critical".to_string(), None) } else { severity_of(rec, a) };
        out.push((
            key,
            Adv {
                id: rec.id.clone(),
                aliases: {
                    let mut a = rec.aliases.clone();
                    for u in &rec.upstream {
                        if !a.contains(u) {
                            a.push(u.clone());
                        }
                    }
                    a
                },
                summary: summary.clone(),
                severity,
                cvss,
                malware,
                ranges,
                versions: a.versions.clone(),
                published: rec.published.clone().unwrap_or_default(),
                cwes: cwes_of(&[rec.database_specific.as_ref(), a.database_specific.as_ref()]),
                vector: vector_of(&rec.severity),
                refs: refs_of(&rec.references),
            },
        ));
    }
    out
}

/// The advisories a single OSV record (as the API serves it) holds for `ecosystem`, as
/// `(normalized package name, advisory)`.
pub fn advs_from_record(bytes: &[u8], ecosystem: &str) -> Vec<(String, Adv)> {
    serde_json::from_slice::<OsvRecord>(bytes).map(|r| entries_of(&r, ecosystem)).unwrap_or_default()
}

/// Reads an OSV `all.zip` into an index. `progress` gets the number of records read so far.
pub fn build_index(zip_path: &Path, ecosystem: &str, mut progress: impl FnMut(usize)) -> Result<Index> {
    let file = BufReader::new(File::open(zip_path)?);
    let mut archive = zip::ZipArchive::new(file)
        .map_err(|e| YeCryptError::InvalidFormat(format!("The vulnerability database is not a valid zip: {e}")))?;
    let mut index = Index {
        ecosystem: ecosystem.to_string(),
        fetched_at: chrono::Utc::now().to_rfc3339(),
        ..Default::default()
    };
    let total = archive.len().min(MAX_RECORDS);
    let mut buf = Vec::new();
    for i in 0..total {
        let Ok(entry) = archive.by_index(i) else { continue };
        let is_json = entry.name().map(|n| n.ends_with(".json")).unwrap_or(false);
        if !is_json || entry.size() > MAX_RECORD_BYTES {
            continue;
        }
        buf.clear();
        if entry.take(MAX_RECORD_BYTES).read_to_end(&mut buf).is_err() {
            continue;
        }
        let Ok(rec) = serde_json::from_slice::<OsvRecord>(&buf) else { continue };
        let entries = entries_of(&rec, ecosystem);
        if !entries.is_empty() {
            index.advisories += 1;
        }
        for (name, adv) in entries {
            index.packages.entry(name).or_default().push(adv);
        }
        if i % 2000 == 0 {
            progress(i);
        }
    }
    progress(total);
    Ok(index)
}

// ───── storage ─────

type CacheMap = HashMap<String, (SystemTime, Arc<Index>)>;
static CACHE: Mutex<Option<CacheMap>> = Mutex::new(None);

pub fn save_index(dir: &Path, index: &Index) -> Result<DbMeta> {
    fs::create_dir_all(dir)?;
    let tmp = dir.join(format!("{}.json.tmp", stem(&index.ecosystem)));
    {
        let mut w = BufWriter::new(File::create(&tmp)?);
        serde_json::to_writer(&mut w, index).map_err(|e| YeCryptError::Serialization(e.to_string()))?;
        w.flush()?;
    }
    let dest = index_path(dir, &index.ecosystem);
    fs::rename(&tmp, &dest)?;
    let meta = DbMeta {
        ecosystem: index.ecosystem.clone(),
        fetched_at: index.fetched_at.clone(),
        advisories: index.advisories,
        packages: index.packages.len(),
        bytes: fs::metadata(&dest).map(|m| m.len()).unwrap_or(0),
    };
    fs::write(
        meta_path(dir, &index.ecosystem),
        serde_json::to_vec(&meta).map_err(|e| YeCryptError::Serialization(e.to_string()))?,
    )?;
    forget(dir, &index.ecosystem);
    Ok(meta)
}

pub fn meta(dir: &Path, ecosystem: &str) -> Option<DbMeta> {
    let bytes = fs::read(meta_path(dir, ecosystem)).ok()?;
    serde_json::from_slice(&bytes).ok()
}

/// The cache is keyed by file, not just ecosystem: two data folders can hold different databases.
fn cache_key(dir: &Path, ecosystem: &str) -> String {
    index_path(dir, ecosystem).to_string_lossy().into_owned()
}

fn forget(dir: &Path, ecosystem: &str) {
    if let Ok(mut g) = CACHE.lock() {
        if let Some(m) = g.as_mut() {
            m.remove(&cache_key(dir, ecosystem));
        }
    }
}

pub fn remove(dir: &Path, ecosystem: &str) -> Result<()> {
    for p in [index_path(dir, ecosystem), meta_path(dir, ecosystem), zip_part_path(dir, ecosystem)] {
        match fs::remove_file(&p) {
            Ok(()) => {}
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
            Err(e) => return Err(e.into()),
        }
    }
    forget(dir, ecosystem);
    Ok(())
}

/// The index for an ecosystem, or `None` when its database was never downloaded.
pub fn load(dir: &Path, ecosystem: &str) -> Result<Option<Arc<Index>>> {
    let path = index_path(dir, ecosystem);
    let Ok(md) = fs::metadata(&path) else { return Ok(None) };
    let stamp = md.modified().unwrap_or(SystemTime::UNIX_EPOCH);
    let key = cache_key(dir, ecosystem);
    if let Ok(g) = CACHE.lock() {
        if let Some((at, idx)) = g.as_ref().and_then(|m| m.get(&key)) {
            if *at == stamp {
                return Ok(Some(idx.clone()));
            }
        }
    }
    let file = BufReader::new(File::open(&path).map_err(|e| YeCryptError::InvalidPath(format!("Could not open {}: {e}", path.display())))?);
    let index: Index = serde_json::from_reader(file)
        .map_err(|e| YeCryptError::InvalidFormat(format!("The {ecosystem} vulnerability database is damaged, download it again: {e}")))?;
    let index = Arc::new(index);
    if let Ok(mut g) = CACHE.lock() {
        g.get_or_insert_with(HashMap::new).insert(key, (stamp, index.clone()));
    }
    Ok(Some(index))
}

// ───── download ─────

/// Streams the dump for `ecosystem` into `dest`. `progress` gets (bytes so far, total if known).
pub fn download(ecosystem: &str, dest: &Path, mut progress: impl FnMut(u64, Option<u64>)) -> Result<()> {
    let client = reqwest::blocking::Client::builder()
        .connect_timeout(Duration::from_secs(20))
        .timeout(Duration::from_secs(60 * 60))
        .user_agent("YeCrypt-DependencyScanner")
        .build()
        .map_err(|e| YeCryptError::Network(format!("HTTP client: {e}")))?;
    let mut resp = client
        .get(dump_url(ecosystem))
        .send()
        .map_err(|e| YeCryptError::Network(format!("Could not reach osv.dev: {e}")))?;
    if !resp.status().is_success() {
        return Err(YeCryptError::Network(format!("osv.dev answered {} for {ecosystem}", resp.status())));
    }
    let total = resp.content_length();
    if let Some(parent) = dest.parent() {
        fs::create_dir_all(parent)?;
    }
    let mut out = BufWriter::new(File::create(dest)?);
    let mut buf = vec![0u8; 64 * 1024];
    let (mut got, mut last_report) = (0u64, 0u64);
    loop {
        let n = resp.read(&mut buf).map_err(|e| YeCryptError::Network(format!("Download interrupted: {e}")))?;
        if n == 0 {
            break;
        }
        out.write_all(&buf[..n])?;
        got += n as u64;
        if got - last_report >= 512 * 1024 {
            last_report = got;
            progress(got, total);
        }
    }
    out.flush()?;
    progress(got, total);
    Ok(())
}

// ───── matching ─────

/// `introduced: "0"` is the start of time and sorts before every real version.
fn sort_key(e: &(u8, String)) -> Option<&str> {
    if e.0 == 0 && e.1 == "0" { None } else { Some(e.1.as_str()) }
}

fn range_affects(ecosystem: &str, events: &[(u8, String)], v: &str) -> bool {
    let mut sorted: Vec<&(u8, String)> = events.iter().collect();
    sorted.sort_by(|a, b| {
        match (sort_key(a), sort_key(b)) {
            (None, None) => std::cmp::Ordering::Equal,
            (None, _) => std::cmp::Ordering::Less,
            (_, None) => std::cmp::Ordering::Greater,
            (Some(x), Some(y)) => version::compare_in(ecosystem, x, y).then(a.0.cmp(&b.0)),
        }
    });
    let mut affected = false;
    for (kind, ev) in sorted {
        match kind {
            0 => {
                if ev == "0" || version::compare_in(ecosystem, v, ev).is_ge() {
                    affected = true;
                }
            }
            1 => {
                if version::compare_in(ecosystem, v, ev).is_ge() {
                    affected = false;
                }
            }
            2 if version::compare_in(ecosystem, v, ev).is_gt() => affected = false,
            _ => {}
        }
    }
    affected
}

/// Whether `version` of the package is inside what the advisory says is vulnerable.
pub fn is_affected(ecosystem: &str, adv: &Adv, v: &str) -> bool {
    adv.versions.iter().any(|x| x == v)
        || adv.ranges.iter().any(|r| range_affects(ecosystem, r, v))
        || adv.versions.iter().any(|x| version::compare_in(ecosystem, x, v).is_eq())
}

/// The versions that fix the advisory and are newer than `installed`, oldest first.
pub fn fixed_after(ecosystem: &str, adv: &Adv, installed: &str) -> Vec<String> {
    let mut fixed: Vec<String> = adv
        .ranges
        .iter()
        .flatten()
        .filter(|(k, v)| *k == 1 && version::compare_in(ecosystem, v, installed).is_gt())
        .map(|(_, v)| v.clone())
        .collect();
    fixed.sort_by(|a, b| version::compare_in(ecosystem, a, b));
    fixed.dedup();
    fixed
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn index_keeps_the_descriptive_fields() {
        let rec = br#"{"id":"GHSA-1","aliases":["CVE-1"],"summary":"s","published":"2024-01-01T00:00:00Z",
          "severity":[{"type":"CVSS_V3","score":"CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"}],
          "references":[{"type":"WEB","url":"https://a.example/w"},{"type":"ADVISORY","url":"https://a.example/adv"},{"type":"WEB","url":"ftp://no"}],
          "database_specific":{"cwe_ids":["CWE-89"]},
          "affected":[{"package":{"ecosystem":"npm","name":"Pkg"},"versions":["1.0.0"]}]}"#;
        let e = advs_from_record(rec, "npm");
        assert_eq!(e.len(), 1);
        let a = &e[0].1;
        assert_eq!(a.published, "2024-01-01T00:00:00Z");
        assert_eq!(a.cwes, vec!["CWE-89"]);
        assert!(a.vector.starts_with("CVSS:3.1/AV:N"));
        assert_eq!(a.refs[0], ("ADVISORY".to_string(), "https://a.example/adv".to_string()), "the advisory link comes first");
        assert_eq!(a.refs.len(), 2, "non-http links are dropped");
        assert_eq!(a.cvss, Some(9.8));
    }

    fn adv(ranges: Vec<Vec<(u8, &str)>>, versions: Vec<&str>) -> Adv {
        Adv {
            id: "GHSA-test".into(),
            aliases: vec![],
            summary: String::new(),
            severity: "high".into(),
            cvss: None,
            malware: false,
            ranges: ranges.into_iter().map(|r| r.into_iter().map(|(k, v)| (k, v.to_string())).collect()).collect(),
            versions: versions.into_iter().map(String::from).collect(),
            ..Default::default()
        }
    }

    #[test]
    fn introduced_and_fixed_window() {
        let a = adv(vec![vec![(0, "1.0.0"), (1, "1.4.2")]], vec![]);
        assert!(!is_affected("npm", &a, "0.9.9"));
        assert!(is_affected("npm", &a, "1.0.0"));
        assert!(is_affected("npm", &a, "1.4.1"));
        assert!(!is_affected("npm", &a, "1.4.2"));
        assert!(!is_affected("npm", &a, "2.0.0"));
    }

    #[test]
    fn introduced_zero_covers_everything_before_the_fix() {
        let a = adv(vec![vec![(0, "0"), (1, "2.17.1")]], vec![]);
        assert!(is_affected("npm", &a, "0.0.1"));
        assert!(is_affected("npm", &a, "2.14.1"));
        assert!(!is_affected("npm", &a, "2.17.1"));
    }

    #[test]
    fn several_windows_in_one_range() {
        let a = adv(vec![vec![(0, "1.0"), (1, "1.5"), (0, "2.0"), (1, "2.3")]], vec![]);
        assert!(is_affected("npm", &a, "1.2"));
        assert!(!is_affected("npm", &a, "1.7"));
        assert!(is_affected("npm", &a, "2.1"));
        assert!(!is_affected("npm", &a, "2.3"));
    }

    #[test]
    fn last_affected_is_inclusive() {
        let a = adv(vec![vec![(0, "0"), (2, "3.1.0")]], vec![]);
        assert!(is_affected("npm", &a, "3.1.0"));
        assert!(!is_affected("npm", &a, "3.1.1"));
    }

    #[test]
    fn an_unfixed_advisory_affects_every_later_version() {
        let a = adv(vec![vec![(0, "1.0")]], vec![]);
        assert!(is_affected("npm", &a, "9.9.9"));
        assert!(!is_affected("npm", &a, "0.5"));
    }

    #[test]
    fn explicit_version_lists_match_exactly() {
        let a = adv(vec![], vec!["1.0.0", "1.0.1"]);
        assert!(is_affected("npm", &a, "1.0.1"));
        assert!(is_affected("npm", &a, "v1.0.0"));
        assert!(!is_affected("npm", &a, "1.0.2"));
    }

    #[test]
    fn fixed_versions_are_only_the_newer_ones() {
        let a = adv(vec![vec![(0, "0"), (1, "1.2.0")], vec![(0, "2.0.0"), (1, "2.0.5")]], vec![]);
        assert_eq!(fixed_after("npm", &a, "1.1.0"), vec!["1.2.0", "2.0.5"]);
        assert_eq!(fixed_after("npm", &a, "2.0.1"), vec!["2.0.5"]);
    }

    #[test]
    fn pypi_names_follow_pep_503() {
        assert_eq!(normalize("PyPI", "Django_REST.framework"), "django-rest-framework");
        assert_eq!(normalize("PyPI", "zope.interface"), "zope-interface");
        assert_eq!(normalize("npm", "@Scope/Name"), "@Scope/Name");
        assert_eq!(normalize("NuGet", "Newtonsoft.Json"), "newtonsoft.json");
    }

    #[test]
    fn cvss_v3_scores_match_the_specification() {
        // Well-known examples from the CVSS 3.1 specification and NVD.
        assert_eq!(cvss3_base("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"), Some(9.8));
        assert_eq!(cvss3_base("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H"), Some(10.0));
        assert_eq!(cvss3_base("CVSS:3.1/AV:L/AC:L/PR:L/UI:N/S:U/C:H/I:N/A:N"), Some(5.5));
        assert_eq!(cvss3_base("CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N"), Some(6.1));
        assert_eq!(cvss3_base("CVSS:3.0/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:N"), Some(0.0));
        assert_eq!(cvss3_base("CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N"), None);
        assert_eq!(cvss3_base("garbage"), None);
        assert_eq!(bucket(9.8), "critical");
        assert_eq!(bucket(7.0), "high");
        assert_eq!(bucket(5.5), "moderate");
        assert_eq!(bucket(3.1), "low");
    }

    #[test]
    fn a_record_becomes_per_package_entries() {
        let json = r#"{
          "id": "GHSA-xxxx", "aliases": ["CVE-2021-1234"], "summary": "Prototype pollution in lodash",
          "database_specific": {"severity": "HIGH"},
          "affected": [
            {"package": {"ecosystem": "npm", "name": "lodash"},
             "ranges": [{"type": "SEMVER", "events": [{"introduced": "0"}, {"fixed": "4.17.21"}]}]},
            {"package": {"ecosystem": "PyPI", "name": "other"}, "versions": ["1.0"]},
            {"package": {"ecosystem": "npm", "name": "gitonly"}, "ranges": [{"type": "GIT", "events": [{"introduced": "abc"}]}]}
          ]}"#;
        let rec: OsvRecord = serde_json::from_str(json).unwrap();
        let e = entries_of(&rec, "npm");
        assert_eq!(e.len(), 1);
        assert_eq!(e[0].0, "lodash");
        assert_eq!(e[0].1.severity, "high");
        assert_eq!(e[0].1.aliases, vec!["CVE-2021-1234"]);
        assert!(is_affected("npm", &e[0].1, "4.17.20"));
        assert!(!is_affected("npm", &e[0].1, "4.17.21"));
    }

    #[test]
    fn malware_reports_are_critical_and_withdrawn_ones_are_dropped() {
        let mal = r#"{"id":"MAL-2024-1","summary":"Malicious code in evil-pkg","affected":[{"package":{"ecosystem":"npm","name":"evil-pkg"},"versions":["1.0.0"]}]}"#;
        let e = entries_of(&serde_json::from_str(mal).unwrap(), "npm");
        assert_eq!(e.len(), 1);
        assert!(e[0].1.malware);
        assert_eq!(e[0].1.severity, "critical");

        let gone = r#"{"id":"GHSA-gone","withdrawn":"2024-01-01T00:00:00Z","affected":[{"package":{"ecosystem":"npm","name":"x"},"versions":["1.0.0"]}]}"#;
        assert!(entries_of(&serde_json::from_str(gone).unwrap(), "npm").is_empty());
    }

    #[test]
    fn severity_falls_back_to_the_cvss_vector() {
        let json = r#"{"id":"GHSA-y","severity":[{"type":"CVSS_V3","score":"CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"}],
          "affected":[{"package":{"ecosystem":"crates.io","name":"c"},"versions":["1.0.0"]}]}"#;
        let e = entries_of(&serde_json::from_str(json).unwrap(), "crates.io");
        assert_eq!(e[0].1.severity, "critical");
        assert_eq!(e[0].1.cvss, Some(9.8));
    }

    #[test]
    fn building_saving_and_loading_an_index_round_trips() {
        use std::io::Write as _;
        let dir = std::env::temp_dir().join(format!("yecrypt_osv_{}", std::process::id()));
        fs::create_dir_all(&dir).unwrap();
        let zip_path = dir.join("test.zip");
        {
            let mut zw = zip::ZipWriter::new(File::create(&zip_path).unwrap());
            let opts = zip::write::SimpleFileOptions::default();
            zw.start_file("GHSA-1.json", opts).unwrap();
            zw.write_all(br#"{"id":"GHSA-1","summary":"s","database_specific":{"severity":"LOW"},"affected":[{"package":{"ecosystem":"npm","name":"a"},"versions":["1.0.0"]}]}"#).unwrap();
            zw.start_file("README.txt", opts).unwrap();
            zw.write_all(b"not an advisory").unwrap();
            zw.start_file("broken.json", opts).unwrap();
            zw.write_all(b"{ nope").unwrap();
            zw.finish().unwrap();
        }
        let index = build_index(&zip_path, "npm", |_| {}).unwrap();
        assert_eq!(index.advisories, 1);
        let meta = save_index(&dir, &index).unwrap();
        assert_eq!(meta.packages, 1);
        let loaded = load(&dir, "npm").unwrap().unwrap();
        assert_eq!(loaded.packages["a"][0].id, "GHSA-1");
        assert!(super::meta(&dir, "npm").is_some());
        remove(&dir, "npm").unwrap();
        assert!(load(&dir, "npm").unwrap().is_none());
        let _ = fs::remove_dir_all(&dir);
    }

    /// Downloads the real crates.io dump (a few MiB) and scans a lockfile with a known-vulnerable
    /// `time` 0.1.43 (RUSTSEC-2020-0071). Run with: cargo test --lib -- --ignored live_osv_dump
    #[test]
    #[ignore]
    fn live_osv_dump() {
        let dir = std::env::temp_dir().join(format!("yecrypt_osv_live_{}", std::process::id()));
        fs::create_dir_all(&dir).unwrap();
        let part = zip_part_path(&dir, "crates.io");
        download("crates.io", &part, |_, _| {}).unwrap();
        let index = build_index(&part, "crates.io", |_| {}).unwrap();
        assert!(index.advisories > 100, "only {} advisories", index.advisories);
        save_index(&dir, &index).unwrap();
        let loaded = load(&dir, "crates.io").unwrap().unwrap();
        let advs = loaded.packages.get("time").expect("advisories for time");
        assert!(advs.iter().any(|a| is_affected("crates.io", a, "0.1.43")), "time 0.1.43 should be flagged");
        assert!(advs.iter().all(|a| !is_affected("crates.io", a, "0.3.36") || a.id != "RUSTSEC-2020-0071"));
        let _ = fs::remove_dir_all(&dir);
    }
}
