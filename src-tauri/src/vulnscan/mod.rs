//! Dependency vulnerability scanner for development projects.
//!
//! It finds the dependency lists a project's package managers wrote (Cargo.lock, package-lock.json,
//! poetry.lock, go.mod, pom.xml, ...), reads the exact pinned versions, and checks them against an
//! offline copy of the OSV advisory database. Nothing about the projects leaves the machine: the
//! only network traffic is the database download, which the person starts per ecosystem. The one
//! exception is the opt-in online mode (`online.rs`), which sends package names and versions to
//! osv.dev for a single scan.
//!
//! What it is not: it does not read your code to see whether a vulnerable function is actually
//! called, and it cannot judge a version range it was not given. A clean report means "no known
//! advisory for the versions pinned in the files that were found", nothing more.

pub mod containers;
pub mod history;
pub mod imagescan;
pub mod lockfiles;
pub mod online;
pub mod osv;
pub mod version;
pub mod watch;

use std::collections::{BTreeMap, HashMap};
use std::fs;
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};
use tauri::{AppHandle, Emitter, State};
use walkdir::WalkDir;

use crate::error::{Result, YeCryptError};
use crate::ActiveVaultPaths;

/// An ecosystem OSV publishes a database for. `id` is both the OSV name and the dump's folder.
pub struct Ecosystem {
    pub id: &'static str,
    pub label: &'static str,
}

pub const ECOSYSTEMS: &[Ecosystem] = &[
    Ecosystem { id: "npm", label: "npm" },
    Ecosystem { id: "PyPI", label: "PyPI (Python)" },
    Ecosystem { id: "crates.io", label: "crates.io (Rust)" },
    Ecosystem { id: "Go", label: "Go modules" },
    Ecosystem { id: "Maven", label: "Maven Central (JVM)" },
    Ecosystem { id: "NuGet", label: "NuGet (.NET)" },
    Ecosystem { id: "RubyGems", label: "RubyGems" },
    Ecosystem { id: "Packagist", label: "Packagist (PHP)" },
    Ecosystem { id: "Pub", label: "pub.dev (Dart / Flutter)" },
    Ecosystem { id: "Hex", label: "Hex (Elixir / Erlang)" },
    Ecosystem { id: "Hackage", label: "Hackage (Haskell)" },
    Ecosystem { id: "CRAN", label: "CRAN (R)" },
    Ecosystem { id: "Bioconductor", label: "Bioconductor (R)" },
    Ecosystem { id: "SwiftURL", label: "Swift packages" },
    Ecosystem { id: "Julia", label: "Julia General registry" },
    Ecosystem { id: "ConanCenter", label: "ConanCenter (C / C++)" },
    Ecosystem { id: "GitHub Actions", label: "GitHub Actions (workflows)" },
    // Operating-system packages, for the container image scanner.
    Ecosystem { id: "Debian", label: "Debian (images)" },
    Ecosystem { id: "Ubuntu", label: "Ubuntu (images)" },
    Ecosystem { id: "Alpine", label: "Alpine (images)" },
];

pub fn ecosystem(id: &str) -> Option<&'static Ecosystem> {
    ECOSYSTEMS.iter().find(|e| e.id == id)
}

fn db_dir(paths: &ActiveVaultPaths) -> PathBuf {
    paths.app_data_dir.join("osv")
}

// ───── what the report holds ─────

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct LockfileInfo {
    pub path: String,
    pub kind: String,
    pub packages: usize,
    pub dev_packages: usize,
    pub skipped: usize,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct EcosystemSummary {
    pub id: String,
    pub label: String,
    pub packages: usize,
    pub db_ready: bool,
    pub db_updated: Option<String>,
    pub advisories: usize,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Finding {
    pub ecosystem: String,
    pub package: String,
    pub version: String,
    pub dev: Option<bool>,
    pub files: Vec<String>,
    pub id: String,
    pub cves: Vec<String>,
    pub aliases: Vec<String>,
    pub summary: String,
    pub severity: String,
    pub cvss: Option<f32>,
    pub malware: bool,
    pub fixed_in: Vec<String>,
    /// Publication date of the advisory, when the database knows it.
    #[serde(default)]
    pub published: String,
    #[serde(default)]
    pub cwes: Vec<String>,
    /// CVSS vector string (empty when none).
    #[serde(default)]
    pub vector: String,
    #[serde(default)]
    pub references: Vec<Reference>,
    /// Not in the previous scan of this folder (and its database was then available).
    #[serde(default)]
    pub is_new: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Reference {
    pub kind: String,
    pub url: String,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Counts {
    pub critical: usize,
    pub high: usize,
    pub moderate: usize,
    pub low: usize,
    pub unknown: usize,
    pub malware: usize,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct VulnReport {
    pub root: String,
    pub scanned_at: String,
    pub files: Vec<LockfileInfo>,
    pub ecosystems: Vec<EcosystemSummary>,
    pub packages_total: usize,
    pub vulnerable_packages: usize,
    pub skipped: usize,
    pub counts: Counts,
    pub findings: Vec<Finding>,
    /// Things the person should know about the result (files too large, limits reached...).
    pub notes: Vec<String>,
    /// When the previous scan of this folder ran, if there was one.
    #[serde(default)]
    pub previous_scan: Option<String>,
    #[serde(default)]
    pub new_count: usize,
    /// Findings of the previous scan that are gone now.
    #[serde(default)]
    pub resolved: usize,
    /// The advisories came from osv.dev instead of the local databases.
    #[serde(default)]
    pub online: bool,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct DbStatus {
    pub id: String,
    pub label: String,
    pub ready: bool,
    pub updated: Option<String>,
    pub advisories: usize,
    pub packages: usize,
    pub bytes: u64,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct DbProgress {
    pub ecosystem: String,
    pub stage: String,
    pub percent: u8,
    pub detail: String,
}

// ───── finding the files ─────

const IGNORED_DIRS: &[&str] = &[
    "node_modules", ".git", ".hg", ".svn", "target", "vendor", "dist", "build", "out", ".venv", "venv",
    "env", "__pycache__", ".tox", ".gradle", ".idea", ".vscode", "Pods", ".dart_tool", ".pub-cache",
    "obj", "bin", "deps", "_build", "site-packages", ".yarn", ".pnpm-store", ".next", ".nuxt", ".cache",
    ".cargo", "bower_components", ".bundle", ".stack-work", "dist-newstyle", ".terraform",
];
const MAX_DEPTH: usize = 12;
const MAX_LOCKFILES: usize = 400;
const MAX_FILE_BYTES: u64 = 64 * 1024 * 1024;

fn is_ignored(name: &str) -> bool {
    IGNORED_DIRS.iter().any(|d| d.eq_ignore_ascii_case(name))
}

pub fn severity_rank(s: &str) -> u8 {
    match s {
        "critical" => 4,
        "high" => 3,
        "moderate" => 2,
        "low" => 1,
        _ => 0,
    }
}

struct Seen {
    name: String,
    files: Vec<String>,
    any_prod: bool,
    any_dev: bool,
    any_unknown: bool,
}

/// Scans the project under `root` against the databases in `db_dir`.
pub fn scan_project(root: &Path, db_dir: &Path) -> Result<VulnReport> {
    scan_project_with(root, db_dir, false)
}

/// `online` asks osv.dev instead of the local databases, which sends the package names and versions
/// found to that service. Only an explicit request from the person may turn it on.
pub fn scan_project_with(root: &Path, db_dir: &Path, online: bool) -> Result<VulnReport> {
    if !root.is_dir() {
        return Err(YeCryptError::InvalidPath(root.display().to_string()));
    }
    let mut notes = Vec::new();
    let mut files = Vec::new();
    let mut skipped_total = 0usize;
    // (ecosystem, normalized name, version) -> where it was seen
    let mut seen: BTreeMap<(String, String, String), Seen> = BTreeMap::new();

    let walker = WalkDir::new(root)
        .max_depth(MAX_DEPTH)
        .follow_links(false)
        .into_iter()
        .filter_entry(|e| !(e.file_type().is_dir() && e.depth() > 0 && is_ignored(&e.file_name().to_string_lossy())));
    for entry in walker.filter_map(|e| e.ok()) {
        if !entry.file_type().is_file() {
            continue;
        }
        let Some(kind) = lockfiles::kind_of(entry.path()) else { continue };
        let rel = entry
            .path()
            .strip_prefix(root)
            .unwrap_or(entry.path())
            .to_string_lossy()
            .replace('\\', "/");
        if files.len() >= MAX_LOCKFILES {
            notes.push(format!("Stopped after {MAX_LOCKFILES} dependency files; narrow the folder to scan the rest."));
            break;
        }
        match entry.metadata() {
            Ok(m) if m.len() > MAX_FILE_BYTES => {
                notes.push(format!("{rel} is larger than 64 MiB and was not read."));
                continue;
            }
            Err(_) => continue,
            _ => {}
        }
        let Ok(bytes) = fs::read(entry.path()) else {
            notes.push(format!("{rel} could not be read."));
            continue;
        };
        let text = String::from_utf8_lossy(&bytes);
        let file_name = entry.file_name().to_string_lossy().to_string();
        let parsed = lockfiles::parse(kind, &file_name, &text);
        skipped_total += parsed.skipped;
        files.push(LockfileInfo {
            path: rel.clone(),
            kind: kind.label().to_string(),
            packages: parsed.deps.len(),
            dev_packages: parsed.deps.iter().filter(|d| d.dev == Some(true)).count(),
            skipped: parsed.skipped,
        });
        for d in parsed.deps {
            let key = (d.ecosystem.to_string(), osv::normalize(d.ecosystem, &d.name), d.version.clone());
            let s = seen.entry(key).or_insert_with(|| Seen {
                name: d.name.clone(),
                files: Vec::new(),
                any_prod: false,
                any_dev: false,
                any_unknown: false,
            });
            if !s.files.contains(&rel) {
                s.files.push(rel.clone());
            }
            match d.dev {
                Some(true) => s.any_dev = true,
                Some(false) => s.any_prod = true,
                None => s.any_unknown = true,
            }
        }
    }
    files.sort_by(|a, b| a.path.cmp(&b.path));

    // One summary per ecosystem that appears, and the lookups against its database.
    let mut per_eco: BTreeMap<String, usize> = BTreeMap::new();
    for (eco, _, _) in seen.keys() {
        *per_eco.entry(eco.clone()).or_default() += 1;
    }
    let mut ecosystems = Vec::new();
    let mut indexes: HashMap<String, Option<std::sync::Arc<osv::Index>>> = HashMap::new();
    let mut online_found: HashMap<online::Query, Vec<osv::Adv>> = HashMap::new();
    if online {
        let queries: Vec<online::Query> = seen
            .iter()
            .map(|((eco, _, ver), s)| online::Query { ecosystem: eco.clone(), name: s.name.clone(), version: ver.clone() })
            .collect();
        if !queries.is_empty() {
            let looked = online::lookup(&queries, |_, _| {})?;
            online_found = looked.found;
            notes.extend(looked.notes);
        }
        notes.push("Advisories came from osv.dev: the names and versions of your packages were sent to that service.".into());
    }
    for (eco, count) in &per_eco {
        let meta = osv::meta(db_dir, eco);
        let idx = if online { None } else { osv::load(db_dir, eco)? };
        ecosystems.push(EcosystemSummary {
            id: eco.clone(),
            label: ecosystem(eco).map(|e| e.label.to_string()).unwrap_or_else(|| eco.clone()),
            packages: *count,
            db_ready: online || idx.is_some(),
            db_updated: if online { Some(chrono::Utc::now().to_rfc3339()) } else { meta.as_ref().map(|m| m.fetched_at.clone()) },
            advisories: meta.as_ref().map(|m| m.advisories).unwrap_or(0),
        });
        indexes.insert(eco.clone(), idx);
    }

    let mut findings = Vec::new();
    for ((eco, norm, ver), s) in &seen {
        let from_osv;
        let advs: &Vec<osv::Adv> = if online {
            let q = online::Query { ecosystem: eco.clone(), name: s.name.clone(), version: ver.clone() };
            match online_found.get(&q) {
                Some(a) => {
                    from_osv = a;
                    from_osv
                }
                None => continue,
            }
        } else {
            let Some(Some(index)) = indexes.get(eco) else { continue };
            let Some(advs) = index.packages.get(norm) else { continue };
            advs
        };
        let dev = if s.any_prod {
            Some(false)
        } else if s.any_dev && !s.any_unknown {
            Some(true)
        } else {
            None
        };
        let mut done: Vec<&str> = Vec::new();
        for adv in advs {
            if done.contains(&adv.id.as_str()) || (!online && !osv::is_affected(eco, adv, ver)) {
                continue;
            }
            done.push(&adv.id);
            let mut cves: Vec<String> = adv.aliases.iter().filter(|a| a.starts_with("CVE-")).cloned().collect();
            cves.sort();
            findings.push(Finding {
                ecosystem: eco.clone(),
                package: s.name.clone(),
                version: ver.clone(),
                dev,
                files: s.files.clone(),
                id: adv.id.clone(),
                cves,
                aliases: adv.aliases.iter().filter(|a| !a.starts_with("CVE-")).cloned().collect(),
                summary: adv.summary.clone(),
                severity: adv.severity.clone(),
                cvss: adv.cvss,
                malware: adv.malware,
                fixed_in: osv::fixed_after(eco, adv, ver),
                published: adv.published.clone(),
                cwes: adv.cwes.clone(),
                vector: adv.vector.clone(),
                references: adv.refs.iter().map(|(k, u)| Reference { kind: k.clone(), url: u.clone() }).collect(),
                is_new: false,
            });
        }
    }
    findings.sort_by(|a, b| {
        b.malware
            .cmp(&a.malware)
            .then(severity_rank(&b.severity).cmp(&severity_rank(&a.severity)))
            .then(b.cvss.partial_cmp(&a.cvss).unwrap_or(std::cmp::Ordering::Equal))
            .then(a.package.cmp(&b.package))
            .then(a.id.cmp(&b.id))
    });

    let mut counts = Counts::default();
    for f in &findings {
        if f.malware {
            counts.malware += 1;
        }
        match f.severity.as_str() {
            "critical" => counts.critical += 1,
            "high" => counts.high += 1,
            "moderate" => counts.moderate += 1,
            "low" => counts.low += 1,
            _ => counts.unknown += 1,
        }
    }
    let mut vulnerable: Vec<(&str, &str, &str)> =
        findings.iter().map(|f| (f.ecosystem.as_str(), f.package.as_str(), f.version.as_str())).collect();
    vulnerable.sort();
    vulnerable.dedup();

    if files.is_empty() {
        notes.push("No dependency files were found. Supported files are listed under \"Language coverage\".".into());
    }
    if skipped_total > 0 {
        notes.push(format!(
            "{skipped_total} dependencies name no exact version (ranges, git or path sources) and could not be checked."
        ));
    }

    Ok(VulnReport {
        root: root.display().to_string(),
        scanned_at: chrono::Utc::now().to_rfc3339(),
        files,
        ecosystems,
        packages_total: seen.len(),
        vulnerable_packages: vulnerable.len(),
        skipped: skipped_total,
        counts,
        findings,
        notes,
        previous_scan: None,
        new_count: 0,
        resolved: 0,
        online,
    })
}

// ───── language coverage ─────

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct LanguageCoverage {
    pub language: &'static str,
    /// `scanned`, `partial` or `none`.
    pub status: &'static str,
    pub managers: &'static str,
    pub note: &'static str,
}

const NO_FEED: &str = "No public advisory database covers this package manager.";

pub fn coverage() -> Vec<LanguageCoverage> {
    let c = |language, status, managers, note| LanguageCoverage { language, status, managers, note };
    vec![
        c("JavaScript", "scanned", "npm, Yarn, pnpm, Bun", "package-lock.json, npm-shrinkwrap.json, yarn.lock, pnpm-lock.yaml, bun.lock"),
        c("TypeScript", "scanned", "npm, Yarn, pnpm, Bun", "Same files as JavaScript"),
        c("Python", "scanned", "pip, Pipenv, Poetry, uv, PDM", "requirements*.txt (pinned with ==), Pipfile.lock, poetry.lock, uv.lock, pdm.lock"),
        c("Java", "scanned", "Maven, Gradle", "pom.xml and build.gradle list direct dependencies only; gradle.lockfile and libs.versions.toml add detail"),
        c("C#", "scanned", "NuGet, Paket", "packages.lock.json, *.csproj, packages.config, Directory.Packages.props, paket.lock"),
        c("C++", "scanned", "Conan", "conan.lock, conanfile.txt. vcpkg and CMake FetchContent have no advisory feed"),
        c("C", "scanned", "Conan", "conan.lock, conanfile.txt. Libraries vendored as source are not detected"),
        c("Go", "scanned", "Go modules", "go.mod (also reports the Go toolchain itself)"),
        c("Rust", "scanned", "Cargo", "Cargo.lock"),
        c("PHP", "scanned", "Composer", "composer.lock"),
        c("Ruby", "scanned", "Bundler", "Gemfile.lock"),
        c("Swift", "scanned", "Swift Package Manager", "Package.resolved. CocoaPods has no advisory feed"),
        c("Kotlin", "scanned", "Gradle, Maven", "gradle.lockfile, build.gradle(.kts), libs.versions.toml, pom.xml"),
        c("Dart", "scanned", "pub", "pubspec.lock (Flutter included)"),
        c("R", "scanned", "renv", "renv.lock, for CRAN and Bioconductor packages"),
        c("Julia", "scanned", "Pkg", "Manifest.toml"),
        c("Elixir", "scanned", "Mix (Hex)", "mix.lock"),
        c("Erlang", "scanned", "rebar3 (Hex)", "rebar.lock"),
        c("Haskell", "scanned", "Cabal, Stack", "cabal.project.freeze, stack.yaml.lock"),
        c("F#", "scanned", "NuGet, Paket", "Same files as C#"),
        c("Visual Basic", "scanned", "NuGet", "Same files as C#"),
        c("Solidity", "scanned", "npm", "Contracts depend on npm packages (OpenZeppelin and others), so the npm files apply"),
        c("Scala", "partial", "sbt", "build.sbt lists direct dependencies only"),
        c("Clojure", "partial", "Leiningen, deps.edn", "project.clj and deps.edn list direct dependencies only"),
        c("Groovy", "partial", "Gradle, Maven", "Direct dependencies from build.gradle and pom.xml"),
        c("Objective-C", "none", "CocoaPods, Carthage", NO_FEED),
        c("Perl", "none", "CPAN", NO_FEED),
        c("Lua", "none", "LuaRocks", NO_FEED),
        c("OCaml", "none", "opam", NO_FEED),
        c("Zig", "none", "Zig package manager", NO_FEED),
        c("Nim", "none", "Nimble", NO_FEED),
        c("Crystal", "none", "Shards", NO_FEED),
        c("Fortran", "none", "fpm", NO_FEED),
        c("Ada", "none", "Alire", NO_FEED),
        c("COBOL", "none", "none in common use", "No package manager to read."),
        c("Assembly", "none", "none", "No package manager to read."),
        c("MATLAB", "none", "MATLAB Add-Ons", NO_FEED),
        c("Delphi / Object Pascal", "none", "Boss, GetIt", NO_FEED),
        c("SQL", "none", "none", "No package manager to read."),
        c("Bash / Shell", "none", "none", "No package manager to read."),
        c("PowerShell", "none", "PowerShell Gallery", NO_FEED),
        c("Common Lisp", "none", "Quicklisp, ASDF", NO_FEED),
        c("Scheme / Racket", "none", "raco", NO_FEED),
        c("Prolog", "none", "SWI-Prolog packs", NO_FEED),
        c("D", "none", "DUB", NO_FEED),
        c("Elm", "none", "elm packages", NO_FEED),
        c("Apex", "none", "Salesforce packages", NO_FEED),
        c("ABAP", "none", "abapGit", NO_FEED),
        c("Smalltalk", "none", "Metacello", NO_FEED),
        c("V", "none", "vpm", NO_FEED),
    ]
}

// ───── Markdown export ─────

pub fn markdown(r: &VulnReport) -> String {
    let mut s = String::new();
    let scanned_fmt = chrono::DateTime::parse_from_rfc3339(&r.scanned_at)
        .map(|dt| dt.with_timezone(&chrono::Local).format("%Y-%m-%d %H:%M:%S").to_string())
        .unwrap_or_else(|_| r.scanned_at.clone());
    s.push_str(&format!("# Dependency vulnerability report\n\n- Project: `{}`\n- Scanned: {}\n", r.root, scanned_fmt));
    s.push_str(&format!(
        "- Packages checked: {}  \n- Vulnerable packages: {}\n- Findings: {} critical, {} high, {} moderate, {} low, {} unrated; {} malicious\n\n",
        r.packages_total, r.vulnerable_packages, r.counts.critical, r.counts.high, r.counts.moderate, r.counts.low,
        r.counts.unknown, r.counts.malware
    ));
    for e in r.ecosystems.iter().filter(|e| !e.db_ready) {
        s.push_str(&format!("> No offline database for {}: its {} packages were not checked.\n", e.label, e.packages));
    }
    if r.findings.is_empty() {
        s.push_str("\nNo known advisories for the versions pinned in the files that were scanned.\n");
    } else {
        s.push_str("\n| Severity | Package | Version | Advisory | Fixed in | Scope |\n|---|---|---|---|---|---|\n");
        for f in &r.findings {
            let id = if f.cves.is_empty() { f.id.clone() } else { format!("{} ({})", f.id, f.cves.join(", ")) };
            let scope = match f.dev {
                Some(true) => "dev",
                Some(false) => "runtime",
                None => "unknown",
            };
            let sev = if f.malware { "MALWARE".to_string() } else { f.severity.clone() };
            let fixed = if f.fixed_in.is_empty() { "no fix listed".to_string() } else { f.fixed_in.join(", ") };
            let cell = |t: &str| t.replace('|', "\\|").replace('\n', " ");
            s.push_str(&format!(
                "| {} | {} ({}) | {} | {} | {} | {} |\n",
                sev,
                cell(&f.package),
                f.ecosystem,
                cell(&f.version),
                cell(&id),
                cell(&fixed),
                scope
            ));
        }
    }
    if !r.notes.is_empty() {
        s.push_str("\n## Notes\n\n");
        for n in &r.notes {
            s.push_str(&format!("- {n}\n"));
        }
    }
    s
}

pub fn markdown_with_images(r: &VulnReport, image_scan: Option<&containers::ImageScan>) -> String {
    let mut s = markdown(r);
    let Some(img) = image_scan else {
        return s;
    };
    s.push_str("\n## Docker / Container Image Vulnerabilities\n\n");
    s.push_str(&format!("- Scanner engine: `{}`\n", img.engine));
    for res in &img.results {
        if res.ok {
            let detail = res.detail.as_deref().unwrap_or("scanned");
            s.push_str(&format!(
                "- `{}`: {} finding(s) ({})\n",
                res.reference, res.findings, detail
            ));
        } else {
            let err = res.error.as_deref().unwrap_or("scan failed");
            s.push_str(&format!("- `{}`: error ({})\n", res.reference, err));
        }
    }
    if img.findings.is_empty() {
        s.push_str("\nNo known vulnerabilities found in the scanned container images.\n");
    } else {
        s.push_str("\n| Severity | Package | Version | Advisory | Fixed in | Image / Source |\n|---|---|---|---|---|---|\n");
        let cell = |t: &str| t.replace('|', "\\|").replace('\n', " ");
        for f in &img.findings {
            let id = if f.cves.is_empty() {
                f.id.clone()
            } else {
                format!("{} ({})", f.id, f.cves.join(", "))
            };
            let sev = if f.malware {
                "MALWARE".to_string()
            } else {
                f.severity.clone()
            };
            let fixed = if f.fixed_in.is_empty() {
                "no fix listed".to_string()
            } else {
                f.fixed_in.join(", ")
            };
            s.push_str(&format!(
                "| {} | {} ({}) | {} | {} | {} | {} |\n",
                sev,
                cell(&f.package),
                f.ecosystem,
                cell(&f.version),
                cell(&id),
                cell(&fixed),
                cell(&f.files.join(", "))
            ));
        }
    }
    s
}

// ───── commands ─────

pub fn status_of(dir: &Path, e: &Ecosystem) -> DbStatus {
    let meta = osv::meta(dir, e.id);
    DbStatus {
        id: e.id.to_string(),
        label: e.label.to_string(),
        ready: meta.is_some(),
        updated: meta.as_ref().map(|m| m.fetched_at.clone()),
        advisories: meta.as_ref().map(|m| m.advisories).unwrap_or(0),
        packages: meta.as_ref().map(|m| m.packages).unwrap_or(0),
        bytes: meta.as_ref().map(|m| m.bytes).unwrap_or(0),
    }
}

#[tauri::command]
pub async fn vuln_scan_project(
    paths: State<'_, ActiveVaultPaths>,
    root_dir: String,
    online: Option<bool>,
) -> Result<VulnReport> {
    let online = online.unwrap_or(false);
    let dir = db_dir(&paths);
    tauri::async_runtime::spawn_blocking(move || watch::scan_and_record(Path::new(&root_dir), &dir, online))
        .await
        .map_err(|e| YeCryptError::InvalidPath(e.to_string()))?
}

#[tauri::command]
pub fn vuln_db_status(paths: State<'_, ActiveVaultPaths>) -> Vec<DbStatus> {
    let dir = db_dir(&paths);
    ECOSYSTEMS.iter().map(|e| status_of(&dir, e)).collect()
}

/// The full text of one advisory. Contacts api.osv.dev with the advisory id only.
#[tauri::command]
pub async fn vuln_advisory_detail(id: String) -> Result<online::AdvisoryDetail> {
    tauri::async_runtime::spawn_blocking(move || online::fetch_detail(&id))
        .await
        .map_err(|e| YeCryptError::InvalidPath(e.to_string()))?
}

/// Which container scanners are installed.
#[tauri::command]
pub fn vuln_image_tools() -> Vec<containers::ToolInfo> {
    containers::tools()
}

/// The images named by compose files and Dockerfiles under a folder. Local only.
#[tauri::command]
pub async fn vuln_find_images(root_dir: String) -> Result<(Vec<containers::ImageInfo>, Vec<String>)> {
    tauri::async_runtime::spawn_blocking(move || containers::find_images(Path::new(&root_dir)))
        .await
        .map_err(|e| YeCryptError::InvalidPath(e.to_string()))?
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct RemoteRepoScanResult {
    pub report: VulnReport,
    pub images: Vec<containers::ImageInfo>,
    pub image_notes: Vec<String>,
    pub provider: String,
    pub repo_url: String,
}

fn parse_remote_repo_url(input: &str, branch_override: Option<&str>) -> Result<(String, String, Option<String>)> {
    let trimmed = input.trim();
    if trimmed.is_empty() || trimmed.starts_with('-') {
        return Err(YeCryptError::InvalidPath("Enter a valid repository URL.".into()));
    }

    // Support SSH git URLs (`git@github.com:owner/repo.git`, `ssh://git@gitlab.com/...`)
    if trimmed.starts_with("ssh://") || (trimmed.starts_with("git@") && trimmed.contains(':')) {
        let lower = trimmed.to_ascii_lowercase();
        let provider = if lower.contains("github.com") {
            "GitHub"
        } else if lower.contains("gitlab") {
            "GitLab"
        } else if lower.contains("bitbucket.org") {
            "Bitbucket"
        } else if lower.contains("codeberg.org") {
            "Codeberg"
        } else {
            "Git"
        };
        let branch = branch_override
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(String::from);
        return Ok((provider.to_string(), trimmed.to_string(), branch));
    }

    let normalized = if let Some(rest) = trimmed.strip_prefix("github:") {
        format!("https://github.com/{}", rest.trim_start_matches('/'))
    } else if let Some(rest) = trimmed.strip_prefix("gitlab:") {
        format!("https://gitlab.com/{}", rest.trim_start_matches('/'))
    } else if let Some(rest) = trimmed.strip_prefix("bitbucket:") {
        format!("https://bitbucket.org/{}", rest.trim_start_matches('/'))
    } else if let Some(rest) = trimmed.strip_prefix("codeberg:") {
        format!("https://codeberg.org/{}", rest.trim_start_matches('/'))
    } else if !trimmed.contains("://") && trimmed.split('/').count() == 2 && !trimmed.contains('.') {
        format!("https://github.com/{trimmed}")
    } else if !trimmed.contains("://")
        && (trimmed.starts_with("github.com/")
            || trimmed.starts_with("gitlab.com/")
            || trimmed.starts_with("bitbucket.org/")
            || trimmed.starts_with("codeberg.org/"))
    {
        format!("https://{trimmed}")
    } else {
        trimmed.to_string()
    };

    let lower = normalized.to_ascii_lowercase();
    if !(lower.starts_with("https://") || lower.starts_with("http://")) {
        return Err(YeCryptError::InvalidPath(
            "Only http:// or https:// repository URLs are supported.".into(),
        ));
    }

    let (_, after_scheme) = normalized.split_once("://").unwrap();
    let (host_raw, path_raw) = after_scheme.split_once('/').unwrap_or((after_scheme, ""));
    let host = host_raw.split(':').next().unwrap_or(host_raw).to_ascii_lowercase();

    let provider = if host == "github.com" || host.ends_with(".github.com") {
        "GitHub"
    } else if host == "gitlab.com" || host.contains("gitlab") {
        "GitLab"
    } else if host == "bitbucket.org" || host.ends_with(".bitbucket.org") {
        "Bitbucket"
    } else if host == "codeberg.org" {
        "Codeberg"
    } else {
        "Git"
    };

    let path_clean = path_raw.split(['?', '#']).next().unwrap_or(path_raw).trim_matches('/');
    let segments: Vec<&str> = path_clean.split('/').filter(|s| !s.is_empty()).collect();
    if segments.len() < 2 {
        return Err(YeCryptError::InvalidPath(
            "Repository URL must include owner and repository name (e.g. https://github.com/owner/repo).".into(),
        ));
    }

    let mut extracted_branch: Option<String> = None;
    let repo_segments: Vec<&str> = match provider {
        "GitHub" => {
            if segments.len() >= 4 && segments[2] == "tree" {
                extracted_branch = Some(segments[3].to_string());
            }
            segments[..2].to_vec()
        }
        "Bitbucket" => {
            if segments.len() >= 4 && segments[2] == "src" {
                extracted_branch = Some(segments[3].to_string());
            }
            segments[..2].to_vec()
        }
        "Codeberg" => {
            if segments.len() >= 5 && segments[2] == "src" && segments[3] == "branch" {
                extracted_branch = Some(segments[4].to_string());
            }
            segments[..2].to_vec()
        }
        "GitLab" => {
            if let Some(pos) = segments.iter().position(|&s| s == "-") {
                if segments.len() > pos + 2 && segments[pos + 1] == "tree" {
                    extracted_branch = Some(segments[pos + 2].to_string());
                }
                segments[..pos].to_vec()
            } else {
                segments
            }
        }
        _ => segments,
    };

    let mut repo_path = repo_segments.join("/");
    if let Some(stripped) = repo_path.strip_suffix(".git") {
        repo_path = stripped.to_string();
    }
    let clean_url = format!("{}://{host_raw}/{repo_path}", if lower.starts_with("https://") { "https" } else { "http" });
    let branch = branch_override
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(String::from)
        .or(extracted_branch);

    Ok((provider.to_string(), clean_url, branch))
}

fn build_git_auth_header(provider: &str, token: &str) -> String {
    use base64::{engine::general_purpose::STANDARD as B64, Engine as _};
    let clean = token.trim();
    let creds = if clean.contains(':') {
        clean.to_string()
    } else {
        let user = match provider {
            "GitHub" => "x-access-token",
            "GitLab" => "oauth2",
            "Bitbucket" => "x-token-auth",
            _ => "token",
        };
        format!("{user}:{clean}")
    };
    format!("Authorization: Basic {}", B64.encode(creds.as_bytes()))
}

#[tauri::command]
pub async fn vuln_scan_remote_repo(
    paths: State<'_, ActiveVaultPaths>,
    repo_url: String,
    branch: Option<String>,
    online: Option<bool>,
    token: Option<String>,
) -> Result<RemoteRepoScanResult> {
    let (provider, clean_url, resolved_branch) = parse_remote_repo_url(&repo_url, branch.as_deref())?;
    let online = online.unwrap_or(false);
    let dir = db_dir(&paths);
    let auth_token = token.map(|t| t.trim().to_string()).filter(|t| !t.is_empty());

    tauri::async_runtime::spawn_blocking(move || {
        let tmp = std::env::temp_dir().join(format!(
            "yec-git-scan-{}-{}",
            std::process::id(),
            chrono::Utc::now().timestamp_millis()
        ));

        let mut cmd = std::process::Command::new("git");
        cmd.env("GIT_TERMINAL_PROMPT", "0");
        if let Some(ref tok) = auth_token {
            if clean_url.starts_with("http://") || clean_url.starts_with("https://") {
                cmd.env("GIT_CONFIG_COUNT", "1")
                    .env("GIT_CONFIG_KEY_0", "http.extraheader")
                    .env("GIT_CONFIG_VALUE_0", build_git_auth_header(&provider, tok));
            }
        }
        #[cfg(windows)]
        {
            use std::os::windows::process::CommandExt;
            cmd.creation_flags(0x08000000); // CREATE_NO_WINDOW
        }
        cmd.arg("clone")
            .arg("--depth")
            .arg("1")
            .arg("--single-branch");
        if let Some(ref b) = resolved_branch {
            cmd.arg("--branch").arg(b);
        }
        cmd.arg("--").arg(&clean_url).arg(&tmp);

        let output = cmd.output().map_err(|e| {
            YeCryptError::InvalidPath(format!(
                "Failed to launch git ({e}). Ensure Git is installed and available in PATH."
            ))
        })?;

        if !output.status.success() {
            let _ = fs::remove_dir_all(&tmp);
            let mut stderr = String::from_utf8_lossy(&output.stderr).trim().to_string();
            if let Some(ref tok) = auth_token {
                stderr = stderr.replace(tok, "***");
            }
            return Err(YeCryptError::InvalidPath(format!(
                "git clone failed for {clean_url}: {stderr}"
            )));
        }

        let scan_res = scan_project_with(&tmp, &dir, online);
        let img_res = containers::find_images(&tmp).unwrap_or_else(|_| (vec![], vec![]));
        let _ = fs::remove_dir_all(&tmp);

        let mut report = scan_res?;
        report.root = clean_url.clone();
        Ok(RemoteRepoScanResult {
            report,
            images: img_res.0,
            image_notes: img_res.1,
            provider,
            repo_url: clean_url,
        })
    })
    .await
    .map_err(|e| YeCryptError::InvalidPath(e.to_string()))?
}

/// Scans images with Trivy or Grype. The scanner pulls the image and fetches its own data; the
/// folder is searched again so only references found there can be scanned.
#[tauri::command]
pub async fn download_and_scan_images(
    paths: State<'_, ActiveVaultPaths>,
    root_dir: String,
    engine: String,
    references: Vec<String>,
) -> Result<containers::ImageScan> {
    let dir = db_dir(&paths);
    tauri::async_runtime::spawn_blocking(move || {
        let (found, _) = containers::find_images(Path::new(&root_dir))?;
        let chosen: Vec<containers::ImageInfo> = found.into_iter().filter(|i| references.contains(&i.reference)).collect();
        if chosen.is_empty() {
            return Err(YeCryptError::InvalidPath("None of the selected images is named in this folder.".into()));
        }
        containers::scan_images(&engine, &chosen, &dir)
    })
    .await
    .map_err(|e| YeCryptError::InvalidPath(e.to_string()))?
}

#[tauri::command]
pub fn vuln_coverage() -> Vec<LanguageCoverage> {
    coverage()
}

/// Downloads and indexes one ecosystem's database. `emit(stage, percent, detail)` reports progress.
pub fn update_db(dir: &Path, id: &str, emit: impl Fn(&str, u8, String)) -> Result<osv::DbMeta> {
    let part = osv::zip_part_path(dir, id);
    emit("downloading", 0, "Connecting to osv.dev".into());
    let result = (|| {
        osv::download(id, &part, |got, total| {
            let percent = total.filter(|t| *t > 0).map(|t| (got * 100 / t).min(100) as u8).unwrap_or(0);
            let mb = got as f64 / 1_048_576.0;
            emit("downloading", percent, format!("{mb:.1} MiB"));
        })?;
        emit("indexing", 0, "Reading advisories".into());
        let index = osv::build_index(&part, id, |n| emit("indexing", 50, format!("{n} advisories read")))?;
        emit("indexing", 90, "Saving the index".into());
        osv::save_index(dir, &index)
    })();
    let _ = fs::remove_file(&part);
    match &result {
        Ok(meta) => emit("done", 100, format!("{} advisories", meta.advisories)),
        Err(err) => emit("error", 0, err.to_string()),
    }
    result
}

/// Downloads and indexes the OSV database for each ecosystem, reporting progress as events.
#[tauri::command]
pub async fn download_vuln_db(
    app: AppHandle,
    paths: State<'_, ActiveVaultPaths>,
    ecosystems: Vec<String>,
) -> Result<Vec<DbStatus>> {
    let mut wanted = Vec::new();
    for id in &ecosystems {
        let e = ecosystem(id).ok_or_else(|| YeCryptError::InvalidPath(format!("Unknown ecosystem: {id}")))?;
        if !wanted.iter().any(|w: &&Ecosystem| w.id == e.id) {
            wanted.push(e);
        }
    }
    let dir = db_dir(&paths);
    tauri::async_runtime::spawn_blocking(move || -> Result<Vec<DbStatus>> {
        for e in &wanted {
            let emit = |stage: &str, percent: u8, detail: String| {
                let _ = app.emit(
                    "vuln://db-progress",
                    DbProgress { ecosystem: e.id.to_string(), stage: stage.to_string(), percent, detail },
                );
            };
            update_db(&dir, e.id, emit)?;
        }
        Ok(ECOSYSTEMS.iter().map(|e| status_of(&dir, e)).collect())
    })
    .await
    .map_err(|e| YeCryptError::InvalidPath(e.to_string()))?
}

#[tauri::command]
pub fn remove_vuln_db(paths: State<'_, ActiveVaultPaths>, ecosystem_id: String) -> Result<Vec<DbStatus>> {
    let e = ecosystem(&ecosystem_id).ok_or_else(|| YeCryptError::InvalidPath(format!("Unknown ecosystem: {ecosystem_id}")))?;
    let dir = db_dir(&paths);
    osv::remove(&dir, e.id)?;
    Ok(ECOSYSTEMS.iter().map(|e| status_of(&dir, e)).collect())
}

/// Writes the report as JSON, or as Markdown when the file name ends in `.md`.
#[tauri::command]
pub async fn export_vuln_report(
    report: VulnReport,
    image_scan: Option<containers::ImageScan>,
    dest_path: String,
) -> Result<()> {
    #[derive(Serialize)]
    #[serde(rename_all = "camelCase")]
    struct CombinedVulnExport<'a> {
        #[serde(flatten)]
        report: &'a VulnReport,
        #[serde(skip_serializing_if = "Option::is_none")]
        image_scan: &'a Option<containers::ImageScan>,
    }

    tauri::async_runtime::spawn_blocking(move || {
        let dest = Path::new(&dest_path);
        let body = if dest.extension().is_some_and(|e| e.eq_ignore_ascii_case("md")) {
            markdown_with_images(&report, image_scan.as_ref())
        } else {
            let combined = CombinedVulnExport {
                report: &report,
                image_scan: &image_scan,
            };
            serde_json::to_string_pretty(&combined)
                .map_err(|e| YeCryptError::Serialization(e.to_string()))?
        };
        fs::write(dest, body)?;
        Ok(())
    })
    .await
    .map_err(|e| YeCryptError::InvalidPath(e.to_string()))?
}

#[cfg(test)]
mod tests {
    use super::*;

    fn temp(name: &str) -> PathBuf {
        let p = std::env::temp_dir().join(format!("yecrypt_vuln_{name}_{}", std::process::id()));
        let _ = fs::remove_dir_all(&p);
        fs::create_dir_all(&p).unwrap();
        p
    }

    fn index_with(eco: &str, pkg: &str, adv: osv::Adv) -> osv::Index {
        let mut index = osv::Index { ecosystem: eco.into(), fetched_at: "2026-01-01T00:00:00Z".into(), advisories: 1, ..Default::default() };
        index.packages.insert(osv::normalize(eco, pkg), vec![adv]);
        index
    }

    fn lodash_adv() -> osv::Adv {
        osv::Adv {
            id: "GHSA-35jh-r3h4-6jhm".into(),
            aliases: vec!["CVE-2021-23337".into()],
            summary: "Command injection in lodash".into(),
            severity: "high".into(),
            cvss: Some(7.2),
            malware: false,
            ranges: vec![vec![(0, "0".into()), (1, "4.17.21".into())]],
            versions: vec![],
            ..Default::default()
        }
    }

    #[test]
    fn a_second_scan_marks_what_is_new_and_counts_what_was_fixed() {
        let root = temp("hist-proj");
        let db = temp("hist-db");
        let lock = |v: &str| format!(r#"{{"lockfileVersion":3,"packages":{{"":{{}},"node_modules/lodash":{{"version":"{v}","resolved":"https://r/x.tgz"}}}}}}"#);
        fs::write(root.join("package-lock.json"), lock("4.17.20")).unwrap();
        osv::save_index(&db, &index_with("npm", "lodash", lodash_adv())).unwrap();

        // First scan: there is no reference yet, so nothing can be called new.
        let first = watch::scan_and_record(&root, &db, false).unwrap();
        assert_eq!(first.findings.len(), 1);
        assert_eq!((first.new_count, first.resolved), (0, 0));
        assert!(first.previous_scan.is_none());

        // Same project again: still nothing new.
        let again = watch::scan_and_record(&root, &db, false).unwrap();
        assert_eq!(again.new_count, 0);
        assert!(again.previous_scan.is_some());

        // Upgrading fixes it: one finding resolved.
        fs::write(root.join("package-lock.json"), lock("4.17.21")).unwrap();
        let fixed = watch::scan_and_record(&root, &db, false).unwrap();
        assert_eq!((fixed.findings.len(), fixed.resolved), (0, 1));

        // Downgrading brings it back, and now it is new.
        fs::write(root.join("package-lock.json"), lock("4.17.20")).unwrap();
        let back = watch::scan_and_record(&root, &db, false).unwrap();
        assert_eq!(back.new_count, 1);
        assert!(back.findings[0].is_new);

        // Another folder has its own history.
        let other = temp("hist-other");
        fs::write(other.join("package-lock.json"), lock("4.17.20")).unwrap();
        assert_eq!(watch::scan_and_record(&other, &db, false).unwrap().new_count, 0);
        for d in [&root, &db, &other] {
            let _ = fs::remove_dir_all(d);
        }
    }

    #[test]
    fn an_ecosystem_that_gains_a_database_later_does_not_flood_with_new_findings() {
        let root = temp("late-proj");
        let db = temp("late-db");
        fs::write(
            root.join("package-lock.json"),
            r#"{"lockfileVersion":3,"packages":{"":{},"node_modules/lodash":{"version":"4.17.20","resolved":"https://r/x.tgz"}}}"#,
        )
        .unwrap();
        let first = watch::scan_and_record(&root, &db, false).unwrap();
        assert!(first.findings.is_empty(), "no database yet");
        osv::save_index(&db, &index_with("npm", "lodash", lodash_adv())).unwrap();
        let second = watch::scan_and_record(&root, &db, false).unwrap();
        assert_eq!(second.findings.len(), 1);
        assert_eq!(second.new_count, 0, "it could not have been seen before: not announced as new");
        for d in [&root, &db] {
            let _ = fs::remove_dir_all(d);
        }
    }

    #[test]
    fn scans_a_project_and_reports_only_what_is_affected() {
        let root = temp("proj");
        let db = temp("db");
        fs::write(
            root.join("package-lock.json"),
            r#"{"lockfileVersion":3,"packages":{"":{},
              "node_modules/lodash":{"version":"4.17.20","resolved":"https://r/x.tgz","dev":true},
              "node_modules/safe":{"version":"1.0.0","resolved":"https://r/y.tgz"}}}"#,
        )
        .unwrap();
        // Inside an ignored folder: must never be read.
        fs::create_dir_all(root.join("node_modules/dep")).unwrap();
        fs::write(root.join("node_modules/dep/package-lock.json"), "{}").unwrap();
        fs::write(root.join("Cargo.lock"), "[[package]]\nname = \"serde\"\nversion = \"1.0.0\"\nsource = \"registry+https://github.com/rust-lang/crates.io-index\"\n").unwrap();
        osv::save_index(&db, &index_with("npm", "lodash", lodash_adv())).unwrap();

        let report = scan_project(&root, &db).unwrap();
        assert_eq!(report.files.len(), 2, "{:?}", report.files);
        assert_eq!(report.packages_total, 3);
        assert_eq!(report.findings.len(), 1);
        let f = &report.findings[0];
        assert_eq!((f.package.as_str(), f.version.as_str()), ("lodash", "4.17.20"));
        assert_eq!(f.cves, vec!["CVE-2021-23337"]);
        assert_eq!(f.fixed_in, vec!["4.17.21"]);
        assert_eq!(f.dev, Some(true));
        assert_eq!(report.counts.high, 1);
        assert_eq!(report.vulnerable_packages, 1);

        let npm = report.ecosystems.iter().find(|e| e.id == "npm").unwrap();
        assert!(npm.db_ready);
        let cargo = report.ecosystems.iter().find(|e| e.id == "crates.io").unwrap();
        assert!(!cargo.db_ready, "no database was downloaded for Rust, so it must say so");
        assert_eq!(cargo.packages, 1);

        let md = markdown(&report);
        assert!(md.contains("lodash") && md.contains("CVE-2021-23337") && md.contains("No offline database for crates.io"));
        let _ = fs::remove_dir_all(&root);
        let _ = fs::remove_dir_all(&db);
    }

    #[test]
    fn a_package_used_at_runtime_anywhere_is_not_reported_as_dev_only() {
        let root = temp("scope");
        let db = temp("scopedb");
        fs::write(root.join("requirements.txt"), "flask==0.12\n").unwrap();
        fs::write(root.join("requirements-dev.txt"), "flask==0.12\n").unwrap();
        let adv = osv::Adv {
            id: "PYSEC-1".into(),
            aliases: vec![],
            summary: "x".into(),
            severity: "moderate".into(),
            cvss: None,
            malware: false,
            ranges: vec![vec![(0, "0".into()), (1, "1.0".into())]],
            versions: vec![],
            ..Default::default()
        };
        osv::save_index(&db, &index_with("PyPI", "Flask", adv)).unwrap();
        let report = scan_project(&root, &db).unwrap();
        assert_eq!(report.findings.len(), 1, "one package, listed once even though two files pin it");
        assert_eq!(report.findings[0].dev, Some(false));
        assert_eq!(report.findings[0].files.len(), 2);
        let _ = fs::remove_dir_all(&root);
        let _ = fs::remove_dir_all(&db);
    }

    #[test]
    fn rejects_a_path_that_is_not_a_folder() {
        let db = temp("nf");
        assert!(scan_project(Path::new("Z:/definitely/not/here"), &db).is_err());
        let _ = fs::remove_dir_all(&db);
    }

    #[test]
    fn coverage_lists_fifty_languages_and_each_scanned_one_has_a_database() {
        let list = coverage();
        assert_eq!(list.len(), 50);
        let mut names: Vec<_> = list.iter().map(|c| c.language).collect();
        names.sort();
        names.dedup();
        assert_eq!(names.len(), 50, "no duplicates");
        assert!(list.iter().all(|c| matches!(c.status, "scanned" | "partial" | "none")));
        assert_eq!(list.iter().filter(|c| c.status != "none").count(), 25);
        // Every ecosystem a parser can emit must have a database to download.
        for eco in ["npm", "PyPI", "crates.io", "Go", "Maven", "NuGet", "RubyGems", "Packagist", "Pub", "Hex", "Hackage", "CRAN", "Bioconductor", "SwiftURL", "Julia", "ConanCenter", "GitHub Actions"] {
            assert!(ecosystem(eco).is_some(), "{eco}");
        }
    }
}
