//! Container images named by `docker-compose.yml` and `Dockerfile`s, and their vulnerabilities.
//!
//! Finding the images is local and cheap. Looking for CVEs *inside* an image means unpacking its
//! layers and reading the operating system's package list, which is a job for a dedicated scanner:
//! Trivy or Grype, if one is installed. They are run only when the person asks, and they are the
//! ones that pull the image and fetch their own vulnerability data. OSV's dependency databases
//! cannot answer "which CVEs does `postgres:12` have".

use std::collections::BTreeMap;
use std::io::Read;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::LazyLock;
use std::time::{Duration, Instant};

use regex::Regex;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use walkdir::WalkDir;

use super::{Finding, IGNORED_DIRS, MAX_DEPTH};
use crate::error::{Result, YeCryptError};

const MAX_FILE_BYTES: u64 = 4 * 1024 * 1024;
const MAX_IMAGES: usize = 200;
const MAX_OUTPUT: u64 = 128 * 1024 * 1024;
const PER_IMAGE_TIMEOUT: Duration = Duration::from_secs(20 * 60);

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ImageInfo {
    /// The reference as it is used to pull: `registry/repo:tag` (a missing tag becomes `latest`).
    pub reference: String,
    pub repository: String,
    pub tag: String,
    pub digest: Option<String>,
    /// Where it is named: `file (service)` or `file (FROM)`.
    pub sources: Vec<String>,
    /// Problems with how the image is referenced, independent of any CVE.
    pub hygiene: Vec<String>,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ToolInfo {
    pub name: String,
    pub path: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ImageResult {
    pub reference: String,
    pub ok: bool,
    pub error: Option<String>,
    pub findings: usize,
    /// What was scanned, e.g. `Debian GNU/Linux 12 · 142 packages`.
    pub detail: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ImageScan {
    pub engine: String,
    pub results: Vec<ImageResult>,
    pub findings: Vec<Finding>,
}

// ───── finding the images ─────

fn rx(p: &str) -> Regex {
    Regex::new(p).expect("static pattern")
}

static COMPOSE_IMAGE: LazyLock<Regex> = LazyLock::new(|| rx(r#"^(\s*)(?:-\s+)?image:\s*["']?([^\s"'#]+)["']?\s*(?:#.*)?$"#));
static SERVICE_KEY: LazyLock<Regex> = LazyLock::new(|| rx(r#"^(\s+)([A-Za-z0-9][A-Za-z0-9._-]*):\s*(?:#.*)?$"#));
static FROM_LINE: LazyLock<Regex> = LazyLock::new(|| rx(r"(?i)^\s*FROM\s+((?:--\S+\s+)*)(\S+)(?:\s+AS\s+(\S+))?"));
static ARG_LINE: LazyLock<Regex> = LazyLock::new(|| rx(r#"(?i)^\s*ARG\s+([A-Za-z_][A-Za-z0-9_]*)=["']?([^\s"']*)["']?"#));
static VAR: LazyLock<Regex> = LazyLock::new(|| rx(r"\$\{([A-Za-z_][A-Za-z0-9_]*)(?::?-([^}]*))?\}|\$([A-Za-z_][A-Za-z0-9_]*)"));

pub fn is_compose_file(name: &str) -> bool {
    let n = name.to_ascii_lowercase();
    let stem = n.strip_suffix(".yml").or_else(|| n.strip_suffix(".yaml"));
    matches!(stem, Some(s) if s == "compose" || s == "docker-compose" || s.starts_with("compose.") || s.starts_with("docker-compose."))
}

pub fn is_dockerfile(name: &str) -> bool {
    let n = name.to_ascii_lowercase();
    n == "dockerfile" || n == "containerfile" || n.starts_with("dockerfile.") || n.ends_with(".dockerfile")
}

/// Replaces `${VAR}`, `${VAR:-default}` and `$VAR` using `known`. `None` when a variable has no value.
fn interpolate(s: &str, known: &BTreeMap<String, String>) -> Option<String> {
    let mut missing = false;
    let out = VAR.replace_all(s, |c: &regex::Captures| {
        let name = c.get(1).or_else(|| c.get(3)).map(|m| m.as_str()).unwrap_or("");
        match known.get(name).cloned().or_else(|| c.get(2).map(|m| m.as_str().to_string())) {
            Some(v) => v,
            None => {
                missing = true;
                String::new()
            }
        }
    });
    (!missing).then(|| out.into_owned())
}

/// Splits `registry:5000/team/app:1.2@sha256:...` into repository, tag and digest.
pub fn split_reference(r: &str) -> Option<(String, Option<String>, Option<String>)> {
    let (r, digest) = match r.split_once('@') {
        Some((a, d)) => (a, Some(d.to_string())),
        None => (r, None),
    };
    if r.is_empty() {
        return None;
    }
    let last_slash = r.rfind('/').map(|i| i + 1).unwrap_or(0);
    let (repo, tag) = match r[last_slash..].rfind(':') {
        Some(i) => (&r[..last_slash + i], Some(r[last_slash + i + 1..].to_string())),
        None => (r, None),
    };
    (!repo.is_empty()).then(|| (repo.to_string(), tag.filter(|t| !t.is_empty()), digest))
}

/// An image reference as the scanner tools accept it: no option-looking or odd characters.
pub fn safe_reference(r: &str) -> bool {
    !r.is_empty()
        && r.len() <= 300
        && r.chars().next().map(|c| c.is_ascii_alphanumeric()).unwrap_or(false)
        && r.chars().all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-' | '/' | ':' | '@'))
}

fn compose_images(text: &str, known: &BTreeMap<String, String>) -> Vec<(String, String, bool)> {
    // (reference, service, resolved)
    let mut out = Vec::new();
    let mut service = String::from("?");
    let mut service_indent = usize::MAX;
    for line in text.lines() {
        if let Some(c) = SERVICE_KEY.captures(line) {
            let indent = c[1].len();
            if indent <= service_indent {
                service_indent = indent;
                service = c[2].to_string();
            }
        }
        if let Some(c) = COMPOSE_IMAGE.captures(line) {
            match interpolate(&c[2], known) {
                Some(r) => out.push((r, service.clone(), true)),
                None => out.push((c[2].to_string(), service.clone(), false)),
            }
        }
    }
    out
}

fn dockerfile_images(text: &str) -> Vec<(String, bool)> {
    let mut args: BTreeMap<String, String> = BTreeMap::new();
    let mut stages: Vec<String> = Vec::new();
    let mut out = Vec::new();
    for line in text.lines() {
        if let Some(c) = ARG_LINE.captures(line) {
            args.insert(c[1].to_string(), c[2].to_string());
        }
        let Some(c) = FROM_LINE.captures(line) else { continue };
        let raw = c[2].to_string();
        // `FROM build` names an earlier stage, not an image.
        let is_stage = stages.iter().any(|s| s.eq_ignore_ascii_case(&raw));
        if let Some(a) = c.get(3) {
            stages.push(a.as_str().to_string());
        }
        if raw.eq_ignore_ascii_case("scratch") || is_stage {
            continue;
        }
        match interpolate(&raw, &args) {
            Some(r) => out.push((r, true)),
            None => out.push((raw, false)),
        }
    }
    out
}

/// Images named under `root`, with notes about references that cannot be judged.
pub fn find_images(root: &Path) -> Result<(Vec<ImageInfo>, Vec<String>)> {
    if !root.is_dir() {
        return Err(YeCryptError::InvalidPath(root.display().to_string()));
    }
    let mut by_ref: BTreeMap<String, ImageInfo> = BTreeMap::new();
    let mut notes = Vec::new();
    let known: BTreeMap<String, String> = BTreeMap::new();
    let walker = WalkDir::new(root)
        .max_depth(MAX_DEPTH)
        .follow_links(false)
        .into_iter()
        .filter_entry(|e| !(e.file_type().is_dir() && e.depth() > 0 && IGNORED_DIRS.iter().any(|d| d.eq_ignore_ascii_case(&e.file_name().to_string_lossy()))));
    for entry in walker.filter_map(|e| e.ok()) {
        if !entry.file_type().is_file() {
            continue;
        }
        let name = entry.file_name().to_string_lossy().to_string();
        let (compose, docker) = (is_compose_file(&name), is_dockerfile(&name));
        if !compose && !docker {
            continue;
        }
        if entry.metadata().map(|m| m.len() > MAX_FILE_BYTES).unwrap_or(true) {
            continue;
        }
        let Ok(bytes) = std::fs::read(entry.path()) else { continue };
        let text = String::from_utf8_lossy(&bytes);
        let rel = entry.path().strip_prefix(root).unwrap_or(entry.path()).to_string_lossy().replace('\\', "/");
        let found: Vec<(String, String, bool)> = if compose {
            compose_images(&text, &known).into_iter().map(|(r, s, ok)| (r, format!("{rel} ({s})"), ok)).collect()
        } else {
            dockerfile_images(&text).into_iter().map(|(r, ok)| (r, format!("{rel} (FROM)"), ok)).collect()
        };
        for (r, source, resolved) in found {
            if !resolved {
                notes.push(format!("{source}: `{r}` uses a variable with no default, so it was not checked."));
                continue;
            }
            let Some((repo, tag, digest)) = split_reference(&r) else { continue };
            if !safe_reference(&r) {
                notes.push(format!("{source}: `{r}` is not a reference that can be scanned."));
                continue;
            }
            let mut hygiene = Vec::new();
            match tag.as_deref() {
                None if digest.is_none() => hygiene.push("No tag: this is `latest`, which changes without notice.".to_string()),
                Some("latest") if digest.is_none() => hygiene.push("Tag `latest` changes without notice; pin a version.".to_string()),
                _ => {}
            }
            if digest.is_none() {
                hygiene.push("Not pinned by digest, so the same tag can resolve to different content later.".to_string());
            }
            let tag_shown = tag.clone().unwrap_or_else(|| if digest.is_some() { String::new() } else { "latest".to_string() });
            let reference = match (&tag, &digest) {
                (_, Some(d)) => format!("{repo}@{d}"),
                (Some(t), None) => format!("{repo}:{t}"),
                (None, None) => format!("{repo}:latest"),
            };
            let e = by_ref.entry(reference.clone()).or_insert_with(|| ImageInfo {
                reference,
                repository: repo,
                tag: tag_shown,
                digest,
                sources: Vec::new(),
                hygiene,
            });
            if !e.sources.contains(&source) {
                e.sources.push(source);
            }
        }
        if by_ref.len() >= MAX_IMAGES {
            notes.push(format!("Stopped after {MAX_IMAGES} images."));
            break;
        }
    }
    Ok((by_ref.into_values().collect(), notes))
}

// ───── running Trivy or Grype ─────

pub(super) fn find_in_path(name: &str) -> Option<PathBuf> {
    let exts: &[&str] = if cfg!(windows) { &[".exe", ".cmd", ".bat", ""] } else { &[""] };
    std::env::split_paths(&std::env::var_os("PATH")?).find_map(|dir| {
        exts.iter().map(|e| dir.join(format!("{name}{e}"))).find(|p| p.is_file())
    })
}

pub fn tools() -> Vec<ToolInfo> {
    // The built-in scanner needs Docker to export the image.
    let mut out = vec![ToolInfo { name: "builtin".into(), path: find_in_path("docker").map(|p| p.display().to_string()) }];
    out.extend(
        ["trivy", "grype"].iter().map(|n| ToolInfo { name: n.to_string(), path: find_in_path(n).map(|p| p.display().to_string()) }),
    );
    out
}

fn run(program: &Path, args: &[&str]) -> Result<Vec<u8>> {
    let mut cmd = Command::new(program);
    cmd.args(args).stdin(Stdio::null()).stdout(Stdio::piped()).stderr(Stdio::piped());
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        cmd.creation_flags(0x0800_0000);
    }
    let mut child = cmd.spawn().map_err(|e| YeCryptError::Network(format!("Could not start {}: {e}", program.display())))?;
    let mut out = child.stdout.take().ok_or_else(|| YeCryptError::Network("no output pipe".into()))?;
    let mut err = child.stderr.take().ok_or_else(|| YeCryptError::Network("no error pipe".into()))?;
    let reader = std::thread::spawn(move || {
        let mut buf = Vec::new();
        let _ = (&mut out).take(MAX_OUTPUT).read_to_end(&mut buf);
        buf
    });
    let err_reader = std::thread::spawn(move || {
        let mut buf = Vec::new();
        let _ = (&mut err).take(64 * 1024).read_to_end(&mut buf);
        buf
    });
    let start = Instant::now();
    let status = loop {
        if let Some(s) = child.try_wait().map_err(|e| YeCryptError::Network(format!("Lost track of {}: {e}", program.display())))? {
            break s;
        }
        if start.elapsed() > PER_IMAGE_TIMEOUT {
            let _ = child.kill();
            let _ = child.wait();
            return Err(YeCryptError::Network("The scanner took longer than 20 minutes and was stopped.".into()));
        }
        std::thread::sleep(Duration::from_millis(200));
    };
    let stdout = reader.join().unwrap_or_default();
    let stderr = err_reader.join().unwrap_or_default();
    if !status.success() {
        let msg = String::from_utf8_lossy(&stderr);
        let last = msg.lines().rev().find(|l| !l.trim().is_empty()).unwrap_or("the scanner failed");
        return Err(YeCryptError::Network(last.chars().take(300).collect()));
    }
    Ok(stdout)
}

fn level(s: &str) -> &'static str {
    match s.to_ascii_lowercase().as_str() {
        "critical" => "critical",
        "high" => "high",
        "medium" | "moderate" => "moderate",
        "low" | "negligible" => "low",
        _ => "unknown",
    }
}

fn clip(s: &str, n: usize) -> String {
    let line = s.lines().find(|l| !l.trim().is_empty()).unwrap_or("").trim();
    let mut o: String = line.chars().take(n).collect();
    if line.chars().count() > n {
        o.push('…');
    }
    o
}

fn http_links(v: Option<&Value>) -> Vec<super::Reference> {
    v.and_then(Value::as_array)
        .map(|a| {
            a.iter()
                .filter_map(Value::as_str)
                .filter(|u| (u.starts_with("https://") || u.starts_with("http://")) && u.len() <= 300)
                .take(6)
                .map(|u| super::Reference { kind: "WEB".into(), url: u.to_string() })
                .collect()
        })
        .unwrap_or_default()
}

#[allow(clippy::too_many_arguments)]
fn finding(image: &str, sources: &[String], id: &str, pkg: &str, ver: &str, sev: &str, score: Option<f32>, vector: &str, summary: String, fixed: Vec<String>, refs: Vec<super::Reference>, published: &str, cwes: Vec<String>) -> Finding {
    Finding {
        ecosystem: format!("Image {image}"),
        package: pkg.to_string(),
        version: ver.to_string(),
        dev: None,
        files: sources.to_vec(),
        id: id.to_string(),
        cves: if id.starts_with("CVE-") { vec![id.to_string()] } else { Vec::new() },
        aliases: Vec::new(),
        summary,
        severity: level(sev).to_string(),
        cvss: score,
        malware: false,
        fixed_in: fixed,
        published: published.to_string(),
        cwes,
        vector: vector.to_string(),
        references: refs,
        is_new: false,
    }
}

/// Trivy's `--format json` output.
pub fn parse_trivy(image: &str, sources: &[String], v: &Value) -> Vec<Finding> {
    let mut out = Vec::new();
    for res in v.get("Results").and_then(Value::as_array).into_iter().flatten() {
        for x in res.get("Vulnerabilities").and_then(Value::as_array).into_iter().flatten() {
            let s = |k: &str| x.get(k).and_then(Value::as_str).unwrap_or("");
            // Prefer the NVD score, else any source that has one.
            let cv = x.get("CVSS").and_then(Value::as_object);
            let pick = cv.and_then(|m| m.get("nvd").or_else(|| m.values().next()));
            let score = pick.and_then(|c| c.get("V3Score")).and_then(Value::as_f64).map(|f| f as f32);
            let vector = pick.and_then(|c| c.get("V3Vector")).and_then(Value::as_str).unwrap_or("");
            let fixed: Vec<String> = s("FixedVersion").split(',').map(|t| t.trim().to_string()).filter(|t| !t.is_empty()).collect();
            let title = if s("Title").is_empty() { clip(s("Description"), 240) } else { clip(s("Title"), 240) };
            let cwes: Vec<String> = x
                .get("CweIDs")
                .and_then(Value::as_array)
                .map(|a| a.iter().filter_map(Value::as_str).filter(|c| c.starts_with("CWE-") && c.len() <= 20).map(String::from).take(8).collect())
                .unwrap_or_default();
            out.push(finding(image, sources, s("VulnerabilityID"), s("PkgName"), s("InstalledVersion"), s("Severity"), score, vector, title, fixed, http_links(x.get("References")), s("PublishedDate"), cwes));
        }
    }
    out
}

/// Grype's `-o json` output.
pub fn parse_grype(image: &str, sources: &[String], v: &Value) -> Vec<Finding> {
    let mut out = Vec::new();
    for m in v.get("matches").and_then(Value::as_array).into_iter().flatten() {
        let vuln = m.get("vulnerability").cloned().unwrap_or(Value::Null);
        let art = m.get("artifact").cloned().unwrap_or(Value::Null);
        let s = |o: &Value, k: &str| o.get(k).and_then(Value::as_str).unwrap_or("").to_string();
        let cv = vuln.get("cvss").and_then(Value::as_array).and_then(|a| {
            a.iter().find(|c| s(c, "version").starts_with('3')).or_else(|| a.first())
        });
        let score = cv.and_then(|c| c.get("metrics")).and_then(|m| m.get("baseScore")).and_then(Value::as_f64).map(|f| f as f32);
        let vector = cv.map(|c| s(c, "vector")).unwrap_or_default();
        let fixed: Vec<String> = vuln
            .get("fix")
            .and_then(|f| f.get("versions"))
            .and_then(Value::as_array)
            .map(|a| a.iter().filter_map(Value::as_str).map(String::from).collect())
            .unwrap_or_default();
        let mut refs = http_links(vuln.get("urls"));
        if let Some(d) = vuln.get("dataSource").and_then(Value::as_str).filter(|u| u.starts_with("https://")) {
            refs.insert(0, super::Reference { kind: "ADVISORY".into(), url: d.to_string() });
            refs.truncate(6);
        }
        out.push(finding(image, sources, &s(&vuln, "id"), &s(&art, "name"), &s(&art, "version"), &s(&vuln, "severity"), score, &vector, clip(&s(&vuln, "description"), 240), fixed, refs, "", Vec::new()));
    }
    out
}

fn sort_findings(findings: &mut [Finding]) {
    findings.sort_by(|a, b| {
        super::severity_rank(&b.severity)
            .cmp(&super::severity_rank(&a.severity))
            .then(b.cvss.partial_cmp(&a.cvss).unwrap_or(std::cmp::Ordering::Equal))
            .then(a.ecosystem.cmp(&b.ecosystem))
            .then(a.package.cmp(&b.package))
    });
}

/// The built-in scanner: Docker exports each image and its OS packages are checked against OSV.
fn scan_builtin(images: &[ImageInfo], db_dir: &Path) -> ImageScan {
    let mut scan = ImageScan { engine: "builtin".into(), results: Vec::new(), findings: Vec::new() };
    for img in images {
        let outcome = super::imagescan::load_via_docker(&img.reference)
            .and_then(|files| super::imagescan::match_files(&img.reference, &img.sources, &files, db_dir));
        match outcome {
            Ok(r) => {
                scan.results.push(ImageResult {
                    reference: img.reference.clone(),
                    ok: true,
                    error: None,
                    findings: r.findings.len(),
                    detail: Some(format!("{} · {} packages", r.os, r.packages)),
                });
                scan.findings.extend(r.findings);
            }
            Err(e) => scan.results.push(ImageResult {
                reference: img.reference.clone(),
                ok: false,
                error: Some(e.to_string()),
                findings: 0,
                detail: None,
            }),
        }
    }
    sort_findings(&mut scan.findings);
    scan
}

/// Scans the named images with `engine` (`trivy` or `grype`).
pub fn scan_images(engine: &str, images: &[ImageInfo], db_dir: &Path) -> Result<ImageScan> {
    if engine == "builtin" {
        return Ok(scan_builtin(images, db_dir));
    }
    let path = match engine {
        "trivy" | "grype" => find_in_path(engine).ok_or_else(|| YeCryptError::InvalidPath(format!("{engine} is not installed or not on PATH.")))?,
        other => return Err(YeCryptError::InvalidPath(format!("Unknown scanner `{other}`: use trivy or grype."))),
    };
    let mut scan = ImageScan { engine: engine.to_string(), results: Vec::new(), findings: Vec::new() };
    for img in images {
        if !safe_reference(&img.reference) {
            scan.results.push(ImageResult { reference: img.reference.clone(), ok: false, error: Some("Not a valid image reference.".into()), findings: 0, detail: None });
            continue;
        }
        let args: Vec<&str> = if engine == "trivy" {
            vec!["image", "--quiet", "--format", "json", "--scanners", "vuln", &img.reference]
        } else {
            vec![&img.reference, "-o", "json", "-q"]
        };
        let outcome = run(&path, &args).and_then(|bytes| {
            serde_json::from_slice::<Value>(&bytes).map_err(|e| YeCryptError::Network(format!("The scanner's output was not JSON: {e}")))
        });
        match outcome {
            Ok(v) => {
                let f = if engine == "trivy" { parse_trivy(&img.reference, &img.sources, &v) } else { parse_grype(&img.reference, &img.sources, &v) };
                scan.results.push(ImageResult { reference: img.reference.clone(), ok: true, error: None, findings: f.len(), detail: None });
                scan.findings.extend(f);
            }
            Err(e) => scan.results.push(ImageResult { reference: img.reference.clone(), ok: false, error: Some(e.to_string()), findings: 0, detail: None }),
        }
    }
    sort_findings(&mut scan.findings);
    Ok(scan)
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn references_split_into_repository_tag_and_digest() {
        assert_eq!(split_reference("nginx"), Some(("nginx".into(), None, None)));
        assert_eq!(split_reference("nginx:1.25"), Some(("nginx".into(), Some("1.25".into()), None)));
        assert_eq!(split_reference("localhost:5000/team/app:2"), Some(("localhost:5000/team/app".into(), Some("2".into()), None)));
        assert_eq!(split_reference("localhost:5000/app"), Some(("localhost:5000/app".into(), None, None)));
        assert_eq!(
            split_reference("ghcr.io/o/a:1@sha256:abc"),
            Some(("ghcr.io/o/a".into(), Some("1".into()), Some("sha256:abc".into())))
        );
        assert_eq!(split_reference(""), None);
    }

    #[test]
    fn only_plain_references_reach_a_command_line() {
        for ok in ["nginx:1.25", "ghcr.io/o/a:1@sha256:abcdef", "localhost:5000/x/y"] {
            assert!(safe_reference(ok), "{ok}");
        }
        for bad in ["", "-o", "--config=x", "a b", "a;b", "a$(x)", "a|b", "../x", " nginx"] {
            assert!(!safe_reference(bad), "{bad}");
        }
    }

    #[test]
    fn compose_images_follow_their_service_and_resolve_defaults() {
        let yml = "services:\n  db:\n    image: postgres:12\n  web:\n    image: \"ghcr.io/o/app:${TAG:-1.4.0}\"\n    build: .\n  cache:\n    image: redis # latest\n  odd:\n    image: ${REGISTRY}/thing:1\nvolumes:\n  data:\n";
        let r = compose_images(yml, &BTreeMap::new());
        assert_eq!(r[0], ("postgres:12".into(), "db".into(), true));
        assert_eq!(r[1], ("ghcr.io/o/app:1.4.0".into(), "web".into(), true));
        assert_eq!(r[2], ("redis".into(), "cache".into(), true));
        assert!(!r[3].2, "a variable with no default cannot be resolved");
    }

    #[test]
    fn dockerfile_from_lines_skip_scratch_and_earlier_stages() {
        let df = "ARG NODE=20.11\nFROM --platform=linux/amd64 node:${NODE}-alpine AS build\nRUN x\nFROM build AS test\nFROM scratch\nFROM nginx:1.25\nCOPY --from=build /a /b\n";
        let r: Vec<String> = dockerfile_images(df).into_iter().map(|(r, _)| r).collect();
        assert_eq!(r, vec!["node:20.11-alpine", "nginx:1.25"]);
    }

    #[test]
    fn file_names_are_recognised() {
        for n in ["docker-compose.yml", "docker-compose.override.yaml", "compose.yaml", "compose.prod.yml"] {
            assert!(is_compose_file(n), "{n}");
        }
        for n in ["package.yml", "composer.json", "docker-compose.json", "mycompose.yml"] {
            assert!(!is_compose_file(n), "{n}");
        }
        for n in ["Dockerfile", "Dockerfile.dev", "api.Dockerfile", "Containerfile"] {
            assert!(is_dockerfile(n), "{n}");
        }
        assert!(!is_dockerfile("dockerfile-notes.txt"));
    }

    #[test]
    fn a_project_yields_each_image_once_with_hygiene_notes() {
        let dir = std::env::temp_dir().join(format!("yec_img_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(dir.join("api")).unwrap();
        std::fs::create_dir_all(dir.join("node_modules/x")).unwrap();
        std::fs::write(dir.join("docker-compose.yml"), "services:\n  a:\n    image: nginx\n  b:\n    image: postgres:16@sha256:aa\n").unwrap();
        std::fs::write(dir.join("api/Dockerfile"), "FROM nginx:latest\n").unwrap();
        std::fs::write(dir.join("node_modules/x/Dockerfile"), "FROM evil:1\n").unwrap();
        let (imgs, notes) = find_images(&dir).unwrap();
        let refs: Vec<&str> = imgs.iter().map(|i| i.reference.as_str()).collect();
        assert_eq!(refs, vec!["nginx:latest", "postgres@sha256:aa"], "{notes:?}");
        let nginx = &imgs[0];
        assert_eq!(nginx.sources.len(), 2, "named in compose and in a Dockerfile");
        assert!(nginx.hygiene.iter().any(|h| h.contains("latest")));
        assert!(imgs[1].hygiene.is_empty(), "a digest pin has nothing to warn about");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn trivy_output_becomes_findings() {
        let v = json!({"Results":[{"Target":"x","Vulnerabilities":[{
          "VulnerabilityID":"CVE-2024-1","PkgName":"openssl","InstalledVersion":"3.0.1","FixedVersion":"3.0.2, 3.1.0",
          "Severity":"HIGH","Title":"Overflow","PublishedDate":"2024-01-01T00:00:00Z","CweIDs":["CWE-787"],
          "References":["https://a.example/x","javascript:1"],
          "CVSS":{"nvd":{"V3Score":8.1,"V3Vector":"CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:H/I:H/A:H"}}}]}]});
        let f = parse_trivy("nginx:1", &["compose.yml (web)".into()], &v);
        assert_eq!(f.len(), 1);
        let f = &f[0];
        assert_eq!((f.package.as_str(), f.version.as_str(), f.severity.as_str()), ("openssl", "3.0.1", "high"));
        assert_eq!(f.cves, vec!["CVE-2024-1"]);
        assert_eq!(f.fixed_in, vec!["3.0.2", "3.1.0"]);
        assert_eq!(f.cvss, Some(8.1));
        assert_eq!(f.references.len(), 1);
        assert_eq!(f.ecosystem, "Image nginx:1");
        assert_eq!(f.cwes, vec!["CWE-787"]);
    }

    #[test]
    fn grype_output_becomes_findings() {
        let v = json!({"matches":[{"vulnerability":{"id":"CVE-2023-9","severity":"Medium","description":"d",
          "dataSource":"https://nvd.nist.gov/vuln/detail/CVE-2023-9","urls":["https://x.example"],
          "fix":{"versions":["1.2.3"],"state":"fixed"},
          "cvss":[{"version":"3.1","vector":"CVSS:3.1/AV:L","metrics":{"baseScore":5.5}}]},
          "artifact":{"name":"zlib","version":"1.2.0","type":"deb"}}]});
        let f = parse_grype("alpine:3", &[], &v);
        assert_eq!(f.len(), 1);
        assert_eq!((f[0].package.as_str(), f[0].severity.as_str(), f[0].cvss), ("zlib", "moderate", Some(5.5)));
        assert_eq!(f[0].fixed_in, vec!["1.2.3"]);
        assert_eq!(f[0].references[0].kind, "ADVISORY");
        assert!(parse_grype("x", &[], &json!({})).is_empty() && parse_trivy("x", &[], &json!(null)).is_empty());
    }
}
