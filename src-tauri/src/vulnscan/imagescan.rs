//! A small built-in image scanner.
//!
//! It asks Docker to export an image (`docker save`), reads the layers as they stream past and
//! keeps only the few files that say what the image holds: `/etc/os-release` and the package
//! database of Debian, Ubuntu or Alpine. Those packages are then compared with the OSV advisories
//! of that distribution release, using the distribution's own version ordering.
//!
//! What it does not do, unlike a full scanner: read language packages inside the image, handle
//! RPM-based distributions, or use distribution trackers other than OSV's copy. A clean result is
//! "no OSV advisory for the OS packages
//! of this release", nothing more. Debian and Alpine records include CVEs that have no fix yet.

use std::collections::BTreeMap;
use std::io::{Cursor, Read};
use std::path::Path;
use std::process::{Command, Stdio};

use super::containers::{find_in_path, safe_reference};
use super::{osv, Finding, Reference};
use crate::error::{Result, YeCryptError};

const MAX_FILE: u64 = 64 * 1024 * 1024;
const MAX_TOTAL: usize = 768 * 1024 * 1024;
const MAX_MANIFEST: u64 = 4 * 1024 * 1024;

#[derive(Debug, Default)]
pub struct ImageFiles {
    pub os_release: Option<String>,
    /// `var/lib/dpkg/status` and the `status.d` files of distroless images.
    pub dpkg: Vec<String>,
    pub apk: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OsPackage {
    /// The source package, which is what advisories are written against.
    pub name: String,
    pub version: String,
    pub binary: String,
}

#[derive(Debug, Default)]
pub struct OsInfo {
    pub id: String,
    pub version_id: String,
    pub pretty: String,
}

// ───── reading the archive ─────

#[derive(Default)]
struct LayerFiles {
    files: BTreeMap<String, Vec<u8>>,
    removed: Vec<String>,
    opaque: Vec<String>,
}

fn norm(path: &str) -> String {
    path.trim_start_matches("./").trim_start_matches('/').trim_end_matches('/').to_string()
}

fn wanted(path: &str) -> bool {
    matches!(path, "etc/os-release" | "usr/lib/os-release" | "var/lib/dpkg/status" | "lib/apk/db/installed")
        || (path.starts_with("var/lib/dpkg/status.d/") && !path.ends_with(".md5sums") && !path.ends_with('/'))
}

fn read_layer<R: Read>(r: R) -> std::io::Result<LayerFiles> {
    let mut out = LayerFiles::default();
    let mut ar = tar::Archive::new(r);
    for entry in ar.entries()? {
        let mut entry = entry?;
        let path = norm(&entry.path()?.to_string_lossy());
        let (dir, name) = match path.rsplit_once('/') {
            Some((d, n)) => (d.to_string(), n.to_string()),
            None => (String::new(), path.clone()),
        };
        if let Some(gone) = name.strip_prefix(".wh.") {
            if gone == ".wh..opq" {
                out.opaque.push(dir);
            } else {
                out.removed.push(if dir.is_empty() { gone.to_string() } else { format!("{dir}/{gone}") });
            }
            continue;
        }
        if wanted(&path) && entry.header().entry_type().is_file() && entry.size() <= MAX_FILE {
            let mut buf = Vec::with_capacity(entry.size() as usize);
            entry.read_to_end(&mut buf)?;
            out.files.insert(path, buf);
        }
    }
    Ok(out)
}

fn read_full(r: &mut impl Read, buf: &mut [u8]) -> std::io::Result<usize> {
    let mut n = 0;
    while n < buf.len() {
        let k = r.read(&mut buf[n..])?;
        if k == 0 {
            break;
        }
        n += k;
    }
    Ok(n)
}

/// Reads a `docker save` archive (the classic layout and the OCI layout Docker 25+ writes).
pub fn read_image<R: Read>(archive: R) -> Result<ImageFiles> {
    let bad = |m: String| YeCryptError::InvalidFormat(m);
    let mut outer = tar::Archive::new(archive);
    let mut layers: BTreeMap<String, std::result::Result<LayerFiles, String>> = BTreeMap::new();
    let mut manifest: Option<Vec<u8>> = None;
    let mut kept = 0usize;
    for entry in outer.entries().map_err(|e| bad(format!("Not a readable image archive: {e}")))? {
        let mut entry = entry.map_err(|e| bad(format!("Image archive is damaged: {e}")))?;
        if !entry.header().entry_type().is_file() {
            continue;
        }
        let name = norm(&entry.path().map_err(|e| bad(e.to_string()))?.to_string_lossy());
        let mut head = [0u8; 512];
        let n = read_full(&mut entry, &mut head).map_err(|e| bad(format!("Image archive is damaged: {e}")))?;
        let head = head[..n].to_vec();
        let is_tar = n >= 262 && &head[257..262] == b"ustar";
        let chained = Cursor::new(head.clone()).chain(entry);
        let layer = if head.starts_with(&[0x1f, 0x8b]) {
            Some(read_layer(flate2::read::GzDecoder::new(chained)))
        } else if head.starts_with(&[0x28, 0xb5, 0x2f, 0xfd]) {
            Some(zstd::stream::read::Decoder::new(chained).and_then(read_layer))
        } else if is_tar {
            Some(read_layer(chained))
        } else {
            if name == "manifest.json" {
                let mut buf = Vec::new();
                chained.take(MAX_MANIFEST).read_to_end(&mut buf).map_err(|e| bad(e.to_string()))?;
                manifest = Some(buf);
            }
            None
        };
        if let Some(l) = layer {
            let l = l.map_err(|e| e.to_string());
            if let Ok(f) = &l {
                kept += f.files.values().map(Vec::len).sum::<usize>();
            }
            if kept > MAX_TOTAL {
                return Err(bad("The image keeps more package data than this scanner will hold.".into()));
            }
            layers.insert(name, l);
        }
    }
    let manifest = manifest.ok_or_else(|| bad("The archive has no manifest.json: not a docker save export.".into()))?;
    let v: serde_json::Value = serde_json::from_slice(&manifest).map_err(|e| bad(format!("manifest.json: {e}")))?;
    let order: Vec<String> = v
        .get(0)
        .and_then(|m| m.get("Layers"))
        .and_then(|l| l.as_array())
        .ok_or_else(|| bad("manifest.json lists no layers.".into()))?
        .iter()
        .filter_map(|s| s.as_str().map(norm))
        .collect();

    let mut state: BTreeMap<String, Vec<u8>> = BTreeMap::new();
    for name in order {
        let layer = layers
            .remove(&name)
            .ok_or_else(|| bad(format!("Layer {name} is listed in the manifest but missing from the archive.")))?
            .map_err(|e| bad(format!("Layer {name} could not be read: {e}")))?;
        let under = |key: &str, dir: &str| dir.is_empty() || key == dir || key.starts_with(&format!("{dir}/"));
        for gone in &layer.removed {
            state.retain(|k, _| !under(k, gone));
        }
        for dir in &layer.opaque {
            state.retain(|k, _| !(k != dir && under(k, dir)));
        }
        state.extend(layer.files);
    }

    let text = |k: &str| state.get(k).map(|b| String::from_utf8_lossy(b).into_owned());
    Ok(ImageFiles {
        os_release: text("etc/os-release").or_else(|| text("usr/lib/os-release")),
        dpkg: state
            .iter()
            .filter(|(k, _)| *k == "var/lib/dpkg/status" || k.starts_with("var/lib/dpkg/status.d/"))
            .map(|(_, v)| String::from_utf8_lossy(v).into_owned())
            .collect(),
        apk: text("lib/apk/db/installed"),
    })
}

// ───── package databases ─────

fn stanzas(text: &str) -> Vec<BTreeMap<String, String>> {
    let mut out = Vec::new();
    let mut cur: BTreeMap<String, String> = BTreeMap::new();
    for line in text.lines() {
        if line.trim().is_empty() {
            if !cur.is_empty() {
                out.push(std::mem::take(&mut cur));
            }
        } else if !line.starts_with([' ', '\t']) {
            if let Some((k, v)) = line.split_once(':') {
                cur.insert(k.trim().to_string(), v.trim().to_string());
            }
        }
    }
    if !cur.is_empty() {
        out.push(cur);
    }
    out
}

/// Installed packages from a dpkg `status` file, named by their source package.
pub fn parse_dpkg(text: &str) -> Vec<OsPackage> {
    stanzas(text)
        .into_iter()
        .filter_map(|s| {
            if let Some(st) = s.get("Status") {
                if st.split_whitespace().last() != Some("installed") {
                    return None;
                }
            }
            let binary = s.get("Package")?.clone();
            let version = s.get("Version")?.clone();
            let (name, version) = match s.get("Source") {
                Some(src) => match src.split_once(" (") {
                    Some((n, v)) => (n.trim().to_string(), v.trim_end_matches(')').trim().to_string()),
                    None => (src.trim().to_string(), version),
                },
                None => (binary.clone(), version),
            };
            Some(OsPackage { name, version, binary })
        })
        .collect()
}

/// Installed packages from Alpine's `lib/apk/db/installed`, named by their origin.
pub fn parse_apk(text: &str) -> Vec<OsPackage> {
    // Same blank-line separated stanzas, but with one-letter keys.
    stanzas(text)
        .into_iter()
        .filter_map(|s| {
            let binary = s.get("P")?.clone();
            let version = s.get("V")?.clone();
            let name = s.get("o").cloned().unwrap_or_else(|| binary.clone());
            Some(OsPackage { name, version, binary })
        })
        .collect()
}

pub fn parse_os_release(text: &str) -> OsInfo {
    let mut info = OsInfo::default();
    for line in text.lines() {
        let Some((k, v)) = line.split_once('=') else { continue };
        let v = v.trim().trim_matches(|c| c == '"' || c == '\'').to_string();
        match k.trim() {
            "ID" => info.id = v.to_ascii_lowercase(),
            "VERSION_ID" => info.version_id = v,
            "PRETTY_NAME" => info.pretty = v,
            _ => {}
        }
    }
    info
}

/// The OSV dump and release an image's operating system maps to, if it is supported.
pub fn distro_of(info: &OsInfo) -> Option<(&'static str, String)> {
    let v = info.version_id.as_str();
    match info.id.as_str() {
        "debian" => v.split('.').next().filter(|r| !r.is_empty()).map(|r| ("Debian", r.to_string())),
        "ubuntu" => (!v.is_empty()).then(|| ("Ubuntu", v.to_string())),
        "alpine" => {
            let mut parts = v.split('.');
            match (parts.next(), parts.next()) {
                (Some(a), Some(b)) if !a.is_empty() => Some(("Alpine", format!("v{a}.{b}"))),
                _ => None,
            }
        }
        _ => None,
    }
}

// ───── matching ─────

#[derive(Debug)]
pub struct ImageReport {
    pub os: String,
    pub packages: usize,
    pub findings: Vec<Finding>,
}

/// Compares the packages of an image's files with the OSV database of its distribution.
pub fn match_files(image: &str, sources: &[String], files: &ImageFiles, db_dir: &Path) -> Result<ImageReport> {
    let text = files
        .os_release
        .as_deref()
        .ok_or_else(|| YeCryptError::InvalidFormat("The image has no os-release file, so its operating system is unknown.".into()))?;
    let info = parse_os_release(text);
    let (dump, release) = distro_of(&info).ok_or_else(|| {
        YeCryptError::InvalidFormat(format!(
            "{} is not supported by the built-in scanner (it reads Debian, Ubuntu and Alpine). Use Trivy or Grype for it.",
            if info.pretty.is_empty() { &info.id } else { &info.pretty }
        ))
    })?;
    let mut pkgs: Vec<OsPackage> = if dump == "Alpine" {
        files.apk.as_deref().map(parse_apk).unwrap_or_default()
    } else {
        files.dpkg.iter().flat_map(|t| parse_dpkg(t)).collect()
    };
    pkgs.sort_by(|a, b| (&a.name, &a.version, &a.binary).cmp(&(&b.name, &b.version, &b.binary)));
    let total = pkgs.len();
    if total == 0 {
        return Err(YeCryptError::InvalidFormat(format!(
            "No installed packages were found in this {} image (a minimal or scratch-based image has none to check).",
            info.pretty
        )));
    }
    let index = osv::load(db_dir, dump)?.ok_or_else(|| {
        YeCryptError::InvalidPath(format!("There is no OSV database for {dump} yet. Download it in the Databases tab."))
    })?;

    let mut findings = Vec::new();
    let mut seen: Vec<(String, String, String)> = Vec::new();
    for p in &pkgs {
        let Some(advs) = index.packages.get(&osv::distro_key(&release, &p.name)) else { continue };
        for adv in advs {
            if !osv::is_affected(dump, adv, &p.version) {
                continue;
            }
            let key = (p.name.clone(), p.version.clone(), adv.id.clone());
            if seen.contains(&key) {
                continue;
            }
            seen.push(key);
            let mut cves: Vec<String> = adv.aliases.iter().filter(|a| a.starts_with("CVE-")).cloned().collect();
            if adv.id.starts_with("CVE-") && !cves.contains(&adv.id) {
                cves.push(adv.id.clone());
            }
            cves.sort();
            findings.push(Finding {
                ecosystem: format!("Image {image}"),
                package: if p.binary == p.name { p.name.clone() } else { format!("{} ({})", p.name, p.binary) },
                version: p.version.clone(),
                dev: None,
                files: sources.to_vec(),
                id: adv.id.clone(),
                cves,
                aliases: adv.aliases.iter().filter(|a| !a.starts_with("CVE-")).cloned().collect(),
                summary: adv.summary.clone(),
                severity: adv.severity.clone(),
                cvss: adv.cvss,
                malware: false,
                fixed_in: osv::fixed_after(dump, adv, &p.version),
                published: adv.published.clone(),
                cwes: adv.cwes.clone(),
                vector: adv.vector.clone(),
                references: adv.refs.iter().map(|(k, u)| Reference { kind: k.clone(), url: u.clone() }).collect(),
                is_new: false,
            });
        }
    }
    Ok(ImageReport {
        os: if info.pretty.is_empty() { format!("{} {}", info.id, info.version_id) } else { info.pretty },
        packages: total,
        findings,
    })
}

// ───── Docker ─────

fn docker(args: &[&str]) -> Result<std::process::Output> {
    let path = find_in_path("docker").ok_or_else(|| YeCryptError::InvalidPath("Docker is not installed or not on PATH.".into()))?;
    let mut cmd = Command::new(path);
    cmd.args(args).stdin(Stdio::null());
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        cmd.creation_flags(0x0800_0000);
    }
    cmd.output().map_err(|e| YeCryptError::Network(format!("Could not run docker: {e}")))
}

/// Makes sure Docker has the image (pulling it when it does not) and exports it.
pub fn load_via_docker(reference: &str) -> Result<ImageFiles> {
    if !safe_reference(reference) {
        return Err(YeCryptError::InvalidPath("Not a valid image reference.".into()));
    }
    if !docker(&["image", "inspect", "--format", "{{.Id}}", reference])?.status.success() {
        let pull = docker(&["pull", "--quiet", reference])?;
        if !pull.status.success() {
            let err = String::from_utf8_lossy(&pull.stderr);
            let last = err.lines().rev().find(|l| !l.trim().is_empty()).unwrap_or("docker pull failed");
            return Err(YeCryptError::Network(last.chars().take(300).collect()));
        }
    }
    let path = find_in_path("docker").ok_or_else(|| YeCryptError::InvalidPath("Docker is not installed or not on PATH.".into()))?;
    let mut cmd = Command::new(path);
    cmd.args(["save", reference]).stdin(Stdio::null()).stdout(Stdio::piped()).stderr(Stdio::piped());
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        cmd.creation_flags(0x0800_0000);
    }
    let mut child = cmd.spawn().map_err(|e| YeCryptError::Network(format!("Could not run docker: {e}")))?;
    let mut stderr = child.stderr.take();
    let err_reader = std::thread::spawn(move || {
        let mut buf = Vec::new();
        if let Some(s) = stderr.as_mut() {
            let _ = s.take(64 * 1024).read_to_end(&mut buf);
        }
        buf
    });
    let stdout = child.stdout.take().ok_or_else(|| YeCryptError::Network("docker gave no output".into()))?;
    let result = read_image(stdout);
    if result.is_err() {
        let _ = child.kill();
    }
    let status = child.wait().map_err(|e| YeCryptError::Network(format!("Lost track of docker: {e}")))?;
    let stderr = err_reader.join().unwrap_or_default();
    match result {
        Ok(files) if status.success() => Ok(files),
        Ok(_) | Err(_) if !status.success() => {
            let msg = String::from_utf8_lossy(&stderr);
            let last = msg.lines().rev().find(|l| !l.trim().is_empty()).unwrap_or("docker save failed");
            Err(YeCryptError::Network(last.chars().take(300).collect()))
        }
        Ok(files) => Ok(files),
        Err(e) => Err(e),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Write;

    const DPKG: &str = "Package: libssl3\nStatus: install ok installed\nVersion: 3.0.9-1\nSource: openssl\nArchitecture: amd64\nDescription: SSL\n library\n\nPackage: openssl\nStatus: install ok installed\nVersion: 3.0.9-1\nDescription: x\n\nPackage: zlib1g\nStatus: install ok installed\nSource: zlib (1:1.2.13.dfsg-1)\nVersion: 1:1.2.13.dfsg-1+b1\n\nPackage: gone\nStatus: deinstall ok config-files\nVersion: 1.0\n";
    const APK: &str = "C:Q1abc\nP:libcrypto3\nV:3.1.4-r5\no:openssl\nA:x86_64\n\nP:busybox\nV:1.36.1-r15\n\n";

    fn tar_of(files: &[(&str, &[u8])]) -> Vec<u8> {
        let mut b = tar::Builder::new(Vec::new());
        for (p, data) in files {
            let mut h = tar::Header::new_gnu();
            h.set_size(data.len() as u64);
            h.set_mode(0o644);
            h.set_cksum();
            b.append_data(&mut h, p, *data).unwrap();
        }
        b.into_inner().unwrap()
    }

    fn gz(data: &[u8]) -> Vec<u8> {
        let mut e = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::fast());
        e.write_all(data).unwrap();
        e.finish().unwrap()
    }

    fn image(layers: &[(&str, Vec<u8>)]) -> Vec<u8> {
        let list: Vec<String> = layers.iter().map(|(n, _)| format!("\"{n}\"")).collect();
        let manifest = format!(r#"[{{"Config":"cfg.json","Layers":[{}]}}]"#, list.join(","));
        let mut files: Vec<(&str, &[u8])> = layers.iter().map(|(n, d)| (*n, d.as_slice())).collect();
        files.push(("cfg.json", b"{}"));
        files.push(("manifest.json", manifest.as_bytes()));
        tar_of(&files)
    }

    #[test]
    fn dpkg_packages_are_named_by_source_and_skip_removed_ones() {
        let p = parse_dpkg(DPKG);
        assert_eq!(p.len(), 3, "{p:?}");
        assert_eq!(p[0], OsPackage { name: "openssl".into(), version: "3.0.9-1".into(), binary: "libssl3".into() });
        assert_eq!(p[1].name, "openssl");
        assert_eq!((p[2].name.as_str(), p[2].version.as_str()), ("zlib", "1:1.2.13.dfsg-1"), "the Source field's version wins");
    }

    #[test]
    fn apk_packages_use_the_origin() {
        let p = parse_apk(APK);
        assert_eq!(p[0], OsPackage { name: "openssl".into(), version: "3.1.4-r5".into(), binary: "libcrypto3".into() });
        assert_eq!(p[1].name, "busybox");
    }

    #[test]
    fn os_release_maps_to_an_osv_release() {
        let d = |s: &str| distro_of(&parse_os_release(s));
        assert_eq!(d("ID=debian\nVERSION_ID=\"12\"\n"), Some(("Debian", "12".into())));
        assert_eq!(d("ID=ubuntu\nVERSION_ID=\"22.04\"\n"), Some(("Ubuntu", "22.04".into())));
        assert_eq!(d("ID=alpine\nVERSION_ID=3.19.1\n"), Some(("Alpine", "v3.19".into())));
        assert_eq!(d("ID=fedora\nVERSION_ID=39\n"), None);
        assert_eq!(d("ID=debian\n"), None, "a rolling release has no version to match");
    }

    #[test]
    fn layers_are_stacked_with_whiteouts_and_newer_layers_win() {
        let l1 = tar_of(&[
            ("etc/os-release", b"ID=debian\nVERSION_ID=\"12\"\n"),
            ("var/lib/dpkg/status", DPKG.as_bytes()),
            ("usr/bin/other", b"x"),
        ]);
        let newer = DPKG.replace("3.0.9-1", "3.0.11-1");
        let l2 = gz(&tar_of(&[("./var/lib/dpkg/status", newer.as_bytes())]));
        let files = read_image(Cursor::new(image(&[("l1/layer.tar", l1.clone()), ("blobs/sha256/l2", l2)]))).unwrap();
        assert!(files.dpkg[0].contains("3.0.11-1") && !files.dpkg[0].contains("3.0.9-1"));
        assert!(files.os_release.unwrap().contains("debian"));

        // A whiteout in a later layer deletes the file.
        let l3 = tar_of(&[("var/lib/dpkg/.wh.status", b"")]);
        let gone = read_image(Cursor::new(image(&[("a/layer.tar", l1), ("b/layer.tar", l3)]))).unwrap();
        assert!(gone.dpkg.is_empty());
    }

    #[test]
    fn distroless_status_d_files_are_collected() {
        let l = tar_of(&[
            ("usr/lib/os-release", b"ID=debian\nVERSION_ID=12\n"),
            ("var/lib/dpkg/status.d/base-files", b"Package: base-files\nStatus: install ok installed\nVersion: 12.4\n"),
            ("var/lib/dpkg/status.d/base-files.md5sums", b"abc  usr/x\n"),
        ]);
        let f = read_image(Cursor::new(image(&[("l/layer.tar", l)]))).unwrap();
        assert_eq!(f.dpkg.len(), 1);
        assert!(f.os_release.is_some());
    }

    #[test]
    fn garbage_is_an_error_not_a_panic() {
        assert!(read_image(Cursor::new(b"not a tar at all".to_vec())).is_err());
        assert!(read_image(Cursor::new(tar_of(&[("x", b"y")]))).is_err(), "no manifest");
        let missing = tar_of(&[("manifest.json", br#"[{"Layers":["nope/layer.tar"]}]"#)]);
        assert!(read_image(Cursor::new(missing)).is_err());
    }

    fn temp(name: &str) -> std::path::PathBuf {
        let d = std::env::temp_dir().join(format!("yec_img_{name}_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(&d).unwrap();
        d
    }

    fn index(eco: &str, key: &str, adv: osv::Adv) -> osv::Index {
        let mut i = osv::Index { ecosystem: eco.into(), fetched_at: "2026-01-01T00:00:00Z".into(), advisories: 1, ..Default::default() };
        i.packages.insert(key.to_string(), vec![adv]);
        i
    }

    #[test]
    fn debian_packages_are_matched_by_release_and_dpkg_order() {
        let db = temp("deb");
        let adv = osv::Adv {
            id: "DSA-1".into(),
            aliases: vec!["CVE-2023-1".into()],
            summary: "openssl".into(),
            severity: "high".into(),
            ranges: vec![vec![(0, "0".into()), (1, "3.0.11-1~deb12u2".into())]],
            ..Default::default()
        };
        osv::save_index(&db, &index("Debian", "12|openssl", adv.clone())).unwrap();
        let mut files = ImageFiles { os_release: Some("ID=debian\nVERSION_ID=\"12\"\nPRETTY_NAME=\"Debian GNU/Linux 12\"\n".into()), ..Default::default() };
        files.dpkg.push(DPKG.into());
        let r = match_files("app:1", &["Dockerfile (FROM)".into()], &files, &db).unwrap();
        assert_eq!(r.os, "Debian GNU/Linux 12");
        assert_eq!(r.packages, 3);
        assert_eq!(r.findings.len(), 1, "libssl3 and openssl share a source package and version: one finding");
        assert_eq!(r.findings[0].cves, vec!["CVE-2023-1"]);
        assert_eq!(r.findings[0].fixed_in, vec!["3.0.11-1~deb12u2"]);
        assert_eq!(r.findings[0].ecosystem, "Image app:1");

        // The same package at the fixed version is clean, and another release's advisory is not used.
        files.dpkg[0] = DPKG.replace("3.0.9-1", "3.0.11-1~deb12u2");
        assert!(match_files("app:1", &[], &files, &db).unwrap().findings.is_empty());
        osv::save_index(&db, &index("Debian", "11|openssl", adv)).unwrap();
        files.dpkg[0] = DPKG.into();
        assert!(match_files("app:1", &[], &files, &db).unwrap().findings.is_empty(), "a Debian 12 image does not use release 11 advisories");
        let _ = std::fs::remove_dir_all(&db);
    }

    #[test]
    fn alpine_packages_are_matched_by_origin_and_apk_order() {
        let db = temp("apk");
        let adv = osv::Adv {
            id: "CVE-2024-9".into(),
            summary: "x".into(),
            severity: "moderate".into(),
            ranges: vec![vec![(0, "0".into()), (1, "3.1.4-r6".into())]],
            ..Default::default()
        };
        osv::save_index(&db, &index("Alpine", "v3.19|openssl", adv)).unwrap();
        let files = ImageFiles { os_release: Some("ID=alpine\nVERSION_ID=3.19.1\n".into()), apk: Some(APK.into()), ..Default::default() };
        let r = match_files("a:3", &[], &files, &db).unwrap();
        assert_eq!(r.findings.len(), 1);
        assert_eq!(r.findings[0].package, "openssl (libcrypto3)");
        assert_eq!(r.findings[0].cves, vec!["CVE-2024-9"]);
        let _ = std::fs::remove_dir_all(&db);
    }

    #[test]
    fn missing_database_unsupported_os_and_empty_images_are_explained() {
        let db = temp("none");
        let mut files = ImageFiles { os_release: Some("ID=debian\nVERSION_ID=12\n".into()), ..Default::default() };
        files.dpkg.push(DPKG.into());
        let e = match_files("x", &[], &files, &db).unwrap_err().to_string();
        assert!(e.contains("Debian") && e.contains("Databases"), "{e}");
        let fedora = ImageFiles { os_release: Some("ID=fedora\nVERSION_ID=39\nPRETTY_NAME=\"Fedora 39\"\n".into()), ..Default::default() };
        assert!(match_files("x", &[], &fedora, &db).unwrap_err().to_string().contains("Fedora 39"));
        let empty = ImageFiles { os_release: Some("ID=debian\nVERSION_ID=12\n".into()), ..Default::default() };
        assert!(match_files("x", &[], &empty, &db).unwrap_err().to_string().contains("No installed packages"));
        assert!(match_files("x", &[], &ImageFiles::default(), &db).is_err());
        let _ = std::fs::remove_dir_all(&db);
    }

    /// `YEC_TEST_IMAGE=alpine:3.19 cargo test --lib -- --ignored real_docker_image --nocapture`
    /// Uses an image Docker already has (it pulls one that is missing).
    #[test]
    #[ignore]
    fn real_docker_image() {
        let image = std::env::var("YEC_TEST_IMAGE").expect("set YEC_TEST_IMAGE");
        let files = load_via_docker(&image).unwrap();
        let info = parse_os_release(files.os_release.as_deref().unwrap_or(""));
        let pkgs: Vec<OsPackage> = if info.id == "alpine" {
            files.apk.as_deref().map(parse_apk).unwrap_or_default()
        } else {
            files.dpkg.iter().flat_map(|t| parse_dpkg(t)).collect()
        };
        println!("{} {} -> {} packages, distro {:?}", info.id, info.version_id, pkgs.len(), distro_of(&info));
        for p in pkgs.iter().take(5) {
            println!("  {} {} ({})", p.name, p.version, p.binary);
        }
        assert!(!pkgs.is_empty());
    }

    #[test]
    fn distro_advisories_take_their_cve_from_upstream() {
        let rec = br#"{"id":"DEBIAN-CVE-2024-5","upstream":["CVE-2024-5"],"summary":"s","affected":[
          {"package":{"ecosystem":"Debian:12","name":"zlib"},"ranges":[{"type":"ECOSYSTEM","events":[{"introduced":"0"}]}]}]}"#;
        let e = osv::advs_from_record(rec, "Debian");
        assert_eq!(e[0].1.aliases, vec!["CVE-2024-5"]);
    }

    #[test]
    fn the_osv_index_keeps_one_key_per_release() {
        let rec = br#"{"id":"DSA-9","aliases":["CVE-1"],"summary":"s","affected":[
          {"package":{"ecosystem":"Debian:12","name":"openssl"},"ranges":[{"type":"ECOSYSTEM","events":[{"introduced":"0"},{"fixed":"3.0.11-1"}]}]},
          {"package":{"ecosystem":"Debian:11","name":"openssl"},"ranges":[{"type":"ECOSYSTEM","events":[{"introduced":"0"},{"fixed":"1.1.1w-0"}]}]},
          {"package":{"ecosystem":"Ubuntu:Pro:22.04:LTS","name":"openssl"},"versions":["1"]}]}"#;
        let e = osv::advs_from_record(rec, "Debian");
        let keys: Vec<&str> = e.iter().map(|(k, _)| k.as_str()).collect();
        assert_eq!(keys, vec!["12|openssl", "11|openssl"]);
        assert!(osv::advs_from_record(rec, "Ubuntu").is_empty(), "Ubuntu Pro entries are not plain releases");
    }
}
