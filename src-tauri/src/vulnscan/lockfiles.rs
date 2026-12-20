//! Reads the dependency lists that package managers write into a project.
//!
//! Every parser returns the exact versions that are pinned, because an advisory can only be
//! matched against a version. Manifests that only hold ranges (`^1.2`, `>=2`) cannot be judged and
//! are counted as "skipped" rather than guessed at. Nothing here touches the network.

use std::collections::HashMap;
use std::path::Path;
use std::sync::LazyLock;

use regex::Regex;
use serde_json::Value;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Dependency {
    /// The OSV ecosystem name (`npm`, `crates.io`, `PyPI`...).
    pub ecosystem: &'static str,
    pub name: String,
    pub version: String,
    /// `Some(true)` when the file marks it as a development-only dependency, `Some(false)` when it
    /// says it is not, `None` when the format does not say.
    pub dev: Option<bool>,
}

#[derive(Debug, Default)]
pub struct Parsed {
    pub deps: Vec<Dependency>,
    /// Entries that name a package but not an exact version (ranges, git or path sources).
    pub skipped: usize,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Kind {
    CargoLock,
    NpmLock,
    YarnLock,
    PnpmLock,
    BunLock,
    PipfileLock,
    PythonTomlLock,
    Requirements,
    ComposerLock,
    GemfileLock,
    GoMod,
    PomXml,
    GradleLockfile,
    GradleBuild,
    GradleCatalog,
    Sbt,
    Leiningen,
    DepsEdn,
    NugetLock,
    Csproj,
    PackagesConfig,
    PaketLock,
    PubspecLock,
    MixLock,
    RebarLock,
    CabalFreeze,
    StackLock,
    RenvLock,
    SwiftResolved,
    ConanLock,
    ConanTxt,
    JuliaManifest,
    Sbom,
    GithubWorkflow,
    Dockerfile,
}

impl Kind {
    /// What the person recognizes: the package manager and the language it serves.
    pub fn label(self) -> &'static str {
        match self {
            Kind::CargoLock => "Cargo (Rust)",
            Kind::NpmLock => "npm (JavaScript / TypeScript)",
            Kind::YarnLock => "Yarn (JavaScript / TypeScript)",
            Kind::PnpmLock => "pnpm (JavaScript / TypeScript)",
            Kind::BunLock => "Bun (JavaScript / TypeScript)",
            Kind::PipfileLock => "Pipenv (Python)",
            Kind::PythonTomlLock => "Poetry / uv / PDM (Python)",
            Kind::Requirements => "pip (Python)",
            Kind::ComposerLock => "Composer (PHP)",
            Kind::GemfileLock => "Bundler (Ruby)",
            Kind::GoMod => "Go modules (Go)",
            Kind::PomXml => "Maven (Java / Kotlin / Scala / Groovy)",
            Kind::GradleLockfile => "Gradle lockfile (Java / Kotlin / Groovy)",
            Kind::GradleBuild => "Gradle build script (Java / Kotlin / Groovy)",
            Kind::GradleCatalog => "Gradle version catalog (Java / Kotlin)",
            Kind::Sbt => "sbt (Scala)",
            Kind::Leiningen => "Leiningen (Clojure)",
            Kind::DepsEdn => "deps.edn (Clojure)",
            Kind::NugetLock => "NuGet lockfile (C# / F# / Visual Basic)",
            Kind::Csproj => "NuGet project file (C# / F# / Visual Basic)",
            Kind::PackagesConfig => "NuGet packages.config (C# / F# / Visual Basic)",
            Kind::PaketLock => "Paket (F# / C#)",
            Kind::PubspecLock => "pub (Dart / Flutter)",
            Kind::MixLock => "Mix (Elixir)",
            Kind::RebarLock => "rebar3 (Erlang)",
            Kind::CabalFreeze => "Cabal (Haskell)",
            Kind::StackLock => "Stack (Haskell)",
            Kind::RenvLock => "renv (R)",
            Kind::SwiftResolved => "Swift Package Manager (Swift)",
            Kind::ConanLock => "Conan lockfile (C / C++)",
            Kind::ConanTxt => "Conan (C / C++)",
            Kind::JuliaManifest => "Pkg (Julia)",
            Kind::Sbom => "SBOM (CycloneDX / SPDX)",
            Kind::GithubWorkflow => "GitHub Actions workflow",
            Kind::Dockerfile => "Dockerfile (RUN installs, Go base image)",
        }
    }
}

/// Which parser a file name belongs to, if any.
pub fn kind_of(path: &Path) -> Option<Kind> {
    let name = path.file_name()?.to_str()?;
    let lower = name.to_ascii_lowercase();
    let exact = match name {
        "Cargo.lock" => Some(Kind::CargoLock),
        "package-lock.json" | "npm-shrinkwrap.json" => Some(Kind::NpmLock),
        "yarn.lock" => Some(Kind::YarnLock),
        "pnpm-lock.yaml" => Some(Kind::PnpmLock),
        "bun.lock" => Some(Kind::BunLock),
        "Pipfile.lock" => Some(Kind::PipfileLock),
        "poetry.lock" | "uv.lock" | "pdm.lock" => Some(Kind::PythonTomlLock),
        "composer.lock" => Some(Kind::ComposerLock),
        "Gemfile.lock" | "gems.locked" => Some(Kind::GemfileLock),
        "go.mod" => Some(Kind::GoMod),
        "pom.xml" => Some(Kind::PomXml),
        "gradle.lockfile" => Some(Kind::GradleLockfile),
        "build.gradle" | "build.gradle.kts" => Some(Kind::GradleBuild),
        "libs.versions.toml" => Some(Kind::GradleCatalog),
        "build.sbt" => Some(Kind::Sbt),
        "project.clj" => Some(Kind::Leiningen),
        "deps.edn" => Some(Kind::DepsEdn),
        "packages.lock.json" => Some(Kind::NugetLock),
        "packages.config" => Some(Kind::PackagesConfig),
        "paket.lock" => Some(Kind::PaketLock),
        "Directory.Packages.props" | "Directory.Build.props" => Some(Kind::Csproj),
        "pubspec.lock" => Some(Kind::PubspecLock),
        "mix.lock" => Some(Kind::MixLock),
        "rebar.lock" => Some(Kind::RebarLock),
        "cabal.project.freeze" => Some(Kind::CabalFreeze),
        "stack.yaml.lock" => Some(Kind::StackLock),
        "renv.lock" => Some(Kind::RenvLock),
        "Package.resolved" => Some(Kind::SwiftResolved),
        "conan.lock" => Some(Kind::ConanLock),
        "conanfile.txt" => Some(Kind::ConanTxt),
        "Manifest.toml" | "JuliaManifest.toml" => Some(Kind::JuliaManifest),
        _ => None,
    };
    if exact.is_some() {
        return exact;
    }
    if lower.starts_with("manifest-v") && lower.ends_with(".toml") {
        return Some(Kind::JuliaManifest);
    }
    if lower.ends_with(".json")
        && (lower.ends_with(".cdx.json") || lower.ends_with(".spdx.json") || lower.contains("sbom") || lower == "bom.json" || lower == "cyclonedx.json")
    {
        return Some(Kind::Sbom);
    }
    if lower.ends_with(".yml") || lower.ends_with(".yaml") {
        let in_workflows = path
            .parent()
            .map(|p| p.ends_with(".github/workflows") || p.ends_with(".github\\workflows"))
            .unwrap_or(false);
        if in_workflows || (path.to_string_lossy().replace('\\', "/").contains(".github/actions/") && lower.starts_with("action.")) {
            return Some(Kind::GithubWorkflow);
        }
    }
    if super::containers::is_dockerfile(name) {
        return Some(Kind::Dockerfile);
    }
    if lower.ends_with(".csproj") || lower.ends_with(".fsproj") || lower.ends_with(".vbproj") {
        return Some(Kind::Csproj);
    }
    if lower.ends_with(".txt") {
        let in_requirements_dir = path
            .parent()
            .and_then(|p| p.file_name())
            .and_then(|n| n.to_str())
            .is_some_and(|n| matches!(n.to_ascii_lowercase().as_str(), "requirements" | "reqs"));
        if lower.contains("requirements") || in_requirements_dir {
            return Some(Kind::Requirements);
        }
    }
    None
}

pub fn parse(kind: Kind, file_name: &str, text: &str) -> Parsed {
    match kind {
        Kind::CargoLock => toml_packages(text, "crates.io", file_name),
        Kind::PythonTomlLock => toml_packages(text, "PyPI", file_name),
        Kind::NpmLock => npm_lock(text),
        Kind::YarnLock => yarn_lock(text),
        Kind::PnpmLock => pnpm_lock(text),
        Kind::BunLock => bun_lock(text),
        Kind::PipfileLock => pipfile_lock(text),
        Kind::Requirements => requirements(text, file_name),
        Kind::ComposerLock => composer_lock(text),
        Kind::GemfileLock => gemfile_lock(text),
        Kind::GoMod => go_mod(text),
        Kind::PomXml => pom_xml(text),
        Kind::GradleLockfile => gradle_lockfile(text),
        Kind::GradleBuild => gradle_build(text),
        Kind::GradleCatalog => gradle_catalog(text),
        Kind::Sbt => sbt(text),
        Kind::Leiningen => leiningen(text),
        Kind::DepsEdn => deps_edn(text),
        Kind::NugetLock => nuget_lock(text),
        Kind::Csproj => csproj(text),
        Kind::PackagesConfig => packages_config(text),
        Kind::PaketLock => paket_lock(text),
        Kind::PubspecLock => pubspec_lock(text),
        Kind::MixLock => mix_lock(text),
        Kind::RebarLock => rebar_lock(text),
        Kind::CabalFreeze => cabal_freeze(text),
        Kind::StackLock => stack_lock(text),
        Kind::RenvLock => renv_lock(text),
        Kind::SwiftResolved => swift_resolved(text),
        Kind::ConanLock => conan_lock(text),
        Kind::ConanTxt => conan_txt(text),
        Kind::JuliaManifest => julia_manifest(text),
        Kind::Sbom => sbom(text),
        Kind::GithubWorkflow => github_workflow(text),
        Kind::Dockerfile => dockerfile(text),
    }
}

// ───── helpers ─────

fn rx(p: &str) -> Regex {
    Regex::new(p).expect("static pattern")
}

fn dep(ecosystem: &'static str, name: impl Into<String>, version: impl Into<String>, dev: Option<bool>) -> Dependency {
    Dependency { ecosystem, name: name.into(), version: version.into(), dev }
}

fn starts_with_digit(s: &str) -> bool {
    s.chars().next().is_some_and(|c| c.is_ascii_digit())
}

fn unquote(s: &str) -> &str {
    s.trim().trim_matches(|c| c == '"' || c == '\'')
}

fn json(text: &str) -> Option<Value> {
    serde_json::from_str(text).ok()
}

// ───── JavaScript ─────

fn npm_lock(text: &str) -> Parsed {
    let mut out = Parsed::default();
    let Some(v) = json(text) else { return out };
    if let Some(pkgs) = v.get("packages").and_then(Value::as_object) {
        for (key, p) in pkgs {
            if key.is_empty() || p.get("link").and_then(Value::as_bool) == Some(true) {
                continue;
            }
            let Some(version) = p.get("version").and_then(Value::as_str) else { continue };
            if let Some(resolved) = p.get("resolved").and_then(Value::as_str) {
                if !resolved.starts_with("http") {
                    out.skipped += 1;
                    continue;
                }
            }
            let name = p
                .get("name")
                .and_then(Value::as_str)
                .map(str::to_string)
                .or_else(|| key.rsplit_once("node_modules/").map(|(_, n)| n.to_string()));
            let Some(name) = name else { continue };
            let dev = p.get("dev").and_then(Value::as_bool) == Some(true)
                || p.get("devOptional").and_then(Value::as_bool) == Some(true);
            out.deps.push(dep("npm", name, version, Some(dev)));
        }
    } else if let Some(deps) = v.get("dependencies").and_then(Value::as_object) {
        npm_v1(deps, &mut out);
    }
    out
}

fn npm_v1(deps: &serde_json::Map<String, Value>, out: &mut Parsed) {
    for (name, p) in deps {
        if let Some(version) = p.get("version").and_then(Value::as_str) {
            if starts_with_digit(version) {
                let dev = p.get("dev").and_then(Value::as_bool) == Some(true);
                out.deps.push(dep("npm", name.clone(), version, Some(dev)));
            } else {
                out.skipped += 1;
            }
        }
        if let Some(inner) = p.get("dependencies").and_then(Value::as_object) {
            npm_v1(inner, out);
        }
    }
}

fn yarn_lock(text: &str) -> Parsed {
    let mut out = Parsed::default();
    let mut name: Option<String> = None;
    for line in text.lines() {
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        if !line.starts_with(' ') {
            name = None;
            let header = line.trim_end().trim_end_matches(':');
            let first = header.split(',').next().unwrap_or("");
            let spec = unquote(first);
            // `name@range` (v1) or `name@npm:range` (Berry). The name may start with `@scope/`.
            if let Some(at) = spec.rfind('@').filter(|&i| i > 0) {
                let (n, range) = (&spec[..at], &spec[at + 1..]);
                let local = ["workspace:", "link:", "file:", "portal:", "patch:", "git", "http", "github:"];
                if !n.is_empty() && !local.iter().any(|p| range.starts_with(p)) {
                    name = Some(n.trim_end_matches("@npm").to_string());
                }
            }
        } else if let Some(n) = &name {
            let t = line.trim();
            let version = t.strip_prefix("version:").or_else(|| t.strip_prefix("version "));
            if let Some(ver) = version {
                let ver = unquote(ver);
                if starts_with_digit(ver) {
                    out.deps.push(dep("npm", n.clone(), ver, None));
                }
                name = None;
            }
        }
    }
    out
}

fn pnpm_lock(text: &str) -> Parsed {
    let mut out = Parsed::default();
    let mut in_packages = false;
    let mut cur: Option<(String, String)> = None;
    let mut dev: Option<bool> = None;
    let flush = |cur: &mut Option<(String, String)>, dev: &mut Option<bool>, out: &mut Parsed| {
        if let Some((n, v)) = cur.take() {
            out.deps.push(dep("npm", n, v, *dev));
        }
        *dev = None;
    };
    for line in text.lines() {
        if !line.starts_with(' ') && !line.trim().is_empty() {
            flush(&mut cur, &mut dev, &mut out);
            in_packages = line.trim_end() == "packages:";
            continue;
        }
        if !in_packages {
            continue;
        }
        let indent = line.len() - line.trim_start().len();
        let t = line.trim_end();
        if indent == 2 && t.ends_with(':') {
            flush(&mut cur, &mut dev, &mut out);
            let key = unquote(t.trim_end_matches(':')).trim_start_matches('/');
            let key = key.split('(').next().unwrap_or(key);
            // pnpm v5 writes `/name/1.2.3` or `/@scope/name/1.2.3_peer@1`; v6 and later write `name@1.2.3`.
            let v5 = key.rsplit_once('/').filter(|(_, seg)| {
                let head = seg.split('_').next().unwrap_or("");
                starts_with_digit(head) && !head.contains('@')
            });
            let split = match (v5, key.rfind('@').filter(|&i| i > 0)) {
                (Some((n, v)), _) => Some((n.to_string(), v.to_string())),
                (None, Some(i)) => Some((key[..i].to_string(), key[i + 1..].to_string())),
                (None, None) => None,
            };
            if let Some((n, v)) = split {
                let v = v.split('_').next().unwrap_or("").to_string();
                if starts_with_digit(&v) && !n.is_empty() {
                    cur = Some((n, v));
                }
            }
        } else if indent >= 4 && cur.is_some() {
            match line.trim() {
                "dev: true" => dev = Some(true),
                "dev: false" => dev = Some(false),
                _ => {}
            }
        }
    }
    flush(&mut cur, &mut dev, &mut out);
    out
}

static BUN_PKG: LazyLock<Regex> =
    LazyLock::new(|| rx(r#"\[\s*"((?:@[\w.\-]+/)?[\w.\-]+)@(\d[^"]*)""#));

fn bun_lock(text: &str) -> Parsed {
    let mut out = Parsed::default();
    for c in BUN_PKG.captures_iter(text) {
        out.deps.push(dep("npm", &c[1], &c[2], None));
    }
    out
}

// ───── Python ─────

fn pipfile_lock(text: &str) -> Parsed {
    let mut out = Parsed::default();
    let Some(v) = json(text) else { return out };
    for (section, dev) in [("default", false), ("develop", true)] {
        let Some(map) = v.get(section).and_then(Value::as_object) else { continue };
        for (name, p) in map {
            match p.get("version").and_then(Value::as_str) {
                Some(ver) => out.deps.push(dep("PyPI", name.clone(), ver.trim_start_matches('='), Some(dev))),
                None => out.skipped += 1,
            }
        }
    }
    out
}

static REQ_PIN: LazyLock<Regex> = LazyLock::new(|| {
    rx(r"^([A-Za-z0-9][A-Za-z0-9._\-]*)\s*(?:\[[^\]]*\])?\s*===?\s*([A-Za-z0-9][A-Za-z0-9.!+_\-]*)\s*$")
});
static REQ_NAME: LazyLock<Regex> = LazyLock::new(|| rx(r"^[A-Za-z0-9][A-Za-z0-9._\-]*"));

fn requirements(text: &str, file_name: &str) -> Parsed {
    let mut out = Parsed::default();
    let lower = file_name.to_ascii_lowercase();
    let dev = lower.contains("dev") || lower.contains("test") || lower.contains("lint") || lower.contains("docs");
    for raw in text.lines() {
        let line = raw.split(" #").next().unwrap_or("").trim();
        if line.is_empty() || line.starts_with('#') || line.starts_with('-') || line.contains("://") {
            continue;
        }
        let spec = line.split(';').next().unwrap_or("").trim().trim_end_matches('\\').trim();
        if let Some(c) = REQ_PIN.captures(spec) {
            out.deps.push(dep("PyPI", &c[1], &c[2], Some(dev)));
        } else if REQ_NAME.is_match(spec) {
            out.skipped += 1;
        }
    }
    out
}

/// `[[package]]` tables of Cargo.lock, poetry.lock, uv.lock and pdm.lock.
fn toml_packages(text: &str, ecosystem: &'static str, file_name: &str) -> Parsed {
    let mut out = Parsed::default();
    let mut cur: Option<HashMap<String, String>> = None;
    let mut tables: Vec<HashMap<String, String>> = Vec::new();
    for line in text.lines() {
        let t = line.trim_end();
        if t.starts_with("[[") || (t.starts_with('[') && !t.starts_with("[[")) {
            if let Some(c) = cur.take() {
                tables.push(c);
            }
            if t == "[[package]]" {
                cur = Some(HashMap::new());
            }
            continue;
        }
        if let Some(c) = cur.as_mut() {
            if line.starts_with(' ') || line.starts_with('\t') {
                continue; // continuation of an array or inline table
            }
            if let Some((k, v)) = t.split_once('=') {
                c.entry(k.trim().to_string()).or_insert_with(|| v.trim().to_string());
            }
        }
    }
    if let Some(c) = cur.take() {
        tables.push(c);
    }
    let is_cargo = ecosystem == "crates.io";
    let is_pdm = file_name == "pdm.lock";
    for t in tables {
        let (Some(name), Some(version)) = (t.get("name"), t.get("version")) else { continue };
        let (name, version) = (unquote(name), unquote(version));
        let source = t.get("source").map(String::as_str).unwrap_or("");
        if is_cargo {
            if source.contains("registry+") {
                out.deps.push(dep(ecosystem, name, version, None));
            } else if !source.is_empty() {
                out.skipped += 1; // a git dependency
            }
            continue;
        }
        let local = ["editable", "virtual", "directory", "path", "git", "url"];
        if local.iter().any(|k| source.contains(&format!("{k} =")) || source.contains(&format!("{k}="))) {
            out.skipped += 1;
            continue;
        }
        let groups = t.get("groups").map(String::as_str).unwrap_or("");
        let category = t.get("category").map(String::as_str).unwrap_or("");
        let dev = if category.contains("dev") {
            Some(true)
        } else if !groups.is_empty() {
            let main = if is_pdm { "default" } else { "main" };
            Some(!groups.contains(main))
        } else {
            None
        };
        out.deps.push(dep(ecosystem, name, version, dev));
    }
    out
}

// ───── PHP, Ruby, Go ─────

fn composer_lock(text: &str) -> Parsed {
    let mut out = Parsed::default();
    let Some(v) = json(text) else { return out };
    for (section, dev) in [("packages", false), ("packages-dev", true)] {
        for p in v.get(section).and_then(Value::as_array).into_iter().flatten() {
            let (Some(n), Some(ver)) = (p.get("name").and_then(Value::as_str), p.get("version").and_then(Value::as_str)) else {
                continue;
            };
            let ver = ver.trim_start_matches('v');
            if starts_with_digit(ver) {
                out.deps.push(dep("Packagist", n, ver, Some(dev)));
            } else {
                out.skipped += 1; // dev-master and the like
            }
        }
    }
    out
}

static GEM_SPEC: LazyLock<Regex> = LazyLock::new(|| rx(r"^ {4}([A-Za-z0-9_.\-]+) \((\d[^)\s]*)\)\s*$"));

fn gemfile_lock(text: &str) -> Parsed {
    let mut out = Parsed::default();
    let mut section = "";
    let mut in_specs = false;
    for line in text.lines() {
        if !line.starts_with(' ') && !line.trim().is_empty() {
            section = line.trim();
            in_specs = false;
        } else if line.trim() == "specs:" {
            in_specs = true;
        } else if in_specs && section == "GEM" {
            if let Some(c) = GEM_SPEC.captures(line) {
                // `1.16.0-x86_64-linux`: the platform is not part of the version.
                let ver = c[2].split('-').next().unwrap_or(&c[2]);
                out.deps.push(dep("RubyGems", &c[1], ver, None));
            }
        }
    }
    out
}

static GO_PSEUDO: LazyLock<Regex> = LazyLock::new(|| rx(r"-\d{14}-[0-9a-f]{12}$"));

fn go_mod(text: &str) -> Parsed {
    let mut out = Parsed::default();
    let mut in_block = false;
    for raw in text.lines() {
        let line = raw.split("//").next().unwrap_or("").trim();
        if line.is_empty() {
            continue;
        }
        if in_block {
            if line == ")" {
                in_block = false;
                continue;
            }
            go_requirement(line, &mut out);
        } else if line == "require (" {
            in_block = true;
        } else if let Some(rest) = line.strip_prefix("require ") {
            go_requirement(rest.trim(), &mut out);
        } else if let Some(rest) = line.strip_prefix("toolchain ") {
            if let Some(v) = rest.trim().strip_prefix("go") {
                out.deps.push(dep("Go", "stdlib", v, None));
            }
        }
    }
    out
}

fn go_requirement(line: &str, out: &mut Parsed) {
    let mut parts = line.split_whitespace();
    let (Some(module), Some(ver)) = (parts.next(), parts.next()) else { return };
    let ver = ver.trim_start_matches('v');
    if GO_PSEUDO.is_match(ver) || !starts_with_digit(ver) {
        out.skipped += 1;
    } else {
        out.deps.push(dep("Go", module, ver, None));
    }
}

// ───── JVM ─────

static POM_DEP: LazyLock<Regex> = LazyLock::new(|| rx(r"(?s)<dependency>(.*?)</dependency>"));
static POM_PROP: LazyLock<Regex> = LazyLock::new(|| rx(r"<([A-Za-z0-9_.\-]+)>\s*([^<]*?)\s*</"));

fn xml_tag<'a>(block: &'a str, tag: &str) -> Option<&'a str> {
    let open = format!("<{tag}>");
    let close = format!("</{tag}>");
    let start = block.find(&open)? + open.len();
    let end = block[start..].find(&close)? + start;
    Some(block[start..end].trim())
}

fn pom_xml(text: &str) -> Parsed {
    let mut out = Parsed::default();
    let mut props: HashMap<String, String> = HashMap::new();
    if let Some(block) = xml_tag(text, "properties") {
        for c in POM_PROP.captures_iter(block) {
            props.insert(c[1].to_string(), c[2].to_string());
        }
    }
    let resolve = |s: &str| -> Option<String> {
        let mut v = s.to_string();
        for _ in 0..4 {
            let Some(start) = v.find("${") else { break };
            let end = v[start..].find('}')? + start;
            let key = v[start + 2..end].to_string();
            let val = props.get(&key)?;
            v.replace_range(start..=end, val);
        }
        (!v.contains("${")).then_some(v)
    };
    for c in POM_DEP.captures_iter(text) {
        let b = &c[1];
        let (Some(g), Some(a)) = (xml_tag(b, "groupId"), xml_tag(b, "artifactId")) else { continue };
        let (Some(g), Some(a)) = (resolve(g), resolve(a)) else {
            out.skipped += 1;
            continue;
        };
        let Some(ver) = xml_tag(b, "version").and_then(resolve) else {
            out.skipped += 1; // managed by a parent or BOM that is not in this file
            continue;
        };
        if !starts_with_digit(&ver) {
            out.skipped += 1; // a range such as [1.0,2.0)
            continue;
        }
        let dev = matches!(xml_tag(b, "scope"), Some("test"));
        out.deps.push(dep("Maven", format!("{g}:{a}"), ver, Some(dev)));
    }
    out
}

fn gradle_lockfile(text: &str) -> Parsed {
    let mut out = Parsed::default();
    for line in text.lines() {
        let line = line.trim();
        if line.is_empty() || line.starts_with('#') || line.starts_with("empty=") {
            continue;
        }
        let (coord, configs) = line.split_once('=').unwrap_or((line, ""));
        let mut p = coord.split(':');
        let (Some(g), Some(a), Some(v)) = (p.next(), p.next(), p.next()) else { continue };
        let dev = !configs.is_empty() && configs.split(',').all(|c| c.to_ascii_lowercase().contains("test"));
        out.deps.push(dep("Maven", format!("{g}:{a}"), v, Some(dev)));
    }
    out
}

static GRADLE_DEP: LazyLock<Regex> = LazyLock::new(|| {
    rx(r#"(?m)^\s*([A-Za-z]+)\s*\(?\s*['"]([\w.\-]+):([\w.\-]+):([^'":\s$@]+)['"]"#)
});

fn gradle_build(text: &str) -> Parsed {
    let mut out = Parsed::default();
    for c in GRADLE_DEP.captures_iter(text) {
        let ver = &c[4];
        if !starts_with_digit(ver) || ver.contains(['+', '[', '(']) {
            out.skipped += 1;
            continue;
        }
        let cfg = c[1].to_ascii_lowercase();
        let dev = cfg.contains("test");
        out.deps.push(dep("Maven", format!("{}:{}", &c[2], &c[3]), ver, Some(dev)));
    }
    out
}

static CATALOG_LIB: LazyLock<Regex> = LazyLock::new(|| {
    rx(r#"(?m)^\s*[\w.\-]+\s*=\s*\{([^}\n]*)\}"#)
});
static CATALOG_VERSION: LazyLock<Regex> = LazyLock::new(|| rx(r#"(?m)^\s*([\w.\-]+)\s*=\s*"([^"]+)"\s*$"#));

fn gradle_catalog(text: &str) -> Parsed {
    let mut out = Parsed::default();
    let mut versions: HashMap<String, String> = HashMap::new();
    if let Some(start) = text.find("[versions]") {
        let rest = &text[start + "[versions]".len()..];
        let end = rest.find("\n[").unwrap_or(rest.len());
        for c in CATALOG_VERSION.captures_iter(&rest[..end]) {
            versions.insert(c[1].to_string(), c[2].to_string());
        }
    }
    let Some(start) = text.find("[libraries]") else { return out };
    let rest = &text[start + "[libraries]".len()..];
    let end = rest.find("\n[").unwrap_or(rest.len());
    let field = |body: &str, key: &str| -> Option<String> {
        let at = body.find(key)?;
        let after = &body[at + key.len()..];
        let eq = after.trim_start().strip_prefix('=')?;
        let q = eq.trim_start().strip_prefix('"')?;
        Some(q[..q.find('"')?].to_string())
    };
    for c in CATALOG_LIB.captures_iter(&rest[..end]) {
        let body = &c[1];
        let module = field(body, "module").or_else(|| {
            let (g, n) = (field(body, "group")?, field(body, "name")?);
            Some(format!("{g}:{n}"))
        });
        let version = field(body, "version.ref")
            .and_then(|r| versions.get(&r).cloned())
            .or_else(|| field(body, "version"));
        match (module, version) {
            (Some(m), Some(v)) if starts_with_digit(&v) => out.deps.push(dep("Maven", m, v, None)),
            (Some(_), _) => out.skipped += 1,
            _ => {}
        }
    }
    out
}

static SBT_DEP: LazyLock<Regex> = LazyLock::new(|| {
    rx(r#""([\w.\-]+)"\s*(%%?)\s*"([\w.\-]+)"\s*%\s*"([^"\s]+)"(\s*%\s*"?[Tt]est"?)?"#)
});
static SBT_SCALA: LazyLock<Regex> = LazyLock::new(|| rx(r#"scalaVersion\s*:=\s*"(\d+)\.(\d+)"#));

fn sbt(text: &str) -> Parsed {
    let mut out = Parsed::default();
    let suffix = match SBT_SCALA.captures(text) {
        Some(c) if &c[1] == "3" => "_3".to_string(),
        Some(c) => format!("_{}.{}", &c[1], &c[2]),
        None => "_2.13".to_string(),
    };
    for c in SBT_DEP.captures_iter(text) {
        let artifact = if &c[2] == "%%" { format!("{}{suffix}", &c[3]) } else { c[3].to_string() };
        if !starts_with_digit(&c[4]) {
            out.skipped += 1;
            continue;
        }
        out.deps.push(dep("Maven", format!("{}:{artifact}", &c[1]), &c[4], Some(c.get(5).is_some())));
    }
    out
}

static CLJ_VECTOR: LazyLock<Regex> =
    LazyLock::new(|| rx(r#"\[\s*([A-Za-z][\w.\-]*(?:/[\w.\-]+)?)\s+"(\d[^"]*)""#));
static CLJ_EDN: LazyLock<Regex> =
    LazyLock::new(|| rx(r#"([A-Za-z][\w.\-]*(?:/[\w.\-]+)?)\s*\{\s*:mvn/version\s+"(\d[^"]*)""#));

fn clojure_coord(name: &str) -> String {
    match name.split_once('/') {
        Some((g, a)) => format!("{g}:{a}"),
        None => format!("{name}:{name}"),
    }
}

fn leiningen(text: &str) -> Parsed {
    let mut out = Parsed::default();
    for c in CLJ_VECTOR.captures_iter(text) {
        out.deps.push(dep("Maven", clojure_coord(&c[1]), &c[2], None));
    }
    out
}

fn deps_edn(text: &str) -> Parsed {
    let mut out = Parsed::default();
    for c in CLJ_EDN.captures_iter(text) {
        out.deps.push(dep("Maven", clojure_coord(&c[1]), &c[2], None));
    }
    out
}

// ───── .NET ─────

fn nuget_lock(text: &str) -> Parsed {
    let mut out = Parsed::default();
    let Some(v) = json(text) else { return out };
    for (_, frameworks) in v.get("dependencies").and_then(Value::as_object).into_iter().flatten() {
        for (name, p) in frameworks.as_object().into_iter().flatten() {
            if p.get("type").and_then(Value::as_str) == Some("Project") {
                continue;
            }
            if let Some(ver) = p.get("resolved").and_then(Value::as_str) {
                out.deps.push(dep("NuGet", name.clone(), ver, None));
            }
        }
    }
    out
}

static XML_REF_TAG: LazyLock<Regex> =
    LazyLock::new(|| rx(r"<(?:PackageReference|PackageVersion|GlobalPackageReference)\b[^>]*>"));
static XML_PACKAGE_TAG: LazyLock<Regex> = LazyLock::new(|| rx(r"<package\b[^>]*>"));

fn xml_attr(tag: &str, name: &str) -> Option<String> {
    let re = Regex::new(&format!(r#"(?i)\b{name}\s*=\s*"([^"]*)""#)).ok()?;
    re.captures(tag).map(|c| c[1].to_string())
}

fn csproj(text: &str) -> Parsed {
    let mut out = Parsed::default();
    for m in XML_REF_TAG.find_iter(text) {
        let tag = m.as_str();
        let Some(name) = xml_attr(tag, "Include").or_else(|| xml_attr(tag, "Update")) else { continue };
        match xml_attr(tag, "Version") {
            Some(v) if starts_with_digit(&v) && !v.contains(['[', '(', '*']) => {
                let dev = xml_attr(tag, "PrivateAssets").is_some_and(|p| p.eq_ignore_ascii_case("all"));
                out.deps.push(dep("NuGet", name, v, Some(dev)));
            }
            _ => out.skipped += 1,
        }
    }
    out
}

fn packages_config(text: &str) -> Parsed {
    let mut out = Parsed::default();
    for m in XML_PACKAGE_TAG.find_iter(text) {
        let tag = m.as_str();
        if let (Some(id), Some(v)) = (xml_attr(tag, "id"), xml_attr(tag, "version")) {
            let dev = xml_attr(tag, "developmentDependency").is_some_and(|d| d.eq_ignore_ascii_case("true"));
            out.deps.push(dep("NuGet", id, v, Some(dev)));
        }
    }
    out
}

static PAKET_PKG: LazyLock<Regex> = LazyLock::new(|| rx(r"^ {4}([A-Za-z0-9][A-Za-z0-9._\-]*) \((\d[^)\s]*)"));

fn paket_lock(text: &str) -> Parsed {
    let mut out = Parsed::default();
    let mut nuget = false;
    for line in text.lines() {
        if !line.starts_with(' ') && !line.trim().is_empty() {
            nuget = line.trim() == "NUGET";
        } else if nuget {
            if let Some(c) = PAKET_PKG.captures(line) {
                out.deps.push(dep("NuGet", &c[1], &c[2], None));
            }
        }
    }
    out
}

// ───── Dart, Elixir, Erlang, Haskell, R, Swift, C/C++, Julia ─────

fn pubspec_lock(text: &str) -> Parsed {
    let mut out = Parsed::default();
    let mut in_packages = false;
    let mut name: Option<String> = None;
    let (mut version, mut dev, mut hosted) = (None::<String>, None::<bool>, false);
    let flush = |name: &mut Option<String>, version: &mut Option<String>, dev: &mut Option<bool>, hosted: &mut bool, out: &mut Parsed| {
        if let (Some(n), Some(v)) = (name.take(), version.take()) {
            if *hosted {
                out.deps.push(dep("Pub", n, v, *dev));
            } else {
                out.skipped += 1;
            }
        }
        *dev = None;
        *hosted = false;
    };
    for line in text.lines() {
        if !line.starts_with(' ') && !line.trim().is_empty() {
            flush(&mut name, &mut version, &mut dev, &mut hosted, &mut out);
            in_packages = line.trim_end() == "packages:";
            continue;
        }
        if !in_packages {
            continue;
        }
        let indent = line.len() - line.trim_start().len();
        let t = line.trim();
        if indent == 2 && t.ends_with(':') {
            flush(&mut name, &mut version, &mut dev, &mut hosted, &mut out);
            name = Some(t.trim_end_matches(':').to_string());
        } else if indent == 4 {
            if let Some(v) = t.strip_prefix("version:") {
                version = Some(unquote(v).to_string());
            } else if let Some(d) = t.strip_prefix("dependency:") {
                dev = Some(unquote(d).contains("dev"));
            } else if let Some(s) = t.strip_prefix("source:") {
                hosted = unquote(s) == "hosted";
            }
        }
    }
    flush(&mut name, &mut version, &mut dev, &mut hosted, &mut out);
    out
}

static MIX_HEX: LazyLock<Regex> = LazyLock::new(|| rx(r#""(\w+)":\s*\{:hex,\s*:\w+,\s*"([^"]+)""#));
static REBAR_PKG: LazyLock<Regex> =
    LazyLock::new(|| rx(r#"\{<<"([^"]+)">>,\s*\{pkg,\s*<<"[^"]+">>,\s*<<"([^"]+)">>"#));

fn mix_lock(text: &str) -> Parsed {
    let mut out = Parsed::default();
    for c in MIX_HEX.captures_iter(text) {
        out.deps.push(dep("Hex", &c[1], &c[2], None));
    }
    out
}

fn rebar_lock(text: &str) -> Parsed {
    let mut out = Parsed::default();
    for c in REBAR_PKG.captures_iter(text) {
        out.deps.push(dep("Hex", &c[1], &c[2], None));
    }
    out
}

static CABAL_PIN: LazyLock<Regex> =
    LazyLock::new(|| rx(r"any\.([A-Za-z0-9][A-Za-z0-9\-]*)\s*==\s*(\d[\d.]*)"));
static STACK_PIN: LazyLock<Regex> =
    LazyLock::new(|| rx(r"hackage:\s*([A-Za-z0-9][A-Za-z0-9\-]*?)-(\d[\d.]*)@"));

fn cabal_freeze(text: &str) -> Parsed {
    let mut out = Parsed::default();
    for c in CABAL_PIN.captures_iter(text) {
        out.deps.push(dep("Hackage", &c[1], &c[2], None));
    }
    out
}

fn stack_lock(text: &str) -> Parsed {
    let mut out = Parsed::default();
    for c in STACK_PIN.captures_iter(text) {
        out.deps.push(dep("Hackage", &c[1], &c[2], None));
    }
    out
}

fn renv_lock(text: &str) -> Parsed {
    let mut out = Parsed::default();
    let Some(v) = json(text) else { return out };
    for (name, p) in v.get("Packages").and_then(Value::as_object).into_iter().flatten() {
        let Some(ver) = p.get("Version").and_then(Value::as_str) else { continue };
        match p.get("Source").and_then(Value::as_str) {
            Some("Bioconductor") => out.deps.push(dep("Bioconductor", name.clone(), ver, None)),
            Some("Repository") => out.deps.push(dep("CRAN", name.clone(), ver, None)),
            _ => out.skipped += 1, // GitHub, local and other sources have no advisory feed
        }
    }
    out
}

/// `https://github.com/apple/swift-nio.git` and `git@github.com:apple/swift-nio.git` both become
/// `github.com/apple/swift-nio`, the form OSV uses.
fn swift_url_name(location: &str) -> String {
    let s = location.trim();
    let s = s.strip_prefix("https://").or_else(|| s.strip_prefix("http://")).or_else(|| s.strip_prefix("ssh://")).unwrap_or(s);
    let s = s.strip_prefix("git@").unwrap_or(s);
    let s = s.replacen(':', "/", 1);
    s.trim_end_matches('/').trim_end_matches(".git").to_string()
}

fn swift_resolved(text: &str) -> Parsed {
    let mut out = Parsed::default();
    let Some(v) = json(text) else { return out };
    let pins = v
        .get("pins")
        .or_else(|| v.get("object").and_then(|o| o.get("pins")))
        .and_then(Value::as_array);
    for p in pins.into_iter().flatten() {
        let loc = p.get("location").or_else(|| p.get("repositoryURL")).and_then(Value::as_str);
        let ver = p.get("state").and_then(|s| s.get("version")).and_then(Value::as_str);
        match (loc, ver) {
            (Some(l), Some(v)) => out.deps.push(dep("SwiftURL", swift_url_name(l), v, None)),
            (Some(_), None) => out.skipped += 1, // pinned to a branch or revision
            _ => {}
        }
    }
    out
}

static CONAN_REF: LazyLock<Regex> = LazyLock::new(|| rx(r"^([A-Za-z0-9_.+\-]+)/(\d[A-Za-z0-9_.+\-]*)"));

fn conan_ref(s: &str, dev: bool, out: &mut Parsed) {
    if let Some(c) = CONAN_REF.captures(s.trim()) {
        out.deps.push(dep("ConanCenter", &c[1], &c[2], Some(dev)));
    }
}

fn conan_lock(text: &str) -> Parsed {
    let mut out = Parsed::default();
    let Some(v) = json(text) else { return out };
    for (key, dev) in [("requires", false), ("build_requires", true), ("python_requires", true)] {
        for r in v.get(key).and_then(Value::as_array).into_iter().flatten().filter_map(Value::as_str) {
            conan_ref(r, dev, &mut out);
        }
    }
    // Conan 1: graph_lock.nodes.<id>.ref
    for node in v.pointer("/graph_lock/nodes").and_then(Value::as_object).into_iter().flat_map(|m| m.values()) {
        if let Some(r) = node.get("ref").and_then(Value::as_str) {
            conan_ref(r, false, &mut out);
        }
    }
    out
}

fn conan_txt(text: &str) -> Parsed {
    let mut out = Parsed::default();
    let mut section: Option<bool> = None; // Some(dev)
    for line in text.lines() {
        let t = line.trim();
        if t.starts_with('[') {
            section = match t {
                "[requires]" => Some(false),
                "[tool_requires]" | "[build_requires]" => Some(true),
                _ => None,
            };
        } else if let Some(dev) = section {
            if t.is_empty() || t.starts_with('#') {
                continue;
            }
            if CONAN_REF.is_match(t) {
                conan_ref(t, dev, &mut out);
            } else {
                out.skipped += 1; // a version range such as zlib/[>=1.2]
            }
        }
    }
    out
}

fn julia_manifest(text: &str) -> Parsed {
    let mut out = Parsed::default();
    let mut name: Option<String> = None;
    for line in text.lines() {
        let t = line.trim();
        if let Some(h) = t.strip_prefix("[[").and_then(|h| h.strip_suffix("]]")) {
            name = Some(h.strip_prefix("deps.").unwrap_or(h).to_string());
        } else if t.starts_with('[') {
            name = None;
        } else if let (Some(n), Some(v)) = (&name, t.strip_prefix("version")) {
            if let Some(v) = v.trim_start().strip_prefix('=') {
                out.deps.push(dep("Julia", n.clone(), unquote(v), None));
            }
        }
    }
    out
}

// ───── SBOMs and GitHub Actions ─────

fn percent_decode(s: &str) -> String {
    let bytes = s.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%' && i + 3 <= bytes.len() && s.is_char_boundary(i + 1) && s.is_char_boundary(i + 3) {
            if let Ok(b) = u8::from_str_radix(&s[i + 1..i + 3], 16) {
                out.push(b);
                i += 3;
                continue;
            }
        }
        out.push(bytes[i]);
        i += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

/// `pkg:npm/%40scope/name@1.0.0` becomes the OSV ecosystem, package name and version.
pub fn purl_to_dep(purl: &str, dev: Option<bool>) -> Option<Dependency> {
    let rest = purl.strip_prefix("pkg:")?;
    let rest = rest.split(['?', '#']).next()?;
    let (path, version) = rest.rsplit_once('@')?;
    let (ptype, name) = path.split_once('/')?;
    let name = percent_decode(name);
    let version = percent_decode(version);
    if version.is_empty() {
        return None;
    }
    let (ecosystem, name, version): (&'static str, String, String) = match ptype.to_ascii_lowercase().as_str() {
        "npm" => ("npm", name, version),
        "pypi" => ("PyPI", name, version),
        "cargo" => ("crates.io", name, version),
        "golang" => ("Go", name, version.trim_start_matches('v').to_string()),
        "maven" => ("Maven", name.replacen('/', ":", 1), version),
        "nuget" => ("NuGet", name, version),
        "gem" => ("RubyGems", name, version),
        "composer" => ("Packagist", name, version.trim_start_matches('v').to_string()),
        "pub" => ("Pub", name, version),
        "hex" => ("Hex", name, version),
        "hackage" => ("Hackage", name, version),
        "cran" => ("CRAN", name, version),
        "swift" => ("SwiftURL", name, version),
        "conan" => ("ConanCenter", name, version),
        _ => return None,
    };
    Some(dep(ecosystem, name, version, dev))
}

fn sbom(text: &str) -> Parsed {
    let mut out = Parsed::default();
    let Some(v) = json(text) else { return out };
    // CycloneDX: components (nested), each with a purl.
    fn walk(components: &[Value], out: &mut Parsed) {
        for c in components {
            if let Some(purl) = c.get("purl").and_then(Value::as_str) {
                let dev = c.get("scope").and_then(Value::as_str).map(|s| s == "excluded");
                match purl_to_dep(purl, dev) {
                    Some(d) => out.deps.push(d),
                    None => out.skipped += 1,
                }
            }
            if let Some(inner) = c.get("components").and_then(Value::as_array) {
                walk(inner, out);
            }
        }
    }
    if let Some(c) = v.get("components").and_then(Value::as_array) {
        walk(c, &mut out);
    }
    // SPDX: packages[].externalRefs[] with a purl locator.
    for p in v.get("packages").and_then(Value::as_array).into_iter().flatten() {
        for r in p.get("externalRefs").and_then(Value::as_array).into_iter().flatten() {
            let is_purl = r.get("referenceType").and_then(Value::as_str) == Some("purl");
            if let (true, Some(loc)) = (is_purl, r.get("referenceLocator").and_then(Value::as_str)) {
                match purl_to_dep(loc, None) {
                    Some(d) => out.deps.push(d),
                    None => out.skipped += 1,
                }
            }
        }
    }
    out
}

static GHA_USES: LazyLock<Regex> =
    LazyLock::new(|| rx(r##"(?m)^\s*(?:-\s*)?uses:\s*['"]?([A-Za-z0-9_.\-]+/[A-Za-z0-9_.\-]+)(?:/[^@\s'"]*)?@([^\s'"#]+)"##));

fn github_workflow(text: &str) -> Parsed {
    let mut out = Parsed::default();
    for c in GHA_USES.captures_iter(text) {
        let tag = c[2].trim_start_matches('v');
        // Only a full release tag names one version. `v4` follows whatever 4.x is newest and a
        // commit hash names no release, so neither can be judged.
        let full = tag.split('.').count() >= 3 && starts_with_digit(tag);
        if full {
            out.deps.push(dep("GitHub Actions", &c[1], tag, None));
        } else {
            out.skipped += 1;
        }
    }
    out
}

// ───── Dockerfiles ─────

/// Joins `\` continuations and drops comments, returning `(instruction, rest)` per instruction.
fn docker_instructions(text: &str) -> Vec<(String, String)> {
    let mut out = Vec::new();
    let mut cur = String::new();
    for raw in text.lines() {
        let line = raw.trim_end();
        if cur.is_empty() && line.trim_start().starts_with('#') {
            continue;
        }
        if let Some(stripped) = line.strip_suffix('\\') {
            cur.push_str(stripped);
            cur.push(' ');
            continue;
        }
        cur.push_str(line);
        let full = std::mem::take(&mut cur);
        let full = full.trim();
        if let Some((ins, rest)) = full.split_once(char::is_whitespace) {
            out.push((ins.to_ascii_uppercase(), rest.trim().to_string()));
        }
    }
    out
}

/// Splits a shell line into words, honouring simple quotes. Command separators become their own
/// word so the caller can cut there.
fn shell_words(s: &str) -> Vec<String> {
    let mut words = Vec::new();
    let mut cur = String::new();
    let mut quote: Option<char> = None;
    let chars: Vec<char> = s.chars().collect();
    let mut i = 0;
    while i < chars.len() {
        let c = chars[i];
        match quote {
            Some(q) if c == q => quote = None,
            Some(_) => cur.push(c),
            None if c == '"' || c == '\'' => quote = Some(c),
            None if c.is_whitespace() => {
                if !cur.is_empty() {
                    words.push(std::mem::take(&mut cur));
                }
            }
            None if c == ';' || c == '|' || c == '&' => {
                if !cur.is_empty() {
                    words.push(std::mem::take(&mut cur));
                }
                // `&&`, `||`, `;` and a lone `|` all end the command.
                while i + 1 < chars.len() && (chars[i + 1] == '&' || chars[i + 1] == '|') {
                    i += 1;
                }
                words.push(";".to_string());
            }
            None => cur.push(c),
        }
        i += 1;
    }
    if !cur.is_empty() {
        words.push(cur);
    }
    words
}

/// Options that take a value in `pip install`.
const PIP_VALUE_OPTS: &[&str] = &[
    "-r", "--requirement", "-c", "--constraint", "-i", "--index-url", "--extra-index-url", "-f", "--find-links", "-t",
    "--target", "--prefix", "--root", "--platform", "--python-version", "--implementation", "--abi", "--src", "-e",
    "--editable", "--cache-dir", "--proxy", "--trusted-host",
];

fn plain_name(n: &str) -> bool {
    !n.is_empty() && n.len() <= 100 && n.chars().all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.'))
}

fn exact_version(v: &str) -> bool {
    starts_with_digit(v) && !v.contains(['$', '*', '<', '>', '=', '~', '^', ',', ' ']) && v.len() <= 60
}

fn docker_install(words: &[String], out: &mut Parsed) {
    let w: Vec<&str> = words.iter().map(String::as_str).collect();
    // Find the package manager and the verb after it.
    let mut i = 0;
    while i < w.len() {
        let is_pip = matches!(w[i], "pip" | "pip3") || (w[i].starts_with("python") && w.get(i + 1) == Some(&"-m") && w.get(i + 2).map(|x| x.starts_with("pip")).unwrap_or(false));
        let eco_args: Option<(&'static str, usize)> = if is_pip {
            let at = if w[i].starts_with("python") { i + 3 } else { i };
            (w.get(at + 1) == Some(&"install")).then_some(("PyPI", at + 2))
        } else if matches!(w[i], "npm" | "yarn" | "pnpm" | "bun") {
            matches!(w.get(i + 1), Some(&"install" | &"i" | &"add")).then_some(("npm", i + 2))
        } else if w[i] == "gem" {
            (w.get(i + 1) == Some(&"install")).then_some(("RubyGems", i + 2))
        } else if w[i] == "cargo" {
            (w.get(i + 1) == Some(&"install")).then_some(("crates.io", i + 2))
        } else if w[i] == "go" {
            (w.get(i + 1) == Some(&"install")).then_some(("Go", i + 2))
        } else {
            None
        };
        let Some((eco, start)) = eco_args else {
            i += 1;
            continue;
        };
        let mut j = start;
        let mut pending: Vec<&str> = Vec::new();
        let mut explicit: Option<&str> = None; // gem -v / cargo --version
        while j < w.len() && w[j] != ";" {
            let a = w[j];
            if eco == "PyPI" && PIP_VALUE_OPTS.contains(&a) {
                j += 2;
                continue;
            }
            if matches!(a, "-v" | "--version") && matches!(eco, "RubyGems" | "crates.io") {
                explicit = w.get(j + 1).copied();
                j += 2;
                continue;
            }
            if let Some(v) = a.strip_prefix("--version=") {
                explicit = Some(v);
            } else if !a.starts_with('-') {
                pending.push(a);
            }
            j += 1;
        }
        for a in &pending {
            match eco {
                "PyPI" => match a.split_once("==") {
                    Some((n, v)) => {
                        let name = n.split('[').next().unwrap_or(n);
                        let v = v.split(';').next().unwrap_or(v);
                        if exact_version(v) && plain_name(name) {
                            out.deps.push(dep(eco, name, v, None));
                        } else {
                            out.skipped += 1;
                        }
                    }
                    None => out.skipped += 1,
                },
                "npm" => {
                    // `name@1.2.3` or `@scope/name@1.2.3`; local paths, URLs and tags are not versions.
                    let at = a.rfind('@').filter(|i| *i > 0);
                    match at {
                        Some(i) if exact_version(&a[i + 1..]) && !a.contains("://") && !a.starts_with('.') => {
                            out.deps.push(dep(eco, &a[..i], &a[i + 1..], None))
                        }
                        _ => out.skipped += 1,
                    }
                }
                "RubyGems" | "crates.io" => {
                    let inline = if eco == "RubyGems" { a.split_once(':') } else { a.split_once('@') };
                    let (name, ver) = match (inline, explicit) {
                        (Some((n, v)), _) => (n, Some(v)),
                        (None, Some(v)) => (*a, Some(v)),
                        (None, None) => (*a, None),
                    };
                    match ver {
                        Some(v) if exact_version(v) && plain_name(name) => out.deps.push(dep(eco, name, v, None)),
                        _ => out.skipped += 1,
                    }
                }
                "Go" => match a.rsplit_once('@') {
                    Some((p, v)) if v.starts_with('v') && exact_version(&v[1..]) => out.deps.push(dep(eco, p, &v[1..], None)),
                    _ => out.skipped += 1,
                },
                _ => {}
            }
        }
        i = j;
    }
}

/// Packages a Dockerfile installs at a pinned version in its `RUN` lines (pip, npm, yarn, pnpm,
/// bun, gem, cargo, go install), plus the Go standard library when the base image is `golang`.
/// System packages (apt, apk) and the contents of the base image are not read: they depend on what
/// the image really holds, which only a scanner that unpacks it can tell.
fn dockerfile(text: &str) -> Parsed {
    let mut out = Parsed::default();
    for (ins, rest) in docker_instructions(text) {
        match ins.as_str() {
            "RUN" => {
                if rest.starts_with('[') {
                    continue; // exec form: no shell, so no installer chain to read
                }
                docker_install(&shell_words(&rest), &mut out);
            }
            "FROM" => {
                let words: Vec<&str> = rest.split_whitespace().filter(|w| !w.starts_with("--")).collect();
                let Some(image) = words.first() else { continue };
                let (repo, tag, _) = super::containers::split_reference(image).unwrap_or_default();
                if matches!(repo.as_str(), "golang" | "docker.io/library/golang" | "library/golang") {
                    let ver: String = tag.unwrap_or_default().chars().take_while(|c| c.is_ascii_digit() || *c == '.').collect();
                    let ver = ver.trim_end_matches('.').to_string();
                    if ver.split('.').count() == 3 && ver.split('.').all(|p| !p.is_empty()) {
                        out.deps.push(dep("Go", "stdlib", ver, None));
                    } else {
                        out.skipped += 1; // `golang:1.22` follows whichever patch is newest
                    }
                }
            }
            _ => {}
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn pairs(p: &Parsed) -> Vec<(String, String)> {
        let mut v: Vec<_> = p.deps.iter().map(|d| (d.name.clone(), d.version.clone())).collect();
        v.sort();
        v
    }
    fn has(p: &Parsed, name: &str, version: &str) -> bool {
        p.deps.iter().any(|d| d.name == name && d.version == version)
    }

    #[test]
    fn recognizes_file_names() {
        let k = |s: &str| kind_of(Path::new(s));
        assert_eq!(k("a/Cargo.lock"), Some(Kind::CargoLock));
        assert_eq!(k("a/requirements-dev.txt"), Some(Kind::Requirements));
        assert_eq!(k("a/requirements/base.txt"), Some(Kind::Requirements));
        assert_eq!(k("a/notes.txt"), None);
        assert_eq!(k("a/App.csproj"), Some(Kind::Csproj));
        assert_eq!(k("a/Manifest-v1.11.toml"), Some(Kind::JuliaManifest));
        assert_eq!(k("a/package.json"), None);
    }

    #[test]
    fn cargo_lock_skips_local_and_git_packages() {
        let t = r#"
version = 4

[[package]]
name = "serde"
version = "1.0.200"
source = "registry+https://github.com/rust-lang/crates.io-index"
checksum = "abc"

[[package]]
name = "myapp"
version = "0.1.0"
dependencies = [
 "serde",
]

[[package]]
name = "fromgit"
version = "0.2.0"
source = "git+https://github.com/x/y#abcdef"
"#;
        let p = parse(Kind::CargoLock, "Cargo.lock", t);
        assert_eq!(pairs(&p), vec![("serde".into(), "1.0.200".into())]);
        assert_eq!(p.skipped, 1);
    }

    #[test]
    fn npm_lock_v3_marks_dev_and_skips_links() {
        let t = r#"{"lockfileVersion":3,"packages":{
          "":{"name":"app"},
          "node_modules/lodash":{"version":"4.17.20","resolved":"https://registry.npmjs.org/lodash/-/lodash-4.17.20.tgz"},
          "node_modules/@scope/dev-tool":{"version":"1.0.0","dev":true,"resolved":"https://registry.npmjs.org/x.tgz"},
          "node_modules/a/node_modules/nested":{"version":"2.0.0","resolved":"https://registry.npmjs.org/n.tgz"},
          "node_modules/ws":{"resolved":"../ws","link":true}}}"#;
        let p = parse(Kind::NpmLock, "package-lock.json", t);
        assert!(has(&p, "lodash", "4.17.20"));
        assert!(has(&p, "@scope/dev-tool", "1.0.0"));
        assert!(has(&p, "nested", "2.0.0"));
        assert_eq!(p.deps.len(), 3);
        assert_eq!(p.deps.iter().find(|d| d.name == "@scope/dev-tool").unwrap().dev, Some(true));
        assert_eq!(p.deps.iter().find(|d| d.name == "lodash").unwrap().dev, Some(false));
    }

    #[test]
    fn npm_lock_v1_recurses() {
        let t = r#"{"lockfileVersion":1,"dependencies":{"a":{"version":"1.0.0","dependencies":{"b":{"version":"2.0.0","dev":true}}}}}"#;
        let p = parse(Kind::NpmLock, "package-lock.json", t);
        assert!(has(&p, "a", "1.0.0") && has(&p, "b", "2.0.0"));
    }

    #[test]
    fn yarn_classic_and_berry() {
        let classic = "# yarn lockfile v1\n\nlodash@^4.17.0, lodash@^4.17.20:\n  version \"4.17.21\"\n  resolved \"x\"\n\n\"@babel/core@^7.0.0\":\n  version \"7.20.0\"\n";
        let p = parse(Kind::YarnLock, "yarn.lock", classic);
        assert_eq!(pairs(&p), vec![("@babel/core".into(), "7.20.0".into()), ("lodash".into(), "4.17.21".into())]);
        let berry = "__metadata:\n  version: 6\n\n\"left-pad@npm:^1.3.0\":\n  version: 1.3.0\n  resolution: \"left-pad@npm:1.3.0\"\n\n\"app@workspace:.\":\n  version: 0.0.0-use.local\n";
        let p = parse(Kind::YarnLock, "yarn.lock", berry);
        assert_eq!(pairs(&p), vec![("left-pad".into(), "1.3.0".into())]);
    }

    #[test]
    fn pnpm_v6_v9_and_v5_keys() {
        let t = "lockfileVersion: '6.0'\n\nimporters:\n  .:\n    dependencies:\n      x:\n        version: 1.0.0\n\npackages:\n\n  /lodash@4.17.21:\n    resolution: {integrity: sha}\n    dev: false\n\n  /@types/node@20.1.0(peer@1.0.0):\n    dev: true\n\n  '@scope/pkg@2.0.0':\n    engines: {node: '>=18'}\n\n  /old/1.2.3_react@16:\n    dev: false\n\nsnapshots:\n  foo@1.0.0:\n    dependencies: {}\n";
        let p = parse(Kind::PnpmLock, "pnpm-lock.yaml", t);
        assert!(has(&p, "lodash", "4.17.21"));
        assert!(has(&p, "@types/node", "20.1.0"));
        assert!(has(&p, "@scope/pkg", "2.0.0"));
        assert!(has(&p, "old", "1.2.3"));
        assert!(!p.deps.iter().any(|d| d.name == "foo"), "snapshots are not packages");
        assert_eq!(p.deps.iter().find(|d| d.name == "@types/node").unwrap().dev, Some(true));
    }

    #[test]
    fn python_requirements_pipenv_and_poetry() {
        let t = "# comment\nDjango==3.2.1  # pinned\nrequests[security]==2.25.0 ; python_version > '3'\nflask>=2.0\n-r base.txt\ngit+https://x/y.git#egg=y\nnumpy===1.21.0\n";
        let p = parse(Kind::Requirements, "requirements-dev.txt", t);
        assert_eq!(pairs(&p), vec![("Django".into(), "3.2.1".into()), ("numpy".into(), "1.21.0".into()), ("requests".into(), "2.25.0".into())]);
        assert_eq!(p.skipped, 1);
        assert!(p.deps.iter().all(|d| d.dev == Some(true)));

        let pip = r#"{"default":{"flask":{"version":"==2.0.1"}},"develop":{"pytest":{"version":"==7.0.0"}}}"#;
        let p = parse(Kind::PipfileLock, "Pipfile.lock", pip);
        assert!(has(&p, "flask", "2.0.1") && has(&p, "pytest", "7.0.0"));

        let poetry = "[[package]]\nname = \"requests\"\nversion = \"2.28.0\"\ngroups = [\"main\"]\n\n[[package]]\nname = \"pytest\"\nversion = \"7.1.0\"\ngroups = [\"dev\"]\n\n[package.dependencies]\nx = \"*\"\n\n[metadata]\nlock-version = \"2.1\"\n";
        let p = parse(Kind::PythonTomlLock, "poetry.lock", poetry);
        assert_eq!(p.deps.iter().find(|d| d.name == "pytest").unwrap().dev, Some(true));
        assert_eq!(p.deps.iter().find(|d| d.name == "requests").unwrap().dev, Some(false));

        let uv = "[[package]]\nname = \"app\"\nversion = \"0.1.0\"\nsource = { editable = \".\" }\n\n[[package]]\nname = \"idna\"\nversion = \"3.4\"\nsource = { registry = \"https://pypi.org/simple\" }\n";
        let p = parse(Kind::PythonTomlLock, "uv.lock", uv);
        assert_eq!(pairs(&p), vec![("idna".into(), "3.4".into())]);
    }

    #[test]
    fn composer_gemfile_and_go() {
        let c = r#"{"packages":[{"name":"monolog/monolog","version":"v2.0.0"}],"packages-dev":[{"name":"phpunit/phpunit","version":"9.5.0"},{"name":"x/y","version":"dev-main"}]}"#;
        let p = parse(Kind::ComposerLock, "composer.lock", c);
        assert!(has(&p, "monolog/monolog", "2.0.0"));
        assert_eq!(p.deps.iter().find(|d| d.name == "phpunit/phpunit").unwrap().dev, Some(true));
        assert_eq!(p.skipped, 1);

        let g = "GEM\n  remote: https://rubygems.org/\n  specs:\n    rails (6.1.0)\n      actionpack (= 6.1.0)\n    nokogiri (1.13.0-x86_64-linux)\n\nPLATFORMS\n  ruby\n\nDEPENDENCIES\n  rails\n";
        let p = parse(Kind::GemfileLock, "Gemfile.lock", g);
        assert_eq!(pairs(&p), vec![("nokogiri".into(), "1.13.0".into()), ("rails".into(), "6.1.0".into())]);

        let m = "module x\n\ngo 1.21\n\ntoolchain go1.21.5\n\nrequire (\n\tgithub.com/gin-gonic/gin v1.9.0\n\tgolang.org/x/net v0.0.0-20210405180319-a5a99cb37ef4 // indirect\n)\n\nrequire github.com/pkg/errors v0.9.1\n";
        let p = parse(Kind::GoMod, "go.mod", m);
        assert!(has(&p, "github.com/gin-gonic/gin", "1.9.0"));
        assert!(has(&p, "github.com/pkg/errors", "0.9.1"));
        assert!(has(&p, "stdlib", "1.21.5"));
        assert_eq!(p.skipped, 1, "pseudo-versions cannot be matched");
    }

    #[test]
    fn jvm_manifests() {
        let pom = "<project><properties><log4j.version>2.14.1</log4j.version></properties><dependencies>\n<dependency><groupId>org.apache.logging.log4j</groupId><artifactId>log4j-core</artifactId><version>${log4j.version}</version></dependency>\n<dependency><groupId>junit</groupId><artifactId>junit</artifactId><version>4.13</version><scope>test</scope></dependency>\n<dependency><groupId>a</groupId><artifactId>managed</artifactId></dependency>\n</dependencies></project>";
        let p = parse(Kind::PomXml, "pom.xml", pom);
        assert!(has(&p, "org.apache.logging.log4j:log4j-core", "2.14.1"));
        assert_eq!(p.deps.iter().find(|d| d.name == "junit:junit").unwrap().dev, Some(true));
        assert_eq!(p.skipped, 1);

        let lock = "# comment\ncom.google.guava:guava:31.0-jre=compileClasspath,runtimeClasspath\norg.junit:junit:5.8=testCompileClasspath\nempty=annotationProcessor\n";
        let p = parse(Kind::GradleLockfile, "gradle.lockfile", lock);
        assert_eq!(p.deps.len(), 2);
        assert_eq!(p.deps.iter().find(|d| d.name == "org.junit:junit").unwrap().dev, Some(true));

        let gradle = "dependencies {\n  implementation 'com.squareup.okhttp3:okhttp:4.9.0'\n  testImplementation(\"junit:junit:4.13.2\")\n  api \"x:y:1.+\"\n  implementation \"a:b:$ver\"\n}\n";
        let p = parse(Kind::GradleBuild, "build.gradle.kts", gradle);
        assert!(has(&p, "com.squareup.okhttp3:okhttp", "4.9.0"));
        assert!(has(&p, "junit:junit", "4.13.2"));
        assert_eq!(p.deps.len(), 2);
        assert_eq!(p.skipped, 1);

        let cat = "[versions]\nkotlin = \"1.9.0\"\nokhttp = \"4.9.0\"\n\n[libraries]\nokhttp = { module = \"com.squareup.okhttp3:okhttp\", version.ref = \"okhttp\" }\ngson = { group = \"com.google.code.gson\", name = \"gson\", version = \"2.8.6\" }\n\n[plugins]\nx = { id = \"y\", version.ref = \"kotlin\" }\n";
        let p = parse(Kind::GradleCatalog, "libs.versions.toml", cat);
        assert!(has(&p, "com.squareup.okhttp3:okhttp", "4.9.0"));
        assert!(has(&p, "com.google.code.gson:gson", "2.8.6"));

        let sbt = "scalaVersion := \"2.12.18\"\nlibraryDependencies += \"com.typesafe.akka\" %% \"akka-actor\" % \"2.6.0\"\nlibraryDependencies += \"org.scalatest\" %% \"scalatest\" % \"3.2.0\" % Test\nlibraryDependencies += \"org.slf4j\" % \"slf4j-api\" % \"1.7.30\"\n";
        let p = parse(Kind::Sbt, "build.sbt", sbt);
        assert!(has(&p, "com.typesafe.akka:akka-actor_2.12", "2.6.0"));
        assert!(has(&p, "org.slf4j:slf4j-api", "1.7.30"));
        assert_eq!(p.deps.iter().find(|d| d.name.contains("scalatest")).unwrap().dev, Some(true));

        let clj = "(defproject app \"0.1\" :dependencies [[org.clojure/clojure \"1.10.0\"] [ring \"1.8.0\"]])";
        let p = parse(Kind::Leiningen, "project.clj", clj);
        assert!(has(&p, "org.clojure:clojure", "1.10.0") && has(&p, "ring:ring", "1.8.0"));
        let edn = "{:deps {org.clojure/clojure {:mvn/version \"1.11.1\"} medley/medley {:mvn/version \"1.4.0\"}}}";
        let p = parse(Kind::DepsEdn, "deps.edn", edn);
        assert!(has(&p, "org.clojure:clojure", "1.11.1") && has(&p, "medley:medley", "1.4.0"));
    }

    #[test]
    fn dotnet_manifests() {
        let cs = r#"<Project><ItemGroup>
          <PackageReference Include="Newtonsoft.Json" Version="12.0.1" />
          <PackageReference Version="6.0.0" Include="Serilog" PrivateAssets="all"/>
          <PackageReference Include="Floating" Version="1.*" />
          <PackageReference Include="NoVersion" />
        </ItemGroup></Project>"#;
        let p = parse(Kind::Csproj, "App.csproj", cs);
        assert!(has(&p, "Newtonsoft.Json", "12.0.1"));
        assert_eq!(p.deps.iter().find(|d| d.name == "Serilog").unwrap().dev, Some(true));
        assert_eq!(p.skipped, 2);

        let lock = r#"{"version":1,"dependencies":{"net6.0":{"Newtonsoft.Json":{"type":"Direct","resolved":"13.0.1"},"MyProj":{"type":"Project"}}}}"#;
        let p = parse(Kind::NugetLock, "packages.lock.json", lock);
        assert_eq!(pairs(&p), vec![("Newtonsoft.Json".into(), "13.0.1".into())]);

        let cfg = r#"<packages><package id="log4net" version="2.0.8" targetFramework="net48" /></packages>"#;
        assert!(has(&parse(Kind::PackagesConfig, "packages.config", cfg), "log4net", "2.0.8"));

        let paket = "NUGET\n  remote: https://api.nuget.org/v3/index.json\n    FSharp.Core (6.0.1)\n      System.Memory (>= 4.5)\nGITHUB\n  remote: x/y\n    file.fs (abc)\n";
        let p = parse(Kind::PaketLock, "paket.lock", paket);
        assert_eq!(pairs(&p), vec![("FSharp.Core".into(), "6.0.1".into())]);
    }

    #[test]
    fn other_ecosystems() {
        let pub_ = "packages:\n  http:\n    dependency: \"direct main\"\n    description:\n      name: http\n    source: hosted\n    version: \"0.13.0\"\n  lints:\n    dependency: \"direct dev\"\n    source: hosted\n    version: \"2.0.0\"\n  mylocal:\n    dependency: \"direct main\"\n    source: path\n    version: \"1.0.0\"\nsdks:\n  dart: \">=2.17.0\"\n";
        let p = parse(Kind::PubspecLock, "pubspec.lock", pub_);
        assert_eq!(pairs(&p), vec![("http".into(), "0.13.0".into()), ("lints".into(), "2.0.0".into())]);
        assert_eq!(p.deps.iter().find(|d| d.name == "lints").unwrap().dev, Some(true));
        assert_eq!(p.skipped, 1);

        let mix = "%{\n  \"plug\": {:hex, :plug, \"1.14.0\", \"sha\", [:mix], [], \"hexpm\", \"sha\"},\n  \"git_dep\": {:git, \"https://x\", \"abc\", []},\n}";
        assert_eq!(pairs(&parse(Kind::MixLock, "mix.lock", mix)), vec![("plug".into(), "1.14.0".into())]);
        let rebar = "[{<<\"cowboy\">>,{pkg,<<\"cowboy\">>,<<\"2.9.0\">>},0}].";
        assert!(has(&parse(Kind::RebarLock, "rebar.lock", rebar), "cowboy", "2.9.0"));

        let cabal = "active-repositories: hackage.haskell.org\nconstraints: any.aeson ==2.0.3.0,\n             any.text ==1.2.5.0";
        let p = parse(Kind::CabalFreeze, "cabal.project.freeze", cabal);
        assert!(has(&p, "aeson", "2.0.3.0") && has(&p, "text", "1.2.5.0"));
        let stack = "packages:\n- completed:\n    hackage: aeson-2.0.3.0@sha256:abc,1234\n    pantry-tree: {}\n";
        assert!(has(&parse(Kind::StackLock, "stack.yaml.lock", stack), "aeson", "2.0.3.0"));

        let renv = r#"{"Packages":{"jsonlite":{"Package":"jsonlite","Version":"1.8.0","Source":"Repository"},"Biobase":{"Version":"2.50.0","Source":"Bioconductor"},"mine":{"Version":"0.1","Source":"GitHub"}}}"#;
        let p = parse(Kind::RenvLock, "renv.lock", renv);
        assert!(p.deps.iter().any(|d| d.ecosystem == "CRAN" && d.name == "jsonlite"));
        assert!(p.deps.iter().any(|d| d.ecosystem == "Bioconductor" && d.name == "Biobase"));
        assert_eq!(p.skipped, 1);

        let swift3 = r#"{"pins":[{"identity":"swift-nio","location":"https://github.com/apple/swift-nio.git","state":{"revision":"x","version":"2.40.0"}},{"identity":"b","location":"git@github.com:o/b.git","state":{"branch":"main"}}],"version":2}"#;
        let p = parse(Kind::SwiftResolved, "Package.resolved", swift3);
        assert_eq!(pairs(&p), vec![("github.com/apple/swift-nio".into(), "2.40.0".into())]);
        assert_eq!(p.skipped, 1);
        let swift1 = r#"{"object":{"pins":[{"package":"X","repositoryURL":"https://github.com/o/x.git","state":{"version":"1.0.0"}}]},"version":1}"#;
        assert!(has(&parse(Kind::SwiftResolved, "Package.resolved", swift1), "github.com/o/x", "1.0.0"));

        let conan = r#"{"version":"0.5","requires":["zlib/1.2.11#abc%123"],"build_requires":["cmake/3.20.0#d"]}"#;
        let p = parse(Kind::ConanLock, "conan.lock", conan);
        assert!(has(&p, "zlib", "1.2.11") && has(&p, "cmake", "3.20.0"));
        let txt = "[requires]\nopenssl/1.1.1k\nboost/[>=1.70]\n\n[tool_requires]\ncmake/3.22.0\n";
        let p = parse(Kind::ConanTxt, "conanfile.txt", txt);
        assert!(has(&p, "openssl", "1.1.1k") && has(&p, "cmake", "3.22.0"));
        assert_eq!(p.skipped, 1);

        let julia = "julia_version = \"1.9.0\"\n\n[[deps.JSON]]\nuuid = \"x\"\nversion = \"0.21.3\"\n\n[[deps.Dates]]\nuuid = \"y\"\n";
        assert_eq!(pairs(&parse(Kind::JuliaManifest, "Manifest.toml", julia)), vec![("JSON".into(), "0.21.3".into())]);
    }

    #[test]
    fn sbom_purls_become_dependencies() {
        let cdx = r#"{"bomFormat":"CycloneDX","components":[
          {"purl":"pkg:npm/%40scope/name@1.2.3","scope":"required"},
          {"purl":"pkg:maven/org.apache.logging.log4j/log4j-core@2.14.1?type=jar"},
          {"purl":"pkg:pypi/Django@3.2.1","components":[{"purl":"pkg:golang/github.com/gin-gonic/gin@v1.9.0"}]},
          {"purl":"pkg:deb/debian/openssl@1.1"},
          {"name":"no-purl"}]}"#;
        let p = parse(Kind::Sbom, "bom.json", cdx);
        assert!(has(&p, "@scope/name", "1.2.3"));
        assert!(has(&p, "org.apache.logging.log4j:log4j-core", "2.14.1"));
        assert!(has(&p, "Django", "3.2.1"));
        assert!(has(&p, "github.com/gin-gonic/gin", "1.9.0"));
        assert_eq!(p.skipped, 1, "deb packages have no feed here");
        let spdx = r#"{"packages":[{"externalRefs":[{"referenceType":"purl","referenceLocator":"pkg:cargo/serde@1.0.200"},{"referenceType":"cpe23Type","referenceLocator":"x"}]}]}"#;
        assert!(has(&parse(Kind::Sbom, "app.spdx.json", spdx), "serde", "1.0.200"));
        assert_eq!(kind_of(Path::new("a/app.cdx.json")), Some(Kind::Sbom));
        assert_eq!(kind_of(Path::new("a/package.json")), None);
    }

    #[test]
    fn github_workflows_pin_only_full_release_tags() {
        let wf = "jobs:\n  b:\n    steps:\n      - uses: actions/checkout@v4\n      - uses: tj-actions/changed-files@v45.0.7\n      - uses: owner/repo/sub/path@v1.2.3\n      - uses: actions/cache@0123456789abcdef0123456789abcdef01234567 # v4\n      - uses: ./local\n      - uses: docker://alpine:3\n";
        let p = parse(Kind::GithubWorkflow, "ci.yml", wf);
        assert_eq!(pairs(&p), vec![("owner/repo".into(), "1.2.3".into()), ("tj-actions/changed-files".into(), "45.0.7".into())]);
        assert_eq!(p.skipped, 2);
        assert_eq!(kind_of(Path::new("repo/.github/workflows/ci.yml")), Some(Kind::GithubWorkflow));
        assert_eq!(kind_of(Path::new("repo/docker-compose.yml")), None);
    }

    #[test]
    fn dockerfile_installs_and_go_base_image_are_read() {
        let df = r#"# comment
FROM golang:1.21.5-alpine AS build
RUN pip install --no-cache-dir -r req.txt flask==2.0.1 "requests[socks]==2.25.0" numpy && \
    pip3 install -i https://idx.example/simple django==3.2.1 ; python -m pip install pyyaml==5.3
RUN npm install -g lodash@4.17.20 @scope/pkg@1.2.3 express@^4 left-pad
RUN yarn add minimist@1.2.5 && gem install rails -v 6.1.0 && cargo install ripgrep --version 13.0.0
RUN go install golang.org/x/tools/cmd/goimports@v0.1.0 github.com/x/y@latest
RUN ["pip", "install", "ignored==1.0"]
FROM golang:1.22
RUN pip install pinned==$VERSION
"#;
        let p = parse(Kind::Dockerfile, "Dockerfile", df);
        let got = pairs(&p);
        for (n, v) in [
            ("stdlib", "1.21.5"), ("flask", "2.0.1"), ("requests", "2.25.0"), ("django", "3.2.1"), ("pyyaml", "5.3"),
            ("lodash", "4.17.20"), ("@scope/pkg", "1.2.3"), ("minimist", "1.2.5"), ("rails", "6.1.0"),
            ("ripgrep", "13.0.0"), ("golang.org/x/tools/cmd/goimports", "0.1.0"),
        ] {
            assert!(got.contains(&(n.to_string(), v.to_string())), "{n}@{v} missing from {got:?}");
        }
        assert!(!got.iter().any(|(n, _)| n == "ignored" || n == "pinned" || n == "express" || n == "numpy"));
        // numpy, express@^4, left-pad, github.com/x/y@latest, golang:1.22 and pinned==$VERSION cannot be judged.
        assert_eq!(p.skipped, 6, "{p:?}");
        assert_eq!(kind_of(Path::new("svc/Dockerfile")), Some(Kind::Dockerfile));
        assert_eq!(kind_of(Path::new("svc/api.Dockerfile")), Some(Kind::Dockerfile));
    }

    #[test]
    fn bun_lock_text_format() {
        let t = r#"{"lockfileVersion":1,"packages":{"left-pad":["left-pad@1.3.0","",{},"sha"],"@types/node":["@types/node@20.1.0","",{},"sha"]}}"#;
        let p = parse(Kind::BunLock, "bun.lock", t);
        assert!(has(&p, "left-pad", "1.3.0") && has(&p, "@types/node", "20.1.0"));
    }

    #[test]
    fn garbage_input_never_panics() {
        for kind in [
            Kind::NpmLock, Kind::YarnLock, Kind::PnpmLock, Kind::PipfileLock, Kind::ComposerLock, Kind::NugetLock,
            Kind::RenvLock, Kind::SwiftResolved, Kind::ConanLock, Kind::PomXml, Kind::GradleCatalog, Kind::JuliaManifest,
        ] {
            for junk in ["", "{", "\u{0}\u{1}\u{2}", "[[package]]\nname", "<<<>>>${", "packages:\n  :\n    version"] {
                let _ = parse(kind, "x", junk);
            }
        }
    }
}
