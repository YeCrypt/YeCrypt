//! A forgiving version comparator shared by every ecosystem.
//!
//! Real version schemes differ (SemVer, PEP 440, Maven, NuGet, RubyGems, PVP...), but advisories
//! only need "is this version before that one", and the schemes agree on the common cases:
//! dotted numbers, with pre-release words (`alpha`, `beta`, `rc`, `dev`, `snapshot`) ordered below
//! the release and post-release words (`post`, `sp`, `patch`) above it.

use std::cmp::Ordering;

#[derive(Debug, Clone, PartialEq, Eq)]
enum Token {
    Num(u128),
    Word(String),
}

/// Where a word sorts relative to the plain release: negative is before it, 0 is the release
/// itself, positive is after it.
fn word_rank(w: &str) -> i32 {
    match w {
        "dev" | "snapshot" | "nightly" => -6,
        "alpha" | "a" => -5,
        "beta" | "b" => -4,
        "milestone" | "m" => -3,
        "rc" | "cr" | "c" | "pre" | "preview" => -2,
        "" | "final" | "ga" | "release" | "stable" | "r" => 0,
        "sp" | "post" | "patch" | "p" | "rev" | "update" => 1,
        // Anything else after a dash is a pre-release label in SemVer terms.
        _ => -1,
    }
}

fn tokenize(version: &str) -> Vec<Token> {
    let v = version.trim();
    let v = v.strip_prefix(['v', 'V']).unwrap_or(v);
    // Build metadata (`+build5`, `+incompatible`) never affects ordering.
    let v = v.split('+').next().unwrap_or(v);
    let mut out = Vec::new();
    let mut cur = String::new();
    let mut cur_is_digit = false;
    let flush = |cur: &mut String, is_digit: bool, out: &mut Vec<Token>| {
        if cur.is_empty() {
            return;
        }
        if is_digit {
            out.push(Token::Num(cur.parse::<u128>().unwrap_or(u128::MAX)));
        } else {
            out.push(Token::Word(cur.to_ascii_lowercase()));
        }
        cur.clear();
    };
    for ch in v.chars() {
        if ch.is_ascii_alphanumeric() {
            let d = ch.is_ascii_digit();
            if !cur.is_empty() && d != cur_is_digit {
                flush(&mut cur, cur_is_digit, &mut out);
            }
            cur_is_digit = d;
            cur.push(ch);
        } else {
            flush(&mut cur, cur_is_digit, &mut out);
        }
    }
    flush(&mut cur, cur_is_digit, &mut out);
    out
}

/// What a token that has no counterpart on the other side means for the ordering.
/// `Equal` means "keep comparing".
fn against_missing(t: &Token) -> Ordering {
    match t {
        Token::Num(0) => Ordering::Equal,
        Token::Num(_) => Ordering::Greater,
        Token::Word(w) => word_rank(w).cmp(&0),
    }
}

pub fn compare(a: &str, b: &str) -> Ordering {
    let (ta, tb) = (tokenize(a), tokenize(b));
    for i in 0..ta.len().max(tb.len()) {
        let ord = match (ta.get(i), tb.get(i)) {
            (None, None) => Ordering::Equal,
            (Some(x), None) => against_missing(x),
            (None, Some(y)) => against_missing(y).reverse(),
            (Some(Token::Num(x)), Some(Token::Num(y))) => x.cmp(y),
            (Some(Token::Word(x)), Some(Token::Word(y))) => {
                word_rank(x).cmp(&word_rank(y)).then_with(|| x.cmp(y))
            }
            // A number against a label: `1.0.1` is after `1.0.rc1`, but `1.0.post1` is after `1.0.1`.
            (Some(Token::Num(_)), Some(Token::Word(w))) => {
                if word_rank(w) > 0 { Ordering::Less } else { Ordering::Greater }
            }
            (Some(Token::Word(w)), Some(Token::Num(_))) => {
                if word_rank(w) > 0 { Ordering::Greater } else { Ordering::Less }
            }
        };
        if ord != Ordering::Equal {
            return ord;
        }
    }
    Ordering::Equal
}

// ───── exact schemes ─────

/// Strict SemVer 2.0 precedence (also fine for NuGet's four-part versions). `None` when either side
/// does not look like SemVer, so the caller can fall back to the forgiving comparison.
fn semver_cmp(a: &str, b: &str) -> Option<Ordering> {
    struct Sv {
        core: Vec<u128>,
        pre: Vec<String>,
    }
    fn parse(v: &str) -> Option<Sv> {
        let v = v.trim();
        let v = v.strip_prefix(['v', 'V']).unwrap_or(v);
        let v = v.split('+').next()?;
        let (core, pre) = match v.split_once('-') {
            Some((c, p)) => (c, Some(p)),
            None => (v, None),
        };
        let core: Option<Vec<u128>> = core.split('.').map(|p| p.parse::<u128>().ok()).collect();
        let core = core.filter(|c| !c.is_empty() && c.len() <= 4)?;
        let pre = match pre {
            Some("") => return None,
            Some(p) => p.split('.').map(|x| x.to_ascii_lowercase()).collect(),
            None => Vec::new(),
        };
        Some(Sv { core, pre })
    }
    let (x, y) = (parse(a)?, parse(b)?);
    for i in 0..x.core.len().max(y.core.len()) {
        let o = x.core.get(i).unwrap_or(&0).cmp(y.core.get(i).unwrap_or(&0));
        if o != Ordering::Equal {
            return Some(o);
        }
    }
    // A version without a pre-release is greater than the same version with one.
    match (x.pre.is_empty(), y.pre.is_empty()) {
        (true, true) => return Some(Ordering::Equal),
        (true, false) => return Some(Ordering::Greater),
        (false, true) => return Some(Ordering::Less),
        _ => {}
    }
    for i in 0..x.pre.len().max(y.pre.len()) {
        let o = match (x.pre.get(i), y.pre.get(i)) {
            (None, Some(_)) => Ordering::Less,
            (Some(_), None) => Ordering::Greater,
            (Some(p), Some(q)) => match (p.parse::<u128>(), q.parse::<u128>()) {
                (Ok(m), Ok(n)) => m.cmp(&n),
                (Ok(_), Err(_)) => Ordering::Less,
                (Err(_), Ok(_)) => Ordering::Greater,
                (Err(_), Err(_)) => p.cmp(q),
            },
            (None, None) => Ordering::Equal,
        };
        if o != Ordering::Equal {
            return Some(o);
        }
    }
    Some(Ordering::Equal)
}

/// PEP 440 ordering: epoch, release, then dev < alpha < beta < rc < final < post.
fn pep440_cmp(a: &str, b: &str) -> Option<Ordering> {
    static RE: std::sync::LazyLock<regex::Regex> = std::sync::LazyLock::new(|| {
        regex::Regex::new(
            r"^v?(?:(\d+)!)?(\d+(?:\.\d+)*)(?:[-_.]?(a|alpha|b|beta|c|rc|pre|preview)[-_.]?(\d*))?(?:(?:-(\d+))|(?:[-_.]?(post|rev|r)[-_.]?(\d*)))?(?:[-_.]?(dev)[-_.]?(\d*))?(?:\+[a-z0-9._\-]+)?$",
        )
        .expect("static pattern")
    });
    type Key = (u128, Vec<u128>, (i8, u128), u128, u128);
    fn key(v: &str) -> Option<Key> {
        let lower = v.trim().to_ascii_lowercase();
        let c = RE.captures(&lower)?;
        let num = |m: Option<regex::Match<'_>>| m.and_then(|m| m.as_str().parse::<u128>().ok()).unwrap_or(0);
        let epoch = num(c.get(1));
        let mut release: Vec<u128> = c[2].split('.').map(|p| p.parse().unwrap_or(u128::MAX)).collect();
        while release.len() > 1 && release.last() == Some(&0) {
            release.pop();
        }
        let has_pre = c.get(3).is_some();
        let has_post = c.get(5).is_some() || c.get(6).is_some();
        let has_dev = c.get(8).is_some();
        let pre = match c.get(3).map(|m| m.as_str()) {
            Some("a" | "alpha") => (0, num(c.get(4))),
            Some("b" | "beta") => (1, num(c.get(4))),
            Some(_) => (2, num(c.get(4))),
            // `1.0.dev1` sorts before `1.0a1`; a plain release after every pre-release.
            None if has_dev && !has_post => (-1, 0),
            None => (3, 0),
        };
        let post = if has_post { 1 + num(c.get(5)).max(num(c.get(7))) } else { 0 };
        let dev = if has_dev { num(c.get(9)) } else { u128::MAX };
        let _ = has_pre;
        Some((epoch, release, pre, post, dev))
    }
    Some(key(a)?.cmp(&key(b)?))
}

// ───── Linux distributions ─────

fn dpkg_order(c: Option<u8>) -> i32 {
    match c {
        None => 0,
        Some(c) if c.is_ascii_digit() => 0,
        Some(c) if c.is_ascii_alphabetic() => c as i32,
        Some(b'~') => -1,
        Some(c) => c as i32 + 256,
    }
}

/// dpkg's comparison of one version part (upstream version or Debian revision).
fn dpkg_part(a: &[u8], b: &[u8]) -> Ordering {
    let (mut i, mut j) = (0usize, 0usize);
    while i < a.len() || j < b.len() {
        let mut first_diff = 0i32;
        while (i < a.len() && !a[i].is_ascii_digit()) || (j < b.len() && !b[j].is_ascii_digit()) {
            let (ac, bc) = (dpkg_order(a.get(i).copied()), dpkg_order(b.get(j).copied()));
            if ac != bc {
                return ac.cmp(&bc);
            }
            i += 1;
            j += 1;
        }
        while i < a.len() && a[i] == b'0' {
            i += 1;
        }
        while j < b.len() && b[j] == b'0' {
            j += 1;
        }
        while i < a.len() && a[i].is_ascii_digit() && j < b.len() && b[j].is_ascii_digit() {
            if first_diff == 0 {
                first_diff = a[i] as i32 - b[j] as i32;
            }
            i += 1;
            j += 1;
        }
        if i < a.len() && a[i].is_ascii_digit() {
            return Ordering::Greater;
        }
        if j < b.len() && b[j].is_ascii_digit() {
            return Ordering::Less;
        }
        if first_diff != 0 {
            return first_diff.cmp(&0);
        }
    }
    Ordering::Equal
}

/// Debian and Ubuntu: `[epoch:]upstream[-revision]`.
pub fn dpkg_cmp(a: &str, b: &str) -> Ordering {
    fn split(v: &str) -> (u64, &str, &str) {
        let v = v.trim();
        let (epoch, rest) = match v.split_once(':') {
            Some((e, r)) if !e.is_empty() && e.bytes().all(|c| c.is_ascii_digit()) => (e.parse().unwrap_or(0), r),
            _ => (0, v),
        };
        match rest.rsplit_once('-') {
            Some((u, r)) => (epoch, u, r),
            None => (epoch, rest, ""),
        }
    }
    let ((ea, ua, ra), (eb, ub, rb)) = (split(a), split(b));
    ea.cmp(&eb).then_with(|| dpkg_part(ua.as_bytes(), ub.as_bytes())).then_with(|| dpkg_part(ra.as_bytes(), rb.as_bytes()))
}

/// Alpine: `1.2.3a_rc1-r4`. Numbers, an optional letter, `_suffix[N]` parts, then the `-rN` revision.
pub fn apk_cmp(a: &str, b: &str) -> Ordering {
    struct V {
        nums: Vec<u64>,
        letter: u8,
        suffixes: Vec<(i32, u64)>,
        rev: u64,
    }
    fn rank(s: &str) -> i32 {
        match s {
            "alpha" => -4,
            "beta" => -3,
            "pre" => -2,
            "rc" => -1,
            "cvs" => 1,
            "svn" => 2,
            "git" => 3,
            "hg" => 4,
            "p" => 5,
            _ => 0,
        }
    }
    fn parse(v: &str) -> V {
        let v = v.trim();
        let (main, rev) = match v.rsplit_once("-r") {
            Some((m, r)) if !r.is_empty() && r.bytes().all(|c| c.is_ascii_digit()) => (m, r.parse().unwrap_or(0)),
            _ => (v, 0),
        };
        let mut parts = main.split('_');
        let head = parts.next().unwrap_or("");
        let letter = head.bytes().last().filter(|c| c.is_ascii_lowercase()).unwrap_or(0);
        let digits = if letter != 0 { &head[..head.len() - 1] } else { head };
        let nums = digits.split('.').map(|p| p.parse().unwrap_or(0)).collect();
        let suffixes = parts
            .map(|p| {
                let name: String = p.chars().take_while(|c| c.is_ascii_alphabetic()).collect();
                let n = p[name.len()..].parse().unwrap_or(0);
                (rank(&name), n)
            })
            .collect();
        V { nums, letter, suffixes, rev }
    }
    let (x, y) = (parse(a), parse(b));
    for i in 0..x.nums.len().max(y.nums.len()) {
        // A missing component sorts before any present one: 1.0 < 1.0.1
        let o = match (x.nums.get(i), y.nums.get(i)) {
            (Some(p), Some(q)) => p.cmp(q),
            (Some(_), None) => Ordering::Greater,
            (None, Some(_)) => Ordering::Less,
            (None, None) => Ordering::Equal,
        };
        if o != Ordering::Equal {
            return o;
        }
    }
    x.letter
        .cmp(&y.letter)
        .then_with(|| {
            for i in 0..x.suffixes.len().max(y.suffixes.len()) {
                let o = x.suffixes.get(i).unwrap_or(&(0, 0)).cmp(y.suffixes.get(i).unwrap_or(&(0, 0)));
                if o != Ordering::Equal {
                    return o;
                }
            }
            Ordering::Equal
        })
        .then(x.rev.cmp(&y.rev))
}

/// Compares two versions the way `ecosystem` orders them, falling back to the forgiving comparison
/// when a version does not fit the ecosystem's scheme.
pub fn compare_in(ecosystem: &str, a: &str, b: &str) -> Ordering {
    let exact = match ecosystem {
        "PyPI" => pep440_cmp(a, b),
        "Debian" | "Ubuntu" => Some(dpkg_cmp(a, b)),
        "Alpine" => Some(apk_cmp(a, b)),
        "npm" | "crates.io" | "Go" | "Pub" | "Hex" | "Julia" | "SwiftURL" | "NuGet" | "ConanCenter" | "GitHub Actions" => {
            semver_cmp(a, b)
        }
        _ => None,
    };
    exact.unwrap_or_else(|| compare(a, b))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::cmp::Ordering::*;

    #[test]
    fn plain_numbers() {
        assert_eq!(compare("1.2.3", "1.2.3"), Equal);
        assert_eq!(compare("1.2.3", "1.2.10"), Less);
        assert_eq!(compare("2.0.0", "1.99.99"), Greater);
        assert_eq!(compare("1.0", "1.0.0"), Equal);
        assert_eq!(compare("1.0.0.1", "1.0"), Greater);
    }

    #[test]
    fn prefix_and_build_metadata_are_ignored() {
        assert_eq!(compare("v1.2.3", "1.2.3"), Equal);
        assert_eq!(compare("2.0.0+incompatible", "2.0.0"), Equal);
        assert_eq!(compare("1.0.0+build.7", "1.0.0+build.9"), Equal);
    }

    #[test]
    fn pre_releases_sort_before_the_release() {
        assert_eq!(compare("1.0.0-rc.1", "1.0.0"), Less);
        assert_eq!(compare("1.0.0-alpha", "1.0.0-beta"), Less);
        assert_eq!(compare("1.0.0-beta.2", "1.0.0-beta.10"), Less);
        assert_eq!(compare("1.0.0-rc.1", "1.0.0-beta.9"), Greater);
        assert_eq!(compare("1.0.0", "1.0.0-SNAPSHOT"), Greater);
        assert_eq!(compare("1.0.1", "1.0.0-rc1"), Greater);
    }

    #[test]
    fn python_style_labels() {
        assert_eq!(compare("1.0rc1", "1.0"), Less);
        assert_eq!(compare("1.0a1", "1.0b1"), Less);
        assert_eq!(compare("1.0.dev3", "1.0a1"), Less);
        assert_eq!(compare("1.0.post1", "1.0"), Greater);
        assert_eq!(compare("1.0.post1", "1.0.1"), Greater);
    }

    #[test]
    fn maven_style_labels() {
        assert_eq!(compare("2.17.1", "2.17.0"), Greater);
        assert_eq!(compare("5.3.0.RELEASE", "5.3.0"), Equal);
        assert_eq!(compare("1.0.Final", "1.0"), Equal);
        assert_eq!(compare("1.0-sp1", "1.0"), Greater);
    }

    #[test]
    fn huge_numbers_do_not_panic() {
        assert_eq!(compare("20190101010101", "20190101010102"), Less);
        assert_eq!(compare("99999999999999999999999999999999999999999999", "1"), Greater);
    }

    #[test]
    fn semver_precedence_follows_the_specification() {
        // The example chain from semver.org section 11.
        let chain = ["1.0.0-alpha", "1.0.0-alpha.1", "1.0.0-alpha.beta", "1.0.0-beta", "1.0.0-beta.2", "1.0.0-beta.11", "1.0.0-rc.1", "1.0.0"];
        for w in chain.windows(2) {
            assert_eq!(compare_in("npm", w[0], w[1]), Less, "{} < {}", w[0], w[1]);
            assert_eq!(compare_in("crates.io", w[1], w[0]), Greater);
        }
        assert_eq!(compare_in("npm", "1.0.0+a", "1.0.0+b"), Equal);
        assert_eq!(compare_in("Go", "v1.2.3", "1.2.3"), Equal);
        assert_eq!(compare_in("NuGet", "1.0.0.1", "1.0.0"), Greater);
        assert_eq!(compare_in("npm", "1.10.0", "1.9.0"), Greater);
    }

    #[test]
    fn dpkg_ordering_matches_debian_policy() {
        let chain = ["1.0~rc1", "1.0", "1.0-1", "1.0-1+deb12u1", "1.0-2", "1.0+b1", "1.0.1-1", "1:0.5-1"];
        for w in chain.windows(2) {
            assert_eq!(dpkg_cmp(w[0], w[1]), Less, "{} < {}", w[0], w[1]);
            assert_eq!(dpkg_cmp(w[1], w[0]), Greater);
        }
        assert_eq!(dpkg_cmp("1.0-1", "1.0-1"), Equal);
        assert_eq!(dpkg_cmp("0:1.0-1", "1.0-1"), Equal, "no epoch means epoch 0");
        assert_eq!(dpkg_cmp("3.0.11-1~deb12u1", "3.0.11-1~deb12u2"), Less);
        assert_eq!(dpkg_cmp("3.0.11-1~deb12u2", "3.0.11-1"), Less, "a tilde sorts before the plain revision");
        assert_eq!(dpkg_cmp("2.36-9+deb12u3", "2.36-9+deb12u10"), Less, "numbers compare as numbers");
        assert_eq!(dpkg_cmp("1.2a", "1.2.1"), Less, "letters sort before punctuation");
    }

    #[test]
    fn apk_ordering() {
        let chain = ["1.0_alpha1", "1.0_beta1", "1.0_rc1", "1.0", "1.0-r1", "1.0-r2", "1.0_p1", "1.0.1", "1.0.1a", "1.1", "1.10"];
        for w in chain.windows(2) {
            assert_eq!(apk_cmp(w[0], w[1]), Less, "{} < {}", w[0], w[1]);
        }
        assert_eq!(apk_cmp("3.1.4-r5", "3.1.4-r5"), Equal);
        assert_eq!(apk_cmp("3.1.4-r5", "3.1.4-r10"), Less);
        assert_eq!(apk_cmp("8.5.0-r0", "8.4.0-r9"), Greater);
        assert_eq!(compare_in("Alpine", "1.2.3-r1", "1.2.3-r2"), Less);
        assert_eq!(compare_in("Debian", "1.0~rc1", "1.0"), Less);
    }

    #[test]
    fn pep440_ordering() {
        let chain = ["1.0.dev1", "1.0a1", "1.0a2", "1.0b1", "1.0rc1", "1.0", "1.0.post1", "1.1.dev1", "1.1"];
        for w in chain.windows(2) {
            assert_eq!(compare_in("PyPI", w[0], w[1]), Less, "{} < {}", w[0], w[1]);
        }
        assert_eq!(compare_in("PyPI", "1.0", "1.0.0"), Equal);
        assert_eq!(compare_in("PyPI", "1!0.5", "9.9"), Greater, "an epoch outranks the release");
        assert_eq!(compare_in("PyPI", "2.0.0-rc.1", "2.0.0"), Less);
        assert_eq!(compare_in("PyPI", "1.0+local.1", "1.0"), Equal);
        assert_eq!(compare_in("PyPI", "1.0-1", "1.0"), Greater, "implicit post release");
    }

    #[test]
    fn unparseable_versions_fall_back_to_the_forgiving_comparison() {
        assert_eq!(compare_in("npm", "latest", "latest"), Equal);
        assert_eq!(compare_in("Maven", "5.3.0.RELEASE", "5.3.0"), Equal);
        assert_eq!(compare_in("RubyGems", "1.0.0.pre", "1.0.0"), Less);
    }
}
