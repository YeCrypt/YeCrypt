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
}
