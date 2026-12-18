//! Breached-password check against the free Pwned Passwords range API.
//!
//! Only the first 5 hex characters of a password's SHA-1 are sent (k-anonymity). The service
//! answers with every known hash suffix for that prefix, and the comparison happens here, so the
//! password and its full hash never leave the device. The API needs no key or account; the paid
//! Have I Been Pwned API is the e-mail breach search, which this does not use.
//!
//! Requests carry `Add-Padding: true`, so the response size does not hint at the prefix. Results
//! are cached in memory only for the life of the process; nothing about the checks is written to
//! disk.

use std::collections::HashMap;
use std::sync::Mutex;
use std::time::{Duration, Instant};

use sha1::{Digest, Sha1};

use crate::error::{Result, YeCryptError};

const RANGE_URL: &str = "https://api.pwnedpasswords.com/range/";
const CACHE_TTL: Duration = Duration::from_secs(24 * 60 * 60);
/// Give up after this many failed lookups in a row (offline, blocked, service down).
const MAX_CONSECUTIVE_FAILURES: usize = 3;

#[derive(Debug, Clone, Default)]
pub struct BreachOutcome {
    /// `(entry id, times seen in breaches)` for every password found in a breach.
    pub breached: Vec<(String, u64)>,
    /// Passwords whose range lookup succeeded.
    pub checked: usize,
    /// Passwords that could not be looked up. They are NOT reported as safe.
    pub failed: usize,
    pub error: Option<String>,
}

/// Uppercase SHA-1 of the password, split into the 5-character prefix and the 35-character suffix.
pub fn split_hash(password: &str) -> (String, String) {
    let hex = hex::encode_upper(Sha1::digest(password.as_bytes()));
    (hex[..5].to_string(), hex[5..].to_string())
}

/// Looks up `suffix` in a range response (`SUFFIX:COUNT` per line). Padding rows have a count of 0
/// and are ignored.
pub fn count_in_range(body: &str, suffix: &str) -> u64 {
    for line in body.lines() {
        let Some((s, c)) = line.trim().split_once(':') else {
            continue;
        };
        if s.eq_ignore_ascii_case(suffix) {
            return c.trim().parse::<u64>().unwrap_or(0);
        }
    }
    0
}

static CACHE: Mutex<Option<HashMap<String, (Instant, String)>>> = Mutex::new(None);

fn cached(prefix: &str) -> Option<String> {
    let guard = CACHE.lock().ok()?;
    let (at, body) = guard.as_ref()?.get(prefix)?;
    (at.elapsed() < CACHE_TTL).then(|| body.clone())
}

fn remember(prefix: &str, body: &str) {
    if let Ok(mut guard) = CACHE.lock() {
        let map = guard.get_or_insert_with(HashMap::new);
        map.retain(|_, (at, _)| at.elapsed() < CACHE_TTL);
        map.insert(prefix.to_string(), (Instant::now(), body.to_string()));
    }
}

/// Fetches the range for `prefix` from the real service.
pub fn fetch_range(prefix: &str) -> Result<String> {
    let client = reqwest::blocking::Client::builder()
        .timeout(Duration::from_secs(15))
        .user_agent("YeCrypt-PasswordHealth")
        .build()
        .map_err(|e| YeCryptError::PqcError(format!("HTTP client: {e}")))?;
    let resp = client
        .get(format!("{RANGE_URL}{prefix}"))
        .header("Add-Padding", "true")
        .send()
        .map_err(|e| YeCryptError::PqcError(format!("Could not reach the breach service: {e}")))?;
    if !resp.status().is_success() {
        return Err(YeCryptError::PqcError(format!(
            "The breach service answered {}",
            resp.status()
        )));
    }
    resp.text()
        .map_err(|e| YeCryptError::PqcError(format!("Unreadable breach service answer: {e}")))
}

/// Checks `(id, password)` pairs. `fetch` returns the range body for a 5-character prefix; each
/// distinct prefix is requested at most once per call (and at most once per day overall).
pub fn check_passwords<F>(items: &[(String, String)], fetch: F) -> BreachOutcome
where
    F: Fn(&str) -> Result<String>,
{
    let mut out = BreachOutcome::default();
    let mut bodies: HashMap<String, Option<String>> = HashMap::new();
    let mut consecutive_failures = 0usize;

    for (id, password) in items {
        if password.is_empty() {
            continue;
        }
        let (prefix, suffix) = split_hash(password);

        let body = match bodies.get(&prefix) {
            Some(b) => b.clone(),
            None => {
                let fetched = if let Some(b) = cached(&prefix) {
                    Some(b)
                } else if consecutive_failures >= MAX_CONSECUTIVE_FAILURES {
                    None
                } else {
                    match fetch(&prefix) {
                        Ok(b) => {
                            consecutive_failures = 0;
                            remember(&prefix, &b);
                            Some(b)
                        }
                        Err(e) => {
                            consecutive_failures += 1;
                            out.error.get_or_insert_with(|| e.to_string());
                            None
                        }
                    }
                };
                bodies.insert(prefix.clone(), fetched.clone());
                fetched
            }
        };

        match body {
            Some(b) => {
                out.checked += 1;
                let n = count_in_range(&b, &suffix);
                if n > 0 {
                    out.breached.push((id.clone(), n));
                }
            }
            None => out.failed += 1,
        }
    }
    out.breached.sort_by(|a, b| b.1.cmp(&a.1));
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::cell::Cell;

    #[test]
    fn splits_the_known_sha1_of_password() {
        // SHA-1("password") = 5BAA61E4C9B93F3F0682250B6CF8331B7EE68FD8
        let (p, s) = split_hash("password");
        assert_eq!(p, "5BAA6");
        assert_eq!(s, "1E4C9B93F3F0682250B6CF8331B7EE68FD8");
        assert_eq!(p.len() + s.len(), 40);
    }

    #[test]
    fn range_parsing_ignores_padding_and_case() {
        let body = "0018A45C4D1DEF81644B54AB7F969B88D65:3\r\n1E4C9B93F3F0682250B6CF8331B7EE68FD8:9545824\r\nFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFF:0\r\n";
        assert_eq!(count_in_range(body, "1E4C9B93F3F0682250B6CF8331B7EE68FD8"), 9545824);
        assert_eq!(count_in_range(body, "1e4c9b93f3f0682250b6cf8331b7ee68fd8"), 9545824);
        assert_eq!(count_in_range(body, "FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFF"), 0, "padding row");
        assert_eq!(count_in_range(body, "0000000000000000000000000000000000A"), 0);
        assert_eq!(count_in_range("garbage\nno-colon", "X"), 0);
    }

    #[test]
    fn finds_breached_passwords_and_fetches_each_prefix_once() {
        let calls = Cell::new(0usize);
        let items = vec![
            ("a".to_string(), "password".to_string()),
            ("b".to_string(), "password".to_string()), // same prefix and suffix
            ("c".to_string(), "correct horse battery staple 9!Zq".to_string()),
        ];
        let fetch = |prefix: &str| -> Result<String> {
            calls.set(calls.get() + 1);
            Ok(if prefix == "5BAA6" {
                "1E4C9B93F3F0682250B6CF8331B7EE68FD8:42\r\nAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA:0".to_string()
            } else {
                "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA:0".to_string()
            })
        };
        let out = check_passwords(&items, fetch);
        assert_eq!(out.checked, 3);
        assert_eq!(out.failed, 0);
        assert_eq!(out.breached, vec![("a".into(), 42), ("b".into(), 42)]);
        assert!(calls.get() <= 2, "one request per distinct prefix, got {}", calls.get());
    }

    /// Hits the real service (only the 5-character prefix 5BAA6 leaves the machine).
    /// Run with: cargo test --lib -- --ignored live_range_lookup
    #[test]
    #[ignore]
    fn live_range_lookup() {
        let items = vec![
            ("weak".to_string(), "password".to_string()),
            ("fine".to_string(), format!("Zq9!-{}-kD3#-unlikely-to-be-breached", std::process::id())),
        ];
        let out = check_passwords(&items, fetch_range);
        assert_eq!(out.failed, 0, "{:?}", out.error);
        assert_eq!(out.checked, 2);
        assert_eq!(out.breached.len(), 1);
        assert_eq!(out.breached[0].0, "weak");
        assert!(out.breached[0].1 > 1_000_000);
    }

    #[test]
    fn failures_are_never_reported_as_safe_and_stop_early() {
        // Unique passwords so no cache entry from another test can satisfy them.
        let items: Vec<(String, String)> = (0..8)
            .map(|i| (format!("id{i}"), format!("offline-test-password-{i}-{}", std::process::id())))
            .collect();
        let calls = Cell::new(0usize);
        let out = check_passwords(&items, |_| {
            calls.set(calls.get() + 1);
            Err(YeCryptError::PqcError("offline".into()))
        });
        assert_eq!(out.checked, 0);
        assert_eq!(out.failed, 8);
        assert!(out.breached.is_empty());
        assert!(out.error.is_some());
        assert_eq!(calls.get(), MAX_CONSECUTIVE_FAILURES, "stops asking once it is clearly offline");
    }
}
