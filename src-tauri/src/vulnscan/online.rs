//! Optional lookup against the public OSV API instead of a downloaded database.
//!
//! This is the one path where package names and versions leave the computer, so it only runs when
//! the person turns it on for a scan. Matching is done by osv.dev, which means it needs no local
//! database and always sees the newest advisories.

use std::collections::{BTreeSet, HashMap};
use std::time::Duration;

use serde_json::{json, Value};

use super::osv::{self, Adv};
use crate::error::{Result, YeCryptError};

const API: &str = "https://api.osv.dev/v1";
const BATCH: usize = 500;
const MAX_PAGES: usize = 10;
const MAX_IDS: usize = 2000;
const MAX_BODY: usize = 8 * 1024 * 1024;

/// What is asked about one package version. `name` is the name as the lockfile spells it.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Query {
    pub ecosystem: String,
    pub name: String,
    pub version: String,
}

/// The JSON body of one `querybatch` request.
pub fn batch_body(queries: &[Query]) -> Value {
    json!({
        "queries": queries.iter().map(|q| json!({
            "package": { "name": q.name, "ecosystem": q.ecosystem },
            "version": q.version,
        })).collect::<Vec<_>>()
    })
}

/// For each query, the advisory ids the answer lists and the page token when more are waiting.
pub fn parse_batch(resp: &Value, expected: usize) -> Option<Vec<(Vec<String>, Option<String>)>> {
    let results = resp.get("results")?.as_array()?;
    if results.len() != expected {
        return None;
    }
    Some(
        results
            .iter()
            .map(|r| {
                let ids = r
                    .get("vulns")
                    .and_then(Value::as_array)
                    .map(|v| v.iter().filter_map(|x| x.get("id").and_then(Value::as_str)).map(str::to_string).collect())
                    .unwrap_or_default();
                let next = r.get("next_page_token").and_then(Value::as_str).map(str::to_string);
                (ids, next)
            })
            .collect(),
    )
}

/// An id is put into a URL path, so only the characters real ids use are accepted.
pub fn safe_id(id: &str) -> bool {
    !id.is_empty() && id.len() <= 80 && id.chars().all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.' | ':'))
}

fn client() -> Result<reqwest::blocking::Client> {
    reqwest::blocking::Client::builder()
        .connect_timeout(Duration::from_secs(15))
        .timeout(Duration::from_secs(60))
        .user_agent("YeCrypt-DependencyScanner")
        .build()
        .map_err(|e| YeCryptError::Network(format!("HTTP client: {e}")))
}

fn read_json(resp: reqwest::blocking::Response) -> Result<Value> {
    use std::io::Read;
    if !resp.status().is_success() {
        return Err(YeCryptError::Network(format!("osv.dev answered {}", resp.status())));
    }
    let mut body = Vec::new();
    resp.take(MAX_BODY as u64 + 1)
        .read_to_end(&mut body)
        .map_err(|e| YeCryptError::Network(format!("Could not read the answer from osv.dev: {e}")))?;
    if body.len() > MAX_BODY {
        return Err(YeCryptError::Network("osv.dev sent an answer larger than expected.".into()));
    }
    serde_json::from_slice(&body).map_err(|e| YeCryptError::Network(format!("osv.dev sent something that is not JSON: {e}")))
}

fn post(c: &reqwest::blocking::Client, queries: &[Query]) -> Result<Vec<(Vec<String>, Option<String>)>> {
    let resp = c
        .post(format!("{API}/querybatch"))
        .json(&batch_body(queries))
        .send()
        .map_err(|e| YeCryptError::Network(format!("Could not reach osv.dev: {e}")))?;
    let v = read_json(resp)?;
    parse_batch(&v, queries.len())
        .ok_or_else(|| YeCryptError::Network("osv.dev answered in a shape this version does not understand.".into()))
}

/// What a lookup found, and what it could not do.
#[derive(Default)]
pub struct Lookup {
    pub found: HashMap<Query, Vec<Adv>>,
    pub notes: Vec<String>,
}

/// Asks osv.dev about every query. Fails as a whole when the service cannot be reached, so an
/// offline machine is told so instead of being shown a clean result.
pub fn lookup(queries: &[Query], mut progress: impl FnMut(usize, usize)) -> Result<Lookup> {
    let c = client()?;
    let mut out = Lookup::default();
    let mut ids_for: HashMap<&Query, BTreeSet<String>> = HashMap::new();
    let mut truncated = false;

    for (n, chunk) in queries.chunks(BATCH).enumerate() {
        let mut answers = post(&c, chunk)?;
        for (q, (ids, next)) in chunk.iter().zip(answers.drain(..)) {
            let set = ids_for.entry(q).or_default();
            set.extend(ids);
            // More results for this one package: follow its page tokens.
            let mut token = next;
            let mut pages = 0;
            while let Some(t) = token.take() {
                pages += 1;
                if pages > MAX_PAGES {
                    truncated = true;
                    break;
                }
                let mut body = batch_body(std::slice::from_ref(q));
                body["queries"][0]["page_token"] = Value::String(t);
                let resp = c
                    .post(format!("{API}/querybatch"))
                    .json(&body)
                    .send()
                    .map_err(|e| YeCryptError::Network(format!("Could not reach osv.dev: {e}")))?;
                let v = read_json(resp)?;
                let Some(mut next_answer) = parse_batch(&v, 1) else { break };
                let (more, nt) = next_answer.remove(0);
                set.extend(more);
                token = nt;
            }
        }
        progress((n + 1) * BATCH.min(queries.len()), queries.len());
    }

    let mut unique: BTreeSet<&String> = BTreeSet::new();
    for s in ids_for.values() {
        unique.extend(s.iter());
    }
    let mut records: HashMap<String, Vec<u8>> = HashMap::new();
    let mut skipped_ids = 0usize;
    for (i, id) in unique.iter().enumerate() {
        if i >= MAX_IDS || !safe_id(id) {
            skipped_ids += 1;
            continue;
        }
        let resp = c
            .get(format!("{API}/vulns/{id}"))
            .send()
            .map_err(|e| YeCryptError::Network(format!("Could not reach osv.dev: {e}")))?;
        match read_json(resp) {
            Ok(v) => {
                records.insert((*id).clone(), serde_json::to_vec(&v).unwrap_or_default());
            }
            Err(_) => skipped_ids += 1,
        }
    }

    for (q, ids) in ids_for {
        let norm = osv::normalize(&q.ecosystem, &q.name);
        let mut advs = Vec::new();
        for id in ids {
            match records.get(&id) {
                Some(bytes) => {
                    let mut hit: Vec<Adv> =
                        osv::advs_from_record(bytes, &q.ecosystem).into_iter().filter(|(n, _)| *n == norm).map(|(_, a)| a).collect();
                    if hit.is_empty() {
                        advs.push(bare(&id));
                    } else {
                        // One advisory can list the package more than once; one finding is enough.
                        hit.truncate(1);
                        advs.append(&mut hit);
                    }
                }
                None => advs.push(bare(&id)),
            }
        }
        if !advs.is_empty() {
            out.found.insert(q.clone(), advs);
        }
    }
    if skipped_ids > 0 {
        out.notes.push(format!("{skipped_ids} advisories could not be fetched in full and are shown without details."));
    }
    if truncated {
        out.notes.push("A package with a very long advisory list was cut short.".into());
    }
    Ok(out)
}

/// Everything an advisory says about itself, for the details view.
#[derive(Debug, Clone, Default, serde::Serialize)]
#[serde(rename_all = "camelCase")]
pub struct AdvisoryDetail {
    pub id: String,
    pub summary: String,
    /// The long description, usually Markdown. Show it as plain text.
    pub details: String,
    pub published: String,
    pub modified: String,
    pub withdrawn: String,
    pub aliases: Vec<String>,
    pub related: Vec<String>,
    pub cwes: Vec<String>,
    /// `(type, score or vector)` as listed, e.g. `("CVSS_V3", "CVSS:3.1/...")`.
    pub severities: Vec<(String, String)>,
    pub references: Vec<(String, String)>,
    pub credits: Vec<String>,
    /// `(ecosystem, package)` pairs the advisory covers.
    pub packages: Vec<(String, String)>,
}

fn text(v: &Value, key: &str, max: usize) -> String {
    v.get(key).and_then(Value::as_str).unwrap_or("").chars().take(max).collect()
}

fn strings(v: &Value, key: &str, max_items: usize, max_len: usize) -> Vec<String> {
    v.get(key)
        .and_then(Value::as_array)
        .map(|a| a.iter().filter_map(Value::as_str).filter(|s| s.len() <= max_len).take(max_items).map(str::to_string).collect())
        .unwrap_or_default()
}

/// Reads a full OSV record into the details view. Only text and http(s) links are kept.
pub fn detail_from_record(v: &Value) -> AdvisoryDetail {
    let pair = |item: &Value, a: &str, b: &str| (text(item, a, 40), text(item, b, 300));
    let arr = |key: &str| v.get(key).and_then(Value::as_array).cloned().unwrap_or_default();
    let cwes = osv::cwes_of(&[v.get("database_specific"), v.get("affected").and_then(|a| a.get(0)).and_then(|a| a.get("database_specific"))]);
    let mut packages: Vec<(String, String)> = arr("affected")
        .iter()
        .filter_map(|a| a.get("package"))
        .map(|p| (text(p, "ecosystem", 40), text(p, "name", 200)))
        .filter(|(e, n)| !e.is_empty() && !n.is_empty())
        .collect();
    packages.sort();
    packages.dedup();
    packages.truncate(20);
    AdvisoryDetail {
        id: text(v, "id", 80),
        summary: text(v, "summary", 500),
        details: text(v, "details", 20_000),
        published: text(v, "published", 40),
        modified: text(v, "modified", 40),
        withdrawn: text(v, "withdrawn", 40),
        aliases: strings(v, "aliases", 20, 60),
        related: strings(v, "related", 20, 60),
        cwes,
        severities: arr("severity").iter().map(|s| pair(s, "type", "score")).filter(|(_, s)| !s.is_empty()).take(4).collect(),
        references: arr("references")
            .iter()
            .map(|r| pair(r, "type", "url"))
            .filter(|(_, u)| u.starts_with("https://") || u.starts_with("http://"))
            .take(40)
            .collect(),
        credits: arr("credits").iter().map(|c| text(c, "name", 80)).filter(|n| !n.is_empty()).take(10).collect(),
        packages,
    }
}

/// Fetches one advisory by id. Only the id is sent, never a package name or a project.
pub fn fetch_detail(id: &str) -> Result<AdvisoryDetail> {
    if !safe_id(id) {
        return Err(YeCryptError::InvalidPath("That is not a valid advisory id.".into()));
    }
    let resp = client()?
        .get(format!("{API}/vulns/{id}"))
        .send()
        .map_err(|e| YeCryptError::Network(format!("Could not reach osv.dev: {e}")))?;
    Ok(detail_from_record(&read_json(resp)?))
}

/// An advisory osv.dev named but whose record could not be read.
fn bare(id: &str) -> Adv {
    Adv {
        id: id.to_string(),
        aliases: Vec::new(),
        summary: "Details unavailable; open the advisory on osv.dev.".into(),
        severity: "unknown".into(),
        cvss: None,
        malware: id.starts_with("MAL-"),
        ..Default::default()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn q(e: &str, n: &str, v: &str) -> Query {
        Query { ecosystem: e.into(), name: n.into(), version: v.into() }
    }

    #[test]
    fn the_request_body_carries_name_ecosystem_and_version_only() {
        let b = batch_body(&[q("npm", "lodash", "4.17.20"), q("Maven", "org.x:y", "1.0")]);
        assert_eq!(b["queries"][0]["package"]["name"], "lodash");
        assert_eq!(b["queries"][0]["package"]["ecosystem"], "npm");
        assert_eq!(b["queries"][0]["version"], "4.17.20");
        assert_eq!(b["queries"][1]["package"]["name"], "org.x:y");
        let raw = b.to_string();
        assert_eq!(b["queries"][0].as_object().unwrap().len(), 2, "no other fields: {raw}");
    }

    #[test]
    fn batch_answers_are_read_in_order_with_page_tokens() {
        let resp = json!({"results":[{}, {"vulns":[{"id":"GHSA-1","modified":"x"},{"id":"CVE-2"}], "next_page_token":"tok"}]});
        let r = parse_batch(&resp, 2).unwrap();
        assert!(r[0].0.is_empty() && r[0].1.is_none());
        assert_eq!(r[1].0, vec!["GHSA-1", "CVE-2"]);
        assert_eq!(r[1].1.as_deref(), Some("tok"));
        assert!(parse_batch(&resp, 3).is_none(), "a count mismatch is rejected, not guessed");
        assert!(parse_batch(&json!({"nope":1}), 1).is_none());
    }

    #[test]
    fn a_full_record_becomes_a_details_view() {
        let rec = json!({
          "id":"GHSA-xxxx","summary":"Bad thing","details":"Long **text**\nmore",
          "published":"2024-01-02T00:00:00Z","modified":"2024-02-03T00:00:00Z",
          "aliases":["CVE-2024-1"],"related":["CVE-2024-2"],
          "severity":[{"type":"CVSS_V3","score":"CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"}],
          "references":[{"type":"ADVISORY","url":"https://nvd.nist.gov/vuln/detail/CVE-2024-1"},{"type":"WEB","url":"javascript:alert(1)"},{"type":"FIX","url":"http://github.com/x/y/commit/1"}],
          "credits":[{"name":"Alice"},{"contact":["x"]}],
          "database_specific":{"cwe_ids":["CWE-79","cwe-79","not-a-cwe"]},
          "affected":[{"package":{"ecosystem":"npm","name":"left-pad"}},{"package":{"ecosystem":"npm","name":"left-pad"}}]
        });
        let d = detail_from_record(&rec);
        assert_eq!((d.id.as_str(), d.summary.as_str()), ("GHSA-xxxx", "Bad thing"));
        assert!(d.details.contains("more"));
        assert_eq!(d.aliases, vec!["CVE-2024-1"]);
        assert_eq!(d.cwes, vec!["CWE-79"]);
        assert_eq!(d.references.len(), 2, "javascript: links are dropped: {:?}", d.references);
        assert_eq!(d.credits, vec!["Alice"]);
        assert_eq!(d.packages, vec![("npm".to_string(), "left-pad".to_string())]);
        assert!(d.severities[0].1.starts_with("CVSS:3.1"));
        assert!(detail_from_record(&json!("nonsense")).id.is_empty(), "garbage gives an empty view, not a panic");
    }

    #[test]
    fn only_real_looking_ids_reach_the_url() {
        for ok in ["GHSA-xxxx-yyyy-zzzz", "RUSTSEC-2020-0071", "CVE-2021-44228", "MAL-2024-1", "PYSEC-2021-1", "GO-2022-0001"] {
            assert!(safe_id(ok), "{ok}");
        }
        for bad in ["", "../../etc", "a/b", "a b", "x?y=1", "a#b", "%2e%2e", &"A".repeat(81)] {
            assert!(!safe_id(bad), "{bad}");
        }
    }
}
