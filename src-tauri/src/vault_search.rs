//! Search inside the vault. Most names (a login's service, a note's title, an env project) live
//! inside the encrypted records, so a search first needs an index: the entries are opened once
//! with the person's passphrases and only their names are kept in memory.
//!
//! The index holds names, usernames, URLs and categories. It never holds a password, a note body
//! or an env value, and it is dropped when the screen locks.

use std::collections::HashMap;
use std::sync::Mutex;

use serde::Serialize;
use tauri::{AppHandle, Manager, State};

use crate::access_log::AccessLog;
use crate::authenticator::AuthenticatorVault;
use crate::crypto::pqc::StoredKeyRecord;
use crate::env_vault::EnvVault;
use crate::error::{Result, YeCryptError};
use crate::notes::NotesVault;
use crate::passwords::PasswordVault;
use crate::vault::KeyVault;

const DEFAULT_LIMIT: usize = 200;

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct SearchHit {
    /// "password", "note", "env" or "otp".
    pub kind: String,
    pub id: String,
    pub title: String,
    pub subtitle: String,
    pub category: String,
    pub created_at: String,
    pub updated_at: String,
}

struct Doc {
    hit: SearchHit,
    haystack: String,
}

struct IndexData {
    built_at: String,
    docs: Vec<Doc>,
    skipped: usize,
}

#[derive(Default)]
pub struct SearchIndex(Mutex<Option<IndexData>>);

impl SearchIndex {
    pub fn clear(&self) {
        if let Ok(mut g) = self.0.lock() {
            *g = None;
        }
    }
}

#[derive(Debug, Clone, Serialize, PartialEq)]
#[serde(rename_all = "camelCase")]
pub struct IndexStatus {
    pub built: bool,
    pub built_at: Option<String>,
    pub entries: usize,
    /// Entries that could not be opened (another passphrase or key).
    pub skipped: usize,
    pub passwords: usize,
    pub notes: usize,
    pub envs: usize,
    pub otp: usize,
}

fn status_of(data: Option<&IndexData>) -> IndexStatus {
    let count = |k: &str| data.map(|d| d.docs.iter().filter(|x| x.hit.kind == k).count()).unwrap_or(0);
    IndexStatus {
        built: data.is_some(),
        built_at: data.map(|d| d.built_at.clone()),
        entries: data.map(|d| d.docs.len()).unwrap_or(0),
        skipped: data.map(|d| d.skipped).unwrap_or(0),
        passwords: count("password"),
        notes: count("note"),
        envs: count("env"),
        otp: count("otp"),
    }
}

fn doc(hit: SearchHit, extra: &[&str]) -> Doc {
    let mut haystack = format!("{} {} {}", hit.title, hit.subtitle, hit.category);
    for e in extra {
        haystack.push(' ');
        haystack.push_str(e);
    }
    Doc { hit, haystack: haystack.to_lowercase() }
}

/// Pure so it can be tested: filters and ranks documents.
fn run_search(
    docs: &[Doc],
    query: &str,
    kinds: &[String],
    from: Option<&str>,
    to: Option<&str>,
    limit: usize,
) -> Vec<SearchHit> {
    let tokens: Vec<String> = query.split_whitespace().map(str::to_lowercase).collect();
    let mut hits: Vec<(&Doc, bool)> = docs
        .iter()
        .filter(|d| kinds.is_empty() || kinds.iter().any(|k| *k == d.hit.kind))
        .filter(|d| {
            let day = d.hit.updated_at.get(..10).unwrap_or("");
            from.map_or(true, |f| day >= f) && to.map_or(true, |t| day <= t)
        })
        .filter(|d| tokens.iter().all(|t| d.haystack.contains(t)))
        .map(|d| {
            let title = d.hit.title.to_lowercase();
            (d, !tokens.is_empty() && tokens.iter().all(|t| title.contains(t)))
        })
        .collect();
    // Title matches first, then the most recently changed.
    hits.sort_by(|a, b| b.1.cmp(&a.1).then_with(|| b.0.hit.updated_at.cmp(&a.0.hit.updated_at)));
    hits.into_iter().take(limit.max(1)).map(|(d, _)| d.hit.clone()).collect()
}

/// Runs `f` over `items` on a few threads, keeping the order. Each entry costs an Argon2 (64 MiB),
/// so the thread count is capped to keep memory reasonable.
fn par_map<M: Sync, T: Send>(items: &[M], f: impl Fn(&M) -> Option<T> + Sync) -> Vec<Option<T>> {
    let threads = std::thread::available_parallelism().map(|n| n.get()).unwrap_or(2).clamp(1, 6);
    if threads == 1 || items.len() < 4 {
        return items.iter().map(&f).collect();
    }
    let chunk = items.len().div_ceil(threads);
    std::thread::scope(|sc| {
        let handles: Vec<_> = items
            .chunks(chunk)
            .map(|part| {
                let f = &f;
                sc.spawn(move || part.iter().map(f).collect::<Vec<_>>())
            })
            .collect();
        handles.into_iter().flat_map(|h| h.join().unwrap_or_default()).collect()
    })
}

#[allow(clippy::too_many_arguments)]
fn build(
    keys: &HashMap<String, StoredKeyRecord>,
    key_passphrases: &HashMap<String, String>,
    passphrases: &HashMap<String, String>,
    passwords: &PasswordVault,
    notes: &NotesVault,
    envs: &EnvVault,
    otp: Vec<crate::authenticator::OtpCodeView>,
) -> Result<IndexData> {
    let mut docs = Vec::new();
    let mut skipped = 0usize;

    // Unwrap each key once: its Argon2 is the same for every entry that uses it.
    let mut ready: HashMap<String, StoredKeyRecord> = HashMap::new();
    for (id, rec) in keys {
        if let Ok(r) = crate::crypto::pqc::unwrapped_copy(rec, key_passphrases.get(id).map(String::as_str)) {
            ready.insert(id.clone(), r);
        }
    }

    let joined = |a: &str, b: &str| {
        [a, b].iter().filter(|s| !s.is_empty()).copied().collect::<Vec<_>>().join(" · ")
    };

    let result = (|| -> Result<()> {
        if let Some(pass) = passphrases.get("password").filter(|p| !p.is_empty()) {
            let metas = passwords.list_metadata()?;
            let out = par_map(&metas, |m| {
                let key = ready.get(&m.key_id)?;
                let e = passwords.decrypt_entry(&m.id, key, None, pass).ok()?;
                Some(SearchHit {
                    kind: "password".into(),
                    subtitle: joined(&e.username, &e.url),
                    id: e.id,
                    title: e.service,
                    category: e.category,
                    created_at: e.created_at,
                    updated_at: e.updated_at,
                })
            });
            for h in out {
                match h {
                    Some(h) => docs.push(doc(h, &[])),
                    None => skipped += 1,
                }
            }
        }
        if let Some(pass) = passphrases.get("note").filter(|p| !p.is_empty()) {
            let metas = notes.list_metadata()?;
            let out = par_map(&metas, |m| {
                let key = ready.get(&m.key_id)?;
                let n = notes.decrypt_note(&m.id, key, None, pass).ok()?;
                Some(SearchHit {
                    kind: "note".into(),
                    id: n.id,
                    title: n.title,
                    subtitle: String::new(),
                    category: n.category,
                    created_at: n.created_at,
                    updated_at: n.updated_at,
                })
            });
            for h in out {
                match h {
                    Some(h) => docs.push(doc(h, &[])),
                    None => skipped += 1,
                }
            }
        }
        if let Some(pass) = passphrases.get("env").filter(|p| !p.is_empty()) {
            let metas = envs.list_metadata()?;
            let out = par_map(&metas, |m| {
                let key = ready.get(&m.key_id)?;
                let e = envs.decrypt_entry(&m.id, key, None, pass).ok()?;
                Some(SearchHit {
                    kind: "env".into(),
                    subtitle: joined(&e.environment, &e.source_path),
                    id: e.id,
                    title: e.project_name,
                    category: String::new(),
                    created_at: e.created_at,
                    updated_at: e.updated_at,
                })
            });
            for h in out {
                match h {
                    Some(h) => docs.push(doc(h, &[])),
                    None => skipped += 1,
                }
            }
        }
        Ok(())
    })();

    // The unwrapped private keys only lived for this build.
    for (_, mut r) in ready {
        zeroize::Zeroize::zeroize(&mut r.encrypted_private_b64);
    }
    result?;
    // 2FA names are not encrypted, so they are always searchable.
    for c in otp {
        docs.push(doc(
            SearchHit {
                kind: "otp".into(),
                id: c.id,
                title: if c.issuer.is_empty() { c.account.clone() } else { c.issuer.clone() },
                subtitle: if c.issuer.is_empty() { String::new() } else { c.account },
                category: c.category,
                created_at: c.created_at.clone(),
                updated_at: c.created_at,
            },
            &[],
        ));
    }
    Ok(IndexData { built_at: chrono::Utc::now().to_rfc3339(), docs, skipped })
}

/// Opens the entries once and keeps only their names in memory. `passphrases` maps "password",
/// "note" and "env" to the entry passphrase of that vault; a missing one leaves it out.
#[tauri::command]
#[allow(clippy::too_many_arguments)]
pub async fn build_search_index(
    index: State<'_, SearchIndex>,
    keys: State<'_, KeyVault>,
    passwords: State<'_, PasswordVault>,
    notes: State<'_, NotesVault>,
    envs: State<'_, EnvVault>,
    auth: State<'_, AuthenticatorVault>,
    access: State<'_, AccessLog>,
    passphrases: HashMap<String, String>,
    key_passphrases: HashMap<String, String>,
) -> Result<IndexStatus> {
    let records: HashMap<String, StoredKeyRecord> =
        keys.snapshot()?.into_iter().map(|k| (k.id.clone(), k)).collect();
    let otp = auth.list_codes(None)?;
    let (pw, nt, ev) = ((*passwords).clone(), (*notes).clone(), (*envs).clone());
    let data = tokio::task::spawn_blocking(move || build(&records, &key_passphrases, &passphrases, &pw, &nt, &ev, otp))
        .await
        .map_err(|e| YeCryptError::PqcError(e.to_string()))??;
    if data.docs.is_empty() && data.skipped > 0 {
        return Err(YeCryptError::InvalidKey(
            "No entry could be opened. Check the passphrases.".into(),
        ));
    }
    let status = status_of(Some(&data));
    // One bulk event per vault instead of one per entry, like "Unlock all".
    for (kind, n) in [("password", status.passwords), ("note", status.notes), ("env", status.envs)] {
        if n > 0 {
            access.record(kind, "*bulk*", &format!("Search index ({n} entries)"), "reveal");
        }
    }
    if let Ok(mut g) = index.0.lock() {
        *g = Some(data);
    }
    Ok(status)
}

#[tauri::command]
pub fn get_search_index_status(index: State<'_, SearchIndex>) -> IndexStatus {
    match index.0.lock() {
        Ok(g) => status_of(g.as_ref()),
        Err(_) => status_of(None),
    }
}

#[tauri::command]
pub fn search_vault(
    index: State<'_, SearchIndex>,
    query: String,
    kinds: Option<Vec<String>>,
    from: Option<String>,
    to: Option<String>,
    limit: Option<usize>,
) -> Result<Vec<SearchHit>> {
    let g = index.0.lock().map_err(|_| YeCryptError::InvalidKey("Search index unavailable".into()))?;
    let Some(data) = g.as_ref() else {
        return Err(YeCryptError::InvalidKey("Build the search index first.".into()));
    };
    Ok(run_search(
        &data.docs,
        &query,
        &kinds.unwrap_or_default(),
        from.as_deref().filter(|s| !s.is_empty()),
        to.as_deref().filter(|s| !s.is_empty()),
        limit.unwrap_or(DEFAULT_LIMIT),
    ))
}

#[tauri::command]
pub fn clear_search_index(index: State<'_, SearchIndex>) {
    index.clear();
}

/// Called when the screen locks.
pub fn clear_on_lock(app: &AppHandle) {
    if let Some(i) = app.try_state::<SearchIndex>() {
        i.clear();
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn d(kind: &str, title: &str, sub: &str, cat: &str, updated: &str) -> Doc {
        doc(
            SearchHit {
                kind: kind.into(),
                id: format!("{kind}-{title}"),
                title: title.into(),
                subtitle: sub.into(),
                category: cat.into(),
                created_at: updated.into(),
                updated_at: updated.into(),
            },
            &[],
        )
    }

    fn sample() -> Vec<Doc> {
        vec![
            d("password", "GitHub", "ana@x.com · github.com", "Dev", "2026-03-01T10:00:00Z"),
            d("password", "Amazon", "ana@x.com", "Shopping", "2026-06-15T10:00:00Z"),
            d("note", "Wifi de casa", "", "Home", "2026-01-10T10:00:00Z"),
            d("env", "api-prod", "production", "", "2026-09-01T10:00:00Z"),
            d("otp", "GitHub", "ana", "Dev", "2025-12-01T10:00:00Z"),
        ]
    }

    #[test]
    fn matches_every_word_in_any_field_case_insensitively() {
        let docs = sample();
        let r = run_search(&docs, "github ANA", &[], None, None, 10);
        assert_eq!(r.len(), 2);
        let r = run_search(&docs, "production api", &[], None, None, 10);
        assert_eq!(r.len(), 1);
        assert_eq!(r[0].kind, "env");
        assert!(run_search(&docs, "nope", &[], None, None, 10).is_empty());
    }

    #[test]
    fn filters_by_category_kind_and_date() {
        let docs = sample();
        let only_pw = run_search(&docs, "", &["password".into()], None, None, 10);
        assert_eq!(only_pw.len(), 2);
        let recent = run_search(&docs, "", &[], Some("2026-06-01"), None, 10);
        assert_eq!(recent.iter().map(|h| h.title.as_str()).collect::<Vec<_>>(), vec!["api-prod", "Amazon"]);
        let early = run_search(&docs, "", &[], None, Some("2026-02-01"), 10);
        assert_eq!(early.len(), 2, "note and otp are older than February");
        let dev = run_search(&docs, "dev", &[], None, None, 10);
        assert_eq!(dev.len(), 2, "category is searchable");
    }

    #[test]
    fn title_matches_rank_first_and_limit_applies() {
        let docs = vec![
            d("password", "Mail", "uses github sso", "", "2026-12-01T10:00:00Z"),
            d("password", "GitHub", "", "", "2026-01-01T10:00:00Z"),
        ];
        let r = run_search(&docs, "github", &[], None, None, 10);
        assert_eq!(r[0].title, "GitHub", "title match beats a newer subtitle match");
        assert_eq!(run_search(&docs, "", &[], None, None, 1).len(), 1);
    }

    #[test]
    fn clearing_the_index_drops_it() {
        let idx = SearchIndex::default();
        *idx.0.lock().unwrap() = Some(IndexData { built_at: "t".into(), docs: sample(), skipped: 0 });
        assert!(status_of(idx.0.lock().unwrap().as_ref()).built);
        idx.clear();
        assert!(!status_of(idx.0.lock().unwrap().as_ref()).built);
    }
}
