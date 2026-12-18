//! Contacts and item sharing.
//!
//! A contact is someone's hybrid (ML-KEM-1024 + X25519) public key plus the name you gave them.
//! Sharing a password, note or `.env` project encrypts it to one or several contacts, so only the
//! holders of the matching private keys can open the resulting `.yec-share` file. Trust rests on
//! the fingerprint: compare it (or its word form) with the contact over another channel before
//! sending anything sensitive, then mark the contact as verified.
//!
//! A share can also be signed with one of your signing keys (ML-DSA-87 + Ed25519), so the
//! recipient can tell who it came from. An unsigned share only carries a name the sender typed.
//!
//! What was sent, and to whom, is written to a ledger so that removing a contact or changing a
//! password can be followed up on.

use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};

use base64::{engine::general_purpose::STANDARD as B64, Engine as _};
use chacha20poly1305::{
    aead::{Aead, KeyInit, Payload},
    XChaCha20Poly1305, XNonce,
};
use chrono::Utc;
use hkdf::SimpleHkdf;
use rand::rngs::SysRng;
use rand_core::{Rng as _, UnwrapErr};
use serde::{Deserialize, Serialize};
use sha3::{Digest, Sha3_256, Sha3_512};
use tauri::State;
use zeroize::Zeroizing;

use crate::crypto::pqc::{decode_public_key, hybrid_decapsulate, hybrid_encapsulate, StoredKeyRecord};
use crate::crypto::signatures::{
    sign_raw_message_hybrid, verify_raw_message_hybrid, SigningVault, StoredSigningKeyRecord,
};
use crate::error::{Result, YeCryptError};
use crate::sas_words::WORDS;
use crate::vault::KeyVault;

const FILE: &str = "contacts.json";
const LOG_FILE: &str = "share_log.json";
const CARD_V1: &str = "YECONTACT1:";
const CARD_V2: &str = "YECONTACT2:";
const SHARE_FORMAT: &str = "yec-share";
const SHARE_VERSION: u8 = 2;
const MAX_SHARE_BYTES: usize = 8 * 1024 * 1024;
const MAX_RECIPIENTS: usize = 50;
const KINDS: &[&str] = &["password", "note", "env", "recovery"];
const SIGNING_PK_B64_LEN_MIN: usize = 3000;

/// Ten words (80 bits) taken from a fingerprint, for comparing keys over the phone.
pub fn sas_words(fingerprint_hex: &str) -> Vec<String> {
    let raw = hex::decode(fingerprint_hex).unwrap_or_default();
    let mut h = Sha3_256::new();
    h.update(b"yec-sas-v1");
    h.update(&raw);
    h.finalize()[..10].iter().map(|b| WORDS[*b as usize].to_string()).collect()
}

fn signing_fingerprint(public_key_b64: &str) -> Result<String> {
    let raw = B64
        .decode(public_key_b64.trim())
        .map_err(|_| YeCryptError::InvalidKey("Invalid signing public key".into()))?;
    if public_key_b64.trim().len() < SIGNING_PK_B64_LEN_MIN || raw.len() < 4 || &raw[..4] != b"YEDK" {
        return Err(YeCryptError::InvalidKey("Invalid signing public key".into()));
    }
    Ok(hex::encode(Sha3_256::digest(&raw)))
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Contact {
    pub id: String,
    pub name: String,
    pub fingerprint_hex: String,
    pub public_key_b64: String,
    #[serde(default)]
    pub signing_public_key_b64: Option<String>,
    #[serde(default)]
    pub signing_fingerprint_hex: Option<String>,
    pub added_at: String,
    #[serde(default)]
    pub verified: bool,
    #[serde(default)]
    pub verified_at: Option<String>,
    /// The fingerprint as words. Computed, never stored.
    #[serde(skip_deserializing, default)]
    pub sas: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Group {
    pub id: String,
    pub name: String,
    pub member_ids: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ShareLogEntry {
    pub id: String,
    pub at: String,
    pub contact_id: String,
    pub contact_name: String,
    pub fingerprint_hex: String,
    pub kind: String,
    pub label: String,
    #[serde(default)]
    pub item_id: Option<String>,
    #[serde(default)]
    pub signed: bool,
    /// Set when you changed the shared secret afterwards.
    #[serde(default)]
    pub rotated_at: Option<String>,
}

#[derive(Default, Serialize, Deserialize)]
struct Book {
    #[serde(default)]
    contacts: Vec<Contact>,
    #[serde(default)]
    groups: Vec<Group>,
}

#[derive(Clone)]
pub struct ContactStore {
    file: PathBuf,
    log_file: PathBuf,
    book: Arc<Mutex<Book>>,
    log: Arc<Mutex<Vec<ShareLogEntry>>>,
}

fn random_id() -> String {
    let mut id = [0u8; 8];
    UnwrapErr(SysRng).fill_bytes(&mut id);
    hex::encode(id)
}

fn view(mut c: Contact) -> Contact {
    c.sas = sas_words(&c.fingerprint_hex).join(" ");
    c
}

impl ContactStore {
    pub fn load(dir: PathBuf) -> Result<Self> {
        std::fs::create_dir_all(&dir)?;
        let file = dir.join(FILE);
        let log_file = dir.join(LOG_FILE);
        let book = if file.exists() {
            let text = crate::at_rest::read_to_string(&file)?;
            serde_json::from_str::<Book>(&text)
                .or_else(|_| serde_json::from_str::<Vec<Contact>>(&text).map(|contacts| Book { contacts, groups: vec![] }))
                .unwrap_or_default()
        } else {
            Book::default()
        };
        let log = if log_file.exists() {
            serde_json::from_str(&crate::at_rest::read_to_string(&log_file)?).unwrap_or_default()
        } else {
            Vec::new()
        };
        Ok(Self { file, log_file, book: Arc::new(Mutex::new(book)), log: Arc::new(Mutex::new(log)) })
    }

    fn lock(&self) -> Result<std::sync::MutexGuard<'_, Book>> {
        self.book.lock().map_err(|_| YeCryptError::InvalidPath("Contacts lock poisoned".into()))
    }

    fn lock_log(&self) -> Result<std::sync::MutexGuard<'_, Vec<ShareLogEntry>>> {
        self.log.lock().map_err(|_| YeCryptError::InvalidPath("Share log lock poisoned".into()))
    }

    fn persist(&self, book: &Book) -> Result<()> {
        let json = serde_json::to_string(book).map_err(|e| YeCryptError::Serialization(e.to_string()))?;
        Ok(crate::at_rest::write(&self.file, json)?)
    }

    fn persist_log(&self, log: &[ShareLogEntry]) -> Result<()> {
        let json = serde_json::to_string(log).map_err(|e| YeCryptError::Serialization(e.to_string()))?;
        Ok(crate::at_rest::write(&self.log_file, json)?)
    }

    pub fn list(&self) -> Result<Vec<Contact>> {
        Ok(self.lock()?.contacts.iter().cloned().map(view).collect())
    }

    pub fn get(&self, id: &str) -> Result<Contact> {
        self.lock()?
            .contacts
            .iter()
            .find(|c| c.id == id)
            .cloned()
            .map(view)
            .ok_or_else(|| YeCryptError::InvalidPath("That contact no longer exists.".into()))
    }

    pub fn add(&self, name: &str, public_key_b64: &str, signing_public_key_b64: Option<&str>) -> Result<Contact> {
        let name: String = name.trim().chars().take(80).collect();
        if name.is_empty() {
            return Err(YeCryptError::InvalidPath("A contact needs a name.".into()));
        }
        // Parsing also proves the key is well formed.
        let (_, _, fp) = decode_public_key(public_key_b64)?;
        let fingerprint_hex = hex::encode(fp);
        let signing_fp = signing_public_key_b64.map(signing_fingerprint).transpose()?;
        let mut g = self.lock()?;
        if let Some(existing) = g.contacts.iter().find(|c| c.fingerprint_hex == fingerprint_hex) {
            return Err(YeCryptError::InvalidPath(format!("This key is already saved as \"{}\".", existing.name)));
        }
        let contact = Contact {
            id: random_id(),
            name,
            fingerprint_hex,
            public_key_b64: public_key_b64.trim().to_string(),
            signing_public_key_b64: signing_public_key_b64.map(|s| s.trim().to_string()),
            signing_fingerprint_hex: signing_fp,
            added_at: Utc::now().to_rfc3339(),
            verified: false,
            verified_at: None,
            sas: String::new(),
        };
        g.contacts.push(contact.clone());
        self.persist(&g)?;
        Ok(view(contact))
    }

    fn set_verified(&self, id: &str, verified: bool) -> Result<Contact> {
        let mut g = self.lock()?;
        let c = g
            .contacts
            .iter_mut()
            .find(|c| c.id == id)
            .ok_or_else(|| YeCryptError::InvalidPath("That contact no longer exists.".into()))?;
        c.verified = verified;
        c.verified_at = verified.then(|| Utc::now().to_rfc3339());
        let out = c.clone();
        self.persist(&g)?;
        Ok(view(out))
    }

    fn set_signing_key(&self, id: &str, signing_public_key_b64: &str) -> Result<Contact> {
        let fp = signing_fingerprint(signing_public_key_b64)?;
        let mut g = self.lock()?;
        let c = g
            .contacts
            .iter_mut()
            .find(|c| c.id == id)
            .ok_or_else(|| YeCryptError::InvalidPath("That contact no longer exists.".into()))?;
        c.signing_public_key_b64 = Some(signing_public_key_b64.trim().to_string());
        c.signing_fingerprint_hex = Some(fp);
        let out = c.clone();
        self.persist(&g)?;
        Ok(view(out))
    }

    fn remove(&self, id: &str) -> Result<()> {
        let mut g = self.lock()?;
        g.contacts.retain(|c| c.id != id);
        for grp in g.groups.iter_mut() {
            grp.member_ids.retain(|m| m != id);
        }
        self.persist(&g)
    }

    pub fn groups(&self) -> Result<Vec<Group>> {
        Ok(self.lock()?.groups.clone())
    }

    fn save_group(&self, id: Option<String>, name: &str, member_ids: Vec<String>) -> Result<Group> {
        let name: String = name.trim().chars().take(60).collect();
        if name.is_empty() {
            return Err(YeCryptError::InvalidPath("A group needs a name.".into()));
        }
        let mut g = self.lock()?;
        let members: Vec<String> = member_ids
            .into_iter()
            .filter(|m| g.contacts.iter().any(|c| &c.id == m))
            .fold(Vec::new(), |mut acc, m| {
                if !acc.contains(&m) {
                    acc.push(m);
                }
                acc
            });
        let group = match id {
            Some(id) => {
                let grp = g
                    .groups
                    .iter_mut()
                    .find(|x| x.id == id)
                    .ok_or_else(|| YeCryptError::InvalidPath("That group no longer exists.".into()))?;
                grp.name = name;
                grp.member_ids = members;
                grp.clone()
            }
            None => {
                let grp = Group { id: random_id(), name, member_ids: members };
                g.groups.push(grp.clone());
                grp
            }
        };
        self.persist(&g)?;
        Ok(group)
    }

    fn delete_group(&self, id: &str) -> Result<()> {
        let mut g = self.lock()?;
        g.groups.retain(|x| x.id != id);
        self.persist(&g)
    }

    fn log_shares(&self, entries: Vec<ShareLogEntry>) -> Result<()> {
        let mut l = self.lock_log()?;
        l.extend(entries);
        // The ledger is a memory aid, not an archive.
        let excess = l.len().saturating_sub(2000);
        if excess > 0 {
            l.drain(..excess);
        }
        self.persist_log(&l)
    }

    pub fn share_log(&self) -> Result<Vec<ShareLogEntry>> {
        let mut v = self.lock_log()?.clone();
        v.reverse();
        Ok(v)
    }

    fn set_rotated(&self, id: &str, rotated: bool) -> Result<()> {
        let mut l = self.lock_log()?;
        let e = l
            .iter_mut()
            .find(|e| e.id == id)
            .ok_or_else(|| YeCryptError::InvalidPath("That entry no longer exists.".into()))?;
        e.rotated_at = rotated.then(|| Utc::now().to_rfc3339());
        self.persist_log(&l)
    }
}

// ───────────────────────────── contact cards ─────────────────────────────

fn clean_name(name: &str) -> String {
    name.trim().chars().filter(|c| *c != '|' && !c.is_control()).take(80).collect()
}

/// `YECONTACT1:<public key>|<name>`: small enough for one QR code.
pub fn make_card(name: &str, public_key_b64: &str) -> Result<String> {
    decode_public_key(public_key_b64)?;
    Ok(format!("{CARD_V1}{}|{}", public_key_b64.trim(), clean_name(name)))
}

/// `YECONTACT2:<public key>|<signing public key>|<name>`: also carries the signing key, so it is
/// too large for a QR code and meant to be copied or sent as text.
pub fn make_full_card(name: &str, public_key_b64: &str, signing_public_key_b64: &str) -> Result<String> {
    decode_public_key(public_key_b64)?;
    signing_fingerprint(signing_public_key_b64)?;
    Ok(format!("{CARD_V2}{}|{}|{}", public_key_b64.trim(), signing_public_key_b64.trim(), clean_name(name)))
}

pub struct ParsedCard {
    pub name: String,
    pub public_key: String,
    pub signing_public_key: Option<String>,
}

pub fn parse_card(card: &str) -> Result<ParsedCard> {
    let card = card.trim();
    let damaged = || YeCryptError::InvalidFormat("The contact card is damaged.".into());
    if let Some(raw) = card.strip_prefix(CARD_V2) {
        let mut it = raw.splitn(3, '|');
        let key = it.next().ok_or_else(damaged)?.trim();
        let sig = it.next().ok_or_else(damaged)?.trim();
        let name = it.next().unwrap_or("").trim();
        decode_public_key(key).map_err(|_| damaged())?;
        signing_fingerprint(sig).map_err(|_| damaged())?;
        return Ok(ParsedCard { name: name.into(), public_key: key.into(), signing_public_key: Some(sig.into()) });
    }
    let raw = card
        .strip_prefix(CARD_V1)
        .ok_or_else(|| YeCryptError::InvalidFormat("That is not a YeCrypt contact card.".into()))?;
    let (key, name) = raw.split_once('|').unwrap_or((raw, ""));
    decode_public_key(key.trim()).map_err(|_| damaged())?;
    Ok(ParsedCard { name: name.trim().into(), public_key: key.trim().into(), signing_public_key: None })
}

// ───────────────────────────── shares ─────────────────────────────

#[derive(Serialize, Deserialize)]
struct Recipient {
    fingerprint: String,
    ml_kem_ct_b64: String,
    ephemeral_x25519_pk_b64: String,
    nonce_b64: String,
    wrapped_key_b64: String,
}

#[derive(Serialize, Deserialize)]
struct ShareSignature {
    signer_public_key_b64: String,
    ml_dsa_sig_b64: String,
    ed25519_sig_b64: String,
}

#[derive(Serialize, Deserialize)]
struct SharePackage {
    format: String,
    version: u8,
    created_at: String,
    recipients: Vec<Recipient>,
    nonce_b64: String,
    ciphertext_b64: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    signature: Option<ShareSignature>,
}

#[derive(Serialize, Deserialize)]
struct SharePayload {
    kind: String,
    label: String,
    data: serde_json::Value,
    from_name: String,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct SignatureInfo {
    /// Both signatures check out for the contents of this file.
    pub valid: bool,
    pub signer_fingerprint_hex: String,
    pub signer_sas: String,
    pub signer_public_key_b64: String,
    /// The contact whose signing key this is, when you have attached it.
    pub contact_id: Option<String>,
    pub contact_name: Option<String>,
    pub contact_verified: bool,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct SharedItem {
    pub kind: String,
    pub label: String,
    pub data: serde_json::Value,
    /// What the sender wrote. Only as good as the signature, when there is one.
    pub from_name: String,
    pub shared_at: String,
    pub opened_with_key: String,
    pub signature: Option<SignatureInfo>,
}

fn wrap_key(ml_ss: &[u8; 32], x_ss: &[u8; 32], info: &[u8]) -> Result<Zeroizing<[u8; 32]>> {
    let mut ikm = Zeroizing::new(Vec::with_capacity(64));
    ikm.extend_from_slice(ml_ss);
    ikm.extend_from_slice(x_ss);
    let hk = SimpleHkdf::<Sha3_512>::new(Some(b"YeCrypt-Share-v2"), &ikm);
    let mut key = Zeroizing::new([0u8; 32]);
    hk.expand(info, &mut *key).map_err(|e| YeCryptError::KdfError(e.to_string()))?;
    Ok(key)
}

fn body_aad(created_at: &str) -> Vec<u8> {
    format!("yec-share|v2|{created_at}").into_bytes()
}

fn wrap_aad(fp: &str, created_at: &str) -> Vec<u8> {
    format!("yec-share|v2|wrap|{fp}|{created_at}").into_bytes()
}

fn nonce24() -> ([u8; 24], XNonce) {
    let mut b = [0u8; 24];
    UnwrapErr(SysRng).fill_bytes(&mut b);
    let n = XNonce::from(b);
    (b, n)
}

/// What a signature covers: the time, every recipient and the ciphertext.
fn signed_digest(pkg: &SharePackage) -> Vec<u8> {
    let mut h = Sha3_256::new();
    h.update(b"yec-share-sig-v2");
    h.update(pkg.created_at.as_bytes());
    for r in &pkg.recipients {
        h.update(r.fingerprint.as_bytes());
        h.update([0u8]);
    }
    h.update(pkg.nonce_b64.as_bytes());
    h.update(pkg.ciphertext_b64.as_bytes());
    h.finalize().to_vec()
}

/// Encrypts an item to one or more public keys and returns the file contents.
pub fn seal_share(
    recipient_keys: &[&str],
    from_name: &str,
    kind: &str,
    label: &str,
    data: serde_json::Value,
    signer: Option<(&StoredSigningKeyRecord, Option<&str>)>,
) -> Result<Vec<u8>> {
    if !KINDS.contains(&kind) {
        return Err(YeCryptError::InvalidFormat(format!("Cannot share a {kind}.")));
    }
    if recipient_keys.is_empty() || recipient_keys.len() > MAX_RECIPIENTS {
        return Err(YeCryptError::InvalidFormat(format!("Choose between 1 and {MAX_RECIPIENTS} recipients.")));
    }
    let payload = Zeroizing::new(
        serde_json::to_vec(&SharePayload {
            kind: kind.to_string(),
            label: label.chars().take(120).collect(),
            data,
            from_name: from_name.trim().chars().take(80).collect(),
        })
        .map_err(|e| YeCryptError::Serialization(e.to_string()))?,
    );
    if payload.len() > MAX_SHARE_BYTES {
        return Err(YeCryptError::InvalidPath("That item is too large to share.".into()));
    }

    let created_at = Utc::now().to_rfc3339();
    let mut content_key = Zeroizing::new([0u8; 32]);
    UnwrapErr(SysRng).fill_bytes(&mut *content_key);
    let (nonce_bytes, nonce) = nonce24();
    let ct = XChaCha20Poly1305::new((&*content_key).into())
        .encrypt(&nonce, Payload { msg: payload.as_slice(), aad: &body_aad(&created_at) })
        .map_err(|_| YeCryptError::AuthenticationFailed)?;

    let mut recipients = Vec::new();
    for pk in recipient_keys {
        let encap = hybrid_encapsulate(pk)?;
        let fp = hex::encode(encap.recipient_fingerprint);
        if recipients.iter().any(|r: &Recipient| r.fingerprint == fp) {
            continue;
        }
        let aad = wrap_aad(&fp, &created_at);
        let wk = wrap_key(&encap.ml_kem_ss, &encap.x25519_ss, &aad)?;
        let (wn_bytes, wn) = nonce24();
        let wrapped = XChaCha20Poly1305::new((&*wk).into())
            .encrypt(&wn, Payload { msg: &content_key[..], aad: &aad })
            .map_err(|_| YeCryptError::AuthenticationFailed)?;
        recipients.push(Recipient {
            fingerprint: fp,
            ml_kem_ct_b64: B64.encode(&encap.ml_kem_ct),
            ephemeral_x25519_pk_b64: B64.encode(encap.ephemeral_x25519_pk),
            nonce_b64: B64.encode(wn_bytes),
            wrapped_key_b64: B64.encode(wrapped),
        });
    }

    let mut pkg = SharePackage {
        format: SHARE_FORMAT.into(),
        version: SHARE_VERSION,
        created_at,
        recipients,
        nonce_b64: B64.encode(nonce_bytes),
        ciphertext_b64: B64.encode(ct),
        signature: None,
    };
    if let Some((record, pass)) = signer {
        let (ml, ed) = sign_raw_message_hybrid(record, pass, &signed_digest(&pkg))?;
        pkg.signature = Some(ShareSignature {
            signer_public_key_b64: record.public_key_b64.clone(),
            ml_dsa_sig_b64: ml,
            ed25519_sig_b64: ed,
        });
    }
    serde_json::to_vec(&pkg).map_err(|e| YeCryptError::Serialization(e.to_string()))
}

fn read_package(raw: &[u8]) -> Result<SharePackage> {
    let pkg: SharePackage =
        serde_json::from_slice(raw).map_err(|_| YeCryptError::InvalidFormat("That is not a YeCrypt share file.".into()))?;
    if pkg.format != SHARE_FORMAT || pkg.version != SHARE_VERSION {
        return Err(YeCryptError::InvalidFormat("Unsupported share file version.".into()));
    }
    Ok(pkg)
}

/// The fingerprints of every key that can open this share.
pub fn share_recipients(raw: &[u8]) -> Result<Vec<String>> {
    Ok(read_package(raw)?.recipients.into_iter().map(|r| r.fingerprint).collect())
}

/// Checks the signature, if there is one, and matches the signer against your contacts.
pub fn inspect_signature(raw: &[u8], contacts: &[Contact]) -> Result<Option<SignatureInfo>> {
    let pkg = read_package(raw)?;
    let Some(sig) = &pkg.signature else { return Ok(None) };
    let fp = signing_fingerprint(&sig.signer_public_key_b64)?;
    let valid = verify_raw_message_hybrid(
        &sig.signer_public_key_b64,
        &sig.ml_dsa_sig_b64,
        &sig.ed25519_sig_b64,
        &signed_digest(&pkg),
    )
    .map(|(a, b)| a && b)
    .unwrap_or(false);
    let contact = contacts.iter().find(|c| c.signing_fingerprint_hex.as_deref() == Some(fp.as_str()));
    Ok(Some(SignatureInfo {
        valid,
        signer_sas: sas_words(&fp).join(" "),
        signer_fingerprint_hex: fp,
        signer_public_key_b64: sig.signer_public_key_b64.clone(),
        contact_id: contact.map(|c| c.id.clone()),
        contact_name: contact.map(|c| c.name.clone()),
        contact_verified: contact.is_some_and(|c| c.verified),
    }))
}

pub fn open_share(raw: &[u8], key_record: &StoredKeyRecord, key_passphrase: Option<&str>) -> Result<SharedItem> {
    let pkg = read_package(raw)?;
    let r = pkg
        .recipients
        .iter()
        .find(|r| r.fingerprint.eq_ignore_ascii_case(&key_record.fingerprint_hex))
        .ok_or_else(|| YeCryptError::InvalidKey("This share was not made for that key.".into()))?;
    let dec = |s: &str| B64.decode(s).map_err(|e| YeCryptError::InvalidFormat(e.to_string()));
    let ml_ct = dec(&r.ml_kem_ct_b64)?;
    let eph = dec(&r.ephemeral_x25519_pk_b64)?;
    let wn = dec(&r.nonce_b64)?;
    let wrapped = dec(&r.wrapped_key_b64)?;
    let nonce_v = dec(&pkg.nonce_b64)?;
    let ct = dec(&pkg.ciphertext_b64)?;
    if eph.len() != 32 || wn.len() != 24 || nonce_v.len() != 24 {
        return Err(YeCryptError::InvalidFormat("The share file is damaged.".into()));
    }
    let mut eph_pk = [0u8; 32];
    eph_pk.copy_from_slice(&eph);
    let (ml_ss, x_ss) = hybrid_decapsulate(key_record, key_passphrase, &ml_ct, &eph_pk)?;
    let aad = wrap_aad(&r.fingerprint, &pkg.created_at);
    let wk = wrap_key(&ml_ss, &x_ss, &aad)?;
    let wn = XNonce::try_from(wn.as_slice()).map_err(|_| YeCryptError::InvalidFormat("Invalid nonce".into()))?;
    let ck = Zeroizing::new(
        XChaCha20Poly1305::new((&*wk).into())
            .decrypt(&wn, Payload { msg: wrapped.as_slice(), aad: &aad })
            .map_err(|_| YeCryptError::AuthenticationFailed)?,
    );
    if ck.len() != 32 {
        return Err(YeCryptError::InvalidFormat("The share file is damaged.".into()));
    }
    let mut content = Zeroizing::new([0u8; 32]);
    content.copy_from_slice(&ck);
    let nonce = XNonce::try_from(nonce_v.as_slice()).map_err(|_| YeCryptError::InvalidFormat("Invalid nonce".into()))?;
    let plain = Zeroizing::new(
        XChaCha20Poly1305::new((&*content).into())
            .decrypt(&nonce, Payload { msg: ct.as_slice(), aad: &body_aad(&pkg.created_at) })
            .map_err(|_| YeCryptError::AuthenticationFailed)?,
    );
    let p: SharePayload = serde_json::from_slice(&plain).map_err(|e| YeCryptError::Serialization(e.to_string()))?;
    if !KINDS.contains(&p.kind.as_str()) {
        return Err(YeCryptError::InvalidFormat("The share holds an unknown kind of item.".into()));
    }
    Ok(SharedItem {
        kind: p.kind,
        label: p.label,
        data: p.data,
        from_name: p.from_name,
        shared_at: pkg.created_at,
        opened_with_key: key_record.label.clone(),
        signature: None,
    })
}

// ───────────────────────────── commands ─────────────────────────────

#[tauri::command]
pub fn list_contacts(store: State<'_, ContactStore>) -> Result<Vec<Contact>> {
    store.list()
}

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ContactCard {
    /// For copying. Includes the signing key when one was chosen.
    pub card: String,
    /// Encryption key only, small enough for a QR code.
    pub qr_card: String,
    pub fingerprint_hex: String,
    pub sas: String,
}

/// The card to give to others for one of your own keys.
#[tauri::command]
pub fn get_contact_card(
    vault: State<'_, KeyVault>,
    signing: State<'_, SigningVault>,
    key_id: String,
    name: String,
    signing_key_id: Option<String>,
) -> Result<ContactCard> {
    let key = vault.get(&key_id)?;
    let name = if name.trim().is_empty() { key.label.clone() } else { name };
    let qr_card = make_card(&name, &key.public_key_b64)?;
    let card = match signing_key_id.filter(|s| !s.is_empty()) {
        Some(id) => make_full_card(&name, &key.public_key_b64, &signing.get(&id)?.public_key_b64)?,
        None => qr_card.clone(),
    };
    Ok(ContactCard { card, qr_card, sas: sas_words(&key.fingerprint_hex).join(" "), fingerprint_hex: key.fingerprint_hex })
}

#[tauri::command]
pub fn add_contact(store: State<'_, ContactStore>, card: String, name: Option<String>) -> Result<Contact> {
    let parsed = parse_card(&card)?;
    let name = name.filter(|n| !n.trim().is_empty()).unwrap_or(parsed.name);
    store.add(&name, &parsed.public_key, parsed.signing_public_key.as_deref())
}

#[tauri::command]
pub fn set_contact_verified(store: State<'_, ContactStore>, id: String, verified: bool) -> Result<Contact> {
    store.set_verified(&id, verified)
}

/// Links the key a share was signed with to a contact, so later shares are recognised.
#[tauri::command]
pub fn set_contact_signing_key(store: State<'_, ContactStore>, id: String, signing_public_key_b64: String) -> Result<Contact> {
    store.set_signing_key(&id, &signing_public_key_b64)
}

#[tauri::command]
pub fn delete_contact(store: State<'_, ContactStore>, id: String) -> Result<()> {
    store.remove(&id)
}

#[tauri::command]
pub fn list_contact_groups(store: State<'_, ContactStore>) -> Result<Vec<Group>> {
    store.groups()
}

#[tauri::command]
pub fn save_contact_group(
    store: State<'_, ContactStore>,
    id: Option<String>,
    name: String,
    member_ids: Vec<String>,
) -> Result<Group> {
    store.save_group(id, &name, member_ids)
}

#[tauri::command]
pub fn delete_contact_group(store: State<'_, ContactStore>, id: String) -> Result<()> {
    store.delete_group(&id)
}

#[tauri::command]
pub fn list_share_log(store: State<'_, ContactStore>) -> Result<Vec<ShareLogEntry>> {
    store.share_log()
}

#[tauri::command]
pub fn set_share_rotated(store: State<'_, ContactStore>, id: String, rotated: bool) -> Result<()> {
    store.set_rotated(&id, rotated)
}

/// Encrypts an item (already open on screen) to one or more contacts and writes the share file.
#[tauri::command]
#[allow(clippy::too_many_arguments)]
pub fn export_shared_item(
    store: State<'_, ContactStore>,
    signing: State<'_, SigningVault>,
    access: State<'_, crate::access_log::AccessLog>,
    contact_ids: Vec<String>,
    from_name: String,
    kind: String,
    label: String,
    item_id: Option<String>,
    data: serde_json::Value,
    dest_path: String,
    signing_key_id: Option<String>,
    signing_passphrase: Option<String>,
) -> Result<()> {
    if kind == "recovery" {
        return Err(YeCryptError::InvalidFormat("Emergency packages are made in Emergency access.".into()));
    }
    let contacts: Vec<Contact> = contact_ids.iter().map(|id| store.get(id)).collect::<Result<_>>()?;
    let keys: Vec<&str> = contacts.iter().map(|c| c.public_key_b64.as_str()).collect();
    let signer_record = signing_key_id.filter(|s| !s.is_empty()).map(|id| signing.get(&id)).transpose()?;
    let signer = signer_record.as_ref().map(|r| (r, signing_passphrase.as_deref().filter(|p| !p.is_empty())));
    let bytes = seal_share(&keys, &from_name, &kind, &label, data, signer)?;
    std::fs::write(Path::new(&dest_path), bytes)?;

    let now = Utc::now().to_rfc3339();
    store.log_shares(
        contacts
            .iter()
            .map(|c| ShareLogEntry {
                id: random_id(),
                at: now.clone(),
                contact_id: c.id.clone(),
                contact_name: c.name.clone(),
                fingerprint_hex: c.fingerprint_hex.clone(),
                kind: kind.clone(),
                label: label.clone(),
                item_id: item_id.clone(),
                signed: signer_record.is_some(),
                rotated_at: None,
            })
            .collect(),
    )?;
    let who = contacts.iter().map(|c| c.name.as_str()).collect::<Vec<_>>().join(", ");
    access.record(&kind, "*share*", &format!("Shared with {who}: {label}"), "copy");
    Ok(())
}

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ShareInspection {
    /// Your key that can open the file, if you have one.
    pub key: Option<crate::crypto::types::KeyPairSummary>,
    pub signature: Option<SignatureInfo>,
}

fn find_key(vault: &KeyVault, raw: &[u8]) -> Result<Option<crate::crypto::types::KeyPairSummary>> {
    let fps = share_recipients(raw)?;
    Ok(vault.list()?.into_iter().find(|k| fps.iter().any(|f| f.eq_ignore_ascii_case(&k.fingerprint_hex))))
}

/// Which of your keys the file needs, and who signed it, before anything is decrypted.
#[tauri::command]
pub fn inspect_share_file(
    vault: State<'_, KeyVault>,
    store: State<'_, ContactStore>,
    src_path: String,
) -> Result<ShareInspection> {
    let raw = std::fs::read(&src_path)?;
    Ok(ShareInspection { key: find_key(&vault, &raw)?, signature: inspect_signature(&raw, &store.list()?)? })
}

/// Opens a share with whichever of your keys it was made for.
#[tauri::command]
pub async fn decrypt_shared_item(
    vault: State<'_, KeyVault>,
    store: State<'_, ContactStore>,
    src_path: String,
    key_passphrase: Option<String>,
) -> Result<SharedItem> {
    let raw = std::fs::read(&src_path)?;
    let key = find_key(&vault, &raw)?
        .ok_or_else(|| YeCryptError::InvalidKey("None of your keys can open this share.".into()))?;
    let record = vault.get(&key.id)?;
    let signature = inspect_signature(&raw, &store.list()?)?;
    let mut item = tokio::task::spawn_blocking(move || open_share(&raw, &record, key_passphrase.as_deref()))
        .await
        .map_err(|e| YeCryptError::PqcError(e.to_string()))??;
    if item.kind == "recovery" {
        // Emergency packages are released by date, in Emergency access, not opened here.
        return Err(YeCryptError::InvalidFormat(
            "This is an emergency package. Open it from Emergency access, which checks the date.".into(),
        ));
    }
    item.signature = signature;
    Ok(item)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::crypto::pqc::generate_hybrid_keypair;
    use crate::crypto::signatures::generate_signing_keypair;

    #[test]
    fn word_list_is_complete_and_distinct() {
        let mut w: Vec<&str> = WORDS.to_vec();
        w.sort_unstable();
        w.dedup();
        assert_eq!(w.len(), 256);
        let a = sas_words(&"ab".repeat(32));
        assert_eq!(a.len(), 10);
        assert_eq!(a, sas_words(&"ab".repeat(32)));
        assert_ne!(a, sas_words(&"ac".repeat(32)));
    }

    #[test]
    fn card_roundtrip_and_damage_detection() {
        let kp = generate_hybrid_keypair("Ana", None).unwrap();
        let card = make_card("Ana", &kp.public_key_b64).unwrap();
        assert!(card.starts_with(CARD_V1));
        let p = parse_card(&card).unwrap();
        assert_eq!((p.name.as_str(), p.public_key.as_str()), ("Ana", kp.public_key_b64.as_str()));
        assert!(p.signing_public_key.is_none());
        assert!(parse_card("hello").is_err());
        assert!(parse_card(&format!("{CARD_V1}AAAA|Ana")).is_err());
        // A card is small enough for a single QR code (version 40, low error correction: 2953 bytes).
        assert!(card.len() < 2900, "card is {} bytes", card.len());

        let sk = generate_signing_keypair("Ana sign", None).unwrap();
        let full = make_full_card("Ana", &kp.public_key_b64, &sk.public_key_b64).unwrap();
        let p = parse_card(&full).unwrap();
        assert_eq!(p.signing_public_key.as_deref(), Some(sk.public_key_b64.as_str()));
        assert!(parse_card(&format!("{CARD_V2}{}|garbage|Ana", kp.public_key_b64)).is_err());
    }

    #[test]
    fn several_recipients_each_open_it_and_outsiders_cannot() {
        let ana = generate_hybrid_keypair("Ana", Some("ana-pass")).unwrap();
        let bob = generate_hybrid_keypair("Bob", None).unwrap();
        let eve = generate_hybrid_keypair("Eve", None).unwrap();
        let data = serde_json::json!({"service": "Netflix", "password": "p@ss"});
        let file = seal_share(&[&ana.public_key_b64, &bob.public_key_b64], "Me", "password", "Netflix", data.clone(), None).unwrap();
        assert!(!String::from_utf8_lossy(&file).contains("p@ss"));
        assert_eq!(share_recipients(&file).unwrap().len(), 2);

        let got = open_share(&file, &ana, Some("ana-pass")).unwrap();
        assert_eq!((got.kind.as_str(), got.label.as_str(), got.from_name.as_str()), ("password", "Netflix", "Me"));
        assert_eq!(got.data, data);
        assert_eq!(open_share(&file, &bob, None).unwrap().data, data);
        assert!(open_share(&file, &ana, Some("wrong")).is_err());
        assert!(open_share(&file, &eve, None).is_err(), "a key that is not a recipient must not open it");

        // Flipping a byte of the ciphertext is caught for every recipient.
        let mut pkg: SharePackage = serde_json::from_slice(&file).unwrap();
        let mut ct = B64.decode(&pkg.ciphertext_b64).unwrap();
        ct[0] ^= 1;
        pkg.ciphertext_b64 = B64.encode(ct);
        assert!(open_share(&serde_json::to_vec(&pkg).unwrap(), &bob, None).is_err());
        assert!(seal_share(&[&ana.public_key_b64], "Me", "otp", "x", serde_json::json!({}), None).is_err());
        assert!(seal_share(&[], "Me", "note", "x", serde_json::json!({}), None).is_err());
    }

    #[test]
    fn signatures_are_checked_and_matched_to_contacts() {
        let ana = generate_hybrid_keypair("Ana", None).unwrap();
        let signer = generate_signing_keypair("Me", Some("sig-pass")).unwrap();
        let pk = [ana.public_key_b64.as_str()];
        let unsigned = seal_share(&pk, "Me", "note", "n", serde_json::json!({"t": 1}), None).unwrap();
        assert!(inspect_signature(&unsigned, &[]).unwrap().is_none());

        assert!(seal_share(&pk, "Me", "note", "n", serde_json::json!({}), Some((&signer, None))).is_err(), "needs the key passphrase");
        let signed = seal_share(&pk, "Me", "note", "n", serde_json::json!({"t": 1}), Some((&signer, Some("sig-pass")))).unwrap();

        let info = inspect_signature(&signed, &[]).unwrap().unwrap();
        assert!(info.valid);
        assert_eq!(info.signer_fingerprint_hex, signer.fingerprint_hex);
        assert!(info.contact_id.is_none());

        let contact = Contact {
            id: "c1".into(),
            name: "Me".into(),
            fingerprint_hex: "00".repeat(32),
            public_key_b64: String::new(),
            signing_public_key_b64: Some(signer.public_key_b64.clone()),
            signing_fingerprint_hex: Some(signer.fingerprint_hex.clone()),
            added_at: String::new(),
            verified: true,
            verified_at: None,
            sas: String::new(),
        };
        let info = inspect_signature(&signed, &[contact]).unwrap().unwrap();
        assert_eq!(info.contact_name.as_deref(), Some("Me"));
        assert!(info.contact_verified);

        // Tampering with the ciphertext, or swapping the signature onto another file, is invalid.
        let mut pkg: SharePackage = serde_json::from_slice(&signed).unwrap();
        pkg.created_at = "2000-01-01T00:00:00Z".into();
        assert!(!inspect_signature(&serde_json::to_vec(&pkg).unwrap(), &[]).unwrap().unwrap().valid);
        let other = seal_share(&pk, "Me", "note", "other", serde_json::json!({}), None).unwrap();
        let mut other: SharePackage = serde_json::from_slice(&other).unwrap();
        other.signature = serde_json::from_slice::<SharePackage>(&signed).unwrap().signature;
        assert!(!inspect_signature(&serde_json::to_vec(&other).unwrap(), &[]).unwrap().unwrap().valid);
    }

    #[test]
    fn store_contacts_groups_and_ledger() {
        let dir = std::env::temp_dir().join(format!("yec-contacts-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let s = ContactStore::load(dir.clone()).unwrap();
        let kp = generate_hybrid_keypair("Ana", None).unwrap();
        let kp2 = generate_hybrid_keypair("Bob", None).unwrap();
        let c = s.add("Ana", &kp.public_key_b64, None).unwrap();
        assert!(!c.verified);
        assert_eq!(c.sas.split(' ').count(), 10);
        assert!(s.add("Ana again", &kp.public_key_b64, None).is_err());
        assert!(s.add(" ", &kp.public_key_b64, None).is_err());
        assert!(s.add("Bad", "not a key", None).is_err());
        assert!(s.set_verified(&c.id, true).unwrap().verified);
        let b = s.add("Bob", &kp2.public_key_b64, None).unwrap();

        let grp = s.save_group(None, "Family", vec![c.id.clone(), b.id.clone(), c.id.clone(), "ghost".into()]).unwrap();
        assert_eq!(grp.member_ids.len(), 2, "duplicates and unknown ids are dropped");
        assert!(s.save_group(None, " ", vec![]).is_err());

        s.log_shares(vec![ShareLogEntry {
            id: "e1".into(),
            at: Utc::now().to_rfc3339(),
            contact_id: c.id.clone(),
            contact_name: "Ana".into(),
            fingerprint_hex: c.fingerprint_hex.clone(),
            kind: "password".into(),
            label: "Netflix".into(),
            item_id: Some("p1".into()),
            signed: false,
            rotated_at: None,
        }])
        .unwrap();

        let again = ContactStore::load(dir.clone()).unwrap();
        assert!(again.get(&c.id).unwrap().verified);
        assert_eq!(again.groups().unwrap().len(), 1);
        assert_eq!(again.share_log().unwrap().len(), 1);
        again.set_rotated("e1", true).unwrap();
        assert!(again.share_log().unwrap()[0].rotated_at.is_some());

        again.remove(&c.id).unwrap();
        assert_eq!(again.list().unwrap().len(), 1);
        assert_eq!(again.groups().unwrap()[0].member_ids, vec![b.id.clone()]);
        assert_eq!(again.share_log().unwrap().len(), 1, "the ledger outlives the contact");
        let _ = std::fs::remove_dir_all(dir);
    }
}
