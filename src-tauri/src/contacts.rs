//! Contacts and item sharing.
//!
//! A contact is someone's hybrid (ML-KEM-1024 + X25519) public key plus the name you gave them.
//! Sharing a password, note or `.env` project encrypts it to that public key, so only the holder of
//! the matching private key can open the resulting `.yec-share` file. Trust rests on the
//! fingerprint: compare it with the contact over another channel (or scan its QR code) and mark the
//! contact as verified before sending anything sensitive.
//!
//! A share is encrypted but not signed: the sender's name inside it is only a claim.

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
use sha3::Sha3_512;
use tauri::State;
use zeroize::Zeroizing;

use crate::crypto::pqc::{decode_public_key, hybrid_decapsulate, hybrid_encapsulate};
use crate::error::{Result, YeCryptError};
use crate::vault::KeyVault;

const FILE: &str = "contacts.json";
const CARD_PREFIX: &str = "YECONTACT1:";
const SHARE_FORMAT: &str = "yec-share";
const MAX_SHARE_BYTES: usize = 8 * 1024 * 1024;
const KINDS: &[&str] = &["password", "note", "env", "recovery"];

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Contact {
    pub id: String,
    pub name: String,
    pub fingerprint_hex: String,
    pub public_key_b64: String,
    pub added_at: String,
    #[serde(default)]
    pub verified: bool,
    #[serde(default)]
    pub verified_at: Option<String>,
}

#[derive(Clone)]
pub struct ContactStore {
    file: PathBuf,
    items: Arc<Mutex<Vec<Contact>>>,
}

impl ContactStore {
    pub fn load(dir: PathBuf) -> Result<Self> {
        std::fs::create_dir_all(&dir)?;
        let file = dir.join(FILE);
        let items = if file.exists() {
            serde_json::from_str(&crate::at_rest::read_to_string(&file)?).unwrap_or_default()
        } else {
            Vec::new()
        };
        Ok(Self { file, items: Arc::new(Mutex::new(items)) })
    }

    fn lock(&self) -> Result<std::sync::MutexGuard<'_, Vec<Contact>>> {
        self.items.lock().map_err(|_| YeCryptError::InvalidPath("Contacts lock poisoned".into()))
    }

    fn persist(&self, items: &[Contact]) -> Result<()> {
        let json = serde_json::to_string(items).map_err(|e| YeCryptError::Serialization(e.to_string()))?;
        Ok(crate::at_rest::write(&self.file, json)?)
    }

    pub fn list(&self) -> Result<Vec<Contact>> {
        Ok(self.lock()?.clone())
    }

    pub fn get(&self, id: &str) -> Result<Contact> {
        self.lock()?
            .iter()
            .find(|c| c.id == id)
            .cloned()
            .ok_or_else(|| YeCryptError::InvalidPath("That contact no longer exists.".into()))
    }

    pub fn add(&self, name: &str, public_key_b64: &str) -> Result<Contact> {
        let name: String = name.trim().chars().take(80).collect();
        if name.is_empty() {
            return Err(YeCryptError::InvalidPath("A contact needs a name.".into()));
        }
        // Parsing also proves the key is well formed.
        let (_, _, fp) = decode_public_key(public_key_b64)?;
        let fingerprint_hex = hex::encode(fp);
        let mut g = self.lock()?;
        if let Some(existing) = g.iter().find(|c| c.fingerprint_hex == fingerprint_hex) {
            return Err(YeCryptError::InvalidPath(format!(
                "This key is already saved as \"{}\".",
                existing.name
            )));
        }
        let mut id = [0u8; 8];
        UnwrapErr(SysRng).fill_bytes(&mut id);
        let contact = Contact {
            id: hex::encode(id),
            name,
            fingerprint_hex,
            public_key_b64: public_key_b64.trim().to_string(),
            added_at: Utc::now().to_rfc3339(),
            verified: false,
            verified_at: None,
        };
        g.push(contact.clone());
        self.persist(&g)?;
        Ok(contact)
    }

    fn set_verified(&self, id: &str, verified: bool) -> Result<Contact> {
        let mut g = self.lock()?;
        let c = g
            .iter_mut()
            .find(|c| c.id == id)
            .ok_or_else(|| YeCryptError::InvalidPath("That contact no longer exists.".into()))?;
        c.verified = verified;
        c.verified_at = verified.then(|| Utc::now().to_rfc3339());
        let out = c.clone();
        self.persist(&g)?;
        Ok(out)
    }

    fn remove(&self, id: &str) -> Result<()> {
        let mut g = self.lock()?;
        g.retain(|c| c.id != id);
        self.persist(&g)
    }
}

// ───────────────────────────── contact cards ─────────────────────────────

/// A card is `YECONTACT1:<public key>|<name>`. It stays short enough for one QR code, and the
/// fingerprint is computed from the key, so there is no separate fingerprint to forge.
pub fn make_card(name: &str, public_key_b64: &str) -> Result<String> {
    decode_public_key(public_key_b64)?;
    let name: String = name.trim().chars().filter(|c| *c != '|' && !c.is_control()).take(80).collect();
    Ok(format!("{CARD_PREFIX}{}|{}", public_key_b64.trim(), name))
}

/// Reads a card and returns (name, public key), checking that the key is well formed.
pub fn parse_card(card: &str) -> Result<(String, String)> {
    let raw = card
        .trim()
        .strip_prefix(CARD_PREFIX)
        .ok_or_else(|| YeCryptError::InvalidFormat("That is not a YeCrypt contact card.".into()))?;
    let (key, name) = raw.split_once('|').unwrap_or((raw, ""));
    decode_public_key(key.trim())
        .map_err(|_| YeCryptError::InvalidFormat("The contact card is damaged.".into()))?;
    Ok((name.trim().to_string(), key.trim().to_string()))
}

// ───────────────────────────── shares ─────────────────────────────

#[derive(Serialize, Deserialize)]
struct SharePackage {
    format: String,
    version: u8,
    created_at: String,
    recipient_fingerprint: String,
    ml_kem_ct_b64: String,
    ephemeral_x25519_pk_b64: String,
    nonce_b64: String,
    ciphertext_b64: String,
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
pub struct SharedItem {
    pub kind: String,
    pub label: String,
    pub data: serde_json::Value,
    /// What the sender wrote. Not proven: a share is not signed.
    pub from_name: String,
    pub shared_at: String,
    pub opened_with_key: String,
}

fn share_key(ml_ss: &[u8; 32], x_ss: &[u8; 32], aad: &[u8]) -> Result<Zeroizing<[u8; 32]>> {
    let mut ikm = Zeroizing::new(Vec::with_capacity(64));
    ikm.extend_from_slice(ml_ss);
    ikm.extend_from_slice(x_ss);
    let hk = SimpleHkdf::<Sha3_512>::new(Some(b"YeCrypt-Share-v1"), &ikm);
    let mut key = Zeroizing::new([0u8; 32]);
    hk.expand(aad, &mut *key).map_err(|e| YeCryptError::KdfError(e.to_string()))?;
    Ok(key)
}

fn share_aad(recipient_fp: &str, created_at: &str) -> Vec<u8> {
    format!("yec-share|{recipient_fp}|{created_at}").into_bytes()
}

/// Encrypts one item to a contact's public key and returns the file contents.
pub fn seal_share(
    contact_public_key_b64: &str,
    from_name: &str,
    kind: &str,
    label: &str,
    data: serde_json::Value,
) -> Result<Vec<u8>> {
    if !KINDS.contains(&kind) {
        return Err(YeCryptError::InvalidFormat(format!("Cannot share a {kind}.")));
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
    let encap = hybrid_encapsulate(contact_public_key_b64)?;
    let created_at = Utc::now().to_rfc3339();
    let fp = hex::encode(encap.recipient_fingerprint);
    let aad = share_aad(&fp, &created_at);
    let key = share_key(&encap.ml_kem_ss, &encap.x25519_ss, &aad)?;
    let mut nonce_bytes = [0u8; 24];
    UnwrapErr(SysRng).fill_bytes(&mut nonce_bytes);
    let nonce = XNonce::try_from(nonce_bytes.as_slice()).map_err(|_| YeCryptError::PqcError("Invalid nonce".into()))?;
    let ct = XChaCha20Poly1305::new((&*key).into())
        .encrypt(&nonce, Payload { msg: payload.as_slice(), aad: &aad })
        .map_err(|_| YeCryptError::AuthenticationFailed)?;
    let pkg = SharePackage {
        format: SHARE_FORMAT.into(),
        version: 1,
        created_at,
        recipient_fingerprint: fp,
        ml_kem_ct_b64: B64.encode(&encap.ml_kem_ct),
        ephemeral_x25519_pk_b64: B64.encode(encap.ephemeral_x25519_pk),
        nonce_b64: B64.encode(nonce_bytes),
        ciphertext_b64: B64.encode(ct),
    };
    serde_json::to_vec(&pkg).map_err(|e| YeCryptError::Serialization(e.to_string()))
}

fn read_package(raw: &[u8]) -> Result<SharePackage> {
    let pkg: SharePackage =
        serde_json::from_slice(raw).map_err(|_| YeCryptError::InvalidFormat("That is not a YeCrypt share file.".into()))?;
    if pkg.format != SHARE_FORMAT || pkg.version != 1 {
        return Err(YeCryptError::InvalidFormat("Unsupported share file version.".into()));
    }
    Ok(pkg)
}

/// The fingerprint of the key a share was made for, so the right key can be picked.
pub fn share_recipient(raw: &[u8]) -> Result<String> {
    Ok(read_package(raw)?.recipient_fingerprint)
}

pub fn open_share(
    raw: &[u8],
    key_record: &crate::crypto::pqc::StoredKeyRecord,
    key_passphrase: Option<&str>,
) -> Result<SharedItem> {
    let pkg = read_package(raw)?;
    if !pkg.recipient_fingerprint.eq_ignore_ascii_case(&key_record.fingerprint_hex) {
        return Err(YeCryptError::InvalidKey("This share was made for a different key.".into()));
    }
    let dec = |s: &str| B64.decode(s).map_err(|e| YeCryptError::InvalidFormat(e.to_string()));
    let ml_ct = dec(&pkg.ml_kem_ct_b64)?;
    let eph = dec(&pkg.ephemeral_x25519_pk_b64)?;
    let nonce_v = dec(&pkg.nonce_b64)?;
    let ct = dec(&pkg.ciphertext_b64)?;
    if eph.len() != 32 || nonce_v.len() != 24 {
        return Err(YeCryptError::InvalidFormat("The share file is damaged.".into()));
    }
    let mut eph_pk = [0u8; 32];
    eph_pk.copy_from_slice(&eph);
    let (ml_ss, x_ss) = hybrid_decapsulate(key_record, key_passphrase, &ml_ct, &eph_pk)?;
    let aad = share_aad(&pkg.recipient_fingerprint, &pkg.created_at);
    let key = share_key(&ml_ss, &x_ss, &aad)?;
    let nonce = XNonce::try_from(nonce_v.as_slice()).map_err(|_| YeCryptError::InvalidFormat("Invalid nonce".into()))?;
    let plain = Zeroizing::new(
        XChaCha20Poly1305::new((&*key).into())
            .decrypt(&nonce, Payload { msg: ct.as_slice(), aad: &aad })
            .map_err(|_| YeCryptError::AuthenticationFailed)?,
    );
    let p: SharePayload =
        serde_json::from_slice(&plain).map_err(|e| YeCryptError::Serialization(e.to_string()))?;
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
    })
}

// ───────────────────────────── commands ─────────────────────────────

#[tauri::command]
pub fn list_contacts(store: State<'_, ContactStore>) -> Result<Vec<Contact>> {
    store.list()
}

/// The card to give to others for one of your own keys.
#[tauri::command]
pub fn get_contact_card(vault: State<'_, KeyVault>, key_id: String, name: String) -> Result<String> {
    let key = vault.get(&key_id)?;
    let name = if name.trim().is_empty() { key.label.clone() } else { name };
    make_card(&name, &key.public_key_b64)
}

#[tauri::command]
pub fn add_contact(store: State<'_, ContactStore>, card: String, name: Option<String>) -> Result<Contact> {
    let (card_name, key) = parse_card(&card)?;
    let name = name.filter(|n| !n.trim().is_empty()).unwrap_or(card_name);
    store.add(&name, &key)
}

#[tauri::command]
pub fn set_contact_verified(store: State<'_, ContactStore>, id: String, verified: bool) -> Result<Contact> {
    store.set_verified(&id, verified)
}

#[tauri::command]
pub fn delete_contact(store: State<'_, ContactStore>, id: String) -> Result<()> {
    store.remove(&id)
}

/// Encrypts an item (already open on screen) to a contact and writes the share file.
#[tauri::command]
pub fn export_shared_item(
    store: State<'_, ContactStore>,
    access: State<'_, crate::access_log::AccessLog>,
    contact_id: String,
    from_name: String,
    kind: String,
    label: String,
    data: serde_json::Value,
    dest_path: String,
) -> Result<()> {
    let contact = store.get(&contact_id)?;
    let bytes = seal_share(&contact.public_key_b64, &from_name, &kind, &label, data)?;
    std::fs::write(Path::new(&dest_path), bytes)?;
    access.record(&kind, "*share*", &format!("Shared with {}: {}", contact.name, label), "copy");
    Ok(())
}

/// Opens a share with whichever of your keys it was made for.
#[tauri::command]
pub async fn decrypt_shared_item(
    vault: State<'_, KeyVault>,
    src_path: String,
    key_passphrase: Option<String>,
) -> Result<SharedItem> {
    let raw = std::fs::read(&src_path)?;
    let fp = share_recipient(&raw)?;
    let key = vault
        .list()?
        .into_iter()
        .find(|k| k.fingerprint_hex.eq_ignore_ascii_case(&fp))
        .ok_or_else(|| YeCryptError::InvalidKey("None of your keys can open this share.".into()))?;
    let record = vault.get(&key.id)?;
    let item = tokio::task::spawn_blocking(move || open_share(&raw, &record, key_passphrase.as_deref()))
        .await
        .map_err(|e| YeCryptError::PqcError(e.to_string()))??;
    if item.kind == "recovery" {
        // Emergency packages are released by date, in Emergency access, not opened here.
        return Err(YeCryptError::InvalidFormat(
            "This is an emergency package. Open it from Emergency access, which checks the date.".into(),
        ));
    }
    Ok(item)
}

/// Whether the key a share was made for needs a passphrase, so the screen can ask for it.
#[tauri::command]
pub fn inspect_share_file(vault: State<'_, KeyVault>, src_path: String) -> Result<Option<crate::crypto::types::KeyPairSummary>> {
    let raw = std::fs::read(&src_path)?;
    let fp = share_recipient(&raw)?;
    Ok(vault.list()?.into_iter().find(|k| k.fingerprint_hex.eq_ignore_ascii_case(&fp)))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::crypto::pqc::generate_hybrid_keypair;

    #[test]
    fn card_roundtrip_and_tamper_detection() {
        let kp = generate_hybrid_keypair("Ana", None).unwrap();
        let card = make_card("Ana", &kp.public_key_b64).unwrap();
        assert!(card.starts_with(CARD_PREFIX));
        let (name, key) = parse_card(&card).unwrap();
        assert_eq!(name, "Ana");
        assert_eq!(key, kp.public_key_b64);
        assert!(parse_card("hello").is_err());
        assert!(parse_card(&format!("{CARD_PREFIX}AAAA|Ana")).is_err());
        // A card is small enough for a single QR code (version 40, low error correction: 2953 bytes).
        assert!(card.len() < 2900, "card is {} bytes", card.len());
    }

    #[test]
    fn only_the_recipient_can_open_a_share() {
        let ana = generate_hybrid_keypair("Ana", Some("ana-pass")).unwrap();
        let bob = generate_hybrid_keypair("Bob", None).unwrap();
        let data = serde_json::json!({"service": "Netflix", "password": "p@ss"});
        let file = seal_share(&ana.public_key_b64, "Bob", "password", "Netflix", data.clone()).unwrap();
        assert!(!String::from_utf8_lossy(&file).contains("p@ss"));
        assert_eq!(share_recipient(&file).unwrap(), ana.fingerprint_hex);

        let got = open_share(&file, &ana, Some("ana-pass")).unwrap();
        assert_eq!((got.kind.as_str(), got.label.as_str(), got.from_name.as_str()), ("password", "Netflix", "Bob"));
        assert_eq!(got.data, data);
        assert!(open_share(&file, &ana, Some("wrong")).is_err());
        assert!(open_share(&file, &bob, None).is_err(), "a different key must not open it");

        // Flipping a byte anywhere in the ciphertext is caught.
        let mut pkg: SharePackage = serde_json::from_slice(&file).unwrap();
        let mut ct = B64.decode(&pkg.ciphertext_b64).unwrap();
        ct[0] ^= 1;
        pkg.ciphertext_b64 = B64.encode(ct);
        assert!(open_share(&serde_json::to_vec(&pkg).unwrap(), &ana, Some("ana-pass")).is_err());
        assert!(seal_share(&ana.public_key_b64, "Bob", "otp", "x", serde_json::json!({})).is_err());
    }

    #[test]
    fn store_rejects_duplicates_and_tracks_verification() {
        let dir = std::env::temp_dir().join(format!("yec-contacts-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let s = ContactStore::load(dir.clone()).unwrap();
        let kp = generate_hybrid_keypair("Ana", None).unwrap();
        let c = s.add("Ana", &kp.public_key_b64).unwrap();
        assert!(!c.verified);
        assert!(s.add("Ana again", &kp.public_key_b64).is_err());
        assert!(s.add(" ", &kp.public_key_b64).is_err());
        assert!(s.add("Bad", "not a key").is_err());
        assert!(s.set_verified(&c.id, true).unwrap().verified);
        let again = ContactStore::load(dir.clone()).unwrap();
        assert!(again.get(&c.id).unwrap().verified);
        again.remove(&c.id).unwrap();
        assert!(again.list().unwrap().is_empty());
        let _ = std::fs::remove_dir_all(dir);
    }
}
