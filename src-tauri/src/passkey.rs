//! WebAuthn passkeys (ES256) for the browser extension.
//!
//! A passkey is a P-256 key pair. The private key is kept inside a normal password-vault record
//! (category "Passkey"), so it is encrypted with the person's own PQC key like any login. This module
//! holds only the protocol: building what the website expects and signing. Nothing here touches disk.

use base64::{engine::general_purpose::URL_SAFE_NO_PAD as B64U, Engine as _};
use p256::ecdsa::{signature::Signer, Signature, SigningKey};
use rand::rngs::SysRng;
use rand_core::{Rng as _, UnwrapErr};
use sha2::{Digest, Sha256};

/// Category of the vault record that holds a passkey.
pub const CATEGORY: &str = "Passkey";

/// Sites known to let people sign in with a passkey, by registrable domain. It is a hint for the
/// health report, not a promise: the list is built in, never fetched, and ages. A site missing here
/// may still support passkeys, and the report says so.
const PASSKEY_SITES: &[(&str, &str)] = &[
    ("google.com", "Google"),
    ("github.com", "GitHub"),
    ("microsoft.com", "Microsoft"),
    ("live.com", "Microsoft"),
    ("microsoftonline.com", "Microsoft"),
    ("apple.com", "Apple"),
    ("icloud.com", "Apple"),
    ("amazon.com", "Amazon"),
    ("paypal.com", "PayPal"),
    ("ebay.com", "eBay"),
    ("shopify.com", "Shopify"),
    ("linkedin.com", "LinkedIn"),
    ("x.com", "X"),
    ("twitter.com", "X"),
    ("facebook.com", "Facebook"),
    ("instagram.com", "Instagram"),
    ("adobe.com", "Adobe"),
    ("dropbox.com", "Dropbox"),
    ("cloudflare.com", "Cloudflare"),
    ("stripe.com", "Stripe"),
    ("uber.com", "Uber"),
    ("nintendo.com", "Nintendo"),
    ("playstation.com", "PlayStation"),
    ("tiktok.com", "TikTok"),
    ("coinbase.com", "Coinbase"),
    ("godaddy.com", "GoDaddy"),
    ("kayak.com", "KAYAK"),
];

/// The name of the site when `url` belongs to one known to support passkeys.
pub fn known_passkey_site(url: &str) -> Option<&'static str> {
    let (host, _) = crate::bridge_core::host_of(url)?;
    let site = crate::bridge_core::registrable(&host);
    PASSKEY_SITES.iter().find(|(d, _)| *d == site).map(|(_, n)| *n)
}

/// The registrable domain of an address, for comparing a login with a stored passkey.
pub fn site_of(url: &str) -> Option<String> {
    crate::bridge_core::host_of(url).map(|(h, _)| crate::bridge_core::registrable(&h))
}

pub fn b64u(bytes: &[u8]) -> String {
    B64U.encode(bytes)
}

pub fn unb64u(text: &str) -> Option<Vec<u8>> {
    B64U.decode(text.trim_end_matches('=')).ok()
}

/// The relying party ID may be the page's host or a parent domain of it, but never a public suffix
/// such as `com` or `co.uk`: it must be (or sit under) the site's registrable domain.
pub fn rp_id_ok(rp_id: &str, host: &str, registrable: &str) -> bool {
    let rp = rp_id.to_ascii_lowercase();
    if rp.is_empty() || !rp.contains('.') && rp != host {
        return false;
    }
    if rp == host {
        return true;
    }
    host.ends_with(&format!(".{rp}")) && (rp == registrable || rp.ends_with(&format!(".{registrable}")))
}

pub struct NewKey {
    pub credential_id: Vec<u8>,
    pub secret: [u8; 32],
    pub x: [u8; 32],
    pub y: [u8; 32],
}

fn public_xy(key: &SigningKey) -> ([u8; 32], [u8; 32]) {
    let point = key.verifying_key().to_encoded_point(false);
    let mut x = [0u8; 32];
    let mut y = [0u8; 32];
    x.copy_from_slice(point.x().map(|v| &v[..]).unwrap_or(&[0; 32]));
    y.copy_from_slice(point.y().map(|v| &v[..]).unwrap_or(&[0; 32]));
    (x, y)
}

pub fn new_key() -> NewKey {
    let mut rng = UnwrapErr(SysRng);
    let mut credential_id = vec![0u8; 32];
    rng.fill_bytes(&mut credential_id);
    loop {
        let mut secret = [0u8; 32];
        rng.fill_bytes(&mut secret);
        // A random 32-byte value is a valid scalar except with negligible probability: retry then.
        if let Ok(key) = SigningKey::from_slice(&secret) {
            let (x, y) = public_xy(&key);
            return NewKey { credential_id, secret, x, y };
        }
    }
}

pub fn public_of(secret: &[u8]) -> Option<([u8; 32], [u8; 32])> {
    SigningKey::from_slice(secret).ok().map(|k| public_xy(&k))
}

/// COSE_Key for an ES256 public key, in the CBOR form WebAuthn wants.
pub fn cose_key(x: &[u8; 32], y: &[u8; 32]) -> Vec<u8> {
    let mut v = vec![0xa5, 0x01, 0x02, 0x03, 0x26, 0x20, 0x01, 0x21, 0x58, 0x20];
    v.extend_from_slice(x);
    v.extend_from_slice(&[0x22, 0x58, 0x20]);
    v.extend_from_slice(y);
    v
}

/// SubjectPublicKeyInfo (DER) of the public key, as `getPublicKey()` returns it.
pub fn spki(x: &[u8; 32], y: &[u8; 32]) -> Vec<u8> {
    let mut v = vec![
        0x30, 0x59, 0x30, 0x13, 0x06, 0x07, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x02, 0x01, 0x06, 0x08, 0x2a, 0x86, 0x48,
        0xce, 0x3d, 0x03, 0x01, 0x07, 0x03, 0x42, 0x00, 0x04,
    ];
    v.extend_from_slice(x);
    v.extend_from_slice(y);
    v
}

const FLAG_UP: u8 = 0x01;
const FLAG_UV: u8 = 0x04;
const FLAG_AT: u8 = 0x40;

/// authenticatorData. With `attested`, the new credential (ID and public key) is included.
/// The signature counter is always 0: the key never leaves this vault, and that is allowed.
pub fn auth_data(rp_id: &str, attested: Option<(&[u8], &[u8; 32], &[u8; 32])>) -> Vec<u8> {
    let mut v = Sha256::digest(rp_id.as_bytes()).to_vec();
    // The person confirmed in YeCrypt and the vault was unlocked with its passphrase.
    v.push(FLAG_UP | FLAG_UV | if attested.is_some() { FLAG_AT } else { 0 });
    v.extend_from_slice(&0u32.to_be_bytes());
    if let Some((id, x, y)) = attested {
        v.extend_from_slice(&[0u8; 16]); // AAGUID: none
        v.extend_from_slice(&(id.len() as u16).to_be_bytes());
        v.extend_from_slice(id);
        v.extend_from_slice(&cose_key(x, y));
    }
    v
}

fn cbor_bytes_header(len: usize) -> Vec<u8> {
    match len {
        0..=23 => vec![0x40 | len as u8],
        24..=255 => vec![0x58, len as u8],
        _ => vec![0x59, (len >> 8) as u8, len as u8],
    }
}

/// attestationObject with format "none": the site gets the key but no proof of the device.
pub fn attestation_object(auth_data: &[u8]) -> Vec<u8> {
    let mut v = vec![0xa3, 0x63];
    v.extend_from_slice(b"fmt");
    v.push(0x64);
    v.extend_from_slice(b"none");
    v.push(0x67);
    v.extend_from_slice(b"attStmt");
    v.push(0xa0);
    v.push(0x68);
    v.extend_from_slice(b"authData");
    v.extend_from_slice(&cbor_bytes_header(auth_data.len()));
    v.extend_from_slice(auth_data);
    v
}

/// clientDataJSON, built here from the address the browser reported, never from the page.
pub fn client_data_json(kind: &str, challenge_b64u: &str, origin: &str) -> String {
    serde_json::json!({
        "type": kind,
        "challenge": challenge_b64u,
        "origin": origin,
        "crossOrigin": false,
    })
    .to_string()
}

/// ES256 signature (DER) over authenticatorData || SHA-256(clientDataJSON).
pub fn sign(secret: &[u8], auth_data: &[u8], client_data: &str) -> Option<Vec<u8>> {
    let key = SigningKey::from_slice(secret).ok()?;
    let mut msg = auth_data.to_vec();
    msg.extend_from_slice(&Sha256::digest(client_data.as_bytes()));
    let sig: Signature = key.sign(&msg);
    Some(sig.to_der().as_bytes().to_vec())
}

#[cfg(test)]
mod tests {
    use super::*;
    use p256::ecdsa::{signature::Verifier, VerifyingKey};

    #[test]
    fn a_created_passkey_signs_what_a_site_can_verify() {
        let k = new_key();
        let ad = auth_data("example.com", None);
        let cd = client_data_json("webauthn.get", "Y2hhbGxlbmdl", "https://example.com");
        let der = sign(&k.secret, &ad, &cd).unwrap();

        let mut sec1 = vec![0x04];
        sec1.extend_from_slice(&k.x);
        sec1.extend_from_slice(&k.y);
        let vk = VerifyingKey::from_sec1_bytes(&sec1).unwrap();
        let mut msg = ad.clone();
        msg.extend_from_slice(&Sha256::digest(cd.as_bytes()));
        assert!(vk.verify(&msg, &Signature::from_der(&der).unwrap()).is_ok());
        assert_eq!(public_of(&k.secret), Some((k.x, k.y)));
    }

    #[test]
    fn attested_data_has_the_layout_websites_parse() {
        let k = new_key();
        let ad = auth_data("example.com", Some((&k.credential_id, &k.x, &k.y)));
        assert_eq!(&ad[..32], Sha256::digest(b"example.com").as_slice());
        assert_eq!(ad[32], 0x45);
        assert_eq!(&ad[33..37], &[0, 0, 0, 0]);
        assert_eq!(&ad[37..53], &[0u8; 16]);
        assert_eq!(u16::from_be_bytes([ad[53], ad[54]]) as usize, 32);
        assert_eq!(&ad[55..87], k.credential_id.as_slice());
        assert_eq!(&ad[87..97], &[0xa5, 0x01, 0x02, 0x03, 0x26, 0x20, 0x01, 0x21, 0x58, 0x20]);
        assert_eq!(ad.len(), 87 + 77);
        let obj = attestation_object(&ad);
        assert_eq!(&obj[..3], &[0xa3, 0x63, b'f']);
        assert!(obj.ends_with(&ad));
        assert_eq!(spki(&k.x, &k.y).len(), 91);
    }

    #[test]
    fn the_relying_party_id_must_belong_to_the_site() {
        assert!(rp_id_ok("example.com", "login.example.com", "example.com"));
        assert!(rp_id_ok("login.example.com", "login.example.com", "example.com"));
        assert!(rp_id_ok("example.com", "example.com", "example.com"));
        assert!(!rp_id_ok("com", "example.com", "example.com"));
        assert!(!rp_id_ok("co.uk", "foo.example.co.uk", "example.co.uk"));
        assert!(!rp_id_ok("other.com", "example.com", "example.com"));
        assert!(!rp_id_ok("example.com", "evilexample.com", "evilexample.com"));
        assert_eq!(unb64u(&b64u(b"hi there")).unwrap(), b"hi there");
    }
}
