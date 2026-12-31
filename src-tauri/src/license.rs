use std::fs;
use std::path::{Path, PathBuf};
use std::sync::Mutex;
use std::time::{SystemTime, UNIX_EPOCH};

use base64::{engine::general_purpose::URL_SAFE_NO_PAD as B64URL, Engine as _};
use ed25519_dalek::{Signature, Signer, SigningKey, Verifier, VerifyingKey};
use rand::rngs::SysRng;
use rand_core::{Rng as _, UnwrapErr};
use serde::{Deserialize, Serialize};
use zeroize::Zeroizing;

use crate::error::{Result, YeCryptError};

const LICENSE_PREFIX: &str = "YEDW1";
const LICENSE_DOMAIN: &[u8] = b"YeDawa-License-v1\n";

/// Official YeDawa Ed25519 verification public key (overrideable at build time via YEDAWA_LICENSE_PUBKEY).
const DEFAULT_YEDAWA_PUBKEY_B64URL: &str = "8fL9rN2vX5qK8mP3wZ7tB4yH1jD6cV0sA9eG2nM5kQA";

fn active_vendor_pubkey_b64url() -> &'static str {
    option_env!("YEDAWA_LICENSE_PUBKEY").unwrap_or(DEFAULT_YEDAWA_PUBKEY_B64URL)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum LicenseTier {
    Personal,
    Pro,
    Business,
}

impl std::fmt::Display for LicenseTier {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Personal => write!(f, "Personal"),
            Self::Pro => write!(f, "Pro"),
            Self::Business => write!(f, "Business"),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct LicensePayload {
    pub license_id: String,
    pub tier: LicenseTier,
    pub holder_name: String,
    pub holder_email: String,
    pub seats: u32,
    pub issued_at_unix: u64,
    pub expires_at_unix: u64,
    pub issuer: String,
    #[serde(default)]
    pub theme_bundle_url: Option<String>,
    #[serde(default)]
    pub corporate_portal_url: Option<String>,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct LicenseStatus {
    pub activated: bool,
    pub valid: bool,
    pub expired: bool,
    pub license_id: Option<String>,
    pub tier: Option<LicenseTier>,
    pub holder_name: Option<String>,
    pub holder_email: Option<String>,
    pub seats: u32,
    pub issued_at_unix: u64,
    pub expires_at_unix: u64,
    pub issuer: String,
    pub theme_bundle_url: Option<String>,
    pub corporate_portal_url: Option<String>,
    pub error: Option<String>,
}

impl LicenseStatus {
    pub fn unactivated() -> Self {
        Self {
            activated: false,
            valid: false,
            expired: false,
            license_id: None,
            tier: None,
            holder_name: None,
            holder_email: None,
            seats: 0,
            issued_at_unix: 0,
            expires_at_unix: 0,
            issuer: "YeDawa".into(),
            theme_bundle_url: None,
            corporate_portal_url: None,
            error: None,
        }
    }
}

#[derive(Debug, Serialize, Deserialize)]
struct StoredLicenseFile {
    token: String,
}

#[derive(Debug, Serialize, Deserialize)]
pub struct VendorKeyFile {
    pub issuer: String,
    pub public_key_b64url: String,
    pub private_key_b64url: String,
}

pub struct LicenseStore {
    file_path: PathBuf,
    token: Mutex<Option<String>>,
}

impl LicenseStore {
    pub fn load(app_data_dir: PathBuf) -> Result<Self> {
        fs::create_dir_all(&app_data_dir)?;
        let file_path = app_data_dir.join("license.json");
        let token = if file_path.exists() {
            let raw = fs::read_to_string(&file_path)?;
            serde_json::from_str::<StoredLicenseFile>(&raw)
                .ok()
                .map(|f| f.token)
        } else {
            None
        };
        Ok(Self {
            file_path,
            token: Mutex::new(token),
        })
    }

    pub fn status(&self) -> Result<LicenseStatus> {
        let guard = self
            .token
            .lock()
            .map_err(|_| YeCryptError::PqcError("License store lock poisoned".into()))?;
        let Some(ref tok) = *guard else {
            return Ok(LicenseStatus::unactivated());
        };
        match verify_license_token(tok, None) {
            Ok(s) => Ok(s),
            Err(e) => Ok(LicenseStatus {
                activated: true,
                valid: false,
                expired: false,
                license_id: None,
                tier: None,
                holder_name: None,
                holder_email: None,
                seats: 0,
                issued_at_unix: 0,
                expires_at_unix: 0,
                issuer: "YeDawa".into(),
                theme_bundle_url: None,
                corporate_portal_url: None,
                error: Some(e.to_string()),
            }),
        }
    }

    pub fn activate(&self, token: &str) -> Result<LicenseStatus> {
        let trimmed = token.trim();
        let status = verify_license_token(trimmed, None)?;
        if !status.valid {
            return Err(YeCryptError::InvalidKey(
                status
                    .error
                    .unwrap_or_else(|| "License is expired or invalid".into()),
            ));
        }
        let stored = StoredLicenseFile {
            token: trimmed.to_string(),
        };
        let json = serde_json::to_string_pretty(&stored)
            .map_err(|e| YeCryptError::Serialization(e.to_string()))?;
        fs::write(&self.file_path, json)?;
        let mut guard = self
            .token
            .lock()
            .map_err(|_| YeCryptError::PqcError("License store lock poisoned".into()))?;
        *guard = Some(trimmed.to_string());
        Ok(status)
    }

    pub fn clear(&self) -> Result<()> {
        if self.file_path.exists() {
            let _ = fs::remove_file(&self.file_path);
        }
        let mut guard = self
            .token
            .lock()
            .map_err(|_| YeCryptError::PqcError("License store lock poisoned".into()))?;
        *guard = None;
        Ok(())
    }
}

pub fn generate_vendor_keypair(out_path: &Path) -> Result<String> {
    let mut rng = UnwrapErr(SysRng);
    let mut seed = Zeroizing::new([0u8; 32]);
    rng.fill_bytes(&mut *seed);

    let sk = SigningKey::from_bytes(&seed);
    let vk = sk.verifying_key();
    let pub_b64 = B64URL.encode(vk.to_bytes());
    let priv_b64 = B64URL.encode(seed.as_slice());

    let key_file = VendorKeyFile {
        issuer: "YeDawa".into(),
        public_key_b64url: pub_b64.clone(),
        private_key_b64url: priv_b64,
    };
    if let Some(parent) = out_path.parent() {
        if !parent.as_os_str().is_empty() {
            fs::create_dir_all(parent)?;
        }
    }
    let json = serde_json::to_string_pretty(&key_file)
        .map_err(|e| YeCryptError::Serialization(e.to_string()))?;
    fs::write(out_path, json)?;
    Ok(pub_b64)
}

pub fn issue_signed_license(
    vendor_key_path: &Path,
    tier: LicenseTier,
    holder_name: &str,
    holder_email: &str,
    seats: u32,
    valid_days: u64,
) -> Result<String> {
    if holder_name.trim().is_empty() {
        return Err(YeCryptError::InvalidPath("Holder name is required".into()));
    }
    let raw = fs::read_to_string(vendor_key_path)?;
    let vk_file: VendorKeyFile =
        serde_json::from_str(&raw).map_err(|e| YeCryptError::Serialization(e.to_string()))?;
    let seed_bytes = Zeroizing::new(
        B64URL
            .decode(vk_file.private_key_b64url.trim())
            .map_err(|e| YeCryptError::InvalidKey(e.to_string()))?,
    );
    if seed_bytes.len() != 32 {
        return Err(YeCryptError::InvalidKey("Invalid vendor signing key".into()));
    }
    let mut seed = Zeroizing::new([0u8; 32]);
    seed.copy_from_slice(&seed_bytes);
    let sk = SigningKey::from_bytes(&seed);

    let now_unix = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);
    let expires_at_unix = if valid_days == 0 {
        0
    } else {
        now_unix + valid_days * 86_400
    };

    let mut id_bytes = [0u8; 4];
    UnwrapErr(SysRng).fill_bytes(&mut id_bytes);
    let license_id = format!("LIC-{}", hex::encode_upper(id_bytes));

    let payload = LicensePayload {
        license_id,
        tier,
        holder_name: holder_name.trim().to_string(),
        holder_email: holder_email.trim().to_string(),
        seats: seats.max(1),
        issued_at_unix: now_unix,
        expires_at_unix,
        issuer: vk_file.issuer,
        theme_bundle_url: None,
        corporate_portal_url: None,
    };

    let payload_json = serde_json::to_vec(&payload)
        .map_err(|e| YeCryptError::Serialization(e.to_string()))?;
    let payload_b64 = B64URL.encode(&payload_json);

    let mut msg = Vec::with_capacity(LICENSE_DOMAIN.len() + payload_b64.len());
    msg.extend_from_slice(LICENSE_DOMAIN);
    msg.extend_from_slice(payload_b64.as_bytes());
    let sig = sk.sign(&msg);
    let sig_b64 = B64URL.encode(sig.to_bytes());

    Ok(format!("{LICENSE_PREFIX}.{payload_b64}.{sig_b64}"))
}

pub fn verify_license_token(
    token: &str,
    override_pubkey_b64url: Option<&str>,
) -> Result<LicenseStatus> {
    let parts: Vec<&str> = token.trim().split('.').collect();
    if parts.len() != 3 || parts[0] != LICENSE_PREFIX {
        return Err(YeCryptError::InvalidFormat(
            "Invalid YeDawa license key format (expected YEDW1.<payload>.<sig>)".into(),
        ));
    }

    let pub_str: &str = override_pubkey_b64url.unwrap_or(active_vendor_pubkey_b64url());
    let pub_bytes = B64URL
        .decode(pub_str.trim())
        .map_err(|e| YeCryptError::InvalidKey(e.to_string()))?;
    let pub_arr: [u8; 32] = pub_bytes
        .try_into()
        .map_err(|_| YeCryptError::InvalidKey("Invalid YeDawa public key length".into()))?;
    let vk = VerifyingKey::from_bytes(&pub_arr)
        .map_err(|e| YeCryptError::InvalidKey(e.to_string()))?;

    let sig_bytes = B64URL
        .decode(parts[2])
        .map_err(|_| YeCryptError::InvalidFormat("Invalid license signature encoding".into()))?;
    let sig_arr: [u8; 64] = sig_bytes
        .try_into()
        .map_err(|_| YeCryptError::InvalidFormat("Invalid license signature length".into()))?;
    let sig = Signature::from_bytes(&sig_arr);

    let mut msg = Vec::with_capacity(LICENSE_DOMAIN.len() + parts[1].len());
    msg.extend_from_slice(LICENSE_DOMAIN);
    msg.extend_from_slice(parts[1].as_bytes());
    vk.verify(&msg, &sig)
        .map_err(|_| YeCryptError::AuthenticationFailed)?;

    let payload_bytes = B64URL
        .decode(parts[1])
        .map_err(|_| YeCryptError::InvalidFormat("Invalid license payload encoding".into()))?;
    let payload: LicensePayload = serde_json::from_slice(&payload_bytes)
        .map_err(|e| YeCryptError::Serialization(e.to_string()))?;

    let now_unix = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);
    let expired = payload.expires_at_unix > 0 && now_unix > payload.expires_at_unix;

    Ok(LicenseStatus {
        activated: true,
        valid: !expired,
        expired,
        license_id: Some(payload.license_id),
        tier: Some(payload.tier),
        holder_name: Some(payload.holder_name),
        holder_email: Some(payload.holder_email),
        seats: payload.seats,
        issued_at_unix: payload.issued_at_unix,
        expires_at_unix: payload.expires_at_unix,
        issuer: payload.issuer,
        theme_bundle_url: payload.theme_bundle_url,
        corporate_portal_url: payload.corporate_portal_url,
        error: if expired {
            Some("License has expired".into())
        } else {
            None
        },
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn vendor_keygen_issue_verify_and_tamper_detection() {
        let dir = std::env::temp_dir().join(format!("yecrypt_lic_{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();

        let vk_path = dir.join("yedawa_vendor.json");
        let pub_b64 = generate_vendor_keypair(&vk_path).unwrap();

        let token = issue_signed_license(
            &vk_path,
            LicenseTier::Business,
            "Acme Corp",
            "sec@acme.io",
            10,
            365,
        )
        .unwrap();
        assert!(token.starts_with("YEDW1."));

        let st = verify_license_token(&token, Some(&pub_b64)).unwrap();
        assert!(st.valid);
        assert!(!st.expired);
        assert_eq!(st.tier, Some(LicenseTier::Business));
        assert_eq!(st.holder_name.as_deref(), Some("Acme Corp"));
        assert_eq!(st.seats, 10);

        // Tampering payload must fail signature verification
        let mut tampered: Vec<String> = token.split('.').map(String::from).collect();
        tampered[1].push('A');
        assert!(verify_license_token(&tampered.join("."), Some(&pub_b64)).is_err());

        let _ = fs::remove_dir_all(&dir);
    }
}
