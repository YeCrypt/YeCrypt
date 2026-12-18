//! Windows Hello gate for the Master Lock, plus a random unlock token kept in Windows
//! Credential Manager.
//!
//! How it works: enabling it stores a random 32-byte token in Credential Manager (protected by
//! the user's Windows account) and only its SHA-256 hash in `master_lock.json`. To unlock, the
//! app asks Windows Hello (fingerprint, face or PIN) and, only if that succeeds, reads the token
//! and checks it against the hash. The token never reaches the UI.
//!
//! This is a convenience gate, not a cryptographic one: the Master Lock only decides whether the
//! screen opens and does not encrypt the vault, so a process already running as the same Windows
//! user could read the token without Hello. It does not weaken the passphrase.

use serde::Serialize;

use crate::error::{Result, YeCryptError};

const CREDENTIAL_TARGET: &str = "YeCrypt/MasterLock/Biometric";

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct HelloAvailability {
    pub available: bool,
    /// Why Hello can't be used (no biometrics enrolled, policy, unsupported OS...).
    pub reason: Option<String>,
    pub platform: &'static str,
}

#[cfg(windows)]
mod imp {
    use super::*;
    use windows::core::{factory, HSTRING, PWSTR};
    use windows_future::IAsyncOperation;
    use windows::Security::Credentials::UI::{
        UserConsentVerificationResult, UserConsentVerifier, UserConsentVerifierAvailability,
    };
    use windows::Win32::Foundation::HWND;
    use windows::Win32::Security::Credentials::{
        CredDeleteW, CredFree, CredReadW, CredWriteW, CREDENTIALW, CRED_PERSIST_LOCAL_MACHINE,
        CRED_TYPE_GENERIC,
    };
    use windows::Win32::System::WinRT::{
        IUserConsentVerifierInterop, RoInitialize, RO_INIT_MULTITHREADED,
    };

    fn err(context: &str, e: windows::core::Error) -> YeCryptError {
        YeCryptError::InvalidKey(format!("{context}: {e}"))
    }

    fn init_winrt() {
        // Already-initialised threads report S_FALSE / RPC_E_CHANGED_MODE; both are fine here.
        unsafe {
            let _ = RoInitialize(RO_INIT_MULTITHREADED);
        }
    }

    fn target_for(name: &str) -> Vec<u16> {
        name.encode_utf16().chain(Some(0)).collect()
    }

    pub fn availability() -> HelloAvailability {
        init_winrt();
        let result = UserConsentVerifier::CheckAvailabilityAsync().and_then(|op| op.join());
        match result {
            Ok(a) if a == UserConsentVerifierAvailability::Available => HelloAvailability {
                available: true,
                reason: None,
                platform: "windows",
            },
            Ok(a) => HelloAvailability {
                available: false,
                reason: Some(
                    match a {
                        UserConsentVerifierAvailability::DeviceNotPresent => {
                            "This PC has no Windows Hello compatible sensor."
                        }
                        UserConsentVerifierAvailability::NotConfiguredForUser => {
                            "Windows Hello is not set up for your account. Add a fingerprint, face or PIN in Windows Settings > Accounts > Sign-in options."
                        }
                        UserConsentVerifierAvailability::DisabledByPolicy => {
                            "Windows Hello is disabled by policy."
                        }
                        _ => "Windows Hello is busy or unavailable right now.",
                    }
                    .to_string(),
                ),
                platform: "windows",
            },
            Err(e) => HelloAvailability {
                available: false,
                reason: Some(format!("Windows Hello could not be queried: {e}")),
                platform: "windows",
            },
        }
    }

    /// Shows the Windows Hello prompt on top of `hwnd` and waits for the result.
    pub fn verify(hwnd: isize, message: &str) -> Result<()> {
        init_winrt();
        let interop = factory::<UserConsentVerifier, IUserConsentVerifierInterop>()
            .map_err(|e| err("Windows Hello is unavailable", e))?;
        let op: IAsyncOperation<UserConsentVerificationResult> = unsafe {
            interop.RequestVerificationForWindowAsync(
                HWND(hwnd as *mut core::ffi::c_void),
                &HSTRING::from(message),
            )
        }
        .map_err(|e| err("Could not open Windows Hello", e))?;
        let result = op.join().map_err(|e| err("Windows Hello failed", e))?;
        match result {
            UserConsentVerificationResult::Verified => Ok(()),
            UserConsentVerificationResult::Canceled => {
                Err(YeCryptError::InvalidKey("Windows Hello was cancelled.".into()))
            }
            UserConsentVerificationResult::RetriesExhausted => Err(YeCryptError::InvalidKey(
                "Too many failed Windows Hello attempts. Use your passphrase.".into(),
            )),
            UserConsentVerificationResult::DeviceNotPresent
            | UserConsentVerificationResult::NotConfiguredForUser
            | UserConsentVerificationResult::DisabledByPolicy => Err(YeCryptError::InvalidKey(
                "Windows Hello is not available on this account.".into(),
            )),
            _ => Err(YeCryptError::AuthenticationFailed),
        }
    }

    pub fn store_token(token: &[u8]) -> Result<()> {
        store_named(CREDENTIAL_TARGET, token)
    }

    /// Stores a secret in Credential Manager under its own target name.
    pub fn store_named(target_name: &str, token: &[u8]) -> Result<()> {
        let mut name = target_for(target_name);
        let mut blob = token.to_vec();
        let cred = CREDENTIALW {
            Type: CRED_TYPE_GENERIC,
            TargetName: PWSTR(name.as_mut_ptr()),
            CredentialBlobSize: blob.len() as u32,
            CredentialBlob: blob.as_mut_ptr(),
            Persist: CRED_PERSIST_LOCAL_MACHINE,
            ..Default::default()
        };
        let res = unsafe { CredWriteW(&cred, 0) };
        // Don't leave the token lying around in this buffer.
        blob.iter_mut().for_each(|b| *b = 0);
        res.map_err(|e| err("Could not save to Windows Credential Manager", e))
    }

    pub fn read_token() -> Result<Vec<u8>> {
        read_named(CREDENTIAL_TARGET)
    }

    pub fn read_named(target_name: &str) -> Result<Vec<u8>> {
        let name = target_for(target_name);
        let mut out: *mut CREDENTIALW = core::ptr::null_mut();
        unsafe {
            CredReadW(
                windows::core::PCWSTR(name.as_ptr()),
                CRED_TYPE_GENERIC,
                None,
                &mut out,
            )
        }
        .map_err(|e| err("No Windows Hello credential found", e))?;
        let token = unsafe {
            let c = &*out;
            let bytes = if c.CredentialBlob.is_null() {
                Vec::new()
            } else {
                core::slice::from_raw_parts(c.CredentialBlob, c.CredentialBlobSize as usize).to_vec()
            };
            CredFree(out as *const core::ffi::c_void);
            bytes
        };
        Ok(token)
    }

    pub fn delete_token() {
        delete_named(CREDENTIAL_TARGET);
    }

    pub fn delete_named(target_name: &str) {
        let name = target_for(target_name);
        unsafe {
            let _ = CredDeleteW(windows::core::PCWSTR(name.as_ptr()), CRED_TYPE_GENERIC, None);
        }
    }
}

#[cfg(not(windows))]
mod imp {
    use super::*;

    fn unsupported() -> YeCryptError {
        YeCryptError::InvalidKey("Windows Hello is only available on Windows.".into())
    }

    pub fn availability() -> HelloAvailability {
        HelloAvailability {
            available: false,
            reason: Some("Windows Hello is only available on Windows.".into()),
            platform: "other",
        }
    }
    pub fn verify(_hwnd: isize, _message: &str) -> Result<()> {
        Err(unsupported())
    }
    pub fn store_token(_token: &[u8]) -> Result<()> {
        Err(unsupported())
    }
    pub fn read_token() -> Result<Vec<u8>> {
        Err(unsupported())
    }
    pub fn delete_token() {}
    pub fn store_named(_target: &str, _token: &[u8]) -> Result<()> {
        Err(unsupported())
    }
    pub fn read_named(_target: &str) -> Result<Vec<u8>> {
        Err(unsupported())
    }
    pub fn delete_named(_target: &str) {}
}

pub use imp::{
    availability, delete_named, delete_token, read_named, read_token, store_named, store_token,
    verify,
};

/// SHA-256 of the unlock token, base64: what `master_lock.json` keeps instead of the token.
pub fn token_hash_b64(token: &[u8]) -> String {
    use base64::{engine::general_purpose::STANDARD as B64, Engine as _};
    use sha2::{Digest, Sha256};
    B64.encode(Sha256::digest(token))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn token_hash_is_stable_and_distinct() {
        assert_eq!(token_hash_b64(b"abc"), token_hash_b64(b"abc"));
        assert_ne!(token_hash_b64(b"abc"), token_hash_b64(b"abd"));
        // SHA-256("abc") in base64.
        assert_eq!(token_hash_b64(b"abc"), "ungWv48Bz+pBQUDeXa4iI7ADYaOWF3qctBD/YfIAFa0=");
    }
}
