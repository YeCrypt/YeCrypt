use std::fs;
use std::path::PathBuf;
use std::sync::Mutex;

use base64::{engine::general_purpose::STANDARD as B64, Engine as _};
use rand::rngs::SysRng;
use rand_core::{Rng as _, UnwrapErr};
use serde::{Deserialize, Serialize};
use sha3::{Digest, Sha3_256};
use zeroize::Zeroizing;

use crate::error::{Result, YeCryptError};

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct HardwareKeyRecord {
    pub id: String,
    pub label: String,
    pub credential_id_b64: String,
    pub rp_id: String,
    pub created_at: String,
    pub unlock_master_lock: bool,
    pub prf_supported: bool,
    pub hmac_salt_b64: String,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct HardwareKeySummary {
    pub id: String,
    pub label: String,
    pub created_at: String,
    pub unlock_master_lock: bool,
    pub prf_supported: bool,
}

impl From<&HardwareKeyRecord> for HardwareKeySummary {
    fn from(r: &HardwareKeyRecord) -> Self {
        Self {
            id: r.id.clone(),
            label: r.label.clone(),
            created_at: r.created_at.clone(),
            unlock_master_lock: r.unlock_master_lock,
            prf_supported: r.prf_supported,
        }
    }
}

pub struct HardwareKeyVault {
    file_path: PathBuf,
    records: Mutex<Vec<HardwareKeyRecord>>,
}

impl HardwareKeyVault {
    pub fn load(app_data_dir: PathBuf) -> Result<Self> {
        fs::create_dir_all(&app_data_dir)?;
        let file_path = app_data_dir.join("hardware_keys.json");
        let records = if file_path.exists() {
            let raw = crate::at_rest::read_to_string(&file_path)?;
            serde_json::from_str(&raw).unwrap_or_default()
        } else {
            Vec::new()
        };
        Ok(Self {
            file_path,
            records: Mutex::new(records),
        })
    }

    fn persist(&self, records: &[HardwareKeyRecord]) -> Result<()> {
        let json = serde_json::to_string_pretty(records)
            .map_err(|e| YeCryptError::Serialization(e.to_string()))?;
        crate::at_rest::write(&self.file_path, json)?;
        Ok(())
    }

    pub fn list(&self) -> Result<Vec<HardwareKeySummary>> {
        let guard = self
            .records
            .lock()
            .map_err(|_| YeCryptError::PqcError("Hardware key vault lock poisoned".into()))?;
        Ok(guard.iter().map(HardwareKeySummary::from).collect())
    }

    pub fn get(&self, id: &str) -> Result<HardwareKeyRecord> {
        let guard = self
            .records
            .lock()
            .map_err(|_| YeCryptError::PqcError("Hardware key vault lock poisoned".into()))?;
        guard
            .iter()
            .find(|r| r.id == id)
            .cloned()
            .ok_or_else(|| YeCryptError::InvalidPath("Hardware key not found".into()))
    }

    pub fn add_record(&self, rec: HardwareKeyRecord) -> Result<HardwareKeySummary> {
        let mut guard = self
            .records
            .lock()
            .map_err(|_| YeCryptError::PqcError("Hardware key vault lock poisoned".into()))?;
        let summary = HardwareKeySummary::from(&rec);
        guard.push(rec);
        self.persist(&guard)?;
        Ok(summary)
    }

    pub fn set_unlock_master_lock(&self, id: &str, enabled: bool) -> Result<()> {
        let mut guard = self
            .records
            .lock()
            .map_err(|_| YeCryptError::PqcError("Hardware key vault lock poisoned".into()))?;
        let rec = guard
            .iter_mut()
            .find(|r| r.id == id)
            .ok_or_else(|| YeCryptError::InvalidPath("Hardware key not found".into()))?;
        rec.unlock_master_lock = enabled;
        self.persist(&guard)
    }

    pub fn delete(&self, id: &str) -> Result<()> {
        let mut guard = self
            .records
            .lock()
            .map_err(|_| YeCryptError::PqcError("Hardware key vault lock poisoned".into()))?;
        guard.retain(|r| r.id != id);
        self.persist(&guard)
    }

    pub fn unlock_candidates(&self) -> Result<Vec<HardwareKeyRecord>> {
        let guard = self
            .records
            .lock()
            .map_err(|_| YeCryptError::PqcError("Hardware key vault lock poisoned".into()))?;
        Ok(guard
            .iter()
            .filter(|r| r.unlock_master_lock)
            .cloned()
            .collect())
    }
}

#[cfg(target_os = "windows")]
mod win_webauthn {
    use super::*;
    use std::ffi::c_void;
    use std::ptr::{null, null_mut};

    type Hwnd = isize;
    type Hresult = i32;
    type Dword = u32;
    type Bool = i32;
    type Long = i32;

    const TRUE_VAL: Bool = 1;
    const FALSE_VAL: Bool = 0;

    const WEBAUTHN_RP_ENTITY_INFORMATION_VERSION_1: Dword = 1;
    const WEBAUTHN_USER_ENTITY_INFORMATION_VERSION_1: Dword = 1;
    const WEBAUTHN_CLIENT_DATA_CURRENT_VERSION: Dword = 1;
    const WEBAUTHN_COSE_CREDENTIAL_PARAMETER_CURRENT_VERSION: Dword = 1;
    const WEBAUTHN_CREDENTIAL_CURRENT_VERSION: Dword = 1;

    const WEBAUTHN_COSE_ALGORITHM_ECDSA_P256_WITH_SHA256: Long = -7;
    const WEBAUTHN_COSE_ALGORITHM_RSASSA_PKCS1_V1_5_WITH_SHA256: Long = -257;

    const WEBAUTHN_AUTHENTICATOR_ATTACHMENT_CROSS_PLATFORM: Dword = 2;
    const WEBAUTHN_USER_VERIFICATION_REQUIREMENT_PREFERRED: Dword = 2;
    const WEBAUTHN_ATTESTATION_CONVEYANCE_PREFERENCE_NONE: Dword = 1;
    const WEBAUTHN_AUTHENTICATOR_HMAC_SECRET_VALUES_FLAG: Dword = 0x0010_0000;

    #[repr(C)]
    struct Guid {
        data1: u32,
        data2: u16,
        data3: u16,
        data4: [u8; 8],
    }

    #[repr(C)]
    struct RpEntityInfo {
        dw_version: Dword,
        pwsz_id: *const u16,
        pwsz_name: *const u16,
        pwsz_icon: *const u16,
    }

    #[repr(C)]
    struct UserEntityInfo {
        dw_version: Dword,
        cb_id: Dword,
        pb_id: *mut u8,
        pwsz_name: *const u16,
        pwsz_icon: *const u16,
        pwsz_display_name: *const u16,
    }

    #[repr(C)]
    struct ClientData {
        dw_version: Dword,
        cb_client_data_json: Dword,
        pb_client_data_json: *mut u8,
        pwsz_hash_alg_id: *const u16,
    }

    #[repr(C)]
    struct CoseCredParam {
        dw_version: Dword,
        pwsz_credential_type: *const u16,
        l_alg: Long,
    }

    #[repr(C)]
    struct CoseCredParams {
        c_credential_parameters: Dword,
        p_credential_parameters: *mut CoseCredParam,
    }

    #[repr(C)]
    #[derive(Clone, Copy)]
    struct Credential {
        dw_version: Dword,
        cb_id: Dword,
        pb_id: *mut u8,
        pwsz_credential_type: *const u16,
    }

    #[repr(C)]
    struct Credentials {
        c_credentials: Dword,
        p_credentials: *mut Credential,
    }

    #[repr(C)]
    struct Extension {
        pwsz_extension_identifier: *const u16,
        cb_extension: Dword,
        pv_extension: *mut c_void,
    }

    #[repr(C)]
    struct Extensions {
        c_extensions: Dword,
        p_extensions: *mut Extension,
    }

    #[repr(C)]
    struct HmacSecretSalt {
        cb_first: Dword,
        pb_first: *mut u8,
        cb_second: Dword,
        pb_second: *mut u8,
    }

    #[repr(C)]
    struct CredWithHmacSecretSalt {
        cb_cred_id: Dword,
        pb_cred_id: *mut u8,
        p_hmac_secret_salt: *mut HmacSecretSalt,
    }

    #[repr(C)]
    struct HmacSecretSaltValues {
        p_global_hmac_salt: *mut HmacSecretSalt,
        c_cred_with_hmac_secret_salt_list: Dword,
        p_cred_with_hmac_secret_salt_list: *mut CredWithHmacSecretSalt,
    }

    #[repr(C)]
    struct MakeCredentialOptions {
        dw_version: Dword,
        dw_timeout_milliseconds: Dword,
        credential_list: Credentials,
        extensions: Extensions,
        dw_authenticator_attachment: Dword,
        b_require_resident_key: Bool,
        dw_user_verification_requirement: Dword,
        dw_attestation_conveyance_preference: Dword,
        dw_flags: Dword,
        p_cancellation_id: *mut Guid,
        p_exclude_credential_list: *mut c_void,
        dw_enterprise_attestation: Dword,
        dw_large_blob_support: Dword,
        b_prefer_resident_key: Bool,
        b_browser_in_private_mode: Bool,
        b_enable_prf: Bool,
    }

    #[repr(C)]
    struct GetAssertionOptions {
        dw_version: Dword,
        dw_timeout_milliseconds: Dword,
        credential_list: Credentials,
        extensions: Extensions,
        dw_authenticator_attachment: Dword,
        dw_user_verification_requirement: Dword,
        dw_flags: Dword,
        pwsz_u2f_app_id: *const u16,
        pb_u2f_app_id: *mut Bool,
        p_cancellation_id: *mut Guid,
        p_allow_credential_list: *mut c_void,
        dw_cred_large_blob_operation: Dword,
        cb_cred_large_blob: Dword,
        pb_cred_large_blob: *mut u8,
        p_hmac_secret_salt_values: *mut HmacSecretSaltValues,
        b_browser_in_private_mode: Bool,
    }

    #[repr(C)]
    struct CredentialAttestation {
        dw_version: Dword,
        pwsz_format_type: *const u16,
        cb_authenticator_data: Dword,
        pb_authenticator_data: *mut u8,
        cb_attestation: Dword,
        pb_attestation: *mut u8,
        dw_attestation_decode_type: Dword,
        pv_attestation_decode: *mut c_void,
        cb_attestation_object: Dword,
        pb_attestation_object: *mut u8,
        cb_credential_id: Dword,
        pb_credential_id: *mut u8,
        extensions: Extensions,
        dw_used_transport: Dword,
        b_ep_att: Bool,
        b_large_blob_supported: Bool,
        b_resident_key: Bool,
        b_prf_enabled: Bool,
        cb_unsigned_extension_outputs: Dword,
        pb_unsigned_extension_outputs: *mut u8,
        p_hmac_secret: *mut HmacSecretSalt,
    }

    #[repr(C)]
    struct Assertion {
        dw_version: Dword,
        cb_authenticator_data: Dword,
        pb_authenticator_data: *mut u8,
        cb_signature: Dword,
        pb_signature: *mut u8,
        credential: Credential,
        cb_user_id: Dword,
        pb_user_id: *mut u8,
        extensions: Extensions,
        cb_cred_large_blob: Dword,
        pb_cred_large_blob: *mut u8,
        dw_cred_large_blob_status: Dword,
        p_hmac_secret: *mut HmacSecretSalt,
    }

    #[link(name = "user32")]
    extern "system" {
        fn GetForegroundWindow() -> Hwnd;
    }

    #[link(name = "webauthn")]
    extern "system" {
        fn WebAuthNGetApiVersionNumber() -> Dword;
        fn WebAuthNAuthenticatorMakeCredential(
            h_wnd: Hwnd,
            p_rp_information: *const RpEntityInfo,
            p_user_information: *const UserEntityInfo,
            p_pub_key_cred_params: *const CoseCredParams,
            p_webauthn_client_data: *const ClientData,
            p_options: *const MakeCredentialOptions,
            pp_attestation: *mut *mut CredentialAttestation,
        ) -> Hresult;
        fn WebAuthNAuthenticatorGetAssertion(
            h_wnd: Hwnd,
            pwsz_rp_id: *const u16,
            p_webauthn_client_data: *const ClientData,
            p_options: *const GetAssertionOptions,
            pp_assertion: *mut *mut Assertion,
        ) -> Hresult;
        fn WebAuthNFreeCredentialAttestation(p_attestation: *mut CredentialAttestation);
        fn WebAuthNFreeAssertion(p_assertion: *mut Assertion);
    }

    fn to_wide(s: &str) -> Vec<u16> {
        s.encode_utf16().chain(std::iter::once(0)).collect()
    }

    fn make_client_data_json(kind: &str, challenge: &[u8]) -> Vec<u8> {
        let ch = B64.encode(challenge);
        format!(
            r#"{{"type":"{kind}","challenge":"{ch}","origin":"https://yecrypt.local","crossOrigin":false}}"#
        )
        .into_bytes()
    }

    pub fn enroll(label: &str) -> Result<HardwareKeyRecord> {
        let api_ver = unsafe { WebAuthNGetApiVersionNumber() };
        if api_ver == 0 {
            return Err(YeCryptError::PqcError(
                "Windows WebAuthn API is not available on this system".into(),
            ));
        }

        let mut rng = UnwrapErr(SysRng);
        let mut user_id = [0u8; 16];
        let mut challenge = [0u8; 32];
        let mut hmac_salt = [0u8; 32];
        let mut id_bytes = [0u8; 8];
        rng.fill_bytes(&mut user_id);
        rng.fill_bytes(&mut challenge);
        rng.fill_bytes(&mut hmac_salt);
        rng.fill_bytes(&mut id_bytes);

        let rp_id = "yecrypt.local";
        let rp_id_w = to_wide(rp_id);
        let rp_name_w = to_wide("YeCrypt Post-Quantum Vault");
        let user_name_w = to_wide(label);
        let user_disp_w = to_wide(label);
        let cred_type_w = to_wide("public-key");
        let hash_alg_w = to_wide("SHA-256");
        let ext_hmac_w = to_wide("hmac-secret");

        let rp_info = RpEntityInfo {
            dw_version: WEBAUTHN_RP_ENTITY_INFORMATION_VERSION_1,
            pwsz_id: rp_id_w.as_ptr(),
            pwsz_name: rp_name_w.as_ptr(),
            pwsz_icon: null(),
        };

        let user_info = UserEntityInfo {
            dw_version: WEBAUTHN_USER_ENTITY_INFORMATION_VERSION_1,
            cb_id: user_id.len() as Dword,
            pb_id: user_id.as_mut_ptr(),
            pwsz_name: user_name_w.as_ptr(),
            pwsz_icon: null(),
            pwsz_display_name: user_disp_w.as_ptr(),
        };

        let mut cose_list = [
            CoseCredParam {
                dw_version: WEBAUTHN_COSE_CREDENTIAL_PARAMETER_CURRENT_VERSION,
                pwsz_credential_type: cred_type_w.as_ptr(),
                l_alg: WEBAUTHN_COSE_ALGORITHM_ECDSA_P256_WITH_SHA256,
            },
            CoseCredParam {
                dw_version: WEBAUTHN_COSE_CREDENTIAL_PARAMETER_CURRENT_VERSION,
                pwsz_credential_type: cred_type_w.as_ptr(),
                l_alg: WEBAUTHN_COSE_ALGORITHM_RSASSA_PKCS1_V1_5_WITH_SHA256,
            },
        ];
        let cose_params = CoseCredParams {
            c_credential_parameters: cose_list.len() as Dword,
            p_credential_parameters: cose_list.as_mut_ptr(),
        };

        let mut client_json = make_client_data_json("webauthn.create", &challenge);
        let client_data = ClientData {
            dw_version: WEBAUTHN_CLIENT_DATA_CURRENT_VERSION,
            cb_client_data_json: client_json.len() as Dword,
            pb_client_data_json: client_json.as_mut_ptr(),
            pwsz_hash_alg_id: hash_alg_w.as_ptr(),
        };

        let mut hmac_enable: Bool = TRUE_VAL;
        let mut ext = Extension {
            pwsz_extension_identifier: ext_hmac_w.as_ptr(),
            cb_extension: std::mem::size_of::<Bool>() as Dword,
            pv_extension: (&mut hmac_enable as *mut Bool).cast::<c_void>(),
        };

        let opts = MakeCredentialOptions {
            dw_version: api_ver.min(6),
            dw_timeout_milliseconds: 60_000,
            credential_list: Credentials {
                c_credentials: 0,
                p_credentials: null_mut(),
            },
            extensions: Extensions {
                c_extensions: 1,
                p_extensions: &mut ext,
            },
            dw_authenticator_attachment: WEBAUTHN_AUTHENTICATOR_ATTACHMENT_CROSS_PLATFORM,
            b_require_resident_key: FALSE_VAL,
            dw_user_verification_requirement: WEBAUTHN_USER_VERIFICATION_REQUIREMENT_PREFERRED,
            dw_attestation_conveyance_preference: WEBAUTHN_ATTESTATION_CONVEYANCE_PREFERENCE_NONE,
            dw_flags: 0,
            p_cancellation_id: null_mut(),
            p_exclude_credential_list: null_mut(),
            dw_enterprise_attestation: 0,
            dw_large_blob_support: 0,
            b_prefer_resident_key: FALSE_VAL,
            b_browser_in_private_mode: FALSE_VAL,
            b_enable_prf: TRUE_VAL,
        };

        let hwnd = unsafe { GetForegroundWindow() };
        let mut att_ptr: *mut CredentialAttestation = null_mut();
        let hr = unsafe {
            WebAuthNAuthenticatorMakeCredential(
                hwnd,
                &rp_info,
                &user_info,
                &cose_params,
                &client_data,
                &opts,
                &mut att_ptr,
            )
        };
        if hr != 0 || att_ptr.is_null() {
            return Err(YeCryptError::AuthenticationFailed);
        }

        let (cred_id, prf_ok) = unsafe {
            let att = &*att_ptr;
            let bytes = if att.cb_credential_id > 0 && !att.pb_credential_id.is_null() {
                std::slice::from_raw_parts(att.pb_credential_id, att.cb_credential_id as usize)
                    .to_vec()
            } else {
                Vec::new()
            };
            let prf = att.dw_version >= 5 && att.b_prf_enabled != 0;
            WebAuthNFreeCredentialAttestation(att_ptr);
            (bytes, prf)
        };

        if cred_id.is_empty() {
            return Err(YeCryptError::PqcError(
                "Hardware key did not return a credential ID".into(),
            ));
        }

        Ok(HardwareKeyRecord {
            id: hex::encode(id_bytes),
            label: label.trim().to_string(),
            credential_id_b64: B64.encode(cred_id),
            rp_id: rp_id.to_string(),
            created_at: chrono::Utc::now().to_rfc3339(),
            unlock_master_lock: true,
            prf_supported: prf_ok,
            hmac_salt_b64: B64.encode(hmac_salt),
        })
    }

    pub fn assert_and_derive(
        candidates: &[HardwareKeyRecord],
        derive_hmac: bool,
    ) -> Result<(String, Option<Zeroizing<[u8; 32]>>)> {
        if candidates.is_empty() {
            return Err(YeCryptError::InvalidPath(
                "No enrolled hardware keys found".into(),
            ));
        }

        let api_ver = unsafe { WebAuthNGetApiVersionNumber() };
        if api_ver == 0 {
            return Err(YeCryptError::PqcError(
                "Windows WebAuthn API is not available".into(),
            ));
        }

        let mut rng = UnwrapErr(SysRng);
        let mut challenge = [0u8; 32];
        rng.fill_bytes(&mut challenge);

        let rp_id_w = to_wide(&candidates[0].rp_id);
        let cred_type_w = to_wide("public-key");
        let hash_alg_w = to_wide("SHA-256");

        let mut raw_cred_ids: Vec<Vec<u8>> = Vec::with_capacity(candidates.len());
        let mut raw_salts: Vec<Vec<u8>> = Vec::with_capacity(candidates.len());
        for c in candidates {
            raw_cred_ids.push(
                B64.decode(&c.credential_id_b64)
                    .map_err(|e| YeCryptError::InvalidFormat(e.to_string()))?,
            );
            raw_salts.push(
                B64.decode(&c.hmac_salt_b64)
                    .map_err(|e| YeCryptError::InvalidFormat(e.to_string()))?,
            );
        }

        let mut cred_structs: Vec<Credential> = raw_cred_ids
            .iter_mut()
            .map(|cid| Credential {
                dw_version: WEBAUTHN_CREDENTIAL_CURRENT_VERSION,
                cb_id: cid.len() as Dword,
                pb_id: cid.as_mut_ptr(),
                pwsz_credential_type: cred_type_w.as_ptr(),
            })
            .collect();

        let mut salt_structs: Vec<HmacSecretSalt> = raw_salts
            .iter_mut()
            .map(|s| HmacSecretSalt {
                cb_first: s.len() as Dword,
                pb_first: s.as_mut_ptr(),
                cb_second: 0,
                pb_second: null_mut(),
            })
            .collect();

        let mut cred_salt_list: Vec<CredWithHmacSecretSalt> = raw_cred_ids
            .iter_mut()
            .zip(salt_structs.iter_mut())
            .map(|(cid, salt)| CredWithHmacSecretSalt {
                cb_cred_id: cid.len() as Dword,
                pb_cred_id: cid.as_mut_ptr(),
                p_hmac_secret_salt: salt as *mut HmacSecretSalt,
            })
            .collect();

        let mut salt_values = HmacSecretSaltValues {
            p_global_hmac_salt: null_mut(),
            c_cred_with_hmac_secret_salt_list: cred_salt_list.len() as Dword,
            p_cred_with_hmac_secret_salt_list: cred_salt_list.as_mut_ptr(),
        };

        let mut client_json = make_client_data_json("webauthn.get", &challenge);
        let client_data = ClientData {
            dw_version: WEBAUTHN_CLIENT_DATA_CURRENT_VERSION,
            cb_client_data_json: client_json.len() as Dword,
            pb_client_data_json: client_json.as_mut_ptr(),
            pwsz_hash_alg_id: hash_alg_w.as_ptr(),
        };

        let use_hmac = derive_hmac && api_ver >= 6;
        let opts = GetAssertionOptions {
            dw_version: if use_hmac { 6 } else { api_ver.min(4) },
            dw_timeout_milliseconds: 60_000,
            credential_list: Credentials {
                c_credentials: cred_structs.len() as Dword,
                p_credentials: cred_structs.as_mut_ptr(),
            },
            extensions: Extensions {
                c_extensions: 0,
                p_extensions: null_mut(),
            },
            dw_authenticator_attachment: WEBAUTHN_AUTHENTICATOR_ATTACHMENT_CROSS_PLATFORM,
            dw_user_verification_requirement: WEBAUTHN_USER_VERIFICATION_REQUIREMENT_PREFERRED,
            dw_flags: if use_hmac {
                WEBAUTHN_AUTHENTICATOR_HMAC_SECRET_VALUES_FLAG
            } else {
                0
            },
            pwsz_u2f_app_id: null(),
            pb_u2f_app_id: null_mut(),
            p_cancellation_id: null_mut(),
            p_allow_credential_list: null_mut(),
            dw_cred_large_blob_operation: 0,
            cb_cred_large_blob: 0,
            pb_cred_large_blob: null_mut(),
            p_hmac_secret_salt_values: if use_hmac {
                &mut salt_values
            } else {
                null_mut()
            },
            b_browser_in_private_mode: FALSE_VAL,
        };

        let hwnd = unsafe { GetForegroundWindow() };
        let mut assn_ptr: *mut Assertion = null_mut();
        let hr = unsafe {
            WebAuthNAuthenticatorGetAssertion(hwnd, rp_id_w.as_ptr(), &client_data, &opts, &mut assn_ptr)
        };
        if hr != 0 || assn_ptr.is_null() {
            return Err(YeCryptError::AuthenticationFailed);
        }

        let (matched_id, hmac_secret) = unsafe {
            let assn = &*assn_ptr;
            let used_cid = if assn.credential.cb_id > 0 && !assn.credential.pb_id.is_null() {
                std::slice::from_raw_parts(
                    assn.credential.pb_id,
                    assn.credential.cb_id as usize,
                )
            } else {
                &[]
            };
            let used_b64 = B64.encode(used_cid);
            let matched = candidates
                .iter()
                .find(|c| c.credential_id_b64 == used_b64)
                .map(|c| c.id.clone())
                .unwrap_or_else(|| candidates[0].id.clone());

            let secret = if assn.dw_version >= 3 && !assn.p_hmac_secret.is_null() {
                let hs = &*assn.p_hmac_secret;
                if hs.cb_first > 0 && !hs.pb_first.is_null() {
                    let raw = std::slice::from_raw_parts(hs.pb_first, hs.cb_first as usize);
                    let mut digest = Zeroizing::new([0u8; 32]);
                    let hash = Sha3_256::digest(raw);
                    digest.copy_from_slice(&hash);
                    Some(digest)
                } else {
                    None
                }
            } else {
                None
            };

            WebAuthNFreeAssertion(assn_ptr);
            (matched, secret)
        };

        Ok((matched_id, hmac_secret))
    }
}

pub fn enroll_hardware_key_native(label: &str) -> Result<HardwareKeyRecord> {
    if label.trim().is_empty() {
        return Err(YeCryptError::InvalidPath(
            "Hardware key label is required".into(),
        ));
    }
    #[cfg(target_os = "windows")]
    {
        win_webauthn::enroll(label)
    }
    #[cfg(not(target_os = "windows"))]
    {
        Err(YeCryptError::PqcError(
            "FIDO2 hardware key enrollment is currently supported on Windows".into(),
        ))
    }
}

pub fn verify_hardware_key_native(
    candidates: &[HardwareKeyRecord],
    derive_hmac: bool,
) -> Result<(String, Option<Zeroizing<[u8; 32]>>)> {
    #[cfg(target_os = "windows")]
    {
        win_webauthn::assert_and_derive(candidates, derive_hmac)
    }
    #[cfg(not(target_os = "windows"))]
    {
        let _ = (candidates, derive_hmac);
        Err(YeCryptError::PqcError(
            "FIDO2 hardware key verification is currently supported on Windows".into(),
        ))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn hardware_key_vault_persistence_and_toggle() {
        let dir = std::env::temp_dir().join(format!("yecrypt_hw_{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);

        let vault = HardwareKeyVault::load(dir.clone()).unwrap();
        assert!(vault.list().unwrap().is_empty());

        let rec = HardwareKeyRecord {
            id: "hw01".into(),
            label: "YubiKey 5C NFC".into(),
            credential_id_b64: B64.encode(b"mock-cred-id"),
            rp_id: "yecrypt.local".into(),
            created_at: "2026-12-17T00:00:00Z".into(),
            unlock_master_lock: true,
            prf_supported: true,
            hmac_salt_b64: B64.encode([7u8; 32]),
        };
        vault.add_record(rec).unwrap();
        assert_eq!(vault.list().unwrap().len(), 1);
        assert_eq!(vault.unlock_candidates().unwrap().len(), 1);

        vault.set_unlock_master_lock("hw01", false).unwrap();
        assert_eq!(vault.unlock_candidates().unwrap().len(), 0);

        vault.delete("hw01").unwrap();
        assert!(vault.list().unwrap().is_empty());

        let _ = fs::remove_dir_all(&dir);
    }
}
