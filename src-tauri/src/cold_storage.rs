//! Hardware & Cold Storage: Air-Gapped QR Signing & YubiKey / FIDO2 Device Inspector.

use serde::Serialize;

use crate::crypto::signatures::{
    sign_raw_message_hybrid, verify_raw_message_hybrid, SigningVault,
};
use crate::error::{Result, YeCryptError};

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct AirGapQrPayload {
    pub qr_json: String,
    pub signer_label: String,
    pub signer_fingerprint: String,
    pub algorithm: String,
    pub payload_blake3: String,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct AirGapVerifyResult {
    pub valid: bool,
    pub signer_fingerprint: String,
    pub algorithm: String,
    pub payload_text: String,
    pub payload_blake3: String,
    pub reason: Option<String>,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct FidoDeviceEntry {
    pub name: String,
    pub manufacturer: String,
    pub device_class: String,
    pub instance_id: String,
    pub status: String,
    pub fido_or_smartcard: String,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct HardwareInspectReport {
    pub inspected_at: String,
    pub total_found: usize,
    pub devices: Vec<FidoDeviceEntry>,
    pub notes: Vec<String>,
}

#[tauri::command]
pub fn sign_airgap_qr_payload(
    signing_vault: tauri::State<'_, SigningVault>,
    signing_key_id: String,
    key_passphrase: Option<String>,
    payload_text: String,
) -> Result<AirGapQrPayload> {
    if payload_text.trim().is_empty() {
        return Err(YeCryptError::InvalidFormat("Payload text cannot be empty.".into()));
    }
    let bytes = payload_text.as_bytes();
    let payload_blake3 = blake3::hash(bytes).to_hex().to_string();
    let record = signing_vault.get(&signing_key_id)?;
    let (ml_sig, ed_sig) = sign_raw_message_hybrid(&record, key_passphrase.as_deref(), bytes)?;

    let qr_obj = serde_json::json!({
        "v": 1,
        "type": "yecrypt-airgap-sig",
        "payload": payload_text,
        "publicKeyB64": record.public_key_b64,
        "mlDsaSigB64": ml_sig,
        "ed25519SigB64": ed_sig,
        "signerLabel": record.label,
        "signerFingerprint": record.fingerprint_hex,
        "algorithm": "ML-DSA-87 + Ed25519",
    });
    let qr_json = serde_json::to_string(&qr_obj)
        .map_err(|e| YeCryptError::InvalidFormat(e.to_string()))?;

    Ok(AirGapQrPayload {
        qr_json,
        signer_label: record.label,
        signer_fingerprint: record.fingerprint_hex,
        algorithm: "ML-DSA-87 + Ed25519".into(),
        payload_blake3,
    })
}

#[tauri::command]
pub fn verify_airgap_qr_payload(qr_json: String) -> Result<AirGapVerifyResult> {
    let val: serde_json::Value = serde_json::from_str(qr_json.trim())
        .map_err(|e| YeCryptError::InvalidFormat(format!("Invalid Air-Gap QR JSON: {e}")))?;
    let payload_text = val["payload"]
        .as_str()
        .ok_or_else(|| YeCryptError::InvalidFormat("Missing 'payload' in QR data.".into()))?
        .to_string();
    let pk = val["publicKeyB64"]
        .as_str()
        .ok_or_else(|| YeCryptError::InvalidFormat("Missing 'publicKeyB64' in QR data.".into()))?;
    let ml_sig = val["mlDsaSigB64"]
        .as_str()
        .ok_or_else(|| YeCryptError::InvalidFormat("Missing 'mlDsaSigB64' in QR data.".into()))?;
    let ed_sig = val["ed25519SigB64"]
        .as_str()
        .ok_or_else(|| YeCryptError::InvalidFormat("Missing 'ed25519SigB64' in QR data.".into()))?;
    let signer_fingerprint = val["signerFingerprint"]
        .as_str()
        .unwrap_or("unknown")
        .to_string();
    let algorithm = val["algorithm"]
        .as_str()
        .unwrap_or("ML-DSA-87 + Ed25519")
        .to_string();

    let payload_blake3 = blake3::hash(payload_text.as_bytes()).to_hex().to_string();
    let (ml_ok, ed_ok) = verify_raw_message_hybrid(pk, ml_sig, ed_sig, payload_text.as_bytes())?;
    let valid = ml_ok && ed_ok;
    Ok(AirGapVerifyResult {
        valid,
        signer_fingerprint,
        algorithm,
        payload_text,
        payload_blake3,
        reason: if valid {
            None
        } else {
            Some("Signature mismatch".into())
        },
    })
}

#[tauri::command]
pub async fn inspect_fido_devices() -> Result<HardwareInspectReport> {
    tauri::async_runtime::spawn_blocking(move || {
        let mut devices = Vec::new();

        #[cfg(target_os = "windows")]
        {
            use std::os::windows::process::CommandExt;
            use std::process::Command;

            const CREATE_NO_WINDOW: u32 = 0x0800_0000;
            let ps = "Get-PnpDevice -PresentOnly -ErrorAction SilentlyContinue | \
                      Where-Object { $_.Class -in @('SmartCard','SmartCardReader','HIDClass','SecurityDevices') -and \
                      ($_.FriendlyName -match 'Yubi|FIDO|Solo|Nitro|Feitian|Titan|Smart|CTAP|CCID|U2F') } | \
                      Select-Object FriendlyName,Manufacturer,Class,InstanceId,Status | \
                      ConvertTo-Json -Compress";
            if let Ok(out) = Command::new("powershell")
                .args(["-NoProfile", "-NonInteractive", "-Command", ps])
                .creation_flags(CREATE_NO_WINDOW)
                .output()
            {
                let txt = String::from_utf8_lossy(&out.stdout).trim().to_string();
                if !txt.is_empty() {
                    if let Ok(val) = serde_json::from_str::<serde_json::Value>(&txt) {
                        let arr = match val {
                            serde_json::Value::Array(a) => a,
                            obj @ serde_json::Value::Object(_) => vec![obj],
                            _ => Vec::new(),
                        };
                        for item in arr {
                            let name = item["FriendlyName"].as_str().unwrap_or("Security Key").to_string();
                            let class = item["Class"].as_str().unwrap_or("HID").to_string();
                            let fido_type = if name.to_ascii_uppercase().contains("FIDO")
                                || name.to_ascii_uppercase().contains("U2F")
                                || name.to_ascii_uppercase().contains("YUBI")
                            {
                                "FIDO2 / WebAuthn"
                            } else {
                                "SmartCard / CCID"
                            };
                            devices.push(FidoDeviceEntry {
                                name,
                                manufacturer: item["Manufacturer"].as_str().unwrap_or("Unknown").to_string(),
                                device_class: class,
                                instance_id: item["InstanceId"].as_str().unwrap_or("").to_string(),
                                status: item["Status"].as_str().unwrap_or("OK").to_string(),
                                fido_or_smartcard: fido_type.into(),
                            });
                        }
                    }
                }
            }
        }

        let notes = vec![
            "Supports FIDO2/U2F USB security keys (YubiKey, Nitrokey, SoloKey, Titan) and CCID SmartCard readers.".into(),
            "For Air-Gapped Cold Storage, sign or export payloads on an offline machine and transfer via QR code.".into(),
        ];

        Ok(HardwareInspectReport {
            inspected_at: chrono::Local::now().format("%Y-%m-%d %H:%M:%S").to_string(),
            total_found: devices.len(),
            devices,
            notes,
        })
    })
    .await
    .map_err(|e| YeCryptError::InvalidPath(e.to_string()))?
}
