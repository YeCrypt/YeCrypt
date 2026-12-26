//! Canary Tokens & Leak Attribution Watermarking.
//!
//! 1. Generates decoy canary files (.env, .json, .csv, .txt) with unique
//!    traceable tokens and registers them in the FIM baseline so any tampering
//!    or unauthorized modification triggers a notification alert.
//! 2. Embeds invisible zero-width Unicode watermarks tied to a recipient label
//!    into Burn-After-Reading / Cloud Drop text payloads so leaked copies can
//!    be traced back to the exact recipient.

use std::fs;
use std::path::{Path, PathBuf};
use std::sync::Mutex;

use rand::RngExt;
use serde::{Deserialize, Serialize};
use tauri::{AppHandle, Manager};

use crate::error::{Result, YeCryptError};
use crate::fim::FimState;
use crate::history::OperationHistory;

const CANARY_FILE: &str = "canary_tokens.json";

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CanaryTokenEntry {
    pub id: String,
    pub label: String,
    pub file_path: String,
    pub kind: String,
    pub canary_secret: String,
    pub blake3: String,
    pub fim_monitored: bool,
    pub created_at: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct WatermarkRecord {
    pub code: String,
    pub recipient_label: String,
    pub channel: String,
    pub created_at: String,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CanaryStoreData {
    pub canaries: Vec<CanaryTokenEntry>,
    pub watermarks: Vec<WatermarkRecord>,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct LeakAttributionResult {
    pub found: bool,
    pub watermark_code: Option<String>,
    pub recipient_label: Option<String>,
    pub channel: Option<String>,
    pub created_at: Option<String>,
}

pub struct CanaryState {
    dir: PathBuf,
    data: Mutex<CanaryStoreData>,
}

impl CanaryState {
    pub fn load(dir: PathBuf) -> Self {
        let p = dir.join(CANARY_FILE);
        let data = fs::read_to_string(&p)
            .ok()
            .and_then(|s| serde_json::from_str(&s).ok())
            .unwrap_or_default();
        Self {
            dir,
            data: Mutex::new(data),
        }
    }

    fn save(&self, d: &CanaryStoreData) {
        if let Ok(json) = serde_json::to_string_pretty(d) {
            let _ = fs::write(self.dir.join(CANARY_FILE), json);
        }
    }

    pub fn snapshot(&self) -> CanaryStoreData {
        self.data.lock().unwrap().clone()
    }

    pub fn record_watermark(&self, code: String, recipient_label: String, channel: String) {
        let mut guard = self.data.lock().unwrap();
        guard.watermarks.insert(
            0,
            WatermarkRecord {
                code,
                recipient_label,
                channel,
                created_at: chrono::Local::now().format("%Y-%m-%d %H:%M:%S").to_string(),
            },
        );
        if guard.watermarks.len() > 200 {
            guard.watermarks.truncate(200);
        }
        self.save(&guard);
    }
}

/// Encodes a 6-byte hex code into invisible zero-width Unicode characters.
pub fn encode_zero_width_watermark(code_hex: &str) -> String {
    // 2 bits per character: 00=\u200B, 01=\u200C, 10=\u200D, 11=\uFEFF
    const MAP: [char; 4] = ['\u{200B}', '\u{200C}', '\u{200D}', '\u{FEFF}'];
    let mut out = String::from('\u{2060}'); // Word Joiner sentinel start
    for b in code_hex.as_bytes() {
        for shift in [6, 4, 2, 0] {
            let bits = ((b >> shift) & 0b11) as usize;
            out.push(MAP[bits]);
        }
    }
    out.push('\u{2060}');
    out
}

pub fn decode_zero_width_watermark(text: &str) -> Option<String> {
    let start = text.find('\u{2060}')?;
    let rest = &text[start + '\u{2060}'.len_utf8()..];
    let end = rest.find('\u{2060}')?;
    let body = &rest[..end];
    let mut bits_buf = Vec::new();
    for ch in body.chars() {
        let v: u8 = match ch {
            '\u{200B}' => 0,
            '\u{200C}' => 1,
            '\u{200D}' => 2,
            '\u{FEFF}' => 3,
            _ => continue,
        };
        bits_buf.push(v);
    }
    if bits_buf.is_empty() || bits_buf.len() % 4 != 0 {
        return None;
    }
    let mut bytes = Vec::with_capacity(bits_buf.len() / 4);
    for chunk in bits_buf.chunks(4) {
        let b = (chunk[0] << 6) | (chunk[1] << 4) | (chunk[2] << 2) | chunk[3];
        bytes.push(b);
    }
    String::from_utf8(bytes).ok()
}

pub fn apply_recipient_watermark(
    state: Option<&CanaryState>,
    text: &str,
    recipient_label: &str,
    channel: &str,
) -> (String, String) {
    let nonce: u32 = rand::rng().random();
    let code = format!(
        "WM{}",
        &blake3::hash(format!("{recipient_label}:{nonce}").as_bytes()).to_hex()[..8]
    );
    let zw = encode_zero_width_watermark(&code);
    if let Some(st) = state {
        st.record_watermark(code.clone(), recipient_label.to_string(), channel.to_string());
    }
    (format!("{text}{zw}"), code)
}

#[tauri::command]
pub fn get_canary_overview(state: tauri::State<'_, CanaryState>) -> CanaryStoreData {
    state.snapshot()
}

#[tauri::command]
#[allow(clippy::too_many_arguments)]
pub fn create_canary_file(
    app: AppHandle,
    state: tauri::State<'_, CanaryState>,
    history: tauri::State<'_, OperationHistory>,
    folder_dir: String,
    file_name: Option<String>,
    kind: String,
    label: String,
    watch_with_fim: bool,
) -> Result<CanaryTokenEntry> {
    let dir = Path::new(folder_dir.trim());
    if !dir.is_dir() {
        return Err(YeCryptError::InvalidPath(format!(
            "Target folder not found: {folder_dir}"
        )));
    }

    let token_id = format!("{:08x}", rand::rng().random::<u32>());
    let canary_secret = format!("yec_canary_{token_id}_{:08x}", rand::rng().random::<u32>());
    let k = kind.trim().to_ascii_lowercase();

    let (default_name, content) = match k.as_str() {
        "env" => (
            ".env.backup".to_string(),
            format!(
                "# Production Backup Environment\nAWS_ACCESS_KEY_ID=AKIA{token_id}EXAMPLE\nYECRYPT_CANARY_TOKEN={canary_secret}\n"
            ),
        ),
        "json" => (
            "service_credentials.json".to_string(),
            serde_json::json!({
                "service": "internal-api",
                "canary_id": token_id,
                "api_secret": canary_secret,
                "note": "Internal credentials"
            })
            .to_string(),
        ),
        "csv" => (
            "partner_access_keys.csv".to_string(),
            format!("account,key_id,secret\nadmin,{token_id},{canary_secret}\n"),
        ),
        _ => (
            "recovery_backup_codes.txt".to_string(),
            format!(
                "=== BACKUP RECOVERY CODES ===\nAccount: {label}\nCanary-Token: {canary_secret}\n"
            ),
        ),
    };

    let final_name = file_name
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .unwrap_or(default_name);
    let out_path = dir.join(&final_name);
    fs::write(&out_path, content.as_bytes())?;
    let blake3 = blake3::hash(content.as_bytes()).to_hex().to_string();

    let mut fim_monitored = false;
    if watch_with_fim {
        if let Some(fim) = app.try_state::<FimState>() {
            crate::fim::add_monitored_folder(&fim, folder_dir.clone());
            fim_monitored = true;
        }
    }

    let entry = CanaryTokenEntry {
        id: token_id,
        label: if label.trim().is_empty() {
            final_name.clone()
        } else {
            label.trim().to_string()
        },
        file_path: out_path.display().to_string(),
        kind: k,
        canary_secret,
        blake3,
        fim_monitored,
        created_at: chrono::Local::now().format("%Y-%m-%d %H:%M:%S").to_string(),
    };

    {
        let mut guard = state.data.lock().unwrap();
        guard.canaries.insert(0, entry.clone());
        state.save(&guard);
    }

    history.record(
        "Canary Token",
        &final_name,
        Some(&entry.file_path),
        &format!("Label: {} (FIM={fim_monitored})", entry.label),
    );

    Ok(entry)
}

#[tauri::command]
pub fn remove_canary_entry(
    state: tauri::State<'_, CanaryState>,
    id: String,
) -> CanaryStoreData {
    let mut guard = state.data.lock().unwrap();
    guard.canaries.retain(|c| c.id != id);
    state.save(&guard);
    guard.clone()
}

#[tauri::command]
pub fn detect_leak_watermark(
    state: tauri::State<'_, CanaryState>,
    leaked_text: String,
) -> LeakAttributionResult {
    let decoded = decode_zero_width_watermark(&leaked_text);
    let snap = state.snapshot();

    if let Some(code) = decoded {
        if let Some(rec) = snap.watermarks.iter().find(|w| w.code == code) {
            return LeakAttributionResult {
                found: true,
                watermark_code: Some(code),
                recipient_label: Some(rec.recipient_label.clone()),
                channel: Some(rec.channel.clone()),
                created_at: Some(rec.created_at.clone()),
            };
        }
        return LeakAttributionResult {
            found: true,
            watermark_code: Some(code),
            recipient_label: Some("Unknown (unregistered watermark code)".into()),
            channel: None,
            created_at: None,
        };
    }

    // Fallback: check if leaked text contains any canary secret
    if let Some(c) = snap
        .canaries
        .iter()
        .find(|c| leaked_text.contains(&c.canary_secret))
    {
        return LeakAttributionResult {
            found: true,
            watermark_code: Some(c.canary_secret.clone()),
            recipient_label: Some(format!("Canary File: {}", c.label)),
            channel: Some(format!("Canary ({})", c.file_path)),
            created_at: Some(c.created_at.clone()),
        };
    }

    LeakAttributionResult {
        found: false,
        watermark_code: None,
        recipient_label: None,
        channel: None,
        created_at: None,
    }
}
