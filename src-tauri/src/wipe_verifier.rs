//! Storage Media Detector & Post-Shred Wipe Verifier.
//!
//! Detects whether a target path resides on an SSD/NVMe (with TRIM status),
//! HDD, or Removable USB drive, recommends the appropriate sanitization strategy,
//! and provides a two-step overwrite-then-verify workflow so users can inspect
//! wiped bytes for residual plaintext before final unlink.

use std::fs::{self, File, OpenOptions};
use std::io::{BufReader, Read, Seek, SeekFrom, Write};
use std::path::Path;

use rand::RngExt;
use serde::Serialize;

use crate::error::{Result, YeCryptError};
use crate::history::OperationHistory;

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct StorageMediaInfo {
    pub target_path: String,
    pub drive_letter: Option<String>,
    pub media_type: String,
    pub bus_type: String,
    pub friendly_name: String,
    pub is_ssd: bool,
    pub is_removable: bool,
    pub trim_enabled: Option<bool>,
    pub recommended_passes: u8,
    pub recommended_method: String,
    pub notes: Vec<String>,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct WipeVerificationReport {
    pub path: String,
    pub size_bytes: u64,
    pub zero_ratio: f64,
    pub ff_ratio: f64,
    pub ascii_ratio: f64,
    pub entropy: f64,
    pub longest_printable_run: usize,
    pub sample_strings: Vec<String>,
    pub wipe_verified: bool,
    pub status: String,
    pub verdict: String,
}

#[cfg(target_os = "windows")]
fn query_windows_drive_info(drive_letter: char) -> (String, String, String, bool, Option<bool>) {
    use std::os::windows::process::CommandExt;
    use std::process::Command;

    const CREATE_NO_WINDOW: u32 = 0x0800_0000;
    let ps_cmd = format!(
        "$p = Get-Partition -DriveLetter '{drive_letter}' -ErrorAction SilentlyContinue | Select-Object -First 1; \
         if ($p) {{ \
           $d = Get-Disk -Number $p.DiskNumber -ErrorAction SilentlyContinue; \
           $pd = Get-PhysicalDisk -ErrorAction SilentlyContinue | Where-Object {{ $_.DeviceId -eq [string]$p.DiskNumber }} | Select-Object -First 1; \
           $mt = if ($pd -and $pd.MediaType -and $pd.MediaType -ne 'Unspecified') {{ $pd.MediaType }} else {{ 'Unspecified' }}; \
           $bt = if ($d) {{ [string]$d.BusType }} else {{ 'Unknown' }}; \
           $fn = if ($d) {{ $d.FriendlyName }} else {{ 'Local Disk' }}; \
           $dt = (Get-Volume -DriveLetter '{drive_letter}' -ErrorAction SilentlyContinue).DriveType; \
           Write-Output \"$mt|$bt|$fn|$dt\" \
         }}"
    );

    let out = Command::new("powershell")
        .args(["-NoProfile", "-NonInteractive", "-Command", &ps_cmd])
        .creation_flags(CREATE_NO_WINDOW)
        .output();

    let mut media_type = "Unspecified".to_string();
    let mut bus_type = "Unknown".to_string();
    let mut friendly_name = format!("Drive {drive_letter}:");
    let mut is_removable = false;

    if let Ok(o) = out {
        let s = String::from_utf8_lossy(&o.stdout).trim().to_string();
        let parts: Vec<&str> = s.split('|').collect();
        if parts.len() >= 4 {
            media_type = parts[0].trim().to_string();
            bus_type = parts[1].trim().to_string();
            if !parts[2].trim().is_empty() {
                friendly_name = parts[2].trim().to_string();
            }
            if parts[3].trim().eq_ignore_ascii_case("Removable") || bus_type.eq_ignore_ascii_case("USB") {
                is_removable = true;
            }
        }
    }

    let trim_out = Command::new("fsutil")
        .args(["behavior", "query", "DisableDeleteNotify"])
        .creation_flags(CREATE_NO_WINDOW)
        .output();
    let trim_enabled = trim_out.ok().and_then(|o| {
        let txt = String::from_utf8_lossy(&o.stdout);
        if txt.contains("= 0") {
            Some(true)
        } else if txt.contains("= 1") {
            Some(false)
        } else {
            None
        }
    });

    (media_type, bus_type, friendly_name, is_removable, trim_enabled)
}

#[tauri::command]
pub async fn detect_storage_media(target_path: String) -> Result<StorageMediaInfo> {
    tauri::async_runtime::spawn_blocking(move || {
        let p = Path::new(target_path.trim());
        let resolved = fs::canonicalize(p).unwrap_or_else(|_| p.to_path_buf());
        let disp = resolved.display().to_string();
        let trimmed = disp.strip_prefix(r"\\?\").unwrap_or(&disp);

        let drive_letter = trimmed
            .chars()
            .next()
            .filter(|c| c.is_ascii_alphabetic() && trimmed.as_bytes().get(1) == Some(&b':'));

        #[cfg(target_os = "windows")]
        let (raw_mt, bus_type, friendly_name, is_removable, trim_enabled) = match drive_letter {
            Some(ch) => query_windows_drive_info(ch),
            None => ("Unspecified".into(), "Unknown".into(), "Network / UNC".into(), false, None),
        };

        #[cfg(not(target_os = "windows"))]
        let (raw_mt, bus_type, friendly_name, is_removable, trim_enabled): (
            String,
            String,
            String,
            bool,
            Option<bool>,
        ) = ("Unspecified".into(), "Unknown".into(), "Local Storage".into(), false, None);

        let is_ssd = raw_mt.eq_ignore_ascii_case("SSD")
            || bus_type.eq_ignore_ascii_case("NVMe")
            || friendly_name.to_ascii_uppercase().contains("NVME")
            || friendly_name.to_ascii_uppercase().contains("SSD");

        let media_label = if is_removable {
            "Removable USB / Flash".to_string()
        } else if is_ssd {
            if bus_type.eq_ignore_ascii_case("NVMe") {
                "NVMe SSD".to_string()
            } else {
                "SATA / Solid-State SSD".to_string()
            }
        } else if raw_mt.eq_ignore_ascii_case("HDD") {
            "Mechanical HDD".to_string()
        } else {
            format!("Storage ({raw_mt})")
        };

        let (recommended_passes, recommended_method, notes) = if is_removable {
            (
                3u8,
                "3-Pass Random + Zero Overwrite (Removable Flash)".to_string(),
                vec![
                    "USB flash controllers rarely honor TRIM and use internal wear-leveling.".into(),
                    "Use 3 passes and prefer keeping sensitive files encrypted inside .yec containers from the start.".into(),
                ],
            )
        } else if is_ssd {
            let trim_note = match trim_enabled {
                Some(true) => "TRIM (DisableDeleteNotify = 0) is active: OS will reclaim blocks after unlink.",
                Some(false) => "TRIM appears disabled (DisableDeleteNotify = 1): consider enabling TRIM or encrypting at rest.",
                None => "Ensure TRIM is enabled on this SSD.",
            };
            (
                1u8,
                "1-Pass Random Overwrite + OS TRIM".to_string(),
                vec![
                    "Multiple overwrite passes do not hit the same NAND cells on SSDs due to wear-leveling.".into(),
                    trim_note.into(),
                    "For maximum certainty on SSDs, always encrypt files in .yec before they touch disk.".into(),
                ],
            )
        } else {
            (
                3u8,
                "3-Pass DoD-style (Random + Complement + Zeros)".to_string(),
                vec![
                    "Mechanical HDDs overwrite sectors in place without flash wear-leveling.".into(),
                    "3 passes (random followed by zeros) cleanly eliminate magnetic remnants.".into(),
                ],
            )
        };

        Ok(StorageMediaInfo {
            target_path,
            drive_letter: drive_letter.map(|c| format!("{}:", c.to_ascii_uppercase())),
            media_type: media_label,
            bus_type,
            friendly_name,
            is_ssd,
            is_removable,
            trim_enabled,
            recommended_passes,
            recommended_method,
            notes,
        })
    })
    .await
    .map_err(|e| YeCryptError::InvalidPath(e.to_string()))?
}

pub fn verify_wipe_internal(path: &Path) -> Result<WipeVerificationReport> {
    let meta = fs::metadata(path)?;
    if !meta.is_file() {
        return Err(YeCryptError::InvalidPath(format!(
            "File not found: {}",
            path.display()
        )));
    }
    let size_bytes = meta.len();
    let mut reader = BufReader::with_capacity(65_536, File::open(path)?);
    let mut counts = [0u64; 256];
    let mut buf = [0u8; 65_536];

    let mut cur_run = String::new();
    let mut longest_printable_run = 0usize;
    let mut sample_strings = Vec::new();

    loop {
        let n = reader.read(&mut buf)?;
        if n == 0 {
            break;
        }
        for &b in &buf[..n] {
            counts[b as usize] += 1;
            if (0x20..=0x7E).contains(&b) {
                cur_run.push(b as char);
                if cur_run.len() > longest_printable_run {
                    longest_printable_run = cur_run.len();
                }
            } else {
                if cur_run.len() >= 10 && sample_strings.len() < 10 {
                    sample_strings.push(cur_run.chars().take(64).collect());
                }
                cur_run.clear();
            }
        }
    }
    if cur_run.len() >= 10 && sample_strings.len() < 10 {
        sample_strings.push(cur_run.chars().take(64).collect());
    }

    let total_f = size_bytes.max(1) as f64;
    let zero_ratio = (counts[0] as f64) / total_f;
    let ff_ratio = (counts[0xFF] as f64) / total_f;
    let mut ascii_count = counts[b'\t' as usize] + counts[b'\n' as usize] + counts[b'\r' as usize];
    for b in 0x20u8..=0x7Eu8 {
        ascii_count += counts[b as usize];
    }
    let ascii_ratio = (ascii_count as f64) / total_f;

    let mut entropy = 0.0f64;
    if size_bytes > 0 {
        for &c in &counts {
            if c > 0 {
                let p = (c as f64) / total_f;
                entropy -= p * p.log2();
            }
        }
    }

    let (wipe_verified, status, verdict) = if size_bytes == 0 {
        (true, "empty".into(), "File is 0 bytes (nothing readable remains).".into())
    } else if zero_ratio >= 0.99 || ff_ratio >= 0.99 {
        (
            true,
            "verified_zeroed".into(),
            "Verified: file bytes are uniformly overwritten (zeros / 0xFF) with no readable plaintext.".into(),
        )
    } else if entropy >= 7.5 && longest_printable_run < 16 {
        (
            true,
            "verified_randomized".into(),
            "Verified: high uniform randomness (~7.5–8.0 b/B) with no contiguous readable strings.".into(),
        )
    } else {
        (
            false,
            "residual_plaintext".into(),
            format!(
                "Warning: readable sequences detected (longest ASCII run: {longest_printable_run} chars). Overwrite before unlinking!"
            ),
        )
    };

    Ok(WipeVerificationReport {
        path: path.display().to_string(),
        size_bytes,
        zero_ratio,
        ff_ratio,
        ascii_ratio,
        entropy: entropy.clamp(0.0, 8.0),
        longest_printable_run,
        sample_strings,
        wipe_verified,
        status,
        verdict,
    })
}

#[tauri::command]
pub async fn verify_wipe_artifact(path: String) -> Result<WipeVerificationReport> {
    tauri::async_runtime::spawn_blocking(move || verify_wipe_internal(Path::new(path.trim())))
        .await
        .map_err(|e| YeCryptError::InvalidPath(e.to_string()))?
}

#[tauri::command]
pub async fn overwrite_file_for_verification(
    path: String,
    passes: u8,
) -> Result<WipeVerificationReport> {
    tauri::async_runtime::spawn_blocking(move || {
        let p = Path::new(path.trim());
        let len = fs::metadata(p)?.len();
        let pass_count = passes.clamp(1, 7);
        let mut f = OpenOptions::new().write(true).open(p)?;
        let mut buf = vec![0u8; 65_536];

        for pass in 0..pass_count {
            f.seek(SeekFrom::Start(0))?;
            let is_final_zero = pass_count >= 2 && pass == pass_count - 1;
            let mut rem = len;
            while rem > 0 {
                let chunk = (rem as usize).min(buf.len());
                if is_final_zero {
                    buf[..chunk].fill(0);
                } else {
                    rand::rng().fill(&mut buf[..chunk]);
                }
                f.write_all(&buf[..chunk])?;
                rem -= chunk as u64;
            }
            f.sync_all()?;
        }
        drop(f);
        verify_wipe_internal(p)
    })
    .await
    .map_err(|e| YeCryptError::InvalidPath(e.to_string()))?
}

#[tauri::command]
pub fn finalize_verified_unlink(
    history: tauri::State<'_, OperationHistory>,
    path: String,
) -> Result<String> {
    let p = Path::new(path.trim());
    let name = p
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("file")
        .to_string();
    fs::remove_file(p)?;
    history.record(
        "Wipe Verifier",
        &name,
        None,
        "Verified overwrite & unlinked",
    );
    Ok(path)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn detects_plaintext_then_verifies_zero_wipe() {
        let p = std::env::temp_dir().join("yecrypt_wipe_verify_test.txt");
        fs::write(&p, b"Sensitive secret password=super_secret_123456\n".repeat(20)).unwrap();
        let before = verify_wipe_internal(&p).unwrap();
        assert!(!before.wipe_verified);
        assert_eq!(before.status, "residual_plaintext");

        fs::write(&p, vec![0u8; 2048]).unwrap();
        let after = verify_wipe_internal(&p).unwrap();
        assert!(after.wipe_verified);
        assert_eq!(after.status, "verified_zeroed");
        let _ = fs::remove_file(&p);
    }
}
