//! Proximity lock: lock the vault when a paired Bluetooth device (usually your phone) goes away.
//!
//! The PC cannot measure distance. What Windows reports for a paired device is whether it is
//! *connected*; that turns false when the device is out of range, switched off or has Bluetooth
//! disabled. The lock fires only after the device has been seen connected and then stays away for
//! the configured grace time, so a device that was never connected cannot lock the vault, and a
//! brief radio hiccup does not either. When the state cannot be read, nothing is locked.
//!
//! Many phones only show as connected while a profile is in use (headset, car kit). Pick the
//! device in the list while it is connected; the screen says which ones are right now.
//!
//! The lock reuses the `context-lock` event, so it runs the same sequence as the panic shortcut.

use std::fs;
use std::path::PathBuf;
use std::sync::{Arc, Mutex};

use serde::{Deserialize, Serialize};

use crate::context_lock::LossDebounce;
use crate::error::{Result, YeCryptError};

const FILE: &str = "proximity_lock.json";
const POLL_SECS: u64 = 5;
pub const MIN_AWAY_SECS: u32 = 15;
pub const MAX_AWAY_SECS: u32 = 600;
const DEFAULT_AWAY_SECS: u32 = 30;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct ProximityConfig {
    pub enabled: bool,
    pub device_id: String,
    pub device_name: String,
    /// How long the device must stay away before the vault locks.
    pub away_seconds: u32,
}

impl Default for ProximityConfig {
    fn default() -> Self {
        Self { enabled: false, device_id: String::new(), device_name: String::new(), away_seconds: DEFAULT_AWAY_SECS }
    }
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ProximityStatus {
    #[serde(flatten)]
    pub config: ProximityConfig,
    pub supported: bool,
    /// Whether the chosen device is connected right now (None: no device, or it could not be read).
    pub connected: Option<bool>,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct BluetoothDeviceInfo {
    pub id: String,
    pub name: String,
    pub connected: bool,
}

#[derive(Clone)]
pub struct ProximityState {
    path: PathBuf,
    cfg: Arc<Mutex<ProximityConfig>>,
}

impl ProximityState {
    pub fn load(dir: PathBuf) -> Self {
        let path = dir.join(FILE);
        let cfg = fs::read_to_string(&path)
            .ok()
            .and_then(|raw| serde_json::from_str::<ProximityConfig>(&raw).ok())
            .map(clamp)
            .unwrap_or_default();
        Self { path, cfg: Arc::new(Mutex::new(cfg)) }
    }

    pub fn get(&self) -> ProximityConfig {
        self.cfg.lock().map(|c| c.clone()).unwrap_or_default()
    }

    pub fn status(&self) -> ProximityStatus {
        let config = self.get();
        let connected = if config.device_id.is_empty() { None } else { imp::is_connected(&config.device_id) };
        ProximityStatus { config, supported: cfg!(windows), connected }
    }

    pub fn set(&self, next: ProximityConfig) -> Result<ProximityStatus> {
        let next = clamp(next);
        if next.enabled && next.device_id.is_empty() {
            return Err(YeCryptError::InvalidKey("Choose a Bluetooth device first.".into()));
        }
        let json = serde_json::to_string_pretty(&next).map_err(|e| YeCryptError::Serialization(e.to_string()))?;
        fs::write(&self.path, json)?;
        *self.cfg.lock().map_err(|_| YeCryptError::InvalidKey("Proximity state poisoned".into()))? = next;
        Ok(self.status())
    }
}

fn clamp(mut c: ProximityConfig) -> ProximityConfig {
    c.away_seconds = c.away_seconds.clamp(MIN_AWAY_SECS, MAX_AWAY_SECS);
    c.device_name.truncate(120);
    c
}

/// Number of consecutive polls the device must be away before the lock fires.
fn polls_needed(away_seconds: u32) -> u32 {
    away_seconds.div_ceil(POLL_SECS as u32).max(1)
}

/// Paired Bluetooth devices, with whether each is connected now.
pub fn list_devices() -> Result<Vec<BluetoothDeviceInfo>> {
    imp::list()
}

/// Starts the watcher. `emit` is called with `"proximity"` when the device has been away too long.
pub fn start_monitor<F>(state: ProximityState, emit: F)
where
    F: Fn(&'static str) + Send + Sync + 'static,
{
    let _ = std::thread::Builder::new().name("yecrypt-proximity".into()).spawn(move || {
        let mut debounce = LossDebounce::new(1);
        let mut watching = String::new();
        let mut needed = 0;
        loop {
            std::thread::sleep(std::time::Duration::from_secs(POLL_SECS));
            let cfg = state.get();
            if !cfg.enabled || cfg.device_id.is_empty() || !cfg!(windows) {
                watching.clear();
                continue;
            }
            let want = polls_needed(cfg.away_seconds);
            if watching != cfg.device_id || needed != want {
                // A new device or a new grace time starts from scratch.
                debounce = LossDebounce::new(want);
                watching = cfg.device_id.clone();
                needed = want;
            }
            // When the state cannot be read, treat the device as present: never lock on a guess.
            let present = imp::is_connected(&cfg.device_id).unwrap_or(true);
            if debounce.poll(present) {
                emit("proximity");
            }
        }
    });
}

#[cfg(windows)]
mod imp {
    use super::*;
    use windows::Devices::Bluetooth::{BluetoothConnectionStatus, BluetoothDevice};
    use windows::Devices::Enumeration::DeviceInformation;
    use windows::Win32::System::WinRT::{RoInitialize, RO_INIT_MULTITHREADED};
    use windows::core::HSTRING;

    fn init() {
        // Already-initialised threads answer S_FALSE or RPC_E_CHANGED_MODE; both are fine.
        unsafe {
            let _ = RoInitialize(RO_INIT_MULTITHREADED);
        }
    }

    fn err(context: &str, e: windows::core::Error) -> YeCryptError {
        YeCryptError::InvalidKey(format!("{context}: {e}"))
    }

    pub fn is_connected(id: &str) -> Option<bool> {
        init();
        let dev = BluetoothDevice::FromIdAsync(&HSTRING::from(id)).ok()?.join().ok()?;
        Some(dev.ConnectionStatus().ok()? == BluetoothConnectionStatus::Connected)
    }

    pub fn list() -> Result<Vec<BluetoothDeviceInfo>> {
        init();
        let selector = BluetoothDevice::GetDeviceSelectorFromPairingState(true)
            .map_err(|e| err("Bluetooth is unavailable", e))?;
        let found = DeviceInformation::FindAllAsyncAqsFilter(&selector)
            .and_then(|op| op.join())
            .map_err(|e| err("Could not list Bluetooth devices", e))?;
        let mut out = Vec::new();
        for info in found {
            let (Ok(id), Ok(name)) = (info.Id(), info.Name()) else { continue };
            let id = String::from_utf16_lossy(&id);
            let connected = is_connected(&id).unwrap_or(false);
            out.push(BluetoothDeviceInfo { id, name: String::from_utf16_lossy(&name), connected });
        }
        out.sort_by(|a, b| b.connected.cmp(&a.connected).then_with(|| a.name.to_lowercase().cmp(&b.name.to_lowercase())));
        Ok(out)
    }
}

#[cfg(not(windows))]
mod imp {
    use super::*;

    pub fn is_connected(_id: &str) -> Option<bool> {
        None
    }

    pub fn list() -> Result<Vec<BluetoothDeviceInfo>> {
        Err(YeCryptError::InvalidKey("The proximity lock is only available on Windows.".into()))
    }
}

// ───────────────────────────── commands ─────────────────────────────

#[tauri::command]
pub fn get_proximity_lock(state: tauri::State<'_, ProximityState>) -> ProximityStatus {
    state.status()
}

#[tauri::command]
pub fn set_proximity_lock(
    state: tauri::State<'_, ProximityState>,
    enabled: bool,
    device_id: String,
    device_name: String,
    away_seconds: u32,
) -> Result<ProximityStatus> {
    state.set(ProximityConfig { enabled, device_id, device_name, away_seconds })
}

#[tauri::command]
pub async fn list_bluetooth_devices() -> Result<Vec<BluetoothDeviceInfo>> {
    // Enumerating and probing each device blocks for a moment: keep it off the UI thread.
    tauri::async_runtime::spawn_blocking(list_devices)
        .await
        .map_err(|e| YeCryptError::InvalidKey(e.to_string()))?
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn grace_time_turns_into_poll_count() {
        assert_eq!(polls_needed(15), 3);
        assert_eq!(polls_needed(30), 6);
        assert_eq!(polls_needed(31), 7);
        assert_eq!(polls_needed(1), 1);
    }

    #[test]
    fn config_is_clamped_and_persisted() {
        let dir = std::env::temp_dir().join(format!("yecrypt_proximity_{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();

        let st = ProximityState::load(dir.clone());
        assert_eq!(st.get(), ProximityConfig::default());
        assert!(st.set(ProximityConfig { enabled: true, ..Default::default() }).is_err(), "needs a device");

        st.set(ProximityConfig { enabled: true, device_id: "dev1".into(), device_name: "Phone".into(), away_seconds: 5 }).unwrap();
        assert_eq!(st.get().away_seconds, MIN_AWAY_SECS);
        st.set(ProximityConfig { enabled: false, device_id: "dev1".into(), device_name: "Phone".into(), away_seconds: 99999 }).unwrap();
        assert_eq!(st.get().away_seconds, MAX_AWAY_SECS);

        let again = ProximityState::load(dir.clone());
        assert_eq!(again.get().device_id, "dev1");
        fs::write(dir.join(FILE), "{\"enabled\":true}").unwrap();
        let partial = ProximityState::load(dir.clone());
        assert!(partial.get().enabled && partial.get().away_seconds == DEFAULT_AWAY_SECS);
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn locks_only_after_being_present_and_then_away() {
        let mut d = LossDebounce::new(polls_needed(15));
        assert!(!d.poll(false) && !d.poll(false) && !d.poll(false), "never seen: nothing to lose");
        assert!(!d.poll(true));
        assert!(!d.poll(false) && !d.poll(false), "short absence is tolerated");
        assert!(!d.poll(true), "coming back resets the count");
        assert!(!d.poll(false) && !d.poll(false));
        assert!(d.poll(false), "third consecutive miss locks");
    }

    #[cfg(windows)]
    #[test]
    fn listing_runs_without_crashing() {
        // The result depends on the machine (no adapter, no devices); this exercises the WinRT calls.
        let _ = list_devices();
        let _ = imp::is_connected("not-a-device");
    }
}
