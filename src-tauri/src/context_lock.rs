//! Context triggers for the Master Lock: lock when the PC goes to sleep, when the Windows
//! session is locked, or when the network connection is lost. The inactivity timer already
//! exists in the frontend; this adds the system events that should lock right away.
//!
//! On Windows a hidden window receives session and power notifications and a small poller watches
//! the network. Either one emits a `context-lock` event with the reason and the frontend runs the
//! same lock sequence as the panic hotkey. Other platforms report the feature as unsupported.

use std::fs;
use std::path::PathBuf;
use std::sync::{Arc, Mutex};

use serde::{Deserialize, Serialize};

use crate::error::{Result, YeCryptError};

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct ContextLockConfig {
    /// Lock when the PC suspends or hibernates.
    pub on_sleep: bool,
    /// Lock when the Windows session is locked (Win+L, lid close with lock, idle lock).
    pub on_session_lock: bool,
    /// Lock when the PC loses its network connection.
    pub on_network_loss: bool,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ContextLockStatus {
    #[serde(flatten)]
    pub config: ContextLockConfig,
    pub supported: bool,
}

#[derive(Clone)]
pub struct ContextLockState {
    path: PathBuf,
    cfg: Arc<Mutex<ContextLockConfig>>,
}

impl ContextLockState {
    pub fn load(dir: PathBuf) -> Self {
        let path = dir.join("context_lock.json");
        let cfg = fs::read_to_string(&path)
            .ok()
            .and_then(|raw| serde_json::from_str::<ContextLockConfig>(&raw).ok())
            .unwrap_or_default();
        Self {
            path,
            cfg: Arc::new(Mutex::new(cfg)),
        }
    }

    pub fn get(&self) -> ContextLockConfig {
        self.cfg.lock().map(|c| *c).unwrap_or_default()
    }

    pub fn status(&self) -> ContextLockStatus {
        ContextLockStatus {
            config: self.get(),
            supported: cfg!(windows),
        }
    }

    pub fn set(&self, next: ContextLockConfig) -> Result<ContextLockStatus> {
        let json = serde_json::to_string_pretty(&next)
            .map_err(|e| YeCryptError::Serialization(e.to_string()))?;
        fs::write(&self.path, json)?;
        *self
            .cfg
            .lock()
            .map_err(|_| YeCryptError::InvalidKey("Context lock state poisoned".into()))? = next;
        Ok(self.status())
    }

    /// Reason to report for `event`, or `None` when that trigger is switched off.
    fn reason_if_enabled(&self, event: ContextEvent) -> Option<&'static str> {
        let c = self.get();
        match event {
            ContextEvent::Sleep if c.on_sleep => Some("sleep"),
            ContextEvent::SessionLock if c.on_session_lock => Some("session"),
            ContextEvent::NetworkLoss if c.on_network_loss => Some("network"),
            _ => None,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ContextEvent {
    Sleep,
    SessionLock,
    NetworkLoss,
}

/// Fires once when connectivity has been gone for `needed` consecutive polls after being up, so a
/// Wi-Fi roam or a brief blip does not lock the vault.
pub struct LossDebounce {
    needed: u32,
    was_up: bool,
    down_polls: u32,
}

impl LossDebounce {
    pub fn new(needed: u32) -> Self {
        Self {
            needed,
            was_up: false,
            down_polls: 0,
        }
    }

    /// Feed one poll; returns true exactly when the loss should be reported.
    pub fn poll(&mut self, up: bool) -> bool {
        if up {
            self.was_up = true;
            self.down_polls = 0;
            return false;
        }
        if !self.was_up {
            return false; // never was online: nothing was lost
        }
        self.down_polls += 1;
        if self.down_polls >= self.needed {
            self.was_up = false;
            self.down_polls = 0;
            return true;
        }
        false
    }
}

/// Starts the system watchers. `emit` is called with the reason when an enabled trigger fires.
pub fn start_monitor<F>(state: ContextLockState, emit: F)
where
    F: Fn(&'static str) + Send + Sync + 'static,
{
    #[cfg(windows)]
    win::start(state, Arc::new(emit));
    #[cfg(not(windows))]
    {
        let _ = (state, emit);
    }
}

#[cfg(windows)]
mod win {
    use std::sync::OnceLock;
    use std::time::Duration;

    use windows::core::{w, PCWSTR};
    use windows::Win32::Foundation::{HANDLE, HWND, LPARAM, LRESULT, WPARAM};
    use windows::Win32::NetworkManagement::IpHelper::{
        GetAdaptersAddresses, GAA_FLAG_SKIP_ANYCAST, GAA_FLAG_SKIP_DNS_SERVER,
        GAA_FLAG_SKIP_MULTICAST, IP_ADAPTER_ADDRESSES_LH,
    };
    use windows::Win32::NetworkManagement::Ndis::IfOperStatusUp;
    use windows::Win32::Networking::WinSock::AF_UNSPEC;
    use windows::Win32::System::LibraryLoader::GetModuleHandleW;
    use windows::Win32::System::Power::RegisterSuspendResumeNotification;
    use windows::Win32::System::RemoteDesktop::{
        WTSRegisterSessionNotification, NOTIFY_FOR_THIS_SESSION,
    };
    use windows::Win32::UI::WindowsAndMessaging::{
        CreateWindowExW, DefWindowProcW, DispatchMessageW, DEVICE_NOTIFY_WINDOW_HANDLE, GetMessageW, RegisterClassW,
        TranslateMessage, CW_USEDEFAULT, MSG, WINDOW_EX_STYLE, WM_POWERBROADCAST,
        WM_WTSSESSION_CHANGE, WNDCLASSW, WS_OVERLAPPED,
    };

    use super::*;

    type Sink = Arc<dyn Fn(&'static str) + Send + Sync>;

    struct Shared {
        state: ContextLockState,
        sink: Sink,
    }
    static SHARED: OnceLock<Shared> = OnceLock::new();

    fn fire(event: ContextEvent) {
        if let Some(s) = SHARED.get() {
            if let Some(reason) = s.state.reason_if_enabled(event) {
                (s.sink)(reason);
            }
        }
    }

    const PBT_APMSUSPEND: usize = 0x0004;
    const WTS_SESSION_LOCK: usize = 0x7;

    unsafe extern "system" fn wndproc(hwnd: HWND, msg: u32, wparam: WPARAM, lparam: LPARAM) -> LRESULT {
        match msg {
            WM_POWERBROADCAST if wparam.0 == PBT_APMSUSPEND => fire(ContextEvent::Sleep),
            WM_WTSSESSION_CHANGE if wparam.0 == WTS_SESSION_LOCK => fire(ContextEvent::SessionLock),
            _ => {}
        }
        unsafe { DefWindowProcW(hwnd, msg, wparam, lparam) }
    }

    fn message_loop() -> windows::core::Result<()> {
        unsafe {
            let hinst = GetModuleHandleW(PCWSTR::null())?;
            let class = w!("YeCryptContextLockWindow");
            let wc = WNDCLASSW {
                lpfnWndProc: Some(wndproc),
                hInstance: hinst.into(),
                lpszClassName: class,
                ..Default::default()
            };
            RegisterClassW(&wc);
            // A hidden top-level window: message-only windows do not get power broadcasts.
            let hwnd = CreateWindowExW(
                WINDOW_EX_STYLE(0),
                class,
                w!("YeCrypt context lock"),
                WS_OVERLAPPED,
                CW_USEDEFAULT,
                CW_USEDEFAULT,
                0,
                0,
                None,
                None,
                Some(hinst.into()),
                None,
            )?;
            WTSRegisterSessionNotification(hwnd, NOTIFY_FOR_THIS_SESSION)?;
            let _ = RegisterSuspendResumeNotification(HANDLE(hwnd.0), DEVICE_NOTIFY_WINDOW_HANDLE);

            let mut msg = MSG::default();
            while GetMessageW(&mut msg, None, 0, 0).as_bool() {
                let _ = TranslateMessage(&msg);
                DispatchMessageW(&msg);
            }
        }
        Ok(())
    }

    /// True when some non-loopback, non-tunnel adapter is up and has a gateway.
    fn network_up() -> bool {
        const IF_TYPE_LOOPBACK: u32 = 24;
        const IF_TYPE_TUNNEL: u32 = 131;
        let flags = GAA_FLAG_SKIP_ANYCAST | GAA_FLAG_SKIP_MULTICAST | GAA_FLAG_SKIP_DNS_SERVER;
        let mut size: u32 = 16 * 1024;
        for _ in 0..3 {
            // u64 elements keep the buffer 8-byte aligned for the adapter structs.
            let mut buf = vec![0u64; (size as usize).div_ceil(8)];
            let first = buf.as_mut_ptr() as *mut IP_ADAPTER_ADDRESSES_LH;
            let rc = unsafe { GetAdaptersAddresses(AF_UNSPEC.0 as u32, flags, None, Some(first), &mut size) };
            if rc == 111 {
                continue; // ERROR_BUFFER_OVERFLOW: size was updated, retry
            }
            if rc != 0 {
                return true; // can't tell: never lock on a failed query
            }
            let mut cur = first as *const IP_ADAPTER_ADDRESSES_LH;
            while !cur.is_null() {
                let a = unsafe { &*cur };
                if a.OperStatus == IfOperStatusUp
                    && a.IfType != IF_TYPE_LOOPBACK
                    && a.IfType != IF_TYPE_TUNNEL
                    && !a.FirstGatewayAddress.is_null()
                {
                    return true;
                }
                cur = a.Next;
            }
            return false;
        }
        true
    }

    #[cfg(test)]
    mod smoke {
        #[test]
        fn adapter_query_runs_without_crashing() {
            // The answer depends on the machine; this exercises the unsafe adapter walk.
            let _ = super::network_up();
        }
    }

    pub fn start(state: ContextLockState, sink: Sink) {
        if SHARED.set(Shared { state: state.clone(), sink }).is_err() {
            return; // already running
        }
        let _ = std::thread::Builder::new()
            .name("yecrypt-context-lock-window".into())
            .spawn(|| {
                let _ = message_loop();
            });
        let _ = std::thread::Builder::new()
            .name("yecrypt-context-lock-net".into())
            .spawn(|| {
                let mut debounce = LossDebounce::new(2);
                loop {
                    std::thread::sleep(Duration::from_secs(2));
                    // Skip the query entirely while the trigger is off.
                    let enabled = SHARED.get().map(|s| s.state.get().on_network_loss).unwrap_or(false);
                    if !enabled {
                        debounce = LossDebounce::new(2);
                        continue;
                    }
                    if debounce.poll(network_up()) {
                        fire(ContextEvent::NetworkLoss);
                    }
                }
            });
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn debounce_fires_once_after_sustained_loss() {
        let mut d = LossDebounce::new(2);
        assert!(!d.poll(false), "offline from the start is not a loss");
        assert!(!d.poll(true));
        assert!(!d.poll(false), "a single blip is ignored");
        assert!(!d.poll(true));
        assert!(!d.poll(false));
        assert!(d.poll(false), "second consecutive miss fires");
        assert!(!d.poll(false), "does not repeat while still offline");
        assert!(!d.poll(true));
        assert!(!d.poll(false));
        assert!(d.poll(false), "fires again after coming back online");
    }

    #[test]
    fn triggers_follow_config_and_persist() {
        let dir = std::env::temp_dir().join(format!("yecrypt_ctxlock_{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();

        let st = ContextLockState::load(dir.clone());
        assert_eq!(st.get(), ContextLockConfig::default());
        assert!(st.reason_if_enabled(ContextEvent::Sleep).is_none());

        st.set(ContextLockConfig {
            on_sleep: true,
            on_session_lock: false,
            on_network_loss: true,
        })
        .unwrap();
        assert_eq!(st.reason_if_enabled(ContextEvent::Sleep), Some("sleep"));
        assert_eq!(st.reason_if_enabled(ContextEvent::SessionLock), None);
        assert_eq!(st.reason_if_enabled(ContextEvent::NetworkLoss), Some("network"));

        // Survives a restart; unknown or missing fields fall back to off.
        let again = ContextLockState::load(dir.clone());
        assert!(again.get().on_sleep && again.get().on_network_loss && !again.get().on_session_lock);
        fs::write(dir.join("context_lock.json"), "{\"onSleep\":true}").unwrap();
        let partial = ContextLockState::load(dir.clone());
        assert!(partial.get().on_sleep && !partial.get().on_network_loss);

        let _ = fs::remove_dir_all(&dir);
    }
}
