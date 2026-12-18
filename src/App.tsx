import { useCallback, useEffect, useRef, useState } from "react";
import { listen } from "@tauri-apps/api/event";
import { HashRouter, Route, Routes, useNavigate } from "react-router";
import { Layout } from "./components/Layout";
import { LockScreen } from "./components/LockScreen";
import { clearClipboardNow } from "./lib/clipboard";
import { SessionProvider, useVaultSession } from "./lib/session";
import { api } from "./lib/tauri";
import { AboutPage } from "./pages/AboutPage";
import { AuditPage } from "./pages/AuditPage";
import { AuthenticatorPage } from "./pages/AuthenticatorPage";
import { CloudSyncPage } from "./pages/CloudSyncPage";
import { DashboardPage } from "./pages/DashboardPage";
import { DecryptPage } from "./pages/DecryptPage";
import { EncryptPage } from "./pages/EncryptPage";
import { EnvVaultPage } from "./pages/EnvVaultPage";
import { FolderManifestPage } from "./pages/FolderManifestPage";
import { HashesPage } from "./pages/HashesPage";
import { HiddenDiskPage } from "./pages/HiddenDiskPage";
import { HistoryPage } from "./pages/HistoryPage";
import { InspectorPage } from "./pages/InspectorPage";
import { KeyVaultPage } from "./pages/KeyVaultPage";
import { MetadataPage } from "./pages/MetadataPage";
import { NotesPage } from "./pages/NotesPage";
import { PasswordVaultPage } from "./pages/PasswordVaultPage";
import { SettingsPage } from "./pages/SettingsPage";
import { ShamirPage } from "./pages/ShamirPage";
import { ShredderPage } from "./pages/ShredderPage";
import { SignaturesPage } from "./pages/SignaturesPage";
import { SplitPage } from "./pages/SplitPage";
import { StegoPage } from "./pages/StegoPage";
import { TextCryptoPage } from "./pages/TextCryptoPage";
import { TraceCleanerPage } from "./pages/TraceCleanerPage";
import { WatchFolderPage } from "./pages/WatchFolderPage";
import type { LockConfigPublic } from "./types/crypto";

function AppShell() {
  const navigate = useNavigate();
  const { clearSession } = useVaultSession();
  const [lockCfg, setLockCfg] = useState<LockConfigPublic>({
    enabled: false,
    timeoutMinutes: 5,
    selfDestroyEnabled: false,
    maxAttempts: 5,
    failedAttempts: 0,
    hasDecoy: false,
  });
  const [isLocked, setIsLocked] = useState(false);
  const [panicToast, setPanicToast] = useState(false);
  const timerRef = useRef<number | null>(null);
  const didInitRef = useRef(false);

  const triggerPanicLock = useCallback(() => {
    void clearClipboardNow();
    void api.shredEphemeralSessions().catch(() => {});
    clearSession();
    window.dispatchEvent(new CustomEvent("yecrypt://panic"));
    if (lockCfg.enabled) {
      setIsLocked(true);
    } else {
      setPanicToast(true);
      window.setTimeout(() => setPanicToast(false), 2500);
    }
  }, [lockCfg.enabled, clearSession]);

  useEffect(() => {
    if (didInitRef.current) return;
    didInitRef.current = true;

    api
      .getLockStatus()
      .then((cfg) => {
        setLockCfg(cfg);
        if (cfg.enabled) setIsLocked(true);
      })
      .catch(() => {});

    api
      .takeLaunchAction()
      .then((launch) => {
        if (!launch) return;
        if (launch.action === "decrypt") {
          navigate(`/decrypt?file=${encodeURIComponent(launch.path)}`);
        } else if (launch.action === "backup") {
          navigate("/settings?tab=vault");
        } else if (launch.action === "manifest") {
          navigate("/manifest");
        } else if (launch.action === "keyvault") {
          navigate("/keys");
        } else if (launch.action === "signatures") {
          navigate("/signatures");
        } else {
          navigate(`/encrypt?target=${encodeURIComponent(launch.path)}`);
        }
      })
      .catch(() => {});
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, []);

  const resetInactivityTimer = useCallback(() => {
    if (timerRef.current !== null) {
      window.clearTimeout(timerRef.current);
      timerRef.current = null;
    }
    if (!lockCfg.enabled || isLocked) return;
    timerRef.current = window.setTimeout(() => {
      clearSession();
      void api.dismountAllHiddenDisks().catch(() => {});
      void api.clearAutoSyncSession().catch(() => {});
      setIsLocked(true);
    }, lockCfg.timeoutMinutes * 60 * 1000);
  }, [lockCfg.enabled, lockCfg.timeoutMinutes, isLocked, clearSession]);

  useEffect(() => {
    resetInactivityTimer();
    const events = ["mousemove", "keydown", "mousedown", "touchstart", "scroll"];
    events.forEach((ev) => window.addEventListener(ev, resetInactivityTimer, { passive: true }));
    return () => {
      if (timerRef.current !== null) window.clearTimeout(timerRef.current);
      events.forEach((ev) => window.removeEventListener(ev, resetInactivityTimer));
    };
  }, [resetInactivityTimer]);

  useEffect(() => {
    const onKeyDown = (e: KeyboardEvent) => {
      if ((e.ctrlKey || e.metaKey) && e.shiftKey && e.key.toLowerCase() === "l") {
        e.preventDefault();
        triggerPanicLock();
      }
    };
    window.addEventListener("keydown", onKeyDown);
    return () => window.removeEventListener("keydown", onKeyDown);
  }, [triggerPanicLock]);

  useEffect(() => {
    let unlisten: (() => void) | undefined;
    listen("tray://lock-vault", () => {
      triggerPanicLock();
    })
      .then((fn) => {
        unlisten = fn;
      })
      .catch(() => {});
    return () => {
      unlisten?.();
    };
  }, [triggerPanicLock]);

  return (
    <>
      <Routes>
        <Route
          element={
            <Layout
              lockEnabled={lockCfg.enabled}
              onLockNow={triggerPanicLock}
            />
          }
        >
          <Route index element={<DashboardPage />} />
          <Route path="encrypt" element={<EncryptPage />} />
          <Route path="decrypt" element={<DecryptPage />} />
          <Route path="text" element={<TextCryptoPage />} />
          <Route path="watch" element={<WatchFolderPage />} />
          <Route path="keys" element={<KeyVaultPage />} />
          <Route path="passwords" element={<PasswordVaultPage />} />
          <Route path="authenticator" element={<AuthenticatorPage />} />
          <Route path="notes" element={<NotesPage />} />
          <Route path="env" element={<EnvVaultPage />} />
          <Route path="shamir" element={<ShamirPage />} />
          <Route path="cloud" element={<CloudSyncPage />} />
          <Route path="audit" element={<AuditPage />} />
          <Route path="signatures" element={<SignaturesPage />} />
          <Route path="manifest" element={<FolderManifestPage />} />
          <Route path="inspect" element={<InspectorPage />} />
          <Route path="split" element={<SplitPage />} />
          <Route path="hashes" element={<HashesPage />} />
          <Route path="history" element={<HistoryPage />} />
          <Route path="stego" element={<StegoPage />} />
          <Route path="disks" element={<HiddenDiskPage />} />
          <Route path="metadata" element={<MetadataPage />} />
          <Route path="traces" element={<TraceCleanerPage />} />
          <Route path="shredder" element={<ShredderPage />} />
          <Route
            path="settings"
            element={
              <SettingsPage
                onLockChanged={(cfg) => setLockCfg(cfg)}
                onLockNow={() => setIsLocked(true)}
              />
            }
          />
          <Route path="about" element={<AboutPage />} />
        </Route>
      </Routes>
      {panicToast && (
        <div className="fixed bottom-5 right-5 z-50 rounded-xl border border-cyan-500/40 bg-zinc-950/95 px-4 py-2.5 text-xs font-medium text-cyan-300 shadow-xl">
          Panic Hotkey (Ctrl+Shift+L): Clipboard &amp; memory cleared. Enable Master Lock in Settings for full screen lock.
        </div>
      )}
      {isLocked && (
        <LockScreen
          selfDestroyEnabled={lockCfg.selfDestroyEnabled}
          maxAttempts={lockCfg.maxAttempts}
          onUnlocked={() => setIsLocked(false)}
          onSelfDestroyed={() => {
            setIsLocked(false);
            setLockCfg({
              enabled: false,
              timeoutMinutes: 5,
              selfDestroyEnabled: false,
              maxAttempts: 5,
              failedAttempts: 0,
              hasDecoy: false,
            });
          }}
        />
      )}
    </>
  );
}

export function App() {
  return (
    <SessionProvider>
      <HashRouter>
        <AppShell />
      </HashRouter>
    </SessionProvider>
  );
}
export default App;
