import { useCallback, useEffect, useRef, useState } from "react";
import { HashRouter, Route, Routes, useNavigate } from "react-router";
import { Layout } from "./components/Layout";
import { LockScreen } from "./components/LockScreen";
import { api } from "./lib/tauri";
import { ArchitecturePage } from "./pages/ArchitecturePage";
import { DecryptPage } from "./pages/DecryptPage";
import { EncryptPage } from "./pages/EncryptPage";
import { HashesPage } from "./pages/HashesPage";
import { InspectorPage } from "./pages/InspectorPage";
import { KeyVaultPage } from "./pages/KeyVaultPage";
import { NotesPage } from "./pages/NotesPage";
import { SettingsPage } from "./pages/SettingsPage";
import { ShredderPage } from "./pages/ShredderPage";
import { SignaturesPage } from "./pages/SignaturesPage";
import type { LockConfigPublic } from "./types/crypto";

function AppShell() {
  const navigate = useNavigate();
  const [lockCfg, setLockCfg] = useState<LockConfigPublic>({
    enabled: false,
    timeoutMinutes: 5,
    selfDestroyEnabled: false,
    maxAttempts: 5,
    failedAttempts: 0,
  });
  const [isLocked, setIsLocked] = useState(false);
  const timerRef = useRef<number | null>(null);

  useEffect(() => {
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
        } else {
          navigate(`/?target=${encodeURIComponent(launch.path)}`);
        }
      })
      .catch(() => {});
  }, [navigate]);

  const resetInactivityTimer = useCallback(() => {
    if (timerRef.current !== null) {
      window.clearTimeout(timerRef.current);
      timerRef.current = null;
    }
    if (!lockCfg.enabled || isLocked) return;
    timerRef.current = window.setTimeout(() => {
      setIsLocked(true);
    }, lockCfg.timeoutMinutes * 60 * 1000);
  }, [lockCfg.enabled, lockCfg.timeoutMinutes, isLocked]);

  useEffect(() => {
    resetInactivityTimer();
    const events = ["mousemove", "keydown", "mousedown", "touchstart", "scroll"];
    events.forEach((ev) => window.addEventListener(ev, resetInactivityTimer, { passive: true }));
    return () => {
      if (timerRef.current !== null) window.clearTimeout(timerRef.current);
      events.forEach((ev) => window.removeEventListener(ev, resetInactivityTimer));
    };
  }, [resetInactivityTimer]);

  return (
    <>
      <Routes>
        <Route
          element={
            <Layout
              lockEnabled={lockCfg.enabled}
              onLockNow={() => setIsLocked(true)}
            />
          }
        >
          <Route index element={<EncryptPage />} />
          <Route path="decrypt" element={<DecryptPage />} />
          <Route path="keys" element={<KeyVaultPage />} />
          <Route path="notes" element={<NotesPage />} />
          <Route path="signatures" element={<SignaturesPage />} />
          <Route path="inspect" element={<InspectorPage />} />
          <Route path="hashes" element={<HashesPage />} />
          <Route path="shredder" element={<ShredderPage />} />
          <Route path="architecture" element={<ArchitecturePage />} />
          <Route
            path="settings"
            element={
              <SettingsPage
                onLockChanged={(cfg) => setLockCfg(cfg)}
                onLockNow={() => setIsLocked(true)}
              />
            }
          />
        </Route>
      </Routes>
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
            });
          }}
        />
      )}
    </>
  );
}

export function App() {
  return (
    <HashRouter>
      <AppShell />
    </HashRouter>
  );
}
export default App;
