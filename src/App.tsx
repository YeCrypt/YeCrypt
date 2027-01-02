import { lazy, useCallback, useEffect, useRef, useState } from "react";
import { listen } from "@tauri-apps/api/event";
import { HashRouter, Route, Routes, useNavigate } from "react-router";
import { Layout } from "./components/Layout";
import { LockScreen } from "./components/LockScreen";
import { clearClipboardNow } from "./lib/clipboard";
import { matchesShortcut, useAppHotkeys } from "./lib/hotkeys";
import { MasterConfirmProvider } from "./components/MasterConfirm";
import { PermissionProvider } from "./components/CustomPermissionModal";
import { DownloadProvider } from "./components/CustomDownloadModal";
import { JobsProvider } from "./lib/jobs";
import { SessionProvider, useVaultSession } from "./lib/session";
import { api } from "./lib/tauri";
import { DashboardPage } from "./pages/DashboardPage";
import { MiniVaultPage } from "./pages/MiniVaultPage";
import type { LockConfigPublic } from "./types/crypto";

const AboutPage = lazy(() => import("./pages/AboutPage").then((m) => ({ default: m.AboutPage })));
const AuditPage = lazy(() => import("./pages/AuditPage").then((m) => ({ default: m.AuditPage })));
const AuthenticatorPage = lazy(() => import("./pages/AuthenticatorPage").then((m) => ({ default: m.AuthenticatorPage })));
const CloudSyncPage = lazy(() => import("./pages/CloudSyncPage").then((m) => ({ default: m.CloudSyncPage })));
const DecryptPage = lazy(() => import("./pages/DecryptPage").then((m) => ({ default: m.DecryptPage })));
const EncryptPage = lazy(() => import("./pages/EncryptPage").then((m) => ({ default: m.EncryptPage })));
const EnvVaultPage = lazy(() => import("./pages/EnvVaultPage").then((m) => ({ default: m.EnvVaultPage })));
const FolderManifestPage = lazy(() => import("./pages/FolderManifestPage").then((m) => ({ default: m.FolderManifestPage })));
const HashesPage = lazy(() => import("./pages/HashesPage").then((m) => ({ default: m.HashesPage })));
const HiddenDiskPage = lazy(() => import("./pages/HiddenDiskPage").then((m) => ({ default: m.HiddenDiskPage })));
const HistoryPage = lazy(() => import("./pages/HistoryPage").then((m) => ({ default: m.HistoryPage })));
const PortMonitorPage = lazy(() => import("./pages/PortMonitorPage").then((m) => ({ default: m.PortMonitorPage })));
const InspectorPage = lazy(() => import("./pages/InspectorPage").then((m) => ({ default: m.InspectorPage })));
const KeyVaultPage = lazy(() => import("./pages/KeyVaultPage").then((m) => ({ default: m.KeyVaultPage })));
const MetadataPage = lazy(() => import("./pages/MetadataPage").then((m) => ({ default: m.MetadataPage })));
const NotesPage = lazy(() => import("./pages/NotesPage").then((m) => ({ default: m.NotesPage })));
const PasswordHealthPage = lazy(() => import("./pages/PasswordHealthPage").then((m) => ({ default: m.PasswordHealthPage })));
const BreachRadarPage = lazy(() => import("./pages/BreachRadarPage").then((m) => ({ default: m.BreachRadarPage })));
const TransferPage = lazy(() => import("./pages/TransferPage").then((m) => ({ default: m.TransferPage })));
const PasswordCheckerPage = lazy(() => import("./pages/PasswordCheckerPage").then((m) => ({ default: m.PasswordCheckerPage })));
const FilesPage = lazy(() => import("./pages/FilesPage").then((m) => ({ default: m.FilesPage })));
const SshKeysPage = lazy(() => import("./pages/FilesPage").then((m) => ({ default: m.SshKeysPage })));
const SshAuditPage = lazy(() => import("./pages/SshAuditPage").then((m) => ({ default: m.SshAuditPage })));
const CodeScanPage = lazy(() => import("./pages/CodeScanPage").then((m) => ({ default: m.CodeScanPage })));
const VulnScanPage = lazy(() => import("./pages/VulnScanPage").then((m) => ({ default: m.VulnScanPage })));
const TrashPage = lazy(() => import("./pages/TrashPage").then((m) => ({ default: m.TrashPage })));
const AccessReportPage = lazy(() => import("./pages/AccessReportPage").then((m) => ({ default: m.AccessReportPage })));
const IntegrityPage = lazy(() => import("./pages/IntegrityPage").then((m) => ({ default: m.IntegrityPage })));
const RotationPage = lazy(() => import("./pages/RotationPage").then((m) => ({ default: m.RotationPage })));
const PasswordVaultPage = lazy(() => import("./pages/PasswordVaultPage").then((m) => ({ default: m.PasswordVaultPage })));
const VaultItemsPage = lazy(() => import("./pages/VaultItemsPage").then((m) => ({ default: m.VaultItemsPage })));
const SettingsPage = lazy(() => import("./pages/SettingsPage").then((m) => ({ default: m.SettingsPage })));
const ContactsPage = lazy(() => import("./pages/ContactsPage").then((m) => ({ default: m.ContactsPage })));
const LanSyncPage = lazy(() => import("./pages/LanSyncPage").then((m) => ({ default: m.LanSyncPage })));
const ShamirPage = lazy(() => import("./pages/ShamirPage").then((m) => ({ default: m.ShamirPage })));
const ShredderPage = lazy(() => import("./pages/ShredderPage").then((m) => ({ default: m.ShredderPage })));
const SignaturesPage = lazy(() => import("./pages/SignaturesPage").then((m) => ({ default: m.SignaturesPage })));
const SplitPage = lazy(() => import("./pages/SplitPage").then((m) => ({ default: m.SplitPage })));
const StegoPage = lazy(() => import("./pages/StegoPage").then((m) => ({ default: m.StegoPage })));
const TextCryptoPage = lazy(() => import("./pages/TextCryptoPage").then((m) => ({ default: m.TextCryptoPage })));
const TraceCleanerPage = lazy(() => import("./pages/TraceCleanerPage").then((m) => ({ default: m.TraceCleanerPage })));
const ShellHistoryPage = lazy(() => import("./pages/ShellHistoryPage").then((m) => ({ default: m.ShellHistoryPage })));
const WatchFolderPage = lazy(() => import("./pages/WatchFolderPage").then((m) => ({ default: m.WatchFolderPage })));
const KubeVaultPage = lazy(() => import("./pages/KubeVaultPage").then((m) => ({ default: m.KubeVaultPage })));
const BenchmarkPage = lazy(() => import("./pages/BenchmarkPage").then((m) => ({ default: m.BenchmarkPage })));
const EntropyAnalyzerPage = lazy(() => import("./pages/EntropyAnalyzerPage").then((m) => ({ default: m.EntropyAnalyzerPage })));
const FolderDiffPage = lazy(() => import("./pages/FolderDiffPage").then((m) => ({ default: m.FolderDiffPage })));
const CleanArchivePage = lazy(() => import("./pages/CleanArchivePage").then((m) => ({ default: m.CleanArchivePage })));
const PiiRedactorPage = lazy(() => import("./pages/PiiRedactorPage").then((m) => ({ default: m.PiiRedactorPage })));
const EncodingInspectorPage = lazy(() => import("./pages/EncodingInspectorPage").then((m) => ({ default: m.EncodingInspectorPage })));
const WipeVerifierPage = lazy(() => import("./pages/WipeVerifierPage").then((m) => ({ default: m.WipeVerifierPage })));
const PromptSanitizerPage = lazy(() => import("./pages/PromptSanitizerPage").then((m) => ({ default: m.PromptSanitizerPage })));
const DatasetAnonymizerPage = lazy(() => import("./pages/DatasetAnonymizerPage").then((m) => ({ default: m.DatasetAnonymizerPage })));
const ForensicsHubPage = lazy(() => import("./pages/ForensicsHubPage").then((m) => ({ default: m.ForensicsHubPage })));
const AutomationPage = lazy(() => import("./pages/AutomationPage").then((m) => ({ default: m.AutomationPage })));
const ColdStoragePage = lazy(() => import("./pages/ColdStoragePage").then((m) => ({ default: m.ColdStoragePage })));
const CompliancePage = lazy(() => import("./pages/CompliancePage").then((m) => ({ default: m.CompliancePage })));
const GitHistoryAuditPage = lazy(() => import("./pages/GitHistoryAuditPage").then((m) => ({ default: m.GitHistoryAuditPage })));
const TravelModePage = lazy(() => import("./pages/TravelModePage").then((m) => ({ default: m.TravelModePage })));
const TeamVaultPage = lazy(() => import("./pages/TeamVaultPage").then((m) => ({ default: m.TeamVaultPage })));
const LinkInspectorPage = lazy(() => import("./pages/LinkInspectorPage").then((m) => ({ default: m.LinkInspectorPage })));
const CicdSyncPage = lazy(() => import("./pages/CicdSyncPage").then((m) => ({ default: m.CicdSyncPage })));
const DuplicateScannerPage = lazy(() => import("./pages/DuplicateScannerPage").then((m) => ({ default: m.DuplicateScannerPage })));
const JwtStudioPage = lazy(() => import("./pages/JwtStudioPage").then((m) => ({ default: m.JwtStudioPage })));
const BrowserScannerPage = lazy(() => import("./pages/BrowserScannerPage").then((m) => ({ default: m.BrowserScannerPage })));
const NetworkAuditPage = lazy(() => import("./pages/NetworkAuditPage").then((m) => ({ default: m.NetworkAuditPage })));
const LanScannerPage = lazy(() => import("./pages/LanScannerPage").then((m) => ({ default: m.LanScannerPage })));
const FimPage = lazy(() => import("./pages/FimPage").then((m) => ({ default: m.FimPage })));
const StartupAuditPage = lazy(() => import("./pages/StartupAuditPage").then((m) => ({ default: m.StartupAuditPage })));
const ProcessGuardPage = lazy(() => import("./pages/ProcessGuardPage").then((m) => ({ default: m.ProcessGuardPage })));
const SinkholePage = lazy(() => import("./pages/SinkholePage").then((m) => ({ default: m.SinkholePage })));
const QuarantinePage = lazy(() => import("./pages/QuarantinePage").then((m) => ({ default: m.QuarantinePage })));
const YesRecipesPage = lazy(() => import("./pages/YesRecipesPage").then((m) => ({ default: m.YesRecipesPage })));
const PreExecPage = lazy(() => import("./pages/PreExecPage").then((m) => ({ default: m.PreExecPage })));
const DownloadShieldPage = lazy(() => import("./pages/DownloadShieldPage").then((m) => ({ default: m.DownloadShieldPage })));
const UsbGuardPage = lazy(() => import("./pages/UsbGuardPage").then((m) => ({ default: m.UsbGuardPage })));
const SecretRunnerPage = lazy(() => import("./pages/SecretRunnerPage").then((m) => ({ default: m.SecretRunnerPage })));
const CertInspectorPage = lazy(() => import("./pages/CertInspectorPage").then((m) => ({ default: m.CertInspectorPage })));
const DnsGuardPage = lazy(() => import("./pages/DnsGuardPage").then((m) => ({ default: m.DnsGuardPage })));
const VpnGuardPage = lazy(() => import("./pages/VpnGuardPage").then((m) => ({ default: m.VpnGuardPage })));
const BurnSharePage = lazy(() => import("./pages/BurnSharePage").then((m) => ({ default: m.BurnSharePage })));
const ReleaseChecksumsPage = lazy(() => import("./pages/ReleaseChecksumsPage").then((m) => ({ default: m.ReleaseChecksumsPage })));
const SeedsAndHardwarePage = lazy(() => import("./pages/SeedsAndHardwarePage").then((m) => ({ default: m.SeedsAndHardwarePage })));

function AppShell() {
  const navigate = useNavigate();
  const appHotkeys = useAppHotkeys();
  const { clearSession } = useVaultSession();
  const [lockCfg, setLockCfg] = useState<LockConfigPublic>({
    enabled: false,
    timeoutMinutes: 5,
    selfDestroyEnabled: false,
    maxAttempts: 5,
    failedAttempts: 0,
    hasDecoy: false,
    hasRecovery: false,
    recoveryCreatedAt: null,
    hasBiometric: false,
  });
  const [isLocked, setIsLocked] = useState(false);
  const [booting, setBooting] = useState(true);
  // False while the vault is encrypted at rest and still waiting for the passphrase.
  const [vaultReady, setVaultReady] = useState(false);
  // The backend wipes the vault key after the screen has been locked for a configured time.
  useEffect(() => {
    api.setScreenLocked(isLocked).catch(() => {});
  }, [isLocked]);
  const refreshVaultReady = useCallback(() => {
    api
      .getAtRestStatus()
      .then((st) => setVaultReady(st.ready))
      .catch(() => {});
  }, []);
  const [panicToast, setPanicToast] = useState(false);
  const timerRef = useRef<number | null>(null);
  const didInitRef = useRef(false);

  const triggerPanicLock = useCallback(() => {
    void clearClipboardNow();
    void api.shredEphemeralSessions().catch(() => {});
    void api.cancelAllJobs().catch(() => {});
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

    Promise.allSettled([
      api.getLockStatus().then((cfg) => {
        setLockCfg(cfg);
        if (cfg.enabled) setIsLocked(true);
      }),
      api.getAtRestStatus().then((st) => setVaultReady(st.ready)),
    ]).finally(() => {
      setBooting(false);
    });

    api
      .takeLaunchAction()
      .then((launch) => {
        if (!launch) return;
        if (launch.action === "decrypt") {
          navigate(`/decrypt?file=${encodeURIComponent(launch.path)}`);
        } else if (launch.action === "backup") {
          navigate("/settings?tab=vault");
        } else if (launch.action === "share") {
          navigate(`/contacts?share=${encodeURIComponent(launch.path)}`);
        } else if (launch.action === "manifest") {
          navigate("/manifest");
        } else if (launch.action === "keyvault") {
          navigate("/keys");
        } else if (launch.action === "signatures") {
          navigate("/signatures");
        } else if (launch.action === "yescript") {
          navigate(`/yes-recipes?file=${encodeURIComponent(launch.path)}`);
        } else if (launch.action === "yecpolicy") {
          navigate(`/compliance?policy=${encodeURIComponent(launch.path)}`);
        } else if (launch.action === "sign") {
          navigate(`/signatures?target=${encodeURIComponent(launch.path)}`);
        } else if (launch.action === "metadata") {
          navigate(`/metadata?target=${encodeURIComponent(launch.path)}`);
        } else if (launch.action === "shred") {
          navigate(`/shredder?target=${encodeURIComponent(launch.path)}`);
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
      if (matchesShortcut(e, appHotkeys.inAppPanic)) {
        e.preventDefault();
        triggerPanicLock();
      }
    };
    window.addEventListener("keydown", onKeyDown);
    return () => window.removeEventListener("keydown", onKeyDown);
  }, [triggerPanicLock, appHotkeys.inAppPanic]);

  // Sleep, Windows session lock or network loss (configured in Settings > Security).
  useEffect(() => {
    let unlisten: (() => void) | undefined;
    listen("context-lock", () => {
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

  if (booting) {
    return <div className="min-h-screen bg-black" />;
  }

  return (
    <>
      {vaultReady && !isLocked && (
      <Routes>
        <Route
          element={
            <Layout
              lockEnabled={lockCfg.enabled}
              onLockNow={triggerPanicLock}
              locked={isLocked}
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
          <Route path="vault-items" element={<VaultItemsPage mode="vault" />} />
          <Route path="api-keys" element={<VaultItemsPage mode="api_keys" />} />
          <Route path="transfer" element={<TransferPage />} />
          <Route path="rotation" element={<RotationPage />} />
          <Route path="access" element={<AccessReportPage />} />
          <Route path="trash" element={<TrashPage />} />
          <Route path="code-scan" element={<CodeScanPage />} />
          <Route path="vuln-scan" element={<VulnScanPage />} />
          <Route path="files" element={<FilesPage />} />
          <Route path="ssh" element={<SshKeysPage />} />
          <Route path="ssh-audit" element={<SshAuditPage />} />
          <Route path="integrity" element={<IntegrityPage />} />
          <Route path="health" element={<PasswordHealthPage />} />
          <Route path="breach-radar" element={<BreachRadarPage />} />
          <Route path="checker" element={<PasswordCheckerPage />} />
          <Route path="authenticator" element={<AuthenticatorPage />} />
          <Route path="notes" element={<NotesPage />} />
          <Route path="env" element={<EnvVaultPage />} />
          <Route path="kube" element={<KubeVaultPage />} />
          <Route path="shamir" element={<ShamirPage />} />
          <Route path="lan-sync" element={<LanSyncPage />} />
          <Route path="contacts" element={<ContactsPage />} />
          <Route path="cloud" element={<CloudSyncPage />} />
          <Route path="audit" element={<AuditPage />} />
          <Route path="signatures" element={<SignaturesPage />} />
          <Route path="manifest" element={<FolderManifestPage />} />
          <Route path="inspect" element={<InspectorPage />} />
          <Route path="ports" element={<PortMonitorPage />} />
          <Route path="benchmark" element={<BenchmarkPage />} />
          <Route path="entropy" element={<EntropyAnalyzerPage />} />
          <Route path="folder-diff" element={<FolderDiffPage />} />
          <Route path="clean-archive" element={<CleanArchivePage />} />
          <Route path="pii-redactor" element={<PiiRedactorPage />} />
          <Route path="encoding" element={<EncodingInspectorPage />} />
          <Route path="wipe-verifier" element={<WipeVerifierPage />} />
          <Route path="prompt-sanitizer" element={<PromptSanitizerPage />} />
          <Route path="dataset-anonymizer" element={<DatasetAnonymizerPage />} />
          <Route path="forensics" element={<ForensicsHubPage />} />
          <Route path="automation" element={<AutomationPage />} />
          <Route path="cold-storage" element={<ColdStoragePage />} />
          <Route path="compliance" element={<CompliancePage />} />
          <Route path="git-audit" element={<GitHistoryAuditPage />} />
          <Route path="travel-mode" element={<TravelModePage />} />
          <Route path="team-vault" element={<TeamVaultPage />} />
          <Route path="link-guard" element={<LinkInspectorPage />} />
          <Route path="cicd-sync" element={<CicdSyncPage />} />
          <Route path="duplicates" element={<DuplicateScannerPage />} />
          <Route path="jwt" element={<JwtStudioPage />} />
          <Route path="browser-scan" element={<BrowserScannerPage />} />
          <Route path="network-audit" element={<NetworkAuditPage />} />
          <Route path="lan-scanner" element={<LanScannerPage />} />
          <Route path="fim" element={<FimPage />} />
          <Route path="startup-audit" element={<StartupAuditPage />} />
          <Route path="process-guard" element={<ProcessGuardPage />} />
          <Route path="sinkhole" element={<SinkholePage />} />
          <Route path="quarantine" element={<QuarantinePage />} />
          <Route path="recipes" element={<YesRecipesPage />} />
          <Route path="pre-exec" element={<PreExecPage />} />
          <Route path="download-shield" element={<DownloadShieldPage />} />
          <Route path="usb-guard" element={<UsbGuardPage />} />
          <Route path="secret-runner" element={<SecretRunnerPage />} />
          <Route path="certs" element={<CertInspectorPage />} />
          <Route path="dns-guard" element={<DnsGuardPage />} />
          <Route path="vpn-guard" element={<VpnGuardPage />} />
          <Route path="burn-share" element={<BurnSharePage />} />
          <Route path="release-checksums" element={<ReleaseChecksumsPage />} />
          <Route path="seeds" element={<SeedsAndHardwarePage />} />
          <Route path="split" element={<SplitPage />} />
          <Route path="hashes" element={<HashesPage />} />
          <Route path="history" element={<HistoryPage />} />
          <Route path="stego" element={<StegoPage />} />
          <Route path="disks" element={<HiddenDiskPage />} />
          <Route path="metadata" element={<MetadataPage />} />
          <Route path="traces" element={<TraceCleanerPage />} />
          <Route path="shell-history" element={<ShellHistoryPage />} />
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
      )}
      {panicToast && (
        <div className="fixed bottom-5 right-5 z-50 rounded-xl border border-cyan-500/40 bg-zinc-950/95 px-4 py-2.5 text-xs font-medium text-cyan-300 shadow-xl">
          Panic Hotkey (Ctrl+Shift+L): Clipboard &amp; memory cleared. Enable Master Lock in Settings for full screen lock.
        </div>
      )}
      {isLocked && (
        <LockScreen
          selfDestroyEnabled={lockCfg.selfDestroyEnabled}
          maxAttempts={lockCfg.maxAttempts}
          onUnlocked={() => {
            setIsLocked(false);
            refreshVaultReady();
          }}
          onSelfDestroyed={() => {
            setIsLocked(false);
            setLockCfg({
              enabled: false,
              timeoutMinutes: 5,
              selfDestroyEnabled: false,
              maxAttempts: 5,
              failedAttempts: 0,
              hasDecoy: false,
              hasRecovery: false,
              recoveryCreatedAt: null,
              hasBiometric: false,
            });
          }}
        />
      )}
    </>
  );
}

export function App() {
  const isMiniVault =
    typeof window !== "undefined" && window.location.hash.startsWith("#/mini-vault");

  if (isMiniVault) {
    return (
      <SessionProvider>
        <MiniVaultPage />
      </SessionProvider>
    );
  }

  return (
    <SessionProvider>
      <JobsProvider>
        <HashRouter>
          <MasterConfirmProvider>
            <PermissionProvider>
              <DownloadProvider>
                <AppShell />
              </DownloadProvider>
            </PermissionProvider>
          </MasterConfirmProvider>
        </HashRouter>
      </JobsProvider>
    </SessionProvider>
  );
}
export default App;
