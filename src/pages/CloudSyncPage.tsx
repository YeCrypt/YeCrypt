import Select from "../components/Select";
import { useMasterConfirm } from "../components/MasterConfirm";
import { useEffect, useState } from "react";
import { open, save } from "@tauri-apps/plugin-dialog";
import {
  CheckCircle2,
  Cloud,
  CloudDownload,
  CloudUpload,
  Download,
  ExternalLink,
  KeyRound,
  Link2,
  Loader2,
  RefreshCw,
  Server,
  ShieldAlert,
  ShieldCheck,
  Trash2,
  Unlink,
  Upload,
} from "lucide-react";
import { CloudKeyForm } from "../components/CloudKeyForm";
import { VaultDiffPanel } from "../components/VaultDiffPanel";
import { api, formatBytes } from "../lib/tauri";
import { useJobs } from "../lib/jobs";
import { useAutoDismiss } from "../lib/useAutoDismiss";
import type {
  AutoSyncStatus,
  CloudFileItem,
  CloudProvider,
  CloudProviderStatus,
} from "../types/crypto";

const PROVIDER_META: Record<
  CloudProvider,
  {
    name: string;
    subtitle: string;
    consoleUrl: string;
    consoleLabel: string;
    scopeNote: string;
  }
> = {
  googleDrive: {
    name: "Google Drive",
    subtitle: "App Data Folder (drive.appdata) + User-created .yec files (drive.file)",
    consoleUrl: "https://console.cloud.google.com/apis/credentials",
    consoleLabel: "Google Cloud Console",
    scopeNote:
      "Create an OAuth 2.0 Desktop App Client ID. Add http://127.0.0.1 as an authorized redirect URI (loopback port is auto-selected).",
  },
  dropbox: {
    name: "Dropbox",
    subtitle: "Scoped App Folder (/Apps/YeCrypt) with PKCE offline refresh",
    consoleUrl: "https://www.dropbox.com/developers/apps",
    consoleLabel: "Dropbox App Console",
    scopeNote:
      "Create a Scoped Access App (App folder). In the Permissions tab, enable: account_info.read, files.metadata.read, files.content.read, and files.content.write (then click Submit). Add http://127.0.0.1/oauth/callback or enable PKCE.",
  },
  oneDrive: {
    name: "OneDrive",
    subtitle: "App folder (Apps/YeCrypt) via Microsoft identity platform, PKCE with offline refresh",
    consoleUrl: "https://entra.microsoft.com/#view/Microsoft_AAD_RegisteredApps/ApplicationsListBlade",
    consoleLabel: "Microsoft Entra app registrations",
    scopeNote:
      "Register an app for personal and work accounts, choose the platform \"Mobile and desktop applications\" and add the redirect URI http://localhost. Under API permissions add Files.ReadWrite.AppFolder, offline_access and User.Read. Copy the Application (client) ID; no secret is needed.",
  },
  s3: {
    name: "Amazon S3",
    subtitle: "Any S3-compatible bucket, signed requests (SigV4), no SDK",
    consoleUrl: "https://console.aws.amazon.com/iam/home#/security_credentials",
    consoleLabel: "AWS IAM",
    scopeNote: "",
  },
  r2: {
    name: "Cloudflare R2",
    subtitle: "R2 bucket through its S3-compatible API, no egress fees",
    consoleUrl: "https://dash.cloudflare.com/?to=/:account/r2/api-tokens",
    consoleLabel: "Cloudflare R2 API tokens",
    scopeNote: "",
  },
  sftp: {
    name: "SFTP",
    subtitle: "Your own server over SSH, with host-key pinning",
    consoleUrl: "https://www.openssh.com/manual.html",
    consoleLabel: "OpenSSH",
    scopeNote: "",
  },
};

const ALL_PROVIDERS: CloudProvider[] = ["googleDrive", "dropbox", "oneDrive", "s3", "r2", "sftp"];
const isKeyBased = (p: CloudProvider): p is "s3" | "r2" | "sftp" =>
  p === "s3" || p === "r2" || p === "sftp";

function remoteUrl(provider: CloudProvider, name: string): string | null {
  if (provider === "googleDrive") return "https://drive.google.com/drive/my-drive";
  if (provider === "dropbox") return `https://www.dropbox.com/home?preview=${encodeURIComponent(name)}`;
  if (provider === "oneDrive") return "https://onedrive.live.com/";
  return null;
}

function ProviderIcon({
  provider,
  className = "h-6 w-6",
}: {
  provider: CloudProvider;
  className?: string;
}) {
  if (provider === "googleDrive") {
    return (
      <svg viewBox="0 0 87.3 78" className={className} aria-hidden="true">
        <path
          d="m6.6 66.85 3.85 6.65c.8 1.4 1.95 2.5 3.3 3.3l13.75-23.8h-27.5c0 1.55.4 3.1 1.2 4.5z"
          fill="#0066da"
        />
        <path
          d="m43.65 25-13.75-23.8c-1.35.8-2.5 1.9-3.3 3.3l-25.4 44a9.06 9.06 0 0 0 -1.2 4.5h27.5z"
          fill="#00ac47"
        />
        <path
          d="m73.55 76.8c1.35-.8 2.5-1.9 3.3-3.3l1.6-2.75 7.65-13.25c.8-1.4 1.2-2.95 1.2-4.5h-27.502l5.852 11.5z"
          fill="#ea4335"
        />
        <path
          d="m43.65 25 13.75-23.8c-1.35-.8-2.9-1.2-4.5-1.2h-18.5c-1.6 0-3.15.45-4.5 1.2z"
          fill="#00832d"
        />
        <path
          d="m59.8 53h-32.3l-13.75 23.8c1.35.8 2.9 1.2 4.5 1.2h50.8c1.6 0 3.15-.45 4.5-1.2z"
          fill="#2684fc"
        />
        <path
          d="m73.4 26.5-12.7-22c-.8-1.4-1.95-2.5-3.3-3.3l-13.75 23.8 16.15 28h27.45c0-1.55-.4-3.1-1.2-4.5z"
          fill="#ffba00"
        />
      </svg>
    );
  }
  if (provider === "oneDrive") {
    return (
      <svg viewBox="0 0 24 24" className={className} aria-hidden="true">
        <path
          d="M10 7a5 5 0 0 1 4.6 3A4 4 0 0 1 19 14a4 4 0 0 1-4 4H6a4 4 0 0 1-.7-7.9A5 5 0 0 1 10 7z"
          fill="#0f6cbd"
        />
      </svg>
    );
  }
  if (provider === "sftp") return <Server className={`${className} text-emerald-300`} aria-hidden="true" />;
  if (provider === "s3") {
    // Simplified Amazon S3 bucket mark.
    return (
      <svg viewBox="0 0 24 24" className={className} aria-hidden="true">
        <path d="M3 5.5C3 4.1 7 3 12 3s9 1.1 9 2.5S17 8 12 8 3 6.9 3 5.5z" fill="#e25444" />
        <path d="M3 5.5 5 19.2c.2 1 3.1 1.8 7 1.8s6.8-.8 7-1.8L21 5.5C21 6.9 17 8 12 8S3 6.9 3 5.5z" fill="#7b1d13" />
        <path d="M5.3 8.5c1.7.8 4 1.2 6.7 1.2s5-.4 6.7-1.2l-1.5 10.7c-.1.4-2.4 1-5.2 1s-5.1-.6-5.2-1z" fill="#58150d" opacity=".55" />
        <ellipse cx="12" cy="5.5" rx="9" ry="2.5" fill="#f4b3a8" opacity=".35" />
      </svg>
    );
  }
  if (provider === "r2") {
    // Simplified Cloudflare cloud mark.
    return (
      <svg viewBox="0 0 24 24" className={className} aria-hidden="true">
        <path d="M17.6 18.5H5.2a3.2 3.2 0 0 1-.4-6.4A5.4 5.4 0 0 1 15 10.2a4.2 4.2 0 0 1 2.6 8.3z" fill="#f6821f" />
        <path d="M18.6 12.4a3.9 3.9 0 0 0-1.1.2l-.3.1-.2.6c-.2.9-.1 1.6.3 2l.3.3h3.3a3 3 0 0 0 .5-.1 2.3 2.3 0 0 0-1-3.1z" fill="#fbad41" />
      </svg>
    );
  }
  return (
    <svg viewBox="0 0 24 24" className={className} aria-hidden="true">
      <path
        d="M6 2 0 5.8l6 3.8 6-3.8L6 2zm12 0-6 3.8 6 3.8 6-3.8L18 2zM0 13.4l6 3.8 6-3.8-6-3.8-6 3.8zm18-3.8-6 3.8 6 3.8 6-3.8-6-3.8zM6 18.5l6 3.8 6-3.8-6-3.8-6 3.8z"
        fill="#0061ff"
      />
    </svg>
  );
}

export function CloudSyncPage() {
  const confirmMaster = useMasterConfirm();
  const jobs = useJobs();
  const [statuses, setStatuses] = useState<CloudProviderStatus[]>([]);
  const [activeProvider, setActiveProvider] =
    useState<CloudProvider>("googleDrive");
  const [clientIdInput, setClientIdInput] = useState("");
  const [clientSecretInput, setClientSecretInput] = useState("");
  const [showSetup, setShowSetup] = useState(false);

  const [backupPass, setBackupPass] = useState("");
  const [restoreMerge, setRestoreMerge] = useState(true);
  const [files, setFiles] = useState<CloudFileItem[]>([]);
  const [reviewId, setReviewId] = useState<string | null>(null);

  const [autoSync, setAutoSync] = useState<AutoSyncStatus | null>(null);
  const [autoEnabled, setAutoEnabled] = useState(false);
  const [autoMaxVersions, setAutoMaxVersions] = useState(5);
  const [autoWatchFolder, setAutoWatchFolder] = useState(false);
  const [autoPass, setAutoPass] = useState("");

  const [busy, setBusy] = useState(false);
  const [busyLabel, setBusyLabel] = useState<string | null>(null);
  const [notice, setNotice] = useState<string | null>(null);
  const [error, setError] = useState<string | null>(null);

  useAutoDismiss(notice, () => setNotice(null), 6000);
  useAutoDismiss(error, () => setError(null), 7000);

  const activeStatus =
    statuses.find((s) => s.provider === activeProvider) ?? null;

  const loadStatuses = async (providerToSelect?: CloudProvider) => {
    try {
      const list = await api.getCloudStatus();
      setStatuses(list);
      const target = providerToSelect ?? activeProvider;
      const st = list.find((s) => s.provider === target);
      if (st) {
        setClientIdInput(st.clientId);
        setShowSetup(!st.configured);
        if (st.connected) {
          const remote = await api.listCloudFiles(target);
          setFiles(remote);
        } else {
          setFiles([]);
        }
      }
    } catch (err) {
      setError(String(err));
    }
  };

  const loadAutoSync = async () => {
    try {
      const st = await api.getAutoSyncStatus();
      setAutoSync(st);
      setAutoEnabled(st.enabled);
      setAutoMaxVersions(st.maxVersions);
      setAutoWatchFolder(st.syncWatchFolder);
    } catch {
      // ignore
    }
  };

  useEffect(() => {
    void loadStatuses();
    void loadAutoSync();
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, []);

  useEffect(() => {
    if (!activeStatus?.connected) return;
    const id = window.setInterval(() => {
      if (busy) return;
      api
        .listCloudFiles(activeProvider)
        .then(setFiles)
        .catch(() => {});
      api
        .getAutoSyncStatus()
        .then(setAutoSync)
        .catch(() => {});
    }, 8000);
    return () => window.clearInterval(id);
  }, [activeProvider, activeStatus?.connected, busy]);

  useEffect(() => {
    if (!activeStatus?.connected || !autoSync?.lastAutoSyncUnix) return;
    api
      .listCloudFiles(activeProvider)
      .then(setFiles)
      .catch(() => {});
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [autoSync?.lastAutoSyncUnix]);

  const handleSelectProvider = async (p: CloudProvider) => {
    setActiveProvider(p);
    setFiles([]);
    setClientSecretInput("");
    const st = statuses.find((s) => s.provider === p);
    setClientIdInput(st?.clientId ?? "");
    setShowSetup(!st?.configured);
    if (st?.connected) {
      setBusy(true);
      setBusyLabel(`Loading ${PROVIDER_META[p].name} files...`);
      try {
        setFiles(await api.listCloudFiles(p));
      } catch (err) {
        setError(String(err));
      } finally {
        setBusy(false);
        setBusyLabel(null);
      }
    }
  };

  const handleSaveConfig = async (e: React.FormEvent) => {
    e.preventDefault();
    setError(null);
    if (!clientIdInput.trim()) {
      setError("Enter a valid OAuth Client ID.");
      return;
    }
    setBusy(true);
    setBusyLabel("Saving encrypted OAuth configuration...");
    try {
      const next = await api.setCloudClientConfig({
        provider: activeProvider,
        clientId: clientIdInput.trim(),
        clientSecret: clientSecretInput.trim() || null,
      });
      setStatuses(next);
      setClientSecretInput("");
      setShowSetup(false);
      setNotice(`${PROVIDER_META[activeProvider].name} OAuth Client ID saved.`);
    } catch (err) {
      setError(String(err));
    } finally {
      setBusy(false);
      setBusyLabel(null);
    }
  };

  const handleSaveKeySettings = async (
    clientId: string,
    clientSecret: string | null,
    settings: Record<string, string>
  ) => {
    setError(null);
    setBusy(true);
    setBusyLabel(`Saving and testing ${PROVIDER_META[activeProvider].name}...`);
    try {
      await api.saveCloudProviderSettings({
        provider: activeProvider,
        clientId,
        clientSecret,
        settings,
      });
      const next = await api.connectCloudProvider(activeProvider);
      setStatuses(next);
      setFiles(await api.listCloudFiles(activeProvider));
      setShowSetup(false);
      setNotice(`Connected to ${PROVIDER_META[activeProvider].name}.`);
    } catch (err) {
      setStatuses(await api.getCloudStatus().catch(() => statuses));
      setError(String(err));
    } finally {
      setBusy(false);
      setBusyLabel(null);
    }
  };

  const handleConnect = async () => {
    setError(null);
    setBusy(true);
    setBusyLabel(
      `Waiting for ${PROVIDER_META[activeProvider].name} OAuth 2.0 PKCE approval in browser...`
    );
    try {
      const next = await api.connectCloudProvider(activeProvider);
      setStatuses(next);
      setFiles(await api.listCloudFiles(activeProvider));
      setNotice(`Connected to ${PROVIDER_META[activeProvider].name}!`);
    } catch (err) {
      setError(String(err));
    } finally {
      setBusy(false);
      setBusyLabel(null);
    }
  };

  const handleDisconnect = async () => {
    setError(null);
    if (!(await confirmMaster({ title: "Disconnect this provider?", description: "The saved tokens for this provider will be wiped from this device. Cloud files are not touched.", confirmLabel: "Disconnect" }))) return;
    setBusy(true);
    setBusyLabel(`Disconnecting ${PROVIDER_META[activeProvider].name}...`);
    try {
      const next = await api.disconnectCloudProvider(activeProvider);
      setStatuses(next);
      setFiles([]);
      setNotice(`${PROVIDER_META[activeProvider].name} disconnected and tokens wiped.`);
    } catch (err) {
      setError(String(err));
    } finally {
      setBusy(false);
      setBusyLabel(null);
    }
  };

  const handleRefreshFiles = async () => {
    setError(null);
    setBusy(true);
    setBusyLabel(`Refreshing ${PROVIDER_META[activeProvider].name} files...`);
    try {
      setFiles(await api.listCloudFiles(activeProvider));
    } catch (err) {
      setError(String(err));
    } finally {
      setBusy(false);
      setBusyLabel(null);
    }
  };

  const handleSyncBackup = async () => {
    setError(null);
    if (backupPass.length < 8) {
      setError("Backup passphrase must be at least 8 characters.");
      return;
    }
    setBusy(true);
    setBusyLabel(
      `Encrypting .yec-backup & uploading to ${PROVIDER_META[activeProvider].name}...`
    );
    try {
      const item = await api.syncBackupToCloud(activeProvider, backupPass);
      await loadStatuses(activeProvider);
      setNotice(
        `Synced ${item.name} (${formatBytes(item.size)}) to ${PROVIDER_META[activeProvider].name}.`
      );
    } catch (err) {
      setError(String(err));
    } finally {
      setBusy(false);
      setBusyLabel(null);
    }
  };

  const handleRestoreBackup = async (item: CloudFileItem) => {
    setError(null);
    if (backupPass.length < 8) {
      setError("Enter your Backup Passphrase (min. 8 chars) above to decrypt and restore.");
      return;
    }
    setBusy(true);
    setBusyLabel(`Downloading & decrypting ${item.name}...`);
    try {
      const res = await api.restoreBackupFromCloud({
        provider: activeProvider,
        remoteId: item.id,
        passphrase: backupPass,
        merge: restoreMerge,
      });
      setNotice(
        `Restored vault: ${res.pqcKeyCount} PQC keys, ${res.passwordCount} passwords, ${res.envCount} .env, ${res.otpCount} 2FA, ${res.noteCount} notes.`
      );
    } catch (err) {
      setError(String(err));
    } finally {
      setBusy(false);
      setBusyLabel(null);
    }
  };

  const handleUploadFile = async () => {
    const src = await open({
      multiple: true,
      title: `Upload YeCrypt Files to ${PROVIDER_META[activeProvider].name}`,
      filters: [
        {
          name: "YeCrypt Files",
          extensions: [
            "yec",
            "yec-backup",
            "yec-manifest",
            "yecrypt-key",
            "yecsig",
            "yesig",
            "part001",
          ],
        },
      ],
    });
    if (!src) return;
    const paths = Array.isArray(src) ? src : [src];
    if (paths.length === 0) return;
    setError(null);
    setBusy(true);
    setBusyLabel(
      `Uploading ${paths.length === 1 ? "file" : `${paths.length} files`} to ${PROVIDER_META[activeProvider].name}...`
    );
    try {
      // Queue everything up-front; progress and cancel live in the task queue panel.
      const provider = activeProvider;
      const results = await Promise.allSettled(
        paths.map((localPath) =>
          jobs.run<CloudFileItem>({ kind: "cloudUpload", provider, localPath })
        )
      );
      const uploaded = results.flatMap((r) => (r.status === "fulfilled" ? [r.value] : []));
      const failed = results.flatMap((r) => (r.status === "rejected" ? [String(r.reason)] : []));
      setFiles(await api.listCloudFiles(provider));
      if (uploaded.length > 0) {
        setNotice(
          uploaded.length === 1
            ? `Uploaded ${uploaded[0].name} (${formatBytes(uploaded[0].size)}).`
            : `Uploaded ${uploaded.length} files (${formatBytes(
                uploaded.reduce((sum, f) => sum + f.size, 0)
              )}).`
        );
      }
      if (failed.length > 0) {
        setError(
          `${failed.length} upload${failed.length === 1 ? "" : "s"} did not complete: ${failed[0]}`
        );
      }
    } catch (err) {
      setError(String(err));
    } finally {
      setBusy(false);
      setBusyLabel(null);
    }
  };

  const handleDownloadFile = async (item: CloudFileItem) => {
    const dest = await save({
      title: "Save Cloud File",
      defaultPath: item.name,
    });
    if (!dest) return;
    setError(null);
    setBusy(true);
    setBusyLabel(`Downloading ${item.name}...`);
    try {
      await api.downloadFileFromCloud(activeProvider, item.id, dest);
      setNotice(`Downloaded "${item.name}".`);
    } catch (err) {
      setError(String(err));
    } finally {
      setBusy(false);
      setBusyLabel(null);
    }
  };

  const handleDeleteFile = async (item: CloudFileItem) => {
    setError(null);
    if (!(await confirmMaster({ title: "Delete cloud file?", description: "This file will be permanently deleted from your cloud storage.", confirmLabel: "Delete" }))) return;
    setBusy(true);
    setBusyLabel(`Deleting ${item.name}...`);
    try {
      await api.deleteCloudFile(activeProvider, item.id);
      setFiles(await api.listCloudFiles(activeProvider));
    } catch (err) {
      setError(String(err));
    } finally {
      setBusy(false);
      setBusyLabel(null);
    }
  };

  const handleSaveAutoSync = async () => {
    setError(null);
    if (autoEnabled && !autoSync?.sessionArmed && autoPass.length < 8) {
      setError(
        "Enter an Auto-Sync Backup Passphrase (min. 8 chars) to arm background sync for this session."
      );
      return;
    }
    setBusy(true);
    setBusyLabel("Updating background Auto-Sync policy...");
    try {
      const next = await api.configureAutoSync({
        enabled: autoEnabled,
        provider: activeProvider,
        maxVersions: autoMaxVersions,
        syncWatchFolder: autoWatchFolder,
        passphrase: autoPass.trim() || null,
      });
      setAutoSync(next);
      setAutoPass("");
      setNotice(
        next.enabled
          ? `Background Auto-Sync ${next.sessionArmed ? "armed" : "enabled"} for ${PROVIDER_META[next.provider].name} (keeping last ${next.maxVersions} versions).`
          : "Background Auto-Sync disabled."
      );
    } catch (err) {
      setError(String(err));
    } finally {
      setBusy(false);
      setBusyLabel(null);
    }
  };

  const meta = PROVIDER_META[activeProvider];

  return (
    <div className="space-y-6">
      <header className="space-y-4">
        <div>
          <h2 className="flex items-center gap-2.5 text-2xl font-bold tracking-tight text-white">
            <Cloud className="h-6 w-6 text-cyan-400" />
            <span>Zero-Knowledge Cloud Sync</span>
          </h2>
          <p className="mt-1 text-sm text-zinc-400">
            Sync encrypted <code className="text-cyan-400">.yec-backup</code> archives and <code className="text-cyan-400">.yec</code> containers to Google Drive, Dropbox, OneDrive, Amazon S3, Cloudflare R2 or your own SFTP server. Plaintext keys never leave your device.
          </p>
        </div>

        {/* Provider Switcher */}
        <div className="grid gap-3 sm:grid-cols-2 xl:grid-cols-3">
          {ALL_PROVIDERS.map((p) => {
            const st = statuses.find((s) => s.provider === p);
            const active = activeProvider === p;
            return (
              <button
                key={p}
                type="button"
                onClick={() => void handleSelectProvider(p)}
                className={`flex items-center justify-between gap-3 rounded-2xl border p-4 text-left transition ${
                  active
                    ? "border-cyan-500/60 bg-cyan-500/10"
                    : "border-zinc-800/80 bg-[#09090d] hover:border-zinc-700"
                }`}
              >
                <div className="flex min-w-0 items-center gap-3">
                  <div className="flex h-10 w-10 shrink-0 items-center justify-center rounded-xl border border-white/10 bg-black/60">
                    <ProviderIcon provider={p} className="h-5 w-5" />
                  </div>
                  <div className="min-w-0">
                    <p className="text-sm font-bold text-white">
                      {PROVIDER_META[p].name}
                    </p>
                    <p className="mt-0.5 truncate text-xs text-zinc-400">
                      {st?.connected
                        ? st.accountLabel || "Connected"
                        : st?.configured
                          ? "Configured (not connected)"
                          : isKeyBased(p)
                            ? "Connection settings required"
                            : "OAuth setup required"}
                    </p>
                  </div>
                </div>
                <span
                  className={`shrink-0 rounded-full px-2.5 py-0.5 text-[10px] font-semibold uppercase ${
                    st?.connected
                      ? "border border-emerald-500/40 bg-emerald-500/15 text-emerald-300"
                      : "border border-zinc-700 bg-zinc-900 text-zinc-400"
                  }`}
                >
                  {st?.connected ? "Connected" : "Offline"}
                </span>
              </button>
            );
          })}
        </div>
      </header>

      {busy && (
        <div className="flex items-center gap-3 rounded-2xl border border-cyan-500/35 bg-cyan-500/10 px-4 py-3 text-xs font-medium text-cyan-200">
          <Loader2 className="h-4 w-4 shrink-0 animate-spin text-cyan-400" />
          <span>{busyLabel || "Syncing with cloud provider..."}</span>
        </div>
      )}

      {error && (
        <div className="flex items-start gap-3 rounded-2xl border border-rose-500/40 bg-rose-500/10 p-4 text-sm text-rose-200">
          <ShieldAlert className="mt-0.5 h-5 w-5 shrink-0 text-rose-400" />
          <span>{error}</span>
        </div>
      )}

      {notice && (
        <div className="flex items-center gap-2.5 rounded-2xl border border-emerald-500/40 bg-emerald-500/10 p-4 text-sm text-emerald-300">
          <CheckCircle2 className="h-5 w-5 shrink-0" />
          <span>{notice}</span>
        </div>
      )}

      {/* Connection & OAuth Setup */}
      <section className="space-y-4 rounded-2xl border border-zinc-800/80 bg-[#09090d] p-5 shadow-xl">
        <div className="flex flex-wrap items-center justify-between gap-3">
          <div className="flex items-center gap-3">
            <div className="flex h-10 w-10 shrink-0 items-center justify-center rounded-xl border border-white/10 bg-black/60">
              <ProviderIcon provider={activeProvider} className="h-5 w-5" />
            </div>
            <div>
              <h3 className="text-sm font-semibold text-white">
                {meta.name} Connection
              </h3>
              <p className="text-xs text-zinc-400">{meta.subtitle}</p>
            </div>
          </div>

          <div className="flex flex-wrap items-center gap-2">
            <button
              type="button"
              onClick={() => setShowSetup((v) => !v)}
              className="inline-flex items-center gap-1.5 rounded-xl border border-zinc-800 bg-zinc-900 px-3 py-2 text-xs font-medium text-zinc-300 hover:border-cyan-400/50"
            >
              <KeyRound className="h-3.5 w-3.5" />
              {showSetup
                ? "Hide setup"
                : isKeyBased(activeProvider)
                  ? "Connection settings"
                  : "OAuth App Config"}
            </button>

            {activeStatus?.connected ? (
              <button
                type="button"
                disabled={busy}
                onClick={() => void handleDisconnect()}
                className="inline-flex items-center gap-1.5 rounded-xl border border-rose-500/35 bg-rose-500/10 px-3.5 py-2 text-xs font-semibold text-rose-300 hover:bg-rose-500/20 disabled:opacity-40"
              >
                <Unlink className="h-3.5 w-3.5" />
                Disconnect
              </button>
            ) : isKeyBased(activeProvider) ? null : (
              <button
                type="button"
                disabled={busy || !activeStatus?.configured}
                onClick={() => void handleConnect()}
                className="inline-flex items-center gap-1.5 rounded-xl bg-linear-to-r from-cyan-400 to-indigo-500 px-4 py-2 text-xs font-semibold text-black hover:brightness-110 disabled:opacity-40"
              >
                <Link2 className="h-3.5 w-3.5" />
                Connect {meta.name}
              </button>
            )}
          </div>
        </div>

        {showSetup && isKeyBased(activeProvider) && (
          <CloudKeyForm
            key={`${activeProvider}-${activeStatus?.accountLabel ?? ""}-${activeStatus?.settings?.hostKey ?? ""}`}
            provider={activeProvider}
            status={activeStatus}
            busy={busy}
            onSave={handleSaveKeySettings}
          />
        )}

        {showSetup && !isKeyBased(activeProvider) && (
          <form
            onSubmit={handleSaveConfig}
            className="space-y-3 border-t border-zinc-800/80 pt-4"
          >
            <div className="flex flex-wrap items-center justify-between gap-2 text-xs text-zinc-400">
              <span>{meta.scopeNote}</span>
              <button
                type="button"
                onClick={() => void api.openExternalUrl(meta.consoleUrl)}
                className="inline-flex items-center gap-1 text-cyan-400 hover:underline"
              >
                <ExternalLink className="h-3 w-3" />
                {meta.consoleLabel}
              </button>
            </div>

            <div className="grid gap-3 md:grid-cols-2">
              <div>
                <label className="mb-1 block text-xs font-medium text-zinc-400">
                  OAuth Client ID
                </label>
                <input
                  type="text"
                  value={clientIdInput}
                  onChange={(e) => setClientIdInput(e.target.value)}
                  placeholder="Paste your OAuth Client ID..."
                  className="w-full rounded-xl border border-zinc-800/80 bg-black px-3.5 py-2.5 font-mono text-xs text-white focus:border-cyan-500 focus:outline-none"
                />
              </div>
              <div>
                <label className="mb-1 block text-xs font-medium text-zinc-400">
                  Client Secret (optional for Desktop PKCE)
                </label>
                <input
                  type="password"
                  value={clientSecretInput}
                  onChange={(e) => setClientSecretInput(e.target.value)}
                  placeholder={
                    activeStatus?.hasClientSecret
                      ? "Saved (leave blank to keep)"
                      : "Optional client secret..."
                  }
                  className="w-full rounded-xl border border-zinc-800/80 bg-black px-3.5 py-2.5 font-mono text-xs text-white focus:border-cyan-500 focus:outline-none"
                />
              </div>
            </div>

            <div className="flex justify-end">
              <button
                type="submit"
                disabled={busy}
                className="rounded-xl border border-cyan-500/40 bg-cyan-500/10 px-4 py-2 text-xs font-semibold text-cyan-300 hover:bg-cyan-500/20 disabled:opacity-40"
              >
                Save OAuth Config
              </button>
            </div>
          </form>
        )}
      </section>

      {/* Zero-Knowledge Backup Sync */}
      {activeStatus?.connected && (
        <>
          <section className="space-y-4 rounded-2xl border border-zinc-800/80 bg-[#09090d] p-5 shadow-xl">
            <div className="flex items-center gap-2.5">
              <ShieldCheck className="h-5 w-5 text-emerald-400" />
              <div>
                <h3 className="text-sm font-semibold text-white">
                  Encrypted Vault Backup Sync (.yec-backup)
                </h3>
                <p className="text-xs text-zinc-400">
                  Encrypts your keys, passwords, .env secrets, 2FA tokens, and notes with Argon2id + XChaCha20-Poly1305 before uploading.
                </p>
              </div>
            </div>

            <div className="grid gap-3 md:grid-cols-3">
              <div className="md:col-span-2">
                <label className="mb-1 block text-xs font-medium text-zinc-400">
                  Backup Encryption Passphrase (min. 8 chars)
                </label>
                <input
                  type="password"
                  value={backupPass}
                  onChange={(e) => setBackupPass(e.target.value)}
                  placeholder="Passphrase to seal or restore .yec-backup..."
                  className="w-full rounded-xl border border-zinc-800/80 bg-black px-3.5 py-2.5 text-sm text-white focus:border-cyan-500 focus:outline-none"
                />
              </div>
              <div>
                <label className="mb-1 block text-xs font-medium text-zinc-400">
                  Restore Mode
                </label>
                <Select
                  value={restoreMerge ? "merge" : "replace"}
                  onChange={(e) => setRestoreMerge(e.target.value === "merge")}
                  className="w-full rounded-xl border border-zinc-800/80 bg-black px-3.5 py-2.5 text-sm text-white focus:border-cyan-500 focus:outline-none"
                >
                  <option value="merge">Merge with local vault</option>
                  <option value="replace">Replace local vault</option>
                </Select>
              </div>
            </div>

            <div className="flex flex-wrap justify-end gap-2.5">
              <button
                type="button"
                disabled={busy || backupPass.length < 8}
                onClick={() => void handleSyncBackup()}
                className="inline-flex items-center gap-2 rounded-xl bg-linear-to-r from-cyan-400 to-indigo-500 px-4 py-2 text-xs font-semibold text-black hover:brightness-110 disabled:opacity-40"
              >
                <CloudUpload className="h-4 w-4" />
                Push .yec-backup to {meta.name}
              </button>
            </div>
          </section>

          {/* Background Auto-Sync & Version Retention */}
          <section className="space-y-4 rounded-2xl border border-indigo-500/25 bg-[#09090d] p-5 shadow-xl">
            <div className="flex flex-wrap items-center justify-between gap-3">
              <div className="flex items-center gap-2.5">
                <RefreshCw className="h-5 w-5 text-indigo-400" />
                <div>
                  <h3 className="text-sm font-semibold text-white">
                    Background Auto-Sync &amp; Version History
                  </h3>
                  <p className="text-xs text-zinc-400">
                    Automatically pushes versioned <code className="text-cyan-400">.yec-backup</code> snapshots on vault changes and uploads Watch Folder <code className="text-cyan-400">.yec</code> files.
                  </p>
                </div>
              </div>
              <span
                className={`rounded-full px-2.5 py-0.5 text-[10px] font-semibold uppercase ${
                  autoSync?.enabled && autoSync?.sessionArmed
                    ? "border border-emerald-500/40 bg-emerald-500/15 text-emerald-300"
                    : autoSync?.enabled
                      ? "border border-amber-500/40 bg-amber-500/15 text-amber-300"
                      : "border border-zinc-700 bg-zinc-900 text-zinc-400"
                }`}
              >
                {autoSync?.enabled && autoSync?.sessionArmed
                  ? `Armed (${PROVIDER_META[autoSync.provider].name})`
                  : autoSync?.enabled
                    ? "Passphrase Needed"
                    : "Disabled"}
              </span>
            </div>

            <div className="grid gap-3 sm:grid-cols-2">
              <label className="flex cursor-pointer items-center justify-between gap-3 rounded-xl border border-zinc-800/80 bg-black/60 px-3.5 py-2.5">
                <div>
                  <p className="text-xs font-semibold text-zinc-200">
                    Auto-Sync Vault Changes
                  </p>
                  <p className="text-[11px] text-zinc-500">
                    Syncs keys, passwords, .env, 2FA &amp; notes
                  </p>
                </div>
                <input
                  type="checkbox"
                  checked={autoEnabled}
                  onChange={(e) => setAutoEnabled(e.target.checked)}
                  className="h-4 w-4 accent-indigo-500"
                />
              </label>

              <label className="flex cursor-pointer items-center justify-between gap-3 rounded-xl border border-zinc-800/80 bg-black/60 px-3.5 py-2.5">
                <div>
                  <p className="text-xs font-semibold text-zinc-200">
                    Auto-Upload Watch Folder
                  </p>
                  <p className="text-[11px] text-zinc-500">
                    Uploads new .yec containers to {meta.name}
                  </p>
                </div>
                <input
                  type="checkbox"
                  checked={autoWatchFolder}
                  onChange={(e) => setAutoWatchFolder(e.target.checked)}
                  className="h-4 w-4 accent-cyan-500"
                />
              </label>
            </div>

            <div className="grid gap-3 md:grid-cols-3">
              <div className="md:col-span-2">
                <label className="mb-1 block text-xs font-medium text-zinc-400">
                  Session Auto-Sync Passphrase (kept in RAM only, cleared on Lock)
                </label>
                <input
                  type="password"
                  value={autoPass}
                  onChange={(e) => setAutoPass(e.target.value)}
                  placeholder={
                    autoSync?.sessionArmed
                      ? "Armed in memory (enter new passphrase to replace)..."
                      : "Enter backup passphrase (min. 8 chars) to arm..."
                  }
                  className="w-full rounded-xl border border-zinc-800/80 bg-black px-3.5 py-2.5 text-sm text-white focus:border-indigo-400 focus:outline-none"
                />
              </div>

              <div>
                <label className="mb-1 block text-xs font-medium text-zinc-400">
                  Keep Last N Versions
                </label>
                <Select
                  value={autoMaxVersions}
                  onChange={(e) => setAutoMaxVersions(Number(e.target.value))}
                  className="w-full rounded-xl border border-zinc-800/80 bg-black px-3.5 py-2.5 text-sm text-white focus:border-indigo-400 focus:outline-none"
                >
                  <option value={3}>Last 3 versions</option>
                  <option value={5}>Last 5 versions</option>
                  <option value={10}>Last 10 versions</option>
                  <option value={20}>Last 20 versions</option>
                </Select>
              </div>
            </div>

            {autoSync?.lastError && (
              <p className="text-xs text-rose-300">
                Last auto-sync error: {autoSync.lastError}
              </p>
            )}

            <div className="flex flex-wrap items-center justify-between gap-2 border-t border-zinc-800/60 pt-3">
              <span className="text-[11px] text-zinc-500">
                {autoSync?.lastAutoSyncUnix
                  ? `Last auto-sync: ${new Date(autoSync.lastAutoSyncUnix * 1000).toLocaleString()}`
                  : "Target provider: " + meta.name}
              </span>
              <button
                type="button"
                disabled={busy}
                onClick={() => void handleSaveAutoSync()}
                className="inline-flex items-center gap-2 rounded-xl border border-indigo-500/40 bg-indigo-500/15 px-4 py-2 text-xs font-semibold text-indigo-200 hover:bg-indigo-500/25 disabled:opacity-40"
              >
                <RefreshCw className="h-3.5 w-3.5" />
                Save &amp; Arm Auto-Sync
              </button>
            </div>
          </section>

          <VaultDiffPanel
            provider={activeProvider}
            files={files}
            passphrase={backupPass}
            focusId={reviewId}
            onError={(m) => setError(m)}
            onApplied={(res) => {
              setNotice(
                `Merged: kept ${res.keptLocal} local, took ${res.tookRemote} from the backup. Safety copy: ${res.safetyBackup}`
              );
            }}
          />

          {/* Remote Files */}
          <section className="space-y-4 rounded-2xl border border-zinc-800/80 bg-[#09090d] p-5 shadow-xl">
            <div className="flex flex-wrap items-center justify-between gap-3">
              <h3 className="text-sm font-semibold text-white">
                Remote Files in {meta.name} ({files.length})
              </h3>
              <div className="flex items-center gap-2">
                <button
                  type="button"
                  disabled={busy}
                  onClick={() => void handleUploadFile()}
                  className="inline-flex items-center gap-1.5 rounded-xl border border-cyan-500/40 bg-cyan-500/10 px-3.5 py-1.5 text-xs font-semibold text-cyan-300 hover:bg-cyan-500/20 disabled:opacity-40"
                >
                  <Upload className="h-3.5 w-3.5" />
                  Upload YeCrypt File
                </button>
                <button
                  type="button"
                  disabled={busy}
                  onClick={() => void handleRefreshFiles()}
                  className="rounded-xl border border-zinc-800 bg-zinc-900 p-2 text-zinc-300 hover:border-cyan-400/50"
                  title="Refresh"
                >
                  <RefreshCw className="h-3.5 w-3.5" />
                </button>
              </div>
            </div>

            {files.length === 0 ? (
              <div className="rounded-xl border border-dashed border-zinc-800 p-8 text-center text-xs text-zinc-500">
                No files in {meta.name} YeCrypt storage yet. Push a backup or upload a .yec container above.
              </div>
            ) : (
              <div className="divide-y divide-zinc-800/70 rounded-xl border border-zinc-800/80 bg-black/50">
                {files.map((item) => {
                  const isBackup = item.name.endsWith(".yec-backup");
                  return (
                    <div
                      key={item.id}
                      className="flex flex-wrap items-center justify-between gap-3 px-4 py-3 text-xs"
                    >
                      <div className="min-w-0 flex-1">
                        <button
                          type="button"
                          onClick={() => {
                            const url = item.webUrl || remoteUrl(activeProvider, item.name);
                            if (!url) return;
                            void api
                              .openExternalUrl(url)
                              .catch((err) => setError(String(err)));
                          }}
                          title={`Open ${item.name} in ${meta.name}`}
                          className="inline-flex max-w-full cursor-pointer items-center gap-1.5 truncate font-mono font-semibold text-zinc-200 transition hover:text-cyan-300 hover:underline"
                        >
                          <span className="truncate">{item.name}</span>
                          {(item.webUrl || remoteUrl(activeProvider, item.name)) && (
                            <ExternalLink className="h-3 w-3 shrink-0 text-cyan-400" />
                          )}
                        </button>
                        <p className="mt-0.5 text-[11px] text-zinc-500">
                          {formatBytes(item.size)}
                          {item.modifiedAt ? ` · ${item.modifiedAt}` : ""}
                        </p>
                      </div>

                      <div className="flex shrink-0 items-center gap-2">
                        {isBackup && (
                          <button
                            type="button"
                            disabled={busy}
                            onClick={() => {
                              setReviewId(item.id);
                              setNotice("Pick Compare or Review & merge in the panel above.");
                            }}
                            className="inline-flex items-center gap-1 rounded-lg border border-indigo-500/40 bg-indigo-500/10 px-2.5 py-1 text-[11px] font-semibold text-indigo-200 hover:bg-indigo-500/20 disabled:opacity-40"
                          >
                            Review changes
                          </button>
                        )}
                        {isBackup && (
                          <button
                            type="button"
                            disabled={busy}
                            onClick={() => void handleRestoreBackup(item)}
                            className="inline-flex items-center gap-1 rounded-lg border border-emerald-500/40 bg-emerald-500/10 px-2.5 py-1 text-[11px] font-semibold text-emerald-300 hover:bg-emerald-500/20 disabled:opacity-40"
                          >
                            <CloudDownload className="h-3 w-3" />
                            Restore Vault
                          </button>
                        )}
                        <button
                          type="button"
                          disabled={busy}
                          onClick={() => void handleDownloadFile(item)}
                          className="inline-flex items-center gap-1 rounded-lg border border-zinc-800 bg-zinc-900 px-2.5 py-1 text-[11px] text-zinc-200 hover:border-cyan-400/50 disabled:opacity-40"
                        >
                          <Download className="h-3 w-3" />
                          Download
                        </button>
                        <button
                          type="button"
                          disabled={busy}
                          onClick={() => void handleDeleteFile(item)}
                          className="inline-flex items-center rounded-lg border border-rose-500/30 bg-rose-500/10 p-1.5 text-rose-300 hover:bg-rose-500/20 disabled:opacity-40"
                          title="Delete from cloud"
                        >
                          <Trash2 className="h-3.5 w-3.5" />
                        </button>
                      </div>
                    </div>
                  );
                })}
              </div>
            )}
          </section>
        </>
      )}
    </div>
  );
}
