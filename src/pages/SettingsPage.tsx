import Select from "../components/Select";
import { useEffect, useState } from "react";
import { open, save } from "@tauri-apps/plugin-dialog";
import {
  Archive,
  CheckCircle2,
  Download,
  Flame,
  FolderSync,
  HardDrive,
  KeyRound,
  Layers,
  Loader2,
  Lock,
  Monitor,
  Plus,
  RefreshCw,
  ShieldAlert,
  ShieldCheck,
  ShieldHalf,
  Sparkles,
  Trash2,
  Unlock,
  Upload,
  Usb,
} from "lucide-react";
import { RecoveryKeyCard } from "../components/RecoveryKeyCard";
import { BiometricUnlockCard } from "../components/BiometricUnlockCard";
import { ContextLockCard } from "../components/ContextLockCard";
import { GuestModeCard } from "../components/GuestModeCard";
import { useMasterConfirm } from "../components/MasterConfirm";
import { BackupScheduleCard } from "../components/BackupScheduleCard";
import { NotificationsCard } from "../components/NotificationsCard";
import { AtRestCard } from "../components/AtRestCard";
import { ClipboardSettingsCard } from "../components/ClipboardSettingsCard";
import { PasswordGeneratorModal } from "../components/PasswordGeneratorModal";
import { ConfirmClearModal } from "../components/ConfirmClearModal";
import { api, formatBytes } from "../lib/tauri";
import { useAutoDismiss } from "../lib/useAutoDismiss";
import type {
  AtRestStatus,
  HardwareKeySummary,
  LicenseStatus,
  LockConfigPublic,
  PasswordCheckReport,
  PortableStatus,
  VaultProfileInfo,
  WindowsIntegrationStatus,
} from "../types/crypto";

interface SettingsPageProps {
  onLockChanged?: (cfg: LockConfigPublic) => void;
  onLockNow?: () => void;
}

export function SettingsPage({ onLockChanged, onLockNow }: SettingsPageProps) {
  const confirmMaster = useMasterConfirm();
  // The app uses a hash router, so the query string lives after the "#".
  const initialTab = new URLSearchParams(window.location.hash.split("?")[1] ?? "").get("tab");
  const [activeTab, setActiveTab] = useState<
    "access" | "protection" | "vault" | "desktop" | "audit" | "license"
  >(
    initialTab === "vault" ||
      initialTab === "desktop" ||
      initialTab === "audit" ||
      initialTab === "license" ||
      initialTab === "protection"
      ? initialTab
      : "access"
  );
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
  const [masterPass, setMasterPass] = useState("");
  const [disablePass, setDisablePass] = useState("");
  const [decoyPass, setDecoyPass] = useState("");
  const [timeoutMin, setTimeoutMin] = useState(5);
  const [selfDestroyEnabled, setSelfDestroyEnabled] = useState(false);
  const [maxAttempts, setMaxAttempts] = useState(5);

  const [winStatus, setWinStatus] = useState<WindowsIntegrationStatus | null>(null);
  const [portable, setPortable] = useState<PortableStatus | null>(null);
  const [migrateVault, setMigrateVault] = useState(true);
  const [profiles, setProfiles] = useState<VaultProfileInfo[]>([]);
  const [newProfileName, setNewProfileName] = useState("");
  const [hwKeys, setHwKeys] = useState<HardwareKeySummary[]>([]);
  const [hwLabel, setHwLabel] = useState("");
  const [atRest, setAtRest] = useState<AtRestStatus | null>(null);
  const [fidoPass, setFidoPass] = useState("");
  const [licenseStatus, setLicenseStatus] = useState<LicenseStatus | null>(null);
  const [licenseInput, setLicenseInput] = useState("");
  const [checkPwInput, setCheckPwInput] = useState("");
  const [checkPwReport, setCheckPwReport] = useState<PasswordCheckReport | null>(null);
  const [backupPass, setBackupPass] = useState("");
  const [backupMerge, setBackupMerge] = useState(true);
  const [showGenModal, setShowGenModal] = useState(false);
  const [vaultCounts, setVaultCounts] = useState({
    keys: 0,
    passwords: 0,
    envs: 0,
    totp: 0,
    notes: 0,
  });
  const [confirmClearKind, setConfirmClearKind] = useState<
    "keys" | "passwords" | "envs" | "totp" | "notes" | null
  >(null);
  const [busy, setBusy] = useState(false);
  const [message, setMessage] = useState<string | null>(null);
  const [error, setError] = useState<string | null>(null);

  useAutoDismiss(error, () => setError(null), 6000);
  useAutoDismiss(message, () => setMessage(null), 5000);

  useEffect(() => {
    api.getLockStatus().then((cfg) => {
      setLockCfg(cfg);
      setTimeoutMin(cfg.timeoutMinutes);
      setSelfDestroyEnabled(cfg.selfDestroyEnabled);
      setMaxAttempts(cfg.maxAttempts);
    }).catch(() => {});
    api.getWindowsIntegrationStatus().then(setWinStatus).catch(() => {});
    api.getPortableStatus().then(setPortable).catch(() => {});
    api.listVaultProfiles().then(setProfiles).catch(() => {});
    api.listHardwareKeys().then(setHwKeys).catch(() => {});
    api.getAtRestStatus().then(setAtRest).catch(() => {});
    api.getLicenseStatus().then(setLicenseStatus).catch(() => {});
    refreshVaultCounts();
  }, []);

  const refreshVaultCounts = () => {
    Promise.all([
      api.listKeys().catch(() => []),
      api.listPasswordMetadata().catch(() => []),
      api.listEnvMetadata().catch(() => []),
      api.listOtpCodes().catch(() => []),
      api.listNotesMetadata().catch(() => []),
    ]).then(([keys, pw, env, otp, notes]) => {
      setVaultCounts({
        keys: keys.length,
        passwords: pw.length,
        envs: env.length,
        totp: otp.length,
        notes: notes.length,
      });
    });
  };

  const handleClearVaultRecords = async (
    kind: "keys" | "passwords" | "envs" | "totp" | "notes"
  ) => {
    setError(null);
    setMessage(null);
    setBusy(true);
    try {
      let removed = 0;
      let label = "";
      if (kind === "keys") {
        removed = await api.clearKeyVault();
        label = "PQC Key Vault";
      } else if (kind === "passwords") {
        removed = await api.clearPasswordVault();
        label = "Password Vault";
      } else if (kind === "envs") {
        removed = await api.clearEnvVault();
        label = "Env Variables Vault";
      } else if (kind === "totp") {
        removed = await api.clearOtpEntries();
        label = "Authenticator (2FA)";
      } else {
        removed = await api.clearSecureNotes();
        label = "Secure Notes";
      }
      setConfirmClearKind(null);
      setMessage(`Cleared ${removed} record(s) from ${label}.`);
      refreshVaultCounts();
    } catch (err) {
      setError(String(err));
    } finally {
      setBusy(false);
    }
  };

  useEffect(() => {
    if (!checkPwInput) {
      setCheckPwReport(null);
      return;
    }
    api.checkPasswordStrength(checkPwInput).then(setCheckPwReport).catch(() => {});
  }, [checkPwInput]);

  const handleEnableLock = async (e: React.FormEvent) => {
    e.preventDefault();
    setError(null);
    setMessage(null);
    setBusy(true);
    try {
      const cfg = await api.setMasterLock(
        masterPass,
        timeoutMin,
        selfDestroyEnabled,
        maxAttempts
      );
      setLockCfg(cfg);
      setMasterPass("");
      onLockChanged?.(cfg);
      setMessage(`Master Lock enabled (auto-lock after ${cfg.timeoutMinutes} min).`);
    } catch (err) {
      setError(String(err));
    } finally {
      setBusy(false);
    }
  };

  const handleUpdatePolicy = async (
    nextTimeout: number,
    nextSelfDestroy: boolean,
    nextMaxAttempts: number
  ) => {
    setTimeoutMin(nextTimeout);
    setSelfDestroyEnabled(nextSelfDestroy);
    setMaxAttempts(nextMaxAttempts);
    if (!lockCfg.enabled) return;
    try {
      const cfg = await api.updateLockPolicy(
        nextTimeout,
        nextSelfDestroy,
        nextMaxAttempts
      );
      setLockCfg(cfg);
      onLockChanged?.(cfg);
      setMessage("Master Lock policy updated.");
    } catch (err) {
      setError(String(err));
    }
  };

  const handleDisableLock = async () => {
    setError(null);
    setMessage(null);
    setBusy(true);
    try {
      const cfg = await api.disableMasterLock(disablePass);
      setLockCfg(cfg);
      setDisablePass("");
      onLockChanged?.(cfg);
      setMessage("Master Lock disabled.");
    } catch (err) {
      setError(String(err));
    } finally {
      setBusy(false);
    }
  };

  const handleWindowsIntegration = async (enable: boolean) => {
    setError(null);
    setMessage(null);
    setBusy(true);
    try {
      const status = await api.setWindowsIntegration(enable);
      setWinStatus(status);
      setMessage(
        enable
          ? "Windows .yec file association & Explorer context menu installed."
          : "Windows integration removed."
      );
    } catch (err) {
      setError(String(err));
    } finally {
      setBusy(false);
    }
  };

  const handleSelectPortableDir = async () => {
    setError(null);
    setMessage(null);
    const dir = await open({
      directory: true,
      multiple: false,
      title: "Select USB Drive or Custom Vault Folder",
    });
    if (!dir || Array.isArray(dir)) return;
    setBusy(true);
    try {
      const next = await api.setPortableVaultDir(dir, migrateVault);
      setPortable(next);
      setMessage(
        "Portable vault folder configured. Click 'Restart YeCrypt Now' to switch active storage."
      );
    } catch (err) {
      setError(String(err));
    } finally {
      setBusy(false);
    }
  };

  const handleResetPortableDir = async () => {
    setError(null);
    setMessage(null);
    setBusy(true);
    try {
      const next = await api.setPortableVaultDir(null, migrateVault);
      setPortable(next);
      setMessage(
        "Vault storage reset to default AppData. Click 'Restart YeCrypt Now' to apply."
      );
    } catch (err) {
      setError(String(err));
    } finally {
      setBusy(false);
    }
  };

  const handleSetDecoy = async (clear: boolean) => {
    setError(null);
    setMessage(null);
    setBusy(true);
    try {
      const cfg = await api.setDecoyLock(clear ? null : decoyPass);
      setLockCfg(cfg);
      setDecoyPass("");
      setMessage(
        clear
          ? "Decoy passphrase removed."
          : "Decoy passphrase armed! Entering it on Lock Screen opens the Decoy Vault."
      );
    } catch (err) {
      setError(String(err));
    } finally {
      setBusy(false);
    }
  };

  const handleSwitchProfile = async (profileId: string) => {
    setError(null);
    setMessage(null);
    setBusy(true);
    try {
      const next = await api.switchVaultProfile(profileId);
      setPortable(next);
      setNewProfileName("");
      setProfiles(await api.listVaultProfiles());
      setMessage(
        `Switched active profile to "${profileId}". Click 'Restart YeCrypt Now' to load it.`
      );
    } catch (err) {
      setError(String(err));
    } finally {
      setBusy(false);
    }
  };

  const handleExportBackup = async () => {
    setError(null);
    setMessage(null);
    if (backupPass.length < 8) {
      setError("Backup passphrase must be at least 8 characters.");
      return;
    }
    const dest = await save({
      title: "Export Full Vault Backup",
      defaultPath: "yecrypt-vault-backup.yec-backup",
      filters: [{ name: "YeCrypt Vault Backup", extensions: ["yec-backup"] }],
    });
    if (!dest) return;
    setBusy(true);
    try {
      const res = await api.exportVaultBackup(dest, backupPass);
      setMessage(
        `Full vault backup exported (${formatBytes(res.fileSize)}): ${res.pqcKeyCount} PQC keys, ${res.signingKeyCount} signing keys, ${res.noteCount} secure notes, and ${res.otpCount} 2FA entries.`
      );
    } catch (err) {
      setError(String(err));
    } finally {
      setBusy(false);
    }
  };

  const handleImportBackup = async () => {
    setError(null);
    setMessage(null);
    if (!backupPass) {
      setError("Enter the backup passphrase to decrypt and restore the vault.");
      return;
    }
    const src = await open({
      title: "Select Full Vault Backup",
      multiple: false,
      filters: [{ name: "YeCrypt Vault Backup", extensions: ["yec-backup"] }],
    });
    if (!src || Array.isArray(src)) return;
    setBusy(true);
    try {
      const res = await api.importVaultBackup(src, backupPass, backupMerge);
      setMessage(
        `Vault restored (${backupMerge ? "merged" : "replaced"}): ${res.pqcKeyCount} PQC keys, ${res.signingKeyCount} signing keys, ${res.noteCount} secure notes, and ${res.otpCount} 2FA entries active.`
      );
    } catch (err) {
      setError(String(err));
    } finally {
      setBusy(false);
    }
  };

  return (
    <div className="space-y-6">
      <header className="space-y-4">
        <div>
          <h2 className="text-2xl font-bold tracking-tight text-white">
            Settings
          </h2>
          <p className="mt-1 text-sm text-zinc-400">
            How the app locks and unlocks, how your data is protected, backups, the desktop and your license.
          </p>
        </div>

        <nav className="flex flex-wrap gap-2 border-b border-zinc-800/80 pb-3">
          {(
            [
              { id: "access", label: "Lock & Unlock", icon: Lock },
              { id: "protection", label: "Protection", icon: ShieldHalf },
              { id: "vault", label: "Backup & Data", icon: Archive },
              { id: "desktop", label: "Desktop & Storage", icon: Monitor },
              { id: "audit", label: "Password Audit", icon: ShieldCheck },
              { id: "license", label: "License", icon: Sparkles },
            ] as const
          ).map((tab) => {
            const Icon = tab.icon;
            const active = activeTab === tab.id;
            return (
              <button
                key={tab.id}
                type="button"
                onClick={() => {
                  setActiveTab(tab.id);
                }}
                className={`inline-flex items-center gap-2 rounded-xl border px-3.5 py-2 text-xs font-semibold transition ${
                  active
                    ? "border-cyan-500/50 bg-cyan-500/15 text-cyan-200 shadow-[0_0_16px_rgba(6,182,212,0.12)]"
                    : "border-zinc-800/80 bg-[#09090d] text-zinc-400 hover:border-zinc-700 hover:text-zinc-200"
                }`}
              >
                <Icon
                  className={`h-3.5 w-3.5 ${
                    active ? "text-cyan-400" : "text-zinc-500"
                  }`}
                />
                <span>{tab.label}</span>
              </button>
            );
          })}
        </nav>
      </header>

      {busy && (
        <div className="flex items-center gap-3 rounded-2xl border border-cyan-500/35 bg-cyan-500/10 px-4 py-3 text-xs font-medium text-cyan-200">
          <Loader2 className="h-4 w-4 shrink-0 animate-spin text-cyan-400" />
          <span>Processing settings operation...</span>
        </div>
      )}

      {error && (
        <div className="flex items-start gap-3 rounded-2xl border border-rose-500/40 bg-rose-500/10 p-4 text-sm text-rose-200">
          <ShieldAlert className="mt-0.5 h-5 w-5 shrink-0 text-rose-400" />
          <span>{error}</span>
        </div>
      )}

      {message && (
        <div className="flex items-center gap-2.5 rounded-2xl border border-emerald-500/40 bg-emerald-500/10 p-4 text-sm text-emerald-300">
          <CheckCircle2 className="h-5 w-5 shrink-0" />
          <span>{message}</span>
        </div>
      )}

      {activeTab === "access" && (
        <>
      <p className="-mt-2 text-xs text-zinc-500">
        <span className="font-semibold text-zinc-300">Lock & Unlock</span> Set the passphrase that guards the app and choose the ways to open it: Windows Hello, a security key or a recovery key.
      </p>
          {/* Master Lock Section */}
      <section className="space-y-4 rounded-2xl border border-zinc-800/80 bg-[#09090d] p-5 shadow-xl">
        <div className="flex items-center justify-between">
          <div className="flex items-center gap-3">
            <div className="flex h-10 w-10 items-center justify-center rounded-xl bg-cyan-500/10 text-cyan-400">
              <Lock className="h-5 w-5" />
            </div>
            <div>
              <h3 className="text-sm font-semibold text-white">
                Master Lock &amp; Inactivity Auto-Lock
              </h3>
              <p className="text-xs text-zinc-400">
                Locks the YeCrypt interface after inactivity using an Argon2id-hashed Master Passphrase.
              </p>
            </div>
          </div>
          <span
            className={`rounded-full px-3 py-1 text-xs font-semibold ${
              lockCfg.enabled
                ? "bg-emerald-500/15 text-emerald-300"
                : "bg-zinc-900 text-zinc-400"
            }`}
          >
            {lockCfg.enabled ? `Enabled (${lockCfg.timeoutMinutes}m)` : "Disabled"}
          </span>
        </div>

        <div className="grid gap-4 md:grid-cols-2">
          <div>
            <label className="mb-1.5 block text-xs font-medium text-zinc-400">
              Inactivity Timeout
            </label>
            <Select
              value={timeoutMin}
              onChange={(e) =>
                void handleUpdatePolicy(
                  Number(e.target.value),
                  selfDestroyEnabled,
                  maxAttempts
                )
              }
              className="w-full rounded-xl border border-zinc-800/80 bg-black px-3.5 py-2.5 text-sm text-zinc-100 focus:border-cyan-500 focus:outline-none"
            >
              <option value={1}>1 minute</option>
              <option value={5}>5 minutes</option>
              <option value={15}>15 minutes</option>
              <option value={30}>30 minutes</option>
              <option value={60}>60 minutes</option>
            </Select>
          </div>

          {!lockCfg.enabled ? (
            <form onSubmit={handleEnableLock} className="space-y-3">
              <div>
                <label className="mb-1.5 block text-xs font-medium text-zinc-400">
                  New Master Passphrase (min. 4 chars)
                </label>
                <input
                  type="password"
                  value={masterPass}
                  onChange={(e) => setMasterPass(e.target.value)}
                  placeholder="Enter Master Lock passphrase..."
                  className="w-full rounded-xl border border-zinc-800/80 bg-black px-3.5 py-2.5 text-sm text-white focus:border-cyan-500 focus:outline-none"
                />
              </div>
              <div className="flex justify-end">
                <button
                  type="submit"
                  disabled={busy || masterPass.length < 4}
                  className="inline-flex items-center gap-2 rounded-xl bg-linear-to-r from-cyan-400 to-indigo-500 px-4 py-2 text-xs font-semibold text-black hover:brightness-110 disabled:opacity-40"
                >
                  <ShieldCheck className="h-4 w-4" />
                  Enable Master Lock
                </button>
              </div>
            </form>
          ) : (
            <div className="space-y-3">
              <div>
                <label className="mb-1.5 block text-xs font-medium text-zinc-400">
                  Enter Master Passphrase to Disable
                </label>
                <input
                  type="password"
                  value={disablePass}
                  onChange={(e) => setDisablePass(e.target.value)}
                  placeholder="Current Master Passphrase..."
                  className="w-full rounded-xl border border-zinc-800/80 bg-black px-3.5 py-2.5 text-sm text-white focus:border-cyan-500 focus:outline-none"
                />
              </div>
              <div className="flex flex-wrap justify-end gap-2">
                {onLockNow && (
                  <button
                    type="button"
                    onClick={onLockNow}
                    className="inline-flex items-center gap-1.5 rounded-xl border border-zinc-800 bg-zinc-900 px-3.5 py-2 text-xs font-medium text-cyan-300 hover:border-cyan-500/40"
                  >
                    <Lock className="h-3.5 w-3.5" />
                    Lock Now
                  </button>
                )}
                <button
                  type="button"
                  disabled={busy || !disablePass}
                  onClick={handleDisableLock}
                  className="inline-flex items-center gap-1.5 rounded-xl border border-rose-500/40 bg-rose-500/10 px-3.5 py-2 text-xs font-semibold text-rose-300 hover:bg-rose-500/20 disabled:opacity-40"
                >
                  <Unlock className="h-3.5 w-3.5" />
                  Disable Lock
                </button>
              </div>
            </div>
          )}
        </div>

        {lockCfg.enabled && (
          <div className="space-y-3 rounded-xl border border-zinc-800/80 bg-black/60 p-4">
            <div className="flex flex-wrap items-center justify-between gap-2">
              <div>
                <p className="text-xs font-semibold text-white">
                  Decoy Passphrase (Plausible Deniability)
                </p>
                <p className="text-[11px] text-zinc-400">
                  Entering this secondary passphrase on the Lock Screen unlocks a clean Decoy Vault without triggering Self-Destroy.
                </p>
              </div>
              <span
                className={`rounded-full px-2.5 py-0.5 text-[11px] font-semibold ${
                  lockCfg.hasDecoy
                    ? "bg-indigo-500/15 text-indigo-300"
                    : "bg-zinc-900 text-zinc-500"
                }`}
              >
                {lockCfg.hasDecoy ? "Decoy Armed" : "Not Set"}
              </span>
            </div>
            <div className="flex flex-wrap gap-2">
              <input
                type="password"
                value={decoyPass}
                onChange={(e) => setDecoyPass(e.target.value)}
                placeholder="New Decoy Passphrase (min. 4 chars)..."
                className="min-w-60 flex-1 rounded-xl border border-zinc-800 bg-black px-3 py-2 text-xs text-white focus:border-indigo-400 focus:outline-none"
              />
              {lockCfg.hasDecoy && (
                <button
                  type="button"
                  disabled={busy}
                  onClick={() => void handleSetDecoy(true)}
                  className="rounded-xl border border-zinc-800 bg-zinc-900 px-3 py-2 text-xs font-medium text-zinc-300 hover:border-rose-500/40 hover:text-rose-300"
                >
                  Clear Decoy
                </button>
              )}
              <button
                type="button"
                disabled={busy || decoyPass.length < 4}
                onClick={() => void handleSetDecoy(false)}
                className="rounded-xl bg-indigo-500 px-4 py-2 text-xs font-semibold text-white hover:bg-indigo-400 disabled:opacity-40"
              >
                Save Decoy
              </button>
            </div>
          </div>
        )}
      </section>

      <BiometricUnlockCard lockCfg={lockCfg} onChange={setLockCfg} />


      {/* Hardware Security Keys (YubiKey / FIDO2) */}
      <section className="space-y-4 rounded-2xl border border-zinc-800/80 bg-[#09090d] p-5 shadow-xl">
        <div className="flex flex-wrap items-center justify-between gap-3">
          <div className="flex items-center gap-3">
            <div className="flex h-10 w-10 items-center justify-center rounded-xl bg-cyan-500/10 text-cyan-400">
              <Usb className="h-5 w-5" />
            </div>
            <div>
              <h3 className="text-sm font-semibold text-white">
                Hardware Security Keys (YubiKey / FIDO2)
              </h3>
              <p className="text-xs text-zinc-400">
                Enroll physical USB/NFC FIDO2 keys via Windows WebAuthn to unlock the Master Lock with a physical tap.
              </p>
            </div>
          </div>
          <span className="rounded-full border border-zinc-800 bg-zinc-900 px-3 py-1 text-xs font-medium text-zinc-300">
            {hwKeys.length} Enrolled
          </span>
        </div>

        <div className="flex flex-wrap gap-2">
          <input
            type="text"
            value={hwLabel}
            onChange={(e) => setHwLabel(e.target.value)}
            placeholder="Key label (e.g. YubiKey 5C NFC)..."
            className="min-w-60 flex-1 rounded-xl border border-zinc-800/80 bg-black px-3.5 py-2 text-xs text-white focus:border-cyan-500 focus:outline-none"
          />
          <button
            type="button"
            disabled={busy || !hwLabel.trim()}
            onClick={async () => {
              setError(null);
              setBusy(true);
              try {
                const created = await api.enrollHardwareKey(hwLabel.trim());
                setHwKeys((prev) => [...prev, created]);
                setHwLabel("");
                setMessage(
                  `Enrolled "${created.label}" (${
                    created.prfSupported ? "hmac-secret PRF active" : "FIDO2 assertion"
                  }).`
                );
              } catch (err) {
                setError(`Hardware key enrollment failed: ${String(err)}`);
              } finally {
                setBusy(false);
              }
            }}
            className="inline-flex items-center gap-2 rounded-xl bg-linear-to-r from-cyan-400 to-indigo-500 px-4 py-2 text-xs font-semibold text-black hover:brightness-110 disabled:opacity-40"
          >
            <Plus className="h-3.5 w-3.5" />
            Enroll YubiKey / FIDO2
          </button>
        </div>

        {atRest?.enabled && hwKeys.length > 0 && (
          <div className="space-y-2 rounded-xl border border-indigo-500/25 bg-indigo-500/5 p-3.5">
            <p className="text-xs font-semibold text-indigo-200">Open the encrypted vault with a key</p>
            <p className="text-[11px] leading-relaxed text-zinc-400">
              Your vault files are encrypted at rest. A key marked below can open them at startup with
              a tap (FIDO2 hmac-secret), no passphrase needed. Adding one takes two taps and your
              Master Lock passphrase.
            </p>
            <input
              type="password"
              value={fidoPass}
              onChange={(e) => setFidoPass(e.target.value)}
              placeholder="Master Lock passphrase (to add a key)"
              className="w-full rounded-lg border border-zinc-800/80 bg-black px-3 py-2 text-xs text-white focus:border-indigo-500 focus:outline-none"
            />
          </div>
        )}

        {hwKeys.length > 0 && (
          <div className="space-y-2">
            {hwKeys.map((hk) => (
              <div
                key={hk.id}
                className="flex flex-wrap items-center justify-between gap-3 rounded-xl border border-zinc-800/80 bg-black/70 px-4 py-3 text-xs"
              >
                <div>
                  <p className="font-semibold text-white">{hk.label}</p>
                  <p className="text-[11px] text-zinc-500">
                    {hk.prfSupported ? "FIDO2 + hmac-secret PRF" : "FIDO2 WebAuthn"} &bull;{" "}
                    {new Date(hk.createdAt).toLocaleDateString()}
                  </p>
                </div>
                <div className="flex items-center gap-3">
                  <label className="inline-flex cursor-pointer items-center gap-1.5 text-zinc-300">
                    <input
                      type="checkbox"
                      checked={hk.unlockMasterLock}
                      onChange={async (e) => {
                        const val = e.target.checked;
                        await api.setHardwareKeyUnlock(hk.id, val);
                        setHwKeys((prev) =>
                          prev.map((x) =>
                            x.id === hk.id ? { ...x, unlockMasterLock: val } : x
                          )
                        );
                      }}
                      className="h-3.5 w-3.5 accent-cyan-400"
                    />
                    <span>Unlock Master Lock</span>
                  </label>
                  {atRest?.enabled && (
                    <button
                      type="button"
                      disabled={busy || (!atRest.fidoKeyIds.includes(hk.id) && fidoPass.length < 8)}
                      onClick={async () => {
                        setError(null);
                        setBusy(true);
                        try {
                          if (atRest.fidoKeyIds.includes(hk.id)) {
                            setAtRest(await api.disableHardwareKeyVaultUnlock(hk.id));
                            setMessage(`"${hk.label}" no longer opens the vault.`);
                          } else {
                            setMessage("Tap your key now, then tap it again to confirm.");
                            setAtRest(await api.enableHardwareKeyVaultUnlock(hk.id, fidoPass));
                            setFidoPass("");
                            setMessage(`"${hk.label}" can now open the encrypted vault.`);
                          }
                        } catch (err) {
                          setError(String(err));
                        } finally {
                          setBusy(false);
                        }
                      }}
                      className={`rounded-lg border px-2.5 py-1.5 text-[11px] font-semibold disabled:opacity-40 ${
                        atRest.fidoKeyIds.includes(hk.id)
                          ? "border-emerald-500/40 bg-emerald-500/10 text-emerald-300"
                          : "border-indigo-500/40 bg-indigo-500/10 text-indigo-200 hover:bg-indigo-500/20"
                      }`}
                    >
                      {atRest.fidoKeyIds.includes(hk.id) ? "Opens vault ✓" : "Allow to open vault"}
                    </button>
                  )}
                  <button
                    type="button"
                    onClick={async () => {
                      if (!(await confirmMaster({ title: "Remove hardware key?", description: "This security key will be removed from the app, including its use for unlocking the vault.", confirmLabel: "Remove" }))) return;
                      await api.deleteHardwareKey(hk.id);
                      setHwKeys((prev) => prev.filter((x) => x.id !== hk.id));
                      api.getAtRestStatus().then(setAtRest).catch(() => {});
                    }}
                    className="rounded-lg border border-zinc-800 bg-zinc-900 p-1.5 text-zinc-400 hover:border-rose-500/40 hover:text-rose-300"
                    title="Remove hardware key"
                  >
                    <Trash2 className="h-3.5 w-3.5" />
                  </button>
                </div>
              </div>
            ))}
          </div>
        )}
      </section>

      <RecoveryKeyCard lockCfg={lockCfg} onChange={setLockCfg} />
        </>
      )}

      {activeTab === "protection" && (
        <>
      <p className="-mt-2 text-xs text-zinc-500">
        <span className="font-semibold text-zinc-300">Protection</span> What happens to your data at rest, when the screen locks, after wrong attempts, and while someone else is looking.
      </p>
      <AtRestCard lockCfg={lockCfg} onChange={setLockCfg} />

      <ContextLockCard lockCfg={lockCfg} />

      {/* Dedicated Self-Destroy Section */}
      <section className="space-y-4 rounded-2xl border border-zinc-800/80 bg-[#09090d] p-5 shadow-xl">
        <div className="flex items-center justify-between">
          <div className="flex items-center gap-3">
            <div className="flex h-10 w-10 items-center justify-center rounded-xl bg-rose-500/10 text-rose-400">
              <Flame className="h-5 w-5" />
            </div>
            <div>
              <h3 className="text-sm font-semibold text-white">
                Self-Destroy Protection
              </h3>
              <p className="text-xs text-zinc-400">
                Automatically shreds the local PQC Key Vault and Master Lock after consecutive failed unlock attempts.
              </p>
            </div>
          </div>
          <span
            className={`rounded-full px-3 py-1 text-xs font-semibold ${
              selfDestroyEnabled
                ? "bg-rose-500/15 text-rose-300"
                : "bg-zinc-900 text-zinc-400"
            }`}
          >
            {selfDestroyEnabled ? `Armed (${maxAttempts} attempts)` : "Disabled"}
          </span>
        </div>

        <div className="grid gap-4 sm:grid-cols-2">
          <label
            className={`flex cursor-pointer items-center justify-between rounded-xl border p-4 transition ${
              selfDestroyEnabled
                ? "border-rose-500/50 bg-rose-500/5"
                : "border-zinc-800/80 bg-black/60"
            }`}
          >
            <div>
              <p className="text-xs font-semibold text-white">
                Enable Self-Destroy
              </p>
              <p className="mt-0.5 text-[11px] text-zinc-400">
                3-pass wipe on threshold breach
              </p>
            </div>
            <input
              type="checkbox"
              checked={selfDestroyEnabled}
              onChange={(e) =>
                void handleUpdatePolicy(
                  timeoutMin,
                  e.target.checked,
                  maxAttempts
                )
              }
              className="h-4 w-4 accent-rose-500"
            />
          </label>

          <div className="rounded-xl border border-zinc-800/80 bg-black/60 p-4">
            <label className="mb-1.5 block text-xs font-medium text-zinc-400">
              Max Failed Attempts Before Wipe
            </label>
            <Select
              value={maxAttempts}
              onChange={(e) =>
                void handleUpdatePolicy(
                  timeoutMin,
                  selfDestroyEnabled,
                  Number(e.target.value)
                )
              }
              className="w-full rounded-xl border border-zinc-800/80 bg-black px-3 py-2 text-xs text-zinc-100 focus:border-rose-500 focus:outline-none"
            >
              <option value={3}>3 consecutive failures</option>
              <option value={5}>5 consecutive failures</option>
              <option value={10}>10 consecutive failures</option>
            </Select>
          </div>
        </div>

        <div className="flex flex-wrap items-center justify-between gap-2 rounded-xl border border-zinc-800/80 bg-black/70 px-4 py-3 text-xs text-zinc-400">
          <span>
            Current failed counter:{" "}
            <strong className="font-mono text-zinc-200">
              {lockCfg.failedAttempts} / {maxAttempts}
            </strong>
          </span>
          <span>
            Requires Master Lock to be enabled. Target: <code className="text-rose-300">vault_keys.json</code>
          </span>
        </div>
      </section>


      <GuestModeCard lockEnabled={lockCfg.enabled} />

          <ClipboardSettingsCard />
        </>
      )}

      {activeTab === "desktop" && (
        <>
          <NotificationsCard />
          {/* Windows Explorer Integration */}
      <section className="space-y-4 rounded-2xl border border-zinc-800/80 bg-[#09090d] p-5 shadow-xl">
        <div className="flex items-center gap-3">
          <div className="flex h-10 w-10 items-center justify-center rounded-xl bg-indigo-500/10 text-indigo-400">
            <Monitor className="h-5 w-5" />
          </div>
          <div>
            <h3 className="text-sm font-semibold text-white">
              Windows Explorer Integration
            </h3>
            <p className="text-xs text-zinc-400">
              Registers per-user (no admin required) `.yec` double-click association and &ldquo;Encrypt with YeCrypt&rdquo; right-click menu.
            </p>
          </div>
        </div>

        {winStatus && (
          <div className="grid gap-3 rounded-xl border border-zinc-800/80 bg-black/70 p-4 text-xs sm:grid-cols-2">
            <div>
              <p className="text-zinc-500">.yec File Association</p>
              <p
                className={`mt-1 font-semibold ${
                  winStatus.yecAssociated ? "text-emerald-400" : "text-zinc-400"
                }`}
              >
                {winStatus.yecAssociated ? "Installed (opens Decrypt)" : "Not installed"}
              </p>
            </div>
            <div>
              <p className="text-zinc-500">Explorer Context Menu</p>
              <p
                className={`mt-1 font-semibold ${
                  winStatus.contextMenuInstalled ? "text-emerald-400" : "text-zinc-400"
                }`}
              >
                {winStatus.contextMenuInstalled
                  ? "Installed (Files & Folders)"
                  : "Not installed"}
              </p>
            </div>
          </div>
        )}

        <div className="flex flex-wrap justify-end gap-2.5 border-t border-zinc-800/60 pt-3">
          <button
            type="button"
            disabled={busy || !winStatus?.supported}
            onClick={() => void handleWindowsIntegration(false)}
            className="rounded-xl border border-zinc-800 bg-zinc-900 px-4 py-2 text-xs font-medium text-zinc-300 hover:border-rose-500/40 hover:text-rose-300 disabled:opacity-40"
          >
            Remove Integration
          </button>
          <button
            type="button"
            disabled={busy || !winStatus?.supported}
            onClick={() => void handleWindowsIntegration(true)}
            className="rounded-xl bg-linear-to-r from-cyan-400 to-indigo-500 px-4 py-2 text-xs font-semibold text-black hover:brightness-110 disabled:opacity-40"
          >
            Install Windows Integration
          </button>
        </div>
      </section>

      {/* Portable Vault Mode (USB / Custom Folder) */}
      <section className="space-y-4 rounded-2xl border border-zinc-800/80 bg-[#09090d] p-5 shadow-xl">
        <div className="flex flex-wrap items-start justify-between gap-3">
          <div className="flex items-center gap-3">
            <div className="flex h-10 w-10 items-center justify-center rounded-xl bg-emerald-500/10 text-emerald-400">
              <HardDrive className="h-5 w-5" />
            </div>
            <div>
              <h3 className="text-sm font-semibold text-white">
                Portable Vault Mode (USB / Custom Folder)
              </h3>
              <p className="text-xs text-zinc-400">
                Store keys, Secure Notes, 2FA codes, and history on an external USB drive instead of AppData — or place a <code className="text-cyan-400">YeCrypt-Vault</code> folder next to <code className="text-cyan-400">yecrypt.exe</code> for zero-trace auto-boot.
              </p>
            </div>
          </div>

          {portable && (
            <span
              className={`rounded-full px-3 py-1 text-xs font-semibold ${
                portable.mode === "appdata"
                  ? "bg-zinc-900 text-zinc-300"
                  : "bg-emerald-500/15 text-emerald-300"
              }`}
            >
              {portable.mode === "exe-adjacent"
                ? "USB Auto-Portable"
                : portable.mode === "custom-folder"
                ? "Custom Folder"
                : "Default AppData"}
            </span>
          )}
        </div>

        {portable && (
          <div className="space-y-2 rounded-xl border border-zinc-800/80 bg-black/70 p-4 text-xs">
            <div className="flex items-center gap-2 text-zinc-400">
              <FolderSync className="h-3.5 w-3.5 text-cyan-400" />
              <span>Active Vault Directory:</span>
            </div>
            <p className="font-mono break-all text-zinc-200">{portable.activeDir}</p>
            {portable.customDir && portable.restartRequired && (
              <p className="text-amber-300">
                Pending switch to: <span className="font-mono">{portable.customDir}</span>
              </p>
            )}
          </div>
        )}

        <label className="flex cursor-pointer items-center gap-2.5 text-xs text-zinc-300">
          <input
            type="checkbox"
            checked={migrateVault}
            onChange={(e) => setMigrateVault(e.target.checked)}
            className="h-4 w-4 accent-cyan-400"
          />
          <span>Copy existing keys, Secure Notes, 2FA &amp; lock config to the new folder</span>
        </label>

        <div className="flex flex-wrap justify-end gap-2.5 border-t border-zinc-800/60 pt-3">
          {portable?.restartRequired && (
            <button
              type="button"
              onClick={() => void api.relaunchApp()}
              className="flex items-center gap-1.5 rounded-xl bg-emerald-500 px-4 py-2 text-xs font-semibold text-black hover:bg-emerald-400"
            >
              <RefreshCw className="h-3.5 w-3.5" />
              Restart YeCrypt Now
            </button>
          )}
          {portable?.mode !== "appdata" && (
            <button
              type="button"
              disabled={busy || portable?.mode === "exe-adjacent"}
              onClick={() => void handleResetPortableDir()}
              className="rounded-xl border border-zinc-800 bg-zinc-900 px-4 py-2 text-xs font-medium text-zinc-300 hover:border-rose-500/40 hover:text-rose-300 disabled:opacity-40"
            >
              Reset to AppData
            </button>
          )}
          <button
            type="button"
            disabled={busy || portable?.mode === "exe-adjacent"}
            onClick={() => void handleSelectPortableDir()}
            className="rounded-xl bg-linear-to-r from-cyan-400 to-indigo-500 px-4 py-2 text-xs font-semibold text-black hover:brightness-110 disabled:opacity-40"
          >
            Select USB / Custom Folder
          </button>
        </div>
      </section>
        </>
      )}

      {activeTab === "vault" && (
        <>
          <BackupScheduleCard />
          {/* Full Vault Backup (.yec-backup) */}
      <section className="space-y-4 rounded-2xl border border-zinc-800/80 bg-[#09090d] p-5 shadow-xl">
        <div className="flex items-center gap-3">
          <div className="flex h-10 w-10 items-center justify-center rounded-xl bg-cyan-500/10 text-cyan-400">
            <Archive className="h-5 w-5" />
          </div>
          <div>
            <h3 className="text-sm font-semibold text-white">
              Full Vault Backup (.yec-backup)
            </h3>
            <p className="text-xs text-zinc-400">
              Export or restore all ML-KEM-1024 keys, ML-DSA-87 signing keys, and Encrypted Secure Notes in one Argon2id + XChaCha20-Poly1305 archive.
            </p>
          </div>
        </div>

        <div className="grid gap-4 sm:grid-cols-2">
          <div>
            <div className="mb-1.5 flex items-center justify-between">
              <label className="text-xs font-medium text-zinc-400">
                Backup Passphrase (min. 8 chars)
              </label>
              <button
                type="button"
                onClick={() => setShowGenModal(true)}
                className="flex items-center gap-1 text-[11px] font-medium text-cyan-400 hover:text-cyan-300"
              >
                <Sparkles className="h-3 w-3" />
                Generate
              </button>
            </div>
            <input
              type="password"
              value={backupPass}
              onChange={(e) => setBackupPass(e.target.value)}
              placeholder="Strong passphrase to encrypt/decrypt backup..."
              className="w-full rounded-xl border border-zinc-800/80 bg-black px-3.5 py-2.5 text-sm text-zinc-100 placeholder:text-zinc-600 focus:border-cyan-400 focus:outline-none"
            />
          </div>

          <div>
            <label className="mb-1.5 block text-xs font-medium text-zinc-400">
              Restore Mode
            </label>
            <Select
              value={backupMerge ? "merge" : "replace"}
              onChange={(e) => setBackupMerge(e.target.value === "merge")}
              className="w-full rounded-xl border border-zinc-800/80 bg-black px-3.5 py-2.5 text-sm text-zinc-100 focus:border-cyan-400 focus:outline-none"
            >
              <option value="merge">Merge with existing vault (keep current items)</option>
              <option value="replace">Replace existing vault (overwrite with backup)</option>
            </Select>
          </div>
        </div>

        <div className="flex flex-wrap justify-end gap-2.5 border-t border-zinc-800/60 pt-3">
          <button
            type="button"
            disabled={busy || !backupPass}
            onClick={() => void handleImportBackup()}
            className="flex items-center gap-2 rounded-xl border border-zinc-800 bg-zinc-900 px-4 py-2 text-xs font-medium text-zinc-200 hover:border-cyan-400/50 hover:text-cyan-300 disabled:opacity-40"
          >
            <Upload className="h-3.5 w-3.5" />
            Restore .yec-backup
          </button>
          <button
            type="button"
            disabled={busy || backupPass.length < 8}
            onClick={() => void handleExportBackup()}
            className="flex items-center gap-2 rounded-xl bg-linear-to-r from-cyan-400 to-indigo-500 px-4 py-2 text-xs font-semibold text-black hover:brightness-110 disabled:opacity-40"
          >
            <Download className="h-3.5 w-3.5" />
            Export .yec-backup
          </button>
        </div>
      </section>

      {/* Clear Vault Records */}
      <section className="space-y-4 rounded-2xl border border-rose-500/25 bg-[#09090d] p-5 shadow-xl">
        <div className="flex items-center gap-3">
          <div className="flex h-10 w-10 items-center justify-center rounded-xl bg-rose-500/10 text-rose-400">
            <Trash2 className="h-5 w-5" />
          </div>
          <div>
            <h3 className="text-sm font-semibold text-white">
              Clear Vault Records
            </h3>
            <p className="text-xs text-zinc-400">
              Permanently remove all stored entries from an individual vault on the active profile.
            </p>
          </div>
        </div>

        <div className="grid gap-3 sm:grid-cols-2">
          {(
            [
              {
                kind: "keys",
                label: "PQC Key Vault",
                count: vaultCounts.keys,
                unit: "keypair(s)",
              },
              {
                kind: "passwords",
                label: "Password Vault",
                count: vaultCounts.passwords,
                unit: "login(s)",
              },
              {
                kind: "envs",
                label: "Env Variables Vault",
                count: vaultCounts.envs,
                unit: "project(s)",
              },
              {
                kind: "totp",
                label: "Authenticator (2FA)",
                count: vaultCounts.totp,
                unit: "token(s)",
              },
              {
                kind: "notes",
                label: "Secure Notes",
                count: vaultCounts.notes,
                unit: "note(s)",
              },
            ] as const
          ).map((item) => {
            return (
              <div
                key={item.kind}
                className="flex items-center justify-between gap-3 rounded-xl border border-zinc-800/80 bg-black/60 px-3.5 py-2.5"
              >
                <div>
                  <p className="text-xs font-semibold text-zinc-200">
                    {item.label}
                  </p>
                  <p className="text-[11px] text-zinc-500">
                    {item.count} {item.unit} stored
                  </p>
                </div>
                <button
                  type="button"
                  disabled={busy || item.count === 0}
                  onClick={() => setConfirmClearKind(item.kind)}
                  className="inline-flex shrink-0 items-center gap-1.5 rounded-lg border border-rose-500/30 bg-rose-500/10 px-3 py-1.5 text-[11px] font-semibold text-rose-300 transition hover:bg-rose-500/20 disabled:opacity-40"
                >
                  <Trash2 className="h-3 w-3" />
                  Clear
                </button>
              </div>
            );
          })}
        </div>
      </section>

      {/* Multi-Vault Profiles */}
      <section className="space-y-4 rounded-2xl border border-zinc-800/80 bg-[#09090d] p-5 shadow-xl">
        <div className="flex items-center gap-3">
          <div className="flex h-10 w-10 items-center justify-center rounded-xl bg-indigo-500/10 text-indigo-400">
            <Layers className="h-5 w-5" />
          </div>
          <div>
            <h3 className="text-sm font-semibold text-white">
              Multi-Vault Profiles
            </h3>
            <p className="text-xs text-zinc-400">
              Maintain isolated vaults (e.g., Personal, Work, Decoy) with separate keys, 2FA accounts, and Secure Notes.
            </p>
          </div>
        </div>

        <div className="grid gap-2.5 sm:grid-cols-2">
          {profiles.map((prof) => (
            <div
              key={prof.id}
              className={`flex items-center justify-between gap-3 rounded-xl border p-3.5 text-xs ${
                prof.isActive
                  ? "border-cyan-500/40 bg-cyan-500/5"
                  : "border-zinc-800/80 bg-black/60"
              }`}
            >
              <div className="min-w-0">
                <p className="truncate font-semibold text-white">{prof.name}</p>
                <p className="truncate font-mono text-[10px] text-zinc-500">
                  {prof.path}
                </p>
              </div>
              {prof.isActive ? (
                <span className="rounded-lg bg-cyan-500/15 px-2.5 py-1 text-[11px] font-semibold text-cyan-300">
                  Active
                </span>
              ) : (
                <button
                  type="button"
                  disabled={busy}
                  onClick={() => void handleSwitchProfile(prof.id)}
                  className="rounded-lg border border-zinc-800 bg-zinc-900 px-3 py-1 text-[11px] font-medium text-zinc-200 hover:border-cyan-400/50"
                >
                  Switch
                </button>
              )}
            </div>
          ))}
        </div>

        <div className="flex flex-wrap justify-end gap-2.5 border-t border-zinc-800/60 pt-3">
          <input
            type="text"
            value={newProfileName}
            onChange={(e) => setNewProfileName(e.target.value)}
            placeholder="New profile name (e.g. work, cold-storage)..."
            className="min-w-60 flex-1 rounded-xl border border-zinc-800 bg-black px-3.5 py-2 text-xs text-zinc-100 focus:border-cyan-400 focus:outline-none"
          />
          <button
            type="button"
            disabled={busy || !newProfileName.trim()}
            onClick={() => void handleSwitchProfile(newProfileName)}
            className="flex items-center gap-1.5 rounded-xl bg-linear-to-r from-cyan-400 to-indigo-500 px-4 py-2 text-xs font-semibold text-black hover:brightness-110 disabled:opacity-40"
          >
            <Plus className="h-3.5 w-3.5" />
            Create &amp; Switch
          </button>
        </div>
      </section>
        </>
      )}

      {activeTab === "audit" && (
        <>
          {/* Offline Weak / Breach Password Checker */}
      <section className="space-y-4 rounded-2xl border border-zinc-800/80 bg-[#09090d] p-5 shadow-xl">
        <div className="flex items-center gap-3">
          <div className="flex h-10 w-10 items-center justify-center rounded-xl bg-cyan-500/10 text-cyan-400">
            <KeyRound className="h-5 w-5" />
          </div>
          <div>
            <h3 className="text-sm font-semibold text-white">
              Offline Weak &amp; Breached Password Checker
            </h3>
            <p className="text-xs text-zinc-400">
              Test any passphrase locally against common leaked passwords, leetspeak substitutions, and keyboard walks (zero network calls).
            </p>
          </div>
        </div>

        <input
          type="password"
          value={checkPwInput}
          onChange={(e) => setCheckPwInput(e.target.value)}
          placeholder="Type a passphrase to inspect locally..."
          className="w-full rounded-xl border border-zinc-800/80 bg-black px-3.5 py-2.5 text-sm text-zinc-100 focus:border-cyan-400 focus:outline-none"
        />

        {checkPwReport && (
          <div className="space-y-2 rounded-xl border border-zinc-800/80 bg-black/70 p-4 text-xs">
            <div className="flex items-center justify-between">
              <span className="text-zinc-400">
                Verdict:{" "}
                <strong
                  className={
                    checkPwReport.score >= 65
                      ? "text-emerald-400"
                      : checkPwReport.score >= 35
                      ? "text-amber-300"
                      : "text-rose-400"
                  }
                >
                  {checkPwReport.verdict} ({checkPwReport.score}/100)
                </strong>
              </span>
              {checkPwReport.isCommonBreach && (
                <span className="rounded-md bg-rose-500/15 px-2 py-0.5 font-semibold text-rose-300">
                  Common Leaked Pattern!
                </span>
              )}
            </div>
            {checkPwReport.warnings.length > 0 && (
              <ul className="list-disc space-y-1 pl-4 text-zinc-400">
                {checkPwReport.warnings.map((w) => (
                  <li key={w}>{w}</li>
                ))}
              </ul>
            )}
          </div>
        )}
      </section>
        </>
      )}

      {activeTab === "license" && (
        <>
          {/* YeDawa Offline License */}
      <section className="space-y-4 rounded-2xl border border-zinc-800/80 bg-[#09090d] p-5 shadow-xl">
        <div className="flex flex-wrap items-center justify-between gap-3">
          <div className="flex items-center gap-3">
            <div className="flex h-10 w-10 items-center justify-center rounded-xl bg-indigo-500/10 text-indigo-400">
              <ShieldCheck className="h-5 w-5" />
            </div>
            <div>
              <h3 className="text-sm font-semibold text-white">
                YeDawa Offline License
              </h3>
              <p className="text-xs text-zinc-400">
                Activate a cryptographically signed Ed25519 license key (YEDW1...) 100% offline.
              </p>
            </div>
          </div>
          {licenseStatus?.valid ? (
            <span className="rounded-full border border-emerald-500/40 bg-emerald-500/10 px-3 py-1 text-xs font-semibold text-emerald-300">
              {licenseStatus.tier} &bull; Verified
            </span>
          ) : (
            <span className="rounded-full border border-zinc-800 bg-zinc-900 px-3 py-1 text-xs font-medium text-zinc-400">
              Community / Unactivated
            </span>
          )}
        </div>

        {licenseStatus?.valid && (
          <div className="grid gap-3 rounded-xl border border-emerald-500/30 bg-emerald-500/5 p-4 text-xs sm:grid-cols-3">
            <div>
              <span className="text-zinc-500">Holder</span>
              <p className="font-semibold text-white">
                {licenseStatus.holderName}
                {licenseStatus.holderEmail ? ` (${licenseStatus.holderEmail})` : ""}
              </p>
            </div>
            <div>
              <span className="text-zinc-500">License ID &amp; Seats</span>
              <p className="font-mono text-cyan-300">
                {licenseStatus.licenseId} &bull; {licenseStatus.seats} seat(s)
              </p>
            </div>
            <div className="flex items-center justify-between gap-2">
              <div>
                <span className="text-zinc-500">Validity</span>
                <p className="text-zinc-200">
                  {licenseStatus.expiresAtUnix === 0
                    ? "Perpetual / Lifetime"
                    : new Date(licenseStatus.expiresAtUnix * 1000).toLocaleDateString()}
                </p>
              </div>
              <button
                type="button"
                onClick={async () => {
                  if (!(await confirmMaster({ title: "Remove license?", description: "The YeDawa license will be removed from this device.", confirmLabel: "Remove" }))) return;
                  await api.clearLicense();
                  setLicenseStatus(await api.getLicenseStatus());
                  setMessage("License removed.");
                }}
                className="rounded-lg border border-zinc-800 bg-zinc-900 px-2.5 py-1 text-[11px] text-zinc-400 hover:border-rose-500/40 hover:text-rose-300"
              >
                Deactivate
              </button>
            </div>
          </div>
        )}

        <div className="flex flex-wrap gap-2">
          <input
            type="text"
            value={licenseInput}
            onChange={(e) => setLicenseInput(e.target.value)}
            placeholder="Paste YeDawa license key (YEDW1....)..."
            className="min-w-60 flex-1 rounded-xl border border-zinc-800/80 bg-black px-3.5 py-2 font-mono text-xs text-white focus:border-cyan-500 focus:outline-none"
          />
          <button
            type="button"
            disabled={busy || !licenseInput.trim()}
            onClick={async () => {
              setError(null);
              setBusy(true);
              try {
                const st = await api.activateLicense(licenseInput.trim());
                setLicenseStatus(st);
                setLicenseInput("");
                setMessage(`Activated YeDawa ${st.tier} license for ${st.holderName}!`);
              } catch (err) {
                setError(String(err));
              } finally {
                setBusy(false);
              }
            }}
            className="inline-flex items-center gap-2 rounded-xl bg-linear-to-r from-cyan-400 to-indigo-500 px-4 py-2 text-xs font-semibold text-black hover:brightness-110 disabled:opacity-40"
          >
            <CheckCircle2 className="h-3.5 w-3.5" />
            Activate License
          </button>
        </div>
      </section>
        </>
      )}

      <PasswordGeneratorModal
        open={showGenModal}
        onClose={() => setShowGenModal(false)}
        onUseSecret={(secret) => {
          setBackupPass(secret);
          setShowGenModal(false);
        }}
      />

      <ConfirmClearModal
        open={confirmClearKind !== null}
        title={
          confirmClearKind === "keys"
            ? "Clear PQC Key Vault"
            : confirmClearKind === "passwords"
            ? "Clear Password Vault"
            : confirmClearKind === "envs"
            ? "Clear Env Variables Vault"
            : confirmClearKind === "totp"
            ? "Clear Authenticator (2FA)"
            : "Clear Encrypted Secure Notes"
        }
        description={
          confirmClearKind === "keys"
            ? "This will permanently delete all ML-KEM-1024 + X25519 keypairs from the active profile. Encrypted files and vaults locked with these keys cannot be recovered without a .yec-backup."
            : "This will permanently delete all stored entries from this vault on the active profile. This action cannot be undone."
        }
        itemCount={
          confirmClearKind === "keys"
            ? vaultCounts.keys
            : confirmClearKind === "passwords"
            ? vaultCounts.passwords
            : confirmClearKind === "envs"
            ? vaultCounts.envs
            : confirmClearKind === "totp"
            ? vaultCounts.totp
            : vaultCounts.notes
        }
        busy={busy}
        onCancel={() => setConfirmClearKind(null)}
        onConfirm={() => {
          if (confirmClearKind) {
            void handleClearVaultRecords(confirmClearKind);
          }
        }}
      />
    </div>
  );
}
