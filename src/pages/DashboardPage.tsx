import { useEffect, useState } from "react";
import { Link } from "react-router";
import {
  Activity,
  ArrowLeftRight,
  BadgeCheck,
  Binary,
  Network,
  CalendarClock,
  BrushCleaning,
  Cloud,
  Container,
  CopyCheck,
  CreditCard,
  Archive,
  Eraser,
  FileSearch,
  HardDriveDownload,
  ScanEye,
  EyeOff,
  FileCode2,
  FileCheck2,
  FileSignature,
  Flame,
  FolderCheck,
  FolderCog,
  Gauge,
  Globe,
  HardDrive,
  Hash,
  HeartPulse,
  History,
  Info,
  Key,
  KeyRound,
  Lock,
  LockKeyhole,
  MessageSquareLock,
  MonitorCheck,
  Scissors,
  Settings,
  ShieldAlert,
  ShieldCheck,
  Split,
  Users,
  Wifi,
  StickyNote,
  Trash2,
  ShieldQuestion,
  Unlock,
  FileKey,
  Terminal,
  Code2,
  PackageSearch,
} from "lucide-react";
import { api } from "../lib/tauri";
import type {
  AccessReport,
  ExpiringFile,
  AtRestStatus,
  BackupScheduleStatus,
  LockConfigPublic,
  RotationStatus,
  WindowsIntegrationStatus,
} from "../types/crypto";

const quickActionGroups = [
  {
    title: "System",
    items: [
      {
        to: "/settings",
        title: "Settings",
        desc: "Hotkeys, Guard & Switch",
        icon: Settings,
        accent: "text-indigo-400 bg-indigo-500/10",
      },
      {
        to: "/trash",
        title: "Trash",
        desc: "Restore for 30 days",
        icon: Trash2,
        accent: "text-rose-400 bg-rose-500/10",
      },
      {
        to: "/about",
        title: "About",
        desc: "Version & crypto",
        icon: Info,
        accent: "text-cyan-400 bg-cyan-500/10",
      },
    ],
  },
  {
    title: "Core Crypto",
    items: [
      {
        to: "/encrypt",
        title: "Encrypt Files & Folders",
        desc: "PQC encrypt, queued",
        icon: Lock,
        accent: "text-cyan-400 bg-cyan-500/10",
      },
      {
        to: "/decrypt",
        title: "Decrypt Binaries",
        desc: "Batch .yec & merge",
        icon: Unlock,
        accent: "text-indigo-400 bg-indigo-500/10",
      },
      {
        to: "/text",
        title: "Text Messages",
        desc: "PQC text armor",
        icon: MessageSquareLock,
        accent: "text-cyan-400 bg-cyan-500/10",
      },
      {
        to: "/watch",
        title: "Watch Folder",
        desc: "Multi-folder & contact rules",
        icon: FolderCog,
        accent: "text-emerald-400 bg-emerald-500/10",
      },
      {
        to: "/signatures",
        title: "Digital Signatures",
        desc: "ML-DSA-87 + Ed25519",
        icon: FileSignature,
        accent: "text-cyan-400 bg-cyan-500/10",
      },
      {
        to: "/manifest",
        title: "Folder Snapshots",
        desc: "Signed folder diff",
        icon: FolderCheck,
        accent: "text-emerald-400 bg-emerald-500/10",
      },
    ],
  },
  {
    title: "Vault & Secrets",
    items: [
      {
        to: "/keys",
        title: "PQC Key Vault",
        desc: "ML-KEM + X25519 keys",
        icon: KeyRound,
        accent: "text-cyan-400 bg-cyan-500/10",
      },
      {
        to: "/passwords",
        title: "Password Vault",
        desc: "Logins & generator",
        icon: LockKeyhole,
        accent: "text-cyan-400 bg-cyan-500/10",
      },
      {
        to: "/vault-items",
        title: "Cards & IDs",
        desc: "Cards, IDs, identities & crypto",
        icon: CreditCard,
        accent: "text-emerald-400 bg-emerald-500/10",
      },
      {
        to: "/authenticator",
        title: "Authenticator (2FA)",
        desc: "TOTP, HOTP & QR",
        icon: ShieldCheck,
        accent: "text-emerald-400 bg-emerald-500/10",
      },
      {
        to: "/notes",
        title: "Secure Notes",
        desc: "Seeds & secrets",
        icon: StickyNote,
        accent: "text-indigo-400 bg-indigo-500/10",
      },
      {
        to: "/files",
        title: "Encrypted Files",
        desc: "Documents with expiry",
        icon: FileKey,
        accent: "text-sky-400 bg-sky-500/10",
      },
      {
        to: "/transfer",
        title: "Import & Export",
        desc: "Bitwarden, KeePass & more",
        icon: ArrowLeftRight,
        accent: "text-indigo-400 bg-indigo-500/10",
      },
    ],
  },
  {
    title: "Sync & Sharing",
    items: [
      {
        to: "/shamir",
        title: "Secret Sharing",
        desc: "K-of-N & Paper QR Kit",
        icon: Split,
        accent: "text-indigo-400 bg-indigo-500/10",
      },
      {
        to: "/contacts",
        title: "Contacts & Sharing",
        desc: "Share items securely",
        icon: Users,
        accent: "text-sky-400 bg-sky-500/10",
      },
      {
        to: "/cloud",
        title: "Cloud Sync",
        desc: "Drive, S3, R2, SFTP & more",
        icon: Cloud,
        accent: "text-cyan-400 bg-cyan-500/10",
      },
      {
        to: "/lan-sync",
        title: "Direct Sync",
        desc: "PC to PC, no cloud",
        icon: Wifi,
        accent: "text-emerald-400 bg-emerald-500/10",
      },
    ],
  },
  {
    title: "Developer Tools",
    items: [
      {
        to: "/env",
        title: "Env Variables",
        desc: ".env, yec shell & pipes",
        icon: FileCode2,
        accent: "text-cyan-400 bg-cyan-500/10",
      },
      {
        to: "/api-keys",
        title: "API Keys",
        desc: "Tokens, secrets & licenses",
        icon: Key,
        accent: "text-purple-400 bg-purple-500/10",
      },
      {
        to: "/kube",
        title: "Kube & Docker",
        desc: "kubeconfig & registries",
        icon: Container,
        accent: "text-cyan-400 bg-cyan-500/10",
      },
      {
        to: "/code-scan",
        title: "Code Scanner",
        desc: "Hardcoded secrets",
        icon: Code2,
        accent: "text-amber-400 bg-amber-500/10",
      },
      {
        to: "/vuln-scan",
        title: "Dependency Scanner",
        desc: "CVEs in your lockfiles",
        icon: PackageSearch,
        accent: "text-rose-400 bg-rose-500/10",
      },
      {
        to: "/ssh",
        title: "SSH Keys",
        desc: "Built-in agent & Git signing",
        icon: Terminal,
        accent: "text-emerald-400 bg-emerald-500/10",
      },
      {
        to: "/jwt",
        title: "JWT Studio",
        desc: "Offline HS256 / EdDSA / ES256",
        icon: BadgeCheck,
        accent: "text-cyan-400 bg-cyan-500/10",
      },
    ],
  },
  {
    title: "Privacy & Stealth",
    items: [
      {
        to: "/stego",
        title: "Steganography",
        desc: "Hide .yec in PNG / WAV",
        icon: EyeOff,
        accent: "text-cyan-400 bg-cyan-500/10",
      },
      {
        to: "/disks",
        title: "Hidden Disks",
        desc: "Outer + hidden volumes",
        icon: HardDrive,
        accent: "text-indigo-400 bg-indigo-500/10",
      },
      {
        to: "/metadata",
        title: "Metadata Stripper",
        desc: "Batch diff & .yec export",
        icon: Eraser,
        accent: "text-indigo-400 bg-indigo-500/10",
      },
      {
        to: "/traces",
        title: "OS Trace Cleaner",
        desc: "Wipe recent files & clip",
        icon: BrushCleaning,
        accent: "text-cyan-400 bg-cyan-500/10",
      },
      {
        to: "/shredder",
        title: "Secure Shredder",
        desc: "1, 3 or 7-pass wipe",
        icon: Flame,
        accent: "text-rose-400 bg-rose-500/10",
      },
    ],
  },
  {
    title: "Utilities",
    items: [
      {
        to: "/hashes",
        title: "File Hashes",
        desc: "20 algos & verify",
        icon: Hash,
        accent: "text-indigo-400 bg-indigo-500/10",
      },
      {
        to: "/split",
        title: "Split / Merge .yec",
        desc: "Split & merge .yec",
        icon: Scissors,
        accent: "text-cyan-400 bg-cyan-500/10",
      },
      {
        to: "/inspect",
        title: "File Inspector",
        desc: "Header & hex dump",
        icon: Binary,
        accent: "text-cyan-400 bg-cyan-500/10",
      },
      {
        to: "/ports",
        title: "Port Monitor",
        desc: "Firewall & live alerts",
        icon: Network,
        accent: "text-cyan-400 bg-cyan-500/10",
      },
      {
        to: "/benchmark",
        title: "Crypto Benchmark",
        desc: "Speed & profile advisor",
        icon: Gauge,
        accent: "text-cyan-400 bg-cyan-500/10",
      },
      {
        to: "/duplicates",
        title: "Duplicate Shredder",
        desc: "BLAKE3 scan & wipe",
        icon: CopyCheck,
        accent: "text-rose-400 bg-rose-500/10",
      },
    ],
  },
  {
    title: "Audit",
    items: [
      {
        to: "/audit",
        title: "Security Audit",
        desc: "Posture score 0–100%",
        icon: Activity,
        accent: "text-cyan-400 bg-cyan-500/10",
      },
      {
        to: "/browser-scan",
        title: "Browser Threat Scan",
        desc: "Phishing & risky URL audit",
        icon: Globe,
        accent: "text-rose-400 bg-rose-500/10",
      },
      {
        to: "/network-audit",
        title: "Wi-Fi & Network Audit",
        desc: "WPA2/3, DoH DNS & ARP guard",
        icon: Wifi,
        accent: "text-cyan-400 bg-cyan-500/10",
      },
      {
        to: "/fim",
        title: "File Integrity Monitor",
        desc: "BLAKE3 watchdog (.ssh, .kube)",
        icon: FileCheck2,
        accent: "text-amber-400 bg-amber-500/10",
      },
      {
        to: "/startup-audit",
        title: "Startup & Persistence",
        desc: "Run keys, tasks & Authenticode",
        icon: MonitorCheck,
        accent: "text-rose-400 bg-rose-500/10",
      },
      {
        to: "/process-guard",
        title: "Process & Socket Guard",
        desc: "Authenticode, BLAKE3 & threat IPs",
        icon: ShieldAlert,
        accent: "text-amber-400 bg-amber-500/10",
      },
      {
        to: "/health",
        title: "Password Health",
        desc: "Weak, reused & stale logins",
        icon: HeartPulse,
        accent: "text-rose-400 bg-rose-500/10",
      },
      {
        to: "/rotation",
        title: "Rotation Reminders",
        desc: "Old passwords & keys",
        icon: CalendarClock,
        accent: "text-amber-400 bg-amber-500/10",
      },
      {
        to: "/checker",
        title: "Password Checker",
        desc: "Offline passphrase test",
        icon: ShieldQuestion,
        accent: "text-cyan-400 bg-cyan-500/10",
      },
      {
        to: "/access",
        title: "Access Report",
        desc: "Reveals & failed unlocks",
        icon: ScanEye,
        accent: "text-amber-400 bg-amber-500/10",
      },
      {
        to: "/integrity",
        title: "Vault Integrity",
        desc: "Tamper check & repair",
        icon: FileSearch,
        accent: "text-emerald-400 bg-emerald-500/10",
      },
      {
        to: "/history",
        title: "Audit History",
        desc: "Log & SHA3-256 verify",
        icon: History,
        accent: "text-indigo-400 bg-indigo-500/10",
      },
    ],
  },
];

export function DashboardPage() {
  const [pqcCount, setPqcCount] = useState(0);
  const [protectedPqcCount, setProtectedPqcCount] = useState(0);
  const [sigCount, setSigCount] = useState(0);
  const [otpCount, setOtpCount] = useState(0);
  const [noteCount, setNoteCount] = useState(0);
  const [lockCfg, setLockCfg] = useState<LockConfigPublic | null>(null);
  const [winStatus, setWinStatus] = useState<WindowsIntegrationStatus | null>(null);
  const [rotation, setRotation] = useState<RotationStatus | null>(null);
  const [atRest, setAtRest] = useState<AtRestStatus | null>(null);
  const [schedule, setSchedule] = useState<BackupScheduleStatus | null>(null);
  const [access, setAccess] = useState<AccessReport | null>(null);
  const [expiring, setExpiring] = useState<ExpiringFile[]>([]);

  useEffect(() => {
    Promise.all([
      api.listKeys().catch(() => []),
      api.listSigningKeys().catch(() => []),
      api.listOtpCodes().catch(() => []),
      api.listNotesMetadata().catch(() => []),
      api.getLockStatus().catch(() => null),
      api.getWindowsIntegrationStatus().catch(() => null),
      api.getRotationStatus().catch(() => null),
      api.getAtRestStatus().catch(() => null),
      api.getBackupSchedule().catch(() => null),
      api.getAccessReport(7).catch(() => null),
      api.listExpiringFiles(30).catch(() => []),
    ]).then(([keys, sigs, otps, notes, lock, win, rot, rest, sched, acc, exp]) => {
      setExpiring(exp);
      setRotation(rot);
      setAtRest(rest);
      setSchedule(sched);
      setAccess(acc);
      setPqcCount(keys.length);
      setProtectedPqcCount(keys.filter((k) => k.hasPassphrase).length);
      setSigCount(sigs.length);
      setOtpCount(otps.length);
      setNoteCount(notes.length);
      setLockCfg(lock);
      setWinStatus(win);
    });
  }, []);

  const winReady =
    Boolean(winStatus?.yecAssociated) && Boolean(winStatus?.contextMenuInstalled);

  return (
    <div className="space-y-6">
      <header>
        <h2 className="flex items-center gap-2.5 text-2xl font-bold tracking-tight text-white">
          <span>YeCrypt Dashboard</span>
        </h2>
        <p className="mt-1 text-sm text-zinc-400">
          Live post-quantum vault status and quick access to security tools. Press{" "}
          <kbd className="rounded-md border border-zinc-800 bg-zinc-900 px-1.5 py-0.5 font-mono text-[10px] text-zinc-400">
            Ctrl K
          </kbd>{" "}
          to search every tool.
        </p>
      </header>

      {rotation && rotation.attention > 0 && (
        <Link
          to="/rotation"
          className={`flex items-center gap-3 rounded-2xl border px-4 py-3 text-sm transition ${
            rotation.overdue > 0
              ? "border-rose-500/30 bg-rose-500/10 text-rose-200 hover:border-rose-500/50"
              : "border-amber-500/30 bg-amber-500/10 text-amber-200 hover:border-amber-500/50"
          }`}
        >
          <CalendarClock className="h-4 w-4 shrink-0" />
          <span className="flex-1">
            {rotation.overdue > 0
              ? `${rotation.overdue} item(s) are overdue for rotation`
              : `${rotation.attention} item(s) are due for rotation soon`}
            {" — passwords and keys that have aged past your policy."}
          </span>
          <span className="text-xs font-semibold underline underline-offset-2">Review</span>
        </Link>
      )}

      {schedule?.config.enabled && schedule.config.lastOk === false && (
        <Link
          to="/settings?tab=vault"
          className="flex items-center gap-3 rounded-2xl border border-rose-500/30 bg-rose-500/10 px-4 py-3 text-sm text-rose-200 transition hover:border-rose-500/50"
        >
          <Archive className="h-4 w-4 shrink-0" />
          <span className="flex-1">
            The last scheduled backup failed
            {schedule.config.lastMessage ? `: ${schedule.config.lastMessage}` : "."}
          </span>
          <span className="text-xs font-semibold underline underline-offset-2">Review</span>
        </Link>
      )}

      {expiring.length > 0 && (
        <Link
          to={expiring.every((e) => e.kind === "ssh") ? "/ssh" : "/files"}
          className={`flex items-center gap-3 rounded-2xl border px-4 py-3 text-sm transition ${
            expiring.some((e) => e.daysLeft < 0)
              ? "border-rose-500/30 bg-rose-500/10 text-rose-200 hover:border-rose-500/50"
              : "border-amber-500/30 bg-amber-500/10 text-amber-200 hover:border-amber-500/50"
          }`}
        >
          <FileKey className="h-4 w-4 shrink-0" />
          <span className="flex-1">
            {expiring.some((e) => e.daysLeft < 0)
              ? `${expiring.filter((e) => e.daysLeft < 0).length} stored document(s) or key(s) have expired`
              : `${expiring.length} stored document(s) or key(s) expire within 30 days`}
            {`: ${expiring.slice(0, 3).map((e) => e.label).join(", ")}${expiring.length > 3 ? "…" : ""}`}
          </span>
          <span className="text-xs font-semibold underline underline-offset-2">Review</span>
        </Link>
      )}

      {schedule?.config.restoreTestOk === false && (
        <Link
          to="/settings?tab=vault"
          className="flex items-center gap-3 rounded-2xl border border-rose-500/30 bg-rose-500/10 px-4 py-3 text-sm text-rose-200 transition hover:border-rose-500/50"
        >
          <Archive className="h-4 w-4 shrink-0" />
          <span className="flex-1">
            The last restore test failed, so the newest backup may not be recoverable
            {schedule.config.restoreTestMessage ? `: ${schedule.config.restoreTestMessage}` : "."}
          </span>
          <span className="text-xs font-semibold underline underline-offset-2">Review</span>
        </Link>
      )}

      {access && access.alerts.some((a) => a.severity === "warn") && (
        <Link
          to="/access"
          className="flex items-center gap-3 rounded-2xl border border-amber-500/30 bg-amber-500/10 px-4 py-3 text-sm text-amber-200 transition hover:border-amber-500/50"
        >
          <ScanEye className="h-4 w-4 shrink-0" />
          <span className="flex-1">
            Unusual secret access in the last 7 days: {access.alerts.find((a) => a.severity === "warn")?.title}
          </span>
          <span className="text-xs font-semibold underline underline-offset-2">Review</span>
        </Link>
      )}

      {/* Compact Vault Status Strip */}
      <section className="grid gap-3 sm:grid-cols-2 lg:grid-cols-3">
        <Link
          to="/keys"
          className="rounded-2xl border border-zinc-800/80 bg-[#09090d] px-4 py-3.5 transition hover:border-cyan-500/40"
        >
          <div className="flex items-center justify-between text-[11px] font-medium text-zinc-400">
            <span>Active Keys</span>
            <KeyRound className="h-3.5 w-3.5 text-cyan-400" />
          </div>
          <p className="mt-1 font-mono text-lg font-bold text-white">
            {pqcCount} PQC · {sigCount} Sig
          </p>
          <p className="mt-0.5 text-[11px] text-zinc-500">
            {protectedPqcCount} passphrase-locked
          </p>
        </Link>

        <Link
          to="/authenticator"
          className="rounded-2xl border border-zinc-800/80 bg-[#09090d] px-4 py-3.5 transition hover:border-emerald-500/40"
        >
          <div className="flex items-center justify-between text-[11px] font-medium text-zinc-400">
            <span>2FA &amp; Notes</span>
            <ShieldCheck className="h-3.5 w-3.5 text-emerald-400" />
          </div>
          <p className="mt-1 font-mono text-lg font-bold text-white">
            {otpCount} OTP · {noteCount} Notes
          </p>
          <p className="mt-0.5 text-[11px] text-zinc-500">
            XChaCha20-Poly1305 sealed
          </p>
        </Link>

        <Link
          to="/settings"
          className="rounded-2xl border border-zinc-800/80 bg-[#09090d] px-4 py-3.5 transition hover:border-cyan-500/40"
        >
          <div className="flex items-center justify-between text-[11px] font-medium text-zinc-400">
            <span>Master Lock</span>
            {lockCfg?.enabled ? (
              <Lock className="h-3.5 w-3.5 text-cyan-400" />
            ) : (
              <ShieldAlert className="h-3.5 w-3.5 text-amber-400" />
            )}
          </div>
          <p
            className={`mt-1 font-mono text-lg font-bold ${
              lockCfg?.enabled ? "text-emerald-400" : "text-amber-300"
            }`}
          >
            {lockCfg?.enabled ? `Armed (${lockCfg.timeoutMinutes}m)` : "Disabled"}
          </p>
          <p className="mt-0.5 text-[11px] text-zinc-500">
            {lockCfg?.selfDestroyEnabled
              ? `Self-Destroy: ${lockCfg.maxAttempts} fails`
              : "Self-Destroy: Off"}
          </p>
        </Link>

        <Link
          to="/settings"
          className="rounded-2xl border border-zinc-800/80 bg-[#09090d] px-4 py-3.5 transition hover:border-indigo-500/40"
        >
          <div className="flex items-center justify-between text-[11px] font-medium text-zinc-400">
            <span>Desktop Shell</span>
            <MonitorCheck className="h-3.5 w-3.5 text-indigo-400" />
          </div>
          <p
            className={`mt-1 font-mono text-lg font-bold ${
              winReady ? "text-emerald-400" : "text-zinc-300"
            }`}
          >
            {winReady ? "Integrated" : "Standalone"}
          </p>
          <p className="mt-0.5 text-[11px] text-zinc-500">
            {winReady ? ".yec & right-click active" : "Enable .yec in Settings"}
          </p>
        </Link>

        <Link
          to="/settings?tab=protection"
          className="rounded-2xl border border-zinc-800/80 bg-[#09090d] px-4 py-3.5 transition hover:border-cyan-500/40"
        >
          <div className="flex items-center justify-between text-[11px] font-medium text-zinc-400">
            <span>Vault Files</span>
            <HardDriveDownload
              className={`h-3.5 w-3.5 ${atRest?.enabled ? "text-cyan-400" : "text-amber-400"}`}
            />
          </div>
          <p
            className={`mt-1 font-mono text-lg font-bold ${
              atRest?.enabled ? "text-emerald-400" : "text-amber-300"
            }`}
          >
            {atRest?.enabled ? "Encrypted at rest" : "Not encrypted"}
          </p>
          <p className="mt-0.5 text-[11px] text-zinc-500">
            {atRest?.enabled
              ? [
                  atRest.hasHello && "Windows Hello",
                  atRest.fidoKeyIds.length > 0 &&
                    `${atRest.fidoKeyIds.length} security key${atRest.fidoKeyIds.length === 1 ? "" : "s"}`,
                  atRest.memoryLockMinutes > 0
                    ? `key wiped after ${atRest.memoryLockMinutes}m locked`
                    : "key stays in memory",
                ]
                  .filter(Boolean)
                  .join(" · ")
              : "Turn on in Settings → Protection"}
          </p>
        </Link>

        <Link
          to="/settings?tab=vault"
          className="rounded-2xl border border-zinc-800/80 bg-[#09090d] px-4 py-3.5 transition hover:border-emerald-500/40"
        >
          <div className="flex items-center justify-between text-[11px] font-medium text-zinc-400">
            <span>Backups</span>
            <Archive className="h-3.5 w-3.5 text-emerald-400" />
          </div>
          <p
            className={`mt-1 font-mono text-lg font-bold ${
              !schedule?.config.enabled
                ? "text-zinc-300"
                : schedule.config.lastOk === false
                  ? "text-rose-300"
                  : "text-emerald-400"
            }`}
          >
            {!schedule?.config.enabled
              ? "Not scheduled"
              : schedule.config.lastOk === false
                ? "Last run failed"
                : `Every ${schedule.config.intervalHours >= 24 && schedule.config.intervalHours % 24 === 0 ? `${schedule.config.intervalHours / 24}d` : `${schedule.config.intervalHours}h`}`}
          </p>
          <p className="mt-0.5 text-[11px] text-zinc-500">
            {schedule?.config.lastSuccessAt
              ? `Last OK ${new Date(schedule.config.lastSuccessAt).toLocaleString()}`
              : schedule?.config.enabled
                ? "Waiting for the first run"
                : "Automatic, verified backups"}
            {schedule?.config.restoreTestAt &&
              ` · Restore ${schedule.config.restoreTestOk ? "tested " : "test failed "}${new Date(schedule.config.restoreTestAt).toLocaleDateString()}`}
          </p>
        </Link>
      </section>

      <div className="space-y-5">
        {quickActionGroups.map((group) => (
          <section key={group.title} className="space-y-2.5">
            <h3 className="text-xs font-semibold uppercase tracking-wider text-zinc-400">
              {group.title}
            </h3>
            <div className="grid gap-3 sm:grid-cols-2 lg:grid-cols-3">
              {group.items.map((item) => {
                const Icon = item.icon;
                return (
                  <Link
                    key={item.to}
                    to={item.to}
                    className="flex items-center gap-3.5 rounded-2xl border border-zinc-800/80 bg-[#09090d] p-4 transition hover:border-cyan-500/40 hover:bg-zinc-950"
                  >
                    <div
                      className={`flex h-10 w-10 shrink-0 items-center justify-center rounded-xl ${item.accent}`}
                    >
                      <Icon className="h-5 w-5" />
                    </div>
                    <div className="min-w-0">
                      <p className="text-sm font-semibold leading-snug text-white">{item.title}</p>
                      <p className="text-xs leading-snug text-zinc-400">{item.desc}</p>
                    </div>
                  </Link>
                );
              })}
            </div>
          </section>
        ))}
      </div>
    </div>
  );
}
