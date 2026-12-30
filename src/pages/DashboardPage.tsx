import { useEffect, useMemo, useRef, useState } from "react";
import { Link } from "react-router";
import {
  Activity,
  Archive,
  ArrowLeftRight,
  ArrowUpRight,
  BadgeCheck,
  Binary,
  BrushCleaning,
  CalendarClock,
  ChevronLeft,
  ChevronRight,
  Cloud,
  Code2,
  Container,
  CopyCheck,
  CreditCard,
  Eraser,
  EyeOff,
  FileCheck2,
  FileCode2,
  FileKey,
  FileSearch,
  FileSignature,
  FileTerminal,
  Flame,
  FolderCheck,
  FolderCog,
  GitCompareArrows,
  PackageCheck,
  Database,
  Sparkles,
  Workflow,
  QrCode,
  Radar,
  GitBranch,
  Plane,
  Rocket,
  Gauge,
  Globe,
  GlobeLock,
  HardDrive,
  HardDriveDownload,
  Hash,
  HeartPulse,
  History,
  Info,
  Key,
  KeyRound,
  LayoutGrid,
  Lock,
  LockKeyhole,
  MessageSquareLock,
  MonitorCheck,
  Network,
  PackageSearch,
  Play,
  Plug,
  ScanEye,
  Scissors,
  Settings,
  ShieldAlert,
  ShieldBan,
  ShieldCheck,
  ShieldOff,
  ShieldQuestion,
  Split,
  StickyNote,
  Terminal,
  Trash2,
  Unlock,
  Users,
  Wifi,
} from "lucide-react";
import { api } from "../lib/tauri";
import { BRAND } from "../lib/brand";
import type {
  AccessReport,
  AtRestStatus,
  BackupScheduleStatus,
  ExpiringFile,
  LockConfigPublic,
  RotationStatus,
  WindowsIntegrationStatus,
} from "../types/crypto";

const quickActionGroups = [
  {
    title: "Core Crypto",
    items: [
      {
        to: "/encrypt",
        title: "Encrypt Files & Folders",
        desc: "PQC encrypt, Smart Compress",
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
    title: "Automation & Workflows",
    items: [
      {
        to: "/automation",
        title: "Automation & Scheduler",
        desc: "YeScript cron & If-This-Then-That",
        icon: Workflow,
        accent: "text-cyan-400 bg-cyan-500/10",
      },
      {
        to: "/recipes",
        title: "YeScript Recipes",
        desc: "Visual builder, --dry-run & yec run",
        icon: FileCode2,
        accent: "text-cyan-400 bg-cyan-500/10",
      },
      {
        to: "/watch",
        title: "Watch Folder",
        desc: "Multi-folder & Cloud Sync",
        icon: FolderCog,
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
        to: "/team-vault",
        title: "Team Vault (PQC)",
        desc: "Multi-member sync & key rotation",
        icon: Users,
        accent: "text-cyan-400 bg-cyan-500/10",
      },
      {
        to: "/passwords",
        title: "Password Vault",
        desc: "Logins, voice memos & gen",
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
        desc: "Seeds, voice memos & secrets",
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
    title: "Hardware & Cold Storage",
    items: [
      {
        to: "/cold-storage",
        title: "Air-Gap QR & FIDO2",
        desc: "Offline QR sign & YubiKey check",
        icon: QrCode,
        accent: "text-cyan-400 bg-cyan-500/10",
      },
      {
        to: "/seeds",
        title: "Seeds & Hardware Keys",
        desc: "BIP-39 validator, PIN/PUK & codes",
        icon: KeyRound,
        accent: "text-amber-400 bg-amber-500/10",
      },
      {
        to: "/shamir",
        title: "Secret Sharing",
        desc: "K-of-N & Paper QR Kit",
        icon: Split,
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
        to: "/burn-share",
        title: "Burn-After-Reading",
        desc: "Ephemeral text & .yec shares",
        icon: Flame,
        accent: "text-rose-400 bg-rose-500/10",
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
        to: "/secret-runner",
        title: "Secret Runner",
        desc: "Run commands w/ memory-only env",
        icon: Play,
        accent: "text-emerald-400 bg-emerald-500/10",
      },
      {
        to: "/cicd-sync",
        title: "CI/CD Secret Sync",
        desc: "Push to GitHub, GitLab & Workers",
        icon: Rocket,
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
        desc: "Local & Git/GitLab secrets",
        icon: Code2,
        accent: "text-amber-400 bg-amber-500/10",
      },
      {
        to: "/git-audit",
        title: "Git History Audit",
        desc: "Past commits & filter-repo",
        icon: GitBranch,
        accent: "text-rose-400 bg-rose-500/10",
      },
      {
        to: "/vuln-scan",
        title: "Dependency Scanner",
        desc: "Lockfiles & Docker CVEs",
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
      {
        to: "/certs",
        title: "TLS / SSL Inspector",
        desc: "Cert chains, SHA-256 & expiry alerts",
        icon: ShieldCheck,
        accent: "text-emerald-400 bg-emerald-500/10",
      },
      {
        to: "/ssh-audit",
        title: "~/.ssh Auditor",
        desc: "Passphrases, algos, ACLs & PQC",
        icon: ShieldCheck,
        accent: "text-cyan-400 bg-cyan-500/10",
      },
      {
        to: "/release-checksums",
        title: "Release Checksums",
        desc: "Signed SHA-256 + BLAKE3 verify",
        icon: FileCheck2,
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
        to: "/shell-history",
        title: "Shell History",
        desc: "PowerShell, Bash & WSL leaks",
        icon: FileTerminal,
        accent: "text-rose-400 bg-rose-500/10",
      },
      {
        to: "/travel-mode",
        title: "Travel Mode",
        desc: "Backup, shred & clean profile",
        icon: Plane,
        accent: "text-amber-400 bg-amber-500/10",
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
        to: "/benchmark",
        title: "Crypto Benchmark",
        desc: "Speed & profile advisor",
        icon: Gauge,
        accent: "text-cyan-400 bg-cyan-500/10",
      },
      {
        to: "/folder-diff",
        title: "BLAKE3 Folder Diff",
        desc: "Compare trees & bit-rot",
        icon: GitCompareArrows,
        accent: "text-cyan-400 bg-cyan-500/10",
      },
      {
        to: "/encoding",
        title: "Encoding Converter",
        desc: "Hex, Base64, Bech32 & UTF-8",
        icon: ArrowLeftRight,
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
    title: "Forensics & IR",
    items: [
      {
        to: "/forensics",
        title: "Forensics & IoCs",
        desc: "IoC extractor, timeline & evidence",
        icon: FileSearch,
        accent: "text-rose-400 bg-rose-500/10",
      },
      {
        to: "/entropy",
        title: "Entropy Analyzer",
        desc: "Shannon blocks & stego detect",
        icon: Activity,
        accent: "text-cyan-400 bg-cyan-500/10",
      },
      {
        to: "/wipe-verifier",
        title: "Wipe Verifier",
        desc: "SSD/TRIM & post-shred check",
        icon: HardDrive,
        accent: "text-rose-400 bg-rose-500/10",
      },
      {
        to: "/quarantine",
        title: "Quarantine Vault",
        desc: "Encrypted .yec isolation & restore",
        icon: ShieldBan,
        accent: "text-rose-400 bg-rose-500/10",
      },
      {
        to: "/startup-audit",
        title: "Startup & Persistence",
        desc: "Run keys, tasks & Authenticode",
        icon: MonitorCheck,
        accent: "text-rose-400 bg-rose-500/10",
      },
    ],
  },
  {
    title: "AI & Data Privacy",
    items: [
      {
        to: "/prompt-sanitizer",
        title: "Prompt Sanitizer",
        desc: "Mask & re-hydrate LLM prompts",
        icon: Sparkles,
        accent: "text-cyan-400 bg-cyan-500/10",
      },
      {
        to: "/pii-redactor",
        title: "PII & Secret Redactor",
        desc: "Mask logs, JSON & CSV",
        icon: Eraser,
        accent: "text-cyan-400 bg-cyan-500/10",
      },
      {
        to: "/dataset-anonymizer",
        title: "Dataset Anonymizer",
        desc: "Format-preserving CSV/JSON",
        icon: Database,
        accent: "text-cyan-400 bg-cyan-500/10",
      },
      {
        to: "/clean-archive",
        title: "Clean Archive",
        desc: "Strip secrets & pack",
        icon: PackageCheck,
        accent: "text-cyan-400 bg-cyan-500/10",
      },
    ],
  },
  {
    title: "Firewall",
    items: [
      {
        to: "/ports",
        title: "Port Monitor",
        desc: "Firewall & live alerts",
        icon: Network,
        accent: "text-cyan-400 bg-cyan-500/10",
      },
      {
        to: "/process-guard",
        title: "Process & Socket Guard",
        desc: "Authenticode, BLAKE3 & threat IPs",
        icon: ShieldAlert,
        accent: "text-amber-400 bg-amber-500/10",
      },
      {
        to: "/pre-exec",
        title: "Pre-Execution Guard",
        desc: "Downloads, double-ext & threat URLs",
        icon: FileSearch,
        accent: "text-amber-400 bg-amber-500/10",
      },
      {
        to: "/download-shield",
        title: "Download Shield",
        desc: "Live Downloads BLAKE3 & sig guard",
        icon: HardDriveDownload,
        accent: "text-cyan-400 bg-cyan-500/10",
      },
      {
        to: "/usb-guard",
        title: "USB & Media Guard",
        desc: "Autorun, .lnk & removable drives",
        icon: Plug,
        accent: "text-amber-400 bg-amber-500/10",
      },
      {
        to: "/sinkhole",
        title: "Hosts & Firewall Sinkhole",
        desc: "System-wide block & rollback",
        icon: ShieldOff,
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
        to: "/lan-scanner",
        title: "LAN Device & Port Scan",
        desc: "Rogue MACs, vendors & open ports",
        icon: Radar,
        accent: "text-amber-400 bg-amber-500/10",
      },
      {
        to: "/dns-guard",
        title: "Domain & DNS Guard",
        desc: "DNSSEC, SPF, DMARC & hijack",
        icon: GlobeLock,
        accent: "text-cyan-400 bg-cyan-500/10",
      },
      {
        to: "/vpn-guard",
        title: "VPN & DNS Leak Guard",
        desc: "Kill-Switch & tunnel DNS check",
        icon: ShieldAlert,
        accent: "text-rose-400 bg-rose-500/10",
      },
      {
        to: "/link-guard",
        title: "QR & Link Verifier",
        desc: "Decode QR, redirects & threat check",
        icon: QrCode,
        accent: "text-cyan-400 bg-cyan-500/10",
      },
    ],
  },
  {
    title: "Audit",
    items: [
      {
        to: "/browser-scan",
        title: "Browser Threat Scan",
        desc: "Datasets, extensions & schedule",
        icon: Globe,
        accent: "text-rose-400 bg-rose-500/10",
      },
      {
        to: "/fim",
        title: "File Integrity Monitor",
        desc: "BLAKE3 watchdog (.ssh, .kube)",
        icon: FileCheck2,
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
        to: "/integrity",
        title: "Vault Integrity",
        desc: "Tamper check & repair",
        icon: FileSearch,
        accent: "text-emerald-400 bg-emerald-500/10",
      },
    ],
  },
  {
    title: "Compliance & Governance",
    items: [
      {
        to: "/compliance",
        title: "Compliance & Policies",
        desc: "LGPD, GDPR, SOC 2 & ISO 27001",
        icon: BadgeCheck,
        accent: "text-emerald-400 bg-emerald-500/10",
      },
      {
        to: "/audit",
        title: "Security Audit",
        desc: "Posture score 0–100%",
        icon: Activity,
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
        to: "/history",
        title: "Audit History",
        desc: "Log & SHA3-256 verify",
        icon: History,
        accent: "text-indigo-400 bg-indigo-500/10",
      },
    ],
  },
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
  const [fimStatus, setFimStatus] = useState<Awaited<ReturnType<typeof api.getFimStatus>> | null>(null);
  const [startupStatus, setStartupStatus] = useState<Awaited<ReturnType<typeof api.getStartupAuditStatus>> | null>(null);
  const [procStatus, setProcStatus] = useState<Awaited<ReturnType<typeof api.getProcessGuardStatus>> | null>(null);
  const [sinkholeStatus, setSinkholeStatus] = useState<Awaited<ReturnType<typeof api.getSinkholeStatus>> | null>(null);
  const [quarantineCount, setQuarantineCount] = useState(0);

  const [activeGroup, setActiveGroup] = useState<string>("All");
  const navRef = useRef<HTMLElement>(null);

  const launcherTabs = useMemo(
    () => [
      {
        id: "All",
        label: "All",
        icon: LayoutGrid,
        count: quickActionGroups.reduce((sum, g) => sum + g.items.length, 0),
      },
      ...quickActionGroups.map((g) => ({
        id: g.title,
        label: g.title,
        icon: g.items[0].icon,
        count: g.items.length,
      })),
    ],
    []
  );

  const activeTabIndex = launcherTabs.findIndex((t) => t.id === activeGroup);

  const selectLauncherTab = (id: string) => {
    setActiveGroup(id);
    const btn = navRef.current?.querySelector(`[data-tab-id="${CSS.escape(id)}"]`);
    btn?.scrollIntoView({ behavior: "smooth", block: "nearest", inline: "center" });
  };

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
      api.getFimStatus().catch(() => null),
      api.getStartupAuditStatus().catch(() => null),
      api.getProcessGuardStatus().catch(() => null),
      api.getSinkholeStatus().catch(() => null),
      api.listQuarantine().catch(() => []),
    ]).then(([keys, sigs, otps, notes, lock, win, rot, rest, sched, acc, exp, fim, startup, proc, sink, quar]) => {
      setExpiring(exp);
      setRotation(rot);
      setAtRest(rest);
      setSchedule(sched);
      setAccess(acc);
      setFimStatus(fim);
      setStartupStatus(startup);
      setProcStatus(proc);
      setSinkholeStatus(sink);
      setQuarantineCount(quar.length);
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

  // Live readiness score derived from armed protections
  const posture = useMemo(() => {
    const checks = [
      Boolean(atRest?.enabled),
      Boolean(lockCfg?.enabled),
      Boolean(schedule?.config.enabled && schedule?.config.lastOk !== false),
      pqcCount > 0,
      Boolean(fimStatus?.enabled),
      Boolean(startupStatus?.enabled),
      Boolean(procStatus?.enabled),
      Boolean(sinkholeStatus?.enabled),
    ];
    const passed = checks.filter(Boolean).length;
    const pct = Math.round((passed / checks.length) * 100);
    return { passed, total: checks.length, pct };
  }, [atRest, lockCfg, schedule, pqcCount, fimStatus, startupStatus, procStatus, sinkholeStatus]);

  const filteredGroups = useMemo(() => {
    return quickActionGroups.filter((g) => activeGroup === "All" || g.title === activeGroup);
  }, [activeGroup]);

  const alertBanners = useMemo(() => {
    const list: Array<{
      key: string;
      to: string;
      severity: "rose" | "amber";
      icon: typeof ShieldAlert;
      text: string;
    }> = [];

    if (rotation && rotation.attention > 0) {
      list.push({
        key: "rotation",
        to: "/rotation",
        severity: rotation.overdue > 0 ? "rose" : "amber",
        icon: CalendarClock,
        text:
          rotation.overdue > 0
            ? `${rotation.overdue} item(s) are overdue for rotation — passwords and keys aged past policy.`
            : `${rotation.attention} item(s) are due for rotation soon.`,
      });
    }
    if (schedule?.config.enabled && schedule.config.lastOk === false) {
      list.push({
        key: "backup-fail",
        to: "/settings?tab=vault",
        severity: "rose",
        icon: Archive,
        text: `The last scheduled backup failed${schedule.config.lastMessage ? `: ${schedule.config.lastMessage}` : "."}`,
      });
    }
    if (schedule?.config.restoreTestOk === false) {
      list.push({
        key: "restore-fail",
        to: "/settings?tab=vault",
        severity: "rose",
        icon: Archive,
        text: `The last restore test failed${schedule.config.restoreTestMessage ? `: ${schedule.config.restoreTestMessage}` : "."}`,
      });
    }
    if (expiring.length > 0) {
      const expired = expiring.filter((e) => e.daysLeft < 0).length;
      list.push({
        key: "expiring",
        to: expiring.every((e) => e.kind === "ssh") ? "/ssh" : "/files",
        severity: expired > 0 ? "rose" : "amber",
        icon: FileKey,
        text:
          expired > 0
            ? `${expired} stored document(s) or key(s) have expired`
            : `${expiring.length} stored document(s) or key(s) expire within 30 days`,
      });
    }
    if (access && access.alerts.some((a) => a.severity === "warn")) {
      list.push({
        key: "access",
        to: "/access",
        severity: "amber",
        icon: ScanEye,
        text: `Unusual secret access in the last 7 days: ${access.alerts.find((a) => a.severity === "warn")?.title}`,
      });
    }
    if (fimStatus && fimStatus.alerts.length > 0) {
      list.push({
        key: "fim",
        to: "/fim",
        severity: "rose",
        icon: FileCheck2,
        text: `File Integrity Monitor: ${fimStatus.alerts.length} unrecorded change(s) detected in watched folders.`,
      });
    }
    if (startupStatus && startupStatus.alerts.length > 0) {
      list.push({
        key: "startup",
        to: "/startup-audit",
        severity: "rose",
        icon: MonitorCheck,
        text: `Startup & Persistence: ${startupStatus.alerts.length} new unsigned persistence item(s) detected.`,
      });
    }
    if (procStatus && procStatus.alerts.length > 0) {
      list.push({
        key: "procguard",
        to: "/process-guard",
        severity: "rose",
        icon: ShieldAlert,
        text: `Process & Socket Guard: ${procStatus.alerts.length} suspicious network activity alert(s).`,
      });
    }
    if (sinkholeStatus?.pendingElevation) {
      list.push({
        key: "sinkhole-elev",
        to: "/sinkhole",
        severity: "amber",
        icon: ShieldOff,
        text: "Hosts & Firewall Sinkhole: Updated threat datasets are ready to apply.",
      });
    }
    if (quarantineCount > 0) {
      list.push({
        key: "quarantine",
        to: "/quarantine",
        severity: "amber",
        icon: ShieldBan,
        text: `Quarantine Vault: ${quarantineCount} isolated suspicious file(s) sealed in .yec.`,
      });
    }
    return list;
  }, [rotation, schedule, expiring, access, fimStatus, startupStatus, procStatus, sinkholeStatus, quarantineCount]);

  const circumference = 2 * Math.PI * 22;
  const dashOffset = circumference - (posture.pct / 100) * circumference;

  return (
    <div className="space-y-6">
      {/* Command Center Hero */}
      <section className="relative overflow-hidden rounded-2xl border border-zinc-800/80 bg-[#09090d] p-6">
        <div className="pointer-events-none absolute -right-24 -top-24 h-64 w-64 rounded-full bg-cyan-500/10 blur-3xl" />
        <div className="pointer-events-none absolute -bottom-24 left-1/3 h-56 w-56 rounded-full bg-indigo-500/10 blur-3xl" />

        <div className="relative flex flex-wrap items-center justify-between gap-6">
          <div className="min-w-0 flex-1 space-y-3">
            <div className="flex flex-wrap items-center gap-2">
              <span className="inline-flex items-center gap-1.5 rounded-full border border-cyan-500/30 bg-cyan-500/10 px-2.5 py-0.5 text-[11px] font-medium text-cyan-300">
                <ShieldCheck className="h-3 w-3" /> Post-Quantum Command Center
              </span>
              <span className="rounded-full border border-zinc-800 bg-zinc-900/80 px-2.5 py-0.5 font-mono text-[11px] text-zinc-400">
                ML-KEM-1024 · ML-DSA-87 · XChaCha20
              </span>
            </div>

            <div>
              <h2 className="text-2xl font-bold tracking-tight text-white">
                {BRAND.productName} Dashboard
              </h2>
              <p className="mt-1 text-xs text-zinc-400">
                Live vault status &amp; watchdogs · Press{" "}
                <kbd className="rounded-md border border-zinc-800 bg-zinc-900 px-1.5 py-0.5 font-mono text-[10px] text-zinc-300">
                  Ctrl K
                </kbd>{" "}
                to search.
              </p>
            </div>

            <div className="flex flex-wrap items-center gap-2 pt-1">
              <Link
                to="/encrypt"
                className="inline-flex items-center gap-1.5 rounded-xl bg-cyan-500 px-3.5 py-2 text-xs font-semibold text-zinc-950 transition hover:bg-cyan-400"
              >
                <Lock className="h-3.5 w-3.5" /> Encrypt Files
              </Link>
              <Link
                to="/passwords"
                className="inline-flex items-center gap-1.5 rounded-xl border border-zinc-800 bg-zinc-900/80 px-3.5 py-2 text-xs font-medium text-zinc-200 transition hover:border-cyan-500/40 hover:bg-zinc-900"
              >
                <LockKeyhole className="h-3.5 w-3.5 text-cyan-400" /> Password Vault
              </Link>
              <Link
                to="/audit"
                className="inline-flex items-center gap-1.5 rounded-xl border border-zinc-800 bg-zinc-900/80 px-3.5 py-2 text-xs font-medium text-zinc-200 transition hover:border-indigo-500/40 hover:bg-zinc-900"
              >
                <Activity className="h-3.5 w-3.5 text-indigo-400" /> Security Audit
              </Link>
            </div>
          </div>

          {/* Live Protection Ring */}
          <Link
            to="/audit"
            className="flex items-center gap-4 rounded-2xl border border-zinc-800/80 bg-zinc-950/70 px-5 py-4 transition hover:border-cyan-500/40"
          >
            <div className="relative h-14 w-14 shrink-0">
              <svg className="h-14 w-14 -rotate-90" viewBox="0 0 52 52">
                <circle
                  cx="26"
                  cy="26"
                  r="22"
                  fill="none"
                  stroke="currentColor"
                  strokeWidth="4"
                  className="text-zinc-800"
                />
                <circle
                  cx="26"
                  cy="26"
                  r="22"
                  fill="none"
                  stroke="currentColor"
                  strokeWidth="4"
                  strokeLinecap="round"
                  strokeDasharray={circumference}
                  strokeDashoffset={dashOffset}
                  className={
                    posture.pct >= 75
                      ? "text-emerald-400"
                      : posture.pct >= 45
                        ? "text-cyan-400"
                        : "text-amber-400"
                  }
                />
              </svg>
              <span className="absolute inset-0 flex items-center justify-center font-mono text-xs font-bold text-white">
                {posture.pct}%
              </span>
            </div>
            <div>
              <div className="text-xs font-semibold text-zinc-200">Protection Posture</div>
              <div className="mt-0.5 text-[11px] text-zinc-400">
                {posture.passed} of {posture.total} defenses armed
              </div>
              <div className="mt-1 inline-flex items-center gap-1 text-[11px] font-medium text-cyan-400">
                Full Audit <ArrowUpRight className="h-3 w-3" />
              </div>
            </div>
          </Link>
        </div>
      </section>

      {/* Priority Alert Strip */}
      {alertBanners.length > 0 && (
        <section className="space-y-2">
          {alertBanners.map((b) => {
            const Icon = b.icon;
            const cls =
              b.severity === "rose"
                ? "border-rose-500/35 bg-rose-500/10 text-rose-200 hover:border-rose-500/60"
                : "border-amber-500/35 bg-amber-500/10 text-amber-200 hover:border-amber-500/60";
            return (
              <Link
                key={b.key}
                to={b.to}
                className={`flex items-center gap-3 rounded-2xl border px-4 py-3 text-sm transition ${cls}`}
              >
                <Icon className="h-4 w-4 shrink-0" />
                <span className="flex-1">{b.text}</span>
                <span className="text-xs font-semibold underline underline-offset-2">Review</span>
              </Link>
            );
          })}
        </section>
      )}

      {/* Two-Column Live Telemetry: Vault & Core vs Active Watchdogs */}
      <section className="grid gap-4 lg:grid-cols-12">
        {/* Vault & Core Protection (7 cols) */}
        <div className="space-y-3 rounded-2xl border border-zinc-800/80 bg-[#09090d] p-4 lg:col-span-7">
          <div className="flex items-center justify-between">
            <h3 className="text-xs font-semibold uppercase tracking-wider text-zinc-400">
              Vault &amp; Encryption Status
            </h3>
            <Link
              to="/settings?tab=protection"
              className="text-[11px] text-cyan-400 hover:underline"
            >
              Configure
            </Link>
          </div>

          <div className="grid gap-2.5 sm:grid-cols-2">
            <Link
              to="/keys"
              className="rounded-xl border border-zinc-800/80 bg-zinc-950/60 px-3.5 py-3 transition hover:border-cyan-500/40"
            >
              <div className="flex items-center justify-between text-[11px] text-zinc-400">
                <span>Active Keys</span>
                <KeyRound className="h-3.5 w-3.5 text-cyan-400" />
              </div>
              <p className="mt-1 font-mono text-base font-bold text-white">
                {pqcCount} PQC · {sigCount} Sig
              </p>
              <p className="mt-0.5 text-[11px] text-zinc-500">
                {protectedPqcCount} passphrase-locked
              </p>
            </Link>

            <Link
              to="/authenticator"
              className="rounded-xl border border-zinc-800/80 bg-zinc-950/60 px-3.5 py-3 transition hover:border-emerald-500/40"
            >
              <div className="flex items-center justify-between text-[11px] text-zinc-400">
                <span>2FA &amp; Secure Notes</span>
                <ShieldCheck className="h-3.5 w-3.5 text-emerald-400" />
              </div>
              <p className="mt-1 font-mono text-base font-bold text-white">
                {otpCount} OTP · {noteCount} Notes
              </p>
              <p className="mt-0.5 text-[11px] text-zinc-500">XChaCha20-Poly1305 sealed</p>
            </Link>

            <Link
              to="/settings"
              className="rounded-xl border border-zinc-800/80 bg-zinc-950/60 px-3.5 py-3 transition hover:border-cyan-500/40"
            >
              <div className="flex items-center justify-between text-[11px] text-zinc-400">
                <span>Master Lock</span>
                {lockCfg?.enabled ? (
                  <Lock className="h-3.5 w-3.5 text-cyan-400" />
                ) : (
                  <ShieldAlert className="h-3.5 w-3.5 text-amber-400" />
                )}
              </div>
              <p
                className={`mt-1 font-mono text-base font-bold ${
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
              to="/settings?tab=protection"
              className="rounded-xl border border-zinc-800/80 bg-zinc-950/60 px-3.5 py-3 transition hover:border-cyan-500/40"
            >
              <div className="flex items-center justify-between text-[11px] text-zinc-400">
                <span>Vault At-Rest</span>
                <HardDriveDownload
                  className={`h-3.5 w-3.5 ${atRest?.enabled ? "text-cyan-400" : "text-amber-400"}`}
                />
              </div>
              <p
                className={`mt-1 font-mono text-base font-bold ${
                  atRest?.enabled ? "text-emerald-400" : "text-amber-300"
                }`}
              >
                {atRest?.enabled ? "Encrypted at rest" : "Not encrypted"}
              </p>
              <p className="mt-0.5 truncate text-[11px] text-zinc-500">
                {atRest?.enabled
                  ? [
                      atRest.hasHello && "Windows Hello",
                      atRest.fidoKeyIds.length > 0 && `${atRest.fidoKeyIds.length} FIDO2`,
                      atRest.memoryLockMinutes > 0
                        ? `wipe ${atRest.memoryLockMinutes}m`
                        : "in memory",
                    ]
                      .filter(Boolean)
                      .join(" · ")
                  : "Turn on in Settings → Protection"}
              </p>
            </Link>
          </div>

          <div className="flex flex-wrap items-center justify-between gap-2 rounded-xl border border-zinc-800/60 bg-zinc-950/40 px-3.5 py-2 text-[11px] text-zinc-400">
            <span className="inline-flex items-center gap-2">
              <span
                className={`h-2 w-2 rounded-full ${
                  winReady ? "bg-emerald-400" : "bg-zinc-600"
                }`}
              />
              Desktop Shell:{" "}
              <strong className="text-zinc-200">
                {winReady ? "Integrated (.yec + context menu)" : "Standalone"}
              </strong>
            </span>
            <Link to="/settings" className="text-cyan-400 hover:underline">
              Shell Settings
            </Link>
          </div>
        </div>

        {/* Active Watchdogs & Backups (5 cols) */}
        <div className="space-y-3 rounded-2xl border border-zinc-800/80 bg-[#09090d] p-4 lg:col-span-5">
          <div className="flex items-center justify-between">
            <h3 className="text-xs font-semibold uppercase tracking-wider text-zinc-400">
              Watchdogs &amp; Backups
            </h3>
            <span className="text-[11px] text-zinc-500">Real-time monitors</span>
          </div>

          <div className="space-y-2">
            {[
              {
                to: "/settings?tab=vault",
                label: "Scheduled Backups",
                sub: schedule?.config.enabled
                  ? schedule.config.lastOk === false
                    ? "Last run failed"
                    : `Every ${schedule.config.intervalHours}h · Verified`
                  : "Not scheduled (.yec-backup / .yec-snapshot)",
                active: Boolean(schedule?.config.enabled && schedule?.config.lastOk !== false),
                alert: Boolean(schedule?.config.enabled && schedule?.config.lastOk === false),
                icon: Archive,
              },
              {
                to: "/fim",
                label: "File Integrity Monitor (FIM)",
                sub: fimStatus
                  ? `${fimStatus.baselineCount} tracked · ${fimStatus.folders.length} folder(s)`
                  : "BLAKE3 critical folders",
                active: Boolean(fimStatus?.enabled),
                alert: Boolean(fimStatus?.alerts.length),
                icon: FileCheck2,
              },
              {
                to: "/startup-audit",
                label: "Startup & Persistence",
                sub: startupStatus
                  ? `${startupStatus.baselineCount} baseline entries`
                  : "Run keys, Startup & Tasks",
                active: Boolean(startupStatus?.enabled),
                alert: Boolean(startupStatus?.alerts.length),
                icon: MonitorCheck,
              },
              {
                to: "/process-guard",
                label: "Process & Socket Guard",
                sub: procStatus
                  ? `${procStatus.datasetEntries.toLocaleString()} threat dataset rules`
                  : "Authenticode, BLAKE3 & threat IPs",
                active: Boolean(procStatus?.enabled),
                alert: Boolean(procStatus?.alerts.length),
                icon: ShieldAlert,
              },
              {
                to: "/sinkhole",
                label: "Hosts & Firewall Sinkhole",
                sub: sinkholeStatus
                  ? `${sinkholeStatus.hostsActiveCount.toLocaleString()} hosts · ${sinkholeStatus.blockedIpsCount} IPs`
                  : "System-wide threat domain block",
                active: Boolean(sinkholeStatus?.enabled),
                alert: Boolean(sinkholeStatus?.pendingElevation),
                icon: ShieldOff,
              },
              {
                to: "/quarantine",
                label: "Quarantine Vault",
                sub: `${quarantineCount} isolated .yec file(s)`,
                active: quarantineCount === 0,
                alert: quarantineCount > 0,
                icon: ShieldBan,
              },
            ].map((row) => {
              const Icon = row.icon;
              return (
                <Link
                  key={row.to}
                  to={row.to}
                  className="flex items-center justify-between gap-3 rounded-xl border border-zinc-800/80 bg-zinc-950/60 px-3.5 py-2.5 transition hover:border-cyan-500/40"
                >
                  <div className="flex min-w-0 items-center gap-3">
                    <div className="flex h-8 w-8 shrink-0 items-center justify-center rounded-lg bg-zinc-900 text-zinc-300">
                      <Icon className="h-4 w-4 text-cyan-400" />
                    </div>
                    <div className="min-w-0">
                      <div className="truncate text-xs font-semibold text-zinc-100">
                        {row.label}
                      </div>
                      <div className="truncate text-[11px] text-zinc-500">{row.sub}</div>
                    </div>
                  </div>
                  <span
                    className={`shrink-0 rounded-full px-2 py-0.5 text-[10px] font-semibold uppercase ${
                      row.alert
                        ? "border border-rose-500/40 bg-rose-500/15 text-rose-300"
                        : row.active
                          ? "border border-emerald-500/30 bg-emerald-500/10 text-emerald-300"
                          : "border border-zinc-800 bg-zinc-900 text-zinc-500"
                    }`}
                  >
                    {row.alert ? "Alert" : row.active ? "Active" : "Paused"}
                  </span>
                </Link>
              );
            })}
          </div>
        </div>
      </section>

      {/* Filterable Quick Launcher */}
      <section className="space-y-4">
        <div className="sticky -top-6 lg:-top-8 z-20 -mx-6 lg:-mx-8 flex items-center gap-2 bg-black/95 px-6 lg:px-8 py-3 backdrop-blur-md">
          <button
            type="button"
            disabled={activeTabIndex <= 0}
            onClick={() =>
              activeTabIndex > 0 && selectLauncherTab(launcherTabs[activeTabIndex - 1].id)
            }
            title="Previous tab"
            className="inline-flex h-8 w-8 shrink-0 items-center justify-center rounded-xl border border-zinc-800/80 bg-[#09090d] text-zinc-400 transition hover:border-zinc-700 hover:text-white disabled:opacity-30 cursor-pointer"
          >
            <ChevronLeft className="h-4 w-4" />
          </button>
          <nav
            ref={navRef}
            className="flex min-w-0 flex-1 flex-nowrap items-center gap-2 overflow-x-auto scrollbar-width:none [&::-webkit-scrollbar]:hidden"
          >
            {launcherTabs.map((tab) => {
              const Icon = tab.icon;
              const active = activeGroup === tab.id;
              return (
                <button
                  key={tab.id}
                  data-tab-id={tab.id}
                  type="button"
                  onClick={() => selectLauncherTab(tab.id)}
                  className={`inline-flex shrink-0 items-center gap-2 whitespace-nowrap rounded-xl border px-3.5 py-2 text-xs font-semibold transition cursor-pointer ${
                    active
                      ? "border-cyan-500/50 bg-cyan-500/15 text-cyan-200 shadow-[0_0_16px_rgba(6,182,212,0.12)]"
                      : "border-zinc-800/80 bg-[#09090d] text-zinc-400 hover:border-zinc-700 hover:text-zinc-200"
                  }`}
                >
                  <Icon
                    className={`h-3.5 w-3.5 shrink-0 ${
                      active ? "text-cyan-400" : "text-zinc-500"
                    }`}
                  />
                  <span>{tab.label}</span>
                  <span
                    className={`rounded-md px-1.5 py-0.5 text-[10px] font-semibold ${
                      active
                        ? "bg-cyan-500/20 text-cyan-300"
                        : "bg-zinc-800 text-zinc-400"
                    }`}
                  >
                    {tab.count}
                  </span>
                </button>
              );
            })}
          </nav>
          <button
            type="button"
            disabled={activeTabIndex >= launcherTabs.length - 1}
            onClick={() =>
              activeTabIndex < launcherTabs.length - 1 &&
              selectLauncherTab(launcherTabs[activeTabIndex + 1].id)
            }
            title="Next tab"
            className="inline-flex h-8 w-8 shrink-0 items-center justify-center rounded-xl border border-zinc-800/80 bg-[#09090d] text-zinc-400 transition hover:border-zinc-700 hover:text-white disabled:opacity-30 cursor-pointer"
          >
            <ChevronRight className="h-4 w-4" />
          </button>
        </div>

        <div className="space-y-5">
          {filteredGroups.map((group) => (
            <div key={group.title} className="space-y-2.5">
              <div className="flex items-center justify-between">
                <h3 className="text-xs font-semibold uppercase tracking-wider text-zinc-400">
                  {group.title}
                </h3>
                <span className="text-[11px] text-zinc-600">{group.items.length} tools</span>
              </div>
              <div className="grid gap-3 sm:grid-cols-2 lg:grid-cols-3">
                {group.items.map((item) => {
                  const Icon = item.icon;
                  return (
                    <Link
                      key={item.to}
                      to={item.to}
                      className="group flex items-center justify-between gap-3 rounded-2xl border border-zinc-800/80 bg-[#09090d] p-3.5 transition hover:border-cyan-500/40 hover:bg-zinc-950"
                    >
                      <div className="flex min-w-0 items-center gap-3">
                        <div
                          className={`flex h-9 w-9 shrink-0 items-center justify-center rounded-xl ${item.accent}`}
                        >
                          <Icon className="h-4.5 w-4.5" />
                        </div>
                        <div className="min-w-0">
                          <p className="text-sm font-semibold leading-snug text-white">
                            {item.title}
                          </p>
                          <p className="mt-0.5 line-clamp-2 text-xs leading-snug text-zinc-400">
                            {item.desc}
                          </p>
                        </div>
                      </div>
                      <ArrowUpRight className="h-4 w-4 shrink-0 text-zinc-600 transition group-hover:text-cyan-400" />
                    </Link>
                  );
                })}
              </div>
            </div>
          ))}
        </div>
      </section>
    </div>
  );
}
