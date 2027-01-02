import { Suspense, useEffect, useRef, useState } from "react";
import { NavLink, Outlet, useLocation, useNavigate } from "react-router";
import { listen } from "@tauri-apps/api/event";
import type { LucideIcon } from "lucide-react";
import {
  Activity,
  ArrowLeftRight,
  BadgeCheck,
  CalendarClock,
  FileSearch,
  Play,
  ScanEye,
  Binary,
  Network,
  BrushCleaning,
  Dices,
  FilePlus2,
  ChevronDown,
  ChevronRight,
  Cloud,
  Container,
  CopyCheck,
  CreditCard,
  Eraser,
  Eye,
  EyeOff,
  FileCode2,
  FileCheck2,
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
  LayoutDashboard,
  Lock,
  LockKeyhole,
  MessageSquareLock,
  MonitorCheck,
  ShieldAlert,
  ShieldBan,
  ShieldOff,
  PanelLeftClose,
  PanelLeftOpen,
  Plug,
  ScreenShare,
  ScreenShareOff,
  Scissors,
  Search,
  Settings,
  ShieldCheck,
  Trash2,
  FileKey,
  Terminal,
  Code2,
  PackageSearch,
  ShieldQuestion,
  Split,
  Users,
  Wifi,
  StickyNote,
  Unlock,
} from "lucide-react";
import { useBrand } from "../lib/brand";
import { toggleScreenShareGuard, useScreenShareGuard } from "../lib/screenShareGuard";
import { useVaultSession } from "../lib/session";
import { matchesShortcut, useAppHotkeys } from "../lib/hotkeys";
import { api } from "../lib/tauri";
import { StatusCenter } from "./StatusCenter";
import { NotificationCenter } from "./NotificationCenter";
import { GlobalFileDrop } from "./GlobalFileDrop";
import { PasswordGeneratorModal } from "./PasswordGeneratorModal";
import { getClipboardSeconds, scheduleClipboardClear } from "../lib/clipboard";

interface NavSection {
  title: string | null;
  divider?: boolean;
  items: Array<{
    to: string;
    label: string;
    icon: LucideIcon;
    end?: boolean;
  }>;
}

const navSections: NavSection[] = [
  {
    title: "Core Crypto",
    items: [
      { to: "/encrypt", label: "Encrypt", icon: Lock },
      { to: "/decrypt", label: "Decrypt", icon: Unlock },
      { to: "/text", label: "Text Messages", icon: MessageSquareLock },
      { to: "/signatures", label: "Signatures", icon: FileSignature },
      { to: "/manifest", label: "Folder Snapshots", icon: FolderCheck },
    ],
  },
  {
    title: "Automation & Workflows",
    items: [
      { to: "/automation", label: "Automation & Scheduler", icon: Workflow },
      { to: "/recipes", label: "YeScript Recipes", icon: FileCode2 },
      { to: "/watch", label: "Watch Folder", icon: FolderCog },
    ],
  },
  {
    title: "Vault & Secrets",
    items: [
      { to: "/keys", label: "PQC Key Vault", icon: KeyRound },
      { to: "/team-vault", label: "Team Vault (PQC)", icon: Users },
      { to: "/passwords", label: "Password Vault", icon: LockKeyhole },
      { to: "/vault-items", label: "Cards & IDs", icon: CreditCard },
      { to: "/authenticator", label: "Authenticator (2FA)", icon: ShieldCheck },
      { to: "/notes", label: "Secure Notes", icon: StickyNote },
      { to: "/files", label: "Encrypted Files", icon: FileKey },
      { to: "/transfer", label: "Import & Export", icon: ArrowLeftRight },
    ],
  },
  {
    title: "Hardware & Cold Storage",
    items: [
      { to: "/cold-storage", label: "Air-Gap QR & FIDO2", icon: QrCode },
      { to: "/seeds", label: "Seeds & Hardware Keys", icon: KeyRound },
      { to: "/shamir", label: "Secret Sharing", icon: Split },
    ],
  },
  {
    title: "Sync & Sharing",
    items: [
      { to: "/burn-share", label: "Burn-After-Reading", icon: Flame },
      { to: "/contacts", label: "Contacts & Sharing", icon: Users },
      { to: "/cloud", label: "Cloud Sync", icon: Cloud },
      { to: "/lan-sync", label: "Direct Sync", icon: Wifi },
    ],
  },
  {
    title: "Developer Tools",
    items: [
      { to: "/env", label: "Env Variables", icon: FileCode2 },
      { to: "/secret-runner", label: "Secret Runner", icon: Play },
      { to: "/cicd-sync", label: "CI/CD Secret Sync", icon: Rocket },
      { to: "/api-keys", label: "API Keys", icon: Key },
      { to: "/kube", label: "Kube & Docker", icon: Container },
      { to: "/code-scan", label: "Code Scanner", icon: Code2 },
      { to: "/git-audit", label: "Git History Audit", icon: GitBranch },
      { to: "/vuln-scan", label: "Dependency Scanner", icon: PackageSearch },
      { to: "/ssh", label: "SSH Keys", icon: Terminal },
      { to: "/ssh-audit", label: "~/.ssh Auditor", icon: ShieldCheck },
      { to: "/jwt", label: "JWT Studio", icon: BadgeCheck },
      { to: "/certs", label: "TLS / SSL Inspector", icon: ShieldCheck },
      { to: "/release-checksums", label: "Release Checksums", icon: FileCheck2 },
    ],
  },
  {
    title: "Privacy & Stealth",
    items: [
      { to: "/stego", label: "Steganography", icon: EyeOff },
      { to: "/disks", label: "Hidden Disks", icon: HardDrive },
      { to: "/metadata", label: "Metadata Stripper", icon: Eraser },
      { to: "/traces", label: "OS Trace Cleaner", icon: BrushCleaning },
      { to: "/shell-history", label: "Shell History", icon: FileTerminal },
      { to: "/travel-mode", label: "Travel Mode", icon: Plane },
      { to: "/shredder", label: "Shredder", icon: Flame },
    ],
  },
  {
    title: "AI & Data Privacy",
    items: [
      { to: "/prompt-sanitizer", label: "Prompt Sanitizer", icon: Sparkles },
      { to: "/pii-redactor", label: "PII & Secret Redactor", icon: Eraser },
      { to: "/dataset-anonymizer", label: "Dataset Anonymizer", icon: Database },
      { to: "/clean-archive", label: "Clean Archive", icon: PackageCheck },
    ],
  },
  {
    title: "Utilities",
    items: [
      { to: "/hashes", label: "File Hashes", icon: Hash },
      { to: "/split", label: "Split / Merge", icon: Scissors },
      { to: "/inspect", label: "File Inspector", icon: Binary },
      { to: "/benchmark", label: "Crypto Benchmark", icon: Gauge },
      { to: "/folder-diff", label: "BLAKE3 Folder Diff", icon: GitCompareArrows },
      { to: "/encoding", label: "Encoding Converter", icon: ArrowLeftRight },
      { to: "/duplicates", label: "Duplicate Shredder", icon: CopyCheck },
    ],
  },
  {
    title: "Forensics & IR",
    items: [
      { to: "/forensics", label: "Forensics & IoCs", icon: FileSearch },
      { to: "/entropy", label: "Entropy Analyzer", icon: Activity },
      { to: "/wipe-verifier", label: "Wipe Verifier", icon: HardDrive },
      { to: "/quarantine", label: "Quarantine Vault", icon: ShieldBan },
      { to: "/startup-audit", label: "Startup & Persistence", icon: MonitorCheck },
    ],
  },
  {
    title: "Firewall",
    items: [
      { to: "/ports", label: "Port Monitor", icon: Network },
      { to: "/process-guard", label: "Process & Socket Guard", icon: ShieldAlert },
      { to: "/pre-exec", label: "Pre-Execution Guard", icon: FileSearch },
      { to: "/download-shield", label: "Download Shield", icon: HardDriveDownload },
      { to: "/usb-guard", label: "USB & Media Guard", icon: Plug },
      { to: "/sinkhole", label: "Hosts & Firewall Sinkhole", icon: ShieldOff },
      { to: "/network-audit", label: "Wi-Fi & Network Audit", icon: Wifi },
      { to: "/lan-scanner", label: "LAN Device & Port Scan", icon: Radar },
      { to: "/dns-guard", label: "Domain & DNS Guard", icon: GlobeLock },
      { to: "/vpn-guard", label: "VPN & DNS Leak Guard", icon: ShieldAlert },
      { to: "/link-guard", label: "QR & Link Verifier", icon: QrCode },
    ],
  },
  {
    title: "Audit",
    items: [
      { to: "/browser-scan", label: "Browser Threat Scan", icon: Globe },
      { to: "/fim", label: "File Integrity Monitor", icon: FileCheck2 },
      { to: "/health", label: "Password Health", icon: HeartPulse },
      { to: "/breach-radar", label: "Breach Radar", icon: Radar },
      { to: "/rotation", label: "Rotation Reminders", icon: CalendarClock },
      { to: "/checker", label: "Password Checker", icon: ShieldQuestion },
      { to: "/integrity", label: "Vault Integrity", icon: FileSearch },
    ],
  },
  {
    title: "Compliance & Governance",
    items: [
      { to: "/compliance", label: "Compliance & Policies", icon: BadgeCheck },
      { to: "/audit", label: "Security Audit", icon: Activity },
      { to: "/access", label: "Access Report", icon: ScanEye },
      { to: "/history", label: "Audit History", icon: History },
    ],
  },
];

interface LayoutProps {
  lockEnabled: boolean;
  onLockNow: () => void;
  locked?: boolean;
}

export function Layout({ lockEnabled, onLockNow, locked = false }: LayoutProps) {
  const brand = useBrand();
  const screenShareGuard = useScreenShareGuard();
  const [shareBlockMsg, setShareBlockMsg] = useState<string | null>(null);

  useEffect(() => {
    const onBlocked = (e: Event) => {
      const detail = (e as CustomEvent<string>).detail;
      setShareBlockMsg(detail || "Blocked by Screen-Share Guard.");
      window.setTimeout(() => setShareBlockMsg(null), 2600);
    };
    window.addEventListener("yecrypt:screen-share-blocked", onBlocked);
    return () => window.removeEventListener("yecrypt:screen-share-blocked", onBlocked);
  }, []);
  const { pathname } = useLocation();
  const navigate = useNavigate();
  const { manualPrivacy, privacyBlur, toggleManualPrivacy } = useVaultSession();
  const [readOnly, setReadOnly] = useState(false);
  useEffect(() => {
    api.getReadOnly().then((s) => setReadOnly(s.enabled)).catch(() => {});
    const sync = (e: Event) => setReadOnly(Boolean((e as CustomEvent<boolean>).detail));
    window.addEventListener("yecrypt://read-only", sync);
    return () => window.removeEventListener("yecrypt://read-only", sync);
  }, []);
  const appHotkeys = useAppHotkeys();
  const [rotation, setRotation] = useState<{ attention: number; overdue: number }>({
    attention: 0,
    overdue: 0,
  });
  const [searchOpen, setSearchOpen] = useState(false);
  const [generatorOpen, setGeneratorOpen] = useState(false);
  const [tip, setTip] = useState<{ label: string; top: number; left: number } | null>(null);
  const [vaultCounts, setVaultCounts] = useState({ passwords: 0, envs: 0, totp: 0 });
  const [collapsedSections, setCollapsedSections] = useState<Record<string, boolean>>(() => {
    try {
      const raw = localStorage.getItem("yecrypt:sidebar-collapsed");
      return raw ? (JSON.parse(raw) as Record<string, boolean>) : {};
    } catch {
      return {};
    }
  });
  const [sidebarHidden, setSidebarHidden] = useState(() => {
    try {
      return localStorage.getItem("yecrypt:sidebar-hidden") === "1";
    } catch {
      return false;
    }
  });
  const showTip = (label: string) => (e: React.SyntheticEvent<HTMLElement>) => {
    const r = e.currentTarget.getBoundingClientRect();
    setTip({ label, top: r.top + r.height / 2, left: r.right + 10 });
  };
  const hideTip = () => setTip(null);

  const toggleSidebar = () => {
    setSidebarHidden((prev) => {
      try {
        localStorage.setItem("yecrypt:sidebar-hidden", prev ? "0" : "1");
      } catch {
        // ignore storage errors
      }
      return !prev;
    });
  };

  useEffect(() => {
    if (!sidebarHidden) setTip(null);
  }, [sidebarHidden]);

  // Refresh the rotation badge on every navigation (the reminder page edits it too).
  useEffect(() => {
    let alive = true;
    api
      .getRotationStatus()
      .then((s) => {
        if (alive) setRotation({ attention: s.attention, overdue: s.overdue });
      })
      .catch(() => {});
    return () => {
      alive = false;
    };
  }, [pathname]);

  useEffect(() => {
    const onKeyDown = (e: KeyboardEvent) => {
      if (matchesShortcut(e, appHotkeys.toggleSidebar)) {
        e.preventDefault();
        toggleSidebar();
      } else if (matchesShortcut(e, appHotkeys.commandPalette)) {
        e.preventDefault();
        setSearchOpen(true);
      }
    };
    window.addEventListener("keydown", onKeyDown);
    return () => window.removeEventListener("keydown", onKeyDown);
  }, [appHotkeys.toggleSidebar, appHotkeys.commandPalette]);

  const [clipAlert, setClipAlert] = useState<{
    id: string;
    kind: string;
    preview: string;
    autoClearSeconds: number;
    cleared: boolean;
  } | null>(null);

  useEffect(() => {
    let unlisten: (() => void) | undefined;
    void listen<typeof clipAlert>("clipboard-guard-alert", (event) => {
      setClipAlert(event.payload ?? null);
    }).then((fn) => {
      unlisten = fn;
    });
    return () => {
      unlisten?.();
    };
  }, []);

  const toggleSection = (title: string) => {
    setCollapsedSections((prev) => {
      const next = { ...prev, [title]: !prev[title] };
      try {
        localStorage.setItem("yecrypt:sidebar-collapsed", JSON.stringify(next));
      } catch {
        // ignore storage errors
      }
      return next;
    });
  };

  useEffect(() => {
    const parentSection = navSections.find(
      (s) => s.title && s.items.some((item) => item.to === pathname)
    );
    if (parentSection?.title && collapsedSections[parentSection.title]) {
      setCollapsedSections((prev) => {
        const next = { ...prev, [parentSection.title!]: false };
        try {
          localStorage.setItem("yecrypt:sidebar-collapsed", JSON.stringify(next));
        } catch {
          // ignore
        }
        return next;
      });
    }
  }, [pathname]);

  useEffect(() => {
    let active = true;
    const refreshCounts = () => {
      Promise.all([
        api.listPasswordMetadata().catch(() => []),
        api.listEnvMetadata().catch(() => []),
        api.listOtpCodes().catch(() => []),
      ]).then(([pws, envs, otps]) => {
        if (active) {
          setVaultCounts({
            passwords: pws.length,
            envs: envs.length,
            totp: otps.length,
          });
        }
      });
    };
    refreshCounts();
    const timer = window.setInterval(refreshCounts, 4000);
    return () => {
      active = false;
      window.clearInterval(timer);
    };
  }, [pathname]);

  let activeSection: string | null = null;
  let activeLabel = "Dashboard";

  for (const section of navSections) {
    for (const item of section.items) {
      if (item.to === pathname) {
        activeSection = section.title;
        activeLabel = item.label;
      }
    }
  }
  if (pathname === "/settings") {
    activeSection = "System";
    activeLabel = "Settings";
  } else if (pathname === "/trash") {
    activeSection = "System";
    activeLabel = "Trash";
  } else if (pathname === "/about") {
    activeSection = "System";
    activeLabel = "About";
  }

  const visibleSections = navSections;

  return (
    <div className="flex h-screen w-screen overflow-hidden bg-black text-zinc-100">
      {searchOpen && (
        <ToolSearchModal
          actions={[
            {
              id: "lock",
              label: "Lock now",
              hint: "Ctrl+Shift+L",
              keywords: "bloquear travar lock panic",
              icon: Lock,
              run: onLockNow,
            },
            {
              id: "generate",
              label: "Generate password",
              keywords: "gerar senha password passphrase diceware",
              icon: Dices,
              run: () => setGeneratorOpen(true),
            },
            {
              id: "blur",
              label: manualPrivacy ? "Turn off Privacy Blur" : "Turn on Privacy Blur",
              keywords: "privacy blur ativar desativar privacidade borrar",
              icon: manualPrivacy ? Eye : EyeOff,
              run: toggleManualPrivacy,
            },
            {
              id: "guest",
              label: readOnly ? "Read-only mode is on (open settings)" : "Enter read-only (guest) mode",
              keywords: "somente leitura convidado guest read only visitante",
              icon: Eye,
              run: () => {
                if (readOnly) {
                  navigate("/settings");
                  return;
                }
                void api.setReadOnly(true).then(() => {
                  window.dispatchEvent(new CustomEvent("yecrypt://read-only", { detail: true }));
                });
              },
            },
            {
              id: "note",
              label: "New secure note",
              keywords: "nova nota note criar new",
              icon: FilePlus2,
              run: () => navigate("/notes?new=1"),
            },
          ]}
          onClose={() => setSearchOpen(false)}
          onSelect={(to) => {
            setSearchOpen(false);
            navigate(to);
          }}
        />
      )}
      <GlobalFileDrop disabled={locked} />
      <PasswordGeneratorModal
        open={generatorOpen}
        onClose={() => setGeneratorOpen(false)}
        onUseSecret={(secret) => {
          setGeneratorOpen(false);
          void navigator.clipboard
            .writeText(secret)
            .then(() => scheduleClipboardClear(secret, getClipboardSeconds("password")))
            .catch(() => {});
        }}
      />
      {tip && sidebarHidden && (
        <div
          role="tooltip"
          style={{ top: tip.top, left: tip.left }}
          className="pointer-events-none fixed z-160 -translate-y-1/2 whitespace-pre rounded-lg border border-zinc-800 bg-[#09090d] px-2.5 py-1.5 text-xs font-medium text-zinc-100 shadow-xl shadow-black/60 ring-1 ring-cyan-500/20"
        >
          {tip.label}
        </div>
      )}
      {/* Sidebar */}
      <aside
        className={`flex shrink-0 flex-col border-r border-zinc-800/70 bg-[#070709] backdrop-blur-xl transition-[width] duration-200 ${
          sidebarHidden ? "w-16" : "w-72"
        }`}
      >
        <div className="mb-2 flex items-center justify-center px-5 pt-4 pb-1">
          <img
            src={sidebarHidden ? brand.iconSrc : brand.logoSrc}
            alt="YeCrypt"
            className={`select-none object-contain ${
              sidebarHidden ? "h-8 w-8" : "h-auto w-32"
            }`}
          />
        </div>

        <div className="px-3 pb-2">
          <button
            type="button"
            onClick={() => {
              hideTip();
              setSearchOpen(true);
            }}
            onMouseEnter={sidebarHidden ? showTip("Search tools  Ctrl+K") : undefined}
            onMouseLeave={hideTip}
            onFocus={sidebarHidden ? showTip("Search tools  Ctrl+K") : undefined}
            onBlur={hideTip}
            aria-label="Search tools"
            className={`flex w-full items-center rounded-xl border border-zinc-800/80 bg-black/70 py-1.5 text-xs text-zinc-500 transition hover:border-zinc-700 hover:text-zinc-200 focus:border-cyan-500/60 focus:outline-none ${
              sidebarHidden ? "justify-center" : "gap-2 px-3"
            }`}
          >
            <Search className="h-3.5 w-3.5 shrink-0" />
            {!sidebarHidden && (
              <>
                <span className="flex-1 text-left">Search tools...</span>
                <kbd className="rounded-md border border-zinc-800 bg-zinc-900 px-1.5 py-0.5 text-[10px] font-medium text-zinc-500">
                  {appHotkeys.commandPalette}
                </kbd>
              </>
            )}
          </button>
        </div>

        {/* Fixed top quick row: Dashboard - Settings - Trash - About */}
        <div
          className={`px-3 pb-2 ${
            sidebarHidden ? "flex flex-col gap-1" : "flex items-center gap-1"
          }`}
        >
          <NavLink
            to="/"
            end
            onMouseEnter={showTip("Dashboard")}
            onFocus={showTip("Dashboard")}
            onMouseLeave={hideTip}
            onBlur={hideTip}
            onClick={hideTip}
            aria-label="Dashboard"
            title="Dashboard"
            className={({ isActive }) =>
              `flex flex-1 items-center justify-center rounded-lg py-1.5 transition-all ${
                isActive
                  ? "bg-linear-to-r from-cyan-500/15 to-indigo-500/15 text-cyan-300 ring-1 ring-cyan-500/25"
                  : "text-zinc-500 hover:bg-zinc-900/70 hover:text-zinc-200"
              }`
            }
          >
            <LayoutDashboard className="h-3.5 w-3.5 shrink-0" />
          </NavLink>
          <NavLink
            to="/settings"
            onMouseEnter={showTip("Settings")}
            onFocus={showTip("Settings")}
            onMouseLeave={hideTip}
            onBlur={hideTip}
            onClick={hideTip}
            aria-label="Settings"
            title="Settings"
            className={({ isActive }) =>
              `flex flex-1 items-center justify-center rounded-lg py-1.5 transition-all ${
                isActive
                  ? "bg-linear-to-r from-cyan-500/15 to-indigo-500/15 text-cyan-300 ring-1 ring-cyan-500/25"
                  : "text-zinc-500 hover:bg-zinc-900/70 hover:text-zinc-200"
              }`
            }
          >
            <Settings className="h-3.5 w-3.5 shrink-0" />
          </NavLink>
          <NavLink
            to="/trash"
            onMouseEnter={showTip("Trash")}
            onFocus={showTip("Trash")}
            onMouseLeave={hideTip}
            onBlur={hideTip}
            onClick={hideTip}
            aria-label="Trash"
            title="Trash"
            className={({ isActive }) =>
              `flex flex-1 items-center justify-center rounded-lg py-1.5 transition-all ${
                isActive
                  ? "bg-linear-to-r from-cyan-500/15 to-indigo-500/15 text-cyan-300 ring-1 ring-cyan-500/25"
                  : "text-zinc-500 hover:bg-zinc-900/70 hover:text-zinc-200"
              }`
            }
          >
            <Trash2 className="h-3.5 w-3.5 shrink-0" />
          </NavLink>
          <NavLink
            to="/about"
            onMouseEnter={showTip("About")}
            onFocus={showTip("About")}
            onMouseLeave={hideTip}
            onBlur={hideTip}
            onClick={hideTip}
            aria-label="About"
            title="About"
            className={({ isActive }) =>
              `flex flex-1 items-center justify-center rounded-lg py-1.5 transition-all ${
                isActive
                  ? "bg-linear-to-r from-cyan-500/15 to-indigo-500/15 text-cyan-300 ring-1 ring-cyan-500/25"
                  : "text-zinc-500 hover:bg-zinc-900/70 hover:text-zinc-200"
              }`
            }
          >
            <Info className="h-3.5 w-3.5 shrink-0" />
          </NavLink>
        </div>
        <div className="mx-3 h-px bg-zinc-800/80 shadow-[0_2px_10px_rgba(0,0,0,0.85)]" />

        <nav
          className={`flex-1 space-y-3 overflow-y-auto overflow-x-hidden px-3 py-2 ${
            sidebarHidden ? "scrollbar-none [&::-webkit-scrollbar]:hidden" : ""
          }`}
          onScroll={hideTip}
        >
          {visibleSections.length === 0 ? (
            <p className="px-3 py-4 text-center text-xs text-zinc-500">
              No matching tools.
            </p>
          ) : (
            visibleSections.map((section, idx) => {
              const isCollapsed = sidebarHidden
                ? false
                : Boolean(section.title && collapsedSections[section.title]);
            return (
              <div
                key={section.title ?? `section-${idx}`}
                className={
                  section.divider || (sidebarHidden && idx > 0)
                    ? "border-t border-zinc-800/70 pt-3"
                    : ""
                }
              >
                {section.title && !sidebarHidden && (
                  <button
                    type="button"
                    onClick={() => toggleSection(section.title!)}
                    aria-expanded={!isCollapsed}
                    className="mb-1 flex w-full items-center justify-between rounded-lg px-3.5 py-1 text-[10px] font-semibold uppercase tracking-wider text-zinc-500 transition hover:bg-zinc-900/60 hover:text-zinc-300"
                  >
                    <span className="truncate whitespace-nowrap">{section.title}</span>
                    <span className="flex items-center gap-1.5">
                      <span className="rounded-full bg-zinc-800/80 px-1.5 py-0.5 font-mono text-[10px] font-medium text-zinc-400">
                        {section.items.length}
                      </span>
                      <ChevronDown
                        className={`h-3.5 w-3.5 transition-transform duration-150 ${
                          isCollapsed ? "-rotate-90" : ""
                        }`}
                      />
                    </span>
                  </button>
                )}
                {!isCollapsed && (
                  <div className="space-y-0.5">
                    {section.items.map((item) => {
                      const Icon = item.icon;
                      return (
                        <NavLink
                          key={item.to}
                          to={item.to}
                          end={item.end}
                          onMouseEnter={sidebarHidden ? showTip(item.label) : undefined}
                          onFocus={sidebarHidden ? showTip(item.label) : undefined}
                          onMouseLeave={hideTip}
                          onBlur={hideTip}
                          onClick={hideTip}
                          aria-label={sidebarHidden ? item.label : undefined}
                          className={({ isActive }) =>
                            `flex items-center rounded-xl py-2 text-sm font-medium transition-all ${
                              sidebarHidden ? "justify-center px-0" : "gap-3 px-3.5"
                            } ${
                              isActive
                                ? "bg-linear-to-r from-cyan-500/15 to-indigo-500/15 text-cyan-300 shadow-inner ring-1 ring-cyan-500/30"
                                : "text-zinc-400 hover:bg-zinc-900/80 hover:text-zinc-100"
                            }`
                          }
                        >
                          <span className="relative flex shrink-0">
                            <Icon className="h-4 w-4" />
                            {item.to === "/rotation" && rotation.attention > 0 && sidebarHidden && (
                              <span
                                className={`absolute -right-1 -top-1 h-2 w-2 rounded-full ${
                                  rotation.overdue > 0 ? "bg-rose-500" : "bg-amber-400"
                                }`}
                              />
                            )}
                          </span>
                          {!sidebarHidden && <span className="flex-1">{item.label}</span>}
                          {!sidebarHidden && item.to === "/rotation" && rotation.attention > 0 && (
                            <span
                              className={`rounded-full px-1.5 py-0.5 text-[10px] font-bold leading-none ${
                                rotation.overdue > 0
                                  ? "bg-rose-500/20 text-rose-300"
                                  : "bg-amber-400/20 text-amber-300"
                              }`}
                            >
                              {rotation.attention}
                            </span>
                          )}
                        </NavLink>
                      );
                    })}
                  </div>
                )}
              </div>
            );
          })
          )}
        </nav>
      </aside>

      {/* Main Column: Top Header + Content */}
      <div className="flex min-w-0 flex-1 flex-col overflow-hidden">
        <header className="relative z-40 flex h-14 shrink-0 items-center justify-between bg-[#070709]/90 px-6 backdrop-blur-xl">
          <div className="flex items-center gap-2 text-xs">
            <button
              type="button"
              onClick={toggleSidebar}
              title={`${sidebarHidden ? "Expand" : "Collapse"} sidebar (Ctrl+B)`}
              aria-label={sidebarHidden ? "Expand sidebar" : "Collapse sidebar"}
              aria-pressed={sidebarHidden}
              className="mr-1 rounded-lg p-1.5 text-zinc-400 transition hover:bg-zinc-900 hover:text-cyan-300"
            >
              {sidebarHidden ? (
                <PanelLeftOpen className="h-4 w-4" />
              ) : (
                <PanelLeftClose className="h-4 w-4" />
              )}
            </button>
            {activeSection && (
              <>
                <span className="font-medium text-zinc-500">{activeSection}</span>
                <ChevronRight className="h-3.5 w-3.5 text-zinc-600" />
              </>
            )}
            <span className="text-sm font-semibold text-white">{activeLabel}</span>
          </div>

          <div className="flex items-center gap-2.5">
            <div className="hidden items-center gap-1 rounded-xl border border-zinc-800/80 bg-zinc-950/90 px-2 py-1 text-[11px] font-medium lg:inline-flex">
              <button
                type="button"
                onClick={() => navigate("/passwords")}
                title="Stored Passwords"
                className="inline-flex items-center gap-1 rounded-lg px-2 py-0.5 text-zinc-300 transition hover:bg-zinc-900 hover:text-cyan-300"
              >
                <LockKeyhole className="h-3 w-3 text-cyan-400" />
                <span className="font-mono font-semibold text-white">{vaultCounts.passwords}</span>
                <span className="text-zinc-500">PW</span>
              </button>
              <span className="text-zinc-800">·</span>
              <button
                type="button"
                onClick={() => navigate("/env")}
                title="Stored .env Projects"
                className="inline-flex items-center gap-1 rounded-lg px-2 py-0.5 text-zinc-300 transition hover:bg-zinc-900 hover:text-cyan-300"
              >
                <FileCode2 className="h-3 w-3 text-indigo-400" />
                <span className="font-mono font-semibold text-white">{vaultCounts.envs}</span>
                <span className="text-zinc-500">Env</span>
              </button>
              <span className="text-zinc-800">·</span>
              <button
                type="button"
                onClick={() => navigate("/authenticator")}
                title="TOTP / HOTP Accounts"
                className="inline-flex items-center gap-1 rounded-lg px-2 py-0.5 text-zinc-300 transition hover:bg-zinc-900 hover:text-emerald-300"
              >
                <ShieldCheck className="h-3 w-3 text-emerald-400" />
                <span className="font-mono font-semibold text-white">{vaultCounts.totp}</span>
                <span className="text-zinc-500">TOTP</span>
              </button>
            </div>
            <button
              type="button"
              data-screen-share-toggle="true"
              onClick={() => toggleScreenShareGuard()}
              aria-label="Screen-Share Guard"
              title={`Screen-Share Guard (${screenShareGuard ? "ON — Secrets Masked & Reveal/Copy Blocked" : "OFF"})`}
              className={`relative flex items-center justify-center rounded-lg border p-1.5 transition ${
                screenShareGuard
                  ? "border-rose-500/45 bg-rose-500/15 text-rose-300"
                  : "border-zinc-800/80 bg-zinc-950/90 text-zinc-400 hover:border-zinc-700 hover:text-zinc-200"
              }`}
            >
              {screenShareGuard ? (
                <ScreenShareOff className="h-3.5 w-3.5" />
              ) : (
                <ScreenShare className="h-3.5 w-3.5" />
              )}
            </button>
            <button
              type="button"
              onClick={toggleManualPrivacy}
              aria-label="Privacy Blur"
              title={`Privacy Screen Blur (${manualPrivacy ? "ON" : "OFF"})`}
              className={`relative flex items-center justify-center rounded-lg border p-1.5 transition ${
                manualPrivacy
                  ? "border-cyan-500/35 bg-cyan-500/10 text-cyan-300"
                  : "border-zinc-800/80 bg-zinc-950/90 text-zinc-400 hover:border-zinc-700 hover:text-zinc-200"
              }`}
            >
              {privacyBlur ? (
                <EyeOff className="h-3.5 w-3.5" />
              ) : (
                <Eye className="h-3.5 w-3.5" />
              )}
            </button>
            {lockEnabled && (
              <button
                type="button"
                onClick={onLockNow}
                aria-label="Lock"
                title={`Panic Lock & Clear Clipboard (${appHotkeys.inAppPanic})`}
                className="relative flex items-center justify-center rounded-lg border border-zinc-800/80 bg-zinc-950/90 p-1.5 text-zinc-400 transition hover:border-zinc-700 hover:text-zinc-200"
              >
                <Lock className="h-3.5 w-3.5" />
              </button>
            )}
            <NotificationCenter />
            <StatusCenter />
          </div>
        </header>

        {screenShareGuard && (
          <div className="flex items-center justify-between gap-3 border-b border-rose-500/30 bg-rose-500/10 px-6 py-2 text-xs text-rose-100">
            <span className="flex items-center gap-2">
              <ScreenShareOff className="h-3.5 w-3.5 text-rose-300" />
              <span>
                <strong>Screen-Share Guard Active:</strong> secrets, TOTP codes, IPs, paths, and
                Reveal/Copy actions are masked.
              </span>
              {shareBlockMsg && (
                <span className="rounded bg-rose-500/20 px-2 py-0.5 text-[11px] font-semibold text-rose-200">
                  {shareBlockMsg}
                </span>
              )}
            </span>
            <button
              type="button"
              data-screen-share-toggle="true"
              onClick={() => toggleScreenShareGuard()}
              className="rounded-md border border-rose-500/40 px-2.5 py-1 font-medium text-rose-100 hover:bg-rose-500/15"
            >
              Turn off
            </button>
          </div>
        )}

        {readOnly && (
          <div className="flex items-center justify-between gap-3 border-b border-amber-500/30 bg-amber-500/10 px-6 py-2 text-xs text-amber-100">
            <span className="flex items-center gap-2">
              <Eye className="h-3.5 w-3.5 text-amber-300" />
              Read-only mode: you can look, but changes, exports and backups are disabled.
            </span>
            <button
              type="button"
              onClick={() => navigate("/settings")}
              className="rounded-md border border-amber-500/40 px-2.5 py-1 font-medium text-amber-100 hover:bg-amber-500/15"
            >
              Turn off…
            </button>
          </div>
        )}
        <main className="flex-1 overflow-y-auto bg-[radial-gradient(ellipse_at_top_right,var(--tw-gradient-stops))] from-indigo-950/15 via-black to-black p-6 lg:p-8">
          <div className="mx-auto max-w-5xl">
            <Suspense fallback={null}>
              <Outlet />
            </Suspense>
          </div>
        </main>
      </div>
      {clipAlert && (
        <div className="fixed bottom-4 right-4 z-50 max-w-sm rounded-2xl border border-amber-500/40 bg-[#0d0d14]/95 p-4 text-xs shadow-2xl backdrop-blur">
          <p className="font-semibold text-amber-200">
            Clipboard Guard: {clipAlert.kind}
          </p>
          <p className="mt-1 font-mono text-[11px] text-zinc-400">
            {clipAlert.preview}
            {clipAlert.cleared
              ? " (cleared from clipboard)"
              : clipAlert.autoClearSeconds > 0
                ? ` · auto-clears in ${clipAlert.autoClearSeconds}s`
                : ""}
          </p>
          <div className="mt-3 flex flex-wrap gap-2">
            <button
              type="button"
              onClick={async () => {
                const taken = await api.clipboardGuardTakePendingSecret().catch(() => null);
                if (taken) {
                  sessionStorage.setItem(
                    "yec_clipboard_guard_draft",
                    JSON.stringify({ kind: taken[0], secret: taken[1] })
                  );
                }
                setClipAlert(null);
                navigate("/api-keys");
                window.dispatchEvent(new CustomEvent("yec:clipboard-guard-draft"));
              }}
              className="rounded-lg bg-cyan-400 px-3 py-1.5 font-semibold text-black hover:brightness-110"
            >
              Save to Vault
            </button>
            <button
              type="button"
              onClick={() => {
                void api.clipboardGuardDismiss(true);
                setClipAlert(null);
              }}
              className="rounded-lg border border-zinc-700 bg-zinc-900 px-3 py-1.5 text-zinc-200 hover:bg-zinc-800"
            >
              Clear & Dismiss
            </button>
          </div>
        </div>
      )}
    </div>
  );
}

interface SearchEntry {
  to: string;
  label: string;
  section: string;
  icon: LucideIcon;
}

const searchEntries: SearchEntry[] = [
  ...navSections.flatMap((section) =>
    section.items.map((item) => ({
      to: item.to,
      label: item.label,
      section: section.title ?? "General",
      icon: item.icon,
    }))
  ),
];

interface PaletteAction {
  id: string;
  label: string;
  hint?: string;
  keywords: string;
  icon: LucideIcon;
  run: () => void;
}

type PaletteRow =
  | { kind: "action"; key: string; label: string; section: string; icon: LucideIcon; action: PaletteAction }
  | { kind: "tool"; key: string; label: string; section: string; icon: LucideIcon; to: string };

function ToolSearchModal({
  actions,
  onClose,
  onSelect,
}: {
  actions: PaletteAction[];
  onClose: () => void;
  onSelect: (to: string) => void;
}) {
  const [query, setQuery] = useState("");
  const [active, setActive] = useState(0);
  const inputRef = useRef<HTMLInputElement | null>(null);
  const listRef = useRef<HTMLDivElement | null>(null);

  const q = query.trim().toLowerCase();
  const actionRows: PaletteRow[] = actions
    .filter((a) => !q || `${a.label} ${a.keywords}`.toLowerCase().includes(q))
    .map((a) => ({
      kind: "action",
      key: `action:${a.id}`,
      label: a.label,
      section: a.hint ?? "Action",
      icon: a.icon,
      action: a,
    }));
  const toolRows: PaletteRow[] = (
    q
      ? searchEntries.filter(
          (e) => e.label.toLowerCase().includes(q) || e.section.toLowerCase().includes(q)
        )
      : searchEntries
  ).map((e) => ({
    kind: "tool",
    key: e.to,
    label: e.label,
    section: e.section,
    icon: e.icon,
    to: e.to,
  }));
  const results = [...actionRows, ...toolRows];

  const choose = (row: PaletteRow) => {
    if (row.kind === "tool") {
      onSelect(row.to);
    } else {
      onClose();
      row.action.run();
    }
  };

  useEffect(() => {
    inputRef.current?.focus();
  }, []);

  useEffect(() => {
    setActive(0);
  }, [query]);

  useEffect(() => {
    listRef.current
      ?.querySelector<HTMLElement>(`[data-index="${active}"]`)
      ?.scrollIntoView({ block: "nearest" });
  }, [active]);

  const onKeyDown = (e: React.KeyboardEvent) => {
    if (e.key === "Escape") {
      e.preventDefault();
      onClose();
    } else if (e.key === "ArrowDown") {
      e.preventDefault();
      if (results.length) setActive((i) => (i + 1) % results.length);
    } else if (e.key === "ArrowUp") {
      e.preventDefault();
      if (results.length) setActive((i) => (i - 1 + results.length) % results.length);
    } else if (e.key === "Enter") {
      e.preventDefault();
      const hit = results[active];
      if (hit) choose(hit);
    }
  };

  return (
    <div
      className="fixed inset-0 z-150 flex items-start justify-center bg-black/70 px-4 pt-[12vh] backdrop-blur-sm"
      onMouseDown={(e) => {
        if (e.target === e.currentTarget) onClose();
      }}
    >
      <div
        role="dialog"
        aria-modal="true"
        aria-label="Command palette"
        onKeyDown={onKeyDown}
        className="w-full max-w-lg overflow-hidden rounded-2xl border border-zinc-800 bg-[#09090d] shadow-2xl shadow-black/70"
      >
        <div className="flex items-center gap-2.5 border-b border-zinc-800/70 px-4 py-3">
          <Search className="h-4 w-4 shrink-0 text-zinc-500" />
          <input
            ref={inputRef}
            type="text"
            value={query}
            onChange={(e) => setQuery(e.target.value)}
            placeholder="Search tools or run an action..."
            className="min-w-0 flex-1 bg-transparent text-sm text-zinc-100 placeholder:text-zinc-500 focus:outline-none"
          />
          <kbd className="rounded-md border border-zinc-800 bg-zinc-900 px-1.5 py-0.5 text-[10px] font-medium text-zinc-500">
            Esc
          </kbd>
        </div>

        <div ref={listRef} className="max-h-80 overflow-y-auto p-1.5">
          {results.length === 0 ? (
            <p className="px-3 py-6 text-center text-xs text-zinc-500">No matching tools or actions.</p>
          ) : (
            results.map((entry, i) => {
              const Icon = entry.icon;
              return (
                <button
                  key={entry.key}
                  type="button"
                  data-index={i}
                  onMouseEnter={() => setActive(i)}
                  onClick={() => choose(entry)}
                  className={`flex w-full items-center gap-3 rounded-xl px-3 py-2 text-left text-sm transition-colors ${
                    i === active
                      ? "bg-cyan-500/10 text-cyan-200 ring-1 ring-cyan-500/30"
                      : "text-zinc-300"
                  }`}
                >
                  <Icon
                    className={`h-4 w-4 shrink-0 ${i === active ? "text-cyan-400" : "text-zinc-500"}`}
                  />
                  <span className="min-w-0 flex-1 truncate font-medium">{entry.label}</span>
                  <span className="shrink-0 text-[10px] uppercase tracking-wider text-zinc-500">
                    {entry.section}
                  </span>
                </button>
              );
            })
          )}
        </div>
      </div>
    </div>
  );
}
