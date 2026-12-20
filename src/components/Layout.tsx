import { Suspense, useEffect, useRef, useState } from "react";
import { NavLink, Outlet, useLocation, useNavigate } from "react-router";
import type { LucideIcon } from "lucide-react";
import {
  Activity,
  ArrowLeftRight,
  CalendarClock,
  FileSearch,
  ScanEye,
  Binary,
  Network,
  BrushCleaning,
  Dices,
  FilePlus2,
  ChevronDown,
  ChevronRight,
  Cloud,
  CreditCard,
  Eraser,
  Eye,
  EyeOff,
  FileCode2,
  FileSignature,
  Flame,
  FolderCheck,
  FolderCog,
  HardDrive,
  Hash,
  HeartPulse,
  History,
  Info,
  KeyRound,
  LayoutDashboard,
  Lock,
  LockKeyhole,
  MessageSquareLock,
  PanelLeftClose,
  PanelLeftOpen,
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
import yecryptIcon from "../assets/yecrypt-icon.png";
import yecryptLogo from "../assets/yecrypt-logo.png";
import { useVaultSession } from "../lib/session";
import { matchesShortcut, useAppHotkeys } from "../lib/hotkeys";
import { api } from "../lib/tauri";
import { StatusCenter } from "./StatusCenter";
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
    title: null,
    items: [{ to: "/", label: "Dashboard", icon: LayoutDashboard, end: true }],
  },
  {
    title: "System",
    items: [
      { to: "/settings", label: "Settings", icon: Settings },
      { to: "/trash", label: "Trash", icon: Trash2 },
      { to: "/about", label: "About", icon: Info },
    ],
  },
  {
    title: "Core Crypto",
    items: [
      { to: "/encrypt", label: "Encrypt", icon: Lock },
      { to: "/decrypt", label: "Decrypt", icon: Unlock },
      { to: "/text", label: "Text Messages", icon: MessageSquareLock },
      { to: "/watch", label: "Watch Folder", icon: FolderCog },
      { to: "/signatures", label: "Signatures", icon: FileSignature },
      { to: "/manifest", label: "Folder Snapshots", icon: FolderCheck },
    ],
  },
  {
    title: "Vault & Secrets",
    items: [
      { to: "/keys", label: "PQC Key Vault", icon: KeyRound },
      { to: "/passwords", label: "Password Vault", icon: LockKeyhole },
      { to: "/vault-items", label: "Cards, IDs & Keys", icon: CreditCard },
      { to: "/authenticator", label: "Authenticator (2FA)", icon: ShieldCheck },
      { to: "/notes", label: "Secure Notes", icon: StickyNote },
      { to: "/files", label: "Encrypted Files", icon: FileKey },
      { to: "/transfer", label: "Import & Export", icon: ArrowLeftRight },
    ],
  },
  {
    title: "Sync & Sharing",
    items: [
      { to: "/shamir", label: "Secret Sharing", icon: Split },
      { to: "/contacts", label: "Contacts & Sharing", icon: Users },
      { to: "/cloud", label: "Cloud Sync", icon: Cloud },
      { to: "/lan-sync", label: "Direct Sync", icon: Wifi },
    ],
  },
  {
    title: "Developer Tools",
    items: [
      { to: "/env", label: "Env Variables", icon: FileCode2 },
      { to: "/code-scan", label: "Code Scanner", icon: Code2 },
      { to: "/vuln-scan", label: "Dependency Scanner", icon: PackageSearch },
      { to: "/ssh", label: "SSH Keys", icon: Terminal },
    ],
  },
  {
    title: "Privacy & Stealth",
    items: [
      { to: "/stego", label: "Steganography", icon: EyeOff },
      { to: "/disks", label: "Hidden Disks", icon: HardDrive },
      { to: "/metadata", label: "Metadata Stripper", icon: Eraser },
      { to: "/traces", label: "OS Trace Cleaner", icon: BrushCleaning },
      { to: "/shredder", label: "Shredder", icon: Flame },
    ],
  },
  {
    title: "Utilities",
    items: [
      { to: "/hashes", label: "File Hashes", icon: Hash },
      { to: "/split", label: "Split / Merge", icon: Scissors },
      { to: "/inspect", label: "File Inspector", icon: Binary },
      { to: "/ports", label: "Port Monitor", icon: Network },
    ],
  },
  {
    title: "Audit",
    items: [
      { to: "/audit", label: "Security Audit", icon: Activity },
      { to: "/health", label: "Password Health", icon: HeartPulse },
      { to: "/rotation", label: "Rotation Reminders", icon: CalendarClock },
      { to: "/checker", label: "Password Checker", icon: ShieldQuestion },
      { to: "/access", label: "Access Report", icon: ScanEye },
      { to: "/integrity", label: "Vault Integrity", icon: FileSearch },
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
  const [menuOpen, setMenuOpen] = useState(false);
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
  const menuRef = useRef<HTMLDivElement | null>(null);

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
    setMenuOpen(false);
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

  useEffect(() => {
    if (!menuOpen) return;
    const onPointerDown = (e: MouseEvent) => {
      if (menuRef.current && !menuRef.current.contains(e.target as Node)) {
        setMenuOpen(false);
      }
    };
    const onKeyDown = (e: KeyboardEvent) => {
      if (e.key === "Escape") setMenuOpen(false);
    };
    document.addEventListener("mousedown", onPointerDown);
    window.addEventListener("keydown", onKeyDown);
    return () => {
      document.removeEventListener("mousedown", onPointerDown);
      window.removeEventListener("keydown", onKeyDown);
    };
  }, [menuOpen]);
  let activeSection: string | null = null;
  let activeLabel = "Dashboard";
  let ActiveIcon: LucideIcon = LayoutDashboard;

  for (const section of navSections) {
    for (const item of section.items) {
      if (item.to === pathname) {
        activeSection = section.title;
        activeLabel = item.label;
        ActiveIcon = item.icon;
      }
    }
  }
  if (pathname === "/settings") {
    activeSection = "System";
    activeLabel = "Settings";
    ActiveIcon = Settings;
  } else if (pathname === "/about") {
    activeSection = "System";
    activeLabel = "About";
    ActiveIcon = Info;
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
          sidebarHidden ? "w-16" : "w-64"
        }`}
      >
        <div className="mb-2 flex items-center justify-center px-5 pt-4 pb-1">
          <img
            src={sidebarHidden ? yecryptIcon : yecryptLogo}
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
                    <span>{section.title}</span>
                    <ChevronDown
                      className={`h-3.5 w-3.5 transition-transform duration-150 ${
                        isCollapsed ? "-rotate-90" : ""
                      }`}
                    />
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
            <ActiveIcon className="h-4 w-4 text-cyan-400" />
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
            {lockEnabled && (
              <button
                type="button"
                onClick={onLockNow}
                title="Panic Lock & Clear Clipboard (Ctrl+Shift+L)"
                className="inline-flex items-center gap-1.5 rounded-xl border border-zinc-800 bg-zinc-900 px-3 py-1.5 text-xs font-medium text-cyan-300 transition hover:border-cyan-500/40"
              >
                <Lock className="h-3.5 w-3.5" />
                <span>Lock</span>
              </button>
            )}
            <StatusCenter />
            <div ref={menuRef} className="relative ml-1">
              <button
                type="button"
                onClick={() => setMenuOpen((v) => !v)}
                title="YeCrypt Menu"
                className={`flex items-center justify-center rounded-xl border p-1 transition ${
                  menuOpen
                    ? "border-cyan-500/40 bg-cyan-500/10"
                    : "border-transparent hover:border-zinc-800 hover:bg-zinc-900"
                }`}
              >
                <img
                  src={yecryptIcon}
                  alt="YeCrypt"
                  className="h-7 w-7 select-none object-contain"
                />
              </button>

              {menuOpen && (
                <div className="absolute right-0 mt-2 w-56 overflow-hidden rounded-2xl border border-zinc-800 bg-[#09090d] p-1.5 shadow-2xl">
                  <div className="border-b border-zinc-800/70 px-3 py-2">
                    <p className="text-xs font-semibold text-white">YeCrypt Vault</p>
                    <p className="text-[10px] text-zinc-500">Post-Quantum Suite v0.1.0</p>
                  </div>

                  <div className="py-1">
                    {[
                      { to: "/", label: "Dashboard", icon: LayoutDashboard },
                      { to: "/settings", label: "Settings", icon: Settings },
                      { to: "/about", label: "About YeCrypt", icon: Info },
                    ].map((item) => {
                      const ItemIcon = item.icon;
                      return (
                        <button
                          key={item.to}
                          type="button"
                          onClick={() => {
                            setMenuOpen(false);
                            navigate(item.to);
                          }}
                          className="flex w-full items-center gap-2.5 rounded-xl px-3 py-2 text-left text-xs font-medium text-zinc-300 transition hover:bg-zinc-900 hover:text-cyan-300"
                        >
                          <ItemIcon className="h-3.5 w-3.5 text-zinc-400" />
                          <span>{item.label}</span>
                        </button>
                      );
                    })}
                  </div>
                  <div className="border-t border-zinc-800/70 pt-1">
                    <button
                      type="button"
                      onClick={() => {
                        toggleManualPrivacy();
                      }}
                      title="Privacy Screen Blur — blurs 2FA codes, Secure Notes, and sensitive fields (also auto-triggers when window loses focus)"
                      className="flex w-full items-center justify-between rounded-xl px-3 py-2 text-left text-xs font-medium text-zinc-300 transition hover:bg-zinc-900 hover:text-cyan-300"
                    >
                      <span className="flex items-center gap-2.5">
                        {privacyBlur ? (
                          <EyeOff className="h-3.5 w-3.5 text-cyan-400" />
                        ) : (
                          <Eye className="h-3.5 w-3.5 text-zinc-400" />
                        )}
                        <span>Privacy Blur</span>
                      </span>
                      <span
                        className={`rounded-md px-1.5 py-0.5 text-[10px] font-semibold ${
                          manualPrivacy
                            ? "bg-cyan-500/20 text-cyan-300"
                            : "bg-zinc-800 text-zinc-500"
                        }`}
                      >
                        {manualPrivacy ? "ON" : "OFF"}
                      </span>
                    </button>
                  </div>
                </div>
              )}
            </div>
          </div>
        </header>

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
