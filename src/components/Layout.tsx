import { useEffect, useRef, useState } from "react";
import { NavLink, Outlet, useLocation, useNavigate } from "react-router";
import type { LucideIcon } from "lucide-react";
import {
  Activity,
  Binary,
  BrushCleaning,
  ChevronDown,
  ChevronRight,
  Cloud,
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
  History,
  Info,
  KeyRound,
  LayoutDashboard,
  Lock,
  LockKeyhole,
  MessageSquareLock,
  Scissors,
  Search,
  Settings,
  ShieldCheck,
  Split,
  StickyNote,
  Unlock,
  X,
} from "lucide-react";
import yecryptIcon from "../assets/yecrypt-icon.png";
import yecryptLogo from "../assets/yecrypt-logo.png";
import { useVaultSession } from "../lib/session";
import { api } from "../lib/tauri";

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
      { to: "/authenticator", label: "Authenticator (2FA)", icon: ShieldCheck },
      { to: "/notes", label: "Secure Notes", icon: StickyNote },
      { to: "/env", label: "Env Variables", icon: FileCode2 },
      { to: "/shamir", label: "Secret Sharing", icon: Split },
      { to: "/cloud", label: "Cloud Sync", icon: Cloud },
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
      { to: "/inspect", label: "Binary Inspector", icon: Binary },
    ],
  },
  {
    title: "Audit",
    items: [
      { to: "/audit", label: "Security Audit", icon: Activity },
      { to: "/history", label: "Audit History", icon: History },
    ],
  },
];

interface LayoutProps {
  lockEnabled: boolean;
  onLockNow: () => void;
}

export function Layout({ lockEnabled, onLockNow }: LayoutProps) {
  const { pathname } = useLocation();
  const navigate = useNavigate();
  const { manualPrivacy, privacyBlur, toggleManualPrivacy } = useVaultSession();
  const [menuOpen, setMenuOpen] = useState(false);
  const [sidebarQuery, setSidebarQuery] = useState("");
  const [vaultCounts, setVaultCounts] = useState({ passwords: 0, envs: 0, totp: 0 });
  const [collapsedSections, setCollapsedSections] = useState<Record<string, boolean>>(() => {
    try {
      const raw = localStorage.getItem("yecrypt:sidebar-collapsed");
      return raw ? (JSON.parse(raw) as Record<string, boolean>) : {};
    } catch {
      return {};
    }
  });
  const menuRef = useRef<HTMLDivElement | null>(null);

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

  const normalizedQuery = sidebarQuery.trim().toLowerCase();
  const visibleSections = normalizedQuery
    ? navSections
        .map((section) => {
          const sectionMatches =
            section.title?.toLowerCase().includes(normalizedQuery) ?? false;
          const items = sectionMatches
            ? section.items
            : section.items.filter((item) =>
                item.label.toLowerCase().includes(normalizedQuery)
              );
          return { ...section, items };
        })
        .filter((section) => section.items.length > 0)
    : navSections;

  return (
    <div className="flex h-screen w-screen overflow-hidden bg-black text-zinc-100">
      {/* Sidebar */}
      <aside className="flex w-64 shrink-0 flex-col border-r border-zinc-800/70 bg-[#070709] backdrop-blur-xl">
        <div className="mb-2 flex items-center justify-center px-5 pt-4 pb-1">
          <img
            src={yecryptLogo}
            alt="YeCrypt"
            className="h-auto w-32 select-none object-contain"
          />
        </div>

        <div className="px-3 pb-2">
          <div className="relative">
            <Search className="pointer-events-none absolute left-3 top-1/2 h-3.5 w-3.5 -translate-y-1/2 text-zinc-500" />
            <input
              type="text"
              value={sidebarQuery}
              onChange={(e) => setSidebarQuery(e.target.value)}
              onKeyDown={(e) => {
                if (e.key === "Escape") setSidebarQuery("");
              }}
              placeholder="Search tools..."
              className="w-full rounded-xl border border-zinc-800/80 bg-black/70 py-1.5 pl-8 pr-7 text-xs text-zinc-200 placeholder:text-zinc-500 focus:border-cyan-500/60 focus:outline-none"
            />
            {sidebarQuery && (
              <button
                type="button"
                onClick={() => setSidebarQuery("")}
                aria-label="Clear sidebar search"
                className="absolute right-2 top-1/2 -translate-y-1/2 rounded p-0.5 text-zinc-500 hover:text-zinc-200"
              >
                <X className="h-3 w-3" />
              </button>
            )}
          </div>
        </div>

        <nav className="flex-1 space-y-3 overflow-y-auto px-3 py-2">
          {visibleSections.length === 0 ? (
            <p className="px-3 py-4 text-center text-xs text-zinc-500">
              No matching tools.
            </p>
          ) : (
            visibleSections.map((section, idx) => {
              const isCollapsed = normalizedQuery
                ? false
                : Boolean(section.title && collapsedSections[section.title]);
            return (
              <div
                key={section.title ?? `section-${idx}`}
                className={
                  section.divider ? "border-t border-zinc-800/70 pt-3" : ""
                }
              >
                {section.title && (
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
                          className={({ isActive }) =>
                            `flex items-center gap-3 rounded-xl px-3.5 py-2 text-sm font-medium transition-all ${
                              isActive
                                ? "bg-linear-to-r from-cyan-500/15 to-indigo-500/15 text-cyan-300 shadow-inner ring-1 ring-cyan-500/30"
                                : "text-zinc-400 hover:bg-zinc-900/80 hover:text-zinc-100"
                            }`
                          }
                        >
                          <Icon className="h-4 w-4 shrink-0" />
                          <span>{item.label}</span>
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

        <main className="flex-1 overflow-y-auto bg-[radial-gradient(ellipse_at_top_right,var(--tw-gradient-stops))] from-indigo-950/15 via-black to-black p-6 lg:p-8">
          <div className="mx-auto max-w-5xl">
            <Outlet />
          </div>
        </main>
      </div>
    </div>
  );
}
