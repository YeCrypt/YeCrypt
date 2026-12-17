import { Link, NavLink, Outlet, useLocation } from "react-router";
import type { LucideIcon } from "lucide-react";
import {
  Activity,
  Binary,
  ChevronRight,
  Eraser,
  EyeOff,
  FileSignature,
  Flame,
  FolderCheck,
  FolderCog,
  Hash,
  History,
  Info,
  KeyRound,
  LayoutDashboard,
  Lock,
  MessageSquareLock,
  Scissors,
  Settings,
  ShieldCheck,
  Split,
  StickyNote,
  Unlock,
} from "lucide-react";
import yecryptIcon from "../assets/yecrypt-icon.png";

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
      { to: "/authenticator", label: "Authenticator (2FA)", icon: ShieldCheck },
      { to: "/notes", label: "Secure Notes", icon: StickyNote },
      { to: "/shamir", label: "Secret Sharing", icon: Split },
      { to: "/audit", label: "Security Audit", icon: Activity },
    ],
  },
  {
    title: "Privacy & Stealth",
    items: [
      { to: "/stego", label: "Steganography", icon: EyeOff },
      { to: "/metadata", label: "Metadata Stripper", icon: Eraser },
      { to: "/shredder", label: "Shredder", icon: Flame },
    ],
  },
  {
    title: "Utilities",
    items: [
      { to: "/hashes", label: "File Hashes", icon: Hash },
      { to: "/split", label: "Split / Merge", icon: Scissors },
      { to: "/inspect", label: "Binary Inspector", icon: Binary },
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

  return (
    <div className="flex h-screen w-screen overflow-hidden bg-black text-zinc-100">
      {/* Sidebar */}
      <aside className="flex w-64 shrink-0 flex-col border-r border-zinc-800/70 bg-[#070709] backdrop-blur-xl">

        <nav className="flex-1 space-y-3 overflow-y-auto px-3 py-4">
          {navSections.map((section, idx) => (
            <div
              key={section.title ?? `section-${idx}`}
              className={
                section.divider ? "border-t border-zinc-800/70 pt-3" : ""
              }
            >
              {section.title && (
                <p className="mb-1 px-3.5 text-[10px] font-semibold uppercase tracking-wider text-zinc-500">
                  {section.title}
                </p>
              )}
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
            </div>
          ))}
        </nav>
      </aside>

      {/* Main Column: Top Header + Content */}
      <div className="flex min-w-0 flex-1 flex-col overflow-hidden">
        <header className="flex h-14 shrink-0 items-center justify-between border-b border-zinc-800/70 bg-[#070709]/90 px-6 backdrop-blur-xl">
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
            <span
              title="ML-KEM-1024 (FIPS 203) + ML-DSA-87 (FIPS 204)"
              className="hidden items-center gap-1.5 rounded-full border border-cyan-500/25 bg-cyan-500/10 px-2.5 py-1 text-[11px] font-semibold tracking-wide text-cyan-300 md:inline-flex"
            >
              <span className="h-1.5 w-1.5 rounded-full bg-cyan-400 shadow-[0_0_8px_#22d3ee]" />
              NIST FIPS 203 · 204
            </span>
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
            <Link
              to="/settings"
              title="Security & Settings"
              className="rounded-xl border border-zinc-800 bg-zinc-900 p-1.5 text-zinc-400 transition hover:border-zinc-700 hover:text-white"
            >
              <Settings className="h-4 w-4" />
            </Link>
            <Link
              to="/about"
              title="About YeCrypt"
              className="rounded-xl border border-zinc-800 bg-zinc-900 p-1.5 text-zinc-400 transition hover:border-zinc-700 hover:text-white"
            >
              <Info className="h-4 w-4" />
            </Link>
            <Link
              to="/"
              title="YeCrypt Dashboard"
              className="ml-1 flex items-center justify-center rounded-xl p-0.5 transition hover:brightness-110"
            >
              <img
                src={yecryptIcon}
                alt="YeCrypt"
                className="h-7 w-7 select-none object-contain"
              />
            </Link>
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
