import { NavLink, Outlet } from "react-router";
import type { LucideIcon } from "lucide-react";
import {
  Binary,
  FileSignature,
  Flame,
  Hash,
  KeyRound,
  LayoutDashboard,
  Lock,
  Scissors,
  Settings,
  ShieldCheck,
  Split,
  StickyNote,
  Unlock,
} from "lucide-react";
import yecryptLogo from "../assets/yecrypt-logo.png";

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
      { to: "/signatures", label: "Signatures", icon: FileSignature },
    ],
  },
  {
    title: "Vault & Secrets",
    items: [
      { to: "/keys", label: "PQC Key Vault", icon: KeyRound },
      { to: "/authenticator", label: "Authenticator (2FA)", icon: ShieldCheck },
      { to: "/notes", label: "Secure Notes", icon: StickyNote },
      { to: "/shamir", label: "Secret Sharing", icon: Split },
    ],
  },
  {
    title: "Utilities",
    items: [
      { to: "/hashes", label: "File Hashes", icon: Hash },
      { to: "/split", label: "Split / Merge", icon: Scissors },
      { to: "/inspect", label: "Binary Inspector", icon: Binary },
      { to: "/shredder", label: "Shredder", icon: Flame },
    ],
  },
  {
    title: null,
    divider: true,
    items: [{ to: "/settings", label: "Settings", icon: Settings }],
  },
];

interface LayoutProps {
  lockEnabled: boolean;
  onLockNow: () => void;
}

export function Layout({ lockEnabled, onLockNow }: LayoutProps) {
  return (
    <div className="flex h-screen w-screen overflow-hidden bg-black text-zinc-100">
      {/* Sidebar */}
      <aside className="flex w-64 shrink-0 flex-col border-r border-zinc-800/70 bg-[#070709] backdrop-blur-xl">
        <div className="flex items-center justify-center border-b border-zinc-800/70 px-4 py-3.5">
          <img
            src={yecryptLogo}
            alt="YeCrypt — Post-Quantum Vault"
            className="h-auto w-full max-w-[128px] select-none object-contain"
          />
        </div>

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
                            ? "bg-gradient-to-r from-cyan-500/15 to-indigo-500/15 text-cyan-300 shadow-inner ring-1 ring-cyan-500/30"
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

        {lockEnabled && (
          <div className="m-3">
            <button
              type="button"
              onClick={onLockNow}
              title="Panic Lock & Clear Clipboard (Ctrl+Shift+L)"
              className="flex w-full items-center justify-center gap-2 rounded-xl border border-zinc-800 bg-zinc-900/90 px-3 py-2 text-xs font-semibold text-cyan-300 transition hover:border-cyan-500/40"
            >
              <Lock className="h-3.5 w-3.5" />
              <span>Lock Vault (Ctrl+Shift+L)</span>
            </button>
          </div>
        )}
      </aside>

      {/* Main Content */}
      <main className="flex-1 overflow-y-auto bg-[radial-gradient(ellipse_at_top_right,_var(--tw-gradient-stops))] from-indigo-950/15 via-black to-black p-6 lg:p-8">
        <div className="mx-auto max-w-5xl">
          <Outlet />
        </div>
      </main>
    </div>
  );
}
