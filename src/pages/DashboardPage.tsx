import { useEffect, useState } from "react";
import { Link } from "react-router";
import {
  Activity,
  Binary,
  BrushCleaning,
  Eraser,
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
  MonitorCheck,
  Scissors,
  Search,
  Settings,
  ShieldAlert,
  ShieldCheck,
  Split,
  StickyNote,
  Unlock,
  X,
} from "lucide-react";
import { api } from "../lib/tauri";
import type { LockConfigPublic, WindowsIntegrationStatus } from "../types/crypto";

const quickActionGroups = [
  {
    title: "Core Crypto",
    items: [
      {
        to: "/encrypt",
        title: "Encrypt Files & Folders",
        desc: "ML-KEM-1024 + XChaCha20",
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
        desc: "PGP-style PQC text armor",
        icon: MessageSquareLock,
        accent: "text-cyan-400 bg-cyan-500/10",
      },
      {
        to: "/watch",
        title: "Watch Folder",
        desc: "Auto-encrypt dropped files",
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
        desc: "Signed .yec-manifest diff",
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
        desc: "ML-KEM-1024 + X25519 keys",
        icon: KeyRound,
        accent: "text-cyan-400 bg-cyan-500/10",
      },
      {
        to: "/passwords",
        title: "Password Vault",
        desc: "PQC logins & generator",
        icon: LockKeyhole,
        accent: "text-cyan-400 bg-cyan-500/10",
      },
      {
        to: "/authenticator",
        title: "Authenticator (2FA)",
        desc: "TOTP / HOTP, QR & backup",
        icon: ShieldCheck,
        accent: "text-emerald-400 bg-emerald-500/10",
      },
      {
        to: "/notes",
        title: "Secure Notes",
        desc: "Encrypted seeds & secrets",
        icon: StickyNote,
        accent: "text-indigo-400 bg-indigo-500/10",
      },
      {
        to: "/env",
        title: "Env Variables",
        desc: ".env scanner & PQC vault",
        icon: FileCode2,
        accent: "text-cyan-400 bg-cyan-500/10",
      },
      {
        to: "/shamir",
        title: "Secret Sharing",
        desc: "K-of-N split over GF(2^8)",
        icon: Split,
        accent: "text-indigo-400 bg-indigo-500/10",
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
        desc: "Deniable Outer + Hidden volumes",
        icon: HardDrive,
        accent: "text-indigo-400 bg-indigo-500/10",
      },
      {
        to: "/metadata",
        title: "Metadata Stripper",
        desc: "PDF, Office & EXIF wipe",
        icon: Eraser,
        accent: "text-indigo-400 bg-indigo-500/10",
      },
      {
        to: "/traces",
        title: "OS Trace Cleaner",
        desc: "Wipe Recent, thumbs & clip",
        icon: BrushCleaning,
        accent: "text-cyan-400 bg-cyan-500/10",
      },
      {
        to: "/shredder",
        title: "Secure Shredder",
        desc: "1 / 3 / 7-pass file wipe",
        icon: Flame,
        accent: "text-rose-400 bg-rose-500/10",
      },
    ],
  },
  {
    title: "Utilities & System",
    items: [
      {
        to: "/hashes",
        title: "File Hashes",
        desc: "20 algos & checksum verify",
        icon: Hash,
        accent: "text-indigo-400 bg-indigo-500/10",
      },
      {
        to: "/split",
        title: "Split / Merge .yec",
        desc: "Split & merge large .yec",
        icon: Scissors,
        accent: "text-cyan-400 bg-cyan-500/10",
      },
      {
        to: "/inspect",
        title: "Binary Inspector",
        desc: "YECR header & hex dump",
        icon: Binary,
        accent: "text-cyan-400 bg-cyan-500/10",
      },
      {
        to: "/settings",
        title: "Security & Settings",
        desc: "Lock, Backup & Windows",
        icon: Settings,
        accent: "text-indigo-400 bg-indigo-500/10",
      },
      {
        to: "/about",
        title: "About YeCrypt",
        desc: "Version & crypto stack",
        icon: Info,
        accent: "text-cyan-400 bg-cyan-500/10",
      },
    ],
  },
  {
    title: "Audit",
    items: [
      {
        to: "/audit",
        title: "Security Audit",
        desc: "Vault posture score (0–100%)",
        icon: Activity,
        accent: "text-cyan-400 bg-cyan-500/10",
      },
      {
        to: "/history",
        title: "Audit History",
        desc: "Local log & SHA3-256 verify",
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
  const [searchQuery, setSearchQuery] = useState("");

  useEffect(() => {
    Promise.all([
      api.listKeys().catch(() => []),
      api.listSigningKeys().catch(() => []),
      api.listOtpCodes().catch(() => []),
      api.listNotesMetadata().catch(() => []),
      api.getLockStatus().catch(() => null),
      api.getWindowsIntegrationStatus().catch(() => null),
    ]).then(([keys, sigs, otps, notes, lock, win]) => {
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

  const normalizedSearch = searchQuery.trim().toLowerCase();
  const filteredGroups = normalizedSearch
    ? quickActionGroups
        .map((group) => {
          const groupMatch = group.title.toLowerCase().includes(normalizedSearch);
          const items = groupMatch
            ? group.items
            : group.items.filter(
                (item) =>
                  item.title.toLowerCase().includes(normalizedSearch) ||
                  item.desc.toLowerCase().includes(normalizedSearch)
              );
          return { ...group, items };
        })
        .filter((group) => group.items.length > 0)
    : quickActionGroups;

  return (
    <div className="space-y-6">
      <header>
        <h2 className="flex items-center gap-2.5 text-2xl font-bold tracking-tight text-white">
          <LayoutDashboard className="h-6 w-6 text-cyan-400" />
          <span>YeCrypt Dashboard</span>
        </h2>
        <p className="mt-1 text-sm text-zinc-400">
          Live post-quantum vault status and quick access to security tools.
        </p>
      </header>

      {/* Compact Vault Status Strip */}
      <section className="grid gap-3 sm:grid-cols-2 lg:grid-cols-4">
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
      </section>

      <div className="relative">
        <Search className="pointer-events-none absolute left-3.5 top-1/2 h-4 w-4 -translate-y-1/2 text-zinc-500" />
        <input
          type="text"
          value={searchQuery}
          onChange={(e) => setSearchQuery(e.target.value)}
          onKeyDown={(e) => {
            if (e.key === "Escape") setSearchQuery("");
          }}
          placeholder="Search tools, vaults, ciphers, or features..."
          className="w-full rounded-2xl border border-zinc-800/80 bg-[#09090d] py-2.5 pl-10 pr-10 text-sm text-white placeholder:text-zinc-500 focus:border-cyan-500/60 focus:outline-none"
        />
        {searchQuery && (
          <button
            type="button"
            onClick={() => setSearchQuery("")}
            aria-label="Clear dashboard search"
            className="absolute right-3 top-1/2 -translate-y-1/2 rounded-md p-1 text-zinc-500 hover:text-zinc-200"
          >
            <X className="h-4 w-4" />
          </button>
        )}
      </div>

      <div className="space-y-5">
        {filteredGroups.length === 0 ? (
          <div className="rounded-2xl border border-dashed border-zinc-800 p-8 text-center text-sm text-zinc-500">
            No tools match &ldquo;{searchQuery}&rdquo;.
          </div>
        ) : (
          filteredGroups.map((group) => (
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
                      <p className="truncate text-sm font-semibold text-white">{item.title}</p>
                      <p className="truncate text-xs text-zinc-400">{item.desc}</p>
                    </div>
                  </Link>
                );
              })}
            </div>
          </section>
          ))
        )}
      </div>
    </div>
  );
}
