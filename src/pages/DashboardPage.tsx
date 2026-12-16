import { Link } from "react-router";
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

const quickActions = [
  {
    to: "/encrypt",
    title: "Encrypt Files & Folders",
    desc: "ML-KEM-1024 + XChaCha20-Poly1305",
    icon: Lock,
    accent: "text-cyan-400 bg-cyan-500/10",
  },
  {
    to: "/decrypt",
    title: "Decrypt Binaries",
    desc: "Batch .yec / .bin & auto-merge",
    icon: Unlock,
    accent: "text-indigo-400 bg-indigo-500/10",
  },
  {
    to: "/keys",
    title: "PQC Key Vault",
    desc: "Manage ML-KEM-1024 + X25519 keys",
    icon: KeyRound,
    accent: "text-cyan-400 bg-cyan-500/10",
  },
  {
    to: "/authenticator",
    title: "Authenticator (2FA)",
    desc: "TOTP / HOTP codes, QR scan & backup",
    icon: ShieldCheck,
    accent: "text-emerald-400 bg-emerald-500/10",
  },
  {
    to: "/notes",
    title: "Secure Notes",
    desc: "Encrypted seed & secret storage",
    icon: StickyNote,
    accent: "text-indigo-400 bg-indigo-500/10",
  },
  {
    to: "/signatures",
    title: "Digital Signatures",
    desc: "ML-DSA-87 (FIPS 204) + Ed25519",
    icon: FileSignature,
    accent: "text-cyan-400 bg-cyan-500/10",
  },
  {
    to: "/hashes",
    title: "File Hashes (20 Algos)",
    desc: "SHA-2, SHA-3, BLAKE3, xxHash & verify",
    icon: Hash,
    accent: "text-indigo-400 bg-indigo-500/10",
  },
  {
    to: "/split",
    title: "Split / Merge .yec",
    desc: "Distribute large encrypted binaries",
    icon: Scissors,
    accent: "text-cyan-400 bg-cyan-500/10",
  },
  {
    to: "/shredder",
    title: "Secure Shredder",
    desc: "1 / 3 / 7-pass irreversible wipe",
    icon: Flame,
    accent: "text-rose-400 bg-rose-500/10",
  },
  {
    to: "/shamir",
    title: "Secret Sharing (K-of-N)",
    desc: "Split recovery keys over GF(2^8)",
    icon: Split,
    accent: "text-indigo-400 bg-indigo-500/10",
  },
  {
    to: "/inspect",
    title: "Binary Inspector",
    desc: "Inspect YECR header & hex dump",
    icon: Binary,
    accent: "text-cyan-400 bg-cyan-500/10",
  },
  {
    to: "/settings",
    title: "Security & Settings",
    desc: "Master Lock, Self-Destroy & Windows",
    icon: Settings,
    accent: "text-indigo-400 bg-indigo-500/10",
  },
];

export function DashboardPage() {
  return (
    <div className="space-y-6">
      <header>
        <h2 className="flex items-center gap-2.5 text-2xl font-bold tracking-tight text-white">
          <LayoutDashboard className="h-6 w-6 text-cyan-400" />
          <span>YeCrypt Dashboard</span>
        </h2>
        <p className="mt-1 text-sm text-zinc-400">
          Select a post-quantum security tool below to get started.
        </p>
      </header>

      <section className="space-y-3">
        <h3 className="text-xs font-semibold uppercase tracking-wider text-zinc-400">
          Quick Tools
        </h3>
        <div className="grid gap-3 sm:grid-cols-2 lg:grid-cols-3">
          {quickActions.map((item) => {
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
    </div>
  );
}
