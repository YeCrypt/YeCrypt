import { useEffect, useState } from "react";
import { Link } from "react-router";
import {
  Binary,
  CheckCircle2,
  Circle,
  FileSignature,
  Flame,
  Hash,
  KeyRound,
  LayoutDashboard,
  Lock,
  Monitor,
  Scissors,
  Settings,
  ShieldCheck,
  Split,
  StickyNote,
  Unlock,
} from "lucide-react";
import { api } from "../lib/tauri";
import type {
  KeyPairSummary,
  LockConfigPublic,
  NoteMetadata,
  SigningKeySummary,
  WindowsIntegrationStatus,
} from "../types/crypto";

export function DashboardPage() {
  const [keys, setKeys] = useState<KeyPairSummary[]>([]);
  const [signingKeys, setSigningKeys] = useState<SigningKeySummary[]>([]);
  const [notes, setNotes] = useState<NoteMetadata[]>([]);
  const [lockCfg, setLockCfg] = useState<LockConfigPublic | null>(null);
  const [winStatus, setWinStatus] = useState<WindowsIntegrationStatus | null>(null);

  useEffect(() => {
    void Promise.all([
      api.listKeys().then(setKeys).catch(() => {}),
      api.listSigningKeys().then(setSigningKeys).catch(() => {}),
      api.listNotesMetadata().then(setNotes).catch(() => {}),
      api.getLockStatus().then(setLockCfg).catch(() => {}),
      api.getWindowsIntegrationStatus().then(setWinStatus).catch(() => {}),
    ]);
  }, []);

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
  ];

  const checklist = [
    {
      done: keys.length > 0,
      label: "Create a Post-Quantum Encryption Keypair (ML-KEM-1024)",
      to: "/keys",
    },
    {
      done: signingKeys.length > 0,
      label: "Create a Post-Quantum Signing Keypair (ML-DSA-87)",
      to: "/signatures",
    },
    {
      done: Boolean(lockCfg?.enabled),
      label: "Enable Master Lock & Inactivity Auto-Lock",
      to: "/settings",
    },
    {
      done: Boolean(lockCfg?.selfDestroyEnabled),
      label: "Arm Vault Self-Destroy Protection",
      to: "/settings",
    },
    {
      done: Boolean(winStatus?.yecAssociated && winStatus?.contextMenuInstalled),
      label: "Install Windows Explorer Integration (.yec & Context Menu)",
      to: "/settings",
    },
  ];

  const completedChecks = checklist.filter((c) => c.done).length;

  return (
    <div className="space-y-6">
      <header className="flex flex-wrap items-center justify-between gap-4">
        <div>
          <h2 className="flex items-center gap-2.5 text-2xl font-bold tracking-tight text-white">
            <LayoutDashboard className="h-6 w-6 text-cyan-400" />
            <span>YeCrypt Security Dashboard</span>
          </h2>
          <p className="mt-1 text-sm text-zinc-400">
            Overview of your post-quantum key vaults, encrypted notes, and active security posture.
          </p>
        </div>
        <Link
          to="/encrypt"
          className="inline-flex items-center gap-2 rounded-xl bg-gradient-to-r from-cyan-400 to-indigo-500 px-4 py-2.5 text-xs font-semibold text-black shadow-lg shadow-indigo-500/20 hover:brightness-110"
        >
          <Lock className="h-4 w-4" />
          New Encryption
        </Link>
      </header>

      {/* Live Metrics */}
      <section className="grid gap-4 sm:grid-cols-2 lg:grid-cols-4">
        <Link
          to="/keys"
          className="rounded-2xl border border-zinc-800/80 bg-[#09090d] p-5 shadow-lg transition hover:border-cyan-500/40"
        >
          <div className="flex items-center justify-between">
            <span className="text-xs font-medium text-zinc-400">PQC Encryption Keys</span>
            <KeyRound className="h-4 w-4 text-cyan-400" />
          </div>
          <p className="mt-2 font-mono text-2xl font-bold text-white">{keys.length}</p>
          <p className="mt-1 text-[11px] text-zinc-500">
            {keys.filter((k) => k.hasPassphrase).length} passphrase-protected
          </p>
        </Link>

        <Link
          to="/signatures"
          className="rounded-2xl border border-zinc-800/80 bg-[#09090d] p-5 shadow-lg transition hover:border-indigo-500/40"
        >
          <div className="flex items-center justify-between">
            <span className="text-xs font-medium text-zinc-400">Signing Keys (ML-DSA-87)</span>
            <FileSignature className="h-4 w-4 text-indigo-400" />
          </div>
          <p className="mt-2 font-mono text-2xl font-bold text-white">{signingKeys.length}</p>
          <p className="mt-1 text-[11px] text-zinc-500">FIPS 204 + Ed25519 Hybrid</p>
        </Link>

        <Link
          to="/notes"
          className="rounded-2xl border border-zinc-800/80 bg-[#09090d] p-5 shadow-lg transition hover:border-cyan-500/40"
        >
          <div className="flex items-center justify-between">
            <span className="text-xs font-medium text-zinc-400">Encrypted Secure Notes</span>
            <StickyNote className="h-4 w-4 text-cyan-400" />
          </div>
          <p className="mt-2 font-mono text-2xl font-bold text-white">{notes.length}</p>
          <p className="mt-1 text-[11px] text-zinc-500">Zero plaintext metadata</p>
        </Link>

        <Link
          to="/settings"
          className="rounded-2xl border border-zinc-800/80 bg-[#09090d] p-5 shadow-lg transition hover:border-indigo-500/40"
        >
          <div className="flex items-center justify-between">
            <span className="text-xs font-medium text-zinc-400">Vault Master Lock</span>
            <ShieldCheck
              className={`h-4 w-4 ${
                lockCfg?.enabled ? "text-emerald-400" : "text-zinc-500"
              }`}
            />
          </div>
          <p className="mt-2 text-lg font-bold text-white">
            {lockCfg?.enabled ? `Armed (${lockCfg.timeoutMinutes}m)` : "Disabled"}
          </p>
          <p className="mt-1 text-[11px] text-zinc-500">
            Self-Destroy:{" "}
            <span className={lockCfg?.selfDestroyEnabled ? "text-rose-400" : "text-zinc-500"}>
              {lockCfg?.selfDestroyEnabled ? `Max ${lockCfg.maxAttempts} fails` : "Off"}
            </span>
          </p>
        </Link>
      </section>

      {/* Quick Actions */}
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

      {/* Security Readiness Checklist & Windows Integration */}
      <section className="grid gap-4 lg:grid-cols-2">
        <div className="space-y-3 rounded-2xl border border-zinc-800/80 bg-[#09090d] p-5 shadow-xl">
          <div className="flex items-center justify-between">
            <h3 className="text-sm font-semibold uppercase tracking-wider text-zinc-300">
              Security Posture Checklist
            </h3>
            <span className="font-mono text-xs text-cyan-300">
              {completedChecks}/{checklist.length}
            </span>
          </div>
          <div className="space-y-2">
            {checklist.map((item) => (
              <Link
                key={item.label}
                to={item.to}
                className="flex items-center gap-2.5 rounded-xl border border-zinc-800/70 bg-black/60 px-3.5 py-2.5 text-xs transition hover:border-zinc-700"
              >
                {item.done ? (
                  <CheckCircle2 className="h-4 w-4 shrink-0 text-emerald-400" />
                ) : (
                  <Circle className="h-4 w-4 shrink-0 text-zinc-600" />
                )}
                <span className={item.done ? "text-zinc-200" : "text-zinc-400"}>
                  {item.label}
                </span>
              </Link>
            ))}
          </div>
        </div>

        <div className="flex flex-col justify-between space-y-4 rounded-2xl border border-zinc-800/80 bg-[#09090d] p-5 shadow-xl">
          <div className="space-y-3">
            <div className="flex items-center gap-2.5">
              <Monitor className="h-4 w-4 text-indigo-400" />
              <h3 className="text-sm font-semibold uppercase tracking-wider text-zinc-300">
                Active Vault Summary
              </h3>
            </div>
            {keys.length === 0 ? (
              <p className="text-xs text-zinc-500">
                No ML-KEM-1024 keypairs yet. Create one in PQC Key Vault to enable asymmetric post-quantum encryption.
              </p>
            ) : (
              <div className="space-y-2">
                {keys.slice(0, 4).map((k) => (
                  <div
                    key={k.id}
                    className="flex items-center justify-between rounded-xl border border-zinc-800/70 bg-black/60 px-3.5 py-2 text-xs"
                  >
                    <span className="font-medium text-white">{k.label}</span>
                    <span className="font-mono text-[11px] text-cyan-300">
                      {k.fingerprintHex.slice(0, 16)}...
                    </span>
                  </div>
                ))}
              </div>
            )}
          </div>

          <div className="flex justify-end border-t border-zinc-800/60 pt-3">
            <Link
              to="/settings"
              className="inline-flex items-center gap-1.5 rounded-xl border border-zinc-800 bg-zinc-900 px-3.5 py-2 text-xs font-medium text-zinc-200 hover:border-cyan-500/40"
            >
              <Settings className="h-3.5 w-3.5 text-cyan-400" />
              Open Security Settings
            </Link>
          </div>
        </div>
      </section>
    </div>
  );
}
