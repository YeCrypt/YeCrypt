import { useEffect, useMemo, useState } from "react";
import {
  Activity,
  Cpu,
  Gauge,
  Keyboard,
  KeyRound,
  Layers,
  Lock,
  ShieldAlert,
  ShieldCheck,
  Sparkles,
} from "lucide-react";
import { Link } from "react-router";
import yecryptLogo from "../assets/yecrypt-logo.png";
import { api } from "../lib/tauri";
import { BRAND } from "../lib/brand";
import type { LicenseStatus } from "../types/crypto";

type StackPillar = "All" | "Cryptography" | "Vault & Dev" | "Audit & Watchdogs" | "Privacy & Backups";

interface StackEntry {
  pillar: Exclude<StackPillar, "All">;
  label: string;
  summary: string;
  tags: string[];
}

const cryptoStack: StackEntry[] = [
  {
    pillar: "Cryptography",
    label: "Post-Quantum KEM",
    summary: "Hybrid key encapsulation combining NIST-standardized lattice KEM with Curve25519.",
    tags: ["ML-KEM-1024 (FIPS 203)", "X25519 Hybrid", "Zeroizing Buffers"],
  },
  {
    pillar: "Cryptography",
    label: "Digital Signatures & Snapshots",
    summary: "Post-quantum + classical hybrid signatures for files, audit bundles, and folder manifests.",
    tags: ["ML-DSA-87 (FIPS 204)", "Ed25519", "Yec-Sig", "Yec-Manifest"],
  },
  {
    pillar: "Cryptography",
    label: "Authenticated Encryption & KDF",
    summary: "Memory-hard passphrase derivation paired with modern 256-bit AEAD ciphers.",
    tags: ["XChaCha20-Poly1305", "AES-256-GCM", "Argon2id (256 MiB)", "HKDF-SHA3-512"],
  },
  {
    pillar: "Cryptography",
    label: "Containers, Smart Compress & Benchmark",
    summary: "Extension-aware Smart Encrypt skips incompressible media and benchmarks local throughput.",
    tags: ["Yec v4", "Zstd", "LZ4", "Brotli", "XZ", "Deflate", "Crypto Benchmark"],
  },
  {
    pillar: "Vault & Dev",
    label: "Password, Structured & Voice Vaults",
    summary: "Offline PQC vault for logins, cards, IDs, crypto addresses, encrypted voice memos, and 2FA.",
    tags: ["TOTP / HOTP", "Encrypted Voice Memos", "Crypto Addresses", "Bitwarden / 1Password / KeePass"],
  },
  {
    pillar: "Vault & Dev",
    label: "Developer Security Suite",
    summary: "Inspect JWTs offline, run projects with ephemeral env injection, and scan repos/containers.",
    tags: ["JWT Studio Offline", "API Keys Vault", "Env & yec env run", "Git/GitLab/Docker Scanner", "SSH Agent"],
  },
  {
    pillar: "Audit & Watchdogs",
    label: "Firewall, Network & Endpoint Guards",
    summary: "System-wide sinkhole, port firewalling, and real-time watchdogs with Notification Center alerts.",
    tags: [
      "Port Monitor",
      "Process & Socket Guard",
      "Hosts & Firewall Sinkhole",
      "Wi-Fi / DoH / ARP Guard",
      "Browser Threat Scanner",
      "YecBot Catalog",
      "FIM (BLAKE3)",
      "Startup & Persistence",
    ],
  },
  {
    pillar: "Audit & Watchdogs",
    label: "Clipboard, Health & Integrity",
    summary: "Detects crypto clipper hijacking & financial cards in clipboard, plus vault tamper repair.",
    tags: ["Clipboard Clipper Guard", "Luhn Card Check", "k-Anonymity Breach Check", "20 Hash Algos", "Vault Repair"],
  },
  {
    pillar: "Privacy & Backups",
    label: "Stealth, Metadata & Secure Wipe",
    summary: "Plausible deniability volumes, steganography, batch metadata diffing, and BLAKE3 deduplication.",
    tags: ["Hidden Disks", "PNG/WAV Stego", "Batch Metadata Stripper", "Duplicate Shredder", "OS Trace Cleaner"],
  },
  {
    pillar: "Privacy & Backups",
    label: "Zero-Knowledge Sync & Recovery",
    summary: "Automatic locked-vault snapshots, Shamir paper recovery kits, duress vaults, and LAN sync.",
    tags: [
      "Yec-Backup",
      "Yec-Snapshot",
      "Shamir GF(2^8) + QR",
      "Drive / S3 / R2 / SFTP",
      "Direct LAN Sync",
      "Emergency Heir",
    ],
  },
];

const shortcuts = [
  { keys: "Ctrl + K", action: "Search every tool and run actions: lock, generate password, new note, guest mode" },
  { keys: "Drop a file", action: "Drop it anywhere to open Encrypt or Decrypt" },
  { keys: "Ctrl + B", action: "Collapse or expand the sidebar" },
  { keys: "Ctrl + Shift + Space", action: "Open floating Quick Vault (search passwords, copy 2FA, generate secrets)" },
  { keys: "Ctrl + Shift + L", action: "Panic lock: clear clipboard, wipe sessions, cancel running tasks" },
];

const guarantees = [
  {
    icon: ShieldCheck,
    title: "Local Cryptography & Zero-Knowledge Sync",
    desc: "All encryption, compression, secret scanning, threat dataset matching, and 2FA codes run locally. Cloud sync uploads only sealed ciphertexts.",
  },
  {
    icon: Lock,
    title: "Memory Scrubbing, Hardware Keys & Privacy",
    desc: "Key material uses Zeroizing buffers, vault files support at-rest encryption with Windows Hello or FIDO2 hmac-secret, and Ctrl+Shift+L panics cleanly.",
  },
  {
    icon: KeyRound,
    title: "Portable USB & Verified Snapshots",
    desc: "Run self-contained from USB (YeCrypt-Vault) or schedule Yec-Backup / Yec-Snapshot archives that verify restore integrity automatically.",
  },
];

export function AboutPage() {
  const [license, setLicense] = useState<LicenseStatus | null>(null);
  const [pillar, setPillar] = useState<StackPillar>("All");

  useEffect(() => {
    api.getLicenseStatus().then(setLicense).catch(() => {});
  }, []);

  const visibleStack = useMemo(
    () => (pillar === "All" ? cryptoStack : cryptoStack.filter((s) => s.pillar === pillar)),
    [pillar]
  );

  return (
    <div className="space-y-6">
      {/* Hero Identity Banner */}
      <section className="relative overflow-hidden rounded-2xl border border-zinc-800/80 bg-[#09090d] p-6 shadow-xl">
        <div className="pointer-events-none absolute -right-24 -top-24 h-64 w-64 rounded-full bg-cyan-500/10 blur-3xl" />
        <div className="pointer-events-none absolute -bottom-24 left-1/4 h-56 w-56 rounded-full bg-indigo-500/10 blur-3xl" />

        <div className="relative flex flex-col items-center gap-6 text-center sm:flex-row sm:text-left">
          <div className="flex h-28 w-28 shrink-0 items-center justify-center rounded-2xl border border-zinc-800/80 bg-zinc-950/80 p-3">
            <img
              src={yecryptLogo}
              alt={BRAND.productName}
              className="h-full w-full select-none object-contain"
            />
          </div>

          <div className="flex-1 space-y-2.5">
            <div className="flex flex-wrap items-center justify-center gap-2 sm:justify-start">
              <h2 className="text-2xl font-bold tracking-tight text-white">{BRAND.productName}</h2>
              <span className="rounded-full border border-cyan-500/30 bg-cyan-500/10 px-2.5 py-0.5 font-mono text-xs font-semibold text-cyan-300">
                v{BRAND.version}
              </span>
              <span className="rounded-full border border-indigo-500/30 bg-indigo-500/10 px-2.5 py-0.5 text-xs font-medium text-indigo-300">
                NIST FIPS 203 · 204
              </span>
              <span className="rounded-full border border-zinc-800 bg-zinc-900 px-2.5 py-0.5 text-xs text-zinc-300">
                Native Rust Core
              </span>
              {license?.valid && (
                <span className="rounded-full border border-emerald-500/30 bg-emerald-500/10 px-2.5 py-0.5 text-xs font-semibold text-emerald-300">
                  YeDawa {license.tier} ({license.holderName})
                </span>
              )}
            </div>

            <p className="max-w-2xl text-sm text-zinc-400">
              Post-quantum file encryption, digital signatures, offline secrets vault, and real-time
              system &amp; browser security auditing — engineered to withstand classical and quantum threats.
            </p>

            <div className="flex flex-wrap items-center justify-center gap-2 pt-1 sm:justify-start">
              <Link
                to="/settings"
                className="rounded-xl bg-cyan-500 px-3.5 py-1.5 text-xs font-semibold text-zinc-950 transition hover:bg-cyan-400"
              >
                Security Settings
              </Link>
              <Link
                to="/audit"
                className="inline-flex items-center gap-1.5 rounded-xl border border-zinc-800 bg-zinc-900/80 px-3.5 py-1.5 text-xs font-medium text-zinc-200 transition hover:border-cyan-500/40"
              >
                <Activity className="h-3.5 w-3.5 text-cyan-400" /> Security Audit
              </Link>
              <Link
                to="/benchmark"
                className="inline-flex items-center gap-1.5 rounded-xl border border-zinc-800 bg-zinc-900/80 px-3.5 py-1.5 text-xs font-medium text-zinc-200 transition hover:border-indigo-500/40"
              >
                <Gauge className="h-3.5 w-3.5 text-indigo-400" /> Crypto Benchmark
              </Link>
            </div>
          </div>
        </div>
      </section>

      {/* Core Guarantees */}
      <section className="grid gap-4 md:grid-cols-3">
        {guarantees.map((item) => {
          const Icon = item.icon;
          return (
            <div
              key={item.title}
              className="rounded-2xl border border-zinc-800/80 bg-[#09090d] p-5 shadow-lg"
            >
              <div className="mb-3 flex h-10 w-10 items-center justify-center rounded-xl bg-cyan-500/10 text-cyan-400">
                <Icon className="h-5 w-5" />
              </div>
              <h3 className="text-sm font-semibold text-white">{item.title}</h3>
              <p className="mt-1.5 text-xs leading-relaxed text-zinc-400">{item.desc}</p>
            </div>
          );
        })}
      </section>

      {/* Filterable Architecture & Cryptographic Stack */}
      <section className="space-y-4 rounded-2xl border border-zinc-800/80 bg-[#09090d] p-5 shadow-xl">
        <div className="flex flex-wrap items-center justify-between gap-3">
          <div className="flex items-center gap-2.5">
            <Cpu className="h-5 w-5 text-indigo-400" />
            <h3 className="text-sm font-semibold text-white">
              Cryptographic &amp; Security Architecture
            </h3>
          </div>

          <nav className="flex flex-nowrap items-center gap-2 overflow-x-auto scrollbar-width:none [&::-webkit-scrollbar]:hidden">
            {(
              [
                { id: "All", icon: Layers },
                { id: "Cryptography", icon: Cpu },
                { id: "Vault & Dev", icon: KeyRound },
                { id: "Audit & Watchdogs", icon: ShieldAlert },
                { id: "Privacy & Backups", icon: Lock },
              ] as const
            ).map(({ id: p, icon: Icon }) => {
              const active = pillar === p;
              const count =
                p === "All"
                  ? cryptoStack.length
                  : cryptoStack.filter((s) => s.pillar === p).length;
              return (
                <button
                  key={p}
                  type="button"
                  onClick={() => setPillar(p)}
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
                  <span>{p}</span>
                  <span
                    className={`rounded-md px-1.5 py-0.5 text-[10px] font-semibold ${
                      active
                        ? "bg-cyan-500/20 text-cyan-300"
                        : "bg-zinc-800 text-zinc-400"
                    }`}
                  >
                    {count}
                  </span>
                </button>
              );
            })}
          </nav>
        </div>

        <div className="grid gap-3 md:grid-cols-2">
          {visibleStack.map((row) => (
            <div
              key={row.label}
              className="flex flex-col justify-between rounded-xl border border-zinc-800/80 bg-zinc-950/70 p-4 space-y-2.5"
            >
              <div>
                <div className="flex items-center justify-between gap-2">
                  <p className="text-xs font-semibold text-white">{row.label}</p>
                  <span className="rounded-md border border-zinc-800 bg-zinc-900 px-2 py-0.5 text-[10px] font-medium text-zinc-400">
                    {row.pillar}
                  </span>
                </div>
                <p className="mt-1 text-xs leading-relaxed text-zinc-400">{row.summary}</p>
              </div>
              <div className="flex flex-wrap gap-1.5">
                {row.tags.map((t) => (
                  <span
                    key={t}
                    className="rounded-md border border-cyan-500/20 bg-cyan-500/5 px-2 py-0.5 font-mono text-[10px] text-cyan-200"
                  >
                    {t}
                  </span>
                ))}
              </div>
            </div>
          ))}
        </div>

        <div className="flex flex-wrap items-center justify-between gap-3 border-t border-zinc-800/60 pt-3">
          <span className="flex items-center gap-1.5 text-xs text-zinc-500">
            <Sparkles className="h-3.5 w-3.5 text-cyan-400" />
            All cryptographic primitives and scanners run natively in Rust.
          </span>
          <span className="font-mono text-[11px] text-zinc-500">Yec CLI · Tauri v2 · React</span>
        </div>
      </section>

      {/* Keyboard Shortcuts */}
      <section className="space-y-3 rounded-2xl border border-zinc-800/80 bg-[#09090d] p-5 shadow-xl">
        <div className="flex items-center gap-2.5">
          <Keyboard className="h-5 w-5 text-cyan-400" />
          <h3 className="text-sm font-semibold text-white">Keyboard Shortcuts &amp; Triggers</h3>
        </div>
        <ul className="grid gap-2.5 sm:grid-cols-2 lg:grid-cols-3">
          {shortcuts.map((s) => (
            <li
              key={s.keys}
              className="rounded-xl border border-zinc-800/80 bg-zinc-950/70 px-4 py-3"
            >
              <kbd className="rounded-md border border-zinc-800 bg-zinc-900 px-2 py-0.5 font-mono text-[11px] font-semibold text-cyan-300">
                {s.keys}
              </kbd>
              <p className="mt-1.5 text-xs leading-relaxed text-zinc-400">{s.action}</p>
            </li>
          ))}
        </ul>
      </section>
    </div>
  );
}
