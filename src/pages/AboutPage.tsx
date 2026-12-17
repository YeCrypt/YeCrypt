import { Cpu, Info, KeyRound, Lock, ShieldCheck, Sparkles } from "lucide-react";
import { Link } from "react-router";
import yecryptLogo from "../assets/yecrypt-logo.png";

const cryptoStack = [
  {
    label: "Post-Quantum KEM",
    value: "ML-KEM-1024 (NIST FIPS 203) + X25519 Hybrid",
  },
  {
    label: "Digital Signatures",
    value: "ML-DSA-87 (NIST FIPS 204) + Ed25519 Hybrid",
  },
  {
    label: "Authenticated Encryption",
    value: "XChaCha20-Poly1305 & AES-256-GCM (AEAD)",
  },
  {
    label: "Key Derivation",
    value: "Argon2id (up to 256 MiB) + HKDF-SHA3-512",
  },
  {
    label: "2FA & Secret Sharing",
    value: "RFC 6238 TOTP / RFC 4226 HOTP · Shamir GF(2^8)",
  },
  {
    label: "Integrity & Hashing",
    value: "20 Algorithms (SHA-2, SHA-3, BLAKE3, BLAKE2, xxHash, CRC)",
  },
  {
    label: "Steganography",
    value: "PNG RGB-LSB & WAV 16-bit PCM LSB (SHA3-256 verified)",
  },
  {
    label: "Privacy & Metadata",
    value: "Lossless EXIF/GPS/XMP/IPTC/ID3 Stripper & Multi-Pass Shredder",
  },
];

const guarantees = [
  {
    icon: ShieldCheck,
    title: "100% Offline & Zero Telemetry",
    desc: "All encryption, key generation, QR decoding, and 2FA code computation run locally on your machine with no network calls.",
  },
  {
    icon: Lock,
    title: "Memory Scrubbing & Auto-Lock",
    desc: "Sensitive key material is wrapped in Zeroizing buffers, clipboard clears after 30s, and Ctrl+Shift+L locks the vault immediately.",
  },
  {
    icon: KeyRound,
    title: "Portable Encrypted Backups",
    desc: "Export and restore PQC keys, signing keys, Secure Notes, and 2FA entries in a single Argon2id + XChaCha20-Poly1305 .yec-backup.",
  },
];

export function AboutPage() {
  return (
    <div className="space-y-6">
      <header>
        <h2 className="flex items-center gap-2.5 text-2xl font-bold tracking-tight text-white">
          <Info className="h-6 w-6 text-cyan-400" />
          <span>About YeCrypt</span>
        </h2>
        <p className="mt-1 text-sm text-zinc-400">
          Post-quantum file encryption, digital signatures, and offline secrets vault.
        </p>
      </header>

      {/* Identity Card */}
      <section className="flex flex-col items-center gap-5 rounded-2xl border border-zinc-800/80 bg-[#09090d] p-6 text-center shadow-xl sm:flex-row sm:text-left">
        <img
          src={yecryptLogo}
          alt="YeCrypt"
          className="h-auto w-32 shrink-0 select-none object-contain"
        />
        <div className="flex-1 space-y-2">
          <div className="flex flex-wrap items-center justify-center gap-2.5 sm:justify-start">
            <h3 className="text-xl font-bold text-white">YeCrypt</h3>
            <span className="rounded-full border border-cyan-500/30 bg-cyan-500/10 px-2.5 py-0.5 font-mono text-xs font-semibold text-cyan-300">
              v0.1.0
            </span>
            <span className="rounded-full border border-indigo-500/30 bg-indigo-500/10 px-2.5 py-0.5 text-xs font-medium text-indigo-300">
              NIST FIPS 203 · 204
            </span>
          </div>
          <p className="text-sm text-zinc-400">
            Desktop security suite built with Rust, Tauri v2, React 19, and Tailwind CSS v4.
            Designed to protect files, folders, keys, notes, and 2FA tokens against classical and quantum threats.
          </p>
        </div>
      </section>

      {/* Security Guarantees */}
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

      {/* Cryptographic Stack */}
      <section className="space-y-4 rounded-2xl border border-zinc-800/80 bg-[#09090d] p-5 shadow-xl">
        <div className="flex items-center gap-2.5">
          <Cpu className="h-5 w-5 text-indigo-400" />
          <h3 className="text-sm font-semibold text-white">Cryptographic Stack</h3>
        </div>

        <div className="grid gap-3 sm:grid-cols-2">
          {cryptoStack.map((row) => (
            <div
              key={row.label}
              className="rounded-xl border border-zinc-800/80 bg-black/70 px-4 py-3"
            >
              <p className="text-[11px] font-medium uppercase tracking-wider text-zinc-500">
                {row.label}
              </p>
              <p className="mt-1 font-mono text-xs text-zinc-200">{row.value}</p>
            </div>
          ))}
        </div>

        <div className="flex flex-wrap items-center justify-between gap-3 border-t border-zinc-800/60 pt-3">
          <span className="flex items-center gap-1.5 text-xs text-zinc-500">
            <Sparkles className="h-3.5 w-3.5 text-cyan-400" />
            All cryptographic primitives are compiled natively in Rust.
          </span>
          <Link
            to="/settings"
            className="rounded-xl bg-linear-to-r from-cyan-400 to-indigo-500 px-4 py-2 text-xs font-semibold text-black hover:brightness-110"
          >
            Open Security Settings
          </Link>
        </div>
      </section>
    </div>
  );
}
