import { useEffect, useState } from "react";
import { Cpu, Keyboard, KeyRound, Lock, ShieldCheck, Sparkles } from "lucide-react";
import { Link } from "react-router";
import yecryptLogo from "../assets/yecrypt-logo.png";
import { api } from "../lib/tauri";
import type { LicenseStatus } from "../types/crypto";

const cryptoStack = [
  {
    label: "Post-Quantum KEM",
    value: "ML-KEM-1024 (NIST FIPS 203) + X25519 Hybrid",
  },
  {
    label: "Digital Signatures & Snapshots",
    value: "ML-DSA-87 (NIST FIPS 204) + Ed25519 · .yec-manifest",
  },
  {
    label: "Authenticated Encryption",
    value: "XChaCha20-Poly1305 & AES-256-GCM (AEAD)",
  },
  {
    label: "Key Derivation & Password Audit",
    value: "Argon2id (up to 256 MiB) + HKDF-SHA3-512 · Offline Strength Check",
  },
  {
    label: "Container & Compression",
    value: ".yec v4 · Zstandard (Fast / Balanced / Max) & Deflate · Selective TAR Browser",
  },
  {
    label: "Text Armor & Time-Lock",
    value: "PGP-Style Armored Messages · Expiry Deadline & Self-Destroy",
  },
  {
    label: "Password & Env Vaults",
    value: "PQC Logins · Structured Templates (Cards, Passports/IDs, API Keys & Identities with Browser Autofill) · Import/Export Bitwarden, 1Password, KeePass (CSV/XML), Chrome, Proton · .env & 200+ Lang Code Scanner",
  },
  {
    label: "2FA, Hardware Keys & Shamir",
    value: "TOTP/HOTP · Google Authenticator QR Import/Export · YubiKey / FIDO2 (hmac-secret) · Shamir GF(2^8) · Air-Gap QR",
  },
  {
    label: "Steganography",
    value: "PNG RGB-LSB & WAV 16-bit PCM LSB (SHA3-256 verified)",
  },
  {
    label: "Privacy & Stealth",
    value: "Hidden Virtual Disks (Outer + Invisible) · Blind .yec · Privacy Blur · PDF/Office/EXIF Stripper · OS Trace Cleaner · Shredder",
  },
  {
    label: "Vaults, Portable & Cloud Sync",
    value: "Multi-Vault & Decoy Lock · USB Mode · Watch Folder · yec CLI · Drive, Dropbox, OneDrive, S3, R2 & SFTP · Version Diff & Conflict Resolution",
  },
  {
    label: "Encryption at Rest",
    value: "Per-file XChaCha20-Poly1305 · Vault Key Wrapped by Passphrase, Recovery Key, Windows Hello or FIDO2 hmac-secret · Memory Auto-Lock",
  },
  {
    label: "Master Lock & Unlock",
    value: "Argon2id Passphrase · Windows Hello · Lock on Sleep / Session Lock / Network Loss · Self-Destroy · Read-Only Guest Mode",
  },
  {
    label: "Integrity, Hashing & Audit",
    value: "20 Hash Algos · Security Score · Signed .md / .json Audit Reports (.yecsig) · Vault Integrity Check · Access Report (bursts, volume, night use, failed unlocks) · Signed Audit Bundle · Windows Notifications · Trash (30 days) · Sensitive Items · Monthly Restore Test · Incremental Backups · Encrypted Files · SSH Keys · Decoy Items · yec env run · Signed Item Sharing to Contacts & Groups (10-Word Fingerprint Check, Share Ledger) · Emergency Heir Access (Authenticated Heartbeat, Expiry Warnings) · Duress Passphrase (Decoy Vault, Health Check & Refresh, also with Encryption at Rest) · Direct PC-to-PC Sync over LAN (One-Time Code or Trusted Computers)",
  },
  {
    label: "Backups",
    value: "Scheduled .yec-backup (Argon2id 128 MiB) · Restore Test After Every Run · Retention · Folder + Cloud · Backup-vs-Vault Comparison",
  },
  {
    label: "Password Health & History",
    value: "Weak · Reused · Stale · Optional Breach Check (k-anonymity, no password leaves the device) · 2FA Backup Coverage · 25 Encrypted Versions per Login",
  },
  {
    label: "Recovery Key",
    value: "Printable Key + QR to Reset Master Lock · Optional Shamir Split · Single-Use · Also Opens the Encrypted Vault · Only Argon2id Hash Stored",
  },
  {
    label: "Rotation Reminders",
    value: "Password & PQC/Signing Key Age Policy · Snooze · Sidebar Badge · No Decryption Needed",
  },
  {
    label: "Automation & Task Queue",
    value: "yec CLI (hash · notes · passwords · env run · totp) · Cancellable Encrypt / Shred / Upload Queue",
  },
];

const shortcuts = [
  { keys: "Ctrl + K", action: "Search every tool and run actions: lock, generate password, new note, guest mode" },
  { keys: "Drop a file", action: "Drop it anywhere to open Encrypt or Decrypt" },
  { keys: "Ctrl + B", action: "Collapse or expand the sidebar" },
  { keys: "Ctrl + Shift + Space", action: "Open floating Quick Vault (search passwords, copy 2FA, generate quantum-safe secrets)" },
  { keys: "Ctrl + Shift + L", action: "Panic lock: clear clipboard, wipe sessions, cancel running tasks" },
];

const guarantees = [
  {
    icon: ShieldCheck,
    title: "Local Cryptography & Zero-Knowledge Sync",
    desc: "All encryption, Zstd compression, secret scanning, password health checks, and 2FA codes run locally. Optional cloud sync (Drive, Dropbox, OneDrive, S3, R2, SFTP) uploads only sealed ciphertexts.",
  },
  {
    icon: Lock,
    title: "Memory Scrubbing, Hardware Keys & Privacy",
    desc: "Key material uses Zeroizing buffers, the vault files can be encrypted on disk and unlocked by passphrase, Windows Hello or a FIDO2 key, Privacy Blur hides sensitive fields, and Ctrl+Shift+L wipes temp files.",
  },
  {
    icon: KeyRound,
    title: "Portable USB & Verified Backups",
    desc: "Run self-contained from a USB drive (YeCrypt-Vault) or schedule encrypted .yec-backup files that are reopened after every run to prove they restore.",
  },
];

export function AboutPage() {
  const [license, setLicense] = useState<LicenseStatus | null>(null);

  useEffect(() => {
    api.getLicenseStatus().then(setLicense).catch(() => {});
  }, []);

  return (
    <div className="space-y-6">
      <header>
        <h2 className="flex items-center gap-2.5 text-2xl font-bold tracking-tight text-white">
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
            {license?.valid && (
              <span className="rounded-full border border-emerald-500/30 bg-emerald-500/10 px-2.5 py-0.5 text-xs font-semibold text-emerald-300">
                YeDawa {license.tier} ({license.holderName})
              </span>
            )}
          </div>
          <p className="text-sm text-zinc-400">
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

      {/* Keyboard Shortcuts */}
      <section className="space-y-3 rounded-2xl border border-zinc-800/80 bg-[#09090d] p-5 shadow-xl">
        <div className="flex items-center gap-2.5">
          <Keyboard className="h-5 w-5 text-cyan-400" />
          <h3 className="text-sm font-semibold text-white">Keyboard Shortcuts</h3>
        </div>
        <ul className="grid gap-2 sm:grid-cols-2 lg:grid-cols-4">
          {shortcuts.map((s) => (
            <li
              key={s.keys}
              className="rounded-xl border border-zinc-800/80 bg-black/70 px-4 py-3"
            >
              <kbd className="rounded-md border border-zinc-800 bg-zinc-900 px-2 py-0.5 font-mono text-[11px] font-semibold text-cyan-300">
                {s.keys}
              </kbd>
              <p className="mt-1.5 text-xs text-zinc-400">{s.action}</p>
            </li>
          ))}
        </ul>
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
