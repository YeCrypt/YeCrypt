import {
  Atom,
  Cpu,
  FileSignature,
  Flame,
  Hash,
  KeyRound,
  Layers,
  ShieldAlert,
  ShieldCheck,
  StickyNote,
} from "lucide-react";

const layers = [
  {
    icon: Atom,
    title: "1. Multi-Recipient Post-Quantum KEM (NIST FIPS 203)",
    subtitle: "ML-KEM-1024 + X25519 Hybrid",
    desc: "Combines NIST-standardized ML-KEM-1024 (Category 5, 64-byte FIPS 203 seeds) with ephemeral X25519. Supports up to 64 recipients per container by wrapping a 256-bit session key per recipient via HKDF-SHA3-512 + XChaCha20-Poly1305.",
  },
  {
    icon: Cpu,
    title: "2. 3-Factor Key Derivation (3FA)",
    subtitle: "Argon2id + Physical Keyfile + HKDF-SHA3-512",
    desc: "Passphrases are hardened with Argon2id (64 MiB to 256 MiB memory cost) and optionally mixed with an arbitrary Physical Keyfile (stream-hashed with SHA3-256) and the PQC session key through HKDF-SHA3-512 to derive independent data and metadata keys.",
  },
  {
    icon: ShieldCheck,
    title: "3. Streaming Symmetric AEAD Encryption",
    subtitle: "XChaCha20-Poly1305 / AES-256-GCM (256-bit)",
    desc: "256-bit keys preserve 128-bit effective security against Grover's quantum search algorithm. Files and folders (packed as TAR + optional Deflate) are encrypted in 64 KiB chunks with derived per-chunk nonces and header-bound AAD.",
  },
  {
    icon: Layers,
    title: "4. Self-Describing Binary Container (YECR v2)",
    subtitle: "Tamper, Reorder & Truncation Protection",
    desc: "Every chunk authenticates (SHA3-256(header) || chunk_index || is_final), preventing reordering, truncation, or silent bit flips. Original filenames, sizes, and timestamps are encrypted inside chunk 0.",
  },
  {
    icon: Hash,
    title: "5. 20-Algorithm Streaming Hasher & Verifier",
    subtitle: "SHA-2, SHA-3, BLAKE2/3, xxHash & Checksums",
    desc: "Computes 20 digests (MD5, SHA-1, SHA-224/256/384/512, SHA3-256/384/512, BLAKE2b/2s/3, XXH32/64/3/128, CRC32/64, Adler32) in a single 64 KiB pass, with GNU/SFV/JSON export and batch folder manifest verification.",
  },
  {
    icon: Flame,
    title: "6. Multi-Pass Shredder & Anti-Forensics",
    subtitle: "1-Pass / 3-Pass / 7-Pass Wipe",
    desc: "Overwrites files and recursive folders with SysRng random bytes, 0xFF, and 0x00, flushes and syncs to disk after each pass, truncates to 0 bytes, and scrambles filenames before unlinking.",
  },
  {
    icon: KeyRound,
    title: "7. SysRng Secret Generator & Clipboard Guard",
    subtitle: "Unbiased Rejection Sampling + 30s Auto-Clear",
    desc: "Generates Diceware passphrases and random passwords directly from OS CSPRNG (SysRng) with live bit-entropy estimation. Copied keys and secrets are automatically wiped from the clipboard after a delay you set per kind of item (Settings → Security & Lock).",
  },
  {
    icon: ShieldAlert,
    title: "8. Master Lock, Auto-Lock & Self-Destroy",
    subtitle: "Argon2id Vault Guard + Threshold Wipe",
    desc: "Locks the application after configurable inactivity using an Argon2id-hashed Master Passphrase. When Self-Destroy is armed, consecutive failed unlock or decryption attempts trigger a 3-pass shred of the local key vault or target binary.",
  },
  {
    icon: FileSignature,
    title: "9. Hybrid Post-Quantum Signatures (NIST FIPS 204)",
    subtitle: "ML-DSA-87 + Ed25519 Detached (.yesig)",
    desc: "Streams any file or .yec container with SHA3-512 and signs the canonical digest with both ML-DSA-87 (Category 5) and Ed25519. Both signatures and the file digest must verify independently.",
  },
  {
    icon: StickyNote,
    title: "10. Encrypted Secure Notes Vault",
    subtitle: "ML-KEM-1024 + X25519 + Argon2id + XChaCha20-Poly1305",
    desc: "Stores seed phrases, credentials, and recovery notes on disk with zero plaintext metadata. Each note encapsulates a fresh PQC session secret mixed with an Argon2id note passphrase via HKDF-SHA3-512.",
  },
];

export function ArchitecturePage() {
  return (
    <div className="space-y-6">
      <header>
        <h2 className="text-2xl font-bold tracking-tight text-white">
          Post-Quantum Cryptographic Architecture
        </h2>
        <p className="mt-1 text-sm text-zinc-400">
          Technical overview of all cryptographic, hashing, anti-forensic, and vault protection layers executed natively in Rust.
        </p>
      </header>

      <div className="grid gap-4 md:grid-cols-2">
        {layers.map((layer) => {
          const Icon = layer.icon;
          return (
            <div
              key={layer.title}
              className="rounded-2xl border border-zinc-800/80 bg-[#09090d] p-5 shadow-lg"
            >
              <div className="flex items-center gap-3">
                <div className="flex h-10 w-10 shrink-0 items-center justify-center rounded-xl bg-cyan-500/10 text-cyan-400">
                  <Icon className="h-5 w-5" />
                </div>
                <div>
                  <h3 className="text-sm font-semibold text-white">{layer.title}</h3>
                  <p className="font-mono text-xs text-cyan-300">{layer.subtitle}</p>
                </div>
              </div>
              <p className="mt-3 text-xs leading-relaxed text-zinc-300">{layer.desc}</p>
            </div>
          );
        })}
      </div>
    </div>
  );
}
