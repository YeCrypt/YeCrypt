import { Atom, Cpu, Layers, ShieldCheck } from "lucide-react";

const layers = [
  {
    icon: Atom,
    title: "1. Post-Quantum Key Exchange (NIST FIPS 203)",
    subtitle: "ML-KEM-1024 + X25519 Hybrid KEM",
    desc: "Combines NIST-standardized ML-KEM-1024 (Category 5, equivalent to AES-256 against quantum computers) with ephemeral X25519. Even if one primitive were broken, the shared secret remains secure.",
  },
  {
    icon: Cpu,
    title: "2. GPU/ASIC-Resistant Key Derivation",
    subtitle: "Argon2id + HKDF-SHA3-512",
    desc: "Passphrases are hardened with Argon2id (64 MiB to 256 MiB memory cost) and mixed with ML-KEM-1024 and X25519 secrets via HKDF-SHA3-512 with domain separation to derive independent data and metadata keys.",
  },
  {
    icon: ShieldCheck,
    title: "3. Streaming Symmetric AEAD Encryption",
    subtitle: "XChaCha20-Poly1305 / AES-256-GCM (256-bit)",
    desc: "256-bit keys preserve 128-bit effective security against Grover's quantum search algorithm. Files and folders (packed as TAR + optional Deflate) are encrypted in 64 KiB chunks with derived per-chunk nonces and header-bound AAD.",
  },
  {
    icon: Layers,
    title: "4. Self-Describing Binary Container (YECR)",
    subtitle: "Tamper & Truncation Protection",
    desc: "Every chunk authenticates (header_hash || chunk_index || is_final), preventing chunk reordering, truncation, or silent bit flips. Original filenames and metadata are also encrypted.",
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
          Technical overview of the cryptographic primitives executed natively in Rust inside YeCrypt.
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
                <div className="flex h-10 w-10 items-center justify-center rounded-xl bg-cyan-500/10 text-cyan-400">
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
