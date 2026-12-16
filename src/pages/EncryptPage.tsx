import { useEffect, useState } from "react";
import { open, save } from "@tauri-apps/plugin-dialog";
import {
  CheckCircle2,
  Cpu,
  Dices,
  Eye,
  EyeOff,
  FileArchive,
  FilePlus2,
  Folder,
  FolderPlus,
  KeyRound,
  Lock,
  ShieldAlert,
  Sparkles,
  Trash2,
  X,
} from "lucide-react";
import { api, formatBytes } from "../lib/tauri";
import { estimateEntropy } from "../lib/entropy";
import { useTauriDrop } from "../hooks/useTauriDrop";
import { PasswordGeneratorModal } from "../components/PasswordGeneratorModal";
import type {
  CipherSuite,
  CryptoProgress,
  EncryptResult,
  KdfPreset,
  KeyMode,
  KeyPairSummary,
  PathInfo,
} from "../types/crypto";

interface ItemOutcome {
  status: "pending" | "processing" | "done" | "error";
  result?: EncryptResult;
  error?: string;
}

export function EncryptPage() {
  const [targets, setTargets] = useState<PathInfo[]>([]);
  const [outcomes, setOutcomes] = useState<Record<string, ItemOutcome>>({});
  const [customSingleOutput, setCustomSingleOutput] = useState("");
  const [extension, setExtension] = useState<".yec" | ".bin">(".yec");
  const [cipher, setCipher] = useState<CipherSuite>("XChaCha20Poly1305");
  const [keyMode, setKeyMode] = useState<KeyMode>("DualFactor");
  const [kdfPreset, setKdfPreset] = useState<KdfPreset>("Standard");
  const [compress, setCompress] = useState(true);
  const [shredOriginal, setShredOriginal] = useState(false);
  const [shredPasses, setShredPasses] = useState<number>(3);

  const [passphrase, setPassphrase] = useState("");
  const [confirmPass, setConfirmPass] = useState("");
  const [showPass, setShowPass] = useState(false);
  const [genOpen, setGenOpen] = useState(false);

  const [keys, setKeys] = useState<KeyPairSummary[]>([]);
  const [selectedKeyId, setSelectedKeyId] = useState<string>("");
  const [customPublicKey, setCustomPublicKey] = useState("");

  const [busy, setBusy] = useState(false);
  const [batchLabel, setBatchLabel] = useState("");
  const [progress, setProgress] = useState<CryptoProgress | null>(null);
  const [error, setError] = useState<string | null>(null);

  useEffect(() => {
    api
      .listKeys()
      .then((list) => {
        setKeys(list);
        if (list.length > 0) setSelectedKeyId(list[0].id);
      })
      .catch(() => {});

    let unlisten: (() => void) | undefined;
    api.onProgress((p) => setProgress(p)).then((fn) => {
      unlisten = fn;
    });
    return () => {
      unlisten?.();
    };
  }, []);

  const addTargetPaths = async (paths: string[]) => {
    setError(null);
    const loaded: PathInfo[] = [];
    for (const p of paths) {
      try {
        const info = await api.getPathInfo(p);
        loaded.push(info);
      } catch (err) {
        setError(String(err));
      }
    }
    if (loaded.length === 0) return;

    setTargets((prev) => {
      const existing = new Set(prev.map((t) => t.path));
      const next = [...prev];
      for (const item of loaded) {
        if (!existing.has(item.path)) {
          next.push(item);
          existing.add(item.path);
        }
      }
      if (next.length === 1) {
        setCustomSingleOutput(`${next[0].path}${extension}`);
      } else {
        setCustomSingleOutput("");
      }
      return next;
    });
    setOutcomes({});
  };

  const isDragging = useTauriDrop((paths) => {
    if (paths.length > 0 && !busy) {
      void addTargetPaths(paths);
    }
  });

  const removeTarget = (pathToRemove: string) => {
    setTargets((prev) => {
      const next = prev.filter((t) => t.path !== pathToRemove);
      if (next.length === 1) {
        setCustomSingleOutput(`${next[0].path}${extension}`);
      } else {
        setCustomSingleOutput("");
      }
      return next;
    });
    setOutcomes((prev) => {
      const copy = { ...prev };
      delete copy[pathToRemove];
      return copy;
    });
  };

  const clearAll = () => {
    setTargets([]);
    setOutcomes({});
    setCustomSingleOutput("");
    setError(null);
  };

  const handleSelectTarget = async (directory: boolean) => {
    const selected = await open({
      directory,
      multiple: !directory,
      title: directory ? "Select folder to encrypt" : "Select one or more files to encrypt",
    });
    if (!selected) return;
    const paths = Array.isArray(selected) ? selected : [selected];
    if (paths.length > 0) await addTargetPaths(paths);
  };

  const handleExtensionChange = (ext: ".yec" | ".bin") => {
    setExtension(ext);
    if (targets.length === 1 && customSingleOutput) {
      const stripped = customSingleOutput.replace(/\.(yec|bin)$/i, "");
      setCustomSingleOutput(`${stripped}${ext}`);
    }
  };

  const handlePickOutput = async () => {
    if (targets.length !== 1) return;
    const chosen = await save({
      title: "Save encrypted binary",
      defaultPath: customSingleOutput || `${targets[0].path}${extension}`,
      filters: [{ name: "YeCrypt Binary", extensions: ["yec", "bin"] }],
    });
    if (chosen) setCustomSingleOutput(chosen);
  };

  const resolvedPublicKey = (): string | null => {
    if (keyMode === "Passphrase") return null;
    if (selectedKeyId === "__custom__") return customPublicKey.trim() || null;
    const found = keys.find((k) => k.id === selectedKeyId);
    return found?.publicKeyB64 ?? (customPublicKey.trim() || null);
  };

  const handleEncrypt = async () => {
    setError(null);

    if (targets.length === 0) {
      setError("Add at least one file or folder to encrypt.");
      return;
    }
    if (keyMode === "Passphrase" || keyMode === "DualFactor") {
      if (!passphrase) {
        setError("Enter a strong passphrase for Argon2id key derivation.");
        return;
      }
      if (passphrase !== confirmPass) {
        setError("Passphrases do not match.");
        return;
      }
    }
    const pubKey = resolvedPublicKey();
    if ((keyMode === "PqcHybrid" || keyMode === "DualFactor") && !pubKey) {
      setError("Select an ML-KEM-1024 key from the PQC Key Vault or paste a public key.");
      return;
    }

    setBusy(true);
    const initial: Record<string, ItemOutcome> = {};
    for (const t of targets) initial[t.path] = { status: "pending" };
    setOutcomes(initial);

    for (let i = 0; i < targets.length; i++) {
      const item = targets[i];
      const outPath =
        targets.length === 1 && customSingleOutput.trim()
          ? customSingleOutput.trim()
          : `${item.path}${extension}`;

      setBatchLabel(`[${i + 1}/${targets.length}] ${item.name}`);
      setOutcomes((prev) => ({ ...prev, [item.path]: { status: "processing" } }));
      setProgress({
        stage: "Starting cryptographic pipeline",
        percent: 5,
        processedBytes: 0,
        totalBytes: item.size,
      });

      try {
        const res = await api.encryptTarget({
          inputPath: item.path,
          outputPath: outPath,
          cipher,
          keyMode,
          kdfPreset,
          compress,
          passphrase: keyMode === "PqcHybrid" ? null : passphrase,
          recipientPublicKeyB64: pubKey,
          shredOriginal,
          shredPasses,
        });
        setOutcomes((prev) => ({
          ...prev,
          [item.path]: { status: "done", result: res },
        }));
      } catch (err) {
        setOutcomes((prev) => ({
          ...prev,
          [item.path]: { status: "error", error: String(err) },
        }));
      }
    }

    setBatchLabel("");
    setBusy(false);
  };

  const totalSize = targets.reduce((acc, t) => acc + t.size, 0);
  const doneCount = Object.values(outcomes).filter((o) => o.status === "done").length;
  const entropy = estimateEntropy(passphrase);

  return (
    <div className="space-y-6">
      <header className="flex flex-wrap items-center justify-between gap-4">
        <div>
          <h2 className="text-2xl font-bold tracking-tight text-white">
            Encrypt to Post-Quantum Binary
          </h2>
          <p className="mt-1 text-sm text-zinc-400">
            Convert one or more files and folders into authenticated binary containers resistant to quantum attacks.
          </p>
        </div>
        <div className="flex items-center gap-2 rounded-full border border-indigo-500/30 bg-indigo-500/10 px-3.5 py-1.5 text-xs font-medium text-indigo-300">
          <Sparkles className="h-3.5 w-3.5 text-cyan-400" />
          <span>ML-KEM-1024 + XChaCha20-Poly1305</span>
        </div>
      </header>

      {/* Step 1: Source Queue */}
      <section className="space-y-4 rounded-2xl border border-zinc-800/80 bg-[#09090d] p-5 shadow-xl">
        <div>
          <h3 className="text-sm font-semibold uppercase tracking-wider text-zinc-300">
            1. Source Queue ({targets.length} item{targets.length === 1 ? "" : "s"} &bull; {formatBytes(totalSize)})
          </h3>
          <p className="text-xs text-zinc-400">
            Add multiple files or folders via buttons or drag &amp; drop. Each item produces a binary container.
          </p>
        </div>

        {/* Dropzone / Queue List */}
        {targets.length === 0 ? (
          <div
            className={`mt-4 rounded-xl border border-dashed py-8 text-center text-sm transition ${
              isDragging
                ? "border-cyan-400 bg-cyan-500/10 text-cyan-200"
                : "border-zinc-800/80 bg-black/50 text-zinc-500"
            }`}
          >
            {isDragging
              ? "Drop files or folders here to add to queue..."
              : "Drag & drop one or more files/folders here, or use the buttons above."}
          </div>
        ) : (
          <div
            className={`mt-4 space-y-2 rounded-xl transition ${
              isDragging ? "ring-2 ring-cyan-400/70 bg-cyan-500/5 p-2" : ""
            }`}
          >
            {targets.map((item) => {
              const outcome = outcomes[item.path];
              return (
                <div
                  key={item.path}
                  className="flex flex-wrap items-center justify-between gap-3 rounded-xl border border-zinc-800/80 bg-black/80 px-4 py-3"
                >
                  <div className="flex min-w-0 flex-1 items-center gap-3">
                    <div className="flex h-9 w-9 shrink-0 items-center justify-center rounded-lg bg-cyan-500/10 text-cyan-400">
                      {item.isDir ? (
                        <Folder className="h-4 w-4 text-indigo-400" />
                      ) : (
                        <FileArchive className="h-4 w-4" />
                      )}
                    </div>
                    <div className="min-w-0 flex-1">
                      <p className="truncate text-sm font-medium text-white">{item.name}</p>
                      <p className="truncate font-mono text-[11px] text-zinc-500">{item.path}</p>
                      {outcome?.status === "done" && outcome.result && (
                        <p className="mt-0.5 truncate font-mono text-[11px] text-emerald-400">
                          &rarr; {outcome.result.outputPath} ({formatBytes(outcome.result.outputSize)}, {outcome.result.durationMs} ms)
                          {outcome.result.shredded && (
                            <span className="ml-2 rounded bg-rose-500/20 px-1.5 py-0.5 text-[10px] font-semibold text-rose-300">
                              SHREDDED
                            </span>
                          )}
                        </p>
                      )}
                      {outcome?.status === "error" && (
                        <p className="mt-0.5 text-[11px] text-rose-400">{outcome.error}</p>
                      )}
                    </div>
                  </div>

                  <div className="flex items-center gap-4">
                    <div className="text-right">
                      <p className="text-[10px] uppercase text-zinc-500">
                        {item.isDir ? `${item.itemCount} items` : "File"}
                      </p>
                      <p className="font-mono text-xs font-medium text-cyan-300">
                        {formatBytes(item.size)}
                      </p>
                    </div>

                    {outcome?.status === "done" && (
                      <CheckCircle2 className="h-4 w-4 shrink-0 text-emerald-400" />
                    )}
                    {outcome?.status === "processing" && (
                      <Cpu className="h-4 w-4 shrink-0 animate-pulse text-cyan-400" />
                    )}

                    {!busy && (
                      <button
                        type="button"
                        onClick={() => removeTarget(item.path)}
                        title="Remove from queue"
                        className="inline-flex h-7 w-7 shrink-0 items-center justify-center rounded-lg border border-zinc-800 bg-zinc-900 text-zinc-400 transition hover:border-rose-500/40 hover:bg-rose-500/10 hover:text-rose-300"
                      >
                        <X className="h-3.5 w-3.5" />
                      </button>
                    )}
                  </div>
                </div>
              );
            })}
          </div>
        )}

        {/* Output Format / Path */}
        {targets.length > 0 && (
          <div className="mt-4 flex flex-wrap items-center justify-between gap-3 pt-1">
            {targets.length === 1 ? (
              <div className="flex-1">
                <label className="mb-1 block text-xs font-medium text-zinc-400">
                  Output Binary
                </label>
                <input
                  type="text"
                  value={customSingleOutput}
                  onChange={(e) => setCustomSingleOutput(e.target.value)}
                  className="w-full rounded-xl border border-zinc-800/80 bg-black px-3.5 py-2 font-mono text-xs text-zinc-200 focus:border-cyan-500 focus:outline-none"
                />
              </div>
            ) : (
              <div className="text-xs text-zinc-400">
                Output binaries will be saved next to each source item with the{" "}
                <span className="font-mono text-cyan-300">{extension}</span> extension.
              </div>
            )}

            <div className="flex items-center gap-2">
              <div className="flex rounded-xl border border-zinc-800/80 bg-black p-0.5 text-xs">
                <button
                  type="button"
                  onClick={() => handleExtensionChange(".yec")}
                  className={`rounded-lg px-2.5 py-1.5 font-mono transition ${
                    extension === ".yec" ? "bg-cyan-500/20 text-cyan-300" : "text-zinc-400"
                  }`}
                >
                  .yec
                </button>
                <button
                  type="button"
                  onClick={() => handleExtensionChange(".bin")}
                  className={`rounded-lg px-2.5 py-1.5 font-mono transition ${
                    extension === ".bin" ? "bg-cyan-500/20 text-cyan-300" : "text-zinc-400"
                  }`}
                >
                  .bin
                </button>
              </div>
              {targets.length === 1 && (
                <button
                  type="button"
                  onClick={handlePickOutput}
                  className="rounded-xl border border-zinc-800 bg-zinc-900 px-3 py-2 text-xs font-medium text-zinc-200 hover:bg-zinc-800"
                >
                  Browse...
                </button>
              )}
            </div>
          </div>
        )}

        <div className="flex flex-wrap items-center justify-end gap-2 border-t border-zinc-800/60 pt-3">
          {targets.length > 0 && !busy && (
            <button
              type="button"
              onClick={clearAll}
              className="inline-flex items-center gap-1.5 rounded-xl border border-zinc-800 bg-zinc-900 px-3 py-2 text-xs font-medium text-zinc-400 transition hover:border-rose-500/40 hover:bg-rose-500/10 hover:text-rose-300"
            >
              <Trash2 className="h-3.5 w-3.5" />
              Clear All
            </button>
          )}
          <button
            type="button"
            disabled={busy}
            onClick={() => handleSelectTarget(false)}
            className="inline-flex items-center gap-2 rounded-xl border border-zinc-800 bg-zinc-900 px-4 py-2 text-sm font-medium text-zinc-100 transition hover:border-cyan-500/50 hover:bg-zinc-900/80 disabled:opacity-40"
          >
            <FilePlus2 className="h-4 w-4 text-cyan-400" />
            Add Files
          </button>
          <button
            type="button"
            disabled={busy}
            onClick={() => handleSelectTarget(true)}
            className="inline-flex items-center gap-2 rounded-xl border border-zinc-800 bg-zinc-900 px-4 py-2 text-sm font-medium text-zinc-100 transition hover:border-indigo-500/50 hover:bg-zinc-900/80 disabled:opacity-40"
          >
            <FolderPlus className="h-4 w-4 text-indigo-400" />
            Add Folder
          </button>
        </div>
      </section>

      {/* Step 2: Cryptographic Profile */}
      <section className="space-y-5 rounded-2xl border border-zinc-800/80 bg-[#09090d] p-5 shadow-xl">
        <h3 className="text-sm font-semibold uppercase tracking-wider text-zinc-300">
          2. Post-Quantum Cryptographic Profile
        </h3>

        <div className="grid gap-3 md:grid-cols-3">
          {[
            {
              id: "DualFactor" as KeyMode,
              title: "Dual Factor (Maximum)",
              desc: "ML-KEM-1024 + X25519 + Argon2id Passphrase",
              badge: "Recommended",
            },
            {
              id: "PqcHybrid" as KeyMode,
              title: "Post-Quantum Hybrid",
              desc: "ML-KEM-1024 (FIPS 203) + X25519 Public Key",
              badge: "Asymmetric",
            },
            {
              id: "Passphrase" as KeyMode,
              title: "Master Passphrase",
              desc: "Argon2id + HKDF-SHA3-512 (256-bit)",
              badge: "Symmetric",
            },
          ].map((m) => (
            <button
              key={m.id}
              type="button"
              onClick={() => setKeyMode(m.id)}
              className={`rounded-xl border p-4 text-left transition ${
                keyMode === m.id
                  ? "border-cyan-500/60 bg-cyan-500/10 ring-1 ring-cyan-500/30"
                  : "border-zinc-800/80 bg-black/70 hover:border-zinc-700"
              }`}
            >
              <div className="flex items-center justify-between">
                <span className="text-sm font-semibold text-white">{m.title}</span>
                <span className="rounded-full bg-zinc-900 px-2 py-0.5 text-[10px] font-medium text-cyan-300">
                  {m.badge}
                </span>
              </div>
              <p className="mt-1.5 text-xs text-zinc-400">{m.desc}</p>
            </button>
          ))}
        </div>

        {/* Key Selection for PQC */}
        {(keyMode === "PqcHybrid" || keyMode === "DualFactor") && (
          <div className="space-y-3 rounded-xl border border-zinc-800/80 bg-black/80 p-4">
            <div className="flex items-center justify-between">
              <label className="flex items-center gap-2 text-xs font-semibold text-zinc-300">
                <KeyRound className="h-4 w-4 text-cyan-400" />
                Recipient Public Key (ML-KEM-1024 + X25519)
              </label>
              <span className="text-[11px] text-zinc-500">
                {keys.length} key(s) in PQC Vault
              </span>
            </div>

            <select
              value={selectedKeyId}
              onChange={(e) => setSelectedKeyId(e.target.value)}
              className="w-full rounded-xl border border-zinc-800/80 bg-zinc-950 px-3.5 py-2.5 text-sm text-zinc-100 focus:border-cyan-500 focus:outline-none"
            >
              {keys.map((k) => (
                <option key={k.id} value={k.id}>
                  {k.label} &mdash; FP: {k.fingerprintHex.slice(0, 16)}...
                </option>
              ))}
              <option value="__custom__">Paste external public key (YEPK...)</option>
            </select>

            {(selectedKeyId === "__custom__" || keys.length === 0) && (
              <textarea
                rows={3}
                value={customPublicKey}
                onChange={(e) => setCustomPublicKey(e.target.value)}
                placeholder="Paste Base64 public key here (YEPK...)"
                className="w-full rounded-xl border border-zinc-800/80 bg-zinc-950 p-3 font-mono text-xs text-zinc-200 focus:border-cyan-500 focus:outline-none"
              />
            )}
          </div>
        )}

        {/* Passphrase inputs */}
        {(keyMode === "Passphrase" || keyMode === "DualFactor") && (
          <div className="space-y-3">
            <div className="grid gap-4 md:grid-cols-2">
              <div>
                <div className="mb-1.5 flex items-center justify-between">
                  <label className="text-xs font-medium text-zinc-300">
                    Protection Passphrase (Argon2id)
                  </label>
                  <button
                    type="button"
                    onClick={() => setGenOpen(true)}
                    className="inline-flex items-center gap-1 text-[11px] font-medium text-cyan-400 hover:text-cyan-300"
                  >
                    <Dices className="h-3.5 w-3.5" />
                    Generate
                  </button>
                </div>
                <div className="relative">
                  <input
                    type={showPass ? "text" : "password"}
                    value={passphrase}
                    onChange={(e) => setPassphrase(e.target.value)}
                    placeholder="Recommended: 16+ characters"
                    className="w-full rounded-xl border border-zinc-800/80 bg-black px-3.5 py-2.5 pr-10 text-sm text-white focus:border-cyan-500 focus:outline-none"
                  />
                  <button
                    type="button"
                    onClick={() => setShowPass((v) => !v)}
                    className="absolute right-3 top-2.5 text-zinc-400 hover:text-zinc-200"
                  >
                    {showPass ? <EyeOff className="h-4 w-4" /> : <Eye className="h-4 w-4" />}
                  </button>
                </div>
              </div>
              <div>
                <label className="mb-1.5 block text-xs font-medium text-zinc-300">
                  Confirm Passphrase
                </label>
                <input
                  type={showPass ? "text" : "password"}
                  value={confirmPass}
                  onChange={(e) => setConfirmPass(e.target.value)}
                  placeholder="Re-enter passphrase"
                  className="w-full rounded-xl border border-zinc-800/80 bg-black px-3.5 py-2.5 text-sm text-white focus:border-cyan-500 focus:outline-none"
                />
              </div>
            </div>

            {passphrase && (
              <div className="space-y-1">
                <div className="flex items-center justify-between text-[11px]">
                  <span className="text-zinc-400">
                    Strength: <strong className="text-cyan-300">{entropy.label}</strong>
                  </span>
                  <span className="font-mono text-zinc-500">~{entropy.bits} bits</span>
                </div>
                <div className="h-1 w-full overflow-hidden rounded-full bg-zinc-900">
                  <div
                    className={`h-full transition-all duration-200 ${entropy.colorClass}`}
                    style={{ width: `${entropy.percent}%` }}
                  />
                </div>
              </div>
            )}
          </div>
        )}

        {/* Cipher & KDF Options */}
        <div className="grid gap-4 pt-1 md:grid-cols-3">
          <div>
            <label className="mb-1.5 block text-xs font-medium text-zinc-400">
              Symmetric Cipher (256-bit AEAD)
            </label>
            <select
              value={cipher}
              onChange={(e) => setCipher(e.target.value as CipherSuite)}
              className="w-full rounded-xl border border-zinc-800/80 bg-black px-3 py-2 text-sm text-zinc-200 focus:border-cyan-500 focus:outline-none"
            >
              <option value="XChaCha20Poly1305">XChaCha20-Poly1305 (Recommended)</option>
              <option value="Aes256Gcm">AES-256-GCM (NIST)</option>
            </select>
          </div>

          <div>
            <label className="mb-1.5 block text-xs font-medium text-zinc-400">
              Argon2id Memory Cost
            </label>
            <select
              value={kdfPreset}
              disabled={keyMode === "PqcHybrid"}
              onChange={(e) => setKdfPreset(e.target.value as KdfPreset)}
              className="w-full rounded-xl border border-zinc-800/80 bg-black px-3 py-2 text-sm text-zinc-200 disabled:opacity-40 focus:border-cyan-500 focus:outline-none"
            >
              <option value="Standard">Standard (64 MiB, t=3)</option>
              <option value="High">High (128 MiB, t=4)</option>
              <option value="Paranoid">Paranoid (256 MiB, t=6)</option>
            </select>
          </div>

          <div className="flex items-end">
            <label className="flex w-full cursor-pointer items-center justify-between rounded-xl border border-zinc-800/80 bg-black px-3.5 py-2">
              <span className="text-sm text-zinc-200">Deflate Compression</span>
              <input
                type="checkbox"
                checked={compress}
                onChange={(e) => setCompress(e.target.checked)}
                className="h-4 w-4 accent-indigo-500"
              />
            </label>
          </div>
        </div>

        {/* Secure Wipe / Shredder */}
        <div
          className={`rounded-xl border p-4 transition ${
            shredOriginal
              ? "border-rose-500/50 bg-rose-500/5"
              : "border-zinc-800/80 bg-black/60"
          }`}
        >
          <div className="flex flex-wrap items-center justify-between gap-3">
            <label className="flex cursor-pointer items-center gap-3">
              <input
                type="checkbox"
                checked={shredOriginal}
                onChange={(e) => setShredOriginal(e.target.checked)}
                className="h-4 w-4 accent-rose-500"
              />
              <div>
                <p className="text-sm font-semibold text-white">
                  Secure Wipe Originals After Encryption (Shredder)
                </p>
                <p className="text-xs text-zinc-400">
                  Irreversible: overwrites original files with random bytes, 0xFF, and zeros, scrubs filenames, and deletes them.
                </p>
              </div>
            </label>

            {shredOriginal && (
              <select
                value={shredPasses}
                onChange={(e) => setShredPasses(Number(e.target.value))}
                className="rounded-xl border border-rose-500/40 bg-black px-3 py-1.5 text-xs font-medium text-rose-200 focus:border-rose-400 focus:outline-none"
              >
                <option value={1}>1-Pass (Fast Random)</option>
                <option value={3}>3-Pass (Random + 0xFF + Zeros)</option>
                <option value={7}>7-Pass (Paranoid Multi-Pass)</option>
              </select>
            )}
          </div>
        </div>
      </section>

      {/* Progress / Error / Batch Result */}
      {progress && busy && (
        <div className="rounded-2xl border border-cyan-500/30 bg-zinc-950/90 p-4">
          <div className="flex items-center justify-between text-xs font-medium">
            <span className="flex items-center gap-2 text-cyan-300">
              <Cpu className="h-4 w-4 animate-pulse" />
              {batchLabel ? `${batchLabel} — ${progress.stage}` : progress.stage}
            </span>
            <span className="font-mono text-zinc-300">{progress.percent}%</span>
          </div>
          <div className="mt-2 h-2 w-full overflow-hidden rounded-full bg-zinc-900">
            <div
              className="h-full bg-gradient-to-r from-cyan-400 to-indigo-500 transition-all duration-200"
              style={{ width: `${progress.percent}%` }}
            />
          </div>
        </div>
      )}

      {error && (
        <div className="flex items-start gap-3 rounded-2xl border border-rose-500/40 bg-rose-500/10 p-4 text-sm text-rose-200">
          <ShieldAlert className="mt-0.5 h-5 w-5 shrink-0 text-rose-400" />
          <span>{error}</span>
        </div>
      )}

      {!busy && doneCount > 0 && (
        <div className="rounded-2xl border border-emerald-500/40 bg-emerald-500/10 p-4 text-sm font-medium text-emerald-300 flex items-center gap-2.5">
          <CheckCircle2 className="h-5 w-5 shrink-0" />
          <span>
            Encrypted {doneCount} of {targets.length} item(s) successfully!
          </span>
        </div>
      )}

      <div className="flex justify-end">
        <button
          type="button"
          disabled={busy || targets.length === 0}
          onClick={handleEncrypt}
          className="inline-flex items-center gap-2.5 rounded-xl bg-gradient-to-r from-cyan-400 to-indigo-500 px-6 py-3 text-sm font-semibold text-black shadow-lg shadow-indigo-500/20 transition hover:brightness-110 disabled:cursor-not-allowed disabled:opacity-40"
        >
          <Lock className="h-4 w-4" />
          {busy
            ? "Encrypting..."
            : targets.length > 1
            ? `Encrypt ${targets.length} Items`
            : "Encrypt & Generate Binary"}
        </button>
      </div>

      <PasswordGeneratorModal
        open={genOpen}
        onClose={() => setGenOpen(false)}
        onUseSecret={(secret) => {
          setPassphrase(secret);
          setConfirmPass(secret);
        }}
      />
    </div>
  );
}
