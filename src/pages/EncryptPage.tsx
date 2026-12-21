import Select from "../components/Select";
import { useEffect, useState } from "react";
import { useSearchParams } from "react-router";
import { open, save } from "@tauri-apps/plugin-dialog";
import {
  CheckCircle2,
  Cpu,
  Dices,
  Eye,
  EyeOff,
  FileArchive,
  FileKey2,
  FilePlus2,
  Folder,
  FolderPlus,
  KeyRound,
  Lock,
  Plus,
  QrCode,
  Save,
  ShieldAlert,
  Sparkles,
  Trash2,
  X,
} from "lucide-react";
import { api, formatBytes } from "../lib/tauri";
import { estimateEntropy } from "../lib/entropy";
import { useJobs } from "../lib/jobs";
import { useAutoDismiss } from "../lib/useAutoDismiss";
import {
  loadEncryptionPresets,
  saveEncryptionPresets,
  type EncryptionPreset,
} from "../lib/presets";
import { useTauriDrop } from "../hooks/useTauriDrop";
import { takeDrop } from "../lib/pendingDrop";
import { PasswordGeneratorModal } from "../components/PasswordGeneratorModal";
import { QrCodeModal } from "../components/QrCodeModal";
import type {
  CipherSuite,
  CompressionAlgo,
  CryptoProgress,
  EncryptResult,
  KdfPreset,
  KeyMode,
  KeyPairSummary,
  PasswordCheckReport,
  PathInfo,
  ZstdLevel,
} from "../types/crypto";

interface ItemOutcome {
  status: "pending" | "processing" | "done" | "error";
  result?: EncryptResult;
  error?: string;
}

export function EncryptPage() {
  const jobs = useJobs();
  const [searchParams, setSearchParams] = useSearchParams();
  const [targets, setTargets] = useState<PathInfo[]>([]);
  const [outcomes, setOutcomes] = useState<Record<string, ItemOutcome>>({});
  const [customSingleOutput, setCustomSingleOutput] = useState("");
  const extension = ".yec";
  const [cipher, setCipher] = useState<CipherSuite>("XChaCha20Poly1305");
  const [keyMode, setKeyMode] = useState<KeyMode>("DualFactor");
  const [kdfPreset, setKdfPreset] = useState<KdfPreset>("Standard");
  const [compressionAlgo, setCompressionAlgo] = useState<CompressionAlgo>("Zstd");
  const [smartCompression, setSmartCompression] = useState(true);
  const [zstdLevel, setZstdLevel] = useState<ZstdLevel>("Balanced");
  const [shredOriginal, setShredOriginal] = useState(false);
  const [shredPasses, setShredPasses] = useState<number>(3);
  const [selfDestroy, setSelfDestroy] = useState(false);
  const [maxFailedAttempts, setMaxFailedAttempts] = useState<number>(3);
  const [expiryPreset, setExpiryPreset] = useState<
    "none" | "24h" | "48h" | "7d" | "30d" | "custom"
  >("none");
  const [customExpiry, setCustomExpiry] = useState("");
  const [shredOnExpiry, setShredOnExpiry] = useState(false);
  const [anonymizeMetadata, setAnonymizeMetadata] = useState(false);
  const [presets, setPresets] = useState<EncryptionPreset[]>(() =>
    loadEncryptionPresets()
  );
  const [activePresetId, setActivePresetId] = useState<string | null>(null);
  const [savingPreset, setSavingPreset] = useState(false);
  const [presetName, setPresetName] = useState("");

  const [passphrase, setPassphrase] = useState("");
  const [confirmPass, setConfirmPass] = useState("");
  const [showPass, setShowPass] = useState(false);
  const [genOpen, setGenOpen] = useState(false);
  const [airGapQrOpen, setAirGapQrOpen] = useState(false);
  const [pwCheck, setPwCheck] = useState<PasswordCheckReport | null>(null);

  const [keys, setKeys] = useState<KeyPairSummary[]>([]);
  const [selectedKeyIds, setSelectedKeyIds] = useState<string[]>([]);
  const [externalKeys, setExternalKeys] = useState<string[]>([]);
  const [externalDraft, setExternalDraft] = useState("");
  const [keyfilePath, setKeyfilePath] = useState("");

  const [busy, setBusy] = useState(false);
  const [batchLabel, setBatchLabel] = useState("");
  const [progress, setProgress] = useState<CryptoProgress | null>(null);
  const [error, setError] = useState<string | null>(null);

  useAutoDismiss(error, () => setError(null), 6000);

  useEffect(() => {
    if (!passphrase) {
      setPwCheck(null);
      return;
    }
    api.checkPasswordStrength(passphrase).then(setPwCheck).catch(() => {});
  }, [passphrase]);

  const handleOpenAirGapQr = async () => {
    if (!passphrase) {
      try {
        const res = await api.generateSecret({
          mode: "password",
          length: 24,
          uppercase: true,
          lowercase: true,
          digits: true,
          symbols: true,
        });
        setPassphrase(res.secret);
        setConfirmPass(res.secret);
      } catch {
        return;
      }
    }
    setAirGapQrOpen(true);
  };

  useEffect(() => {
    api
      .listKeys()
      .then((list) => {
        setKeys(list);
        if (list.length > 0) {
          setSelectedKeyIds([list[0].id]);
        } else {
          setKeyMode("Passphrase");
        }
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

  useEffect(() => {
    const initialTarget = searchParams.get("target");
    if (initialTarget) {
      void addTargetPaths([initialTarget]);
      setSearchParams({}, { replace: true });
    }
  }, [searchParams, setSearchParams]);

  // Files dropped on the window while another page was open.
  useEffect(() => {
    const dropped = takeDrop();
    if (dropped) void addTargetPaths(dropped);
    try {
      const prefill = sessionStorage.getItem("yec_encrypt_prefill");
      if (prefill) {
        sessionStorage.removeItem("yec_encrypt_prefill");
        const paths = JSON.parse(prefill) as unknown;
        if (Array.isArray(paths) && paths.length > 0) {
          void addTargetPaths(paths.filter((p): p is string => typeof p === "string"));
        }
      }
    } catch {
      // ignore invalid prefill
    }
    // eslint-disable-next-line react-hooks/exhaustive-deps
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
        setCustomSingleOutput(
          anonymizeMetadata
            ? generateBlindOutputPath(next[0].path, extension)
            : `${next[0].path}${extension}`
        );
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
        setCustomSingleOutput(
          anonymizeMetadata
            ? generateBlindOutputPath(next[0].path, extension)
            : `${next[0].path}${extension}`
        );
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

  const handlePickOutput = async () => {
    if (targets.length !== 1) return;
    const chosen = await save({
      title: "Save encrypted binary",
      defaultPath: customSingleOutput || `${targets[0].path}${extension}`,
      filters: [{ name: "YeCrypt Binary", extensions: ["yec"] }],
    });
    if (chosen) setCustomSingleOutput(chosen);
  };

  const toggleRecipientKey = (id: string) => {
    setSelectedKeyIds((prev) =>
      prev.includes(id) ? prev.filter((k) => k !== id) : [...prev, id]
    );
  };

  const addExternalKey = () => {
    const trimmed = externalDraft.trim();
    if (!trimmed) return;
    if (!externalKeys.includes(trimmed)) {
      setExternalKeys((prev) => [...prev, trimmed]);
    }
    setExternalDraft("");
  };

  const handleSelectKeyfile = async () => {
    const selected = await open({
      directory: false,
      multiple: false,
      title: "Select arbitrary Keyfile (photo, USB token, binary)",
    });
    if (selected && !Array.isArray(selected)) setKeyfilePath(selected);
  };

  const applyPreset = (p: EncryptionPreset) => {
    setCipher(p.cipher);
    setKeyMode(p.keyMode);
    setKdfPreset(p.kdfPreset);
    setCompressionAlgo(
      p.compressionAlgo ?? (p.compress ? "Deflate" : "None")
    );
    setZstdLevel(p.zstdLevel ?? "Balanced");
    setSelectedKeyIds(p.selectedKeyIds);
    setExternalKeys(p.externalKeys);
    setKeyfilePath(p.keyfilePath);
    setShredOriginal(p.shredOriginal);
    setShredPasses(p.shredPasses);
    setSelfDestroy(p.selfDestroy);
    setMaxFailedAttempts(p.maxFailedAttempts);
    handleToggleAnonymize(Boolean(p.anonymizeMetadata));
    setActivePresetId(p.id);
  };

  const handleSavePreset = () => {
    const trimmed = presetName.trim();
    if (!trimmed) return;
    const newPreset: EncryptionPreset = {
      id: `${Date.now()}`,
      name: trimmed,
      extension,
      cipher,
      keyMode,
      kdfPreset,
      compress: compressionAlgo !== "None",
      compressionAlgo,
      zstdLevel,
      selectedKeyIds,
      externalKeys,
      keyfilePath,
      shredOriginal,
      shredPasses,
      selfDestroy,
      maxFailedAttempts,
      anonymizeMetadata,
    };
    const next = [...presets, newPreset];
    setPresets(next);
    saveEncryptionPresets(next);
    setActivePresetId(newPreset.id);
    setPresetName("");
    setSavingPreset(false);
  };

  const handleDeletePreset = (id: string) => {
    const next = presets.filter((p) => p.id !== id);
    setPresets(next);
    saveEncryptionPresets(next);
    if (activePresetId === id) setActivePresetId(null);
  };

  const generateBlindOutputPath = (sourcePath: string, ext: string) => {
    const bytes = new Uint8Array(3);
    crypto.getRandomValues(bytes);
    const hex = Array.from(bytes, (b) => b.toString(16).padStart(2, "0")).join("");
    const sepIdx = Math.max(sourcePath.lastIndexOf("\\"), sourcePath.lastIndexOf("/"));
    const dir = sepIdx >= 0 ? sourcePath.slice(0, sepIdx + 1) : "";
    return `${dir}vault_${hex}${ext}`;
  };

  const handleToggleAnonymize = (checked: boolean) => {
    setAnonymizeMetadata(checked);
    if (targets.length === 1) {
      setCustomSingleOutput(
        checked
          ? generateBlindOutputPath(targets[0].path, extension)
          : `${targets[0].path}${extension}`
      );
    }
  };

  const resolvedPublicKeys = (): string[] => {
    if (keyMode === "Passphrase") return [];
    const fromVault = keys
      .filter((k) => selectedKeyIds.includes(k.id))
      .map((k) => k.publicKeyB64);
    const pending = externalDraft.trim() ? [externalDraft.trim()] : [];
    return Array.from(new Set([...fromVault, ...externalKeys, ...pending]));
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
    const pubKeys = resolvedPublicKeys();
    if ((keyMode === "PqcHybrid" || keyMode === "DualFactor") && pubKeys.length === 0) {
      setError("Select at least one ML-KEM-1024 key from the PQC Key Vault or add an external public key.");
      return;
    }

    const nowSec = Math.floor(Date.now() / 1000);
    let expiresAtUnix = 0;
    if (expiryPreset === "24h") expiresAtUnix = nowSec + 86400;
    else if (expiryPreset === "48h") expiresAtUnix = nowSec + 172800;
    else if (expiryPreset === "7d") expiresAtUnix = nowSec + 604800;
    else if (expiryPreset === "30d") expiresAtUnix = nowSec + 2592000;
    else if (expiryPreset === "custom" && customExpiry) {
      const parsed = Math.floor(new Date(customExpiry).getTime() / 1000);
      if (Number.isFinite(parsed) && parsed > nowSec) {
        expiresAtUnix = parsed;
      } else {
        setError("Custom expiration date must be in the future.");
        return;
      }
    }

    setBusy(true);
    const initial: Record<string, ItemOutcome> = {};
    for (const t of targets) initial[t.path] = { status: "pending" };
    setOutcomes(initial);

    // Resolve per-item smart compression before queuing.
    const resolvedAlgos = smartCompression
      ? await Promise.all(
          targets.map((item) =>
            api
              .suggestSmartCompression(item.path, compressionAlgo)
              .then(([algo]) => algo)
              .catch(() => compressionAlgo)
          )
        )
      : targets.map(() => compressionAlgo);

    // Queue every item up-front so the task queue shows (and can cancel) the whole batch.
    const runs = targets.map((item, idx) => {
      const itemAlgo = resolvedAlgos[idx] ?? compressionAlgo;
      const outPath =
        targets.length === 1 && customSingleOutput.trim()
          ? customSingleOutput.trim()
          : anonymizeMetadata
          ? generateBlindOutputPath(item.path, extension)
          : `${item.path}${extension}`;
      const promise = jobs.run<EncryptResult>({
        kind: "encrypt",
        req: {
          inputPath: item.path,
          outputPath: outPath,
          cipher,
          keyMode,
          kdfPreset,
          compress: itemAlgo !== "None",
          compressionAlgo: itemAlgo,
          zstdLevel,
          passphrase: keyMode === "PqcHybrid" ? null : passphrase,
          recipientPublicKeysB64: pubKeys,
          keyfilePath: keyfilePath.trim() || null,
          shredOriginal,
          shredPasses,
          maxFailedAttempts: selfDestroy ? maxFailedAttempts : 0,
          expiresAtUnix,
          shredOnExpiry: expiresAtUnix > 0 ? shredOnExpiry : false,
          anonymizeMetadata,
        },
      });
      promise.catch(() => {}); // outcome is handled below; avoid unhandled-rejection noise
      return promise;
    });

    for (let i = 0; i < targets.length; i++) {
      const item = targets[i];

      setBatchLabel(`[${i + 1}/${targets.length}] ${item.name}`);
      setOutcomes((prev) => ({ ...prev, [item.path]: { status: "processing" } }));
      setProgress({
        stage: "Starting cryptographic pipeline",
        percent: 5,
        processedBytes: 0,
        totalBytes: item.size,
      });

      try {
        const res = await runs[i];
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
          <div className="mt-4 pt-1">
            {targets.length === 1 ? (
              <div>
                <label className="mb-1.5 block text-xs font-medium text-zinc-400">
                  Output Binary
                </label>
                <div className="flex items-center gap-2">
                  <input
                    type="text"
                    value={customSingleOutput}
                    onChange={(e) => setCustomSingleOutput(e.target.value)}
                    className="min-w-0 flex-1 rounded-xl border border-zinc-800/80 bg-black px-3.5 py-2 font-mono text-xs text-zinc-200 focus:border-cyan-500 focus:outline-none"
                  />
                  <button
                    type="button"
                    onClick={handlePickOutput}
                    className="rounded-xl border border-zinc-800 bg-zinc-900 px-3 py-2 text-xs font-medium text-zinc-200 hover:bg-zinc-800"
                  >
                    Browse...
                  </button>
                </div>
              </div>
            ) : (
              <div className="text-xs text-zinc-400">
                Output binaries will be saved next to each source item with the{" "}
                <span className="font-mono text-cyan-300">{extension}</span> extension.
              </div>
            )}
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
        <div className="flex flex-wrap items-center justify-between gap-2">
          <h3 className="text-sm font-semibold uppercase tracking-wider text-zinc-300">
            2. Post-Quantum Cryptographic Profile
          </h3>
          <button
            type="button"
            onClick={() => setSavingPreset((v) => !v)}
            className="inline-flex items-center gap-1.5 rounded-lg border border-zinc-800 bg-zinc-900 px-3 py-1.5 text-xs font-medium text-cyan-300 hover:border-cyan-500/40"
          >
            <Save className="h-3.5 w-3.5" />
            Save as Preset
          </button>
        </div>

        {(presets.length > 0 || savingPreset) && (
          <div className="space-y-2.5 rounded-xl border border-zinc-800/80 bg-black/70 p-3.5">
            {presets.length > 0 && (
              <div className="flex flex-wrap items-center gap-2">
                <span className="text-[11px] font-semibold uppercase tracking-wider text-zinc-500">
                  Presets:
                </span>
                {presets.map((p) => (
                  <div
                    key={p.id}
                    className={`inline-flex items-center gap-1.5 rounded-lg border px-2.5 py-1 text-xs transition ${
                      activePresetId === p.id
                        ? "border-cyan-500/60 bg-cyan-500/15 text-cyan-200"
                        : "border-zinc-800 bg-zinc-900 text-zinc-300 hover:border-zinc-700"
                    }`}
                  >
                    <button
                      type="button"
                      onClick={() => applyPreset(p)}
                      className="font-medium"
                    >
                      {p.name}
                    </button>
                    <button
                      type="button"
                      onClick={() => handleDeletePreset(p.id)}
                      title="Delete preset"
                      className="text-zinc-500 hover:text-rose-400"
                    >
                      <X className="h-3 w-3" />
                    </button>
                  </div>
                ))}
              </div>
            )}

            {savingPreset && (
              <div className="flex gap-2">
                <input
                  type="text"
                  value={presetName}
                  onChange={(e) => setPresetName(e.target.value)}
                  placeholder="Preset name (e.g. Personal 3FA Backup, Team Release)..."
                  className="flex-1 rounded-xl border border-zinc-800 bg-black px-3 py-1.5 text-xs text-white focus:border-cyan-500 focus:outline-none"
                />
                <button
                  type="button"
                  disabled={!presetName.trim()}
                  onClick={handleSavePreset}
                  className="rounded-xl bg-linear-to-r from-cyan-400 to-indigo-500 px-3.5 py-1.5 text-xs font-semibold text-black disabled:opacity-40"
                >
                  Save
                </button>
              </div>
            )}
          </div>
        )}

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

        {/* Key Selection for Multi-Recipient PQC */}
        {(keyMode === "PqcHybrid" || keyMode === "DualFactor") && (
          <div className="space-y-3 rounded-xl border border-zinc-800/80 bg-black/80 p-4">
            <div className="flex items-center justify-between">
              <label className="flex items-center gap-2 text-xs font-semibold text-zinc-300">
                <KeyRound className="h-4 w-4 text-cyan-400" />
                Recipients (ML-KEM-1024 + X25519) &mdash; Select 1 or More
              </label>
              <span className="text-[11px] text-cyan-300">
                {resolvedPublicKeys().length} recipient(s) selected
              </span>
            </div>

            {keys.length > 0 && (
              <div className="grid gap-2 sm:grid-cols-2">
                {keys.map((k) => {
                  const checked = selectedKeyIds.includes(k.id);
                  return (
                    <label
                      key={k.id}
                      className={`flex cursor-pointer items-center gap-2.5 rounded-xl border px-3 py-2 text-xs transition ${
                        checked
                          ? "border-cyan-500/50 bg-cyan-500/10 text-white"
                          : "border-zinc-800 bg-zinc-950 text-zinc-400 hover:border-zinc-700"
                      }`}
                    >
                      <input
                        type="checkbox"
                        checked={checked}
                        onChange={() => toggleRecipientKey(k.id)}
                        className="h-3.5 w-3.5 accent-cyan-400"
                      />
                      <div className="min-w-0 flex-1">
                        <p className="truncate font-medium">{k.label}</p>
                        <p className="truncate font-mono text-[10px] text-zinc-500">
                          FP: {k.fingerprintHex.slice(0, 16)}...
                        </p>
                      </div>
                    </label>
                  );
                })}
              </div>
            )}

            {externalKeys.length > 0 && (
              <div className="space-y-1.5">
                {externalKeys.map((ek, idx) => (
                  <div
                    key={ek}
                    className="flex items-center justify-between gap-2 rounded-lg border border-zinc-800 bg-zinc-950 px-3 py-1.5 font-mono text-[11px] text-zinc-300"
                  >
                    <span className="truncate">
                      External #{idx + 1}: {ek.slice(0, 36)}...
                    </span>
                    <button
                      type="button"
                      onClick={() =>
                        setExternalKeys((prev) => prev.filter((item) => item !== ek))
                      }
                      className="text-zinc-500 hover:text-rose-400"
                    >
                      <X className="h-3.5 w-3.5" />
                    </button>
                  </div>
                ))}
              </div>
            )}

            <div className="flex gap-2">
              <input
                type="text"
                value={externalDraft}
                onChange={(e) => setExternalDraft(e.target.value)}
                placeholder="Paste external Base64 public key (YEPK...) to add recipient"
                className="flex-1 rounded-xl border border-zinc-800/80 bg-zinc-950 px-3 py-2 font-mono text-xs text-zinc-200 focus:border-cyan-500 focus:outline-none"
              />
              <button
                type="button"
                onClick={addExternalKey}
                className="inline-flex items-center gap-1 rounded-xl border border-zinc-800 bg-zinc-900 px-3 py-2 text-xs font-medium text-zinc-200 hover:border-cyan-500/40"
              >
                <Plus className="h-3.5 w-3.5 text-cyan-400" />
                Add
              </button>
            </div>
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
                  <div className="flex items-center gap-3">
                    <button
                      type="button"
                      onClick={() => void handleOpenAirGapQr()}
                      title="Out-of-Band Air-Gap QR Key Handoff"
                      className="inline-flex items-center gap-1 text-[11px] font-medium text-indigo-300 hover:text-indigo-200"
                    >
                      <QrCode className="h-3.5 w-3.5" />
                      Air-Gap QR
                    </button>
                    <button
                      type="button"
                      onClick={() => setGenOpen(true)}
                      className="inline-flex items-center gap-1 text-[11px] font-medium text-cyan-400 hover:text-cyan-300"
                    >
                      <Dices className="h-3.5 w-3.5" />
                      Generate
                    </button>
                  </div>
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
                {pwCheck && pwCheck.warnings.length > 0 && (
                  <p
                    className={`text-[11px] ${
                      pwCheck.isCommonBreach ? "text-rose-400" : "text-amber-300"
                    }`}
                  >
                    {pwCheck.warnings[0]}
                  </p>
                )}
              </div>
            )}
          </div>
        )}

        {/* Optional Keyfile (3FA) */}
        <div className="rounded-xl border border-zinc-800/80 bg-black/60 p-4 space-y-2.5">
          <div className="flex items-center justify-between">
            <div className="flex items-center gap-2">
              <FileKey2 className="h-4 w-4 text-indigo-400" />
              <span className="text-xs font-semibold text-zinc-200">
                Physical Keyfile (Optional 3FA &mdash; mixed via SHA3-256 + HKDF-SHA3-512)
              </span>
            </div>
            {keyfilePath && (
              <button
                type="button"
                onClick={() => setKeyfilePath("")}
                className="text-xs text-zinc-400 hover:text-rose-300"
              >
                Remove
              </button>
            )}
          </div>
          <div className="flex gap-2">
            <input
              type="text"
              value={keyfilePath}
              onChange={(e) => setKeyfilePath(e.target.value)}
              placeholder="Optional: select any file (photo, USB key, binary) as an extra factor..."
              className="flex-1 rounded-xl border border-zinc-800/80 bg-black px-3 py-2 font-mono text-xs text-zinc-200 focus:border-cyan-500 focus:outline-none"
            />
            <button
              type="button"
              onClick={handleSelectKeyfile}
              className="rounded-xl border border-zinc-800 bg-zinc-900 px-3.5 py-2 text-xs font-medium text-zinc-200 hover:border-indigo-500/50"
            >
              Select Keyfile...
            </button>
          </div>
        </div>

        {/* Cipher & KDF Options */}
        <div className="grid gap-4 pt-1 md:grid-cols-3">
          <div>
            <label className="mb-1.5 block text-xs font-medium text-zinc-400">
              Symmetric Cipher (256-bit AEAD)
            </label>
            <Select
              value={cipher}
              onChange={(e) => setCipher(e.target.value as CipherSuite)}
              className="w-full rounded-xl border border-zinc-800/80 bg-black px-3 py-2 text-sm text-zinc-200 focus:border-cyan-500 focus:outline-none"
            >
              <option value="XChaCha20Poly1305">XChaCha20-Poly1305 (Recommended)</option>
              <option value="Aes256Gcm">AES-256-GCM (NIST)</option>
            </Select>
          </div>

          <div>
            <label className="mb-1.5 block text-xs font-medium text-zinc-400">
              Argon2id Memory Cost
            </label>
            <Select
              value={kdfPreset}
              disabled={keyMode === "PqcHybrid"}
              onChange={(e) => setKdfPreset(e.target.value as KdfPreset)}
              className="w-full rounded-xl border border-zinc-800/80 bg-black px-3 py-2 text-sm text-zinc-200 disabled:opacity-40 focus:border-cyan-500 focus:outline-none"
            >
              <option value="Standard">Standard (64 MiB, t=3)</option>
              <option value="High">High (128 MiB, t=4)</option>
              <option value="Paranoid">Paranoid (256 MiB, t=6)</option>
            </Select>
          </div>

          <div>
            <label className="mb-1.5 block text-xs font-medium text-zinc-400">
              Compression Algorithm
            </label>
            <div className="flex gap-2">
              <Select
                value={compressionAlgo}
                onChange={(e) =>
                  setCompressionAlgo(e.target.value as CompressionAlgo)
                }
                className="min-w-0 flex-1 rounded-xl border border-zinc-800/80 bg-black px-3 py-2 text-sm text-zinc-200 focus:border-cyan-500 focus:outline-none"
              >
                <option value="Zstd">Zstandard (zstd · Fast)</option>
                <option value="Xz">XZ / LZMA2 (Smallest, slow)</option>
                <option value="Brotli">Brotli (Small, text-friendly)</option>
                <option value="Bzip2">Bzip2 (Small, slow)</option>
                <option value="Lz4">LZ4 (Fastest, larger)</option>
                <option value="Deflate">Deflate (Legacy)</option>
                <option value="None">None (Store)</option>
              </Select>
              {compressionAlgo === "Zstd" && (
                <Select
                  value={zstdLevel}
                  onChange={(e) => setZstdLevel(e.target.value as ZstdLevel)}
                  className="rounded-xl border border-zinc-800/80 bg-black px-2.5 py-2 text-xs text-cyan-300 focus:border-cyan-500 focus:outline-none"
                >
                  <option value="Fast">Fast</option>
                  <option value="Balanced">Balanced</option>
                  <option value="Max">Max</option>
                </Select>
              )}
            </div>
            <label className="mt-2 flex cursor-pointer items-center gap-2 text-[11px] text-zinc-400">
              <input
                type="checkbox"
                checked={smartCompression}
                onChange={(e) => setSmartCompression(e.target.checked)}
                className="accent-cyan-400"
              />
              <span>
                Smart Encrypt (auto-skip <code className="text-zinc-300">.mp4</code>,{" "}
                <code className="text-zinc-300">.jpg</code>,{" "}
                <code className="text-zinc-300">.zip</code>,{" "}
                <code className="text-zinc-300">.pdf</code>; compress text/code/SQL)
              </span>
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
              <Select
                value={shredPasses}
                onChange={(e) => setShredPasses(Number(e.target.value))}
                className="rounded-xl border border-rose-500/40 bg-black px-3 py-1.5 text-xs font-medium text-rose-200 focus:border-rose-400 focus:outline-none"
              >
                <option value={1}>1-Pass (Fast Random)</option>
                <option value={3}>3-Pass (Random + 0xFF + Zeros)</option>
                <option value={7}>7-Pass (Paranoid Multi-Pass)</option>
              </Select>
            )}
          </div>
        </div>
        {/* Blind Container (Anonymize Names & Timestamps) */}
        <div
          className={`rounded-xl border p-4 transition ${
            anonymizeMetadata
              ? "border-cyan-500/50 bg-cyan-500/5"
              : "border-zinc-800/80 bg-black/60"
          }`}
        >
          <label className="flex cursor-pointer items-center gap-3">
            <input
              type="checkbox"
              checked={anonymizeMetadata}
              onChange={(e) => handleToggleAnonymize(e.target.checked)}
              className="h-4 w-4 accent-cyan-400"
            />
            <div>
              <p className="text-sm font-semibold text-white">
                Blind .yec Container (Anonymize Names &amp; Timestamps)
              </p>
              <p className="text-xs text-zinc-400">
                Replaces the output and internal name with a random identifier (e.g. vault_9f4a2c.yec) and zeroes modification timestamps inside the container.
              </p>
            </div>
          </label>
        </div>

        {/* Embedded Self-Destroy Policy */}
        <div
          className={`rounded-xl border p-4 transition ${
            selfDestroy
              ? "border-rose-500/50 bg-rose-500/5"
              : "border-zinc-800/80 bg-black/60"
          }`}
        >
          <div className="flex flex-wrap items-center justify-between gap-3">
            <label className="flex cursor-pointer items-center gap-3">
              <input
                type="checkbox"
                checked={selfDestroy}
                onChange={(e) => setSelfDestroy(e.target.checked)}
                className="h-4 w-4 accent-rose-500"
              />
              <div>
                <p className="text-sm font-semibold text-white">
                  Self-Destroy Binary on Failed Decryption
                </p>
                <p className="text-xs text-zinc-400">
                  Embeds an authenticated policy in the `.yec` header: automatically shreds the binary after X consecutive wrong decryption attempts.
                </p>
              </div>
            </label>

            {selfDestroy && (
              <Select
                value={maxFailedAttempts}
                onChange={(e) => setMaxFailedAttempts(Number(e.target.value))}
                className="rounded-xl border border-rose-500/40 bg-black px-3 py-1.5 text-xs font-medium text-rose-200 focus:border-rose-400 focus:outline-none"
              >
                <option value={3}>After 3 failures</option>
                <option value={5}>After 5 failures</option>
                <option value={10}>After 10 failures</option>
              </Select>
            )}
          </div>
        </div>

        {/* Time-Locked Expiration Policy */}
        <div
          className={`rounded-xl border p-4 transition ${
            expiryPreset !== "none"
              ? "border-amber-500/40 bg-amber-500/5"
              : "border-zinc-800/80 bg-black/60"
          }`}
        >
          <div className="flex flex-wrap items-center justify-between gap-3">
            <div>
              <p className="text-sm font-semibold text-white">
                Time-Locked Expiration (.yec Deadline)
              </p>
              <p className="text-xs text-zinc-400">
                Embeds an authenticated expiration timestamp in the header; decryption is blocked once expired.
              </p>
            </div>
            <Select
              value={expiryPreset}
              onChange={(e) =>
                setExpiryPreset(
                  e.target.value as "none" | "24h" | "48h" | "7d" | "30d" | "custom"
                )
              }
              className="rounded-xl border border-zinc-800 bg-black px-3 py-1.5 text-xs font-medium text-zinc-200 focus:border-amber-400 focus:outline-none"
            >
              <option value="none">No expiration</option>
              <option value="24h">Valid for 24 hours</option>
              <option value="48h">Valid for 48 hours</option>
              <option value="7d">Valid for 7 days</option>
              <option value="30d">Valid for 30 days</option>
              <option value="custom">Custom date &amp; time</option>
            </Select>
          </div>

          {expiryPreset !== "none" && (
            <div className="mt-3 flex flex-wrap items-center justify-between gap-3 border-t border-zinc-800/60 pt-3">
              {expiryPreset === "custom" && (
                <input
                  type="datetime-local"
                  value={customExpiry}
                  onChange={(e) => setCustomExpiry(e.target.value)}
                  className="rounded-xl border border-zinc-800 bg-black px-3 py-1.5 text-xs text-zinc-100 focus:border-amber-400 focus:outline-none"
                />
              )}
              <label className="flex cursor-pointer items-center gap-2 text-xs text-amber-200">
                <input
                  type="checkbox"
                  checked={shredOnExpiry}
                  onChange={(e) => setShredOnExpiry(e.target.checked)}
                  className="h-4 w-4 accent-amber-400"
                />
                <span>Auto-shred binary if decryption is attempted after expiry</span>
              </label>
            </div>
          )}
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
              className="h-full bg-linear-to-r from-cyan-400 to-indigo-500 transition-all duration-200"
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
          className="inline-flex items-center gap-2.5 rounded-xl bg-linear-to-r from-cyan-400 to-indigo-500 px-6 py-3 text-sm font-semibold text-black shadow-lg shadow-indigo-500/20 transition hover:brightness-110 disabled:cursor-not-allowed disabled:opacity-40"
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
      <QrCodeModal
        open={airGapQrOpen}
        title="Air-Gap Key Handoff QR"
        subtitle="Scan on an offline device to transfer this unlock passphrase out-of-band."
        value={passphrase}
        onClose={() => setAirGapQrOpen(false)}
      />
    </div>
  );
}
