import Select from "../components/Select";
import { useEffect, useState } from "react";
import { useSearchParams } from "react-router";
import { open } from "@tauri-apps/plugin-dialog";
import {
  CheckCircle2,
  Cpu,
  Eye,
  File,
  FileKey2,
  Flame,
  Folder,
  FolderOpen,
  FolderSearch,
  HardDrive,
  Search,
  ShieldAlert,
  Trash2,
  Unlock,
  X,
} from "lucide-react";
import { SecureViewerModal } from "../components/SecureViewerModal";
import { api, formatBytes } from "../lib/tauri";
import { useVaultSession } from "../lib/session";
import { useAutoDismiss } from "../lib/useAutoDismiss";
import { useTauriDrop } from "../hooks/useTauriDrop";
import { takeDrop } from "../lib/pendingDrop";
import type {
  ArchiveListingResult,
  CryptoProgress,
  DecryptResult,
  MountedDiskInfo,
  InMemoryPreviewResult,
  InspectReport,
  KeyPairSummary,
} from "../types/crypto";

interface QueuedBinary {
  path: string;
  name: string;
  report: InspectReport;
}

interface DecryptOutcome {
  status: "pending" | "processing" | "done" | "error" | "destroyed";
  result?: DecryptResult;
  error?: string;
}

export function DecryptPage() {
  const [searchParams, setSearchParams] = useSearchParams();
  const [queue, setQueue] = useState<QueuedBinary[]>([]);
  const [outcomes, setOutcomes] = useState<Record<string, DecryptOutcome>>({});
  const [outputDir, setOutputDir] = useState("");
  const [allowExtreme, setAllowExtreme] = useState(false);

  const [passphrase, setPassphrase] = useState("");
  const [keys, setKeys] = useState<KeyPairSummary[]>([]);
  const [selectedKeyId, setSelectedKeyId] = useState("");
  const [keyPassphrase, setKeyPassphrase] = useState("");
  const [keyfilePath, setKeyfilePath] = useState("");
  const { getKeyPassphrase, isKeyUnlocked, rememberKeyPassphrase } = useVaultSession();

  const [busy, setBusy] = useState(false);
  const [mountedInfo, setMountedInfo] = useState<MountedDiskInfo | null>(null);
  const [mountDrive, setMountDrive] = useState("Z:");
  const [mountCapacityMib, setMountCapacityMib] = useState<number>(0);
  const [mountAutoDismount, setMountAutoDismount] = useState<number>(30);
  const [batchLabel, setBatchLabel] = useState("");
  const [progress, setProgress] = useState<CryptoProgress | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [ephemeralCount, setEphemeralCount] = useState(0);
  const [ephemeralNotice, setEphemeralNotice] = useState<string | null>(null);
  const [archiveListing, setArchiveListing] = useState<ArchiveListingResult | null>(null);
  const [selectedArchivePaths, setSelectedArchivePaths] = useState<string[]>([]);
  const [archiveFilter, setArchiveFilter] = useState("");
  const [previewData, setPreviewData] = useState<InMemoryPreviewResult | null>(null);

  useAutoDismiss(error, () => setError(null), 6000);
  useAutoDismiss(ephemeralNotice, () => setEphemeralNotice(null), 5000);

  useEffect(() => {
    api.listEphemeralSessions().then((s) => setEphemeralCount(s.length)).catch(() => {});
    api.listKeys().then(setKeys).catch(() => {});
    let unlisten: (() => void) | undefined;
    api.onProgress((p) => setProgress(p)).then((fn) => {
      unlisten = fn;
    });
    return () => {
      unlisten?.();
    };
  }, []);

  useEffect(() => {
    const initialFile = searchParams.get("file");
    if (initialFile) {
      void addBinaryPaths([initialFile]);
      setSearchParams({}, { replace: true });
    }
  }, [searchParams, setSearchParams]);

  // Containers dropped on the window while another page was open.
  useEffect(() => {
    const dropped = takeDrop();
    if (dropped) void addBinaryPaths(dropped);
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, []);

  const addBinaryPaths = async (paths: string[]) => {
    setError(null);
    const normalized = Array.from(
      new Set(
        paths.map((p) =>
          /\.part\d+$/i.test(p) ? p.replace(/\.part\d+$/i, ".part001") : p
        )
      )
    );
    const loaded: QueuedBinary[] = [];
    for (const p of normalized) {
      try {
        const info = await api.inspectTarget(p);
        const name = p.split(/[\\/]/).pop() || p;
        loaded.push({ path: p, name, report: info });
      } catch (err) {
        setError(`${p}: ${String(err)}`);
      }
    }
    if (loaded.length === 0) return;

    setQueue((prev) => {
      const existing = new Set(prev.map((q) => q.path));
      const next = [...prev];
      for (const item of loaded) {
        if (!existing.has(item.path)) {
          next.push(item);
          existing.add(item.path);
        }
      }
      return next;
    });
    setOutcomes({});

    if (!outputDir) {
      const rawParent = loaded[0].path.replace(/[\\/][^\\/]+$/, "");
      if (rawParent) {
        const normalizedParent = /^[A-Za-z]:$/.test(rawParent)
          ? `${rawParent}\\`
          : rawParent;
        setOutputDir(normalizedParent);
      }
    }

    if (!selectedKeyId && keys.length > 0) {
      for (const item of loaded) {
        const match = keys.find((k) =>
          item.report.recipientFingerprintsHex.includes(k.fingerprintHex)
        );
        if (match) {
          setSelectedKeyId(match.id);
          break;
        }
      }
    }
  };

  const isDragging = useTauriDrop((paths) => {
    if (paths.length > 0 && !busy) void addBinaryPaths(paths);
  });

  const removeBinary = (pathToRemove: string) => {
    setQueue((prev) => prev.filter((q) => q.path !== pathToRemove));
    setOutcomes((prev) => {
      const copy = { ...prev };
      delete copy[pathToRemove];
      return copy;
    });
    setArchiveListing(null);
    setSelectedArchivePaths([]);
    setArchiveFilter("");
  };

  const clearAll = () => {
    setQueue([]);
    setOutcomes({});
    setError(null);
    setArchiveListing(null);
    setSelectedArchivePaths([]);
    setArchiveFilter("");
  };

  const handleSelectBinaries = async () => {
    const selected = await open({
      directory: false,
      multiple: true,
      title: "Select one or more YeCrypt binaries (.yec / .bin / .part001)",
      filters: [{ name: "YeCrypt Binary", extensions: ["yec", "bin", "part001"] }],
    });
    if (!selected) return;
    const paths = Array.isArray(selected) ? selected : [selected];
    if (paths.length > 0) await addBinaryPaths(paths);
  };

  const handleSelectOutputDir = async () => {
    const dir = await open({
      directory: true,
      multiple: false,
      title: "Select destination folder",
    });
    if (dir && !Array.isArray(dir)) setOutputDir(dir);
  };

  const handleSelectKeyfile = async () => {
    const selected = await open({
      directory: false,
      multiple: false,
      title: "Select physical Keyfile (3FA)",
    });
    if (selected && !Array.isArray(selected)) setKeyfilePath(selected);
  };

  const needsPassphrase = queue.some(
    (q) =>
      q.report.keyMode.includes("Passphrase") ||
      q.report.keyMode.includes("Dual-Factor")
  );
  const needsPqcKey = queue.some((q) =>
    q.report.keyMode.includes("ML-KEM-1024")
  );
  const needsKeyfile = queue.some((q) => q.report.hasKeyfile);
  const selectedKey = keys.find((k) => k.id === selectedKeyId);

  const handleDecrypt = async () => {
    setError(null);
    if (queue.length === 0 || !outputDir.trim()) {
      setError("Add at least one encrypted binary and select a destination folder.");
      return;
    }

    setBusy(true);
    const initial: Record<string, DecryptOutcome> = {};
    for (const q of queue) initial[q.path] = { status: "pending" };
    setOutcomes(initial);

    for (let i = 0; i < queue.length; i++) {
      const item = queue[i];
      const itemNeedsPass =
        item.report.keyMode.includes("Passphrase") ||
        item.report.keyMode.includes("Dual-Factor");
      const itemNeedsPqc = item.report.keyMode.includes("ML-KEM-1024");

      const autoMatchedKey = keys.find((k) =>
        item.report.recipientFingerprintsHex.includes(k.fingerprintHex)
      );
      const effectiveKey =
        selectedKey ?? autoMatchedKey;

      setBatchLabel(`[${i + 1}/${queue.length}] ${item.name}`);
      setOutcomes((prev) => ({
        ...prev,
        [item.path]: { status: "processing" },
      }));
      setProgress({
        stage: "Reading binary header",
        percent: 5,
        processedBytes: 0,
        totalBytes: item.report.fileSize,
      });

      try {
        const effectiveKeyPass = effectiveKey?.hasPassphrase
          ? getKeyPassphrase(effectiveKey.id) ?? (keyPassphrase || null)
          : null;
        const res = await api.decryptTarget({
          inputPath: item.path,
          outputDir: outputDir.trim(),
          passphrase: itemNeedsPass ? passphrase : null,
          keyId: itemNeedsPqc ? effectiveKey?.id ?? null : null,
          keyPassphrase: effectiveKeyPass,
          keyfilePath: item.report.hasKeyfile ? keyfilePath.trim() || null : null,
          allowExtremeRatio: allowExtreme,
});
        if (effectiveKey?.hasPassphrase && effectiveKeyPass) {
          rememberKeyPassphrase(effectiveKey.id, effectiveKeyPass);
        }
        setOutcomes((prev) => ({
          ...prev,
          [item.path]: { status: "done", result: res },
        }));
      } catch (err) {
        const msg = String(err);
        if (msg.includes("SELF-DESTROYED") || msg.includes("SELF-DESTROY TRIGGERED")) {
          setOutcomes((prev) => ({
            ...prev,
            [item.path]: { status: "destroyed", error: msg },
          }));
        } else {
          setOutcomes((prev) => ({
            ...prev,
            [item.path]: { status: "error", error: msg },
          }));
        }
      }
    }

    setBatchLabel("");
    setBusy(false);
  };

  const handleEphemeralOpen = async () => {
    if (queue.length !== 1) return;
    const item = queue[0];
    setError(null);
    setEphemeralNotice(null);
    setBusy(true);
    try {
      const keyId = selectedKeyId || undefined;
      const effectiveKeyPass =
        keyPassphrase || (keyId ? getKeyPassphrase(keyId) : undefined);
      const res = await api.ephemeralOpenYec({
        inputPath: item.path,
        outputDir: "",
        passphrase: passphrase || null,
        keyId: keyId ?? null,
        keyPassphrase: effectiveKeyPass || null,
        keyfilePath: keyfilePath.trim() || null,
      });
      setEphemeralCount(res.sessionCount);
      setEphemeralNotice(
        `Opened "${res.originalName}" in ephemeral temp sandbox. Wipe it with 3-pass shredder when done.`
      );
    } catch (err) {
      setError(String(err));
    } finally {
      setBusy(false);
    }
  };

  const handleWipeEphemeral = async () => {
    setError(null);
    setBusy(true);
    try {
      const wiped = await api.shredEphemeralSessions();
      setEphemeralCount(0);
      setEphemeralNotice(`Shredded ${wiped} ephemeral temp file(s) with 3-pass wipe.`);
    } catch (err) {
      setError(String(err));
    } finally {
      setBusy(false);
    }
  };

  const singleArchiveItem =
    queue.length === 1 &&
    (queue[0].report.sourceKind.toLowerCase().includes("folder") ||
      queue[0].report.sourceKind.toLowerCase().includes("archive"))
      ? queue[0]
      : null;

  const resolveSingleCredentials = (item: QueuedBinary) => {
    const itemNeedsPass =
      item.report.keyMode.includes("Passphrase") ||
      item.report.keyMode.includes("Dual-Factor");
    const itemNeedsPqc = item.report.keyMode.includes("ML-KEM-1024");
    const autoMatchedKey = keys.find((k) =>
      item.report.recipientFingerprintsHex.includes(k.fingerprintHex)
    );
    const effectiveKey = selectedKey ?? autoMatchedKey;
    const effectiveKeyPass = effectiveKey?.hasPassphrase
      ? getKeyPassphrase(effectiveKey.id) ?? (keyPassphrase || null)
      : null;
    return {
      itemNeedsPass,
      itemNeedsPqc,
      effectiveKey,
      effectiveKeyPass,
    };
  };

  const handleBrowseArchive = async () => {
    if (!singleArchiveItem) return;
    setError(null);
    setBusy(true);
    setBatchLabel(singleArchiveItem.name);
    setProgress({
      stage: "Authenticating and indexing archive",
      percent: 10,
      processedBytes: 0,
      totalBytes: singleArchiveItem.report.fileSize,
    });
    try {
      const { itemNeedsPass, itemNeedsPqc, effectiveKey, effectiveKeyPass } =
        resolveSingleCredentials(singleArchiveItem);
      const listing = await api.listYecArchive({
        inputPath: singleArchiveItem.path,
        outputDir: outputDir.trim(),
        passphrase: itemNeedsPass ? passphrase : null,
        keyId: itemNeedsPqc ? effectiveKey?.id ?? null : null,
        keyPassphrase: effectiveKeyPass,
        keyfilePath: singleArchiveItem.report.hasKeyfile
          ? keyfilePath.trim() || null
          : null,
          allowExtremeRatio: allowExtreme,
});
      if (effectiveKey?.hasPassphrase && effectiveKeyPass) {
        rememberKeyPassphrase(effectiveKey.id, effectiveKeyPass);
      }
      setArchiveListing(listing);
      setSelectedArchivePaths([]);
      setArchiveFilter("");
    } catch (err) {
      setError(String(err));
    } finally {
      setBatchLabel("");
      setBusy(false);
    }
  };

  const toggleArchiveEntry = (entryPath: string, isDir: boolean) => {
    if (!archiveListing) return;
    setSelectedArchivePaths((prev) => {
      const next = new Set(prev);
      const related = isDir
        ? archiveListing.entries
            .filter((e) => e.path === entryPath || e.path.startsWith(`${entryPath}/`))
            .map((e) => e.path)
        : [entryPath];
      const allSelected = related.every((p) => next.has(p));
      if (allSelected) {
        for (const p of related) next.delete(p);
      } else {
        for (const p of related) next.add(p);
      }
      return Array.from(next);
    });
  };

  const handleExtractSelected = async () => {
    if (!singleArchiveItem || !outputDir.trim() || selectedArchivePaths.length === 0) {
      setError("Select a destination folder and at least one file or folder from the archive.");
      return;
    }
    setError(null);
    setBusy(true);
    setBatchLabel(singleArchiveItem.name);
    setOutcomes((prev) => ({
      ...prev,
      [singleArchiveItem.path]: { status: "processing" },
    }));
    setProgress({
      stage: "Extracting selected archive entries",
      percent: 10,
      processedBytes: 0,
      totalBytes: singleArchiveItem.report.fileSize,
    });
    try {
      const { itemNeedsPass, itemNeedsPqc, effectiveKey, effectiveKeyPass } =
        resolveSingleCredentials(singleArchiveItem);
      const res = await api.decryptTarget({
        inputPath: singleArchiveItem.path,
        outputDir: outputDir.trim(),
        passphrase: itemNeedsPass ? passphrase : null,
        keyId: itemNeedsPqc ? effectiveKey?.id ?? null : null,
        keyPassphrase: effectiveKeyPass,
        keyfilePath: singleArchiveItem.report.hasKeyfile
          ? keyfilePath.trim() || null
          : null,
        selectedPaths: selectedArchivePaths,
        allowExtremeRatio: allowExtreme,
});
      if (effectiveKey?.hasPassphrase && effectiveKeyPass) {
        rememberKeyPassphrase(effectiveKey.id, effectiveKeyPass);
      }
      setOutcomes((prev) => ({
        ...prev,
        [singleArchiveItem.path]: { status: "done", result: res },
      }));
    } catch (err) {
      setError(String(err));
      setOutcomes((prev) => ({
        ...prev,
        [singleArchiveItem.path]: { status: "error", error: String(err) },
      }));
    } finally {
      setBatchLabel("");
      setBusy(false);
    }
  };

  const handleMountVirtualDrive = async () => {
    if (queue.length !== 1) return;
    const item = queue[0];
    setError(null);
    setBusy(true);
    try {
      const { itemNeedsPass, itemNeedsPqc, effectiveKey, effectiveKeyPass } =
        resolveSingleCredentials(item);
      const info = await api.mountYecContainer(
        {
          inputPath: item.path,
          outputDir: "",
          passphrase: itemNeedsPass ? passphrase : null,
          keyId: itemNeedsPqc ? effectiveKey?.id ?? null : null,
          keyPassphrase: effectiveKeyPass,
          keyfilePath: item.report.hasKeyfile ? keyfilePath.trim() || null : null,
          allowExtremeRatio: allowExtreme,
        },
        mountCapacityMib > 0 ? mountCapacityMib : null,
        mountDrive,
        mountAutoDismount > 0 ? mountAutoDismount : null
      );
      if (effectiveKey?.hasPassphrase && effectiveKeyPass) {
        rememberKeyPassphrase(effectiveKey.id, effectiveKeyPass);
      }
      setMountedInfo(info);
    } catch (err) {
      setError(String(err));
    } finally {
      setBusy(false);
    }
  };

  const handlePreviewInMemory = async (selectedEntry?: string) => {
    if (queue.length !== 1) return;
    const item = queue[0];
    setError(null);
    setBusy(true);
    setBatchLabel(selectedEntry || item.name);
    setProgress({
      stage: "Decrypting in memory (zero disk writes)",
      percent: 15,
      processedBytes: 0,
      totalBytes: item.report.fileSize,
    });
    try {
      const { itemNeedsPass, itemNeedsPqc, effectiveKey, effectiveKeyPass } =
        resolveSingleCredentials(item);
      const res = await api.previewYecInMemory({
        inputPath: item.path,
        outputDir: "",
        passphrase: itemNeedsPass ? passphrase : null,
        keyId: itemNeedsPqc ? effectiveKey?.id ?? null : null,
        keyPassphrase: effectiveKeyPass,
        keyfilePath: item.report.hasKeyfile ? keyfilePath.trim() || null : null,
        selectedPaths: selectedEntry ? [selectedEntry] : undefined,
        allowExtremeRatio: allowExtreme,
});
      if (effectiveKey?.hasPassphrase && effectiveKeyPass) {
        rememberKeyPassphrase(effectiveKey.id, effectiveKeyPass);
      }
      setPreviewData(res);
    } catch (err) {
      setError(String(err));
    } finally {
      setBatchLabel("");
      setBusy(false);
    }
  };

  const totalSize = queue.reduce((acc, q) => acc + q.report.fileSize, 0);
  const doneCount = Object.values(outcomes).filter((o) => o.status === "done").length;

  return (
    <div className="space-y-6">
      <header>
        <h2 className="text-2xl font-bold tracking-tight text-white">
          Decrypt Binaries
        </h2>
        <p className="mt-1 text-sm text-zinc-400">
          Verify AEAD integrity, browse folder archives, and restore files from encrypted .yec containers.
        </p>
      </header>

      {/* Step 1: Binary Queue */}
      <section className="space-y-4 rounded-2xl border border-zinc-800/80 bg-[#09090d] p-5 shadow-xl">
        <div>
          <h3 className="text-sm font-semibold uppercase tracking-wider text-zinc-300">
            1. Encrypted Binary Queue ({queue.length} item{queue.length === 1 ? "" : "s"} &bull; {formatBytes(totalSize)})
          </h3>
          <p className="text-xs text-zinc-400">
            YECR headers are parsed automatically. Drag &amp; drop multiple .yec files to decrypt in batch.
          </p>
        </div>

        {queue.length === 0 ? (
          <div
            className={`rounded-xl border border-dashed py-8 text-center text-sm transition ${
              isDragging
                ? "border-cyan-400 bg-cyan-500/10 text-cyan-200"
                : "border-zinc-800/80 bg-black/50 text-zinc-500"
            }`}
          >
            {isDragging
              ? "Drop .yec containers here to add to queue..."
              : "Drag & drop one or more .yec files here, or click Add Binaries below."}
          </div>
        ) : (
          <div
            className={`space-y-2 rounded-xl transition ${
              isDragging ? "bg-cyan-500/5 p-2 ring-2 ring-cyan-400/70" : ""
            }`}
          >
            {queue.map((item) => {
              const outcome = outcomes[item.path];
              return (
                <div
                  key={item.path}
                  className="flex flex-wrap items-center justify-between gap-3 rounded-xl border border-zinc-800/80 bg-black/80 px-4 py-3 text-xs"
                >
                  <div className="flex min-w-0 flex-1 items-center gap-3">
                    <div className="flex h-9 w-9 shrink-0 items-center justify-center rounded-lg bg-cyan-500/10 text-cyan-400">
                      <FileKey2 className="h-4 w-4" />
                    </div>
                    <div className="min-w-0 flex-1">
                      <p className="truncate text-sm font-medium text-white">
                        {item.name}
                        {/\.part\d+$/i.test(item.path) && (
                          <span className="ml-2 rounded bg-indigo-500/20 px-1.5 py-0.5 text-[10px] font-semibold text-indigo-300">
                            AUTO-MERGE PARTS
                          </span>
                        )}
                        {item.report.maxFailedAttempts > 0 && (
                          <span className="ml-2 rounded bg-rose-500/20 px-1.5 py-0.5 text-[10px] font-semibold text-rose-300">
                            SELF-DESTROY: MAX {item.report.maxFailedAttempts}
                          </span>
                        )}
                      </p>
                      <p className="mt-0.5 truncate text-[11px] text-zinc-400">
                        <span className="text-cyan-300">{item.report.keyMode}</span> &bull;{" "}
                        {item.report.cipher} &bull; {item.report.sourceKind}
                      </p>
                      {outcome?.status === "done" && outcome.result && (
                        <p className="mt-0.5 truncate font-mono text-[11px] text-emerald-400">
                          &rarr; {outcome.result.restoredPath} ({formatBytes(outcome.result.originalSize)}, {outcome.result.durationMs} ms)
                        </p>
                      )}
                      {outcome?.status === "error" && (
                        <p className="mt-0.5 text-[11px] text-rose-400">{outcome.error}</p>
                      )}
                      {outcome?.status === "destroyed" && (
                        <p className="mt-0.5 flex items-center gap-1 text-[11px] font-semibold text-rose-300">
                          <Flame className="h-3.5 w-3.5" />
                          SELF-DESTROYED: {outcome.error}
                        </p>
                      )}
                    </div>
                  </div>

                  <div className="flex items-center gap-3">
                    <span className="font-mono text-xs font-medium text-zinc-300">
                      {formatBytes(item.report.fileSize)}
                    </span>

                    {outcome?.status === "done" && (
                      <CheckCircle2 className="h-4 w-4 shrink-0 text-emerald-400" />
                    )}
                    {outcome?.status === "processing" && (
                      <Cpu className="h-4 w-4 shrink-0 animate-pulse text-cyan-400" />
                    )}

                    {!busy && (
                      <button
                        type="button"
                        onClick={() => removeBinary(item.path)}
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

        <div className="flex items-end gap-3">
          <div className="flex-1">
            <label className="mb-1 block text-xs font-medium text-zinc-400">
              Restore Destination Folder
            </label>
            <input
              type="text"
              value={outputDir}
              onChange={(e) => setOutputDir(e.target.value)}
              placeholder="Select destination folder..."
              className="w-full rounded-xl border border-zinc-800/80 bg-black px-3.5 py-2 font-mono text-xs text-zinc-200 focus:border-cyan-500 focus:outline-none"
            />
          </div>
          <button
            type="button"
            disabled={busy}
            onClick={handleSelectOutputDir}
            className="inline-flex items-center gap-2 rounded-xl border border-zinc-800 bg-zinc-900 px-3.5 py-2 text-xs font-medium text-zinc-200 hover:bg-zinc-800 disabled:opacity-40"
          >
            <FolderOpen className="h-4 w-4 text-indigo-400" />
            Browse...
          </button>
        </div>

        <label className="cursor-pointer flex items-start gap-2 text-[11px] leading-relaxed text-zinc-500">
          <input
            type="checkbox"
            checked={allowExtreme}
            onChange={(e) => setAllowExtreme(e.target.checked)}
            className="cursor-pointer mt-0.5 h-3.5 w-3.5 shrink-0 accent-cyan-500"
          />
          <span>
            Allow extreme compression ratios. YeCrypt stops a file that expands thousands of times past
            1 GiB, which is how decompression bombs work. Turn this on only for a container you made or
            trust, such as a disk image full of empty space.
          </span>
        </label>

        <div className="flex flex-wrap justify-end gap-2 border-t border-zinc-800/60 pt-3">
          {queue.length > 0 && !busy && (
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
            onClick={handleSelectBinaries}
            className="inline-flex items-center gap-2 rounded-xl border border-zinc-800 bg-zinc-900 px-4 py-2 text-sm font-medium text-zinc-100 hover:border-cyan-500/50 disabled:opacity-40"
          >
            <FileKey2 className="h-4 w-4 text-cyan-400" />
            Add Binaries
          </button>
        </div>
      </section>

      {/* Step 2: Credentials */}
      {queue.length > 0 && (needsPqcKey || needsPassphrase || needsKeyfile) && (
        <section className="space-y-4 rounded-2xl border border-zinc-800/80 bg-[#09090d] p-5 shadow-xl">
          <h3 className="text-sm font-semibold uppercase tracking-wider text-zinc-300">
            2. Decryption Credentials
          </h3>

          {needsPqcKey && (
            <div className="space-y-3 rounded-xl border border-zinc-800/80 bg-black/80 p-4">
              <label className="block text-xs font-medium text-zinc-300">
                ML-KEM-1024 + X25519 Private Key (PQC Vault)
              </label>
              <Select
                value={selectedKeyId}
                onChange={(e) => setSelectedKeyId(e.target.value)}
                className="w-full rounded-xl border border-zinc-800/80 bg-zinc-950 px-3.5 py-2.5 text-sm text-white focus:border-cyan-500 focus:outline-none"
              >
                <option value="">-- Auto-match by fingerprint or select key --</option>
                {keys.map((k) => {
                  const matched = queue.some((q) =>
                    q.report.recipientFingerprintsHex.includes(k.fingerprintHex)
                  );
                  return (
                    <option key={k.id} value={k.id}>
                      {k.label} (FP: {k.fingerprintHex.slice(0, 14)}...)
                      {matched ? " \u2713 Matched" : ""}
                    </option>
                  );
                })}
              </Select>

              {(() => {
                const targetKey = selectedKey ?? keys.find((k) =>
                  queue.some((q) => q.report.recipientFingerprintsHex.includes(k.fingerprintHex))
                );
                if (!targetKey?.hasPassphrase) return null;
                if (isKeyUnlocked(targetKey.id)) {
                  return (
                    <p className="text-xs font-medium text-emerald-400">
                      Private key &ldquo;{targetKey.label}&rdquo; is unlocked for this session.
                    </p>
                  );
                }
                return (
                  <div>
                    <label className="mb-1 block text-xs text-zinc-400">
                      Private Key Unlock Passphrase (remembered for session)
                    </label>
                    <input
                      type="password"
                      value={keyPassphrase}
                      onChange={(e) => setKeyPassphrase(e.target.value)}
                      placeholder="Enter private key passphrase..."
                      className="w-full rounded-xl border border-zinc-800/80 bg-zinc-950 px-3.5 py-2 text-sm text-white focus:border-cyan-500 focus:outline-none"
                    />
                  </div>
                );
              })()}
            </div>
          )}

          {needsPassphrase && (
            <div>
              <label className="mb-1.5 block text-xs font-medium text-zinc-300">
                Container Passphrase (Argon2id)
              </label>
              <input
                type="password"
                value={passphrase}
                onChange={(e) => setPassphrase(e.target.value)}
                placeholder="Enter the passphrase used during encryption..."
                className="w-full rounded-xl border border-zinc-800/80 bg-black px-3.5 py-2.5 text-sm text-white focus:border-cyan-500 focus:outline-none"
              />
            </div>
          )}

          {needsKeyfile && (
            <div className="space-y-2 rounded-xl border border-indigo-500/30 bg-indigo-500/5 p-4">
              <label className="block text-xs font-semibold text-indigo-300">
                Physical Keyfile Required (3FA)
              </label>
              <div className="flex gap-2">
                <input
                  type="text"
                  value={keyfilePath}
                  onChange={(e) => setKeyfilePath(e.target.value)}
                  placeholder="Select the exact Keyfile used during encryption..."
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
          )}
        </section>
      )}

      {progress && busy && (
        <div className="rounded-2xl border border-cyan-500/30 bg-zinc-950/90 p-4">
          <div className="flex items-center justify-between text-xs font-medium">
            <span className="flex items-center gap-2 text-cyan-300">
              <Cpu className="h-4 w-4 animate-pulse" />
              {batchLabel ? `${batchLabel} \u2014 ${progress.stage}` : progress.stage}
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
        <div className="flex items-center gap-2.5 rounded-2xl border border-emerald-500/40 bg-emerald-500/10 p-4 text-sm font-medium text-emerald-300">
          <CheckCircle2 className="h-5 w-5 shrink-0" />
          <span>
            Decrypted and authenticated {doneCount} of {queue.length} binary(ies)!
          </span>
        </div>
      )}

      {ephemeralNotice && (
        <div className="flex items-center gap-2.5 rounded-2xl border border-cyan-500/40 bg-cyan-500/10 p-4 text-sm text-cyan-200">
          <Eye className="h-4 w-4 shrink-0 text-cyan-400" />
          <span>{ephemeralNotice}</span>
        </div>
      )}

      {ephemeralCount > 0 && (
        <div className="flex flex-wrap items-center justify-between gap-3 rounded-2xl border border-amber-500/40 bg-amber-500/10 p-4 text-xs text-amber-200">
          <span>
            <strong>{ephemeralCount}</strong> active ephemeral temp sandbox(es) on disk. Shred when finished viewing.
          </span>
          <button
            type="button"
            disabled={busy}
            onClick={() => void handleWipeEphemeral()}
            className="inline-flex items-center gap-1.5 rounded-xl bg-rose-500 px-3.5 py-1.5 text-xs font-semibold text-white hover:bg-rose-400 disabled:opacity-40"
          >
            <Flame className="h-3.5 w-3.5" />
            Wipe Ephemeral Temp Files (3-Pass)
          </button>
        </div>
      )}

      {archiveListing && singleArchiveItem && (
        <section className="space-y-4 rounded-2xl border border-cyan-500/30 bg-[#09090d] p-5 shadow-xl">
          <div className="flex flex-wrap items-start justify-between gap-3">
            <div>
              <h3 className="flex items-center gap-2 text-sm font-semibold uppercase tracking-wider text-cyan-300">
                <FolderSearch className="h-4 w-4" />
                Archive File Browser &mdash; {archiveListing.originalName}
              </h3>
              <p className="mt-0.5 text-xs text-zinc-400">
                {archiveListing.entries.filter((e) => !e.isDir).length} file(s) &bull;{" "}
                {formatBytes(archiveListing.originalSize)} uncompressed &bull;{" "}
                {selectedArchivePaths.length} selected
              </p>
            </div>
            <div className="flex items-center gap-2">
              <button
                type="button"
                onClick={() =>
                  setSelectedArchivePaths(archiveListing.entries.map((e) => e.path))
                }
                className="rounded-lg border border-zinc-800 bg-zinc-900 px-2.5 py-1 text-xs text-zinc-300 hover:border-cyan-500/40"
              >
                Select All
              </button>
              <button
                type="button"
                onClick={() => setSelectedArchivePaths([])}
                className="rounded-lg border border-zinc-800 bg-zinc-900 px-2.5 py-1 text-xs text-zinc-400 hover:text-zinc-200"
              >
                Clear
              </button>
              <button
                type="button"
                onClick={() => setArchiveListing(null)}
                className="rounded-lg border border-zinc-800 bg-zinc-900 p-1 text-zinc-400 hover:text-white"
                title="Close Archive Browser"
              >
                <X className="h-3.5 w-3.5" />
              </button>
            </div>
          </div>

          <div className="relative">
            <Search className="pointer-events-none absolute left-3 top-1/2 h-3.5 w-3.5 -translate-y-1/2 text-zinc-500" />
            <input
              type="text"
              value={archiveFilter}
              onChange={(e) => setArchiveFilter(e.target.value)}
              placeholder="Filter files or folders inside archive..."
              className="w-full rounded-xl border border-zinc-800/80 bg-black py-2 pl-9 pr-3 text-xs text-zinc-200 focus:border-cyan-500 focus:outline-none"
            />
          </div>

          <div className="max-h-72 space-y-1 overflow-y-auto rounded-xl border border-zinc-800/80 bg-black/60 p-2">
            {archiveListing.entries
              .filter(
                (e) =>
                  !archiveFilter.trim() ||
                  e.path.toLowerCase().includes(archiveFilter.trim().toLowerCase())
              )
              .map((entry) => {
                const checked = selectedArchivePaths.includes(entry.path);
                return (
                  <label
                    key={entry.path}
                    className={`flex cursor-pointer items-center justify-between gap-3 rounded-lg px-2.5 py-1.5 text-xs transition ${
                      checked
                        ? "bg-cyan-500/10 text-cyan-200"
                        : "text-zinc-300 hover:bg-zinc-900/70"
                    }`}
                  >
                    <span className="flex min-w-0 items-center gap-2.5">
                      <input
                        type="checkbox"
                        checked={checked}
                        onChange={() => toggleArchiveEntry(entry.path, entry.isDir)}
                        className="h-3.5 w-3.5 rounded border-zinc-700 bg-zinc-900 accent-cyan-400"
                      />
                      {entry.isDir ? (
                        <Folder className="h-3.5 w-3.5 shrink-0 text-amber-400" />
                      ) : (
                        <File className="h-3.5 w-3.5 shrink-0 text-cyan-400" />
                      )}
                      <span className="truncate font-mono">{entry.path}</span>
                    </span>
                    <span className="flex shrink-0 items-center gap-2 font-mono text-[11px] text-zinc-500">
                      <span>{entry.isDir ? "DIR" : formatBytes(entry.size)}</span>
                      {!entry.isDir && (
                        <button
                          type="button"
                          disabled={busy}
                          onClick={(e) => {
                            e.preventDefault();
                            e.stopPropagation();
                            void handlePreviewInMemory(entry.path);
                          }}
                          title="Preview in Memory (zero disk writes)"
                          className="rounded-md border border-zinc-800 bg-zinc-900 p-1 text-cyan-400 hover:border-cyan-500/40 hover:text-cyan-300"
                        >
                          <Eye className="h-3 w-3" />
                        </button>
                      )}
                    </span>
                  </label>
                );
              })}
          </div>

          <div className="flex flex-wrap items-center justify-between gap-3 pt-1">
            <span className="text-xs text-zinc-400">
              Selected:{" "}
              <strong className="text-zinc-200">
                {
                  archiveListing.entries.filter(
                    (e) => !e.isDir && selectedArchivePaths.includes(e.path)
                  ).length
                }
              </strong>{" "}
              file(s) (
              {formatBytes(
                archiveListing.entries
                  .filter((e) => !e.isDir && selectedArchivePaths.includes(e.path))
                  .reduce((sum, e) => sum + e.size, 0)
              )}
              )
            </span>
            <button
              type="button"
              disabled={busy || selectedArchivePaths.length === 0 || !outputDir.trim()}
              onClick={() => void handleExtractSelected()}
              className="inline-flex items-center gap-2 rounded-xl bg-cyan-500 px-4 py-2 text-xs font-semibold text-black transition hover:bg-cyan-400 disabled:cursor-not-allowed disabled:opacity-40"
            >
              <FolderOpen className="h-3.5 w-3.5" />
              Extract Selected ({selectedArchivePaths.length})
            </button>
          </div>
        </section>
      )}

      {queue.length === 1 && (
        <div className="flex flex-wrap items-center justify-between gap-3 rounded-2xl border border-zinc-800/90 bg-zinc-950/75 px-4 py-3">
          <div className="flex items-center gap-3">
            <div className="flex h-9 w-9 shrink-0 items-center justify-center rounded-xl border border-indigo-500/30 bg-indigo-500/10 text-indigo-300">
              <HardDrive className="h-4 w-4" />
            </div>
            <div>
              <p className="text-xs font-semibold text-zinc-100">
                Virtual Drive Mount (RAM)
              </p>
              <p className="text-[11px] text-zinc-400">
                Mount in memory without writing decrypted files to disk
              </p>
            </div>
          </div>
          <div className="flex flex-wrap items-center gap-2">
            <div className="flex items-center gap-1.5 rounded-xl border border-zinc-800 bg-black/70 px-2.5 py-1">
              <span className="text-[10px] font-medium uppercase tracking-wider text-zinc-500">
                Drive
              </span>
              <Select
                value={mountDrive}
                onChange={(e) => setMountDrive(e.target.value)}
                aria-label="Drive letter"
                className="border-0 bg-transparent px-1 py-0.5 text-xs font-medium text-zinc-100 focus:outline-none"
              >
                {["Z:", "Y:", "X:", "W:", "V:", "M:"].map((d) => (
                  <option key={d} value={d}>
                    {d}
                  </option>
                ))}
              </Select>
            </div>
            <div className="flex items-center gap-1.5 rounded-xl border border-zinc-800 bg-black/70 px-2.5 py-1">
              <span className="text-[10px] font-medium uppercase tracking-wider text-zinc-500">
                Size
              </span>
              <Select
                value={mountCapacityMib}
                onChange={(e) => setMountCapacityMib(Number(e.target.value))}
                aria-label="Virtual partition size in RAM"
                className="border-0 bg-transparent px-1 py-0.5 text-xs font-medium text-zinc-100 focus:outline-none"
              >
                <option value={0}>Auto (file + 64 MiB)</option>
                <option value={128}>128 MiB</option>
                <option value={256}>256 MiB</option>
                <option value={512}>512 MiB</option>
                <option value={1024}>1 GiB</option>
                <option value={2048}>2 GiB</option>
              </Select>
            </div>
            <div className="flex items-center gap-1.5 rounded-xl border border-zinc-800 bg-black/70 px-2.5 py-1">
              <span className="text-[10px] font-medium uppercase tracking-wider text-zinc-500">
                Timeout
              </span>
              <Select
                value={mountAutoDismount}
                onChange={(e) => setMountAutoDismount(Number(e.target.value))}
                aria-label="Auto-dismount after idle"
                className="border-0 bg-transparent px-1 py-0.5 text-xs font-medium text-zinc-100 focus:outline-none"
              >
                <option value={0}>None</option>
                <option value={15}>15m idle</option>
                <option value={30}>30m idle</option>
                <option value={60}>60m idle</option>
              </Select>
            </div>
            <button
              type="button"
              disabled={busy}
              onClick={() => void handleMountVirtualDrive()}
              className="inline-flex items-center gap-2 rounded-xl border border-indigo-500/40 bg-indigo-500/15 px-3.5 py-2 text-xs font-semibold text-indigo-200 transition hover:bg-indigo-500/25 disabled:opacity-40"
            >
              <HardDrive className="h-3.5 w-3.5" />
              Mount Drive
            </button>
          </div>
        </div>
      )}

      <div className="flex flex-wrap justify-end gap-2.5">
        {singleArchiveItem && (
          <button
            type="button"
            disabled={busy}
            onClick={() => void handleBrowseArchive()}
            className="inline-flex items-center gap-2 rounded-xl border border-indigo-500/40 bg-indigo-500/10 px-4 py-3 text-sm font-semibold text-indigo-300 transition hover:bg-indigo-500/20 disabled:opacity-40"
          >
            <FolderSearch className="h-4 w-4" />
            Browse Archive
          </button>
        )}
        {queue.length === 1 && !singleArchiveItem && (
          <button
            type="button"
            disabled={busy}
            onClick={() => void handlePreviewInMemory()}
            className="inline-flex items-center gap-2 rounded-xl border border-emerald-500/40 bg-emerald-500/10 px-4 py-3 text-sm font-semibold text-emerald-300 transition hover:bg-emerald-500/20 disabled:opacity-40"
          >
            <Eye className="h-4 w-4" />
            Preview in Memory
          </button>
        )}
        {queue.length === 1 && (
          <button
            type="button"
            disabled={busy}
            onClick={() => void handleEphemeralOpen()}
            className="inline-flex items-center gap-2 rounded-xl border border-cyan-500/40 bg-cyan-500/10 px-4 py-3 text-sm font-semibold text-cyan-300 transition hover:bg-cyan-500/20 disabled:opacity-40"
          >
            <Eye className="h-4 w-4" />
            Open Ephemeral (Temp Sandbox)
          </button>
        )}
        <button
          type="button"
          disabled={busy || queue.length === 0}
          onClick={handleDecrypt}
          className="inline-flex items-center gap-2.5 rounded-xl bg-linear-to-r from-cyan-400 to-indigo-500 px-6 py-3 text-sm font-semibold text-black shadow-lg shadow-indigo-500/20 transition hover:brightness-110 disabled:cursor-not-allowed disabled:opacity-40"
        >
          <Unlock className="h-4 w-4" />
          {busy
            ? "Decrypting..."
            : queue.length > 1
            ? `Decrypt ${queue.length} Binaries`
            : "Decrypt Binary"}
        </button>
      </div>

      {mountedInfo && (
        <div className="flex flex-wrap items-center justify-between gap-3 rounded-2xl border border-indigo-500/35 bg-indigo-500/10 px-4 py-3 text-xs text-indigo-200">
          <div className="space-y-0.5">
            <p className="font-semibold text-white">
              Virtual Drive Mounted in RAM (Zero Disk Writes)
            </p>
            <p className="font-mono text-[11px] text-indigo-200">
              {mountedInfo.explorerMounted && mountedInfo.driveLetter
                ? `Drive ${mountedInfo.driveLetter}\\ · `
                : ""}
              {mountedInfo.webdavUrl}
            </p>
            {mountedInfo.mountNote && (
              <p className="text-[11px] text-amber-300">{mountedInfo.mountNote}</p>
            )}
          </div>
          <button
            type="button"
            onClick={() => {
              void api
                .dismountHiddenDisk(mountedInfo.mountId)
                .then(() => setMountedInfo(null))
                .catch(() => setMountedInfo(null));
            }}
            className="rounded-xl border border-rose-500/40 bg-rose-500/15 px-3 py-1.5 text-xs font-semibold text-rose-200 hover:bg-rose-500/25"
          >
            Dismount
          </button>
        </div>
      )}

      <SecureViewerModal
        preview={previewData}
        onClose={() => setPreviewData(null)}
      />
    </div>
  );
}
