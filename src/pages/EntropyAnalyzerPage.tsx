import { useState } from "react";
import { open } from "@tauri-apps/plugin-dialog";
import {
  Activity,
  AlertTriangle,
  CheckCircle2,
  FileSearch,
  FolderOpen,
  Search,
} from "lucide-react";
import { api, formatBytes } from "../lib/tauri";

type FileEntropyReport = Awaited<ReturnType<typeof api.analyzeFileEntropy>>;
type FolderEntropyReport = Awaited<ReturnType<typeof api.analyzeFolderEntropy>>;
type Classification = FileEntropyReport["classification"];

const CLASS_BADGE: Record<
  Classification,
  { label: string; cls: string }
> = {
  zeroed: {
    label: "Zeroed / Wiped",
    cls: "border-zinc-700 bg-zinc-800/70 text-zinc-300",
  },
  plaintext: {
    label: "Plaintext / Low Entropy",
    cls: "border-emerald-500/40 bg-emerald-500/10 text-emerald-300",
  },
  structured: {
    label: "Structured Binary",
    cls: "border-sky-500/40 bg-sky-500/10 text-sky-300",
  },
  compressed_or_encrypted: {
    label: "Encrypted / Compressed",
    cls: "border-cyan-500/40 bg-cyan-500/10 text-cyan-300",
  },
  mixed_anomalous: {
    label: "Anomalous / Mixed Payload",
    cls: "border-rose-500/50 bg-rose-500/15 text-rose-300",
  },
};

function blockColor(entropy: number, anomalous: boolean): string {
  if (anomalous) return "bg-rose-500";
  if (entropy >= 7.45) return "bg-cyan-400";
  if (entropy >= 5.5) return "bg-indigo-400";
  if (entropy >= 1.5) return "bg-emerald-400";
  return "bg-zinc-600";
}

export function EntropyAnalyzerPage() {
  const [mode, setMode] = useState<"file" | "folder">("file");
  const [filePath, setFilePath] = useState("");
  const [folderPath, setFolderPath] = useState("");
  const [recursive, setRecursive] = useState(true);
  const [blockCount, setBlockCount] = useState(64);

  const [fileReport, setFileReport] = useState<FileEntropyReport | null>(null);
  const [folderReport, setFolderReport] = useState<FolderEntropyReport | null>(null);
  const [hoveredBlock, setHoveredBlock] = useState<FileEntropyReport["blocks"][number] | null>(null);
  const [folderFilter, setFolderFilter] = useState<"all" | Classification>("all");

  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);

  const analyzeFile = async (overridePath?: string) => {
    const target = (overridePath ?? filePath).trim();
    if (!target) {
      setError("Select a file first.");
      return;
    }
    setBusy(true);
    setError(null);
    setHoveredBlock(null);
    try {
      const rep = await api.analyzeFileEntropy(target, blockCount);
      setFileReport(rep);
    } catch (e) {
      setError(String(e));
    } finally {
      setBusy(false);
    }
  };

  const analyzeFolder = async () => {
    if (!folderPath.trim()) {
      setError("Select a folder first.");
      return;
    }
    setBusy(true);
    setError(null);
    try {
      const rep = await api.analyzeFolderEntropy(folderPath.trim(), recursive);
      setFolderReport(rep);
    } catch (e) {
      setError(String(e));
    } finally {
      setBusy(false);
    }
  };

  const filteredItems =
    folderReport?.items.filter((i) =>
      folderFilter === "all" ? true : i.classification === folderFilter
    ) ?? [];

  return (
    <div className="space-y-6">
      <div className="flex flex-wrap items-start justify-between gap-4">
        <div>
          <h1 className="text-2xl font-bold tracking-tight text-white">
            Entropy Analyzer &amp; Hidden Payload Detector
          </h1>
          <p className="mt-1 text-sm text-zinc-400">
            Measures block-level Shannon entropy (0–8 bits/byte) to spot encrypted or compressed
            containers, detect hidden high-entropy payloads inside documents/images, and verify
            post-shredding wipes.
          </p>
        </div>

        <div className="flex items-center gap-1 rounded-xl border border-zinc-800 bg-zinc-900/70 p-1">
          <button
            type="button"
            onClick={() => setMode("file")}
            className={`inline-flex items-center gap-1.5 rounded-lg px-3 py-1.5 text-xs font-medium cursor-pointer ${
              mode === "file" ? "bg-cyan-500/20 text-cyan-300" : "text-zinc-400 hover:text-zinc-200"
            }`}
          >
            <FileSearch className="h-3.5 w-3.5" /> File Heatmap
          </button>
          <button
            type="button"
            onClick={() => setMode("folder")}
            className={`inline-flex items-center gap-1.5 rounded-lg px-3 py-1.5 text-xs font-medium cursor-pointer ${
              mode === "folder" ? "bg-cyan-500/20 text-cyan-300" : "text-zinc-400 hover:text-zinc-200"
            }`}
          >
            <FolderOpen className="h-3.5 w-3.5" /> Folder Scan
          </button>
        </div>
      </div>

      {error && (
        <div className="rounded-xl border border-rose-500/40 bg-rose-500/10 p-3 text-sm text-rose-300">
          {error}
        </div>
      )}

      {mode === "file" ? (
        <div className="space-y-4">
          <section className="rounded-2xl border border-zinc-800/80 bg-[#09090d] p-4 space-y-3">
            <div className="flex flex-wrap gap-2">
              <input
                type="text"
                value={filePath}
                onChange={(e) => setFilePath(e.target.value)}
                placeholder="Select any file (.yec, image, PDF, executable, wiped file)..."
                className="flex-1 min-w-240px rounded-xl border border-zinc-800 bg-zinc-950 px-3 py-2 font-mono text-xs text-zinc-100 focus:border-cyan-500/50 focus:outline-none"
              />
              <button
                type="button"
                onClick={async () => {
                  const p = await open({ multiple: false });
                  if (p && !Array.isArray(p)) {
                    setFilePath(p);
                    void analyzeFile(p);
                  }
                }}
                className="inline-flex items-center gap-1.5 rounded-xl border border-zinc-800 bg-zinc-900 px-3 py-2 text-xs text-zinc-200 hover:bg-zinc-800 cursor-pointer"
              >
                <FolderOpen className="h-3.5 w-3.5 text-cyan-400" /> Browse
              </button>
              <select
                value={blockCount}
                onChange={(e) => setBlockCount(Number(e.target.value))}
                className="rounded-xl border border-zinc-800 bg-zinc-950 px-3 py-2 text-xs text-zinc-200 focus:border-cyan-500/50 focus:outline-none"
              >
                <option value={32}>32 blocks</option>
                <option value={64}>64 blocks</option>
                <option value={96}>96 blocks</option>
                <option value={128}>128 blocks</option>
              </select>
              <button
                type="button"
                disabled={busy}
                onClick={() => void analyzeFile()}
                className="inline-flex items-center gap-1.5 rounded-xl bg-cyan-500 px-4 py-2 text-xs font-semibold text-zinc-950 hover:bg-cyan-400 disabled:opacity-50 cursor-pointer"
              >
                <Activity className="h-3.5 w-3.5" />
                {busy ? "Analyzing..." : "Analyze Entropy"}
              </button>
            </div>
          </section>

          {fileReport && (
            <div className="space-y-4">
              <div className="grid gap-3 sm:grid-cols-2 lg:grid-cols-4">
                <div className="rounded-2xl border border-zinc-800/80 bg-[#09090d] p-4">
                  <div className="text-[11px] text-zinc-500">Global Shannon Entropy</div>
                  <div className="mt-1 font-mono text-2xl font-bold text-white">
                    {fileReport.globalEntropy.toFixed(3)}
                    <span className="text-xs font-normal text-zinc-500"> / 8.000 b/B</span>
                  </div>
                </div>
                <div className="rounded-2xl border border-zinc-800/80 bg-[#09090d] p-4">
                  <div className="text-[11px] text-zinc-500">Classification</div>
                  <div className="mt-1.5">
                    <span
                      className={`inline-flex rounded-full border px-2.5 py-0.5 text-xs font-semibold ${
                        CLASS_BADGE[fileReport.classification].cls
                      }`}
                    >
                      {CLASS_BADGE[fileReport.classification].label}
                    </span>
                  </div>
                </div>
                <div className="rounded-2xl border border-zinc-800/80 bg-[#09090d] p-4">
                  <div className="text-[11px] text-zinc-500">Head vs Tail Entropy</div>
                  <div className="mt-1 font-mono text-sm font-semibold text-zinc-100">
                    {fileReport.headEntropy.toFixed(2)} → {fileReport.tailEntropy.toFixed(2)} b/B
                  </div>
                  <div className="mt-0.5 text-[11px] text-zinc-500">
                    Min {fileReport.minBlockEntropy.toFixed(2)} · Max {fileReport.maxBlockEntropy.toFixed(2)}
                  </div>
                </div>
                <div className="rounded-2xl border border-zinc-800/80 bg-[#09090d] p-4">
                  <div className="text-[11px] text-zinc-500">Byte Profile ({fileReport.magicHint})</div>
                  <div className="mt-1 font-mono text-xs text-zinc-200">
                    ASCII {(fileReport.asciiRatio * 100).toFixed(1)}% · Zeros {(fileReport.zeroRatio * 100).toFixed(1)}%
                  </div>
                  <div className="mt-0.5 text-[11px] text-zinc-500">
                    {fileReport.uniqueBytes}/256 byte values · {formatBytes(fileReport.sizeBytes)}
                  </div>
                </div>
              </div>

              <div
                className={`rounded-2xl border p-4 text-xs ${
                  fileReport.hasAnomaly
                    ? "border-rose-500/40 bg-rose-500/10 text-rose-100"
                    : "border-emerald-500/30 bg-emerald-500/5 text-emerald-100"
                }`}
              >
                <div className="flex items-start gap-2 font-semibold">
                  {fileReport.hasAnomaly ? (
                    <AlertTriangle className="mt-0.5 h-4 w-4 shrink-0 text-rose-400" />
                  ) : (
                    <CheckCircle2 className="mt-0.5 h-4 w-4 shrink-0 text-emerald-400" />
                  )}
                  <div>
                    <p>{fileReport.verdict}</p>
                    {fileReport.anomalies.map((a, i) => (
                      <p key={i} className="mt-1 text-rose-200">
                        • {a}
                      </p>
                    ))}
                    <p className="mt-1.5 font-mono text-[11px] text-zinc-400">
                      BLAKE3: {fileReport.blake3}
                    </p>
                  </div>
                </div>
              </div>

              <section className="rounded-2xl border border-zinc-800/80 bg-[#09090d] p-4 space-y-3">
                <div className="flex flex-wrap items-center justify-between gap-2">
                  <h2 className="text-xs font-semibold uppercase tracking-wider text-zinc-400">
                    Block-Level Entropy Heatmap ({fileReport.blocks.length} blocks)
                  </h2>
                  <div className="flex flex-wrap items-center gap-3 text-[11px] text-zinc-400">
                    <span className="inline-flex items-center gap-1">
                      <span className="h-2 w-2 rounded-full bg-zinc-600" /> Zero/Low
                    </span>
                    <span className="inline-flex items-center gap-1">
                      <span className="h-2 w-2 rounded-full bg-emerald-400" /> Plaintext
                    </span>
                    <span className="inline-flex items-center gap-1">
                      <span className="h-2 w-2 rounded-full bg-indigo-400" /> Structured
                    </span>
                    <span className="inline-flex items-center gap-1">
                      <span className="h-2 w-2 rounded-full bg-cyan-400" /> Encrypted/Compressed
                    </span>
                    <span className="inline-flex items-center gap-1">
                      <span className="h-2 w-2 rounded-full bg-rose-500" /> Anomalous Spike
                    </span>
                  </div>
                </div>

                <div className="flex h-36 items-end gap-0.5 rounded-xl border border-zinc-800/80 bg-zinc-950 p-3">
                  {fileReport.blocks.map((blk) => {
                    const pct = Math.max(4, Math.round((blk.entropy / 8) * 100));
                    return (
                      <div
                        key={blk.index}
                        onMouseEnter={() => setHoveredBlock(blk)}
                        style={{ height: `${pct}%` }}
                        className={`flex-1 rounded-t transition-opacity hover:opacity-80 cursor-crosshair ${blockColor(
                          blk.entropy,
                          blk.anomalous
                        )}`}
                        title={`Block #${blk.index}: ${blk.entropy.toFixed(3)} b/B`}
                      />
                    );
                  })}
                </div>

                <div className="flex flex-wrap items-center justify-between gap-2 text-[11px] text-zinc-400 font-mono">
                  {hoveredBlock ? (
                    <>
                      <span>
                        Block #{hoveredBlock.index} · Offset 0x{hoveredBlock.offsetStart.toString(16)}–0x
                        {hoveredBlock.offsetEnd.toString(16)} ({formatBytes(hoveredBlock.size)})
                      </span>
                      <span>
                        Entropy: <strong className="text-white">{hoveredBlock.entropy.toFixed(3)}</strong> b/B ·
                        ASCII {(hoveredBlock.asciiRatio * 100).toFixed(1)}% · Zeros{" "}
                        {(hoveredBlock.zeroRatio * 100).toFixed(1)}%
                      </span>
                    </>
                  ) : (
                    <span>Hover over any bar to inspect byte offset, entropy, ASCII &amp; zero ratios.</span>
                  )}
                </div>
              </section>
            </div>
          )}
        </div>
      ) : (
        <div className="space-y-4">
          <section className="rounded-2xl border border-zinc-800/80 bg-[#09090d] p-4 space-y-3">
            <div className="flex flex-wrap gap-2">
              <input
                type="text"
                value={folderPath}
                onChange={(e) => setFolderPath(e.target.value)}
                placeholder="Select folder to scan for encrypted/anomalous/wiped files..."
                className="flex-1 min-w-240px rounded-xl border border-zinc-800 bg-zinc-950 px-3 py-2 font-mono text-xs text-zinc-100 focus:border-cyan-500/50 focus:outline-none"
              />
              <button
                type="button"
                onClick={async () => {
                  const p = await open({ directory: true, multiple: false });
                  if (p && !Array.isArray(p)) setFolderPath(p);
                }}
                className="inline-flex items-center gap-1.5 rounded-xl border border-zinc-800 bg-zinc-900 px-3 py-2 text-xs text-zinc-200 hover:bg-zinc-800 cursor-pointer"
              >
                <FolderOpen className="h-3.5 w-3.5 text-cyan-400" /> Folder
              </button>
              <label className="inline-flex items-center gap-1.5 rounded-xl border border-zinc-800 bg-zinc-950 px-3 py-2 text-xs text-zinc-300 cursor-pointer">
                <input
                  type="checkbox"
                  checked={recursive}
                  onChange={(e) => setRecursive(e.target.checked)}
                  className="accent-cyan-500"
                />
                Recursive
              </label>
              <button
                type="button"
                disabled={busy}
                onClick={() => void analyzeFolder()}
                className="inline-flex items-center gap-1.5 rounded-xl bg-cyan-500 px-4 py-2 text-xs font-semibold text-zinc-950 hover:bg-cyan-400 disabled:opacity-50 cursor-pointer"
              >
                <Search className="h-3.5 w-3.5" />
                {busy ? "Scanning..." : "Scan Folder"}
              </button>
            </div>
          </section>

          {folderReport && (
            <div className="space-y-4">
              <div className="flex flex-wrap items-center gap-2">
                {(
                  [
                    ["all", `All (${folderReport.totalFiles})`],
                    ["mixed_anomalous", `Anomalous (${folderReport.anomalousCount})`],
                    [
                      "compressed_or_encrypted",
                      `Encrypted/Compressed (${folderReport.encryptedOrRandomCount})`,
                    ],
                    ["plaintext", `Plaintext (${folderReport.plaintextCount})`],
                    ["zeroed", `Zeroed (${folderReport.zeroedCount})`],
                  ] as const
                ).map(([k, lbl]) => (
                  <button
                    key={k}
                    type="button"
                    onClick={() => setFolderFilter(k)}
                    className={`rounded-lg border px-3 py-1.5 text-xs font-medium cursor-pointer ${
                      folderFilter === k
                        ? "border-cyan-500/50 bg-cyan-500/15 text-cyan-200"
                        : "border-zinc-800 bg-zinc-950 text-zinc-400 hover:text-zinc-200"
                    }`}
                  >
                    {lbl}
                  </button>
                ))}
              </div>

              <div className="overflow-x-auto rounded-2xl border border-zinc-800/80 bg-[#09090d]">
                <table className="w-full text-left text-xs">
                  <thead className="border-b border-zinc-800/80 text-[11px] uppercase text-zinc-500">
                    <tr>
                      <th className="px-4 py-2.5">File</th>
                      <th className="px-4 py-2.5">Type Hint</th>
                      <th className="px-4 py-2.5">Entropy</th>
                      <th className="px-4 py-2.5">Head → Tail</th>
                      <th className="px-4 py-2.5">Classification</th>
                      <th className="px-4 py-2.5 text-right">Action</th>
                    </tr>
                  </thead>
                  <tbody className="divide-y divide-zinc-800/60">
                    {filteredItems.map((it) => (
                      <tr key={it.path} className="hover:bg-zinc-900/40">
                        <td className="px-4 py-2.5 font-mono text-zinc-200">
                          <div>{it.fileName}</div>
                          <div className="text-[10px] text-zinc-500">{formatBytes(it.sizeBytes)}</div>
                        </td>
                        <td className="px-4 py-2.5 text-zinc-400">{it.magicHint}</td>
                        <td className="px-4 py-2.5 font-mono font-semibold text-white">
                          {it.globalEntropy.toFixed(3)}
                        </td>
                        <td className="px-4 py-2.5 font-mono text-zinc-400">
                          {it.headEntropy.toFixed(2)} → {it.tailEntropy.toFixed(2)}
                        </td>
                        <td className="px-4 py-2.5">
                          <span
                            className={`inline-flex rounded-full border px-2 py-0.5 text-[10px] font-semibold ${
                              CLASS_BADGE[it.classification].cls
                            }`}
                          >
                            {CLASS_BADGE[it.classification].label}
                          </span>
                        </td>
                        <td className="px-4 py-2.5 text-right">
                          <button
                            type="button"
                            onClick={() => {
                              setFilePath(it.path);
                              setMode("file");
                              void analyzeFile(it.path);
                            }}
                            className="rounded-lg border border-zinc-700 px-2.5 py-1 text-[11px] text-cyan-300 hover:border-cyan-500/40 cursor-pointer"
                          >
                            Inspect Heatmap
                          </button>
                        </td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            </div>
          )}
        </div>
      )}
    </div>
  );
}
