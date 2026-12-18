import Select from "../components/Select";
import { useCallback, useEffect, useState } from "react";
import {
  BrushCleaning,
  CheckCircle2,
  ClipboardX,
  RefreshCw,
  ShieldAlert,
  Sparkles,
} from "lucide-react";
import { api, formatBytes } from "../lib/tauri";
import { useAutoDismiss } from "../lib/useAutoDismiss";
import type { TraceCleanResult, TraceScanReport } from "../types/crypto";

export function TraceCleanerPage() {
  const [report, setReport] = useState<TraceScanReport | null>(null);
  const [recentFiles, setRecentFiles] = useState(true);
  const [thumbnailCache, setThumbnailCache] = useState(true);
  const [tempFiles, setTempFiles] = useState(false);
  const [clipboard, setClipboard] = useState(true);
  const [shredPasses, setShredPasses] = useState(1);

  const [scanning, setScanning] = useState(false);
  const [cleaning, setCleaning] = useState(false);
  const [result, setResult] = useState<TraceCleanResult | null>(null);
  const [error, setError] = useState<string | null>(null);

  useAutoDismiss(error, () => setError(null), 6000);
  useAutoDismiss(result, () => setResult(null), 7000);

  const runScan = useCallback(async () => {
    setError(null);
    setScanning(true);
    try {
      setReport(await api.scanOsTraces());
    } catch (err) {
      setError(String(err));
    } finally {
      setScanning(false);
    }
  }, []);

  useEffect(() => {
    void runScan();
  }, [runScan]);

  const toggleMap: Record<
    string,
    { checked: boolean; onChange: (v: boolean) => void }
  > = {
    recent_files: { checked: recentFiles, onChange: setRecentFiles },
    thumbnail_cache: { checked: thumbnailCache, onChange: setThumbnailCache },
    temp_files: { checked: tempFiles, onChange: setTempFiles },
  };

  const handleClean = async () => {
    if (!recentFiles && !thumbnailCache && !tempFiles && !clipboard) {
      setError("Select at least one trace category or clipboard to clean.");
      return;
    }
    setError(null);
    setResult(null);
    setCleaning(true);
    try {
      const res = await api.cleanOsTraces({
        recentFiles,
        thumbnailCache,
        tempFiles,
        clipboard,
        shredPasses,
      });
      setResult(res);
      await runScan();
    } catch (err) {
      setError(String(err));
    } finally {
      setCleaning(false);
    }
  };

  return (
    <div className="space-y-6">
      <header className="flex flex-wrap items-center justify-between gap-4">
        <div>
          <h2 className="flex items-center gap-2.5 text-2xl font-bold tracking-tight text-white">
            <BrushCleaning className="h-6 w-6 text-cyan-400" />
            <span>OS Trace Cleaner</span>
          </h2>
          <p className="mt-1 text-sm text-zinc-400">
            Securely wipe Windows Explorer Recent Files, Quick Access jump lists, thumbnail caches, temp files, and clipboard history.
          </p>
        </div>

        <button
          type="button"
          disabled={scanning || cleaning}
          onClick={() => void runScan()}
          className="inline-flex items-center gap-2 rounded-xl border border-zinc-800 bg-zinc-900 px-3.5 py-2 text-xs font-medium text-zinc-200 transition hover:border-cyan-500/40 disabled:opacity-40"
        >
          <RefreshCw className={`h-3.5 w-3.5 ${scanning ? "animate-spin" : ""}`} />
          Re-Scan System Traces
        </button>
      </header>

      {error && (
        <div className="flex items-start gap-3 rounded-2xl border border-rose-500/40 bg-rose-500/10 p-4 text-sm text-rose-200">
          <ShieldAlert className="mt-0.5 h-5 w-5 shrink-0 text-rose-400" />
          <span>{error}</span>
        </div>
      )}

      {result && (
        <div className="flex items-start gap-3 rounded-2xl border border-emerald-500/40 bg-emerald-500/10 p-4 text-sm text-emerald-200">
          <CheckCircle2 className="mt-0.5 h-5 w-5 shrink-0 text-emerald-400" />
          <div>
            <p className="font-semibold text-emerald-300">
              Wiped {result.filesRemoved} trace file(s) ({formatBytes(result.bytesFreed)} freed) in{" "}
              {result.durationMs} ms
            </p>
            <p className="mt-0.5 text-xs text-emerald-200/80">
              {result.clipboardCleared ? "System clipboard cleared. " : ""}
              {result.skippedLocked > 0
                ? `${result.skippedLocked} file(s) skipped (currently locked by Explorer/Windows).`
                : ""}
            </p>
          </div>
        </div>
      )}

      {/* Trace Categories */}
      <section className="space-y-3 rounded-2xl border border-zinc-800/80 bg-[#09090d] p-5 shadow-xl">
        <div className="flex flex-wrap items-center justify-between gap-2">
          <h3 className="text-sm font-semibold uppercase tracking-wider text-zinc-300">
            Detected System Traces
          </h3>
          {report && (
            <span className="font-mono text-xs text-cyan-300">
              {report.totalFiles} files &bull; {formatBytes(report.totalBytes)}
            </span>
          )}
        </div>

        <div className="space-y-2.5">
          {report?.categories.map((cat) => {
            const toggle = toggleMap[cat.id];
            return (
              <label
                key={cat.id}
                className={`block cursor-pointer rounded-xl border p-4 transition ${
                  toggle?.checked
                    ? "border-cyan-500/40 bg-cyan-500/5"
                    : "border-zinc-800/80 bg-black/60 hover:border-zinc-700"
                }`}
              >
                <div className="flex flex-wrap items-start justify-between gap-3">
                  <div className="flex items-start gap-3">
                    <input
                      type="checkbox"
                      checked={toggle?.checked ?? false}
                      onChange={(e) => toggle?.onChange(e.target.checked)}
                      className="mt-0.5 h-4 w-4 accent-cyan-400"
                    />
                    <div>
                      <p className="text-sm font-semibold text-white">{cat.label}</p>
                      <p className="text-xs text-zinc-400">{cat.description}</p>
                    </div>
                  </div>
                  <div className="text-right font-mono text-xs">
                    <p className="font-semibold text-cyan-300">{cat.fileCount} files</p>
                    <p className="text-zinc-500">{formatBytes(cat.totalBytes)}</p>
                  </div>
                </div>
                {cat.paths.length > 0 && (
                  <div className="mt-2.5 space-y-0.5 border-t border-zinc-800/60 pt-2 font-mono text-[11px] text-zinc-500">
                    {cat.paths.map((p) => (
                      <p key={p} className="truncate">
                        {p}
                      </p>
                    ))}
                  </div>
                )}
              </label>
            );
          })}

          <label
            className={`flex cursor-pointer items-center justify-between gap-3 rounded-xl border p-4 transition ${
              clipboard
                ? "border-cyan-500/40 bg-cyan-500/5"
                : "border-zinc-800/80 bg-black/60 hover:border-zinc-700"
            }`}
          >
            <div className="flex items-center gap-3">
              <input
                type="checkbox"
                checked={clipboard}
                onChange={(e) => setClipboard(e.target.checked)}
                className="h-4 w-4 accent-cyan-400"
              />
              <div>
                <p className="flex items-center gap-1.5 text-sm font-semibold text-white">
                  <ClipboardX className="h-4 w-4 text-cyan-400" />
                  <span>System Clipboard</span>
                </p>
                <p className="text-xs text-zinc-400">
                  Clears any copied passphrases, keys, or sensitive text from Windows clipboard memory.
                </p>
              </div>
            </div>
          </label>
        </div>

        <div className="flex flex-wrap items-center justify-between gap-3 border-t border-zinc-800/60 pt-4">
          <div className="flex items-center gap-2.5">
            <span className="text-xs font-medium text-zinc-400">Wipe Passes:</span>
            <Select
              value={shredPasses}
              onChange={(e) => setShredPasses(Number(e.target.value))}
              className="rounded-xl border border-zinc-800 bg-black px-3 py-1.5 text-xs text-zinc-200 focus:border-cyan-500 focus:outline-none"
            >
              <option value={1}>1-Pass (Fast Random Wipe)</option>
              <option value={3}>3-Pass (Random + 0xFF + Zeros)</option>
            </Select>
          </div>

          <button
            type="button"
            disabled={cleaning || scanning}
            onClick={() => void handleClean()}
            className="inline-flex items-center gap-2 rounded-xl bg-linear-to-r from-cyan-400 to-indigo-500 px-5 py-2.5 text-xs font-semibold text-black shadow-lg shadow-indigo-500/20 transition hover:brightness-110 disabled:opacity-40"
          >
            <Sparkles className="h-4 w-4" />
            {cleaning ? "Cleaning Traces..." : "Wipe Selected OS Traces"}
          </button>
        </div>
      </section>
    </div>
  );
}
