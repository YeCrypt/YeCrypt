import { useEffect, useState } from "react";
import { open } from "@tauri-apps/plugin-dialog";
import {
  CheckCircle2,
  Cpu,
  FileArchive,
  Layers,
  Scissors,
  ShieldAlert,
} from "lucide-react";
import { api, formatBytes } from "../lib/tauri";
import { useAutoDismiss } from "../lib/useAutoDismiss";
import { useTauriDrop } from "../hooks/useTauriDrop";
import type { CryptoProgress, MergeResult, SplitResult } from "../types/crypto";

export function SplitPage() {
  const [splitPath, setSplitPath] = useState("");
  const [partSizeMib, setPartSizeMib] = useState(25);
  const [splitResult, setSplitResult] = useState<SplitResult | null>(null);

  const [mergePartPath, setMergePartPath] = useState("");
  const [mergeResult, setMergeResult] = useState<MergeResult | null>(null);

  const [busy, setBusy] = useState(false);
  const [progress, setProgress] = useState<CryptoProgress | null>(null);
  const [error, setError] = useState<string | null>(null);

  useAutoDismiss(error, () => setError(null), 6000);

  useEffect(() => {
    let unlisten: (() => void) | undefined;
    api.onProgress((p) => setProgress(p)).then((fn) => {
      unlisten = fn;
    });
    return () => {
      unlisten?.();
    };
  }, []);

  useTauriDrop((paths) => {
    const first = paths[0];
    if (!first || busy) return;
    if (/\.part\d+$/i.test(first)) {
      setMergePartPath(first);
      setMergeResult(null);
    } else {
      setSplitPath(first);
      setSplitResult(null);
    }
  });

  const handleSplit = async () => {
    setError(null);
    setSplitResult(null);
    if (!splitPath) {
      setError("Select a .yec or .bin file to split.");
      return;
    }
    setBusy(true);
    try {
      setSplitResult(await api.splitBinary(splitPath, partSizeMib));
    } catch (err) {
      setError(String(err));
    } finally {
      setBusy(false);
    }
  };

  const handleMerge = async () => {
    setError(null);
    setMergeResult(null);
    if (!mergePartPath) {
      setError("Select any .part001.. shard file to merge.");
      return;
    }
    setBusy(true);
    try {
      setMergeResult(await api.mergeBinary(mergePartPath, null));
    } catch (err) {
      setError(String(err));
    } finally {
      setBusy(false);
    }
  };

  return (
    <div className="space-y-6">
      <header>
        <h2 className="text-2xl font-bold tracking-tight text-white">
          Split &amp; Merge Binaries (.yec)
        </h2>
        <p className="mt-1 text-sm text-zinc-400">
          Split large .yec binaries into fixed-size .part001.. shards for distributed backup, or merge them back (Decrypt also auto-merges parts).
        </p>
      </header>

      {busy && progress && (
        <div className="rounded-2xl border border-cyan-500/30 bg-zinc-950/90 p-4">
          <div className="flex items-center justify-between text-xs font-medium">
            <span className="flex items-center gap-2 text-cyan-300">
              <Cpu className="h-4 w-4 animate-pulse" />
              {progress.stage}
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

      {/* 1. Split Binary */}
      <section className="space-y-4 rounded-2xl border border-zinc-800/80 bg-[#09090d] p-5 shadow-xl">
        <h3 className="text-sm font-semibold uppercase tracking-wider text-zinc-300">
          1. Split Binary into Shards
        </h3>

        <div className="flex gap-2">
          <input
            type="text"
            value={splitPath}
            onChange={(e) => setSplitPath(e.target.value)}
            placeholder="Select or drop a .yec / .bin file..."
            className="flex-1 rounded-xl border border-zinc-800/80 bg-black px-3.5 py-2 font-mono text-xs text-zinc-200 focus:border-cyan-500 focus:outline-none"
          />
          <button
            type="button"
            disabled={busy}
            onClick={async () => {
              const sel = await open({
                directory: false,
                multiple: false,
                filters: [{ name: "YeCrypt Binary", extensions: ["yec", "bin"] }],
              });
              if (sel && !Array.isArray(sel)) setSplitPath(sel);
            }}
            className="rounded-xl border border-zinc-800 bg-zinc-900 px-3.5 py-2 text-xs font-medium text-zinc-200 hover:border-cyan-500/50"
          >
            Browse...
          </button>
        </div>

        <div className="flex flex-wrap gap-2">
          {[5, 10, 25, 100, 500].map((mb) => (
            <button
              key={mb}
              type="button"
              onClick={() => setPartSizeMib(mb)}
              className={`rounded-xl border px-3.5 py-2 text-xs font-medium transition ${
                partSizeMib === mb
                  ? "border-cyan-500/60 bg-cyan-500/15 text-cyan-200"
                  : "border-zinc-800 bg-black text-zinc-400 hover:border-zinc-700"
              }`}
            >
              {mb} MiB / part
            </button>
          ))}
        </div>

        {splitResult && (
          <div className="space-y-2 rounded-xl border border-emerald-500/40 bg-emerald-500/10 p-4 text-xs text-emerald-200">
            <div className="flex items-center gap-2 font-semibold text-emerald-300">
              <CheckCircle2 className="h-4 w-4" />
              <span>
                Split {formatBytes(splitResult.totalSize)} into {splitResult.partCount} parts!
              </span>
            </div>
            <div className="max-h-36 overflow-y-auto space-y-1 font-mono text-[11px]">
              {splitResult.partPaths.map((p) => (
                <p key={p} className="truncate">
                  <FileArchive className="mr-1.5 inline h-3 w-3" />
                  {p}
                </p>
              ))}
            </div>
          </div>
        )}

        <div className="flex justify-end border-t border-zinc-800/60 pt-3">
          <button
            type="button"
            disabled={busy || !splitPath}
            onClick={handleSplit}
            className="inline-flex items-center gap-2 rounded-xl bg-gradient-to-r from-cyan-400 to-indigo-500 px-5 py-2 text-xs font-semibold text-black hover:brightness-110 disabled:opacity-40"
          >
            <Scissors className="h-4 w-4" />
            Split into {partSizeMib} MiB Parts
          </button>
        </div>
      </section>

      {/* 2. Merge Parts */}
      <section className="space-y-4 rounded-2xl border border-zinc-800/80 bg-[#09090d] p-5 shadow-xl">
        <h3 className="text-sm font-semibold uppercase tracking-wider text-zinc-300">
          2. Merge Shards Back into Binary
        </h3>

        <div className="flex gap-2">
          <input
            type="text"
            value={mergePartPath}
            onChange={(e) => setMergePartPath(e.target.value)}
            placeholder="Select or drop any .part001.. file..."
            className="flex-1 rounded-xl border border-zinc-800/80 bg-black px-3.5 py-2 font-mono text-xs text-zinc-200 focus:border-cyan-500 focus:outline-none"
          />
          <button
            type="button"
            disabled={busy}
            onClick={async () => {
              const sel = await open({ directory: false, multiple: false });
              if (sel && !Array.isArray(sel)) setMergePartPath(sel);
            }}
            className="rounded-xl border border-zinc-800 bg-zinc-900 px-3.5 py-2 text-xs font-medium text-zinc-200 hover:border-indigo-500/50"
          >
            Select .part...
          </button>
        </div>

        {mergeResult && (
          <div className="rounded-xl border border-emerald-500/40 bg-emerald-500/10 p-4 text-xs text-emerald-300">
            <div className="flex items-center gap-2 font-semibold">
              <CheckCircle2 className="h-4 w-4" />
              <span>
                Merged {mergeResult.partCount} parts ({formatBytes(mergeResult.totalSize)})
              </span>
            </div>
            <p className="mt-1 break-all font-mono text-[11px]">{mergeResult.outputPath}</p>
          </div>
        )}

        <div className="flex justify-end border-t border-zinc-800/60 pt-3">
          <button
            type="button"
            disabled={busy || !mergePartPath}
            onClick={handleMerge}
            className="inline-flex items-center gap-2 rounded-xl border border-zinc-800 bg-zinc-900 px-5 py-2 text-xs font-semibold text-zinc-100 hover:border-cyan-500/50 disabled:opacity-40"
          >
            <Layers className="h-4 w-4 text-cyan-400" />
            Merge Parts
          </button>
        </div>
      </section>
    </div>
  );
}
