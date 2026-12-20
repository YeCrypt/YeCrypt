import { useEffect, useState } from "react";
import { useSearchParams } from "react-router";
import { open } from "@tauri-apps/plugin-dialog";
import {
  CheckCircle2,
  Cpu,
  FileArchive,
  FilePlus2,
  Flame,
  Folder,
  FolderPlus,
  ShieldAlert,
  Trash2,
  X,
} from "lucide-react";
import { api, formatBytes } from "../lib/tauri";
import { useJobs } from "../lib/jobs";
import { useAutoDismiss } from "../lib/useAutoDismiss";
import { useTauriDrop } from "../hooks/useTauriDrop";
import { MasterPassField, useMasterGate } from "../components/MasterConfirm";
import type { PathInfo } from "../types/crypto";

interface ShredOutcome {
  status: "pending" | "processing" | "done" | "error";
  wipedFiles?: number;
  error?: string;
}

export function ShredderPage() {
  const [searchParams, setSearchParams] = useSearchParams();
  const jobs = useJobs();
  const [targets, setTargets] = useState<PathInfo[]>([]);
  const [outcomes, setOutcomes] = useState<Record<string, ShredOutcome>>({});
  const [passes, setPasses] = useState<number>(3);
  const [confirmOpen, setConfirmOpen] = useState(false);
  const gate = useMasterGate(confirmOpen);
  const [busy, setBusy] = useState(false);
  const [currentLabel, setCurrentLabel] = useState("");
  const [error, setError] = useState<string | null>(null);

  useAutoDismiss(error, () => setError(null), 6000);

  useEffect(() => {
    const t = searchParams.get("target");
    if (t) {
      void addTargetPaths([t]);
      setSearchParams({}, { replace: true });
    }
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [searchParams]);

  useEffect(() => {
    if (!confirmOpen) return;
    const onKeyDown = (e: KeyboardEvent) => {
      if (e.key === "Escape" && !busy) setConfirmOpen(false);
    };
    window.addEventListener("keydown", onKeyDown);
    return () => window.removeEventListener("keydown", onKeyDown);
  }, [confirmOpen, busy]);

  const addTargetPaths = async (paths: string[]) => {
    setError(null);
    const loaded: PathInfo[] = [];
    for (const p of paths) {
      try {
        loaded.push(await api.getPathInfo(p));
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
      return next;
    });
    setOutcomes({});
  };

  const isDragging = useTauriDrop((paths) => {
    if (paths.length > 0 && !busy) void addTargetPaths(paths);
  });

  const handleSelectTarget = async (directory: boolean) => {
    const selected = await open({
      directory,
      multiple: !directory,
      title: directory ? "Select folder to shred" : "Select files to shred",
    });
    if (!selected) return;
    const paths = Array.isArray(selected) ? selected : [selected];
    if (paths.length > 0) await addTargetPaths(paths);
  };

  const removeTarget = (pathToRemove: string) => {
    setTargets((prev) => prev.filter((t) => t.path !== pathToRemove));
    setOutcomes((prev) => {
      const copy = { ...prev };
      delete copy[pathToRemove];
      return copy;
    });
  };

  const clearAll = () => {
    setTargets([]);
    setOutcomes({});
    setError(null);
  };

  const handleConfirmShred = async () => {
    if (!(await gate.verify())) return;
    setConfirmOpen(false);
    setError(null);
    setBusy(true);

    const initial: Record<string, ShredOutcome> = {};
    for (const t of targets) initial[t.path] = { status: "pending" };
    setOutcomes(initial);

    // Queue every item up-front so the task queue shows (and can cancel) the whole batch.
    const runs = targets.map((item) => {
      const promise = jobs.run<number>({ kind: "shred", path: item.path, passes });
      promise.catch(() => {}); // outcome is handled below; avoid unhandled-rejection noise
      return promise;
    });

    for (let i = 0; i < targets.length; i++) {
      const item = targets[i];
      setCurrentLabel(`[${i + 1}/${targets.length}] ${item.name}`);
      setOutcomes((prev) => ({ ...prev, [item.path]: { status: "processing" } }));

      try {
        const wipedFiles = await runs[i];
        setOutcomes((prev) => ({
          ...prev,
          [item.path]: { status: "done", wipedFiles },
        }));
      } catch (err) {
        setOutcomes((prev) => ({
          ...prev,
          [item.path]: { status: "error", error: String(err) },
        }));
      }
    }

    setCurrentLabel("");
    setBusy(false);
  };

  const totalSize = targets.reduce((acc, t) => acc + t.size, 0);
  const doneCount = Object.values(outcomes).filter((o) => o.status === "done").length;

  return (
    <div className="space-y-6">
      <header>
        <h2 className="text-2xl font-bold tracking-tight text-white">
          Secure File &amp; Folder Shredder
        </h2>
        <p className="mt-1 text-sm text-zinc-400">
          Permanently overwrite files and folders with multi-pass random data, 0xFF, and zeros, scrub filenames, and delete.
        </p>
      </header>

      {/* Step 1: Shred Queue */}
      <section className="space-y-4 rounded-2xl border border-zinc-800/80 bg-[#09090d] p-5 shadow-xl">
        <div>
          <h3 className="text-sm font-semibold uppercase tracking-wider text-zinc-300">
            1. Shred Queue ({targets.length} item{targets.length === 1 ? "" : "s"} &bull; {formatBytes(totalSize)})
          </h3>
          <p className="text-xs text-zinc-400">
            Drag &amp; drop files or folders here, or use the buttons below.
          </p>
        </div>

        {targets.length === 0 ? (
          <div
            className={`rounded-xl border border-dashed py-10 text-center text-sm transition ${
              isDragging
                ? "border-rose-400 bg-rose-500/10 text-rose-200"
                : "border-zinc-800/80 bg-black/50 text-zinc-500"
            }`}
          >
            {isDragging
              ? "Drop files or folders here to shred..."
              : "No files or folders queued for shredding."}
          </div>
        ) : (
          <div
            className={`space-y-2 rounded-xl transition ${
              isDragging ? "bg-rose-500/5 p-2 ring-2 ring-rose-400/70" : ""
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
                    <div className="flex h-9 w-9 shrink-0 items-center justify-center rounded-lg bg-rose-500/10 text-rose-400">
                      {item.isDir ? (
                        <Folder className="h-4 w-4" />
                      ) : (
                        <FileArchive className="h-4 w-4" />
                      )}
                    </div>
                    <div className="min-w-0 flex-1">
                      <p className="truncate text-sm font-medium text-white">{item.name}</p>
                      <p className="truncate font-mono text-[11px] text-zinc-500">{item.path}</p>
                      {outcome?.status === "done" && (
                        <p className="mt-0.5 text-[11px] font-semibold text-emerald-400">
                          SHREDDED ({outcome.wipedFiles} file{outcome.wipedFiles === 1 ? "" : "s"} wiped)
                        </p>
                      )}
                      {outcome?.status === "error" && (
                        <p className="mt-0.5 text-[11px] text-rose-400">{outcome.error}</p>
                      )}
                    </div>
                  </div>

                  <div className="flex items-center gap-3">
                    <div className="text-right">
                      <p className="text-[10px] uppercase text-zinc-500">
                        {item.isDir ? `${item.itemCount} items` : "File"}
                      </p>
                      <p className="font-mono text-xs font-medium text-zinc-300">
                        {formatBytes(item.size)}
                      </p>
                    </div>

                    {outcome?.status === "done" && (
                      <CheckCircle2 className="h-4 w-4 shrink-0 text-emerald-400" />
                    )}
                    {outcome?.status === "processing" && (
                      <Cpu className="h-4 w-4 shrink-0 animate-pulse text-rose-400" />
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

        <div className="flex flex-wrap justify-end gap-2 border-t border-zinc-800/60 pt-3">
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
            className="inline-flex items-center gap-2 rounded-xl border border-zinc-800 bg-zinc-900 px-4 py-2 text-sm font-medium text-zinc-100 hover:border-cyan-500/50 disabled:opacity-40"
          >
            <FilePlus2 className="h-4 w-4 text-cyan-400" />
            Add Files
          </button>
          <button
            type="button"
            disabled={busy}
            onClick={() => handleSelectTarget(true)}
            className="inline-flex items-center gap-2 rounded-xl border border-zinc-800 bg-zinc-900 px-4 py-2 text-sm font-medium text-zinc-100 hover:border-indigo-500/50 disabled:opacity-40"
          >
            <FolderPlus className="h-4 w-4 text-indigo-400" />
            Add Folder
          </button>
        </div>
      </section>

      {/* Step 2: Overwrite Passes */}
      <section className="space-y-4 rounded-2xl border border-zinc-800/80 bg-[#09090d] p-5 shadow-xl">
        <h3 className="text-sm font-semibold uppercase tracking-wider text-zinc-300">
          2. Overwrite Method
        </h3>

        <div className="grid gap-3 md:grid-cols-3">
          {[
            {
              value: 1,
              title: "1-Pass (Fast)",
              desc: "Single pass of SysRng random bytes + filename scrub",
            },
            {
              value: 3,
              title: "3-Pass (Recommended)",
              desc: "SysRng random bytes, 0xFF, and 0x00 + filename scrub",
            },
            {
              value: 7,
              title: "7-Pass (Paranoid)",
              desc: "Alternating SysRng random & 0xFF passes ending in zeros",
            },
          ].map((opt) => (
            <button
              key={opt.value}
              type="button"
              onClick={() => setPasses(opt.value)}
              className={`rounded-xl border p-4 text-left transition ${
                passes === opt.value
                  ? "border-rose-500/60 bg-rose-500/10 ring-1 ring-rose-500/30"
                  : "border-zinc-800/80 bg-black/70 hover:border-zinc-700"
              }`}
            >
              <p className="text-sm font-semibold text-white">{opt.title}</p>
              <p className="mt-1 text-xs text-zinc-400">{opt.desc}</p>
            </button>
          ))}
        </div>
      </section>

      {busy && currentLabel && (
        <div className="flex items-center gap-2.5 rounded-2xl border border-rose-500/30 bg-zinc-950/90 p-4 text-xs font-medium text-rose-300">
          <Cpu className="h-4 w-4 animate-pulse" />
          <span>Shredding {currentLabel}...</span>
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
            Securely shredded {doneCount} of {targets.length} item(s) ({passes}-pass wipe)!
          </span>
        </div>
      )}

      <div className="flex justify-end">
        <button
          type="button"
          disabled={busy || targets.length === 0}
          onClick={() => setConfirmOpen(true)}
          className="inline-flex items-center gap-2 rounded-xl bg-rose-600 px-6 py-3 text-sm font-semibold text-white shadow-lg shadow-rose-600/20 transition hover:bg-rose-500 disabled:opacity-40"
        >
          <Flame className="h-4 w-4" />
          {busy
            ? "Shredding..."
            : targets.length > 1
            ? `Shred ${targets.length} Items Permanently`
            : "Shred Permanently"}
        </button>
      </div>

      {confirmOpen && (
        <div
          className="fixed inset-0 z-50 flex items-center justify-center bg-black/80 p-4 backdrop-blur-sm"
          onClick={() => {
            if (!busy) setConfirmOpen(false);
          }}
        >
          <div
            role="dialog"
            aria-modal="true"
            className="w-full max-w-md rounded-2xl border border-zinc-800 bg-[#09090d] p-6 shadow-2xl"
            onClick={(e) => e.stopPropagation()}
          >
            <div className="flex items-start gap-3">
              <div className="flex h-10 w-10 shrink-0 items-center justify-center rounded-xl bg-rose-500/15 text-rose-400">
                <ShieldAlert className="h-5 w-5" />
              </div>
              <div>
                <h3 className="text-base font-semibold text-white">
                  Confirm Permanent Shred
                </h3>
                <p className="mt-1 text-xs text-zinc-400">
                  {targets.length} item(s) ({formatBytes(totalSize)}) will be overwritten{" "}
                  <strong className="text-rose-300">{passes}x</strong> and permanently deleted.
                  This cannot be undone.
                </p>
              </div>
            </div>

            <MasterPassField gate={gate} />

            <div className="mt-5 flex justify-end gap-2.5 border-t border-zinc-800/60 pt-4">
              <button
                type="button"
                onClick={() => setConfirmOpen(false)}
                className="rounded-xl border border-zinc-800 bg-zinc-900 px-4 py-2 text-xs font-medium text-zinc-200 hover:bg-zinc-800"
              >
                Cancel
              </button>
              <button
                type="button"
                disabled={!gate.ready || gate.checking || (Boolean(gate.lockOn) && !gate.pass)}
                onClick={handleConfirmShred}
                className="inline-flex items-center gap-1.5 rounded-xl bg-rose-600 px-4 py-2 text-xs font-semibold text-white hover:bg-rose-500 disabled:cursor-not-allowed disabled:opacity-40"
              >
                <Flame className="h-3.5 w-3.5" />
                Shred Permanently
              </button>
            </div>
          </div>
        </div>
      )}
    </div>
  );
}
