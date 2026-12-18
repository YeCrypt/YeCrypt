import { useCallback, useEffect, useMemo, useState } from "react";
import {
  Check,
  CheckCircle2,
  Copy,
  History,
  RefreshCw,
  Search,
  ShieldAlert,
  ShieldCheck,
  Trash2,
  XCircle,
} from "lucide-react";
import { useClipboardAutoClear } from "../lib/clipboard";
import { api, formatBytes } from "../lib/tauri";
import { useAutoDismiss } from "../lib/useAutoDismiss";
import { AuditExportPanel } from "../components/AuditExportPanel";
import { AuditBundleCard } from "../components/AuditBundleCard";
import { useMasterConfirm } from "../components/MasterConfirm";
import type { HistorySnapshot, HistoryVerifyResult } from "../types/crypto";

export function HistoryPage() {
  const confirmMaster = useMasterConfirm();
  const [snapshot, setSnapshot] = useState<HistorySnapshot>({
    enabled: true,
    entries: [],
  });
  const [search, setSearch] = useState("");
  const [opFilter, setOpFilter] = useState("All");
  const [verifyMap, setVerifyMap] = useState<Record<string, HistoryVerifyResult>>({});
  const [verifyingId, setVerifyingId] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [notice, setNotice] = useState<string | null>(null);

  const { copiedId, remaining, copy } = useClipboardAutoClear("other");

  useAutoDismiss(error, () => setError(null), 6000);
  useAutoDismiss(notice, () => setNotice(null), 5000);

  const loadHistory = useCallback(async () => {
    try {
      setSnapshot(await api.getHistoryStatus());
    } catch (err) {
      setError(String(err));
    }
  }, []);

  useEffect(() => {
    void loadHistory();
  }, [loadHistory]);

  const operations = useMemo(() => {
    const set = new Set<string>(["All"]);
    for (const e of snapshot.entries) {
      set.add(e.operation);
    }
    return Array.from(set);
  }, [snapshot.entries]);

  const filteredEntries = useMemo(() => {
    const q = search.trim().toLowerCase();
    return snapshot.entries.filter((entry) => {
      if (opFilter !== "All" && entry.operation !== opFilter) return false;
      if (!q) return true;
      return (
        entry.targetName.toLowerCase().includes(q) ||
        entry.operation.toLowerCase().includes(q) ||
        (entry.outputPath ?? "").toLowerCase().includes(q) ||
        (entry.sha3256 ?? "").toLowerCase().includes(q)
      );
    });
  }, [snapshot.entries, search, opFilter]);

  const handleToggleEnabled = async (enabled: boolean) => {
    setError(null);
    setBusy(true);
    try {
      const next = await api.setHistoryEnabled(enabled);
      setSnapshot(next);
      setNotice(
        enabled
          ? "Local operation history recording enabled."
          : "Local operation history recording paused."
      );
    } catch (err) {
      setError(String(err));
    } finally {
      setBusy(false);
    }
  };

  const handleClearHistory = async () => {
    setError(null);
    if (!(await confirmMaster({ title: "Clear the operation history?", description: "The local audit history will be erased. This cannot be undone.", confirmLabel: "Clear" }))) return;
    setBusy(true);
    try {
      const next = await api.clearHistory();
      setSnapshot(next);
      setVerifyMap({});
      setNotice("Operation history cleared.");
    } catch (err) {
      setError(String(err));
    } finally {
      setBusy(false);
    }
  };

  const handleVerifyEntry = async (
    id: string,
    outputPath: string,
    expectedSha3: string
  ) => {
    setError(null);
    setVerifyingId(id);
    try {
      const res = await api.verifyHistoryItem(outputPath, expectedSha3);
      setVerifyMap((prev) => ({ ...prev, [id]: res }));
    } catch (err) {
      setError(String(err));
    } finally {
      setVerifyingId(null);
    }
  };

  return (
    <div className="space-y-6">
      <header className="flex flex-wrap items-start justify-between gap-4">
        <div>
          <h2 className="flex items-center gap-2.5 text-2xl font-bold tracking-tight text-white">
            <History className="h-6 w-6 text-cyan-400" />
            <span>Operation History &amp; Quick Verify</span>
          </h2>
          <p className="mt-1 text-sm text-zinc-400">
            Optional local audit log recording timestamps, output paths, and SHA3-256 digests for 1-click integrity verification.
          </p>
        </div>

        <div className="flex items-center gap-2.5">
          {copiedId && (
            <span className="rounded-xl border border-emerald-500/30 bg-emerald-500/10 px-3 py-1.5 text-xs font-medium text-emerald-300">
              {remaining > 0 ? `Clipboard clears in ${remaining}s` : "Copied (not auto-cleared)"}
            </span>
          )}
          <label className="flex cursor-pointer items-center gap-2.5 rounded-xl border border-zinc-800 bg-[#09090d] px-3.5 py-2 text-xs font-medium text-zinc-200">
            <span>{snapshot.enabled ? "Recording On" : "Recording Off"}</span>
            <input
              type="checkbox"
              disabled={busy}
              checked={snapshot.enabled}
              onChange={(e) => void handleToggleEnabled(e.target.checked)}
              className="h-4 w-4 accent-cyan-400"
            />
          </label>
        </div>
      </header>

      {error && (
        <div className="flex items-start gap-3 rounded-2xl border border-rose-500/40 bg-rose-500/10 p-4 text-sm text-rose-200">
          <ShieldAlert className="mt-0.5 h-5 w-5 shrink-0 text-rose-400" />
          <span>{error}</span>
        </div>
      )}

      {notice && (
        <div className="flex items-start gap-3 rounded-2xl border border-emerald-500/40 bg-emerald-500/10 p-4 text-sm text-emerald-200">
          <CheckCircle2 className="mt-0.5 h-5 w-5 shrink-0 text-emerald-400" />
          <span>{notice}</span>
        </div>
      )}

      {/* Search & Filter */}
      <div className="flex flex-wrap items-center justify-between gap-3">
        <div className="relative min-w-60 flex-1">
          <Search className="pointer-events-none absolute top-1/2 left-3.5 h-4 w-4 -translate-y-1/2 text-zinc-500" />
          <input
            type="text"
            value={search}
            onChange={(e) => setSearch(e.target.value)}
            placeholder="Search target, output path, or SHA3-256..."
            className="w-full rounded-xl border border-zinc-800/80 bg-[#09090d] py-2 pr-3.5 pl-10 text-sm text-zinc-100 placeholder:text-zinc-600 focus:border-cyan-400 focus:outline-none"
          />
        </div>
        <div className="flex flex-wrap gap-1.5">
          {operations.map((op) => (
            <button
              key={op}
              type="button"
              onClick={() => setOpFilter(op)}
              className={`rounded-xl px-3 py-1.5 text-xs font-medium transition ${
                opFilter === op
                  ? "border border-cyan-500/40 bg-cyan-500/15 text-cyan-300"
                  : "border border-zinc-800/80 bg-[#09090d] text-zinc-400 hover:text-zinc-200"
              }`}
            >
              {op}
            </button>
          ))}
        </div>
      </div>

      {/* History List */}
      <section className="space-y-3 rounded-2xl border border-zinc-800/80 bg-[#09090d] p-5 shadow-xl">
        {filteredEntries.length === 0 ? (
          <div className="rounded-xl border border-dashed border-zinc-800 bg-black/50 p-10 text-center">
            <History className="mx-auto mb-3 h-8 w-8 text-zinc-600" />
            <p className="text-sm font-medium text-zinc-300">
              {snapshot.entries.length === 0
                ? "No operations recorded yet"
                : "No entries match your filter"}
            </p>
            <p className="mt-1 text-xs text-zinc-500">
              Encrypt, decrypt, steganography, metadata strip, and shred operations appear here automatically when enabled.
            </p>
          </div>
        ) : (
          <div className="space-y-2.5">
            {filteredEntries.map((entry) => {
              const verifyRes = verifyMap[entry.id];
              const isVerifying = verifyingId === entry.id;
              return (
                <div
                  key={entry.id}
                  className="space-y-2 rounded-xl border border-zinc-800/80 bg-black/70 p-4 text-xs"
                >
                  <div className="flex flex-wrap items-center justify-between gap-2">
                    <div className="flex flex-wrap items-center gap-2">
                      <span className="rounded-md border border-cyan-500/30 bg-cyan-500/10 px-2 py-0.5 font-semibold text-cyan-300">
                        {entry.operation}
                      </span>
                      <span className="font-semibold text-white">{entry.targetName}</span>
                      <span className="text-zinc-500">{entry.details}</span>
                    </div>
                    <span className="font-mono text-[11px] text-zinc-500">
                      {new Date(entry.timestamp).toLocaleString()}
                    </span>
                  </div>

                  {entry.outputPath && (
                    <p className="font-mono text-[11px] break-all text-zinc-400">
                      Output: <span className="text-zinc-300">{entry.outputPath}</span>
                    </p>
                  )}

                  {entry.sha3256 && (
                    <div className="flex flex-wrap items-center justify-between gap-2 pt-1">
                      <button
                        type="button"
                        onClick={() => void copy(entry.id, entry.sha3256!)}
                        className="flex items-center gap-1.5 rounded-lg border border-zinc-800 bg-zinc-900/90 px-2.5 py-1 font-mono text-[11px] text-zinc-300 hover:border-cyan-400/40 hover:text-cyan-300"
                        title="Copy SHA3-256 hash"
                      >
                        {copiedId === entry.id ? (
                          <Check className="h-3 w-3 text-emerald-400" />
                        ) : (
                          <Copy className="h-3 w-3" />
                        )}
                        <span>SHA3-256: {entry.sha3256.slice(0, 24)}...</span>
                      </button>

                      {entry.outputPath && (
                        <div className="flex items-center gap-2">
                          {verifyRes && (
                            <span
                              className={`inline-flex items-center gap-1 rounded-lg px-2.5 py-1 font-medium ${
                                verifyRes.matches
                                  ? "bg-emerald-500/15 text-emerald-300"
                                  : "bg-rose-500/15 text-rose-300"
                              }`}
                            >
                              {verifyRes.matches ? (
                                <>
                                  <ShieldCheck className="h-3.5 w-3.5" />
                                  Verified OK ({formatBytes(verifyRes.currentSize ?? 0)})
                                </>
                              ) : (
                                <>
                                  <XCircle className="h-3.5 w-3.5" />
                                  {verifyRes.exists ? "Hash Mismatch!" : "File Missing"}
                                </>
                              )}
                            </span>
                          )}
                          <button
                            type="button"
                            disabled={isVerifying}
                            onClick={() =>
                              void handleVerifyEntry(
                                entry.id,
                                entry.outputPath!,
                                entry.sha3256!
                              )
                            }
                            className="inline-flex items-center gap-1.5 rounded-lg border border-zinc-800 bg-zinc-900 px-3 py-1 font-medium text-zinc-200 hover:border-cyan-400/50 hover:text-cyan-300 disabled:opacity-40"
                          >
                            <RefreshCw
                              className={`h-3 w-3 ${isVerifying ? "animate-spin" : ""}`}
                            />
                            Quick Verify
                          </button>
                        </div>
                      )}
                    </div>
                  )}
                </div>
              );
            })}
          </div>
        )}

        <div className="flex flex-wrap justify-end gap-2.5 border-t border-zinc-800/60 pt-3">
          <button
            type="button"
            disabled={busy}
            onClick={() => void loadHistory()}
            className="flex items-center gap-1.5 rounded-xl border border-zinc-800 bg-zinc-900 px-4 py-2 text-xs font-medium text-zinc-300 hover:text-white disabled:opacity-40"
          >
            <RefreshCw className="h-3.5 w-3.5" />
            Refresh
          </button>
          <button
            type="button"
            disabled={busy || snapshot.entries.length === 0}
            onClick={() => void handleClearHistory()}
            className="flex items-center gap-1.5 rounded-xl border border-rose-500/40 bg-rose-500/10 px-4 py-2 text-xs font-semibold text-rose-300 hover:bg-rose-500/20 disabled:opacity-40"
          >
            <Trash2 className="h-3.5 w-3.5" />
            Clear History
          </button>
        </div>
      </section>

      <AuditExportPanel onExported={() => void loadHistory()} />
      <AuditBundleCard />
    </div>
  );
}
