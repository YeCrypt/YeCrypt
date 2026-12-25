import { useEffect, useMemo, useState } from "react";
import { open } from "@tauri-apps/plugin-dialog";
import {
  CheckCircle2,
  Copy,
  Flame,
  FolderOutput,
  Lock,
  Plus,
  RotateCcw,
  Search,
  ShieldAlert,
} from "lucide-react";
import { api, formatBytes } from "../lib/tauri";

type QuarantineEntry = Awaited<ReturnType<typeof api.listQuarantine>>[number];

export function QuarantinePage() {
  const [entries, setEntries] = useState<QuarantineEntry[]>([]);
  const [query, setQuery] = useState("");
  const [busyId, setBusyId] = useState<string | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [notice, setNotice] = useState<string | null>(null);
  const [copiedId, setCopiedId] = useState<string | null>(null);

  const load = async () => {
    try {
      setEntries(await api.listQuarantine());
    } catch (e) {
      setError(String(e));
    }
  };

  useEffect(() => {
    void load();
  }, []);

  const handleManualQuarantine = async () => {
    setError(null);
    setNotice(null);
    try {
      const picked = await open({
        title: "Select suspicious file to isolate in .yec Quarantine",
        multiple: false,
      });
      if (!picked || Array.isArray(picked)) return;
      setBusyId("manual");
      const entry = await api.quarantineFile(
        picked,
        "Manual",
        "Manually isolated by user"
      );
      setEntries((prev) => [entry, ...prev]);
      setNotice(`'${entry.fileName}' encrypted into .yec quarantine and original shredded.`);
    } catch (e) {
      setError(String(e));
    } finally {
      setBusyId(null);
    }
  };

  const handleRestore = async (entry: QuarantineEntry, pickCustomDir: boolean) => {
    setError(null);
    setNotice(null);
    try {
      let targetDir: string | undefined;
      if (pickCustomDir) {
        const picked = await open({
          title: `Select restore folder for ${entry.fileName}`,
          directory: true,
          multiple: false,
        });
        if (!picked || Array.isArray(picked)) return;
        targetDir = picked;
      }
      setBusyId(entry.id);
      const next = await api.restoreQuarantinedFile(entry.id, targetDir);
      setEntries(next);
      setNotice(
        `Restored '${entry.fileName}' to ${targetDir ?? entry.originalPath}.`
      );
    } catch (e) {
      setError(String(e));
    } finally {
      setBusyId(null);
    }
  };

  const handleDelete = async (entry: QuarantineEntry) => {
    setError(null);
    setNotice(null);
    setBusyId(entry.id);
    try {
      const next = await api.deleteQuarantinedFile(entry.id);
      setEntries(next);
      setNotice(`Permanently shredded quarantined file '${entry.fileName}'.`);
    } catch (e) {
      setError(String(e));
    } finally {
      setBusyId(null);
    }
  };

  const filtered = useMemo(() => {
    const q = query.trim().toLowerCase();
    if (!q) return entries;
    return entries.filter(
      (e) =>
        e.fileName.toLowerCase().includes(q) ||
        e.originalPath.toLowerCase().includes(q) ||
        e.source.toLowerCase().includes(q) ||
        e.reason.toLowerCase().includes(q) ||
        (e.blake3 && e.blake3.toLowerCase().includes(q))
    );
  }, [entries, query]);

  return (
    <div className="space-y-6">
      <div className="flex flex-wrap items-start justify-between gap-4">
        <div>
          <h1 className="text-2xl font-bold tracking-tight text-white">
            Encrypted Quarantine Vault
          </h1>
          <p className="mt-1 text-sm text-zinc-400">
            Suspicious binaries and files isolated from Process &amp; Socket Guard, Startup &amp;
            Persistence, or FIM — encrypted inside sealed{" "}
            <code className="rounded bg-zinc-900 px-1.5 py-0.5 font-mono text-xs text-zinc-300">
              .yec
            </code>{" "}
            containers with original files shredded on disk.
          </p>
        </div>

        <button
          type="button"
          disabled={busyId !== null}
          onClick={() => void handleManualQuarantine()}
          className="inline-flex items-center gap-2 rounded-xl bg-cyan-500 px-4 py-2 text-sm font-semibold text-zinc-950 hover:bg-cyan-400 disabled:opacity-50 transition-colors cursor-pointer"
        >
          <Plus className="h-4 w-4" />
          {busyId === "manual" ? "Isolating..." : "Quarantine File"}
        </button>
      </div>

      {error && (
        <div className="rounded-xl border border-rose-500/40 bg-rose-500/10 p-3 text-sm text-rose-300">
          {error}
        </div>
      )}

      {notice && (
        <div className="flex items-center gap-2 rounded-xl border border-emerald-500/40 bg-emerald-500/10 p-3 text-sm text-emerald-200">
          <CheckCircle2 className="h-4 w-4 shrink-0 text-emerald-400" />
          <span>{notice}</span>
        </div>
      )}

      {/* Search + Stats */}
      <div className="flex flex-wrap items-center justify-between gap-3">
        <div className="flex items-center gap-2 text-xs text-zinc-400">
          <Lock className="h-4 w-4 text-cyan-400" />
          <span>
            <strong className="text-zinc-100">{entries.length}</strong> isolated item(s) sealed in
            XChaCha20-Poly1305
          </span>
        </div>

        <div className="relative min-w-240px flex-1 max-w-md">
          <Search className="pointer-events-none absolute left-3 top-1/2 h-4 w-4 -translate-y-1/2 text-zinc-500" />
          <input
            type="text"
            value={query}
            onChange={(e) => setQuery(e.target.value)}
            placeholder="Filter by file name, path, source, or BLAKE3..."
            className="w-full rounded-xl border border-zinc-800 bg-[#09090d] pl-9 pr-3 py-1.5 text-sm text-zinc-100 placeholder:text-zinc-600 focus:border-cyan-500/50 focus:outline-none"
          />
        </div>
      </div>

      {filtered.length === 0 ? (
        <div className="rounded-2xl border border-zinc-800/80 bg-[#09090d] p-10 text-center space-y-3">
          <div className="mx-auto flex h-12 w-12 items-center justify-center rounded-2xl bg-cyan-500/10 text-cyan-400">
            <ShieldAlert className="h-6 w-6" />
          </div>
          <h2 className="text-base font-semibold text-zinc-200">
            {entries.length === 0 ? "Quarantine vault is empty" : "No matching quarantined items"}
          </h2>
          <p className="mx-auto max-w-lg text-xs text-zinc-400">
            Use the 1-click Quarantine button in Process &amp; Socket Guard, Startup &amp;
            Persistence, or File Integrity Monitor to isolate suspicious files here.
          </p>
        </div>
      ) : (
        <div className="space-y-3">
          {filtered.map((entry) => (
            <div
              key={entry.id}
              className="rounded-2xl border border-zinc-800/80 bg-[#09090d] p-4 space-y-2.5"
            >
              <div className="flex flex-wrap items-start justify-between gap-3">
                <div className="min-w-0 flex-1 space-y-1">
                  <div className="flex flex-wrap items-center gap-2">
                    <span className="text-sm font-semibold text-white">{entry.fileName}</span>
                    <span className="rounded-md border border-rose-500/30 bg-rose-500/10 px-2 py-0.5 text-[10px] font-semibold uppercase text-rose-300">
                      {entry.source}
                    </span>
                    <span className="rounded bg-zinc-900 px-2 py-0.5 font-mono text-[11px] text-zinc-400">
                      {formatBytes(entry.fileSize)}
                    </span>
                    <span className="font-mono text-[11px] text-zinc-500">
                      {entry.quarantinedAt}
                    </span>
                  </div>

                  <div className="truncate font-mono text-[11px] text-zinc-400">
                    Original: {entry.originalPath}
                  </div>
                  <div className="text-xs text-zinc-400">{entry.reason}</div>

                  {entry.blake3 && (
                    <button
                      type="button"
                      onClick={async () => {
                        await navigator.clipboard.writeText(entry.blake3!);
                        setCopiedId(entry.id);
                        setTimeout(() => setCopiedId(null), 1500);
                      }}
                      className="inline-flex items-center gap-1 rounded border border-zinc-800 bg-zinc-950 px-2 py-0.5 font-mono text-[10px] text-zinc-400 hover:text-zinc-200 cursor-pointer"
                    >
                      <Copy className="h-3 w-3" />
                      {copiedId === entry.id
                        ? "Copied BLAKE3"
                        : `BLAKE3: ${entry.blake3.slice(0, 20)}…`}
                    </button>
                  )}
                </div>

                <div className="flex flex-wrap items-center gap-2">
                  <button
                    type="button"
                    disabled={busyId !== null || !entry.yecExists}
                    onClick={() => void handleRestore(entry, false)}
                    className="inline-flex items-center gap-1.5 rounded-xl border border-emerald-500/30 bg-emerald-500/10 px-3 py-1.5 text-xs font-medium text-emerald-300 hover:bg-emerald-500/20 disabled:opacity-40 cursor-pointer"
                  >
                    <RotateCcw className="h-3.5 w-3.5" />
                    Restore
                  </button>
                  <button
                    type="button"
                    disabled={busyId !== null || !entry.yecExists}
                    onClick={() => void handleRestore(entry, true)}
                    className="inline-flex items-center gap-1.5 rounded-xl border border-zinc-800 bg-zinc-900 px-3 py-1.5 text-xs font-medium text-zinc-300 hover:bg-zinc-800 disabled:opacity-40 cursor-pointer"
                  >
                    <FolderOutput className="h-3.5 w-3.5" />
                    Restore to…
                  </button>
                  <button
                    type="button"
                    disabled={busyId !== null}
                    onClick={() => void handleDelete(entry)}
                    className="inline-flex items-center gap-1.5 rounded-xl border border-rose-500/30 bg-rose-500/10 px-3 py-1.5 text-xs font-medium text-rose-300 hover:bg-rose-500/20 disabled:opacity-40 cursor-pointer"
                  >
                    <Flame className="h-3.5 w-3.5" />
                    Shred
                  </button>
                </div>
              </div>
            </div>
          ))}
        </div>
      )}
    </div>
  );
}
