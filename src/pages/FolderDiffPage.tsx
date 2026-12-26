import { useState } from "react";
import { open, save } from "@tauri-apps/plugin-dialog";
import {
  AlertTriangle,
  Download,
  FolderOpen,
  GitCompareArrows,
  Search,
} from "lucide-react";
import { api, formatBytes } from "../lib/tauri";

type FolderDiffReport = Awaited<ReturnType<typeof api.compareFoldersBlake3>>;
type DiffStatus = FolderDiffReport["entries"][number]["status"];

const STATUS_BADGE: Record<DiffStatus, { label: string; cls: string }> = {
  bit_rot_suspect: {
    label: "Bit-Rot Suspect",
    cls: "border-rose-500/50 bg-rose-500/15 text-rose-300",
  },
  modified: {
    label: "Modified",
    cls: "border-amber-500/40 bg-amber-500/10 text-amber-300",
  },
  only_left: {
    label: "Only Left",
    cls: "border-sky-500/40 bg-sky-500/10 text-sky-300",
  },
  only_right: {
    label: "Only Right",
    cls: "border-indigo-500/40 bg-indigo-500/10 text-indigo-300",
  },
  identical: {
    label: "Identical",
    cls: "border-emerald-500/30 bg-emerald-500/10 text-emerald-300",
  },
};

export function FolderDiffPage() {
  const [leftDir, setLeftDir] = useState("");
  const [rightDir, setRightDir] = useState("");
  const [recursive, setRecursive] = useState(true);
  const [filter, setFilter] = useState<"all" | DiffStatus>("all");
  const [query, setQuery] = useState("");

  const [report, setReport] = useState<FolderDiffReport | null>(null);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [notice, setNotice] = useState<string | null>(null);

  const handleCompare = async () => {
    if (!leftDir.trim() || !rightDir.trim()) {
      setError("Select both Left (Source) and Right (Target) folders.");
      return;
    }
    setBusy(true);
    setError(null);
    setNotice(null);
    try {
      const rep = await api.compareFoldersBlake3(leftDir.trim(), rightDir.trim(), recursive);
      setReport(rep);
    } catch (e) {
      setError(String(e));
    } finally {
      setBusy(false);
    }
  };

  const handleExport = async (format: "md" | "json" | "csv") => {
    if (!report) return;
    const ext = format;
    const dest = await save({
      defaultPath: `blake3-folder-diff.${ext}`,
      filters: [{ name: format.toUpperCase(), extensions: [ext] }],
    });
    if (!dest) return;
    try {
      const saved = await api.exportFolderDiffReport(report, dest, format);
      setNotice(`Report exported to ${saved}`);
    } catch (e) {
      setError(String(e));
    }
  };

  const filtered =
    report?.entries.filter((e) => {
      if (filter !== "all" && e.status !== filter) return false;
      if (query.trim() && !e.relativePath.toLowerCase().includes(query.trim().toLowerCase())) {
        return false;
      }
      return true;
    }) ?? [];

  return (
    <div className="space-y-6">
      <div>
        <h1 className="text-2xl font-bold tracking-tight text-white">
          BLAKE3 Folder Diff &amp; Bit-Rot Detector
        </h1>
        <p className="mt-1 text-sm text-zinc-400">
          Compares two local directories using cryptographic BLAKE3 digests instead of timestamps
          and sizes alone — flagging missing files, modifications, and silent corruption (bit-rot).
        </p>
      </div>

      {error && (
        <div className="rounded-xl border border-rose-500/40 bg-rose-500/10 p-3 text-sm text-rose-300">
          {error}
        </div>
      )}
      {notice && (
        <div className="rounded-xl border border-emerald-500/40 bg-emerald-500/10 p-3 text-sm text-emerald-300">
          {notice}
        </div>
      )}

      <section className="rounded-2xl border border-zinc-800/80 bg-[#09090d] p-4 space-y-3">
        <div className="grid gap-3 md:grid-cols-2">
          <div>
            <label className="mb-1 block text-[11px] text-zinc-400">
              Left Folder (Source / Primary)
            </label>
            <div className="flex gap-2">
              <input
                type="text"
                value={leftDir}
                onChange={(e) => setLeftDir(e.target.value)}
                placeholder="Select primary folder..."
                className="flex-1 rounded-xl border border-zinc-800 bg-zinc-950 px-3 py-2 font-mono text-xs text-zinc-100 focus:border-cyan-500/50 focus:outline-none"
              />
              <button
                type="button"
                onClick={async () => {
                  const p = await open({ directory: true, multiple: false });
                  if (p && !Array.isArray(p)) setLeftDir(p);
                }}
                className="inline-flex items-center gap-1 rounded-xl border border-zinc-800 bg-zinc-900 px-3 py-2 text-xs text-zinc-200 hover:bg-zinc-800 cursor-pointer"
              >
                <FolderOpen className="h-3.5 w-3.5 text-cyan-400" /> Browse
              </button>
            </div>
          </div>

          <div>
            <label className="mb-1 block text-[11px] text-zinc-400">
              Right Folder (Backup / External Drive / Restored)
            </label>
            <div className="flex gap-2">
              <input
                type="text"
                value={rightDir}
                onChange={(e) => setRightDir(e.target.value)}
                placeholder="Select target folder..."
                className="flex-1 rounded-xl border border-zinc-800 bg-zinc-950 px-3 py-2 font-mono text-xs text-zinc-100 focus:border-cyan-500/50 focus:outline-none"
              />
              <button
                type="button"
                onClick={async () => {
                  const p = await open({ directory: true, multiple: false });
                  if (p && !Array.isArray(p)) setRightDir(p);
                }}
                className="inline-flex items-center gap-1 rounded-xl border border-zinc-800 bg-zinc-900 px-3 py-2 text-xs text-zinc-200 hover:bg-zinc-800 cursor-pointer"
              >
                <FolderOpen className="h-3.5 w-3.5 text-cyan-400" /> Browse
              </button>
            </div>
          </div>
        </div>

        <div className="flex flex-wrap items-center justify-between gap-3 pt-1">
          <label className="inline-flex items-center gap-2 text-xs text-zinc-300 cursor-pointer">
            <input
              type="checkbox"
              checked={recursive}
              onChange={(e) => setRecursive(e.target.checked)}
              className="accent-cyan-500"
            />
            Compare subdirectories recursively
          </label>
          <button
            type="button"
            disabled={busy}
            onClick={() => void handleCompare()}
            className="inline-flex items-center gap-2 rounded-xl bg-cyan-500 px-4 py-2 text-xs font-semibold text-zinc-950 hover:bg-cyan-400 disabled:opacity-50 cursor-pointer"
          >
            <GitCompareArrows className="h-3.5 w-3.5" />
            {busy ? "Hashing & Comparing..." : "Compare Folders (BLAKE3)"}
          </button>
        </div>
      </section>

      {report && (
        <div className="space-y-4">
          {report.bitRotCount > 0 && (
            <div className="flex items-start gap-2.5 rounded-2xl border border-rose-500/40 bg-rose-500/10 p-4 text-xs text-rose-100">
              <AlertTriangle className="mt-0.5 h-4 w-4 shrink-0 text-rose-400" />
              <div>
                <p className="font-semibold">
                  {report.bitRotCount} file(s) have identical size and modification timestamp but
                  different BLAKE3 hashes!
                </p>
                <p className="mt-0.5 text-rose-200">
                  This pattern indicates silent corruption (bit-rot) or unlogged byte tampering.
                </p>
              </div>
            </div>
          )}

          <div className="flex flex-wrap items-center justify-between gap-3">
            <div className="flex flex-wrap gap-1.5">
              {(
                [
                  ["all", `All (${report.totalEntries})`],
                  ["bit_rot_suspect", `Bit-Rot (${report.bitRotCount})`],
                  ["modified", `Modified (${report.modifiedCount})`],
                  ["only_left", `Only Left (${report.onlyLeftCount})`],
                  ["only_right", `Only Right (${report.onlyRightCount})`],
                  ["identical", `Identical (${report.identicalCount})`],
                ] as const
              ).map(([k, lbl]) => (
                <button
                  key={k}
                  type="button"
                  onClick={() => setFilter(k)}
                  className={`rounded-lg border px-2.5 py-1.5 text-xs font-medium cursor-pointer ${
                    filter === k
                      ? "border-cyan-500/50 bg-cyan-500/15 text-cyan-200"
                      : "border-zinc-800 bg-zinc-950 text-zinc-400 hover:text-zinc-200"
                  }`}
                >
                  {lbl}
                </button>
              ))}
            </div>

            <div className="flex flex-wrap items-center gap-2">
              <div className="relative">
                <Search className="absolute left-2.5 top-2 h-3.5 w-3.5 text-zinc-500" />
                <input
                  type="text"
                  value={query}
                  onChange={(e) => setQuery(e.target.value)}
                  placeholder="Filter path..."
                  className="rounded-lg border border-zinc-800 bg-zinc-950 pl-8 pr-3 py-1.5 text-xs text-zinc-200 focus:border-cyan-500/50 focus:outline-none"
                />
              </div>
              <button
                type="button"
                onClick={() => void handleExport("md")}
                className="inline-flex items-center gap-1 rounded-lg border border-zinc-800 bg-zinc-900 px-2.5 py-1.5 text-xs text-zinc-200 hover:bg-zinc-800 cursor-pointer"
              >
                <Download className="h-3 w-3 text-cyan-400" /> .md
              </button>
              <button
                type="button"
                onClick={() => void handleExport("csv")}
                className="inline-flex items-center gap-1 rounded-lg border border-zinc-800 bg-zinc-900 px-2.5 py-1.5 text-xs text-zinc-200 hover:bg-zinc-800 cursor-pointer"
              >
                <Download className="h-3 w-3 text-cyan-400" /> .csv
              </button>
              <button
                type="button"
                onClick={() => void handleExport("json")}
                className="inline-flex items-center gap-1 rounded-lg border border-zinc-800 bg-zinc-900 px-2.5 py-1.5 text-xs text-zinc-200 hover:bg-zinc-800 cursor-pointer"
              >
                <Download className="h-3 w-3 text-cyan-400" /> .json
              </button>
            </div>
          </div>

          <div className="overflow-x-auto rounded-2xl border border-zinc-800/80 bg-[#09090d]">
            <table className="w-full text-left text-xs">
              <thead className="border-b border-zinc-800/80 text-[11px] uppercase text-zinc-500">
                <tr>
                  <th className="px-4 py-2.5">Relative Path</th>
                  <th className="px-4 py-2.5">Status</th>
                  <th className="px-4 py-2.5">Left Size / BLAKE3</th>
                  <th className="px-4 py-2.5">Right Size / BLAKE3</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-zinc-800/60">
                {filtered.map((e) => (
                  <tr key={e.relativePath} className="hover:bg-zinc-900/40">
                    <td className="px-4 py-2.5 font-mono text-zinc-200">{e.relativePath}</td>
                    <td className="px-4 py-2.5">
                      <span
                        className={`inline-flex rounded-full border px-2 py-0.5 text-[10px] font-semibold ${
                          STATUS_BADGE[e.status].cls
                        }`}
                      >
                        {STATUS_BADGE[e.status].label}
                      </span>
                    </td>
                    <td className="px-4 py-2.5 font-mono text-[11px] text-zinc-400">
                      {e.leftSize !== null ? (
                        <div>
                          <span className="text-zinc-200">{formatBytes(e.leftSize)}</span> ·{" "}
                          {e.leftBlake3?.slice(0, 14)}…
                        </div>
                      ) : (
                        "—"
                      )}
                    </td>
                    <td className="px-4 py-2.5 font-mono text-[11px] text-zinc-400">
                      {e.rightSize !== null ? (
                        <div>
                          <span className="text-zinc-200">{formatBytes(e.rightSize)}</span> ·{" "}
                          {e.rightBlake3?.slice(0, 14)}…
                        </div>
                      ) : (
                        "—"
                      )}
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
          <div className="text-[11px] text-zinc-500">
            Total hashed: {formatBytes(report.totalBytesHashed)} · Generated at {report.generatedAt}
          </div>
        </div>
      )}
    </div>
  );
}
