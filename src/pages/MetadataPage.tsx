import { useEffect, useState } from "react";
import { useNavigate, useSearchParams } from "react-router";
import { open } from "@tauri-apps/plugin-dialog";
import {
  CheckCircle2,
  Copy,
  FilePlus2,
  FolderPlus,
  Lock,
  ShieldAlert,
  Trash2,
  X,
} from "lucide-react";
import { useTauriDrop } from "../hooks/useTauriDrop";
import { api, formatBytes } from "../lib/tauri";
import { useAutoDismiss } from "../lib/useAutoDismiss";
import type { MetadataReport, MetadataStripResult } from "../types/crypto";

interface MetadataQueueItem {
  path: string;
  name: string;
  report: MetadataReport;
  stripped?: MetadataStripResult;
  afterReport?: MetadataReport;
}

function buildCleanedPath(path: string): string {
  const dot = path.lastIndexOf(".");
  if (dot <= 0) return `${path}_clean`;
  return `${path.slice(0, dot)}_clean${path.slice(dot)}`;
}

export function MetadataPage() {
  const navigate = useNavigate();
  const [searchParams, setSearchParams] = useSearchParams();
  const [items, setItems] = useState<MetadataQueueItem[]>([]);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [notice, setNotice] = useState<string | null>(null);

  useAutoDismiss(error, () => setError(null), 6000);
  useAutoDismiss(notice, () => setNotice(null), 5000);

  const addPaths = async (paths: string[]) => {
    setError(null);
    let expandedPaths = paths;
    try {
      expandedPaths = await api.scanMetadataPaths(paths);
    } catch {
      expandedPaths = paths;
    }
    if (expandedPaths.length === 0) {
      setError("No supported files (Images, Audio, PDF, DOCX, XLSX, PPTX) found.");
      return;
    }
    const next: MetadataQueueItem[] = [];
    for (const p of expandedPaths) {
      if (items.some((i) => i.path === p) || next.some((i) => i.path === p)) {
        continue;
      }
      try {
        const report = await api.inspectMetadata(p);
        const name = p.split(/[\\/]/).pop() ?? p;
        next.push({ path: p, name, report });
      } catch (err) {
        setError(`${p.split(/[\\/]/).pop()}: ${String(err)}`);
      }
    }
    if (next.length > 0) {
      setItems((prev) => [...prev, ...next]);
    }
  };

  const isDragging = useTauriDrop((paths) => {
    void addPaths(paths);
  });

  useEffect(() => {
    const t = searchParams.get("target");
    if (t) {
      void addPaths([t]);
      setSearchParams({}, { replace: true });
    }
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [searchParams]);

  const handleBrowse = async () => {
    const selected = await open({
      multiple: true,
      title: "Select Images, Audio, PDF, or Office Documents",
      filters: [
        {
          name: "Supported Files",
          extensions: ["jpg", "jpeg", "png", "webp", "wav", "mp3", "pdf", "docx", "xlsx", "pptx"],
        },
      ],
    });
    if (!selected) return;
    const list = Array.isArray(selected) ? selected : [selected];
    await addPaths(list);
  };

  const handleBrowseFolder = async () => {
    const selected = await open({
      directory: true,
      multiple: true,
      title: "Select Folder(s) for Batch Metadata Stripping",
    });
    if (!selected) return;
    const list = Array.isArray(selected) ? selected : [selected];
    await addPaths(list);
  };

  const handleStripAll = async () => {
    if (items.length === 0) return;
    setError(null);
    setNotice(null);
    setBusy(true);
    let cleanedCount = 0;
    try {
      const updated: MetadataQueueItem[] = [];
      for (const item of items) {
        const dest = buildCleanedPath(item.path);
        const res = await api.stripMetadata(item.path, dest);
        const afterReport = await api.inspectMetadata(res.outputPath).catch(() => undefined);
        cleanedCount += 1;
        updated.push({ ...item, stripped: res, afterReport });
      }
      setItems(updated);
      setNotice(`Losslessly stripped metadata from ${cleanedCount} file(s).`);
    } catch (err) {
      setError(String(err));
    } finally {
      setBusy(false);
    }
  };

  const strippedItems = items.filter((i) => i.stripped);
  const totalOriginalBytes = strippedItems.reduce((acc, i) => acc + (i.stripped?.originalSize ?? 0), 0);
  const totalCleanedBytes = strippedItems.reduce((acc, i) => acc + (i.stripped?.cleanedSize ?? 0), 0);
  const totalBytesRemoved = strippedItems.reduce((acc, i) => acc + (i.stripped?.bytesRemoved ?? 0), 0);
  const allRemovedTags = Array.from(
    new Set(strippedItems.flatMap((i) => i.stripped?.removedTags ?? []))
  );
  const remainingTagsCount = strippedItems.reduce(
    (acc, i) => acc + (i.afterReport?.foundTags.length ?? 0),
    0
  );

  const handleEncryptCleanBatch = () => {
    const paths = strippedItems
      .map((i) => i.stripped?.outputPath)
      .filter((p): p is string => Boolean(p));
    if (paths.length === 0) return;
    sessionStorage.setItem("yec_encrypt_prefill", JSON.stringify(paths));
    navigate("/encrypt");
  };

  const handleCopyDiffReport = () => {
    const lines = [
      "# YeCrypt Metadata Stripper — Before / After Report",
      `- Files cleaned: ${strippedItems.length}`,
      `- Total size: ${formatBytes(totalOriginalBytes)} -> ${formatBytes(totalCleanedBytes)} (${formatBytes(totalBytesRemoved)} removed)`,
      `- Removed metadata categories: ${allRemovedTags.length > 0 ? allRemovedTags.join(", ") : "None"}`,
      `- Remaining tags after verification: ${remainingTagsCount}`,
      "",
      ...strippedItems.map((i) => {
        const beforeTags = i.report.foundTags.length > 0 ? i.report.foundTags.join(", ") : "None";
        const removed = i.stripped?.removedTags.length ? i.stripped.removedTags.join(", ") : "None";
        const afterTags = i.afterReport?.foundTags.length ? i.afterReport.foundTags.join(", ") : "Clean (0 tags)";
        return `## ${i.name} (${i.report.format})\n- Before: ${formatBytes(i.stripped!.originalSize)} | Tags: ${beforeTags}\n- After: ${formatBytes(i.stripped!.cleanedSize)} | Removed: ${removed} | Verified: ${afterTags}\n- Output: ${i.stripped!.outputPath}`;
      }),
    ];
    void navigator.clipboard.writeText(lines.join("\n"));
    setNotice("Before / After Markdown report copied to clipboard.");
  };

  return (
    <div className="space-y-6">
      <header>
        <h2 className="flex items-center gap-2.5 text-2xl font-bold tracking-tight text-white">
          <span>Metadata Privacy Stripper</span>
        </h2>
        <p className="mt-1 text-sm text-zinc-400">
          Remove EXIF GPS, camera model, XMP, ID3/LIST tags, and author/company/timestamp metadata from PDF, DOCX, XLSX, PPTX, images, and audio — single files or entire folders.
        </p>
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

      <section
        className={`space-y-4 rounded-2xl border bg-[#09090d] p-5 shadow-xl transition ${
          isDragging ? "border-cyan-400 bg-cyan-500/5" : "border-zinc-800/80"
        }`}
      >
        <div
          onClick={() => void handleBrowse()}
          className="flex cursor-pointer flex-col items-center justify-center rounded-xl border border-dashed border-zinc-800 bg-black/60 p-6 text-center transition hover:border-zinc-700"
        >
          <FilePlus2 className="mb-2 h-6 w-6 text-cyan-400" />
          <p className="text-xs font-semibold text-zinc-200">
            Drop files or entire folders here, or click to select files
          </p>
          <p className="mt-1 text-[11px] text-zinc-500">
            Supports JPG, PNG, WebP, WAV, MP3, PDF, DOCX, XLSX, and PPTX &bull; outputs cleaned *_clean copies.
          </p>
        </div>

        <div className="flex flex-wrap justify-end gap-2">
          <button
            type="button"
            disabled={busy}
            onClick={() => void handleBrowse()}
            className="inline-flex items-center gap-1.5 rounded-xl border border-zinc-800 bg-zinc-900 px-3.5 py-2 text-xs font-medium text-zinc-200 transition hover:border-cyan-500/40"
          >
            <FilePlus2 className="h-3.5 w-3.5 text-cyan-400" />
            Add Files
          </button>
          <button
            type="button"
            disabled={busy}
            onClick={() => void handleBrowseFolder()}
            className="inline-flex items-center gap-1.5 rounded-xl border border-zinc-800 bg-zinc-900 px-3.5 py-2 text-xs font-medium text-zinc-200 transition hover:border-cyan-500/40"
          >
            <FolderPlus className="h-3.5 w-3.5 text-indigo-400" />
            Add Folder (Batch)
          </button>
        </div>

        {items.length > 0 && (
          <div className="space-y-2.5">
            {items.map((item) => (
              <div
                key={item.path}
                className="flex flex-wrap items-center justify-between gap-3 rounded-xl border border-zinc-800/80 bg-black/70 px-4 py-3 text-xs"
              >
                <div className="min-w-0 flex-1">
                  <div className="flex items-center gap-2">
                    <span className="truncate font-semibold text-white">{item.name}</span>
                    <span className="rounded-md border border-zinc-800 bg-zinc-900 px-1.5 py-0.5 text-[10px] text-zinc-400">
                      {item.report.format}
                    </span>
                    <span className="font-mono text-[11px] text-zinc-500">
                      {formatBytes(item.report.fileSize)}
                    </span>
                  </div>
                  {item.stripped ? (
                    <div className="mt-1.5 space-y-1 text-[11px]">
                      <div className="flex flex-wrap items-center gap-2 text-zinc-400">
                        <span>
                          Before: <strong className="text-zinc-200">{formatBytes(item.stripped.originalSize)}</strong>
                          {item.report.foundTags.length > 0 ? ` (${item.report.foundTags.join(", ")})` : " (0 tags)"}
                        </span>
                        <span className="text-zinc-600">→</span>
                        <span className="text-emerald-300">
                          After: <strong>{formatBytes(item.stripped.cleanedSize)}</strong>
                          {item.afterReport
                            ? item.afterReport.foundTags.length === 0
                              ? " · Verified clean (0 tags)"
                              : ` · Remaining: ${item.afterReport.foundTags.join(", ")}`
                            : ""}
                        </span>
                      </div>
                      <div className="flex flex-wrap items-center gap-1.5">
                        <span className="text-emerald-400">
                          -{formatBytes(item.stripped.bytesRemoved)}
                        </span>
                        {item.stripped.removedTags.map((tag) => (
                          <span
                            key={tag}
                            className="rounded border border-emerald-500/30 bg-emerald-500/10 px-1.5 py-0.5 text-[10px] text-emerald-300"
                          >
                            -{tag}
                          </span>
                        ))}
                        <span className="truncate font-mono text-[10px] text-zinc-500">
                          {item.stripped.outputPath}
                        </span>
                      </div>
                    </div>
                  ) : item.report.hasMetadata ? (
                    <p className="mt-1 text-amber-300">
                      Detected: {item.report.foundTags.join(", ")}
                    </p>
                  ) : (
                    <p className="mt-1 text-emerald-400">No metadata tags detected</p>
                  )}
                </div>

                <button
                  type="button"
                  disabled={busy}
                  onClick={() =>
                    setItems((prev) => prev.filter((x) => x.path !== item.path))
                  }
                  className="rounded-lg border border-zinc-800 bg-zinc-900 p-1.5 text-zinc-400 hover:border-rose-500/40 hover:text-rose-300 disabled:opacity-40"
                  title="Remove from list"
                >
                  <X className="h-3.5 w-3.5" />
                </button>
              </div>
            ))}
          </div>
        )}

        {strippedItems.length > 0 && (
          <div className="space-y-3 rounded-xl border border-emerald-500/30 bg-emerald-500/5 p-4 text-xs">
            <div className="flex flex-wrap items-center justify-between gap-2">
              <div>
                <p className="font-semibold text-emerald-200">
                  Before / After Batch Report ({strippedItems.length} file{strippedItems.length === 1 ? "" : "s"})
                </p>
                <p className="mt-0.5 text-zinc-400">
                  {formatBytes(totalOriginalBytes)} → {formatBytes(totalCleanedBytes)} (
                  <strong className="text-emerald-300">{formatBytes(totalBytesRemoved)} removed</strong>) ·{" "}
                  <strong className={remainingTagsCount === 0 ? "text-emerald-300" : "text-amber-300"}>
                    {remainingTagsCount} tag(s) remaining
                  </strong>
                </p>
              </div>
              <div className="flex flex-wrap gap-2">
                <button
                  type="button"
                  onClick={handleCopyDiffReport}
                  className="inline-flex items-center gap-1.5 rounded-lg border border-zinc-700 bg-zinc-900 px-3 py-1.5 text-xs font-medium text-zinc-200 hover:border-cyan-500/40"
                >
                  <Copy className="h-3.5 w-3.5 text-cyan-400" />
                  Copy Report (.md)
                </button>
                <button
                  type="button"
                  onClick={handleEncryptCleanBatch}
                  className="inline-flex items-center gap-1.5 rounded-lg bg-linear-to-r from-cyan-400 to-indigo-500 px-3.5 py-1.5 text-xs font-semibold text-black hover:brightness-110"
                >
                  <Lock className="h-3.5 w-3.5" />
                  Encrypt Clean Batch (.yec)
                </button>
              </div>
            </div>
            {allRemovedTags.length > 0 && (
              <div className="flex flex-wrap items-center gap-1.5">
                <span className="text-[11px] text-zinc-400">Removed:</span>
                {allRemovedTags.map((tag) => (
                  <span
                    key={tag}
                    className="rounded border border-emerald-500/30 bg-emerald-500/10 px-2 py-0.5 text-[10px] font-medium text-emerald-300"
                  >
                    {tag}
                  </span>
                ))}
              </div>
            )}
          </div>
        )}

        <div className="flex flex-wrap justify-end gap-2.5 border-t border-zinc-800/60 pt-3">
          {items.length > 0 && (
            <button
              type="button"
              disabled={busy}
              onClick={() => setItems([])}
              className="flex items-center gap-1.5 rounded-xl border border-zinc-800 bg-zinc-900 px-4 py-2 text-xs font-medium text-zinc-300 hover:text-white disabled:opacity-40"
            >
              <Trash2 className="h-3.5 w-3.5" />
              Clear List
            </button>
          )}
          <button
            type="button"
            disabled={busy || items.length === 0}
            onClick={() => void handleStripAll()}
            className="rounded-xl bg-linear-to-r from-cyan-400 to-indigo-500 px-5 py-2 text-xs font-semibold text-black hover:brightness-110 disabled:opacity-40"
          >
            {busy ? "Stripping..." : `Strip Metadata (${items.length})`}
          </button>
        </div>
      </section>
    </div>
  );
}
