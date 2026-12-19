import { useState } from "react";
import { open } from "@tauri-apps/plugin-dialog";
import { Binary, FileSearch, ShieldAlert, X } from "lucide-react";
import { api, formatBytes } from "../lib/tauri";
import { useAutoDismiss } from "../lib/useAutoDismiss";
import { useTauriDrop } from "../hooks/useTauriDrop";
import { ArchiveReportView } from "../components/ArchiveReportView";
import type { ArchiveReport, InspectReport } from "../types/crypto";

export function InspectorPage() {
  const [report, setReport] = useState<InspectReport | null>(null);
  const [archive, setArchive] = useState<ArchiveReport | null>(null);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);

  useAutoDismiss(error, () => setError(null), 6000);

  const inspectPath = async (selected: string) => {
    setError(null);
    setBusy(true);
    try {
      const res = await api.inspectFile(selected);
      setReport(res.kind === "yec" ? res.report : null);
      setArchive(res.kind === "archive" ? res.report : null);
    } catch (err) {
      setReport(null);
      setArchive(null);
      setError(String(err));
    } finally {
      setBusy(false);
    }
  };

  const isDragging = useTauriDrop((paths) => {
    if (paths[0]) void inspectPath(paths[0]);
  });

  const handleInspect = async () => {
    const selected = await open({
      directory: false,
      multiple: false,
      title: "Select a file to inspect",
      filters: [
        { name: "All supported", extensions: ["yec", "bin", "zip", "jar", "apk", "docx", "xlsx", "pptx", "rar", "7z", "tar", "gz", "tgz", "zst", "xz", "bz2", "lz4", "br"] },
        { name: "YeCrypt Binary", extensions: ["yec", "bin"] },
        { name: "All files", extensions: ["*"] },
      ],
    });
    if (!selected || Array.isArray(selected)) return;
    await inspectPath(selected);
  };

  return (
    <div className="space-y-6">
      <header>
        <h2 className="text-2xl font-bold tracking-tight text-white">
          Binary Inspector
        </h2>
        <p className="mt-1 text-sm text-zinc-400">
          Inspect a YeCrypt container (headers, post-quantum parameters, hex dump) or check an archive
          (ZIP, TAR, gzip, zstd, XZ, bzip2, LZ4, Brotli, 7z, RAR) for decompression bombs and path tricks.
          Nothing is decrypted or extracted.
        </p>
      </header>

      {error && (
        <div className="flex items-start gap-3 rounded-2xl border border-rose-500/40 bg-rose-500/10 p-4 text-sm text-rose-200">
          <ShieldAlert className="mt-0.5 h-5 w-5 shrink-0 text-rose-400" />
          <span>{error}</span>
        </div>
      )}

      {!report && !archive ? (
        <div
          className={`rounded-2xl border border-dashed p-14 text-center transition ${
            isDragging
              ? "border-cyan-400 bg-cyan-500/10"
              : "border-zinc-800/80 bg-zinc-950/50"
          }`}
        >
          <Binary className={`mx-auto h-10 w-10 ${isDragging ? "text-cyan-400" : "text-zinc-600"}`} />
          <p className={`mt-3 text-sm ${isDragging ? "text-cyan-200" : "text-zinc-400"}`}>
            {isDragging
              ? "Drop a file to inspect..."
              : (busy ? "Inspecting…" : "Drop a .yec or archive file here, or click Inspect Binary.")}
          </p>
        </div>
      ) : archive ? (
        <ArchiveReportView report={archive} />
      ) : report && (
        <div className="space-y-5">
          <div className="grid gap-4 sm:grid-cols-2 lg:grid-cols-3">
            {[
              ["Magic / Version", `${report.magic} v${report.version}`],
              ["AEAD Cipher", report.cipher],
              ["Key Mode", report.keyMode],
              ["Source Type", report.sourceKind],
              ["Total Size", formatBytes(report.fileSize)],
              ["Header / Chunks", `${report.headerSize} B \u2022 ~${report.estimatedChunks} chunk(s)`],
              ["Compression", report.compressionLabel || (report.compressed ? "Enabled" : "None")],
              ["KDF", report.kdfInfo ?? "Not used"],
              ["Post-Quantum KEM", report.pqcInfo ?? "Not used"],
              ["Physical Keyfile (3FA)", report.hasKeyfile ? "Required" : "None"],
              ["PQC Recipients", `${report.recipientCount}`],
              [
                "Self-Destroy Policy",
                report.maxFailedAttempts > 0
                  ? `Armed (max ${report.maxFailedAttempts} attempts)`
                  : "Disabled",
              ],
              [
                "Expiration Policy",
                report.expiresAtUnix > 0
                  ? `${new Date(report.expiresAtUnix * 1000).toLocaleString()}${
                      report.isExpired ? " (EXPIRED)" : ""
                    }${report.shredOnExpiry ? " · Auto-Shred" : ""}`
                  : "Never",
              ],
            ].map(([k, v]) => (
              <div
                key={k}
                className="rounded-xl border border-zinc-800/80 bg-[#09090d] p-4"
              >
                <p className="text-[11px] uppercase tracking-wider text-zinc-500">{k}</p>
                <p className="mt-1 text-sm font-medium text-zinc-100">{v}</p>
              </div>
            ))}
          </div>

          <div className="space-y-2 rounded-2xl border border-zinc-800/80 bg-[#09090d] p-5">
            <p className="text-xs font-semibold uppercase tracking-wider text-zinc-400">
              Header Integrity (SHA3-256 AAD)
            </p>
            <p className="break-all font-mono text-xs text-cyan-300">{report.headerHashHex}</p>
            {report.recipientFingerprintsHex.length > 0 && (
              <>
                <p className="pt-2 text-xs font-semibold uppercase tracking-wider text-zinc-400">
                  Recipient Key Fingerprints ({report.recipientFingerprintsHex.length})
                </p>
                <div className="space-y-1">
                  {report.recipientFingerprintsHex.map((fp, i) => (
                    <p key={fp} className="break-all font-mono text-xs text-indigo-300">
                      #{i + 1}: {fp}
                    </p>
                  ))}
                </div>
              </>
            )}
          </div>

          <div className="rounded-2xl border border-zinc-800/80 bg-black p-5">
            <h3 className="mb-3 text-xs font-semibold uppercase tracking-wider text-zinc-400">
              Header Hex Dump (First 128 Bytes)
            </h3>
            <pre className="overflow-x-auto font-mono text-xs leading-6 text-cyan-300/90">
              {report.hexPreview.join("\n")}
            </pre>
          </div>
        </div>
      )}

      <div className="flex flex-wrap justify-end gap-2.5">
        {(report || archive) && (
          <button
            type="button"
            onClick={() => {
              setReport(null);
              setArchive(null);
              setError(null);
            }}
            className="inline-flex items-center gap-1.5 rounded-xl border border-zinc-800 bg-zinc-900 px-4 py-2.5 text-sm font-medium text-zinc-300 hover:border-rose-500/40 hover:bg-rose-500/10 hover:text-rose-300"
          >
            <X className="h-4 w-4" />
            Clear
          </button>
        )}
        <button
          type="button"
          disabled={busy}
          onClick={handleInspect}
          className="inline-flex items-center gap-2 rounded-xl bg-linear-to-r from-cyan-400 to-indigo-500 px-5 py-2.5 text-sm font-semibold text-black shadow-lg shadow-indigo-500/20 hover:brightness-110"
        >
          <FileSearch className="h-4 w-4" />
          Inspect Binary
        </button>
      </div>
    </div>
  );
}
