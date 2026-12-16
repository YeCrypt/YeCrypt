import { useEffect, useState } from "react";
import { open, save } from "@tauri-apps/plugin-dialog";
import {
  Check,
  CheckCircle2,
  Copy,
  Cpu,
  Download,
  FileSearch,
  Hash,
  ShieldAlert,
  X,
} from "lucide-react";
import { api, formatBytes } from "../lib/tauri";
import { useTauriDrop } from "../hooks/useTauriDrop";
import type { CryptoProgress, FileHashesReport } from "../types/crypto";

const ALL_ALGORITHMS = [
  "MD5",
  "SHA-1",
  "SHA-224",
  "SHA-256",
  "SHA-384",
  "SHA-512",
  "CRC32",
  "CRC64",
  "Adler32",
  "SHA3-256",
  "SHA3-384",
  "SHA3-512",
  "XXH32",
  "XXH64",
  "XXH3",
  "XXH128",
  "BLAKE2b-256",
  "BLAKE2b-512",
  "BLAKE2s",
  "BLAKE3",
] as const;

export function HashesPage() {
  const [report, setReport] = useState<FileHashesReport | null>(null);
  const [selectedAlgos, setSelectedAlgos] = useState<Set<string>>(
    () => new Set(ALL_ALGORITHMS)
  );
  const [busy, setBusy] = useState(false);
  const [progress, setProgress] = useState<CryptoProgress | null>(null);
  const [copiedAlgo, setCopiedAlgo] = useState<string | null>(null);
  const [exportedPath, setExportedPath] = useState<string | null>(null);
  const [expectedHash, setExpectedHash] = useState("");
  const [error, setError] = useState<string | null>(null);

  useEffect(() => {
    let unlisten: (() => void) | undefined;
    api.onProgress((p) => setProgress(p)).then((fn) => {
      unlisten = fn;
    });
    return () => {
      unlisten?.();
    };
  }, []);

  const toggleAlgo = (algo: string) => {
    setSelectedAlgos((prev) => {
      const next = new Set(prev);
      if (next.has(algo)) {
        if (next.size > 1) next.delete(algo);
      } else {
        next.add(algo);
      }
      return next;
    });
  };

  const computeForPath = async (filePath: string) => {
    setError(null);
    setExportedPath(null);
    setBusy(true);
    setProgress({
      stage: "Computing 20 file hashes",
      percent: 0,
      processedBytes: 0,
      totalBytes: 0,
    });
    try {
      const res = await api.hashFile(filePath);
      setReport(res);
    } catch (err) {
      setReport(null);
      setError(String(err));
    } finally {
      setBusy(false);
    }
  };

  const isDragging = useTauriDrop((paths) => {
    if (paths[0] && !busy) void computeForPath(paths[0]);
  });

  const handleSelectFile = async () => {
    const selected = await open({
      directory: false,
      multiple: false,
      title: "Select file to compute hashes",
    });
    if (!selected || Array.isArray(selected)) return;
    await computeForPath(selected);
  };

  const handleCopy = async (algo: string, digest: string) => {
    await navigator.clipboard.writeText(digest);
    setCopiedAlgo(algo);
    setTimeout(() => setCopiedAlgo(null), 2000);
  };

  const handleExportChecksums = async () => {
    if (!report) return;
    setError(null);
    setExportedPath(null);

    const dest = await save({
      title: "Export checksums file",
      defaultPath: `${report.fileName}.checksums.txt`,
      filters: [
        {
          name: "Checksum File",
          extensions: ["txt", "sha256", "sha512", "md5", "sha1", "blake3", "sfv"],
        },
        { name: "JSON Report", extensions: ["json"] },
      ],
    });
    if (!dest) return;

    const lower = dest.toLowerCase();
    let content = "";

    const singleAlgoByExt: Record<string, string> = {
      ".sha256": "SHA-256",
      ".sha512": "SHA-512",
      ".md5": "MD5",
      ".sha1": "SHA-1",
      ".blake3": "BLAKE3",
    };
    const matchedExt = Object.keys(singleAlgoByExt).find((ext) => lower.endsWith(ext));

    if (lower.endsWith(".json")) {
      content = JSON.stringify(
        {
          fileName: report.fileName,
          fileSize: report.fileSize,
          generatedAt: new Date().toISOString(),
          hashes: visibleHashes,
        },
        null,
        2
      );
    } else if (matchedExt) {
      const targetAlgo = singleAlgoByExt[matchedExt];
      const entry = report.hashes.find((h) => h.algorithm === targetAlgo);
      content = entry ? `${entry.digest}  ${report.fileName}\n` : "";
    } else if (lower.endsWith(".sfv")) {
      const crc = report.hashes.find((h) => h.algorithm === "CRC32");
      content = crc ? `${report.fileName} ${crc.digest.toUpperCase()}\n` : "";
    } else {
      const lines = [
        `# YeCrypt Checksum Manifest`,
        `# File: ${report.fileName} (${report.fileSize} bytes)`,
        `# Generated: ${new Date().toISOString()}`,
        "",
        ...visibleHashes.map((h) => `${h.digest}  ${report.fileName}  # ${h.algorithm}`),
        "",
      ];
      content = lines.join("\n");
    }

    try {
      await api.exportChecksums(dest, content);
      setExportedPath(dest);
    } catch (err) {
      setError(String(err));
    }
  };

  const normalizedExpected = expectedHash.trim().toLowerCase();
  const matchedAlgo =
    normalizedExpected && report
      ? report.hashes.find((h) => h.digest.toLowerCase() === normalizedExpected)?.algorithm ?? null
      : null;

  const visibleHashes = report
    ? report.hashes.filter((h) => selectedAlgos.has(h.algorithm))
    : [];

  return (
    <div className="space-y-6">
      <header>
        <h2 className="text-2xl font-bold tracking-tight text-white">
          File Hashes (20 Algorithms)
        </h2>
        <p className="mt-1 text-sm text-zinc-400">
          Compute cryptographic and checksum digests for any file in a single high-speed streaming pass.
        </p>
      </header>

      {/* Algorithm Selector Pills */}
      <section className="rounded-2xl border border-zinc-800/80 bg-[#09090d] p-4 shadow-xl space-y-3">
        <div className="flex flex-wrap items-center justify-between gap-2">
          <span className="text-xs font-semibold uppercase tracking-wider text-zinc-400">
            Algorithms ({selectedAlgos.size}/{ALL_ALGORITHMS.length})
          </span>
          <div className="flex gap-2 text-xs">
            <button
              type="button"
              onClick={() => setSelectedAlgos(new Set(ALL_ALGORITHMS))}
              className="rounded-lg border border-zinc-800 bg-zinc-900 px-2.5 py-1 text-zinc-300 hover:border-cyan-500/40"
            >
              Select All
            </button>
            <button
              type="button"
              onClick={() => setSelectedAlgos(new Set(["MD5", "SHA-1", "SHA-256", "SHA-512", "BLAKE3"]))}
              className="rounded-lg border border-zinc-800 bg-zinc-900 px-2.5 py-1 text-zinc-300 hover:border-indigo-500/40"
            >
              Common 5
            </button>
          </div>
        </div>

        <div className="flex flex-wrap gap-1.5">
          {ALL_ALGORITHMS.map((algo) => {
            const active = selectedAlgos.has(algo);
            return (
              <button
                key={algo}
                type="button"
                onClick={() => toggleAlgo(algo)}
                className={`rounded-lg border px-2.5 py-1 text-xs font-medium transition ${
                  active
                    ? "border-cyan-500/40 bg-gradient-to-r from-cyan-500/20 to-indigo-500/20 text-cyan-200"
                    : "border-zinc-800 bg-black/60 text-zinc-500 hover:border-zinc-700 hover:text-zinc-300"
                }`}
              >
                {algo}
              </button>
            );
          })}
        </div>
      </section>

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

      {!report ? (
        <div
          className={`rounded-2xl border border-dashed p-14 text-center transition ${
            isDragging
              ? "border-cyan-400 bg-cyan-500/10"
              : "border-zinc-800/80 bg-zinc-950/50"
          }`}
        >
          <Hash className={`mx-auto h-10 w-10 ${isDragging ? "text-cyan-400" : "text-zinc-600"}`} />
          <p className={`mt-3 text-sm ${isDragging ? "text-cyan-200" : "text-zinc-400"}`}>
            {isDragging
              ? "Drop file here to compute all 20 hashes..."
              : "Drag & drop any file here, or click Select File below."}
          </p>
        </div>
      ) : (
        <div className="space-y-5">
          {/* File summary & Verify input */}
          <div className="space-y-4 rounded-2xl border border-zinc-800/80 bg-[#09090d] p-5 shadow-xl">
            <div className="flex flex-wrap items-center justify-between gap-4">
              <div className="min-w-0 flex-1">
                <p className="truncate text-sm font-semibold text-white">{report.fileName}</p>
                <p className="truncate font-mono text-xs text-zinc-500">{report.filePath}</p>
              </div>
              <div className="flex gap-6 text-right text-xs">
                <div>
                  <p className="text-zinc-500">Size</p>
                  <p className="font-mono font-medium text-cyan-300">
                    {formatBytes(report.fileSize)}
                  </p>
                </div>
                <div>
                  <p className="text-zinc-500">Time</p>
                  <p className="font-mono font-medium text-zinc-200">{report.durationMs} ms</p>
                </div>
              </div>
            </div>

            <div>
              <label className="mb-1.5 block text-xs font-medium text-zinc-400">
                Verify Expected Hash (Optional)
              </label>
              <div className="flex flex-wrap items-center gap-3">
                <input
                  type="text"
                  value={expectedHash}
                  onChange={(e) => setExpectedHash(e.target.value)}
                  placeholder="Paste an expected hash to compare against all 20 digests..."
                  className="flex-1 rounded-xl border border-zinc-800/80 bg-black px-3.5 py-2 font-mono text-xs text-zinc-200 focus:border-cyan-500 focus:outline-none"
                />
                {normalizedExpected && (
                  matchedAlgo ? (
                    <span className="inline-flex items-center gap-1.5 rounded-xl border border-emerald-500/40 bg-emerald-500/10 px-3 py-2 text-xs font-semibold text-emerald-300">
                      <CheckCircle2 className="h-4 w-4" />
                      Matched: {matchedAlgo}
                    </span>
                  ) : (
                    <span className="inline-flex items-center gap-1.5 rounded-xl border border-rose-500/40 bg-rose-500/10 px-3 py-2 text-xs font-medium text-rose-300">
                      <ShieldAlert className="h-4 w-4" />
                      No match
                    </span>
                  )
                )}
              </div>
            </div>
          </div>

          {/* Hashes List */}
          <div className="space-y-2.5">
            {visibleHashes.map((item) => {
              const isMatch = matchedAlgo === item.algorithm;
              return (
                <div
                  key={item.algorithm}
                  className={`flex flex-wrap items-center justify-between gap-3 rounded-xl border px-4 py-3 transition ${
                    isMatch
                      ? "border-emerald-500/60 bg-emerald-500/10"
                      : "border-zinc-800/80 bg-[#09090d] hover:border-zinc-700"
                  }`}
                >
                  <div className="min-w-0 flex-1">
                    <div className="flex items-center gap-2">
                      <span className="text-xs font-semibold text-white">{item.algorithm}</span>
                      <span className="rounded-full bg-zinc-900 px-2 py-0.5 font-mono text-[10px] text-indigo-300">
                        {item.bits}-bit
                      </span>
                      <span className="text-[11px] text-zinc-500">{item.category}</span>
                    </div>
                    <p className="mt-1 break-all font-mono text-xs text-cyan-300/95">
                      {item.digest}
                    </p>
                  </div>

                  <button
                    type="button"
                    onClick={() => handleCopy(item.algorithm, item.digest)}
                    className="inline-flex shrink-0 items-center gap-1.5 rounded-lg border border-zinc-800 bg-zinc-900 px-3 py-1.5 text-xs font-medium text-zinc-200 hover:bg-zinc-800"
                  >
                    {copiedAlgo === item.algorithm ? (
                      <>
                        <Check className="h-3.5 w-3.5 text-emerald-400" />
                        Copied
                      </>
                    ) : (
                      <>
                        <Copy className="h-3.5 w-3.5 text-cyan-400" />
                        Copy
                      </>
                    )}
                  </button>
                </div>
              );
            })}
          </div>
        </div>
      )}

      {exportedPath && (
        <div className="flex items-center gap-2.5 rounded-2xl border border-emerald-500/40 bg-emerald-500/10 p-4 text-xs text-emerald-300">
          <CheckCircle2 className="h-4 w-4 shrink-0" />
          <span className="break-all font-mono">Exported: {exportedPath}</span>
        </div>
      )}

      {/* Bottom Action Bar */}
      <div className="flex flex-wrap justify-end gap-2.5">
        {report && !busy && (
          <>
            <button
              type="button"
              onClick={() => {
                setReport(null);
                setExpectedHash("");
                setExportedPath(null);
                setError(null);
              }}
              className="inline-flex items-center gap-1.5 rounded-xl border border-zinc-800 bg-zinc-900 px-4 py-2.5 text-sm font-medium text-zinc-300 hover:border-rose-500/40 hover:bg-rose-500/10 hover:text-rose-300"
            >
              <X className="h-4 w-4" />
              Clear
            </button>
            <button
              type="button"
              onClick={handleExportChecksums}
              className="inline-flex items-center gap-2 rounded-xl border border-zinc-800 bg-zinc-900 px-4 py-2.5 text-sm font-medium text-zinc-100 hover:border-cyan-500/50"
            >
              <Download className="h-4 w-4 text-cyan-400" />
              Export Checksums
            </button>
          </>
        )}
        <button
          type="button"
          disabled={busy}
          onClick={handleSelectFile}
          className="inline-flex items-center gap-2 rounded-xl bg-gradient-to-r from-cyan-400 to-indigo-500 px-5 py-2.5 text-sm font-semibold text-black shadow-lg shadow-indigo-500/20 hover:brightness-110 disabled:opacity-40"
        >
          <FileSearch className="h-4 w-4" />
          {busy ? "Computing..." : "Select File"}
        </button>
      </div>
    </div>
  );
}
