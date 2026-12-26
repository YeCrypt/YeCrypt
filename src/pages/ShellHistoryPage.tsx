import { useState } from "react";
import {
  AlertTriangle,
  CheckCircle2,
  Eraser,
  FileTerminal,
  RefreshCw,
  ShieldAlert,
  Trash2,
} from "lucide-react";
import { api } from "../lib/tauri";

interface ShellHistoryFileInfo {
  source: string;
  path: string;
  exists: boolean;
  totalLines: number;
  findingsCount: number;
}

interface ShellHistoryFinding {
  id: string;
  source: string;
  filePath: string;
  lineNumber: number;
  severity: string;
  category: string;
  preview: string;
  matchedPattern: string;
}

export function ShellHistoryPage() {
  const [scanning, setScanning] = useState(false);
  const [busyId, setBusyId] = useState<string | null>(null);
  const [scannedFiles, setScannedFiles] = useState<ShellHistoryFileInfo[]>([]);
  const [findings, setFindings] = useState<ShellHistoryFinding[]>([]);
  const [hasScanned, setHasScanned] = useState(false);
  const [statusMsg, setStatusMsg] = useState<string | null>(null);
  const [error, setError] = useState<string | null>(null);

  const handleScan = async () => {
    setScanning(true);
    setError(null);
    setStatusMsg(null);
    try {
      const res = await api.scanShellHistories();
      setScannedFiles(res.scannedFiles);
      setFindings(res.findings);
      setHasScanned(true);
    } catch (e) {
      setError(String(e));
    } finally {
      setScanning(false);
    }
  };

  const handleAction = async (
    filePath: string,
    lineNumbers: number[],
    mode: "redact" | "remove",
    key: string
  ) => {
    setBusyId(key);
    setError(null);
    setStatusMsg(null);
    try {
      const res = await api.redactShellHistoryLines(filePath, lineNumbers, mode);
      setStatusMsg(
        `${res.mode === "remove" ? "Removed" : "Redacted"} ${res.modifiedLines} line(s) in ${res.filePath}.`
      );
      const updated = await api.scanShellHistories();
      setScannedFiles(updated.scannedFiles);
      setFindings(updated.findings);
    } catch (e) {
      setError(String(e));
    } finally {
      setBusyId(null);
    }
  };

  const existingFiles = scannedFiles.filter((f) => f.exists);
  const groupedByFile = findings.reduce<Record<string, ShellHistoryFinding[]>>((acc, item) => {
    (acc[item.filePath] ??= []).push(item);
    return acc;
  }, {});

  const badgeClass = (sev: string) => {
    if (sev === "critical") return "bg-rose-500/15 text-rose-300 border-rose-500/30";
    if (sev === "high") return "bg-amber-500/15 text-amber-300 border-amber-500/30";
    return "bg-cyan-500/15 text-cyan-300 border-cyan-500/30";
  };

  return (
    <div className="space-y-6">
      <header className="flex flex-wrap items-start justify-between gap-4">
        <div>
          <h1 className="text-2xl font-bold tracking-tight text-white">
            Shell History Inspector
          </h1>
          <p className="mt-1 text-sm text-zinc-400">
            Scans PowerShell (<span className="font-mono text-zinc-300">ConsoleHost_history.txt</span>),
            Bash, Zsh, and WSL histories for leaked passphrases, API keys, JWTs, and credentials —
            allowing surgical redaction or removal of compromised lines only.
          </p>
        </div>

        <button
          type="button"
          onClick={handleScan}
          disabled={scanning}
          className="inline-flex items-center gap-2 rounded-xl bg-linear-to-r from-cyan-400 to-indigo-500 px-4 py-2 text-xs font-semibold text-black hover:brightness-110 disabled:opacity-50"
        >
          <RefreshCw className={`h-4 w-4 ${scanning ? "animate-spin" : ""}`} />
          {scanning ? "Scanning Histories..." : "Scan Shell Histories"}
        </button>
      </header>

      {error && (
        <div className="rounded-xl border border-rose-500/40 bg-rose-500/10 px-4 py-3 text-xs text-rose-200">
          {error}
        </div>
      )}

      {statusMsg && (
        <div className="flex items-center gap-2 rounded-xl border border-emerald-500/40 bg-emerald-500/10 px-4 py-3 text-xs text-emerald-200">
          <CheckCircle2 className="h-4 w-4 shrink-0 text-emerald-400" />
          <span>{statusMsg}</span>
        </div>
      )}

      {!hasScanned ? (
        <div className="rounded-2xl border border-dashed border-zinc-800 bg-[#09090d] p-8 text-center">
          <FileTerminal className="mx-auto h-8 w-8 text-cyan-400/80" />
          <p className="mt-3 text-sm font-medium text-zinc-200">
            Ready to inspect local PowerShell, Bash, Zsh, and WSL history files
          </p>
          <p className="mt-1 text-xs text-zinc-500">
            100% offline scan. Secrets are masked in previews and never leave your machine.
          </p>
        </div>
      ) : (
        <>
          {/* Discovered History Files */}
          <section className="space-y-3 rounded-2xl border border-zinc-800/80 bg-[#09090d] p-5">
            <div className="flex items-center justify-between">
              <h2 className="text-xs font-semibold uppercase tracking-wider text-zinc-400">
                History Files Checked ({existingFiles.length} found / {scannedFiles.length} targets)
              </h2>
            </div>

            <div className="grid gap-3 md:grid-cols-2">
              {scannedFiles.map((f) => (
                <div
                  key={f.path}
                  className="flex items-center justify-between gap-3 rounded-xl border border-zinc-800/70 bg-black/60 px-3.5 py-2.5"
                >
                  <div className="min-w-0">
                    <p className="text-xs font-semibold text-zinc-200">{f.source}</p>
                    <p className="truncate font-mono text-[11px] text-zinc-500">{f.path}</p>
                  </div>
                  <div className="shrink-0 text-right">
                    {!f.exists ? (
                      <span className="rounded-full bg-zinc-900 px-2 py-0.5 text-[10px] text-zinc-500">
                        Not found
                      </span>
                    ) : f.findingsCount > 0 ? (
                      <span className="rounded-full border border-rose-500/30 bg-rose-500/15 px-2.5 py-0.5 text-[11px] font-semibold text-rose-300">
                        {f.findingsCount} leak{f.findingsCount === 1 ? "" : "s"}
                      </span>
                    ) : (
                      <span className="rounded-full border border-emerald-500/30 bg-emerald-500/10 px-2.5 py-0.5 text-[11px] text-emerald-300">
                        Clean ({f.totalLines} lines)
                      </span>
                    )}
                  </div>
                </div>
              ))}
            </div>
          </section>

          {/* Findings */}
          <section className="space-y-4 rounded-2xl border border-zinc-800/80 bg-[#09090d] p-5">
            <div className="flex flex-wrap items-center justify-between gap-3">
              <div className="flex items-center gap-2">
                {findings.length > 0 ? (
                  <ShieldAlert className="h-4 w-4 text-rose-400" />
                ) : (
                  <CheckCircle2 className="h-4 w-4 text-emerald-400" />
                )}
                <h2 className="text-xs font-semibold uppercase tracking-wider text-zinc-300">
                  Detected Secret Leaks ({findings.length})
                </h2>
              </div>
            </div>

            {findings.length === 0 ? (
              <p className="rounded-xl border border-emerald-500/20 bg-emerald-500/5 px-4 py-3 text-xs text-emerald-300">
                No hardcoded passwords, API tokens, JWTs, or YeCrypt passphrases found in your
                scanned shell histories.
              </p>
            ) : (
              <div className="space-y-4">
                {Object.entries(groupedByFile).map(([filePath, items]) => (
                  <div
                    key={filePath}
                    className="space-y-2.5 rounded-xl border border-zinc-800/80 bg-black/50 p-4"
                  >
                    <div className="flex flex-wrap items-center justify-between gap-2 border-b border-zinc-800/70 pb-2.5">
                      <div>
                        <p className="text-xs font-semibold text-white">{items[0].source}</p>
                        <p className="font-mono text-[11px] text-zinc-500">{filePath}</p>
                      </div>
                      <div className="flex items-center gap-2">
                        <button
                          type="button"
                          disabled={busyId !== null}
                          onClick={() =>
                            handleAction(
                              filePath,
                              items.map((i) => i.lineNumber),
                              "redact",
                              `all-redact:${filePath}`
                            )
                          }
                          className="inline-flex items-center gap-1.5 rounded-lg border border-amber-500/30 bg-amber-500/10 px-2.5 py-1.5 text-[11px] font-medium text-amber-300 hover:bg-amber-500/20 disabled:opacity-40"
                        >
                          <Eraser className="h-3.5 w-3.5" />
                          Redact All ({items.length})
                        </button>
                        <button
                          type="button"
                          disabled={busyId !== null}
                          onClick={() =>
                            handleAction(
                              filePath,
                              items.map((i) => i.lineNumber),
                              "remove",
                              `all-remove:${filePath}`
                            )
                          }
                          className="inline-flex items-center gap-1.5 rounded-lg border border-rose-500/30 bg-rose-500/10 px-2.5 py-1.5 text-[11px] font-medium text-rose-300 hover:bg-rose-500/20 disabled:opacity-40"
                        >
                          <Trash2 className="h-3.5 w-3.5" />
                          Remove All
                        </button>
                      </div>
                    </div>

                    <div className="space-y-2">
                      {items.map((item) => (
                        <div
                          key={item.id}
                          className="flex flex-wrap items-center justify-between gap-3 rounded-lg border border-zinc-800/60 bg-[#09090d] px-3 py-2"
                        >
                          <div className="min-w-0 flex-1 space-y-1">
                            <div className="flex flex-wrap items-center gap-2 text-[11px]">
                              <span
                                className={`inline-flex items-center gap-1 rounded-full border px-2 py-0.5 font-semibold uppercase ${badgeClass(
                                  item.severity
                                )}`}
                              >
                                <AlertTriangle className="h-3 w-3" />
                                {item.severity}
                              </span>
                              <span className="font-medium text-zinc-200">
                                {item.matchedPattern}
                              </span>
                              <span className="font-mono text-zinc-500">
                                Line {item.lineNumber}
                              </span>
                            </div>
                            <p className="truncate font-mono text-xs text-zinc-400">
                              {item.preview}
                            </p>
                          </div>

                          <div className="flex shrink-0 items-center gap-1.5">
                            <button
                              type="button"
                              disabled={busyId !== null}
                              onClick={() =>
                                handleAction(
                                  item.filePath,
                                  [item.lineNumber],
                                  "redact",
                                  `r:${item.id}`
                                )
                              }
                              className="rounded-lg border border-zinc-800 bg-zinc-900 px-2.5 py-1 text-[11px] text-zinc-300 hover:border-amber-500/40 hover:text-amber-300"
                            >
                              Redact
                            </button>
                            <button
                              type="button"
                              disabled={busyId !== null}
                              onClick={() =>
                                handleAction(
                                  item.filePath,
                                  [item.lineNumber],
                                  "remove",
                                  `d:${item.id}`
                                )
                              }
                              className="rounded-lg border border-zinc-800 bg-zinc-900 px-2.5 py-1 text-[11px] text-zinc-300 hover:border-rose-500/40 hover:text-rose-300"
                            >
                              Remove
                            </button>
                          </div>
                        </div>
                      ))}
                    </div>
                  </div>
                ))}
              </div>
            )}
          </section>
        </>
      )}
    </div>
  );
}
