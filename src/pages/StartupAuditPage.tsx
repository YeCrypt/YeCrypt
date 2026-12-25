import { useEffect, useMemo, useState } from "react";
import {
  AlertTriangle,
  CheckCircle2,
  Copy,
  FileCheck2,
  MonitorCheck,
  RefreshCw,
  Search,
  ShieldAlert,
  ShieldBan,
  ShieldCheck,
} from "lucide-react";
import Select from "../components/Select";
import { api } from "../lib/tauri";

type StartupAuditReport = Awaited<ReturnType<typeof api.scanStartupPersistence>>;
type StartupAuditStatus = Awaited<ReturnType<typeof api.getStartupAuditStatus>>;

const INTERVAL_OPTIONS = [
  { value: "60", label: "Every 1 minute" },
  { value: "300", label: "Every 5 minutes" },
  { value: "900", label: "Every 15 minutes" },
  { value: "3600", label: "Every 1 hour" },
];

export function StartupAuditPage() {
  const [report, setReport] = useState<StartupAuditReport | null>(null);
  const [status, setStatus] = useState<StartupAuditStatus | null>(null);
  const [busy, setBusy] = useState<"scan" | "baseline" | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [sourceFilter, setSourceFilter] = useState("all");
  const [sigFilter, setSigFilter] = useState<"all" | "unsigned" | "valid">("all");
  const [query, setQuery] = useState("");
  const [copiedHash, setCopiedHash] = useState<string | null>(null);

  useEffect(() => {
    api.getStartupAuditStatus().then(setStatus).catch(() => {});
  }, []);

  const runScan = async () => {
    setBusy("scan");
    setError(null);
    try {
      const res = await api.scanStartupPersistence();
      setReport(res);
      setStatus(res.status);
    } catch (e) {
      setError(String(e));
    } finally {
      setBusy(null);
    }
  };

  const rebuildBaseline = async () => {
    setBusy("baseline");
    setError(null);
    try {
      const res = await api.rebuildStartupBaseline();
      setReport(res);
      setStatus(res.status);
    } catch (e) {
      setError(String(e));
    } finally {
      setBusy(null);
    }
  };

  const saveConfig = async (enabled: boolean, intervalSeconds: number) => {
    try {
      const next = await api.setStartupAuditConfig(enabled, intervalSeconds);
      setStatus(next);
    } catch (e) {
      setError(String(e));
    }
  };

  const filteredEntries = useMemo(() => {
    if (!report) return [];
    const q = query.trim().toLowerCase();
    return report.entries.filter((e) => {
      if (sourceFilter !== "all" && e.source !== sourceFilter) return false;
      if (sigFilter === "valid" && e.signatureStatus !== "Valid") return false;
      if (sigFilter === "unsigned" && e.signatureStatus === "Valid") return false;
      if (!q) return true;
      return (
        e.name.toLowerCase().includes(q) ||
        e.command.toLowerCase().includes(q) ||
        e.location.toLowerCase().includes(q) ||
        (e.signer && e.signer.toLowerCase().includes(q)) ||
        (e.blake3 && e.blake3.toLowerCase().includes(q))
      );
    });
  }, [report, sourceFilter, sigFilter, query]);

  const sigBadge = (s: StartupAuditReport["entries"][number]["signatureStatus"]) => {
    if (s === "Valid") return "border-emerald-500/40 bg-emerald-500/15 text-emerald-300";
    if (s === "NotSigned" || s === "Invalid")
      return "border-rose-500/40 bg-rose-500/15 text-rose-300";
    return "border-amber-500/40 bg-amber-500/15 text-amber-300";
  };

  return (
    <div className="space-y-6">
      <div className="flex flex-wrap items-start justify-between gap-4">
        <div>
          <h1 className="text-2xl font-bold tracking-tight text-white">
            Startup &amp; Persistence Audit
          </h1>
          <p className="mt-1 text-sm text-zinc-400">
            Inspects Windows Registry Run keys, Startup folders, and Scheduled Tasks for Authenticode signatures and BLAKE3 hashes, alerting if new unsigned persistence items appear.
          </p>
        </div>

        <div className="flex flex-wrap items-center gap-2">
          <button
            type="button"
            disabled={busy !== null}
            onClick={rebuildBaseline}
            className="inline-flex items-center gap-1.5 rounded-xl border border-zinc-800 bg-zinc-900 px-3.5 py-2 text-xs font-medium text-zinc-300 hover:bg-zinc-800 disabled:opacity-50 transition-colors cursor-pointer"
          >
            <FileCheck2 className="h-4 w-4 text-cyan-400" />
            {busy === "baseline" ? "Baselining..." : "Rebuild Baseline"}
          </button>
          <button
            type="button"
            disabled={busy !== null}
            onClick={runScan}
            className="inline-flex items-center gap-2 rounded-xl bg-cyan-500 px-4 py-2 text-sm font-semibold text-zinc-950 hover:bg-cyan-400 disabled:opacity-50 transition-colors cursor-pointer"
          >
            <RefreshCw className={`h-4 w-4 ${busy === "scan" ? "animate-spin" : ""}`} />
            {busy === "scan" ? "Scanning..." : "Scan Startup Items"}
          </button>
        </div>
      </div>

      {error && (
        <div className="rounded-xl border border-rose-500/40 bg-rose-500/10 p-3 text-sm text-rose-300">
          {error}
        </div>
      )}

      {status && (
        <div className="rounded-2xl border border-zinc-800/80 bg-[#09090d] p-4 flex flex-wrap items-center justify-between gap-3">
          <label className="inline-flex items-center gap-2 text-xs font-medium text-zinc-200 cursor-pointer">
            <input
              type="checkbox"
              checked={status.enabled}
              onChange={(e) => void saveConfig(e.target.checked, status.intervalSeconds)}
              className="rounded border-zinc-700 bg-zinc-900 accent-cyan-500"
            />
            Monitor for new unsigned persistence items in background
          </label>
          <div className="flex flex-wrap items-center gap-3">
            <span className="text-[11px] text-zinc-500">
              Baseline: <strong className="text-zinc-300">{status.baselineCount}</strong> · Last scan:{" "}
              <span className="font-mono text-zinc-300">{status.lastScanAt ?? "Never"}</span>
            </span>
            <div className="min-w-165px">
              <Select
                value={String(status.intervalSeconds)}
                onChange={(e) => void saveConfig(status.enabled, Number(e.target.value))}
              >
                {INTERVAL_OPTIONS.map((o) => (
                  <option key={o.value} value={o.value}>
                    {o.label}
                  </option>
                ))}
              </Select>
            </div>
          </div>
        </div>
      )}

      {status && status.alerts.length > 0 && (
        <div className="rounded-2xl border border-rose-500/40 bg-rose-500/10 p-4 space-y-2.5">
          <div className="flex items-center justify-between gap-2">
            <div className="flex items-center gap-2 text-sm font-semibold text-rose-200">
              <ShieldAlert className="h-4 w-4 text-rose-400" />
              New Unsigned Persistence Alerts ({status.alerts.length})
            </div>
            <button
              type="button"
              onClick={() => void api.clearStartupAlerts().then(setStatus)}
              className="rounded-lg border border-rose-500/30 bg-zinc-950/70 px-2.5 py-1 text-xs text-rose-200 hover:bg-zinc-900 cursor-pointer"
            >
              Clear Alerts
            </button>
          </div>
          <div className="space-y-2">
            {status.alerts.map((a) => (
              <div
                key={a.id}
                className="rounded-xl border border-rose-500/30 bg-zinc-950/70 px-3 py-2 text-xs space-y-1"
              >
                <div className="flex flex-wrap items-center justify-between gap-2">
                  <span className="font-semibold text-rose-200">
                    [{a.source}] {a.name}{" "}
                    <span className="ml-1 rounded bg-rose-500/20 px-1.5 py-0.5 text-[10px] uppercase">
                      {a.signatureStatus}
                    </span>
                  </span>
                  <span className="text-[11px] text-rose-400">{a.detectedAt}</span>
                </div>
                <div className="font-mono text-[11px] text-zinc-400 break-all">{a.command}</div>
              </div>
            ))}
          </div>
        </div>
      )}

      {!report && busy === null && (
        <div className="rounded-2xl border border-zinc-800/80 bg-[#09090d] p-10 text-center space-y-3">
          <div className="mx-auto flex h-12 w-12 items-center justify-center rounded-2xl bg-cyan-500/10 text-cyan-400">
            <MonitorCheck className="h-6 w-6" />
          </div>
          <h2 className="text-base font-semibold text-zinc-200">
            Ready to audit Windows persistence
          </h2>
          <p className="mx-auto max-w-lg text-xs text-zinc-400">
            Scans HKCU/HKLM Run &amp; RunOnce keys, Startup folders, and non-system Scheduled Tasks, verifying Authenticode signatures and BLAKE3 hashes.
          </p>
        </div>
      )}

      {report && (
        <>
          <div className="grid grid-cols-2 gap-3 sm:grid-cols-4">
            <div className="rounded-2xl border border-zinc-800/80 bg-[#09090d] p-4">
              <div className="text-xs text-zinc-400">Total Entries</div>
              <div className="mt-1 text-2xl font-bold text-zinc-100">{report.total}</div>
            </div>
            <button
              type="button"
              onClick={() => setSigFilter(sigFilter === "unsigned" ? "all" : "unsigned")}
              className={`rounded-2xl border p-4 text-left transition-colors cursor-pointer ${
                sigFilter === "unsigned"
                  ? "border-rose-500/60 bg-rose-500/10"
                  : "border-zinc-800/80 bg-[#09090d] hover:border-rose-500/30"
              }`}
            >
              <div className="flex items-center justify-between text-xs text-rose-300">
                <span>Unsigned / Unknown</span>
                <AlertTriangle className="h-4 w-4" />
              </div>
              <div className="mt-1 text-2xl font-bold text-rose-200">
                {report.unsignedOrInvalid}
              </div>
            </button>
            <button
              type="button"
              onClick={() => setSigFilter(sigFilter === "valid" ? "all" : "valid")}
              className={`rounded-2xl border p-4 text-left transition-colors cursor-pointer ${
                sigFilter === "valid"
                  ? "border-emerald-500/60 bg-emerald-500/10"
                  : "border-zinc-800/80 bg-[#09090d] hover:border-emerald-500/30"
              }`}
            >
              <div className="flex items-center justify-between text-xs text-emerald-300">
                <span>Valid Authenticode</span>
                <ShieldCheck className="h-4 w-4" />
              </div>
              <div className="mt-1 text-2xl font-bold text-emerald-200">{report.signedValid}</div>
            </button>
            <div className="rounded-2xl border border-zinc-800/80 bg-[#09090d] p-4">
              <div className="text-xs text-zinc-400">Scanned At</div>
              <div className="mt-1 text-xs font-mono text-zinc-200">{report.scannedAt}</div>
            </div>
          </div>

          <div className="flex flex-wrap items-center justify-between gap-3">
            <div className="flex flex-wrap items-center gap-2">
              <div className="flex items-center gap-1 rounded-xl border border-zinc-800 bg-zinc-900/70 p-1">
                {(["all", "unsigned", "valid"] as const).map((f) => (
                  <button
                    key={f}
                    type="button"
                    onClick={() => setSigFilter(f)}
                    className={`rounded-lg px-3 py-1 text-xs font-medium capitalize transition-colors cursor-pointer ${
                      sigFilter === f
                        ? "bg-cyan-500/20 text-cyan-300"
                        : "text-zinc-400 hover:text-zinc-200"
                    }`}
                  >
                    {f}
                  </button>
                ))}
              </div>
              <div className="min-w-175px">
                <Select
                  value={sourceFilter}
                  onChange={(e) => setSourceFilter(e.target.value)}
                >
                  <option value="all">All sources</option>
                  <option value="Registry Run">Registry Run</option>
                  <option value="Startup Folder">Startup Folder</option>
                  <option value="Scheduled Task">Scheduled Task</option>
                </Select>
              </div>
            </div>

            <div className="relative min-w-240px flex-1 max-w-md">
              <Search className="pointer-events-none absolute left-3 top-1/2 h-4 w-4 -translate-y-1/2 text-zinc-500" />
              <input
                type="text"
                value={query}
                onChange={(e) => setQuery(e.target.value)}
                placeholder="Filter by name, signer, command, or BLAKE3..."
                className="w-full rounded-xl border border-zinc-800 bg-zinc-950/70 pl-9 pr-3 py-1.5 text-sm text-zinc-100 placeholder:text-zinc-600 focus:border-cyan-500/50 focus:outline-none"
              />
            </div>
          </div>

          {filteredEntries.length === 0 ? (
            <div className="rounded-2xl border border-zinc-800/80 bg-[#09090d] p-8 text-center text-xs text-zinc-400">
              <CheckCircle2 className="mx-auto mb-2 h-6 w-6 text-emerald-400" />
              No startup entries match the current filter.
            </div>
          ) : (
            <div className="space-y-2.5">
              {filteredEntries.map((e) => (
                <div
                  key={e.id}
                  className="rounded-2xl border border-zinc-800/80 bg-[#09090d] p-4 space-y-2"
                >
                  <div className="flex flex-wrap items-center justify-between gap-2">
                    <div className="flex flex-wrap items-center gap-2">
                      <span
                        className={`rounded-md border px-2 py-0.5 text-[10px] font-semibold uppercase ${sigBadge(
                          e.signatureStatus
                        )}`}
                      >
                        {e.signatureStatus}
                      </span>
                      <span className="rounded bg-zinc-800 px-2 py-0.5 text-[11px] font-medium text-zinc-300">
                        {e.source}
                      </span>
                      <span className="text-sm font-semibold text-zinc-100">{e.name}</span>
                      {e.signer && (
                        <span className="text-xs text-emerald-300">· {e.signer}</span>
                      )}
                    </div>
                    <span className="font-mono text-[11px] text-zinc-500">{e.location}</span>
                  </div>

                  <div className="rounded-lg border border-zinc-800/80 bg-zinc-950/70 px-3 py-1.5 font-mono text-[11px] text-zinc-300 break-all">
                    {e.command}
                  </div>

                  <div className="flex flex-wrap items-center justify-between gap-2 text-[11px] text-zinc-500">
                    <span>
                      Binary:{" "}
                      <span className="font-mono text-zinc-400">
                        {e.executablePath ?? "Not resolved"}
                      </span>
                      {!e.exists && e.executablePath && (
                        <span className="ml-2 text-amber-400">(file missing)</span>
                      )}
                    </span>
                    <div className="flex flex-wrap items-center gap-2">
                      {e.blake3 && (
                        <button
                          type="button"
                          onClick={async () => {
                            await navigator.clipboard.writeText(e.blake3!);
                            setCopiedHash(e.id);
                            setTimeout(() => setCopiedHash(null), 1500);
                          }}
                          className="inline-flex items-center gap-1 rounded border border-zinc-800 bg-zinc-900 px-2 py-0.5 font-mono text-[10px] text-zinc-400 hover:text-zinc-200 cursor-pointer"
                        >
                          <Copy className="h-3 w-3" />
                          {copiedHash === e.id ? "Copied BLAKE3" : `BLAKE3: ${e.blake3.slice(0, 16)}…`}
                        </button>
                      )}
                      {e.executablePath && e.exists && (
                        <button
                          type="button"
                          onClick={async () => {
                            setError(null);
                            try {
                              await api.quarantineFile(
                                e.executablePath!,
                                "Startup & Persistence",
                                `${e.source}: ${e.name} (${e.signatureStatus})`
                              );
                              await runScan();
                            } catch (err) {
                              setError(String(err));
                            }
                          }}
                          className="inline-flex items-center gap-1 rounded-lg border border-rose-500/30 bg-rose-500/10 px-2 py-0.5 text-[11px] font-medium text-rose-300 hover:bg-rose-500/20 cursor-pointer"
                          title="Encrypt binary to .yec Quarantine and shred original"
                        >
                          <ShieldBan className="h-3 w-3" /> Quarantine
                        </button>
                      )}
                    </div>
                  </div>
                </div>
              ))}
            </div>
          )}
        </>
      )}
    </div>
  );
}
