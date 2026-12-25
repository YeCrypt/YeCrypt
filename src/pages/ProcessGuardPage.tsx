import { useEffect, useMemo, useState } from "react";
import {
  AlertTriangle,
  CheckCircle2,
  Copy,
  FileWarning,
  Globe,
  RefreshCw,
  Search,
  ShieldAlert,
  ShieldBan,
  ShieldCheck,
  ShieldX,
} from "lucide-react";
import Select from "../components/Select";
import { api } from "../lib/tauri";

type ProcessGuardReport = Awaited<ReturnType<typeof api.scanProcessGuard>>;
type ProcessGuardStatus = Awaited<ReturnType<typeof api.getProcessGuardStatus>>;
type RiskFilter = "All" | "Critical" | "High" | "Medium" | "Low";

const INTERVAL_OPTIONS = [
  { value: "30", label: "Every 30 seconds" },
  { value: "60", label: "Every 1 minute" },
  { value: "120", label: "Every 2 minutes" },
  { value: "300", label: "Every 5 minutes" },
  { value: "900", label: "Every 15 minutes" },
];

export function ProcessGuardPage() {
  const [report, setReport] = useState<ProcessGuardReport | null>(null);
  const [status, setStatus] = useState<ProcessGuardStatus | null>(null);
  const [scanning, setScanning] = useState(false);
  const [resolveDns, setResolveDns] = useState(false);
  const [savingCfg, setSavingCfg] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [riskFilter, setRiskFilter] = useState<RiskFilter>("All");
  const [unsignedOnly, setUnsignedOnly] = useState(false);
  const [unusualOnly, setUnusualOnly] = useState(false);
  const [threatOnly, setThreatOnly] = useState(false);
  const [query, setQuery] = useState("");
  const [expandedPid, setExpandedPid] = useState<number | null>(null);
  const [copiedHash, setCopiedHash] = useState<string | null>(null);
  const [quarantiningPid, setQuarantiningPid] = useState<number | null>(null);
  const [quarantinedNote, setQuarantinedNote] = useState<string | null>(null);

  useEffect(() => {
    api.getProcessGuardStatus().then(setStatus).catch(() => {});
  }, []);

  const runScan = async () => {
    setScanning(true);
    setError(null);
    try {
      const res = await api.scanProcessGuard(resolveDns);
      setReport(res);
      setStatus(res.status);
    } catch (e) {
      setError(String(e));
    } finally {
      setScanning(false);
    }
  };

  const updateConfig = async (enabled: boolean, intervalSeconds: number) => {
    setSavingCfg(true);
    setError(null);
    try {
      const next = await api.setProcessGuardConfig(enabled, intervalSeconds);
      setStatus(next);
    } catch (e) {
      setError(String(e));
    } finally {
      setSavingCfg(false);
    }
  };

  const clearAlerts = async () => {
    setError(null);
    try {
      const next = await api.clearProcessGuardAlerts();
      setStatus(next);
    } catch (e) {
      setError(String(e));
    }
  };

  const filtered = useMemo(() => {
    const entries = report?.entries ?? [];
    const q = query.trim().toLowerCase();
    return entries.filter((e) => {
      if (riskFilter !== "All" && e.riskLevel !== riskFilter) return false;
      if (unsignedOnly && e.signatureStatus === "Valid") return false;
      if (unusualOnly && !e.unusualPath) return false;
      if (threatOnly && e.threatMatchCount === 0) return false;
      if (q) {
        const hay = `${e.processName} ${e.executablePath ?? ""} ${e.signer ?? ""} ${
          e.blake3 ?? ""
        } ${e.connections
          .map((c) => `${c.remoteAddress}:${c.remotePort} ${c.remoteHost ?? ""}`)
          .join(" ")}`.toLowerCase();
        if (!hay.includes(q)) return false;
      }
      return true;
    });
  }, [report, riskFilter, unsignedOnly, unusualOnly, threatOnly, query]);

  const riskBadge = (risk: string) => {
    if (risk === "Critical") {
      return (
        <span className="inline-flex items-center gap-1 rounded-md border border-rose-500/40 bg-rose-500/15 px-2 py-0.5 text-[10px] font-semibold uppercase text-rose-300">
          <ShieldX className="h-3 w-3" /> Critical
        </span>
      );
    }
    if (risk === "High") {
      return (
        <span className="inline-flex items-center gap-1 rounded-md border border-amber-500/40 bg-amber-500/15 px-2 py-0.5 text-[10px] font-semibold uppercase text-amber-300">
          <AlertTriangle className="h-3 w-3" /> High
        </span>
      );
    }
    if (risk === "Medium") {
      return (
        <span className="inline-flex items-center gap-1 rounded-md border border-yellow-500/30 bg-yellow-500/10 px-2 py-0.5 text-[10px] font-semibold uppercase text-yellow-200">
          Medium
        </span>
      );
    }
    return (
      <span className="inline-flex items-center gap-1 rounded-md border border-emerald-500/30 bg-emerald-500/10 px-2 py-0.5 text-[10px] font-semibold uppercase text-emerald-300">
        Low
      </span>
    );
  };

  const sigBadge = (sig: string) => {
    if (sig === "Valid") {
      return (
        <span className="inline-flex items-center gap-1 rounded-md border border-emerald-500/30 bg-emerald-500/10 px-2 py-0.5 text-[10px] font-semibold uppercase text-emerald-300">
          <ShieldCheck className="h-3 w-3" /> Signed
        </span>
      );
    }
    if (sig === "NotSigned" || sig === "Invalid") {
      return (
        <span className="inline-flex items-center gap-1 rounded-md border border-rose-500/30 bg-rose-500/10 px-2 py-0.5 text-[10px] font-semibold uppercase text-rose-300">
          <ShieldAlert className="h-3 w-3" /> {sig === "NotSigned" ? "Unsigned" : "Invalid Sig"}
        </span>
      );
    }
    return (
      <span className="inline-flex items-center gap-1 rounded-md border border-zinc-700 bg-zinc-800/60 px-2 py-0.5 text-[10px] font-semibold uppercase text-zinc-400">
        Unknown
      </span>
    );
  };

  return (
    <div className="space-y-6">
      <div className="flex flex-wrap items-start justify-between gap-4">
        <div>
          <h1 className="text-2xl font-bold tracking-tight text-white">
            Process &amp; Socket Guard
          </h1>
          <p className="mt-1 text-sm text-zinc-400">
            Correlates running processes with active network sockets, Authenticode signatures,
            BLAKE3 hashes, unusual execution paths, and local Threat Intelligence datasets.
          </p>
        </div>

        <div className="flex flex-wrap items-center gap-2">
          <label className="inline-flex cursor-pointer items-center gap-2 rounded-xl border border-zinc-800 bg-zinc-900 px-3.5 py-2 text-xs font-medium text-zinc-300 hover:bg-zinc-800 transition-colors">
            <input
              type="checkbox"
              checked={resolveDns}
              onChange={(e) => setResolveDns(e.target.checked)}
              className="rounded border-zinc-700 bg-zinc-900 accent-cyan-500"
            />
            Resolve remote PTR hostnames
          </label>
          <button
            type="button"
            onClick={runScan}
            disabled={scanning}
            className="inline-flex items-center gap-2 rounded-xl bg-cyan-500 px-4 py-2 text-sm font-semibold text-zinc-950 hover:bg-cyan-400 disabled:opacity-50 transition-colors cursor-pointer"
          >
            <RefreshCw className={`h-4 w-4 ${scanning ? "animate-spin" : ""}`} />
            {scanning ? "Inspecting..." : "Scan Processes & Sockets"}
          </button>
        </div>
      </div>

      {error && (
        <div className="rounded-xl border border-rose-500/40 bg-rose-500/10 p-3 text-sm text-rose-300">
          {error}
        </div>
      )}

      {quarantinedNote && (
        <div className="flex items-center gap-2 rounded-xl border border-emerald-500/40 bg-emerald-500/10 p-3 text-sm text-emerald-200">
          <CheckCircle2 className="h-4 w-4 shrink-0 text-emerald-400" />
          <span>{quarantinedNote}</span>
        </div>
      )}

      {status && (
        <div className="rounded-2xl border border-zinc-800/80 bg-[#09090d] p-4 flex flex-wrap items-center justify-between gap-3">
          <label className="inline-flex items-center gap-2 text-xs font-medium text-zinc-200 cursor-pointer">
            <input
              type="checkbox"
              checked={status.enabled}
              disabled={savingCfg}
              onChange={(e) => void updateConfig(e.target.checked, status.intervalSeconds)}
              className="rounded border-zinc-700 bg-zinc-900 accent-cyan-500"
            />
            Monitor unsigned public connections &amp; threat dataset hits in background
          </label>
          <div className="flex flex-wrap items-center gap-3">
            <span className="text-[11px] text-zinc-500">
              Threat entries:{" "}
              <strong className="text-zinc-300">
                {status.datasetEntries.toLocaleString()}
              </strong>{" "}
              · Last scan:{" "}
              <span className="font-mono text-zinc-300">{status.lastScanAt ?? "Never"}</span>
            </span>
            <div className="min-w-165px">
              <Select
                value={String(status.intervalSeconds)}
                disabled={savingCfg}
                onChange={(e) => void updateConfig(status.enabled, Number(e.target.value))}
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
              Suspicious Process Network Alerts ({status.alerts.length})
            </div>
            <button
              type="button"
              onClick={() => void clearAlerts()}
              className="rounded-lg border border-rose-500/30 bg-zinc-950/70 px-2.5 py-1 text-xs text-rose-200 hover:bg-zinc-900 cursor-pointer"
            >
              Clear Alerts
            </button>
          </div>
          <div className="space-y-2 max-h-52 overflow-y-auto pr-1">
            {status.alerts.slice(0, 10).map((a) => (
              <div
                key={a.id}
                className="rounded-xl border border-rose-500/30 bg-zinc-950/70 px-3 py-2 text-xs space-y-1"
              >
                <div className="flex flex-wrap items-center justify-between gap-2">
                  <span className="font-semibold text-rose-200">
                    {a.processName}{" "}
                    <span className="font-mono text-[11px] text-zinc-400">(PID {a.pid})</span>{" "}
                    <span className="text-rose-300">
                      → {a.remoteAddress}:{a.remotePort}
                    </span>
                    <span className="ml-1.5 rounded bg-rose-500/20 px-1.5 py-0.5 text-[10px] uppercase">
                      {a.signatureStatus}
                    </span>
                  </span>
                  <span className="font-mono text-[11px] text-rose-400">{a.detectedAt}</span>
                </div>
                <div className="text-[11px] text-zinc-400">{a.reason}</div>
              </div>
            ))}
          </div>
        </div>
      )}

      {!report && !scanning && (
        <div className="rounded-2xl border border-zinc-800/80 bg-[#09090d] p-10 text-center space-y-3">
          <div className="mx-auto flex h-12 w-12 items-center justify-center rounded-2xl bg-cyan-500/10 text-cyan-400">
            <ShieldAlert className="h-6 w-6" />
          </div>
          <h2 className="text-base font-semibold text-zinc-200">
            Ready to inspect running processes &amp; active sockets
          </h2>
          <p className="mx-auto max-w-lg text-xs text-zinc-400">
            Verifies Authenticode signatures, computes BLAKE3 hashes, flags processes running from
            %TEMP% / %APPDATA% / Downloads, and matches remote IPs against local threat datasets.
          </p>
        </div>
      )}

      {report && (
        <>
          <div className="grid grid-cols-2 gap-3 sm:grid-cols-4">
            <div className="rounded-2xl border border-zinc-800/80 bg-[#09090d] p-4">
              <div className="text-xs text-zinc-400">Active Processes</div>
              <div className="mt-1 text-2xl font-bold text-zinc-100">
                {report.totalProcesses}
              </div>
            </div>
            <div className="rounded-2xl border border-zinc-800/80 bg-[#09090d] p-4">
              <div className="text-xs text-zinc-400">Open Connections</div>
              <div className="mt-1 text-2xl font-bold text-zinc-100">
                {report.totalConnections}
              </div>
            </div>
            <button
              type="button"
              onClick={() => setUnsignedOnly((v) => !v)}
              className={`rounded-2xl border p-4 text-left transition-colors cursor-pointer ${
                unsignedOnly
                  ? "border-amber-500/60 bg-amber-500/10"
                  : "border-zinc-800/80 bg-[#09090d] hover:border-amber-500/30"
              }`}
            >
              <div className="flex items-center justify-between text-xs text-amber-300">
                <span>Unsigned w/ Network</span>
                <AlertTriangle className="h-4 w-4" />
              </div>
              <div className="mt-1 text-2xl font-bold text-amber-200">
                {report.unsignedWithNetwork}
              </div>
            </button>
            <button
              type="button"
              onClick={() => setThreatOnly((v) => !v)}
              className={`rounded-2xl border p-4 text-left transition-colors cursor-pointer ${
                threatOnly
                  ? "border-rose-500/60 bg-rose-500/10"
                  : "border-zinc-800/80 bg-[#09090d] hover:border-rose-500/30"
              }`}
            >
              <div className="flex items-center justify-between text-xs text-rose-300">
                <span>Unusual Path / Threat</span>
                <ShieldX className="h-4 w-4" />
              </div>
              <div className="mt-1 text-2xl font-bold text-rose-200">
                {report.unusualPathCount} / {report.threatMatches}
              </div>
            </button>
          </div>

          <div className="flex flex-wrap items-center justify-between gap-3">
            <div className="flex flex-wrap items-center gap-2">
              <div className="flex items-center gap-1 rounded-xl border border-zinc-800 bg-zinc-900/70 p-1">
                {(["All", "Critical", "High", "Medium", "Low"] as RiskFilter[]).map((rf) => (
                  <button
                    key={rf}
                    type="button"
                    onClick={() => setRiskFilter(rf)}
                    className={`rounded-lg px-3 py-1 text-xs font-medium transition-colors cursor-pointer ${
                      riskFilter === rf
                        ? "bg-cyan-500/20 text-cyan-300"
                        : "text-zinc-400 hover:text-zinc-200"
                    }`}
                  >
                    {rf}
                  </button>
                ))}
              </div>
              <button
                type="button"
                onClick={() => setUnsignedOnly((v) => !v)}
                className={`rounded-xl border px-3 py-1.5 text-xs font-medium transition-colors cursor-pointer ${
                  unsignedOnly
                    ? "border-amber-500/50 bg-amber-500/15 text-amber-300"
                    : "border-zinc-800 bg-zinc-900/70 text-zinc-400 hover:text-zinc-200"
                }`}
              >
                Unsigned only
              </button>
              <button
                type="button"
                onClick={() => setUnusualOnly((v) => !v)}
                className={`rounded-xl border px-3 py-1.5 text-xs font-medium transition-colors cursor-pointer ${
                  unusualOnly
                    ? "border-rose-500/50 bg-rose-500/15 text-rose-300"
                    : "border-zinc-800 bg-zinc-900/70 text-zinc-400 hover:text-zinc-200"
                }`}
              >
                Unusual path
              </button>
              <button
                type="button"
                onClick={() => setThreatOnly((v) => !v)}
                className={`rounded-xl border px-3 py-1.5 text-xs font-medium transition-colors cursor-pointer ${
                  threatOnly
                    ? "border-rose-500/50 bg-rose-500/15 text-rose-300"
                    : "border-zinc-800 bg-zinc-900/70 text-zinc-400 hover:text-zinc-200"
                }`}
              >
                Threat matches
              </button>
            </div>

            <div className="relative min-w-240px flex-1 max-w-md">
              <Search className="pointer-events-none absolute left-3 top-1/2 h-4 w-4 -translate-y-1/2 text-zinc-500" />
              <input
                type="text"
                value={query}
                onChange={(e) => setQuery(e.target.value)}
                placeholder="Filter process, IP, path, or BLAKE3..."
                className="w-full rounded-xl border border-zinc-800 bg-zinc-950/70 pl-9 pr-3 py-1.5 text-sm text-zinc-100 placeholder:text-zinc-600 focus:border-cyan-500/50 focus:outline-none"
              />
            </div>
          </div>

          {filtered.length === 0 ? (
            <div className="rounded-2xl border border-zinc-800/80 bg-[#09090d] p-8 text-center text-xs text-zinc-400">
              <CheckCircle2 className="mx-auto mb-2 h-6 w-6 text-emerald-400" />
              No processes match the current filters.
            </div>
          ) : (
            <div className="space-y-2.5">
              {filtered.map((entry) => {
                const expanded = expandedPid === entry.pid || entry.threatMatchCount > 0;
                return (
                  <div
                    key={entry.pid}
                    className="rounded-2xl border border-zinc-800/80 bg-[#09090d] p-4 space-y-2.5"
                  >
                    <div className="flex flex-wrap items-start justify-between gap-3">
                      <div className="min-w-0 flex-1 space-y-1">
                        <div className="flex flex-wrap items-center gap-2">
                          <span className="text-sm font-semibold text-zinc-100">
                            {entry.processName}
                          </span>
                          <span className="rounded bg-zinc-950/80 px-1.5 py-0.5 font-mono text-[11px] text-zinc-400">
                            PID {entry.pid}
                          </span>
                          {riskBadge(entry.riskLevel)}
                          {sigBadge(entry.signatureStatus)}
                          {entry.unusualPath && (
                            <span
                              title={entry.unusualPathReason ?? "Unusual path"}
                              className="inline-flex items-center gap-1 rounded-md border border-amber-500/40 bg-amber-500/15 px-2 py-0.5 text-[10px] font-medium text-amber-300"
                            >
                              <FileWarning className="h-3 w-3" />
                              {entry.unusualPathReason ?? "Unusual path"}
                            </span>
                          )}
                          {entry.threatMatchCount > 0 && (
                            <span className="inline-flex items-center gap-1 rounded-md border border-rose-500/50 bg-rose-500/20 px-2 py-0.5 text-[10px] font-semibold uppercase text-rose-200">
                              <Globe className="h-3 w-3" /> {entry.threatMatchCount} Threat Match
                            </span>
                          )}
                        </div>

                        {entry.executablePath && (
                          <div className="truncate font-mono text-[11px] text-zinc-400">
                            {entry.executablePath}
                          </div>
                        )}
                        <div className="flex flex-wrap items-center gap-x-4 gap-y-1 text-[11px] text-zinc-500">
                          {entry.signer && (
                            <span className="truncate max-w-md text-zinc-400">
                              Signer: {entry.signer}
                            </span>
                          )}
                          {entry.blake3 && (
                            <button
                              type="button"
                              onClick={() => {
                                navigator.clipboard.writeText(entry.blake3!);
                                setCopiedHash(entry.blake3!);
                                setTimeout(() => setCopiedHash(null), 1500);
                              }}
                              className="inline-flex items-center gap-1 font-mono hover:text-zinc-200 cursor-pointer"
                              title="Copy BLAKE3 hash"
                            >
                              BLAKE3: {entry.blake3.slice(0, 16)}…
                              {copiedHash === entry.blake3 ? (
                                <CheckCircle2 className="h-3 w-3 text-emerald-400" />
                              ) : (
                                <Copy className="h-3 w-3" />
                              )}
                            </button>
                          )}
                        </div>
                      </div>

                      <div className="flex flex-wrap items-center gap-2">
                        {entry.executablePath && !entry.isYecrypt && (
                          <button
                            type="button"
                            disabled={quarantiningPid === entry.pid}
                            onClick={async () => {
                              setQuarantiningPid(entry.pid);
                              setError(null);
                              setQuarantinedNote(null);
                              try {
                                const q = await api.quarantineFile(
                                  entry.executablePath!,
                                  "Process & Socket Guard",
                                  entry.unusualPathReason ??
                                    `${entry.signatureStatus} binary (${entry.riskLevel} risk)`,
                                  entry.pid
                                );
                                setQuarantinedNote(
                                  `Isolated '${q.fileName}' into .yec Quarantine and shredded original.`
                                );
                              } catch (err) {
                                setError(String(err));
                              } finally {
                                setQuarantiningPid(null);
                              }
                            }}
                            className="inline-flex items-center gap-1.5 rounded-xl border border-rose-500/30 bg-rose-500/10 px-3 py-1.5 text-xs font-medium text-rose-300 hover:bg-rose-500/20 disabled:opacity-40 cursor-pointer"
                            title="Terminate process, encrypt binary to .yec Quarantine, and shred original"
                          >
                            <ShieldBan className="h-3.5 w-3.5" />
                            {quarantiningPid === entry.pid ? "Isolating..." : "Quarantine"}
                          </button>
                        )}
                        <button
                          type="button"
                          onClick={() => setExpandedPid(expanded ? null : entry.pid)}
                          className="rounded-xl border border-zinc-800 bg-zinc-950/70 px-3 py-1.5 text-xs font-medium text-zinc-300 hover:bg-zinc-800 transition-colors cursor-pointer"
                        >
                          {expanded ? "Hide" : "Show"} {entry.connectionCount} socket(s) (
                          {entry.publicConnectionCount} public)
                        </button>
                      </div>
                    </div>

                    {expanded && (
                      <div className="overflow-x-auto rounded-xl border border-zinc-800/80 bg-zinc-950/70">
                        <table className="w-full text-left text-xs">
                          <thead>
                            <tr className="border-b border-zinc-800/80 text-[11px] text-zinc-500">
                              <th className="px-3 py-2 font-medium">Local</th>
                              <th className="px-3 py-2 font-medium">Remote</th>
                              <th className="px-3 py-2 font-medium">PTR Host</th>
                              <th className="px-3 py-2 font-medium">Scope</th>
                              <th className="px-3 py-2 font-medium">State</th>
                              <th className="px-3 py-2 font-medium">Threat Dataset</th>
                            </tr>
                          </thead>
                          <tbody className="divide-y divide-zinc-800/60">
                            {entry.connections.map((c, idx) => (
                              <tr
                                key={`${c.localPort}-${c.remoteAddress}-${c.remotePort}-${idx}`}
                                className={c.threatMatch ? "bg-rose-500/10" : ""}
                              >
                                <td className="px-3 py-1.5 font-mono text-[11px] text-zinc-400">
                                  {c.localAddress}:{c.localPort}
                                </td>
                                <td className="px-3 py-1.5 font-mono text-[11px] text-zinc-200">
                                  {c.remoteAddress}:{c.remotePort}
                                </td>
                                <td className="px-3 py-1.5 font-mono text-[11px] text-zinc-400">
                                  {c.remoteHost ?? "—"}
                                </td>
                                <td className="px-3 py-1.5">
                                  <span
                                    className={`rounded px-1.5 py-0.5 text-[10px] font-medium ${
                                      c.remoteKind === "public"
                                        ? "bg-amber-500/15 text-amber-300"
                                        : "bg-zinc-800 text-zinc-400"
                                    }`}
                                  >
                                    {c.remoteKind}
                                  </span>
                                </td>
                                <td className="px-3 py-1.5 text-zinc-300">{c.state}</td>
                                <td className="px-3 py-1.5">
                                  {c.threatMatch ? (
                                    <span className="inline-flex items-center gap-1 rounded bg-rose-500/20 px-2 py-0.5 text-[10px] font-semibold text-rose-200">
                                      {c.threatMatch.feedName} ({c.threatMatch.threatType})
                                    </span>
                                  ) : (
                                    <span className="text-zinc-500">Clean</span>
                                  )}
                                </td>
                              </tr>
                            ))}
                          </tbody>
                        </table>
                      </div>
                    )}
                  </div>
                );
              })}
            </div>
          )}
        </>
      )}
    </div>
  );
}
