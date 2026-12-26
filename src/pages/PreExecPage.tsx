import { useEffect, useMemo, useState } from "react";
import { open } from "@tauri-apps/plugin-dialog";
import {
  AlertTriangle,
  CheckCircle2,
  Copy,
  FileSearch,
  FileWarning,
  FolderOpen,
  Globe,
  RefreshCw,
  Search,
  ShieldAlert,
  ShieldBan,
  ShieldCheck,
  ShieldX,
} from "lucide-react";
import Select from "../components/Select";
import { api, formatBytes } from "../lib/tauri";

type PreExecReport = Awaited<ReturnType<typeof api.scanPreExec>>;
type RiskFilter = "All" | "Critical" | "High" | "Medium" | "Low";

const DAYS_OPTIONS = [
  { value: "1", label: "Last 24 hours" },
  { value: "7", label: "Last 7 days" },
  { value: "30", label: "Last 30 days" },
  { value: "90", label: "Last 90 days" },
];

export function PreExecPage() {
  const [defaultFolders, setDefaultFolders] = useState<string[]>([]);
  const [daysBack, setDaysBack] = useState("30");
  const [report, setReport] = useState<PreExecReport | null>(null);
  const [scanning, setScanning] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [notice, setNotice] = useState<string | null>(null);
  const [riskFilter, setRiskFilter] = useState<RiskFilter>("All");
  const [threatOnly, setThreatOnly] = useState(false);
  const [doubleExtOnly, setDoubleExtOnly] = useState(false);
  const [query, setQuery] = useState("");
  const [expandedPath, setExpandedPath] = useState<string | null>(null);
  const [copiedHash, setCopiedHash] = useState<string | null>(null);
  const [quarantiningPath, setQuarantiningPath] = useState<string | null>(null);

  useEffect(() => {
    api.getPreExecDefaultFolders().then(setDefaultFolders).catch(() => {});
  }, []);

  const runScan = async (explicitPaths?: string[]) => {
    setScanning(true);
    setError(null);
    setNotice(null);
    try {
      const res = await api.scanPreExec(explicitPaths, Number(daysBack));
      setReport(res);
    } catch (e) {
      setError(String(e));
    } finally {
      setScanning(false);
    }
  };

  const handlePickFile = async () => {
    const picked = await open({
      title: "Select binary or script to inspect before execution",
      multiple: true,
    });
    if (!picked) return;
    const arr = Array.isArray(picked) ? picked : [picked];
    if (arr.length > 0) await runScan(arr);
  };

  const handlePickFolder = async () => {
    const picked = await open({
      title: "Select folder to inspect binaries & scripts",
      directory: true,
      multiple: false,
    });
    if (picked && !Array.isArray(picked)) {
      await runScan([picked]);
    }
  };

  const handleQuarantine = async (f: PreExecReport["findings"][number]) => {
    setQuarantiningPath(f.path);
    setError(null);
    setNotice(null);
    try {
      const reason =
        f.reasons.length > 0
          ? f.reasons.join("; ")
          : `${f.signatureStatus} binary (${f.riskLevel} risk)`;
      const entry = await api.quarantineFile(f.path, "Pre-Execution Inspector", reason);
      setReport((prev) =>
        prev
          ? {
              ...prev,
              findings: prev.findings.filter((x) => x.path !== f.path),
            }
          : prev
      );
      setNotice(`Isolated '${entry.fileName}' into .yec Quarantine and shredded original.`);
    } catch (e) {
      setError(String(e));
    } finally {
      setQuarantiningPath(null);
    }
  };

  const filtered = useMemo(() => {
    const list = report?.findings ?? [];
    const q = query.trim().toLowerCase();
    return list.filter((f) => {
      if (riskFilter !== "All" && f.riskLevel !== riskFilter) return false;
      if (threatOnly && f.threatHits.length === 0) return false;
      if (doubleExtOnly && !f.doubleExtension && !f.rloSpoof) return false;
      if (q) {
        const hay = `${f.fileName} ${f.path} ${f.signer ?? ""} ${f.blake3 ?? ""} ${f.extractedUrls.join(
          " "
        )} ${f.extractedIps.join(" ")}`.toLowerCase();
        if (!hay.includes(q)) return false;
      }
      return true;
    });
  }, [report, riskFilter, threatOnly, doubleExtOnly, query]);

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
            Pre-Execution Inspector
          </h1>
          <p className="mt-1 text-sm text-zinc-400">
            Inspects downloaded binaries and scripts in{" "}
            <code className="rounded bg-zinc-900 px-1.5 py-0.5 font-mono text-xs text-zinc-300">
              Downloads
            </code>{" "}
            &amp;{" "}
            <code className="rounded bg-zinc-900 px-1.5 py-0.5 font-mono text-xs text-zinc-300">
              %TEMP%
            </code>{" "}
            before execution: Authenticode, BLAKE3, double-extension spoofing, and embedded URLs/IPs
            matched against local threat datasets.
          </p>
        </div>

        <div className="flex flex-wrap items-center gap-2">
          <div className="w-36">
            <Select value={daysBack} onChange={(e) => setDaysBack(e.target.value)}>
              {DAYS_OPTIONS.map((o) => (
                <option key={o.value} value={o.value}>
                  {o.label}
                </option>
              ))}
            </Select>
          </div>
          <button
            type="button"
            disabled={scanning}
            onClick={() => void handlePickFile()}
            className="inline-flex items-center gap-1.5 rounded-xl border border-zinc-800 bg-zinc-900 px-3 py-2 text-xs font-medium text-zinc-200 hover:bg-zinc-800 disabled:opacity-50 cursor-pointer"
          >
            <FileSearch className="h-3.5 w-3.5 text-cyan-400" />
            Inspect File…
          </button>
          <button
            type="button"
            disabled={scanning}
            onClick={() => void handlePickFolder()}
            className="inline-flex items-center gap-1.5 rounded-xl border border-zinc-800 bg-zinc-900 px-3 py-2 text-xs font-medium text-zinc-200 hover:bg-zinc-800 disabled:opacity-50 cursor-pointer"
          >
            <FolderOpen className="h-3.5 w-3.5 text-cyan-400" />
            Folder…
          </button>
          <button
            type="button"
            disabled={scanning}
            onClick={() => void runScan()}
            className="inline-flex items-center gap-2 rounded-xl bg-cyan-500 px-4 py-2 text-sm font-semibold text-zinc-950 hover:bg-cyan-400 disabled:opacity-50 cursor-pointer"
          >
            <RefreshCw className={`h-4 w-4 ${scanning ? "animate-spin" : ""}`} />
            {scanning ? "Inspecting..." : "Scan Downloads & %TEMP%"}
          </button>
        </div>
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

      {!report && !scanning && (
        <div className="rounded-2xl border border-zinc-800/80 bg-[#09090d] p-10 text-center space-y-3">
          <div className="mx-auto flex h-12 w-12 items-center justify-center rounded-2xl bg-cyan-500/10 text-cyan-400">
            <FileSearch className="h-6 w-6" />
          </div>
          <h2 className="text-base font-semibold text-zinc-200">
            Ready to inspect binaries &amp; scripts before execution
          </h2>
          <p className="mx-auto max-w-lg text-xs text-zinc-400">
            Default folders: {defaultFolders.join(" · ") || "Downloads & %TEMP%"}
          </p>
        </div>
      )}

      {report && (
        <>
          <div className="grid grid-cols-2 gap-3 sm:grid-cols-4">
            <div className="rounded-2xl border border-zinc-800/80 bg-[#09090d] p-4">
              <div className="text-xs text-zinc-400">Binaries &amp; Scripts</div>
              <div className="mt-1 text-2xl font-bold text-zinc-100">{report.totalFiles}</div>
              <div className="mt-0.5 text-[11px] text-zinc-500">
                {report.datasetEntries.toLocaleString()} threat rules loaded
              </div>
            </div>
            <div className="rounded-2xl border border-zinc-800/80 bg-[#09090d] p-4">
              <div className="text-xs text-amber-300">Critical / High Risk</div>
              <div className="mt-1 text-2xl font-bold text-amber-200">
                {report.criticalCount} / {report.highCount}
              </div>
              <div className="mt-0.5 text-[11px] text-zinc-500">Unsigned or suspicious</div>
            </div>
            <div className="rounded-2xl border border-zinc-800/80 bg-[#09090d] p-4">
              <div className="text-xs text-rose-300">Masqueraded Ext</div>
              <div className="mt-1 text-2xl font-bold text-rose-200">
                {report.doubleExtCount}
              </div>
              <div className="mt-0.5 text-[11px] text-zinc-500">e.g. .pdf.exe, .docx.ps1</div>
            </div>
            <div className="rounded-2xl border border-zinc-800/80 bg-[#09090d] p-4">
              <div className="text-xs text-rose-300">Threat Dataset Hits</div>
              <div className="mt-1 text-2xl font-bold text-rose-200">
                {report.threatHitFiles}
              </div>
              <div className="mt-0.5 text-[11px] text-zinc-500">Embedded URL/IP matches</div>
            </div>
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
                onClick={() => setDoubleExtOnly((v) => !v)}
                className={`rounded-xl border px-3 py-1.5 text-xs font-medium transition-colors cursor-pointer ${
                  doubleExtOnly
                    ? "border-amber-500/50 bg-amber-500/15 text-amber-300"
                    : "border-zinc-800 bg-zinc-900/70 text-zinc-400 hover:text-zinc-200"
                }`}
              >
                Double-extension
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
                Threat hits
              </button>
            </div>

            <div className="relative min-w-240px flex-1 max-w-md">
              <Search className="pointer-events-none absolute left-3 top-1/2 h-4 w-4 -translate-y-1/2 text-zinc-500" />
              <input
                type="text"
                value={query}
                onChange={(e) => setQuery(e.target.value)}
                placeholder="Filter file, signer, URL, IP, or BLAKE3..."
                className="w-full rounded-xl border border-zinc-800 bg-zinc-950/70 pl-9 pr-3 py-1.5 text-sm text-zinc-100 placeholder:text-zinc-600 focus:border-cyan-500/50 focus:outline-none"
              />
            </div>
          </div>

          {filtered.length === 0 ? (
            <div className="rounded-2xl border border-zinc-800/80 bg-[#09090d] p-8 text-center text-xs text-zinc-400">
              <CheckCircle2 className="mx-auto mb-2 h-6 w-6 text-emerald-400" />
              No binaries or scripts match the current filters.
            </div>
          ) : (
            <div className="space-y-2.5">
              {filtered.map((f) => {
                const expanded = expandedPath === f.path || f.threatHits.length > 0;
                const indicatorCount = f.extractedUrls.length + f.extractedIps.length;
                return (
                  <div
                    key={f.path}
                    className="rounded-2xl border border-zinc-800/80 bg-[#09090d] p-4 space-y-2.5"
                  >
                    <div className="flex flex-wrap items-start justify-between gap-3">
                      <div className="min-w-0 flex-1 space-y-1">
                        <div className="flex flex-wrap items-center gap-2">
                          <span className="text-sm font-semibold text-white">{f.fileName}</span>
                          {riskBadge(f.riskLevel)}
                          {sigBadge(f.signatureStatus)}
                          {f.doubleExtension && (
                            <span className="inline-flex items-center gap-1 rounded-md border border-rose-500/40 bg-rose-500/15 px-2 py-0.5 text-[10px] font-semibold text-rose-200">
                              <FileWarning className="h-3 w-3" /> Masqueraded ({f.doubleExtension})
                            </span>
                          )}
                          {f.rloSpoof && (
                            <span className="inline-flex items-center gap-1 rounded-md border border-rose-500/50 bg-rose-500/20 px-2 py-0.5 text-[10px] font-semibold text-rose-200">
                              RLO Spoof
                            </span>
                          )}
                          {f.threatHits.length > 0 && (
                            <span className="inline-flex items-center gap-1 rounded-md border border-rose-500/50 bg-rose-500/20 px-2 py-0.5 text-[10px] font-semibold uppercase text-rose-200">
                              <Globe className="h-3 w-3" /> {f.threatHits.length} Threat Hit(s)
                            </span>
                          )}
                        </div>

                        <div className="truncate font-mono text-[11px] text-zinc-400">
                          {f.path} · {formatBytes(f.sizeBytes)} · {f.modifiedAt}
                        </div>

                        <div className="flex flex-wrap items-center gap-x-4 gap-y-1 text-[11px] text-zinc-500">
                          {f.signer && (
                            <span className="truncate max-w-md text-zinc-400">
                              Signer: {f.signer}
                            </span>
                          )}
                          {f.blake3 && (
                            <button
                              type="button"
                              onClick={async () => {
                                await navigator.clipboard.writeText(f.blake3!);
                                setCopiedHash(f.blake3!);
                                setTimeout(() => setCopiedHash(null), 1500);
                              }}
                              className="inline-flex items-center gap-1 font-mono hover:text-zinc-200 cursor-pointer"
                            >
                              BLAKE3: {f.blake3.slice(0, 16)}…
                              {copiedHash === f.blake3 ? (
                                <CheckCircle2 className="h-3 w-3 text-emerald-400" />
                              ) : (
                                <Copy className="h-3 w-3" />
                              )}
                            </button>
                          )}
                        </div>
                      </div>

                      <div className="flex flex-wrap items-center gap-2">
                        <button
                          type="button"
                          disabled={quarantiningPath === f.path}
                          onClick={() => void handleQuarantine(f)}
                          className="inline-flex items-center gap-1.5 rounded-xl border border-rose-500/30 bg-rose-500/10 px-3 py-1.5 text-xs font-medium text-rose-300 hover:bg-rose-500/20 disabled:opacity-40 cursor-pointer"
                        >
                          <ShieldBan className="h-3.5 w-3.5" />
                          {quarantiningPath === f.path ? "Isolating..." : "Quarantine"}
                        </button>
                        {indicatorCount > 0 && (
                          <button
                            type="button"
                            onClick={() => setExpandedPath(expanded ? null : f.path)}
                            className="rounded-xl border border-zinc-800 bg-zinc-950/70 px-3 py-1.5 text-xs font-medium text-zinc-300 hover:bg-zinc-800 cursor-pointer"
                          >
                            {expanded ? "Hide" : "Show"} {indicatorCount} indicator(s)
                          </button>
                        )}
                      </div>
                    </div>

                    {expanded && indicatorCount > 0 && (
                      <div className="rounded-xl border border-zinc-800/80 bg-zinc-950/70 p-3 space-y-2 text-xs">
                        {f.threatHits.length > 0 && (
                          <div className="space-y-1">
                            <div className="text-[11px] font-semibold uppercase text-rose-300">
                              Dataset Matches
                            </div>
                            {f.threatHits.map((hit, i) => (
                              <div
                                key={`${hit.indicator}-${i}`}
                                className="flex flex-wrap items-center justify-between gap-2 rounded-lg border border-rose-500/30 bg-rose-500/10 px-2.5 py-1.5 font-mono text-[11px]"
                              >
                                <span className="truncate text-rose-200">{hit.indicator}</span>
                                <span className="text-rose-300">
                                  {hit.feedName} ({hit.threatType})
                                </span>
                              </div>
                            ))}
                          </div>
                        )}
                        {f.extractedUrls.length > 0 && (
                          <div>
                            <div className="text-[11px] font-medium text-zinc-400">
                              Embedded URLs ({f.extractedUrls.length})
                            </div>
                            <div className="mt-1 flex flex-wrap gap-1.5">
                              {f.extractedUrls.slice(0, 15).map((u) => (
                                <span
                                  key={u}
                                  className="max-w-md truncate rounded bg-zinc-900 px-2 py-0.5 font-mono text-[10px] text-zinc-300"
                                >
                                  {u}
                                </span>
                              ))}
                            </div>
                          </div>
                        )}
                        {f.extractedIps.length > 0 && (
                          <div>
                            <div className="text-[11px] font-medium text-zinc-400">
                              Embedded Public IPs ({f.extractedIps.length})
                            </div>
                            <div className="mt-1 flex flex-wrap gap-1.5">
                              {f.extractedIps.map((ip) => (
                                <span
                                  key={ip}
                                  className="rounded bg-zinc-900 px-2 py-0.5 font-mono text-[10px] text-amber-300"
                                >
                                  {ip}
                                </span>
                              ))}
                            </div>
                          </div>
                        )}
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
