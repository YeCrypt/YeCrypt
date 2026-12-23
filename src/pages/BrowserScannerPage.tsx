import { useEffect, useMemo, useState } from "react";
import { open, save } from "@tauri-apps/plugin-dialog";
import {
  AlertTriangle,
  CalendarClock,
  CheckCircle2,
  ClipboardCheck,
  Copy,
  Database,
  Download,
  ExternalLink,
  EyeOff,
  FolderOpen,
  Globe,
  Link2,
  Plus,
  Puzzle,
  RefreshCw,
  Save,
  Search,
  ShieldAlert,
  ShieldCheck,
  Trash2,
  X,
} from "lucide-react";
import Select from "../components/Select";
import { api, formatBytes } from "../lib/tauri";

type BrowserScanReport = Awaited<ReturnType<typeof api.scanBrowserHistoryThreats>>;
type BrowserExtensionsReport = Awaited<ReturnType<typeof api.scanBrowserExtensions>>;
type BrowserScanScheduleStatus = Awaited<ReturnType<typeof api.getBrowserScanSchedule>>;
type ThreatDatasetStatus = Awaited<ReturnType<typeof api.listThreatDatasets>>[number];
type SeverityFilter = "all" | "high" | "medium" | "low";
type ExtRiskFilter = "all" | "high" | "medium" | "low" | "clean";
type ThreatTypeFilter =
  | "all"
  | "phishing"
  | "malware"
  | "ransomware"
  | "spam"
  | "spyware"
  | "adware";

const THREAT_TYPE_OPTIONS: { value: Exclude<ThreatTypeFilter, "all">; label: string }[] = [
  { value: "phishing", label: "Phishing" },
  { value: "malware", label: "Malware" },
  { value: "ransomware", label: "Ransomware" },
  { value: "spam", label: "Spam" },
  { value: "spyware", label: "Spyware" },
  { value: "adware", label: "Adware" },
];

const THREAT_TYPE_STYLE: Record<string, string> = {
  phishing: "border-rose-500/30 bg-rose-500/10 text-rose-300",
  malware: "border-red-500/30 bg-red-500/10 text-red-300",
  ransomware: "border-fuchsia-500/30 bg-fuchsia-500/10 text-fuchsia-300",
  spam: "border-amber-500/30 bg-amber-500/10 text-amber-300",
  spyware: "border-purple-500/30 bg-purple-500/10 text-purple-300",
  adware: "border-yellow-500/30 bg-yellow-500/10 text-yellow-300",
};

const LIMIT_OPTIONS = [
  { value: "1000", label: "1,000 URLs / profile" },
  { value: "2500", label: "2,500 URLs / profile" },
  { value: "5000", label: "5,000 URLs / profile" },
  { value: "10000", label: "10,000 URLs / profile" },
];

function formatUnixTimestamp(unix: number | null): string {
  if (!unix || unix <= 0) return "Unknown";
  const d = new Date(unix * 1000);
  if (Number.isNaN(d.getTime())) return "Unknown";
  const pad = (n: number) => String(n).padStart(2, "0");
  return `${d.getFullYear()}-${pad(d.getMonth() + 1)}-${pad(d.getDate())} ${pad(d.getHours())}:${pad(d.getMinutes())}:${pad(d.getSeconds())}`;
}

export function BrowserScannerPage() {
  const [activeTab, setActiveTab] = useState<"history" | "extensions" | "schedule">("history");
  const [limitPerProfile, setLimitPerProfile] = useState("2500");
  const [customDomainsInput, setCustomDomainsInput] = useState("");
  const [includeHeuristics, setIncludeHeuristics] = useState(true);
  const [scanning, setScanning] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [report, setReport] = useState<BrowserScanReport | null>(null);
  const [severityFilter, setSeverityFilter] = useState<SeverityFilter>("all");
  const [threatTypeFilter, setThreatTypeFilter] = useState<ThreatTypeFilter>("all");
  const [categoryFilter, setCategoryFilter] = useState<string>("all");
  const [query, setQuery] = useState("");
  const [copied, setCopied] = useState(false);
  const [savedPath, setSavedPath] = useState<string | null>(null);

  const [datasets, setDatasets] = useState<ThreatDatasetStatus[]>([]);
  const [updatingId, setUpdatingId] = useState<string | null>(null);
  const [showDatasets, setShowDatasets] = useState(false);
  const [showAddOnline, setShowAddOnline] = useState(false);
  const [onlineUrl, setOnlineUrl] = useState("");
  const [onlineName, setOnlineName] = useState("");
  const [onlineKind, setOnlineKind] = useState<"auto" | "urls" | "domains">("auto");
  const [onlineThreatType, setOnlineThreatType] = useState<string>("auto");
  const [addingOnline, setAddingOnline] = useState(false);

  const [extReport, setExtReport] = useState<BrowserExtensionsReport | null>(null);
  const [extScanning, setExtScanning] = useState(false);
  const [checkStores, setCheckStores] = useState(false);
  const [extRiskFilter, setExtRiskFilter] = useState<ExtRiskFilter>("all");
  const [extBrowserFilter, setExtBrowserFilter] = useState("all");
  const [extQuery, setExtQuery] = useState("");
  const [updatingAll, setUpdatingAll] = useState(false);
  const [copiedUrlKey, setCopiedUrlKey] = useState<string | null>(null);
  const [expandedExtKey, setExpandedExtKey] = useState<string | null>(null);
  const [sched, setSched] = useState<BrowserScanScheduleStatus | null>(null);
  const [runningScheduled, setRunningScheduled] = useState(false);

  const [ignoredDomains, setIgnoredDomains] = useState<string[]>(() => {
    try {
      const raw = localStorage.getItem("yecrypt:bscan:ignored-domains");
      return raw ? JSON.parse(raw) : [];
    } catch {
      return [];
    }
  });

  const [trustedExtIds, setTrustedExtIds] = useState<string[]>(() => {
    try {
      const raw = localStorage.getItem("yecrypt:bscan:trusted-extensions");
      return raw ? JSON.parse(raw) : [];
    } catch {
      return [];
    }
  });

  useEffect(() => {
    try {
      localStorage.setItem("yecrypt:bscan:ignored-domains", JSON.stringify(ignoredDomains));
    } catch {
      // ignore storage errors
    }
  }, [ignoredDomains]);

  useEffect(() => {
    try {
      localStorage.setItem("yecrypt:bscan:trusted-extensions", JSON.stringify(trustedExtIds));
    } catch {
      // ignore storage errors
    }
  }, [trustedExtIds]);

  const refreshDatasets = async () => {
    try {
      const list = await api.listThreatDatasets();
      setDatasets(list);
    } catch (e) {
      setError(String(e));
    }
  };

  useEffect(() => {
    refreshDatasets();
    api
      .getBrowserScanSchedule()
      .then(setSched)
      .catch(() => {});
  }, []);

  const saveSchedule = async (next: {
    enabled: boolean;
    intervalHours: number;
    autoUpdateDatasets: boolean;
    checkExtensionsStores: boolean;
    includeHeuristics: boolean;
  }) => {
    try {
      const updated = await api.setBrowserScanSchedule(next);
      setSched(updated);
    } catch (e) {
      setError(String(e));
    }
  };

  const runScheduledNow = async () => {
    setRunningScheduled(true);
    setError(null);
    try {
      const updated = await api.runScheduledBrowserScanNow();
      setSched(updated);
      refreshDatasets();
    } catch (e) {
      setError(String(e));
    } finally {
      setRunningScheduled(false);
    }
  };

  const handleUpdateDataset = async (id: string) => {
    setUpdatingId(id);
    setError(null);
    try {
      const updated = await api.updateThreatDataset(id);
      setDatasets((prev) => prev.map((d) => (d.id === id ? updated : d)));
    } catch (e) {
      setError(String(e));
    } finally {
      setUpdatingId(null);
    }
  };

  const handleUpdateAllDatasets = async () => {
    const targets = datasets.filter((d) => d.sourceUrl);
    if (targets.length === 0) return;
    setUpdatingAll(true);
    setError(null);
    const failures: string[] = [];
    for (const ds of targets) {
      setUpdatingId(ds.id);
      try {
        const updated = await api.updateThreatDataset(ds.id);
        setDatasets((prev) => prev.map((d) => (d.id === ds.id ? updated : d)));
      } catch (e) {
        failures.push(`${ds.name}: ${String(e)}`);
      }
    }
    setUpdatingId(null);
    setUpdatingAll(false);
    if (failures.length > 0) {
      setError(failures.join(" | "));
    }
  };

  const handleToggleDataset = async (id: string, enabled: boolean) => {
    try {
      const updated = await api.toggleThreatDataset(id, enabled);
      setDatasets(updated);
    } catch (e) {
      setError(String(e));
    }
  };

  const handleDeleteDataset = async (id: string) => {
    try {
      const updated = await api.deleteThreatDataset(id);
      setDatasets(updated);
    } catch (e) {
      setError(String(e));
    }
  };

  const handleImportCustom = async () => {
    setError(null);
    try {
      const picked = await open({
        multiple: false,
        filters: [{ name: "Threat Feeds / Blocklists", extensions: ["txt", "hosts", "list", "csv"] }],
      });
      if (!picked || typeof picked !== "string") return;
      const imported = await api.importCustomThreatDataset(picked);
      setDatasets((prev) => [...prev, imported]);
    } catch (e) {
      setError(String(e));
    }
  };

  const handleAddOnlineDataset = async () => {
    const clean = onlineUrl.trim();
    if (!clean) return;
    setAddingOnline(true);
    setError(null);
    try {
      const added = await api.addCustomOnlineDataset(
        clean,
        onlineName.trim() || undefined,
        onlineKind,
        onlineThreatType
      );
      setDatasets((prev) => [...prev, added]);
      setOnlineUrl("");
      setOnlineName("");
      setOnlineKind("auto");
      setOnlineThreatType("auto");
      setShowAddOnline(false);
    } catch (e) {
      setError(String(e));
    } finally {
      setAddingOnline(false);
    }
  };

  const totalLoadedEntries = useMemo(
    () => datasets.filter((d) => d.downloaded && d.enabled).reduce((acc, d) => acc + d.entryCount, 0),
    [datasets]
  );

  const runScan = async () => {
    setScanning(true);
    setError(null);
    setCopied(false);
    setThreatTypeFilter("all");
    setCategoryFilter("all");
    try {
      const customDomains = customDomainsInput
        .split(/[,\s]+/)
        .map((s) => s.trim().toLowerCase())
        .filter((s) => s.includes("."));
      const res = await api.scanBrowserHistoryThreats(
        Number(limitPerProfile) || 2500,
        customDomains.length > 0 ? customDomains : undefined,
        includeHeuristics
      );
      setReport(res);
      api.getBrowserScanSchedule().then(setSched).catch(() => {});
    } catch (e) {
      setError(String(e));
    } finally {
      setScanning(false);
    }
  };

  const ignoredSet = useMemo(() => new Set(ignoredDomains.map((d) => d.toLowerCase())), [ignoredDomains]);

  const activeFindings = useMemo(() => {
    if (!report) return [];
    return report.findings.filter((f) => !ignoredSet.has(f.domain.toLowerCase()));
  }, [report, ignoredSet]);

  const availableCategories = useMemo(() => {
    const counts = new Map<string, number>();
    for (const f of activeFindings) {
      counts.set(f.category, (counts.get(f.category) ?? 0) + 1);
    }
    return Array.from(counts.entries()).sort((a, b) => b[1] - a[1]);
  }, [activeFindings]);

  const filteredFindings = useMemo(() => {
    const q = query.trim().toLowerCase();
    return activeFindings.filter((f) => {
      if (severityFilter !== "all" && f.severity !== severityFilter) return false;
      if (threatTypeFilter !== "all" && f.threatType !== threatTypeFilter) return false;
      if (categoryFilter !== "all" && f.category !== categoryFilter) return false;
      if (!q) return true;
      return (
        f.domain.toLowerCase().includes(q) ||
        f.url.toLowerCase().includes(q) ||
        f.title.toLowerCase().includes(q) ||
        f.threatType.toLowerCase().includes(q) ||
        f.category.toLowerCase().includes(q) ||
        f.browser.toLowerCase().includes(q) ||
        (f.targetBrand && f.targetBrand.toLowerCase().includes(q))
      );
    });
  }, [activeFindings, severityFilter, threatTypeFilter, categoryFilter, query]);

  const buildMarkdownReport = () => {
    if (!report) return "";
    const lines: string[] = [
      `# YeCrypt Browser History Threat Scan`,
      `- Scanned at: ${report.scannedAt}`,
      `- Profiles scanned: ${report.profiles.length}`,
      `- Total URLs inspected: ${report.totalUrlsScanned}`,
      `- Threat datasets active: ${report.datasetsUsed.length > 0 ? `${report.datasetsUsed.join(", ")} (${report.datasetEntriesLoaded.toLocaleString()} entries)` : "None"}`,
      `- Findings: ${report.counts.high} High, ${report.counts.medium} Medium, ${report.counts.low} Low`,
      ``,
      `## Profiles`,
      ...report.profiles.map(
        (p) => `- **${p.browser}** (${p.profile}): ${p.urlsScanned} URLs — \`${p.dbPath}\``
      ),
      ``,
      `## Findings`,
    ];
    if (filteredFindings.length === 0) {
      lines.push(`No matching threats found.`);
    } else {
      for (const f of filteredFindings) {
        lines.push(
          `### [${f.severity.toUpperCase()}] ${f.category} — \`${f.domain}\``,
          `- Browser: ${f.browser} (${f.profile}) | Visits: ${f.visitCount} | Last visit: ${formatUnixTimestamp(f.lastVisitUnix)}`,
          `- Reason: ${f.reason}`,
          f.targetBrand ? `- Source / Target: ${f.targetBrand}` : "",
          `- URL: \`${f.url}\``,
          ``
        );
      }
    }
    return lines.filter((l) => l !== "").join("\n");
  };

  const buildCsvReport = () => {
    const esc = (v: string | number | null | undefined) =>
      `"${String(v ?? "").replace(/"/g, '""')}"`;
    const header = [
      "severity",
      "category",
      "source_or_target",
      "browser",
      "profile",
      "domain",
      "url",
      "title",
      "visit_count",
      "last_visit",
      "reason",
    ].join(",");
    const rows = filteredFindings.map((f) =>
      [
        esc(f.severity),
        esc(f.category),
        esc(f.targetBrand),
        esc(f.browser),
        esc(f.profile),
        esc(f.domain),
        esc(f.url),
        esc(f.title),
        esc(f.visitCount),
        esc(formatUnixTimestamp(f.lastVisitUnix)),
        esc(f.reason),
      ].join(",")
    );
    return [header, ...rows].join("\n");
  };

  const copyMarkdownReport = async () => {
    if (!report) return;
    await navigator.clipboard.writeText(buildMarkdownReport());
    setCopied(true);
    setTimeout(() => setCopied(false), 2000);
  };

  const saveReportToFile = async () => {
    if (!report) return;
    setError(null);
    try {
      const stamp = report.scannedAt.replace(/[: ]/g, "-");
      const dest = await save({
        defaultPath: `yecrypt-browser-scan-${stamp}.md`,
        filters: [
          { name: "Markdown Report", extensions: ["md"] },
          { name: "CSV Report", extensions: ["csv"] },
          { name: "JSON Report", extensions: ["json"] },
        ],
      });
      if (!dest) return;
      const lower = dest.toLowerCase();
      let content: string;
      if (lower.endsWith(".json")) {
        content = JSON.stringify({ ...report, findings: filteredFindings }, null, 2);
      } else if (lower.endsWith(".csv")) {
        content = buildCsvReport();
      } else {
        content = buildMarkdownReport();
      }
      await api.saveBrowserScanReport(dest, content);
      setSavedPath(dest);
      setTimeout(() => setSavedPath(null), 3000);
    } catch (e) {
      setError(String(e));
    }
  };

  const runExtensionAudit = async () => {
    setExtScanning(true);
    setError(null);
    try {
      const res = await api.scanBrowserExtensions(checkStores);
      setExtReport(res);
    } catch (e) {
      setError(String(e));
    } finally {
      setExtScanning(false);
    }
  };

  const trustedSet = useMemo(() => new Set(trustedExtIds.map((id) => id.toLowerCase())), [trustedExtIds]);

  const normalizedExtensions = useMemo(() => {
    if (!extReport) return [];
    return extReport.extensions.map((e) => {
      const userTrusted = trustedSet.has(e.id.toLowerCase());
      if (!userTrusted) return { ...e, userTrusted: false };
      return {
        ...e,
        userTrusted: true,
        risk: "clean" as const,
        reasons: ["Marked as trusted by user.", ...e.reasons],
      };
    });
  }, [extReport, trustedSet]);

  const extCounts = useMemo(() => {
    const c = { total: normalizedExtensions.length, high: 0, medium: 0, low: 0, clean: 0 };
    for (const e of normalizedExtensions) {
      c[e.risk] += 1;
    }
    return c;
  }, [normalizedExtensions]);

  const extBrowsers = useMemo(() => {
    return Array.from(new Set(normalizedExtensions.map((e) => e.browser))).sort();
  }, [normalizedExtensions]);

  const filteredExtensions = useMemo(() => {
    const q = extQuery.trim().toLowerCase();
    return normalizedExtensions.filter((e) => {
      if (extRiskFilter !== "all" && e.risk !== extRiskFilter) return false;
      if (extBrowserFilter !== "all" && e.browser !== extBrowserFilter) return false;
      if (!q) return true;
      return (
        e.name.toLowerCase().includes(q) ||
        e.id.toLowerCase().includes(q) ||
        e.browser.toLowerCase().includes(q) ||
        e.flaggedPermissions.some((p) => p.toLowerCase().includes(q)) ||
        e.allPermissions.some((p) => p.toLowerCase().includes(q)) ||
        e.reasons.some((r) => r.toLowerCase().includes(q))
      );
    });
  }, [normalizedExtensions, extRiskFilter, extBrowserFilter, extQuery]);

  const buildExtMarkdownReport = () => {
    if (!extReport) return "";
    const lines: string[] = [
      `# YeCrypt Browser Extension Security Audit`,
      `- Scanned at: ${extReport.scannedAt}`,
      `- Store verification: ${extReport.checkedStores ? "Enabled" : "Offline only"}`,
      `- Total extensions: ${extCounts.total} (${extCounts.high} High, ${extCounts.medium} Medium, ${extCounts.low} Low, ${extCounts.clean} Clean)`,
      ``,
      `## Extensions`,
    ];
    for (const e of filteredExtensions) {
      lines.push(
        `### [${e.risk.toUpperCase()}] ${e.name} (v${e.version}, MV${e.manifestVersion})`,
        `- Browser: ${e.browser} (${e.profile}) | ID: \`${e.id}\` | Store: ${e.storeSource} (${e.storeStatus})`,
        e.flaggedPermissions.length > 0 ? `- Flagged permissions: ${e.flaggedPermissions.join(", ")}` : "",
        e.reasons.length > 0 ? `- Notes: ${e.reasons.join(" ")}` : "",
        ``
      );
    }
    return lines.filter((l) => l !== "").join("\n");
  };

  const buildExtCsvReport = () => {
    const esc = (v: string | number | null | undefined) =>
      `"${String(v ?? "").replace(/"/g, '""')}"`;
    const header = [
      "risk",
      "name",
      "id",
      "version",
      "manifest_version",
      "browser",
      "profile",
      "store_source",
      "store_status",
      "flagged_permissions",
      "reasons",
    ].join(",");
    const rows = filteredExtensions.map((e) =>
      [
        esc(e.risk),
        esc(e.name),
        esc(e.id),
        esc(e.version),
        esc(e.manifestVersion),
        esc(e.browser),
        esc(e.profile),
        esc(e.storeSource),
        esc(e.storeStatus),
        esc(e.flaggedPermissions.join("; ")),
        esc(e.reasons.join(" | ")),
      ].join(",")
    );
    return [header, ...rows].join("\n");
  };

  const copyExtReport = async () => {
    if (!extReport) return;
    await navigator.clipboard.writeText(buildExtMarkdownReport());
    setCopied(true);
    setTimeout(() => setCopied(false), 2000);
  };

  const saveExtReport = async () => {
    if (!extReport) return;
    setError(null);
    try {
      const stamp = extReport.scannedAt.replace(/[: ]/g, "-");
      const dest = await save({
        defaultPath: `yecrypt-extensions-audit-${stamp}.md`,
        filters: [
          { name: "Markdown Report", extensions: ["md"] },
          { name: "CSV Report", extensions: ["csv"] },
          { name: "JSON Report", extensions: ["json"] },
        ],
      });
      if (!dest) return;
      const lower = dest.toLowerCase();
      let content: string;
      if (lower.endsWith(".json")) {
        content = JSON.stringify({ ...extReport, extensions: filteredExtensions }, null, 2);
      } else if (lower.endsWith(".csv")) {
        content = buildExtCsvReport();
      } else {
        content = buildExtMarkdownReport();
      }
      await api.saveBrowserScanReport(dest, content);
      setSavedPath(dest);
      setTimeout(() => setSavedPath(null), 3000);
    } catch (e) {
      setError(String(e));
    }
  };

  const severityBadge = (sev: "high" | "medium" | "low" | "clean") => {
    if (sev === "high") return "bg-rose-500/15 text-rose-300 border-rose-500/30";
    if (sev === "medium") return "bg-amber-500/15 text-amber-300 border-amber-500/30";
    if (sev === "low") return "bg-cyan-500/15 text-cyan-300 border-cyan-500/30";
    return "bg-emerald-500/15 text-emerald-300 border-emerald-500/30";
  };

  return (
    <div className="mx-auto max-w-6xl space-y-6">
      <div className="flex flex-wrap items-start justify-between gap-4">
        <div>
          <h1 className="text-2xl font-bold tracking-tight text-zinc-100">
            Browser Threat Scanner
          </h1>
          <p className="mt-1 text-sm text-zinc-400">
            Offline inspection of Chrome, Edge, Brave, Vivaldi, Opera, and Firefox history against local phishing/malware datasets and heuristic checks.
          </p>
        </div>

        <div className="flex items-center gap-2">
          {activeTab === "history" ? (
            <>
              {report && (
                <>
                  <button
                    onClick={copyMarkdownReport}
                    className="inline-flex items-center gap-2 rounded-xl border border-zinc-800 bg-zinc-900 px-3.5 py-2 text-xs font-medium text-zinc-300 hover:bg-zinc-800 transition-colors cursor-pointer"
                  >
                    {copied ? (
                      <>
                        <ClipboardCheck className="h-4 w-4 text-emerald-400" />
                        Copied report
                      </>
                    ) : (
                      <>
                        <Copy className="h-4 w-4" />
                        Copy report
                      </>
                    )}
                  </button>
                  <button
                    onClick={saveReportToFile}
                    className="inline-flex items-center gap-2 rounded-xl border border-zinc-800 bg-zinc-900 px-3.5 py-2 text-xs font-medium text-zinc-300 hover:bg-zinc-800 transition-colors cursor-pointer"
                  >
                    <Save className="h-4 w-4 text-cyan-400" />
                    {savedPath ? "Saved!" : "Save report"}
                  </button>
                </>
              )}
              <button
                onClick={runScan}
                disabled={scanning}
                className="inline-flex items-center gap-2 rounded-xl bg-cyan-500 px-4 py-2 text-sm font-semibold text-zinc-950 hover:bg-cyan-400 disabled:opacity-50 transition-colors cursor-pointer"
              >
                <RefreshCw className={`h-4 w-4 ${scanning ? "animate-spin" : ""}`} />
                {scanning ? "Scanning browsers..." : "Scan Browser History"}
              </button>
            </>
          ) : activeTab === "extensions" ? (
            <>
              {extReport && (
                <>
                  <button
                    onClick={copyExtReport}
                    className="inline-flex items-center gap-2 rounded-xl border border-zinc-800 bg-zinc-900 px-3.5 py-2 text-xs font-medium text-zinc-300 hover:bg-zinc-800 transition-colors cursor-pointer"
                  >
                    {copied ? (
                      <>
                        <ClipboardCheck className="h-4 w-4 text-emerald-400" />
                        Copied report
                      </>
                    ) : (
                      <>
                        <Copy className="h-4 w-4" />
                        Copy report
                      </>
                    )}
                  </button>
                  <button
                    onClick={saveExtReport}
                    className="inline-flex items-center gap-2 rounded-xl border border-zinc-800 bg-zinc-900 px-3.5 py-2 text-xs font-medium text-zinc-300 hover:bg-zinc-800 transition-colors cursor-pointer"
                  >
                    <Save className="h-4 w-4 text-cyan-400" />
                    {savedPath ? "Saved!" : "Save report"}
                  </button>
                </>
              )}
              <button
                onClick={runExtensionAudit}
                disabled={extScanning}
                className="inline-flex items-center gap-2 rounded-xl bg-cyan-500 px-4 py-2 text-sm font-semibold text-zinc-950 hover:bg-cyan-400 disabled:opacity-50 transition-colors cursor-pointer"
              >
                <RefreshCw className={`h-4 w-4 ${extScanning ? "animate-spin" : ""}`} />
                {extScanning ? "Auditing extensions..." : "Audit Extensions"}
              </button>
            </>
          ) : (
            <button
              onClick={runScheduledNow}
              disabled={runningScheduled}
              className="inline-flex items-center gap-2 rounded-xl bg-cyan-500 px-4 py-2 text-sm font-semibold text-zinc-950 hover:bg-cyan-400 disabled:opacity-50 transition-colors cursor-pointer"
            >
              <RefreshCw className={`h-4 w-4 ${runningScheduled ? "animate-spin" : ""}`} />
              {runningScheduled ? "Running audit..." : "Run Scheduled Audit Now"}
            </button>
          )}
        </div>
      </div>

      {/* Mode Tabs */}
      <div className="flex flex-wrap items-center gap-2">
        <button
          onClick={() => setActiveTab("history")}
          className={`inline-flex items-center gap-2 rounded-xl border px-4 py-2 text-xs font-semibold transition cursor-pointer ${
            activeTab === "history"
              ? "border-cyan-500/50 bg-cyan-500/15 text-cyan-200"
              : "border-zinc-800/80 bg-zinc-900/50 text-zinc-400 hover:text-zinc-200"
          }`}
        >
          <Globe className="h-3.5 w-3.5" />
          History Threats
        </button>
        <button
          onClick={() => setActiveTab("extensions")}
          className={`inline-flex items-center gap-2 rounded-xl border px-4 py-2 text-xs font-semibold transition cursor-pointer ${
            activeTab === "extensions"
              ? "border-cyan-500/50 bg-cyan-500/15 text-cyan-200"
              : "border-zinc-800/80 bg-zinc-900/50 text-zinc-400 hover:text-zinc-200"
          }`}
        >
          <Puzzle className="h-3.5 w-3.5" />
          Installed Extensions
          {extReport && (
            <span className="rounded-md bg-zinc-800 px-1.5 py-0.5 text-[10px] text-zinc-300">
              {extReport.counts.total}
            </span>
          )}
        </button>
        <button
          onClick={() => setActiveTab("schedule")}
          className={`inline-flex items-center gap-2 rounded-xl border px-4 py-2 text-xs font-semibold transition cursor-pointer ${
            activeTab === "schedule"
              ? "border-cyan-500/50 bg-cyan-500/15 text-cyan-200"
              : "border-zinc-800/80 bg-zinc-900/50 text-zinc-400 hover:text-zinc-200"
          }`}
        >
          <CalendarClock className="h-3.5 w-3.5" />
          Schedule &amp; History
          {sched && sched.history.length > 0 && (
            <span className="rounded-md bg-zinc-800 px-1.5 py-0.5 text-[10px] text-zinc-300">
              {sched.history.length}
            </span>
          )}
        </button>
      </div>

      {activeTab === "history" && (
        <>

      {/* Threat Intelligence Datasets (compact summary bar) */}
      <div className="rounded-2xl border border-zinc-800/80 bg-zinc-900/50 p-4 flex flex-wrap items-center justify-between gap-3">
        <div className="flex items-center gap-2.5">
          <div className="flex h-8 w-8 items-center justify-center rounded-xl bg-cyan-500/10 text-cyan-400">
            <Database className="h-4 w-4" />
          </div>
          <div>
            <div className="text-sm font-semibold text-zinc-100">
              Threat Intelligence Datasets
            </div>
            <div className="text-[11px] text-zinc-400">
              {totalLoadedEntries > 0
                ? `${datasets.filter((d) => d.downloaded && d.enabled).length} active feed(s) · ${totalLoadedEntries.toLocaleString()} entries cached locally`
                : "Download offline feeds or import your own .txt / .csv / .hosts blocklist"}
            </div>
          </div>
        </div>

        <div className="flex flex-wrap items-center gap-2">
          <button
            onClick={handleUpdateAllDatasets}
            disabled={updatingAll || updatingId !== null}
            className="inline-flex items-center gap-1.5 rounded-xl border border-emerald-500/30 bg-emerald-500/10 px-3 py-1.5 text-xs font-medium text-emerald-300 hover:bg-emerald-500/20 disabled:opacity-50 transition-colors cursor-pointer"
          >
            <Download className={`h-3.5 w-3.5 ${updatingAll ? "animate-bounce" : ""}`} />
            {updatingAll ? "Updating all..." : "Update All"}
          </button>
          <button
            onClick={() => setShowDatasets(true)}
            className="inline-flex items-center gap-1.5 rounded-xl border border-cyan-500/40 bg-cyan-500/15 px-3.5 py-1.5 text-xs font-semibold text-cyan-200 hover:bg-cyan-500/25 transition-colors cursor-pointer"
          >
            <Database className="h-3.5 w-3.5" />
            Manage Datasets ({datasets.length})
          </button>
        </div>
      </div>

      {/* Datasets Modal */}
      {showDatasets && (
        <div
          className="fixed inset-0 z-50 flex items-center justify-center bg-black/75 p-4 backdrop-blur-sm"
          onClick={() => setShowDatasets(false)}
        >
          <div
            className="w-full max-w-4xl rounded-2xl border border-zinc-800 bg-[#0b0b10] shadow-2xl overflow-hidden flex flex-col max-h-[88vh]"
            onClick={(e) => e.stopPropagation()}
          >
            <div className="flex items-center justify-between gap-4 border-b border-zinc-800/80 px-5 py-4">
              <div className="flex items-center gap-2.5">
                <div className="flex h-8 w-8 items-center justify-center rounded-xl bg-cyan-500/10 text-cyan-400">
                  <Database className="h-4 w-4" />
                </div>
                <div>
                  <h2 className="text-base font-semibold text-zinc-100 leading-tight">
                    Threat Intelligence Datasets
                  </h2>
                  <p className="text-[11px] text-zinc-400">
                    {totalLoadedEntries > 0
                      ? `${totalLoadedEntries.toLocaleString()} active threat entries cached locally`
                      : "Download offline feeds or import your own blocklists"}
                  </p>
                </div>
              </div>
              <button
                type="button"
                onClick={() => setShowDatasets(false)}
                className="rounded-lg p-1.5 text-zinc-400 hover:bg-zinc-800 hover:text-zinc-100 transition-colors cursor-pointer"
                aria-label="Close datasets modal"
              >
                <X className="h-4 w-4" />
              </button>
            </div>

            <div className="p-5 space-y-4 overflow-y-auto">
              <div className="flex flex-wrap items-center gap-2">
                <button
                  onClick={handleUpdateAllDatasets}
                  disabled={updatingAll || updatingId !== null}
                  className="inline-flex items-center gap-1.5 rounded-xl border border-emerald-500/30 bg-emerald-500/10 px-3 py-1.5 text-xs font-medium text-emerald-300 hover:bg-emerald-500/20 disabled:opacity-50 transition-colors cursor-pointer"
                >
                  <Download className={`h-3.5 w-3.5 ${updatingAll ? "animate-bounce" : ""}`} />
                  {updatingAll ? "Updating all..." : "Update All"}
                </button>
                <button
                  onClick={() => setShowAddOnline((v) => !v)}
                  className="inline-flex items-center gap-1.5 rounded-xl border border-cyan-500/30 bg-cyan-500/10 px-3 py-1.5 text-xs font-medium text-cyan-300 hover:bg-cyan-500/20 transition-colors cursor-pointer"
                >
                  <Plus className="h-3.5 w-3.5" />
                  Add Online URL
                </button>
                <button
                  type="button"
                  onClick={() =>
                    void api
                      .openExternalUrl("https://yecbot.yedawa.com")
                      .catch((e) => setError(String(e)))
                  }
                  className="inline-flex items-center gap-1.5 rounded-xl border border-violet-500/30 bg-violet-500/10 px-3 py-1.5 text-xs font-medium text-violet-300 hover:bg-violet-500/20 transition-colors cursor-pointer"
                >
                  <ExternalLink className="h-3.5 w-3.5" />
                  YecBot Catalog
                </button>
                <button
                  onClick={handleImportCustom}
                  className="inline-flex items-center gap-1.5 rounded-xl border border-zinc-800 bg-zinc-950/70 px-3 py-1.5 text-xs font-medium text-zinc-300 hover:bg-zinc-800 transition-colors cursor-pointer"
                >
                  <FolderOpen className="h-3.5 w-3.5 text-cyan-400" />
                  Import .txt / .csv / .hosts
                </button>
              </div>

        {showAddOnline && (
          <div className="rounded-xl border border-cyan-500/30 bg-zinc-950/80 p-3 space-y-2.5">
            <div className="flex items-center gap-2 text-xs font-medium text-cyan-300">
              <Link2 className="h-3.5 w-3.5" />
              Add Custom Online Threat Dataset (.txt, .csv, or hosts URL)
            </div>
            <div className="grid grid-cols-1 gap-2 md:grid-cols-6">
              <input
                type="url"
                value={onlineUrl}
                onChange={(e) => setOnlineUrl(e.target.value)}
                placeholder="https://yecbot.yedawa.com/api/v1/datasets/... or feed URL"
                className="md:col-span-2 rounded-xl border border-zinc-800 bg-zinc-900/80 px-3 py-1.5 text-xs text-zinc-100 placeholder:text-zinc-600 focus:border-cyan-500/50 focus:outline-none"
              />
              <input
                type="text"
                value={onlineName}
                onChange={(e) => setOnlineName(e.target.value)}
                placeholder="Display name (optional)"
                className="md:col-span-2 rounded-xl border border-zinc-800 bg-zinc-900/80 px-3 py-1.5 text-xs text-zinc-100 placeholder:text-zinc-600 focus:border-cyan-500/50 focus:outline-none"
              />
              <Select
                value={onlineKind}
                onChange={(e) => setOnlineKind(e.target.value as "auto" | "urls" | "domains")}
              >
                <option value="auto">Format: Auto</option>
                <option value="urls">Format: URLs</option>
                <option value="domains">Format: Domains / IPs</option>
              </Select>
              <Select
                value={onlineThreatType}
                onChange={(e) => setOnlineThreatType(e.target.value)}
              >
                <option value="auto">Type: Auto-detect</option>
                {THREAT_TYPE_OPTIONS.map((t) => (
                  <option key={t.value} value={t.value}>
                    {t.label}
                  </option>
                ))}
              </Select>
            </div>
            <div className="flex items-center justify-end gap-2">
              <button
                onClick={() => setShowAddOnline(false)}
                className="rounded-lg border border-zinc-800 bg-zinc-900 px-3 py-1 text-xs text-zinc-400 hover:text-zinc-200 cursor-pointer"
              >
                Cancel
              </button>
              <button
                onClick={handleAddOnlineDataset}
                disabled={addingOnline || !onlineUrl.trim()}
                className="inline-flex items-center gap-1.5 rounded-lg bg-cyan-500 px-3 py-1 text-xs font-semibold text-zinc-950 hover:bg-cyan-400 disabled:opacity-50 cursor-pointer"
              >
                <Download className={`h-3.5 w-3.5 ${addingOnline ? "animate-bounce" : ""}`} />
                {addingOnline ? "Downloading..." : "Download & Add"}
              </button>
            </div>
          </div>
        )}

              <div className="grid grid-cols-1 gap-2.5 md:grid-cols-2">
            {datasets.map((ds) => (
              <div
                key={ds.id}
                className="flex flex-col justify-between gap-2.5 rounded-xl border border-zinc-800/90 bg-zinc-950/60 p-3"
              >
                <div className="flex items-start justify-between gap-2">
                  <div className="min-w-0">
                    <div className="flex items-center gap-2">
                      <span className="text-xs font-semibold text-zinc-100 truncate">
                        {ds.name}
                      </span>
                      <span className="rounded bg-zinc-800 px-1.5 py-0.5 text-[10px] uppercase text-zinc-400">
                        {ds.kind}
                      </span>
                      <span
                        className={`rounded border px-1.5 py-0.5 text-[10px] uppercase ${
                          THREAT_TYPE_STYLE[ds.threatType] ?? THREAT_TYPE_STYLE.phishing
                        }`}
                      >
                        {ds.threatType}
                      </span>
                    </div>
                    <p className="mt-0.5 text-[11px] text-zinc-500 line-clamp-2">
                      {ds.description}
                    </p>
                  </div>

                  <label className="inline-flex items-center gap-1.5 text-[11px] text-zinc-400 shrink-0 cursor-pointer">
                    <input
                      type="checkbox"
                      checked={ds.enabled}
                      disabled={!ds.downloaded}
                      onChange={(e) => handleToggleDataset(ds.id, e.target.checked)}
                      className="rounded border-zinc-700 bg-zinc-900 accent-cyan-500"
                    />
                    Active
                  </label>
                </div>

                <div className="flex flex-wrap items-center justify-between gap-2 pt-1 border-t border-zinc-800/60">
                  <div className="text-[11px] text-zinc-400">
                    {ds.downloaded ? (
                      <span>
                        <strong className="text-emerald-300">
                          {ds.entryCount.toLocaleString()}
                        </strong>{" "}
                        entries ({formatBytes(ds.sizeBytes)})
                        {ds.updatedAt ? ` · ${ds.updatedAt}` : ""}
                      </span>
                    ) : (
                      <span className="text-zinc-500">Not downloaded yet</span>
                    )}
                  </div>

                  <div className="flex items-center gap-1.5">
                    {ds.sourceUrl && (
                      <button
                        onClick={() => handleUpdateDataset(ds.id)}
                        disabled={updatingId === ds.id}
                        className="inline-flex items-center gap-1 rounded-lg border border-cyan-500/30 bg-cyan-500/10 px-2.5 py-1 text-[11px] font-medium text-cyan-300 hover:bg-cyan-500/20 disabled:opacity-50 transition-colors cursor-pointer"
                      >
                        <Download
                          className={`h-3 w-3 ${updatingId === ds.id ? "animate-bounce" : ""}`}
                        />
                        {updatingId === ds.id
                          ? "Downloading..."
                          : ds.downloaded
                          ? "Update"
                          : "Download"}
                      </button>
                    )}
                    {ds.downloaded && (
                      <button
                        onClick={() => handleDeleteDataset(ds.id)}
                        title="Remove local dataset cache"
                        className="inline-flex items-center rounded-lg border border-zinc-800 bg-zinc-900 p-1 text-zinc-400 hover:text-rose-400 transition-colors cursor-pointer"
                      >
                        <Trash2 className="h-3.5 w-3.5" />
                      </button>
                    )}
                  </div>
                </div>
              </div>
            ))}
              </div>
            </div>
          </div>
        </div>
      )}

      {/* Scan configuration */}
      <div className="rounded-2xl border border-zinc-800/80 bg-zinc-900/50 p-4 space-y-3">
        <div className="grid grid-cols-1 gap-3 md:grid-cols-3">
          <div className="md:col-span-2">
            <label className="mb-1.5 block text-xs font-medium text-zinc-400">
              Additional Protected Domains (optional, comma-separated)
            </label>
            <input
              type="text"
              value={customDomainsInput}
              onChange={(e) => setCustomDomainsInput(e.target.value)}
              placeholder="e.g. mycompany.com, portal.internal.org, bank.example"
              className="w-full rounded-xl border border-zinc-800 bg-zinc-950/70 px-3 py-2 text-sm text-zinc-100 placeholder:text-zinc-600 focus:border-cyan-500/50 focus:outline-none"
            />
          </div>
          <div>
            <label className="mb-1.5 block text-xs font-medium text-zinc-400">
              History Depth
            </label>
            <Select
              value={limitPerProfile}
              onChange={(e) => setLimitPerProfile(e.target.value)}
            >
              {LIMIT_OPTIONS.map((opt) => (
                <option key={opt.value} value={opt.value}>
                  {opt.label}
                </option>
              ))}
            </Select>
          </div>
        </div>

        <div className="flex flex-wrap items-center justify-between gap-3 pt-1">
          <label className="inline-flex items-center gap-2 text-xs text-zinc-300 cursor-pointer">
            <input
              type="checkbox"
              checked={includeHeuristics}
              onChange={(e) => setIncludeHeuristics(e.target.checked)}
              className="rounded border-zinc-700 bg-zinc-900 accent-cyan-500"
            />
            <span>
              Include heuristic checks (typosquatting, Punycode, leaked tokens, HTTP auth)
            </span>
          </label>
          <span className="text-[11px] text-zinc-500">
            100% offline scan — your browsing history never leaves your PC.
          </span>
        </div>
      </div>

      {error && (
        <div className="rounded-xl border border-rose-500/40 bg-rose-500/10 p-3 text-sm text-rose-300">
          {error}
        </div>
      )}

      {!report && !scanning && (
        <div className="rounded-2xl border border-zinc-800/80 bg-zinc-900/40 p-10 text-center space-y-3">
          <div className="mx-auto flex h-12 w-12 items-center justify-center rounded-2xl bg-cyan-500/10 text-cyan-400">
            <Globe className="h-6 w-6" />
          </div>
          <h2 className="text-base font-semibold text-zinc-200">
            Ready to audit local browser history
          </h2>
          <p className="mx-auto max-w-lg text-xs text-zinc-400">
            Download one or more Threat Intelligence Datasets above for verified phishing/malware matching, and optionally combine with local heuristic checks.
          </p>
        </div>
      )}

      {report && (
        <>
          {/* Summary KPIs */}
          <div className="grid grid-cols-2 gap-3 sm:grid-cols-4">
            <div className="rounded-2xl border border-zinc-800/80 bg-zinc-900/50 p-4">
              <div className="text-xs text-zinc-400">URLs Inspected</div>
              <div className="mt-1 text-2xl font-bold text-zinc-100">
                {report.totalUrlsScanned.toLocaleString()}
              </div>
              <div className="mt-0.5 text-[11px] text-zinc-500">
                {report.profiles.length} profile{report.profiles.length === 1 ? "" : "s"} ·{" "}
                {report.datasetEntriesLoaded.toLocaleString()} dataset entries
              </div>
            </div>
            <button
              onClick={() => setSeverityFilter(severityFilter === "high" ? "all" : "high")}
              className={`rounded-2xl border p-4 text-left transition-colors cursor-pointer ${
                severityFilter === "high"
                  ? "border-rose-500/60 bg-rose-500/10"
                  : "border-zinc-800/80 bg-zinc-900/50 hover:border-rose-500/30"
              }`}
            >
              <div className="flex items-center justify-between text-xs text-rose-300">
                <span>High Risk</span>
                <ShieldAlert className="h-4 w-4" />
              </div>
              <div className="mt-1 text-2xl font-bold text-rose-200">{report.counts.high}</div>
              <div className="mt-0.5 text-[11px] text-zinc-500">Dataset hits / spoofing</div>
            </button>
            <button
              onClick={() => setSeverityFilter(severityFilter === "medium" ? "all" : "medium")}
              className={`rounded-2xl border p-4 text-left transition-colors cursor-pointer ${
                severityFilter === "medium"
                  ? "border-amber-500/60 bg-amber-500/10"
                  : "border-zinc-800/80 bg-zinc-900/50 hover:border-amber-500/30"
              }`}
            >
              <div className="flex items-center justify-between text-xs text-amber-300">
                <span>Medium Risk</span>
                <AlertTriangle className="h-4 w-4" />
              </div>
              <div className="mt-1 text-2xl font-bold text-amber-200">{report.counts.medium}</div>
              <div className="mt-0.5 text-[11px] text-zinc-500">Suspicious TLDs / HTTP bins</div>
            </button>
            <button
              onClick={() => setSeverityFilter(severityFilter === "low" ? "all" : "low")}
              className={`rounded-2xl border p-4 text-left transition-colors cursor-pointer ${
                severityFilter === "low"
                  ? "border-cyan-500/60 bg-cyan-500/10"
                  : "border-zinc-800/80 bg-zinc-900/50 hover:border-cyan-500/30"
              }`}
            >
              <div className="flex items-center justify-between text-xs text-cyan-300">
                <span>Low / Hygiene</span>
                <ShieldCheck className="h-4 w-4" />
              </div>
              <div className="mt-1 text-2xl font-bold text-cyan-200">{report.counts.low}</div>
              <div className="mt-0.5 text-[11px] text-zinc-500">HTTP login / raw public IPs</div>
            </button>
          </div>

          {/* Detected profiles */}
          {report.profiles.length > 0 && (
            <div className="flex flex-wrap gap-2">
              {report.profiles.map((p) => (
                <div
                  key={`${p.browser}-${p.profile}-${p.dbPath}`}
                  title={p.dbPath}
                  className="inline-flex items-center gap-2 rounded-xl border border-zinc-800 bg-zinc-900/70 px-3 py-1.5 text-xs text-zinc-300"
                >
                  <Globe className="h-3.5 w-3.5 text-cyan-400" />
                  <span className="font-medium">{p.browser}</span>
                  <span className="text-zinc-500">({p.profile})</span>
                  <span className="rounded-md bg-zinc-800 px-1.5 py-0.5 text-[10px] text-zinc-400">
                    {p.urlsScanned.toLocaleString()} URLs
                  </span>
                </div>
              ))}
            </div>
          )}

          {/* Filter bar */}
          <div className="flex flex-wrap items-center justify-between gap-3">
            <div className="flex flex-wrap items-center gap-2">
              <div className="flex items-center gap-1.5 rounded-xl border border-zinc-800 bg-zinc-900/70 p-1">
                {(["all", "high", "medium", "low"] as const).map((sev) => (
                  <button
                    key={sev}
                    onClick={() => setSeverityFilter(sev)}
                    className={`rounded-lg px-3 py-1 text-xs font-medium capitalize transition-colors cursor-pointer ${
                      severityFilter === sev
                        ? "bg-cyan-500/20 text-cyan-300"
                        : "text-zinc-400 hover:text-zinc-200"
                    }`}
                  >
                    {sev}
                  </button>
                ))}
              </div>

              <div className="min-w-175px">
                <Select
                  value={threatTypeFilter}
                  onChange={(e) => setThreatTypeFilter(e.target.value as ThreatTypeFilter)}
                >
                  <option value="all">
                    All threat types ({activeFindings.length})
                  </option>
                  {THREAT_TYPE_OPTIONS.map((t) => {
                    const cnt = activeFindings.filter((f) => f.threatType === t.value).length;
                    return (
                      <option key={t.value} value={t.value}>
                        {t.label} ({cnt})
                      </option>
                    );
                  })}
                </Select>
              </div>

              {availableCategories.length > 0 && (
                <div className="min-w-195px">
                  <Select
                    value={categoryFilter}
                    onChange={(e) => setCategoryFilter(e.target.value)}
                  >
                    <option value="all">
                      All categories ({activeFindings.length})
                    </option>
                    {availableCategories.map(([cat, count]) => (
                      <option key={cat} value={cat}>
                        {cat} ({count})
                      </option>
                    ))}
                  </Select>
                </div>
              )}

              {ignoredDomains.length > 0 && (
                <button
                  onClick={() => setIgnoredDomains([])}
                  title="Click to restore ignored domains"
                  className="inline-flex items-center gap-1.5 rounded-xl border border-zinc-800 bg-zinc-900 px-2.5 py-1.5 text-[11px] text-zinc-400 hover:text-zinc-200 cursor-pointer"
                >
                  <EyeOff className="h-3 w-3" />
                  {ignoredDomains.length} ignored · Reset
                </button>
              )}
            </div>

            <div className="relative min-w-260px flex-1 max-w-md">
              <Search className="pointer-events-none absolute left-3 top-1/2 h-4 w-4 -translate-y-1/2 text-zinc-500" />
              <input
                type="text"
                value={query}
                onChange={(e) => setQuery(e.target.value)}
                placeholder="Filter by domain, URL, category, or source..."
                className="w-full rounded-xl border border-zinc-800 bg-zinc-950/70 pl-9 pr-3 py-1.5 text-sm text-zinc-100 placeholder:text-zinc-600 focus:border-cyan-500/50 focus:outline-none"
              />
            </div>
          </div>

          {/* Findings list */}
          {filteredFindings.length === 0 ? (
            <div className="rounded-2xl border border-emerald-500/30 bg-emerald-500/5 p-8 text-center space-y-2">
              <CheckCircle2 className="mx-auto h-8 w-8 text-emerald-400" />
              <div className="text-sm font-semibold text-emerald-200">
                {report.findings.length === 0
                  ? "No threats detected in scanned browser profiles"
                  : "No findings match the current filter"}
              </div>
              <div className="text-xs text-zinc-400">
                Scanned at {report.scannedAt}
              </div>
            </div>
          ) : (
            <div className="space-y-3">
              {filteredFindings.map((f, idx) => (
                <div
                  key={`${f.browser}-${f.profile}-${f.url}-${idx}`}
                  className="rounded-2xl border border-zinc-800/80 bg-zinc-900/60 p-4 space-y-2"
                >
                  <div className="flex flex-wrap items-center justify-between gap-2">
                    <div className="flex flex-wrap items-center gap-2">
                      <span
                        className={`inline-flex items-center rounded-md border px-2 py-0.5 text-[11px] font-semibold uppercase ${severityBadge(
                          f.severity
                        )}`}
                      >
                        {f.severity}
                      </span>
                      <span
                        className={`inline-flex items-center rounded-md border px-2 py-0.5 text-[10px] font-semibold uppercase ${
                          THREAT_TYPE_STYLE[f.threatType] ?? THREAT_TYPE_STYLE.phishing
                        }`}
                      >
                        {f.threatType}
                      </span>
                      <span className="rounded-md bg-zinc-800 px-2 py-0.5 text-xs font-medium text-zinc-200">
                        {f.category}
                      </span>
                      {f.targetBrand && (
                        <span className="rounded-md bg-violet-500/15 border border-violet-500/30 px-2 py-0.5 text-[11px] text-violet-300">
                          {f.targetBrand}
                        </span>
                      )}
                      <span className="text-xs font-mono text-cyan-300">{f.domain}</span>
                    </div>
                    <div className="text-[11px] text-zinc-400">
                      {f.browser} ({f.profile}) · {f.visitCount} visit{f.visitCount === 1 ? "" : "s"} ·{" "}
                      {formatUnixTimestamp(f.lastVisitUnix)}
                    </div>
                  </div>

                  <p className="text-xs text-zinc-300">{f.reason}</p>

                  {f.title && (
                    <div className="text-xs text-zinc-400 truncate">
                      <span className="text-zinc-500">Title:</span> {f.title}
                    </div>
                  )}

                  <div className="flex items-center justify-between gap-2 rounded-lg border border-zinc-800/80 bg-zinc-950/70 px-3 py-1.5">
                    <span className="font-mono text-[11px] text-zinc-400 break-all">{f.url}</span>
                    <div className="flex items-center gap-1.5 shrink-0">
                      <button
                        onClick={async () => {
                          await navigator.clipboard.writeText(f.url);
                          const key = `${f.browser}-${idx}`;
                          setCopiedUrlKey(key);
                          setTimeout(() => setCopiedUrlKey(null), 1500);
                        }}
                        title="Copy URL"
                        className="rounded-md border border-zinc-800 bg-zinc-900 px-2 py-1 text-[10px] text-zinc-300 hover:bg-zinc-800 cursor-pointer"
                      >
                        {copiedUrlKey === `${f.browser}-${idx}` ? "Copied" : "Copy URL"}
                      </button>
                      <button
                        onClick={() =>
                          setIgnoredDomains((prev) =>
                            prev.includes(f.domain.toLowerCase())
                              ? prev
                              : [...prev, f.domain.toLowerCase()]
                          )
                        }
                        title={`Ignore all findings from ${f.domain}`}
                        className="inline-flex items-center gap-1 rounded-md border border-zinc-800 bg-zinc-900 px-2 py-1 text-[10px] text-zinc-400 hover:text-zinc-200 cursor-pointer"
                      >
                        <EyeOff className="h-3 w-3" />
                        Ignore domain
                      </button>
                    </div>
                  </div>
                </div>
              ))}
            </div>
          )}
        </>
      )}
        </>
      )}

      {activeTab === "extensions" && (
        <div className="space-y-4">
          <div className="rounded-2xl border border-zinc-800/80 bg-zinc-900/50 p-4 flex flex-wrap items-center justify-between gap-3">
            <label className="inline-flex items-center gap-2 text-xs text-zinc-300 cursor-pointer">
              <input
                type="checkbox"
                checked={checkStores}
                onChange={(e) => setCheckStores(e.target.checked)}
                className="rounded border-zinc-700 bg-zinc-900 accent-cyan-500"
              />
              <span>
                Verify extension availability on official stores (Chrome Web Store / Edge Add-ons / Firefox AMO)
              </span>
            </label>
            <span className="text-[11px] text-zinc-500">
              Reads local extension manifests &amp; permissions across Chrome, Edge, Brave, Vivaldi, Opera, and Firefox.
            </span>
          </div>

          {error && (
            <div className="rounded-xl border border-rose-500/40 bg-rose-500/10 p-3 text-sm text-rose-300">
              {error}
            </div>
          )}

          {!extReport && !extScanning && (
            <div className="rounded-2xl border border-zinc-800/80 bg-zinc-900/40 p-10 text-center space-y-3">
              <div className="mx-auto flex h-12 w-12 items-center justify-center rounded-2xl bg-cyan-500/10 text-cyan-400">
                <Puzzle className="h-6 w-6" />
              </div>
              <h2 className="text-base font-semibold text-zinc-200">
                Browser Extension Security Audit
              </h2>
              <p className="mx-auto max-w-lg text-xs text-zinc-400">
                Inspects installed extensions for excessive permissions (&lt;all_urls&gt;, cookies, clipboardRead, webRequest, debugger, scripting), sideloaded add-ons, and optionally checks if any were removed from official stores.
              </p>
            </div>
          )}

          {extReport && (
            <>
              <div className="grid grid-cols-2 gap-3 sm:grid-cols-4">
                <div className="rounded-2xl border border-zinc-800/80 bg-zinc-900/50 p-4">
                  <div className="text-xs text-zinc-400">Total Extensions</div>
                  <div className="mt-1 text-2xl font-bold text-zinc-100">{extCounts.total}</div>
                  <div className="mt-0.5 text-[11px] text-zinc-500">Scanned {extReport.scannedAt}</div>
                </div>
                <button
                  onClick={() => setExtRiskFilter(extRiskFilter === "high" ? "all" : "high")}
                  className={`rounded-2xl border p-4 text-left transition-colors cursor-pointer ${
                    extRiskFilter === "high"
                      ? "border-rose-500/60 bg-rose-500/10"
                      : "border-zinc-800/80 bg-zinc-900/50 hover:border-rose-500/30"
                  }`}
                >
                  <div className="text-xs text-rose-300">High Risk</div>
                  <div className="mt-1 text-2xl font-bold text-rose-200">{extCounts.high}</div>
                  <div className="mt-0.5 text-[11px] text-zinc-500">All-sites / cookies / removed</div>
                </button>
                <button
                  onClick={() => setExtRiskFilter(extRiskFilter === "medium" ? "all" : "medium")}
                  className={`rounded-2xl border p-4 text-left transition-colors cursor-pointer ${
                    extRiskFilter === "medium"
                      ? "border-amber-500/60 bg-amber-500/10"
                      : "border-zinc-800/80 bg-zinc-900/50 hover:border-amber-500/30"
                  }`}
                >
                  <div className="text-xs text-amber-300">Medium Risk</div>
                  <div className="mt-1 text-2xl font-bold text-amber-200">{extCounts.medium}</div>
                  <div className="mt-0.5 text-[11px] text-zinc-500">Sideloaded / native / webRequest</div>
                </button>
                <div className="rounded-2xl border border-zinc-800/80 bg-zinc-900/50 p-4">
                  <div className="text-xs text-zinc-400">Removed / Sideloaded</div>
                  <div className="mt-1 text-2xl font-bold text-zinc-100">
                    {extReport.counts.removedFromStore + extReport.counts.sideloaded}
                  </div>
                  <div className="mt-0.5 text-[11px] text-zinc-500">
                    {extReport.counts.removedFromStore} removed · {extReport.counts.sideloaded} sideloaded
                  </div>
                </div>
              </div>

              <div className="flex flex-wrap items-center justify-between gap-3">
                <div className="flex flex-wrap items-center gap-2">
                  <div className="flex items-center gap-1.5 rounded-xl border border-zinc-800 bg-zinc-900/70 p-1">
                    {(["all", "high", "medium", "low", "clean"] as const).map((r) => (
                      <button
                        key={r}
                        onClick={() => setExtRiskFilter(r)}
                        className={`rounded-lg px-3 py-1 text-xs font-medium capitalize transition-colors cursor-pointer ${
                          extRiskFilter === r
                            ? "bg-cyan-500/20 text-cyan-300"
                            : "text-zinc-400 hover:text-zinc-200"
                        }`}
                      >
                        {r}
                      </button>
                    ))}
                  </div>

                  {extBrowsers.length > 0 && (
                    <div className="min-w-180px">
                      <Select
                        value={extBrowserFilter}
                        onChange={(e) => setExtBrowserFilter(e.target.value)}
                      >
                        <option value="all">All browsers</option>
                        {extBrowsers.map((b) => (
                          <option key={b} value={b}>
                            {b}
                          </option>
                        ))}
                      </Select>
                    </div>
                  )}
                </div>

                <div className="relative min-w-260px flex-1 max-w-md">
                  <Search className="pointer-events-none absolute left-3 top-1/2 h-4 w-4 -translate-y-1/2 text-zinc-500" />
                  <input
                    type="text"
                    value={extQuery}
                    onChange={(e) => setExtQuery(e.target.value)}
                    placeholder="Filter by extension name, ID, or permission..."
                    className="w-full rounded-xl border border-zinc-800 bg-zinc-950/70 pl-9 pr-3 py-1.5 text-sm text-zinc-100 placeholder:text-zinc-600 focus:border-cyan-500/50 focus:outline-none"
                  />
                </div>
              </div>

              <div className="space-y-3">
                {filteredExtensions.map((ext, idx) => (
                  <div
                    key={`${ext.browser}-${ext.profile}-${ext.id}-${idx}`}
                    className="rounded-2xl border border-zinc-800/80 bg-zinc-900/60 p-4 space-y-2.5"
                  >
                    <div className="flex flex-wrap items-center justify-between gap-2">
                      <div className="flex flex-wrap items-center gap-2">
                        <span
                          className={`inline-flex items-center rounded-md border px-2 py-0.5 text-[11px] font-semibold uppercase ${severityBadge(
                            ext.risk
                          )}`}
                        >
                          {ext.risk}
                        </span>
                        <span className="text-sm font-semibold text-zinc-100">{ext.name}</span>
                        <span className="rounded bg-zinc-800 px-1.5 py-0.5 text-[10px] text-zinc-400">
                          v{ext.version} · MV{ext.manifestVersion}
                        </span>
                        <span
                          className={`rounded-md border px-2 py-0.5 text-[10px] font-medium ${
                            ext.storeStatus === "removed"
                              ? "border-rose-500/40 bg-rose-500/15 text-rose-300"
                              : ext.storeStatus === "sideloaded"
                              ? "border-amber-500/40 bg-amber-500/15 text-amber-300"
                              : ext.storeStatus === "verified"
                              ? "border-emerald-500/40 bg-emerald-500/15 text-emerald-300"
                              : "border-zinc-700 bg-zinc-800/60 text-zinc-400"
                          }`}
                        >
                          {ext.storeStatus === "removed"
                            ? `Removed from ${ext.storeSource}`
                            : ext.storeStatus === "sideloaded"
                            ? ext.storeSource
                            : ext.storeStatus === "verified"
                            ? `Verified (${ext.storeSource})`
                            : ext.storeSource}
                        </span>
                      </div>
                      <div className="flex items-center gap-2 text-[11px] text-zinc-400">
                        <span>
                          {ext.browser} ({ext.profile})
                        </span>
                        <button
                          onClick={() =>
                            setTrustedExtIds((prev) =>
                              ext.userTrusted
                                ? prev.filter((id) => id.toLowerCase() !== ext.id.toLowerCase())
                                : [...prev, ext.id]
                            )
                          }
                          className={`rounded-md border px-2 py-0.5 text-[10px] font-medium transition-colors cursor-pointer ${
                            ext.userTrusted
                              ? "border-emerald-500/40 bg-emerald-500/10 text-emerald-300 hover:bg-emerald-500/20"
                              : "border-zinc-700 bg-zinc-800/70 text-zinc-300 hover:bg-zinc-700"
                          }`}
                        >
                          {ext.userTrusted ? "Trusted (undo)" : "Trust extension"}
                        </button>
                      </div>
                    </div>

                    <div className="text-[11px] text-zinc-500">
                      ID: <span className="font-mono text-zinc-400">{ext.id}</span>
                    </div>

                    {ext.description && (
                      <p className="text-xs text-zinc-400 line-clamp-2">{ext.description}</p>
                    )}

                    {ext.flaggedPermissions.length > 0 && (
                      <div className="flex flex-wrap gap-1.5">
                        {ext.flaggedPermissions.map((perm) => (
                          <span
                            key={perm}
                            className="rounded-md border border-rose-500/30 bg-rose-500/10 px-2 py-0.5 font-mono text-[10px] text-rose-300"
                          >
                            {perm}
                          </span>
                        ))}
                      </div>
                    )}

                    {ext.reasons.length > 0 && (
                      <ul className="list-disc pl-4 space-y-0.5 text-xs text-zinc-300">
                        {ext.reasons.map((r, i) => (
                          <li key={i}>{r}</li>
                        ))}
                      </ul>
                    )}

                    {(ext.allPermissions.length > 0 || ext.hostPermissions.length > 0) && (
                      <div>
                        <button
                          onClick={() => {
                            const key = `${ext.browser}-${ext.profile}-${ext.id}-${idx}`;
                            setExpandedExtKey(expandedExtKey === key ? null : key);
                          }}
                          className="text-[11px] text-cyan-400 hover:text-cyan-300 cursor-pointer"
                        >
                          {expandedExtKey === `${ext.browser}-${ext.profile}-${ext.id}-${idx}`
                            ? "Hide full manifest permissions"
                            : `Show all permissions (${ext.allPermissions.length + ext.hostPermissions.length})`}
                        </button>
                        {expandedExtKey === `${ext.browser}-${ext.profile}-${ext.id}-${idx}` && (
                          <div className="mt-2 flex flex-wrap gap-1.5 rounded-xl border border-zinc-800/80 bg-zinc-950/60 p-2.5">
                            {ext.allPermissions.map((p) => (
                              <span
                                key={`p-${p}`}
                                className="rounded bg-zinc-800 px-1.5 py-0.5 font-mono text-[10px] text-zinc-300"
                              >
                                {p}
                              </span>
                            ))}
                            {ext.hostPermissions.map((h) => (
                              <span
                                key={`h-${h}`}
                                className="rounded bg-cyan-500/10 border border-cyan-500/20 px-1.5 py-0.5 font-mono text-[10px] text-cyan-300"
                              >
                                {h}
                              </span>
                            ))}
                          </div>
                        )}
                      </div>
                    )}
                  </div>
                ))}
              </div>
            </>
          )}
        </div>
      )}

      {activeTab === "schedule" && sched && (
        <div className="space-y-4">
          <div className="rounded-2xl border border-zinc-800/80 bg-zinc-900/50 p-5 space-y-4">
            <div className="flex flex-wrap items-center justify-between gap-3">
              <div>
                <h2 className="text-sm font-semibold text-zinc-100">
                  Automatic Browser &amp; Dataset Scan
                </h2>
                <p className="text-xs text-zinc-400">
                  Runs in the background, updates enabled Threat Intelligence Datasets, and notifies only when new malicious URLs or removed store extensions are detected.
                </p>
              </div>
              <div className="text-[11px] text-zinc-500">
                Last scheduled run: <span className="font-mono text-zinc-300">{sched.lastRunAt ?? "Never"}</span>
              </div>
            </div>

            <div className="grid grid-cols-1 gap-3 sm:grid-cols-2">
              <label className="inline-flex items-center gap-2 text-xs text-zinc-200 cursor-pointer">
                <input
                  type="checkbox"
                  checked={sched.enabled}
                  onChange={(e) =>
                    void saveSchedule({
                      enabled: e.target.checked,
                      intervalHours: sched.intervalHours,
                      autoUpdateDatasets: sched.autoUpdateDatasets,
                      checkExtensionsStores: sched.checkExtensionsStores,
                      includeHeuristics: sched.includeHeuristics,
                    })
                  }
                  className="rounded border-zinc-700 bg-zinc-900 accent-cyan-500"
                />
                Enable automatic scheduled scans
              </label>

              <div className="flex items-center gap-2">
                <span className="text-xs text-zinc-400">Frequency:</span>
                <div className="min-w-160px">
                  <Select
                    value={String(sched.intervalHours)}
                    onChange={(e) =>
                      void saveSchedule({
                        enabled: sched.enabled,
                        intervalHours: Number(e.target.value),
                        autoUpdateDatasets: sched.autoUpdateDatasets,
                        checkExtensionsStores: sched.checkExtensionsStores,
                        includeHeuristics: sched.includeHeuristics,
                      })
                    }
                  >
                    <option value="24">Daily (24h)</option>
                    <option value="168">Weekly (7 days)</option>
                  </Select>
                </div>
              </div>
            </div>

            <div className="flex flex-wrap gap-4 pt-1 border-t border-zinc-800/70">
              <label className="inline-flex items-center gap-2 text-xs text-zinc-300 cursor-pointer">
                <input
                  type="checkbox"
                  checked={sched.autoUpdateDatasets}
                  onChange={(e) =>
                    void saveSchedule({
                      enabled: sched.enabled,
                      intervalHours: sched.intervalHours,
                      autoUpdateDatasets: e.target.checked,
                      checkExtensionsStores: sched.checkExtensionsStores,
                      includeHeuristics: sched.includeHeuristics,
                    })
                  }
                  className="rounded border-zinc-700 bg-zinc-900 accent-cyan-500"
                />
                Auto-update datasets before scan
              </label>
              <label className="inline-flex items-center gap-2 text-xs text-zinc-300 cursor-pointer">
                <input
                  type="checkbox"
                  checked={sched.checkExtensionsStores}
                  onChange={(e) =>
                    void saveSchedule({
                      enabled: sched.enabled,
                      intervalHours: sched.intervalHours,
                      autoUpdateDatasets: sched.autoUpdateDatasets,
                      checkExtensionsStores: e.target.checked,
                      includeHeuristics: sched.includeHeuristics,
                    })
                  }
                  className="rounded border-zinc-700 bg-zinc-900 accent-cyan-500"
                />
                Check official stores for removed extensions
              </label>
              <label className="inline-flex items-center gap-2 text-xs text-zinc-300 cursor-pointer">
                <input
                  type="checkbox"
                  checked={sched.includeHeuristics}
                  onChange={(e) =>
                    void saveSchedule({
                      enabled: sched.enabled,
                      intervalHours: sched.intervalHours,
                      autoUpdateDatasets: sched.autoUpdateDatasets,
                      checkExtensionsStores: sched.checkExtensionsStores,
                      includeHeuristics: e.target.checked,
                    })
                  }
                  className="rounded border-zinc-700 bg-zinc-900 accent-cyan-500"
                />
                Include heuristic URL checks
              </label>
            </div>
          </div>

          <div className="rounded-2xl border border-zinc-800/80 bg-zinc-900/50 p-4 space-y-3">
            <div className="flex items-center justify-between gap-2">
              <h3 className="text-sm font-semibold text-zinc-100">
                Scan History ({sched.history.length})
              </h3>
              {sched.history.length > 0 && (
                <button
                  type="button"
                  onClick={() => void api.clearBrowserScanHistory().then(setSched)}
                  className="rounded-lg border border-zinc-800 bg-zinc-950 px-2.5 py-1 text-xs text-zinc-400 hover:text-zinc-200 cursor-pointer"
                >
                  Clear History
                </button>
              )}
            </div>

            {sched.history.length === 0 ? (
              <p className="py-6 text-center text-xs text-zinc-500">
                No browser scans recorded yet.
              </p>
            ) : (
              <div className="space-y-2">
                {sched.history.map((h) => (
                  <div
                    key={h.id}
                    className="flex flex-wrap items-center justify-between gap-2 rounded-xl border border-zinc-800/80 bg-zinc-950/60 px-3.5 py-2.5 text-xs"
                  >
                    <div className="flex flex-wrap items-center gap-2">
                      <span
                        className={`rounded border px-1.5 py-0.5 text-[10px] font-semibold uppercase ${
                          h.trigger === "scheduled"
                            ? "border-cyan-500/30 bg-cyan-500/10 text-cyan-300"
                            : "border-zinc-700 bg-zinc-800 text-zinc-300"
                        }`}
                      >
                        {h.trigger}
                      </span>
                      <span className="font-mono text-zinc-300">{h.ranAt}</span>
                      <span className="text-zinc-500">
                        {h.urlsScanned.toLocaleString()} URLs · {h.threatsFound} findings
                      </span>
                      {h.newThreats > 0 && (
                        <span className="rounded bg-rose-500/15 border border-rose-500/30 px-1.5 py-0.5 text-[10px] text-rose-300">
                          {h.newThreats} new
                        </span>
                      )}
                      {h.removedExtensions > 0 && (
                        <span className="rounded bg-rose-500/15 border border-rose-500/30 px-1.5 py-0.5 text-[10px] text-rose-300">
                          {h.removedExtensions} removed ext(s)
                        </span>
                      )}
                    </div>
                    <div className="text-[11px] text-zinc-500">
                      {h.extensionsScanned > 0 ? `${h.extensionsScanned} exts · ` : ""}
                      {h.datasetsUpdated > 0 ? `${h.datasetsUpdated} feeds updated` : ""}
                    </div>
                  </div>
                ))}
              </div>
            )}
          </div>
        </div>
      )}
    </div>
  );
}
