import { useCallback, useEffect, useMemo, useState } from "react";
import { open, save } from "@tauri-apps/plugin-dialog";
import {
  Container,
  Database,
  Download,
  Eye,
  EyeOff,
  FileDown,
  FolderSearch,
  GitBranch,
  Globe,
  Loader2,
  PackageSearch,
  RefreshCw,
  Search,
  ShieldAlert,
  ShieldCheck,
  Skull,
  Trash2,
} from "lucide-react";
import Select from "../components/Select";
import { api, formatBytes } from "../lib/tauri";
import { useAutoDismiss } from "../lib/useAutoDismiss";
import type {
  LanguageCoverage,
  ContainerImage,
  ContainerTool,
  ImageScan,
  VulnAdvisoryDetail,
  VulnDbProgress,
  VulnDbStatus,
  VulnFinding,
  VulnReport,
  VulnSeverity,
  VulnWatchEntry,
} from "../types/crypto";

const tabCls = (on: boolean) =>
  `inline-flex items-center gap-2 rounded-xl border px-3.5 py-2 text-xs font-semibold transition ${
    on
      ? "border-cyan-500/50 bg-cyan-500/15 text-cyan-200"
      : "border-zinc-800/80 bg-[#09090d] text-zinc-400 hover:text-zinc-200"
  }`;

type Tab = "results" | "containers" | "files" | "watched" | "databases" | "coverage";

const TABS: Array<{ id: Tab; label: string; icon: React.ReactNode }> = [
  {
    id: "results",
    label: "Results",
    icon: <ShieldAlert className="h-3.5 w-3.5" />,
  },
  {
    id: "containers",
    label: "Containers",
    icon: <Container className="h-3.5 w-3.5" />,
  },
  {
    id: "files",
    label: "Files read",
    icon: <FileDown className="h-3.5 w-3.5" />,
  },
  { id: "watched", label: "Watched", icon: <Eye className="h-3.5 w-3.5" /> },
  {
    id: "databases",
    label: "Databases",
    icon: <Database className="h-3.5 w-3.5" />,
  },
  {
    id: "coverage",
    label: "Coverage",
    icon: <PackageSearch className="h-3.5 w-3.5" />,
  },
];

const SEVERITIES: VulnSeverity[] = ["critical", "high", "moderate", "low", "unknown"];

const SEVERITY_STYLE: Record<VulnSeverity, string> = {
  critical: "border-rose-500/40 bg-rose-500/15 text-rose-300",
  high: "border-orange-500/40 bg-orange-500/15 text-orange-300",
  moderate: "border-amber-500/40 bg-amber-500/15 text-amber-300",
  low: "border-sky-500/40 bg-sky-500/15 text-sky-300",
  unknown: "border-zinc-600/60 bg-zinc-700/20 text-zinc-300",
};

const COVERAGE_STYLE: Record<LanguageCoverage["status"], { label: string; cls: string }> = {
  scanned: {
    label: "Scanned",
    cls: "border-emerald-500/40 bg-emerald-500/10 text-emerald-300",
  },
  partial: {
    label: "Direct only",
    cls: "border-amber-500/40 bg-amber-500/10 text-amber-300",
  },
  none: {
    label: "No feed",
    cls: "border-zinc-700 bg-zinc-800/40 text-zinc-400",
  },
};

function when(iso: string | null): string {
  if (!iso) return "never";
  const d = new Date(iso);
  return Number.isNaN(d.getTime()) ? "unknown" : d.toLocaleDateString();
}

function Badge({ className, children }: { className: string; children: React.ReactNode }) {
  return (
    <span className={`rounded-md border px-2 py-0.5 text-[10px] font-bold uppercase ${className}`}>{children}</span>
  );
}

/** Checks the dependencies of a project against an offline copy of the OSV advisory database. */
export function VulnScanPage() {
  const [root, setRoot] = useState<string | null>(null);
  const [report, setReport] = useState<VulnReport | null>(null);
  const [dbs, setDbs] = useState<VulnDbStatus[]>([]);
  const [coverage, setCoverage] = useState<LanguageCoverage[]>([]);
  const [progress, setProgress] = useState<Record<string, VulnDbProgress>>({});
  const [busy, setBusy] = useState<"scan" | "download" | "export" | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [notice, setNotice] = useState<string | null>(null);
  const [severityOff, setSeverityOff] = useState<Set<VulnSeverity>>(new Set());
  const [runtimeOnly, setRuntimeOnly] = useState(false);
  const [query, setQuery] = useState("");
  const [tab, setTab] = useState<Tab>("results");
  const [images, setImages] = useState<ContainerImage[]>([]);
  const [imageNotes, setImageNotes] = useState<string[]>([]);
  const [tools, setTools] = useState<ContainerTool[]>([]);
  const [picked, setPicked] = useState<Set<string>>(new Set());
  const [engine, setEngine] = useState("");
  const [imageScan, setImageScan] = useState<ImageScan | null>(null);
  const [imageQuery, setImageQuery] = useState("");
  const [imageSeverityOff, setImageSeverityOff] = useState<Set<VulnSeverity>>(new Set());
  const [online, setOnline] = useState(false);
  const [onlyNew, setOnlyNew] = useState(false);
  const [ecoFilter, setEcoFilter] = useState("all");
  const [watched, setWatched] = useState<VulnWatchEntry[]>([]);
  const [showRemote, setShowRemote] = useState(false);
  const [remoteUrl, setRemoteUrl] = useState("");
  const [remoteBranch, setRemoteBranch] = useState("");
  const [remoteToken, setRemoteToken] = useState("");
  const [remoteProvider, setRemoteProvider] = useState<string | null>(null);
  useAutoDismiss(error, () => setError(null), 9000);
  useAutoDismiss(notice, () => setNotice(null), 6000);

  useEffect(() => {
    api
      .vulnDbStatus()
      .then(setDbs)
      .catch(() => {});
    api
      .vulnCoverage()
      .then(setCoverage)
      .catch(() => {});
    api
      .vulnWatchList()
      .then(setWatched)
      .catch(() => {});
    api
      .vulnImageTools()
      .then((t) => {
        setTools(t);
        setEngine(t.find((x) => x.path)?.name ?? "");
      })
      .catch(() => {});
    let unlisten: (() => void) | undefined;
    api
      .onVulnDbProgress((p) => setProgress((prev) => ({ ...prev, [p.ecosystem]: p })))
      .then((fn) => {
        unlisten = fn;
      });
    return () => unlisten?.();
  }, []);

  const runScan = useCallback(async (dir: string, viaOsv: boolean) => {
    setBusy("scan");
    setError(null);
    setRemoteProvider(null);
    try {
      const r = await api.vulnScanProject(dir, viaOsv);
      setReport(r);
      api
        .vulnFindImages(dir)
        .then(([found, notes]) => {
          setImages(found);
          setImageNotes(notes);
          setPicked(new Set(found.map((i) => i.reference)));
          setImageScan(null);
        })
        .catch(() => {});
      setDbs(await api.vulnDbStatus());
    } catch (err) {
      setError(String(err));
    } finally {
      setBusy(null);
    }
  }, []);

  const runRemoteScan = useCallback(async (url: string, branch: string, viaOsv: boolean, token: string) => {
    const clean = url.trim();
    if (!clean) return;
    setBusy("scan");
    setError(null);
    setReport(null);
    setEcoFilter("all");
    try {
      const res = await api.vulnScanRemoteRepo(clean, branch.trim() || undefined, viaOsv, token.trim() || undefined);
      setRoot(res.repoUrl);
      setRemoteProvider(res.provider);
      setReport(res.report);
      setImages(res.images);
      setImageNotes(res.imageNotes);
      setPicked(new Set(res.images.map((i) => i.reference)));
      setImageScan(null);
      setDbs(await api.vulnDbStatus());
    } catch (err) {
      setError(String(err));
    } finally {
      setBusy(null);
    }
  }, []);

  const pickFolder = async () => {
    const chosen = await open({
      directory: true,
      multiple: false,
      title: "Scan a project's dependencies",
    });
    if (!chosen || Array.isArray(chosen)) return;
    setRoot(chosen);
    setReport(null);
    setEcoFilter("all");
    await runScan(chosen, online);
  };

  const download = async (ids: string[]) => {
    if (ids.length === 0) return;
    setBusy("download");
    setError(null);
    setProgress({});
    try {
      setDbs(await api.downloadVulnDb(ids));
      setNotice("Vulnerability database updated.");
      if (root) await runScan(root, online);
    } catch (err) {
      setError(String(err));
    } finally {
      setBusy(null);
    }
  };

  const removeDb = async (id: string) => {
    try {
      setDbs(await api.removeVulnDb(id));
      if (root) await runScan(root, online);
    } catch (err) {
      setError(String(err));
    }
  };

  const isWatched = !!root && watched.some((w) => w.root.toLowerCase() === root.toLowerCase());

  const toggleWatch = async () => {
    if (!root) return;
    try {
      setWatched(isWatched ? await api.deleteVulnWatch(root) : await api.saveVulnWatch(root));
    } catch (err) {
      setError(String(err));
    }
  };

  const checkWatched = async () => {
    setBusy("scan");
    try {
      const results = await api.vulnCheckWatched();
      setWatched(await api.vulnWatchList());
      const fresh = results.reduce((n, x) => n + x.newFindings, 0);
      setNotice(fresh > 0 ? `${fresh} new finding(s) in watched projects.` : "No new findings in watched projects.");
    } catch (err) {
      setError(String(err));
    } finally {
      setBusy(null);
    }
  };

  const scanImages = async () => {
    if (!root || !engine || picked.size === 0) return;
    setBusy("scan");
    setError(null);
    try {
      setImageQuery("");
      setImageSeverityOff(new Set());
      setImageScan(await api.scanContainerImages(root, engine, [...picked]));
    } catch (err) {
      setError(String(err));
    } finally {
      setBusy(null);
    }
  };

  const exportReport = async () => {
    if (!report) return;
    const stamp = new Date().toISOString().slice(0, 10);
    const dest = await save({
      title: "Export dependency report",
      defaultPath: `dependency-report-${stamp}.md`,
      filters: [
        { name: "Markdown", extensions: ["md"] },
        { name: "JSON", extensions: ["json"] },
      ],
    });
    if (!dest) return;
    setBusy("export");
    try {
      await api.exportVulnReport(report, dest, imageScan);
      setNotice(`Report saved to ${dest}`);
    } catch (err) {
      setError(String(err));
    } finally {
      setBusy(null);
    }
  };

  const missing = report?.ecosystems.filter((e) => !e.dbReady) ?? [];

  const imageShown = useMemo(() => {
    const q = imageQuery.trim().toLowerCase();
    const all = (imageScan?.findings ?? []).filter((f) => !imageSeverityOff.has(f.severity));
    if (!q) return all;
    return all.filter((f) =>
      [f.package, f.version, f.id, f.ecosystem, f.summary, f.severity, ...f.cves, ...f.aliases].some((t) =>
        t.toLowerCase().includes(q),
      ),
    );
  }, [imageScan, imageQuery, imageSeverityOff]);

  const shown = useMemo(() => {
    if (!report) return [] as VulnFinding[];
    const q = query.trim().toLowerCase();
    return report.findings.filter((f) => {
      if (!f.malware && severityOff.has(f.severity)) return false;
      if (runtimeOnly && f.dev === true) return false;
      if (onlyNew && !f.isNew) return false;
      if (ecoFilter !== "all" && f.ecosystem !== ecoFilter) return false;
      if (!q) return true;
      return [f.package, f.id, f.summary, ...f.cves].some((t) => t.toLowerCase().includes(q));
    });
  }, [report, severityOff, runtimeOnly, onlyNew, ecoFilter, query]);

  const toggleSeverity = (s: VulnSeverity) =>
    setSeverityOff((prev) => {
      const next = new Set(prev);
      if (next.has(s)) next.delete(s);
      else next.add(s);
      return next;
    });

  return (
    <div className="space-y-6">
      <header className="space-y-3">
        <div>
          <h2 className="text-2xl font-bold tracking-tight text-white">Dependency Scanner</h2>
          <p className="mt-1 max-w-3xl text-sm text-zinc-400">
            Reads the lockfiles of a project (Cargo, npm, pnpm, Yarn, pip, Poetry, Go, Maven, Gradle, NuGet, Composer,
            Bundler, pub, Mix and more) and checks every pinned version against an offline copy of the OSV vulnerability
            database. Your package list stays on this computer: only the database download goes online, when you start
            it, unless you tick the option to ask osv.dev directly.
          </p>
        </div>
        <div className="flex flex-wrap items-center gap-2">
          <button
            type="button"
            disabled={busy !== null}
            onClick={() => void pickFolder()}
            className="inline-flex items-center gap-2 rounded-xl border border-cyan-500/40 bg-cyan-500/10 px-4 py-2 text-xs font-semibold text-cyan-300 transition hover:bg-cyan-500/20 disabled:opacity-40"
          >
            {busy === "scan" ? (
              <Loader2 className="h-3.5 w-3.5 animate-spin" />
            ) : (
              <FolderSearch className="h-3.5 w-3.5" />
            )}
            Scan a project folder
          </button>
          <button
            type="button"
            disabled={busy !== null}
            onClick={() => setShowRemote((v) => !v)}
            className={`inline-flex items-center gap-2 rounded-xl border px-3.5 py-2 text-xs font-medium transition disabled:opacity-40 ${
              showRemote
                ? "border-cyan-500/50 bg-cyan-500/15 text-cyan-200"
                : "border-zinc-800 bg-zinc-900 text-zinc-300 hover:border-cyan-500/40 hover:text-white"
            }`}
          >
            <Globe className="h-3.5 w-3.5 text-cyan-400" />
            Scan Git repo
          </button>
          {report && (
            <>
              <button
                type="button"
                disabled={busy !== null}
                onClick={() => {
                  if (!root) return;
                  if (remoteProvider) {
                    void runRemoteScan(root, remoteBranch, online, remoteToken);
                  } else {
                    void runScan(root, online);
                  }
                }}
                className="inline-flex items-center gap-2 rounded-xl border border-zinc-800 bg-zinc-900 px-3.5 py-2 text-xs font-medium text-zinc-300 transition hover:border-cyan-500/40 hover:text-white disabled:opacity-40"
              >
                <RefreshCw
                  className={`h-3.5 w-3.5 text-cyan-400 ${busy === "scan" ? "animate-spin" : ""}`}
                />
                Scan again
              </button>
              <button
                type="button"
                disabled={busy !== null}
                onClick={() => void exportReport()}
                className="inline-flex items-center gap-2 rounded-xl border border-zinc-800 bg-zinc-900 px-3.5 py-2 text-xs font-medium text-zinc-300 transition hover:border-cyan-500/40 hover:text-white disabled:opacity-40"
              >
                <FileDown className="h-3.5 w-3.5 text-cyan-400" />
                Export report
              </button>
              {!remoteProvider && (
                <button
                  type="button"
                  onClick={() => void toggleWatch()}
                  title="Re-scan this project in the background and notify about new serious findings"
                  className={`inline-flex items-center gap-2 rounded-xl border px-3.5 py-2 text-xs font-medium transition disabled:opacity-40 ${
                    isWatched
                      ? "border-cyan-500/40 bg-cyan-500/10 text-cyan-300"
                      : "border-zinc-800 bg-zinc-900 text-zinc-300 hover:border-cyan-500/40 hover:text-white"
                  }`}
                >
                  {isWatched ? (
                    <EyeOff className="h-3.5 w-3.5 text-cyan-400" />
                  ) : (
                    <Eye className="h-3.5 w-3.5 text-cyan-400" />
                  )}
                  {isWatched ? "Stop watching" : "Watch project"}
                </button>
              )}
            </>
          )}
        </div>

        {showRemote && (
          <div className="rounded-2xl border border-cyan-500/30 bg-[#09090d] p-4 space-y-3">
            <div className="flex flex-wrap items-center justify-between gap-2">
              <div className="flex items-center gap-2 text-xs font-semibold text-cyan-300">
                <GitBranch className="h-3.5 w-3.5" />
                Scan Remote Repository (shallow clone, deleted immediately after scan)
              </div>
              <div className="flex items-center gap-1.5 text-[10px] text-zinc-400">
                {["GitHub", "GitLab", "Bitbucket", "Codeberg"].map((p) => (
                  <span key={p} className="rounded-md border border-zinc-800 bg-zinc-900 px-2 py-0.5">
                    {p}
                  </span>
                ))}
              </div>
            </div>
            <div className="grid grid-cols-1 gap-2 sm:grid-cols-6">
              <input
                type="text"
                value={remoteUrl}
                onChange={(e) => setRemoteUrl(e.target.value)}
                onKeyDown={(e) => {
                  if (e.key === "Enter" && remoteUrl.trim() && busy === null) {
                    void runRemoteScan(remoteUrl, remoteBranch, online, remoteToken);
                  }
                }}
                placeholder="https://github.com/owner/repo, git@gitlab.com:group/repo.git, codeberg.org/..."
                className="sm:col-span-3 rounded-xl border border-zinc-800 bg-zinc-950/80 px-3 py-2 text-xs text-zinc-100 placeholder:text-zinc-600 focus:border-cyan-500/50 focus:outline-none"
              />
              <input
                type="text"
                value={remoteBranch}
                onChange={(e) => setRemoteBranch(e.target.value)}
                placeholder="Branch (optional)"
                className="sm:col-span-1 rounded-xl border border-zinc-800 bg-zinc-950/80 px-3 py-2 text-xs text-zinc-100 placeholder:text-zinc-600 focus:border-cyan-500/50 focus:outline-none"
              />
              <input
                type="password"
                value={remoteToken}
                onChange={(e) => setRemoteToken(e.target.value)}
                placeholder="PAT / user:app_pw (private)"
                title="Optional Personal Access Token (or user:app_password for Bitbucket) kept in memory only for private repositories"
                className="sm:col-span-1 rounded-xl border border-zinc-800 bg-zinc-950/80 px-3 py-2 text-xs text-zinc-100 placeholder:text-zinc-600 focus:border-cyan-500/50 focus:outline-none"
              />
              <button
                type="button"
                disabled={busy !== null || !remoteUrl.trim()}
                onClick={() => void runRemoteScan(remoteUrl, remoteBranch, online, remoteToken)}
                className="sm:col-span-1 inline-flex items-center justify-center gap-1.5 rounded-xl bg-cyan-500 px-3 py-2 text-xs font-semibold text-zinc-950 hover:bg-cyan-400 disabled:opacity-40 cursor-pointer"
              >
                {busy === "scan" ? (
                  <Loader2 className="h-3.5 w-3.5 animate-spin" />
                ) : (
                  <Search className="h-3.5 w-3.5" />
                )}
                Scan Repo
              </button>
            </div>
          </div>
        )}

        <label className="flex max-w-3xl cursor-pointer items-start gap-2 text-xs text-zinc-400">
          <input
            type="checkbox"
            checked={online}
            onChange={(e) => setOnline(e.target.checked)}
            className="mt-0.5 accent-amber-400"
          />
          <span>
            Ask osv.dev instead of the offline databases.
            {online && (
              <span className="ml-1 text-amber-300">
                The names and versions of this project's packages will be sent to api.osv.dev. Nothing else leaves your
                computer.
              </span>
            )}
          </span>
        </label>
        {root && (
          <div className="flex items-center gap-2">
            {remoteProvider && (
              <span className="rounded-md border border-cyan-500/30 bg-cyan-500/10 px-2 py-0.5 text-[10px] font-semibold text-cyan-300">
                {remoteProvider}
              </span>
            )}
            <p className="truncate font-mono text-[11px] text-zinc-500">{root}</p>
          </div>
        )}
      </header>

      {error && (
        <div className="flex items-start gap-3 rounded-2xl border border-rose-500/40 bg-rose-500/10 p-4 text-sm text-rose-200">
          <ShieldAlert className="mt-0.5 h-5 w-5 shrink-0 text-rose-400" />
          <span>{error}</span>
        </div>
      )}
      {notice && (
        <div className="rounded-2xl border border-emerald-500/40 bg-emerald-500/10 p-4 text-sm text-emerald-200">
          {notice}
        </div>
      )}

      {/* Ecosystems found in the project that have no database yet */}
      {missing.length > 0 && (
        <section className="space-y-3 rounded-2xl border border-amber-500/30 bg-amber-500/5 p-5">
          <div className="flex items-start gap-3">
            <Database className="mt-0.5 h-5 w-5 shrink-0 text-amber-400" />
            <div className="min-w-0 flex-1">
              <h3 className="text-sm font-semibold text-amber-200">
                {missing.length === 1 ? "One ecosystem has" : `${missing.length} ecosystems have`} no vulnerability
                database yet
              </h3>
              <p className="mt-1 text-xs text-zinc-400">
                {missing.map((m) => `${m.label} (${m.packages} packages)`).join(", ")} could not be checked. Each
                database is downloaded once from osv.dev and kept on this computer; npm and PyPI are the largest and can
                take a few minutes.
              </p>
            </div>
          </div>
          <button
            type="button"
            disabled={busy !== null}
            onClick={() => void download(missing.map((m) => m.id))}
            className="inline-flex items-center gap-2 rounded-xl bg-amber-400 px-3.5 py-1.5 text-xs font-semibold text-black hover:bg-amber-300 disabled:opacity-40"
          >
            {busy === "download" ? (
              <Loader2 className="h-3.5 w-3.5 animate-spin" />
            ) : (
              <Download className="h-3.5 w-3.5" />
            )}
            Download {missing.map((m) => m.id).join(", ")}
          </button>
          {busy === "download" && <ProgressList progress={progress} />}
        </section>
      )}

      <nav className="flex flex-wrap items-center gap-2 border-b border-zinc-800/80 pb-3">
        {TABS.map((t) => {
          const count =
            t.id === "containers"
              ? images.length
              : t.id === "files"
                ? report?.files.length
                : t.id === "watched"
                  ? watched.length
                  : t.id === "results"
                    ? report?.findings.length
                    : undefined;
          return (
            <button key={t.id} type="button" onClick={() => setTab(t.id)} className={tabCls(tab === t.id)}>
              {t.icon}
              {t.label}
              {count !== undefined && (
                <span className="rounded-md bg-zinc-800/80 px-1.5 py-0.5 text-[10px] text-zinc-400">{count}</span>
              )}
            </button>
          );
        })}
      </nav>

      {tab === "results" && !report && (
        <p className="rounded-2xl border border-zinc-800 bg-[#09090d] p-8 text-center text-sm text-zinc-500">
          Choose a project folder to see its vulnerable dependencies here.
        </p>
      )}

      {tab === "results" && report && (
        <>
          {report.findings.length > 0 && (
            <div className="relative">
              <Search className="pointer-events-none absolute left-3.5 top-1/2 h-4 w-4 -translate-y-1/2 text-zinc-500" />
              <input
                value={query}
                onChange={(e) => setQuery(e.target.value)}
                placeholder="Search by package, CVE or description"
                className="w-full rounded-xl border border-zinc-800/80 bg-[#09090d] py-2.5 pl-10 pr-3.5 text-sm text-zinc-200 outline-none placeholder:text-zinc-600 focus:border-cyan-500/60"
              />
            </div>
          )}

          {/* Summary */}
          <section className="grid gap-3 sm:grid-cols-2 lg:grid-cols-4">
            <Stat label="Packages checked" value={report.packagesTotal} />
            <Stat
              label="Vulnerable packages"
              value={report.vulnerablePackages}
              tone={report.vulnerablePackages > 0 ? "bad" : "good"}
            />
            <Stat
              label="Critical + high"
              value={report.counts.critical + report.counts.high}
              tone={report.counts.critical + report.counts.high > 0 ? "bad" : "good"}
            />
            <Stat
              label="Malicious packages"
              value={report.counts.malware}
              tone={report.counts.malware > 0 ? "bad" : "good"}
            />
          </section>

          {(report.previousScan || report.online) && (
            <div className="flex flex-wrap items-center gap-2 text-xs text-zinc-400">
              {report.online && (
                <Badge className="border-amber-500/40 bg-amber-500/10 text-amber-300">via osv.dev</Badge>
              )}
              {report.previousScan ? (
                <span>
                  Since the scan of {when(report.previousScan)}:{" "}
                  <span className={report.newCount > 0 ? "font-semibold text-rose-300" : "text-zinc-300"}>
                    {report.newCount} new
                  </span>
                  {", "}
                  <span className={report.resolved > 0 ? "font-semibold text-emerald-300" : "text-zinc-300"}>
                    {report.resolved} resolved
                  </span>
                </span>
              ) : (
                <span>First scan of this folder: later scans will show what changed.</span>
              )}
            </div>
          )}

          {report.notes.length > 0 && (
            <ul className="space-y-1 rounded-2xl border border-zinc-800 bg-[#09090d] p-4 text-xs text-zinc-400">
              {report.notes.map((n) => (
                <li key={n}>• {n}</li>
              ))}
            </ul>
          )}

          {/* Findings */}
          {report.findings.length === 0 ? (
            <div className="flex items-start gap-3 rounded-2xl border border-emerald-500/30 bg-emerald-500/5 p-5">
              <ShieldCheck className="mt-0.5 h-5 w-5 shrink-0 text-emerald-400" />
              <div className="text-sm text-emerald-100">
                No known advisories for the {report.packagesTotal} versions pinned in {report.files.length} file
                {report.files.length === 1 ? "" : "s"}.
                <p className="mt-1 text-xs text-zinc-400">
                  That covers published advisories in the databases you downloaded. It does not mean the code is free of
                  flaws, and ranges without an exact version were not checked.
                </p>
              </div>
            </div>
          ) : (
            <section className="space-y-3 rounded-2xl border border-zinc-800 bg-[#09090d] p-5 shadow-xl">
              <div className="flex flex-wrap items-center gap-2">
                {SEVERITIES.map((s) => {
                  const n = report.findings.filter((f) => !f.malware && f.severity === s).length;
                  if (n === 0) return null;
                  const off = severityOff.has(s);
                  return (
                    <button
                      key={s}
                      type="button"
                      onClick={() => toggleSeverity(s)}
                      className={`rounded-md border px-2 py-0.5 text-[10px] font-bold uppercase transition ${
                        off ? "border-zinc-800 bg-transparent text-zinc-600 line-through" : SEVERITY_STYLE[s]
                      }`}
                    >
                      {s} {n}
                    </button>
                  );
                })}
                <Select
                  value={ecoFilter}
                  onChange={(e) => setEcoFilter(e.target.value)}
                  className="ml-auto rounded-lg border border-zinc-800 bg-black px-2.5 py-1 text-xs text-zinc-300 focus:border-cyan-500 focus:outline-none"
                >
                  <option value="all">All ecosystems</option>
                  {Array.from(new Set(report.findings.map((f) => f.ecosystem))).map((e) => (
                    <option key={e} value={e}>
                      {e}
                    </option>
                  ))}
                </Select>
                {report.previousScan && (
                  <label className="flex cursor-pointer items-center gap-2 text-xs text-zinc-400">
                    <input
                      type="checkbox"
                      checked={onlyNew}
                      onChange={(e) => setOnlyNew(e.target.checked)}
                      className="accent-cyan-400"
                    />
                    Only new
                  </label>
                )}
                <label className="flex cursor-pointer items-center gap-2 text-xs text-zinc-400">
                  <input
                    type="checkbox"
                    checked={runtimeOnly}
                    onChange={(e) => setRuntimeOnly(e.target.checked)}
                    className="accent-cyan-400"
                  />
                  Hide dev-only
                </label>
              </div>

              <div className="space-y-2">
                {shown.map((f) => (
                  <FindingCard key={`${f.ecosystem}:${f.package}:${f.version}:${f.id}`} f={f} />
                ))}
                {shown.length === 0 && (
                  <p className="py-4 text-center text-xs text-zinc-500">Nothing matches these filters.</p>
                )}
              </div>
            </section>
          )}
        </>
      )}

      {tab === "containers" && (
        <Panel>
          <p className="mb-3 text-xs text-zinc-400">
            The normal scan already reads every Dockerfile: packages installed in RUN lines at a pinned version and the
            Go standard library of a golang:X.Y.Z base image are checked against OSV and show up under Results. To look
            inside an image, use the built-in scanner (needs Docker): it exports the image, reads its Debian, Ubuntu or
            Alpine package list and compares it with the OSV advisories of that release. Trivy or Grype, if installed,
            cover more (RPM distributions and language packages). Either way the image is pulled, so it only runs when
            you press the button.
          </p>
          <div className="mb-4 flex flex-wrap items-center gap-2 text-xs">
            {tools.map((t) => (
              <Badge
                key={t.name}
                className={
                  t.path
                    ? "border-emerald-500/40 bg-emerald-500/10 text-emerald-300"
                    : "border-zinc-700 bg-zinc-800/40 text-zinc-500"
                }
              >
                {t.name === "builtin" ? "built-in (Docker)" : t.name} {t.path ? "found" : "not installed"}
              </Badge>
            ))}
            {tools.every((t) => !t.path) && (
              <span className="text-zinc-500">
                Install Docker for the built-in scanner, or Trivy / Grype. Without one you still get the reference
                checks below.
              </span>
            )}
          </div>

          {!root ? (
            <p className="py-6 text-center text-sm text-zinc-500">
              Scan a project folder to look for compose files and Dockerfiles.
            </p>
          ) : images.length === 0 ? (
            <p className="py-6 text-center text-sm text-zinc-500">
              No images found in docker-compose files or Dockerfiles.
            </p>
          ) : (
            <>
              <div className="space-y-1.5">
                {images.map((i) => {
                  const result = imageScan?.results.find((x) => x.reference === i.reference);
                  return (
                    <label
                      key={i.reference}
                      className="flex cursor-pointer items-start gap-3 rounded-lg border border-zinc-800/80 bg-black/60 px-3 py-2 text-xs"
                    >
                      <input
                        type="checkbox"
                        checked={picked.has(i.reference)}
                        onChange={() =>
                          setPicked((prev) => {
                            const next = new Set(prev);
                            if (next.has(i.reference)) next.delete(i.reference);
                            else next.add(i.reference);
                            return next;
                          })
                        }
                        className="mt-0.5 accent-cyan-400"
                      />
                      <div className="min-w-0 flex-1">
                        <div className="flex flex-wrap items-center gap-2">
                          <span className="break-all font-mono font-semibold text-zinc-100">{i.reference}</span>
                          {result && (
                            <Badge
                              className={
                                !result.ok
                                  ? "border-rose-500/40 bg-rose-500/10 text-rose-300"
                                  : result.findings > 0
                                    ? "border-amber-500/40 bg-amber-500/10 text-amber-300"
                                    : "border-emerald-500/40 bg-emerald-500/10 text-emerald-300"
                              }
                            >
                              {result.ok ? `${result.findings} findings` : "failed"}
                            </Badge>
                          )}
                        </div>
                        <p className="mt-0.5 text-zinc-500">{i.sources.join(" · ")}</p>
                        {i.hygiene.map((h) => (
                          <p key={h} className="mt-0.5 text-amber-300/90">
                            {h}
                          </p>
                        ))}
                        {result?.ok && result.detail && <p className="mt-0.5 text-zinc-400">{result.detail}</p>}
                        {result && !result.ok && result.error && <p className="mt-0.5 text-rose-300">{result.error}</p>}
                      </div>
                    </label>
                  );
                })}
              </div>
              {imageNotes.length > 0 && (
                <ul className="mt-3 space-y-1 text-xs text-zinc-500">
                  {imageNotes.map((n) => (
                    <li key={n}>• {n}</li>
                  ))}
                </ul>
              )}
              {tools.some((t) => t.path) && (
                <div className="mt-4 flex flex-wrap items-center gap-3">
                  <Select
                    value={engine}
                    onChange={(e) => setEngine(e.target.value)}
                    className="rounded-lg border border-zinc-800 bg-black px-2.5 py-1.5 text-xs text-zinc-300 focus:border-cyan-500 focus:outline-none"
                  >
                    {tools
                      .filter((t) => t.path)
                      .map((t) => (
                        <option key={t.name} value={t.name}>
                          {t.name === "builtin" ? "Built-in (OSV)" : t.name}
                        </option>
                      ))}
                  </Select>
                  <button
                    type="button"
                    disabled={busy !== null || picked.size === 0}
                    onClick={() => void scanImages()}
                    className="inline-flex items-center gap-2 rounded-xl border border-cyan-500/40 bg-cyan-500/10 px-3.5 py-1.5 text-xs font-semibold text-cyan-300 hover:bg-cyan-500/20 disabled:opacity-40"
                  >
                    {busy === "scan" ? (
                      <Loader2 className="h-3.5 w-3.5 animate-spin" />
                    ) : (
                      <Container className="h-3.5 w-3.5" />
                    )}
                    Scan {picked.size} image{picked.size === 1 ? "" : "s"}
                  </button>
                  <span className="text-xs text-zinc-500">
                    Images are pulled from their registries when Docker does not have them yet. Large images take
                    minutes.
                  </span>
                  {engine === "builtin" &&
                    dbs.some((d) => ["Debian", "Ubuntu", "Alpine"].includes(d.id) && !d.ready) && (
                      <button
                        type="button"
                        disabled={busy !== null}
                        onClick={() =>
                          void download(
                            dbs
                              .filter((d) => ["Debian", "Ubuntu", "Alpine"].includes(d.id) && !d.ready)
                              .map((d) => d.id),
                          )
                        }
                        className="inline-flex items-center gap-1.5 rounded-lg border border-amber-500/40 bg-amber-500/10 px-2.5 py-1 text-xs font-semibold text-amber-300 hover:bg-amber-500/20 disabled:opacity-40"
                      >
                        <Download className="h-3 w-3" /> Download OS databases
                      </button>
                    )}
                </div>
              )}
            </>
          )}

          {imageScan && imageScan.findings.length > 0 && (
            <div className="mt-5 space-y-3">
              <div className="relative">
                <Search className="pointer-events-none absolute left-3.5 top-1/2 h-4 w-4 -translate-y-1/2 text-zinc-500" />
                <input
                  value={imageQuery}
                  onChange={(e) => setImageQuery(e.target.value)}
                  placeholder={`Search ${imageScan.findings.length} findings by package, CVE, image or text`}
                  className="w-full rounded-xl border border-zinc-800/80 bg-black py-2.5 pl-10 pr-3.5 text-sm text-zinc-200 outline-none placeholder:text-zinc-600 focus:border-cyan-500/60"
                />
              </div>
              <div className="flex flex-wrap items-center gap-2">
                {SEVERITIES.map((sev) => {
                  const n = imageScan.findings.filter((f) => f.severity === sev).length;
                  if (n === 0) return null;
                  const off = imageSeverityOff.has(sev);
                  return (
                    <button
                      key={sev}
                      type="button"
                      onClick={() =>
                        setImageSeverityOff((prev) => {
                          const next = new Set(prev);
                          if (next.has(sev)) next.delete(sev);
                          else next.add(sev);
                          return next;
                        })
                      }
                      className={`rounded-md border px-2 py-0.5 text-[10px] font-bold uppercase transition ${
                        off ? "border-zinc-800 bg-transparent text-zinc-600 line-through" : SEVERITY_STYLE[sev]
                      }`}
                    >
                      {sev} {n}
                    </button>
                  );
                })}
                <span className="ml-auto text-xs text-zinc-500">
                  Showing {imageShown.length} of {imageScan.findings.length}
                </span>
              </div>
              {imageShown.map((f) => (
                <FindingCard key={`${f.ecosystem}:${f.package}:${f.version}:${f.id}`} f={f} />
              ))}
              {imageShown.length === 0 && (
                <p className="py-4 text-center text-xs text-zinc-500">Nothing matches this search.</p>
              )}
            </div>
          )}
          {imageScan && imageScan.findings.length === 0 && imageScan.results.every((x) => x.ok) && (
            <p className="mt-5 rounded-xl border border-emerald-500/30 bg-emerald-500/5 p-4 text-sm text-emerald-100">
              {imageScan.engine} found no known vulnerabilities in the selected images.
            </p>
          )}
        </Panel>
      )}

      {tab === "files" && !report && (
        <p className="p-6 text-center text-sm text-zinc-500">Scan a project to see the files that were read.</p>
      )}
      {tab === "files" && report && (
        <Panel>
          <div className="space-y-1.5">
            {report.files.map((f) => (
              <div
                key={f.path}
                className="flex flex-wrap items-center justify-between gap-2 rounded-lg border border-zinc-800/80 bg-black/60 px-3 py-2 text-xs"
              >
                <span className="min-w-0 truncate font-mono text-zinc-300">{f.path}</span>
                <span className="text-zinc-500">
                  {f.kind} · {f.packages} packages
                  {f.devPackages > 0 ? ` (${f.devPackages} dev)` : ""}
                  {f.skipped > 0 ? ` · ${f.skipped} unpinned` : ""}
                </span>
              </div>
            ))}
          </div>
        </Panel>
      )}

      {tab === "watched" && (
        <Panel>
          <p className="mb-3 text-xs text-zinc-400">
            While YeCrypt is running, watched projects are re-scanned every few hours against the databases already on
            this computer, with no network use. You get a notification when a scan finds new critical or high advisories
            or a malicious package. The notification never names the project or the package.
          </p>
          {watched.length === 0 ? (
            <p className="text-xs text-zinc-500">Scan a project and press "Watch project" to add it here.</p>
          ) : (
            <div className="space-y-1.5">
              {watched.map((w) => (
                <div
                  key={w.root}
                  className="flex flex-wrap items-center justify-between gap-2 rounded-lg border border-zinc-800/80 bg-black/60 px-3 py-2 text-xs"
                >
                  <div className="min-w-0">
                    <p className="truncate font-mono text-zinc-300">{w.root}</p>
                    <p className="text-zinc-500">
                      {w.lastError
                        ? `Could not scan: ${w.lastError}`
                        : w.lastChecked
                          ? `${w.vulnerablePackages} vulnerable packages, ${w.newFindings} new · checked ${when(w.lastChecked)}`
                          : "Not checked yet"}
                    </p>
                  </div>
                  <button
                    type="button"
                    onClick={async () => {
                      try {
                        setWatched(await api.deleteVulnWatch(w.root));
                      } catch (err) {
                        setError(String(err));
                      }
                    }}
                    className="rounded-lg border border-zinc-800 px-2 py-1 text-zinc-400 hover:text-rose-300"
                  >
                    <Trash2 className="h-3 w-3" />
                  </button>
                </div>
              ))}
              <button
                type="button"
                disabled={busy !== null}
                onClick={() => void checkWatched()}
                className="mt-2 rounded-lg border border-cyan-500/40 bg-cyan-500/10 px-3 py-1.5 text-xs font-semibold text-cyan-300 hover:bg-cyan-500/20 disabled:opacity-40"
              >
                Check now
              </button>
            </div>
          )}
        </Panel>
      )}

      {tab === "databases" && (
        <Panel>
          <p className="mb-3 text-xs text-zinc-400">
            Downloaded from osv.dev (GitHub advisories, RustSec, PyPA, Go and others) and stored on this computer.
            Update them from time to time: new advisories appear daily.
          </p>
          <div className="space-y-1.5">
            {dbs.map((d) => {
              const p = progress[d.id];
              const working = busy === "download" && p && p.stage !== "done" && p.stage !== "error";
              return (
                <div
                  key={d.id}
                  className="flex flex-wrap items-center justify-between gap-3 rounded-lg border border-zinc-800/80 bg-black/60 px-3 py-2 text-xs"
                >
                  <div className="min-w-0">
                    <span className="font-semibold text-zinc-200">{d.label}</span>
                    <span className="ml-2 text-zinc-500">
                      {d.ready
                        ? `${d.advisories.toLocaleString()} advisories · ${formatBytes(d.bytes)} · ${when(d.updated)}`
                        : "not downloaded"}
                    </span>
                    {working && (
                      <span className="ml-2 text-cyan-300">
                        {p.stage === "downloading"
                          ? `downloading ${p.percent}% (${p.detail})`
                          : `indexing… ${p.detail}`}
                      </span>
                    )}
                  </div>
                  <div className="flex gap-2">
                    <button
                      type="button"
                      disabled={busy !== null}
                      onClick={() => void download([d.id])}
                      className="inline-flex items-center gap-1 rounded-lg border border-cyan-500/40 bg-cyan-500/10 px-2.5 py-1 font-semibold text-cyan-300 hover:bg-cyan-500/20 disabled:opacity-40"
                    >
                      <Download className="h-3 w-3" /> {d.ready ? "Update" : "Download"}
                    </button>
                    {d.ready && (
                      <button
                        type="button"
                        disabled={busy !== null}
                        onClick={() => void removeDb(d.id)}
                        title="Delete this database"
                        className="rounded-lg border border-zinc-800 px-2 py-1 text-zinc-400 hover:text-rose-300 disabled:opacity-40"
                      >
                        <Trash2 className="h-3 w-3" />
                      </button>
                    )}
                  </div>
                </div>
              );
            })}
          </div>
        </Panel>
      )}

      {tab === "coverage" && (
        <Panel>
          <p className="mb-3 text-xs text-zinc-400">
            A scan needs two things: a file with exact versions, and a public advisory database for that package
            manager. Where either is missing the language is listed honestly as not covered, so a clean result is never
            read as a safe one.
          </p>
          <div className="grid gap-1.5 md:grid-cols-2">
            {coverage.map((c) => {
              const st = COVERAGE_STYLE[c.status];
              return (
                <div
                  key={c.language}
                  className="flex items-start justify-between gap-3 rounded-lg border border-zinc-800/80 bg-black/60 px-3 py-2 text-xs"
                >
                  <div className="min-w-0">
                    <p className="font-semibold text-zinc-200">{c.language}</p>
                    <p className="text-zinc-500">{c.managers}</p>
                    <p className="mt-0.5 text-[11px] text-zinc-600">{c.note}</p>
                  </div>
                  <Badge className={st.cls}>{st.label}</Badge>
                </div>
              );
            })}
          </div>
        </Panel>
      )}
    </div>
  );
}

function Stat({ label, value, tone }: { label: string; value: number; tone?: "good" | "bad" }) {
  const color = tone === "bad" ? "text-rose-300" : tone === "good" ? "text-emerald-300" : "text-white";
  return (
    <div className="rounded-2xl border border-zinc-800 bg-[#09090d] p-4">
      <p className="text-[11px] uppercase tracking-wider text-zinc-500">{label}</p>
      <p className={`mt-1 text-2xl font-bold tabular-nums ${color}`}>{value.toLocaleString()}</p>
    </div>
  );
}

function Panel({ children }: { children: React.ReactNode }) {
  return <section className="rounded-2xl border border-zinc-800 bg-[#09090d] p-5">{children}</section>;
}

function ProgressList({ progress }: { progress: Record<string, VulnDbProgress> }) {
  const items = Object.values(progress);
  if (items.length === 0) return null;
  return (
    <div className="space-y-1 text-xs text-zinc-400">
      {items.map((p) => (
        <div key={p.ecosystem} className="flex items-center gap-2">
          <span className="w-24 font-mono text-zinc-300">{p.ecosystem}</span>
          <div className="h-1.5 flex-1 overflow-hidden rounded-full bg-zinc-800">
            <div
              className="h-full bg-amber-400 transition-all"
              style={{ width: `${p.stage === "done" ? 100 : p.percent}%` }}
            />
          </div>
          <span className="w-40 truncate text-right">
            {p.stage === "error"
              ? "failed"
              : p.stage === "done"
                ? "done"
                : p.stage === "indexing"
                  ? "indexing…"
                  : `${p.percent}%`}
          </span>
        </div>
      ))}
    </div>
  );
}

function FindingCard({ f }: { f: VulnFinding }) {
  const [open, setOpen] = useState(false);
  return (
    <div
      className={`rounded-xl border p-3.5 ${f.malware ? "border-fuchsia-500/40 bg-fuchsia-500/5" : "border-zinc-800/80 bg-black/70"}`}
    >
      <div className="flex flex-wrap items-center gap-2">
        {f.malware ? (
          <Badge className="border-fuchsia-500/50 bg-fuchsia-500/15 text-fuchsia-300">
            <span className="inline-flex items-center gap-1">
              <Skull className="h-3 w-3" /> Malware
            </span>
          </Badge>
        ) : (
          <Badge className={SEVERITY_STYLE[f.severity]}>
            {f.severity}
            {f.cvss != null ? ` ${f.cvss.toFixed(1)}` : ""}
          </Badge>
        )}
        <span className="font-mono text-xs font-semibold text-white">
          {f.package}
          <span className="text-zinc-500">@</span>
          {f.version}
        </span>
        {f.isNew && <Badge className="border-cyan-500/50 bg-cyan-500/15 text-cyan-300">New</Badge>}
        <span className="rounded border border-zinc-700 px-1.5 py-0.5 text-[10px] text-zinc-400">{f.ecosystem}</span>
        {f.dev === true && (
          <span className="rounded border border-zinc-700 px-1.5 py-0.5 text-[10px] text-zinc-400">dev only</span>
        )}
        {f.dev === false && (
          <span className="rounded border border-cyan-500/30 px-1.5 py-0.5 text-[10px] text-cyan-300">runtime</span>
        )}
        <span className="ml-auto text-right font-mono text-[11px] text-zinc-500">
          {f.cves.length > 0 ? f.cves.join(", ") : f.id}
        </span>
      </div>
      {f.summary && <p className="mt-1.5 text-xs text-zinc-300">{f.summary}</p>}
      <div className="mt-2 flex flex-wrap items-center gap-x-4 gap-y-1 text-[11px]">
        {f.fixedIn.length > 0 ? (
          <span className="text-emerald-300">Fixed in {f.fixedIn.slice(0, 4).join(", ")}</span>
        ) : (
          <span className="text-amber-300">{f.malware ? "Remove this package" : "No fixed version listed"}</span>
        )}
        <button type="button" onClick={() => setOpen((v) => !v)} className="text-zinc-500 hover:text-zinc-300">
          {open ? "Hide details" : "Details"}
        </button>
      </div>
      {open && <FindingDetails f={f} />}
    </div>
  );
}

const CVSS_LABELS: Record<string, Record<string, string>> = {
  AV: { N: "Network", A: "Adjacent network", L: "Local", P: "Physical" },
  AC: { L: "Low complexity", H: "High complexity" },
  PR: { N: "No privileges needed", L: "Low privileges", H: "High privileges" },
  UI: { N: "No user interaction", R: "User interaction needed" },
  S: { U: "Scope unchanged", C: "Scope changed" },
  C: { N: "No confidentiality impact", L: "Low confidentiality impact", H: "High confidentiality impact" },
  I: { N: "No integrity impact", L: "Low integrity impact", H: "High integrity impact" },
  A: { N: "No availability impact", L: "Low availability impact", H: "High availability impact" },
};

/** `CVSS:3.1/AV:N/AC:L/...` as plain phrases. Anything unfamiliar is left out. */
function explainVector(vector: string): string[] {
  if (!vector.startsWith("CVSS:3")) return [];
  return vector
    .split("/")
    .slice(1)
    .map((part) => {
      const [k, v] = part.split(":");
      return CVSS_LABELS[k]?.[v];
    })
    .filter((x): x is string => !!x);
}

function advisoryUrl(id: string): string | null {
  if (/^CVE-\d{4}-\d{4,}$/.test(id)) return `https://nvd.nist.gov/vuln/detail/${id}`;
  if (/^GHSA(-[a-z0-9]{4}){3}$/.test(id)) return `https://github.com/advisories/${id}`;
  if (/^[A-Za-z0-9._:-]{3,80}$/.test(id)) return `https://osv.dev/vulnerability/${id}`;
  return null;
}

function day(iso: string): string {
  const d = new Date(iso);
  return iso && !Number.isNaN(d.getTime()) ? d.toLocaleDateString() : "";
}

function host(url: string): string {
  try {
    return new URL(url).hostname.replace(/^www\./, "");
  } catch {
    return url;
  }
}

function Row({ label, children }: { label: string; children: React.ReactNode }) {
  return (
    <div className="grid gap-1 sm:grid-cols-[110px_1fr]">
      <span className="text-zinc-500">{label}</span>
      <div className="min-w-0 text-zinc-300">{children}</div>
    </div>
  );
}

function LinkButton({ url, children }: { url: string; children: React.ReactNode }) {
  return (
    <button
      type="button"
      onClick={() => void api.openExternalUrl(url).catch(() => {})}
      title={url}
      className="rounded-md border border-zinc-800 bg-black px-2 py-0.5 font-mono text-[11px] text-cyan-300 hover:border-cyan-500/40"
    >
      {children}
    </button>
  );
}

function FindingDetails({ f }: { f: VulnFinding }) {
  const [full, setFull] = useState<VulnAdvisoryDetail | null>(null);
  const [loading, setLoading] = useState(false);
  const [err, setErr] = useState<string | null>(null);
  const ids = [f.id, ...f.cves, ...f.aliases].filter((v, i, a) => a.indexOf(v) === i);
  const phrases = explainVector(f.vector);

  const load = async () => {
    setLoading(true);
    setErr(null);
    try {
      setFull(await api.vulnAdvisoryDetail(f.id));
    } catch (e) {
      setErr(String(e));
    } finally {
      setLoading(false);
    }
  };

  return (
    <div className="mt-2 space-y-2.5 rounded-lg border border-zinc-800 bg-zinc-950 p-3 text-[11px]">
      <Row label="Identifiers">
        <div className="flex flex-wrap gap-1.5">
          {ids.map((id) => {
            const url = advisoryUrl(id);
            return url ? (
              <LinkButton key={id} url={url}>
                {id}
              </LinkButton>
            ) : (
              <span key={id} className="font-mono">
                {id}
              </span>
            );
          })}
        </div>
      </Row>
      {f.published && day(f.published) && <Row label="Published">{day(f.published)}</Row>}
      {(f.cvss != null || f.vector) && (
        <Row label="CVSS">
          <span className="font-semibold text-zinc-100">{f.cvss != null ? f.cvss.toFixed(1) : "n/a"}</span>
          {f.vector && <span className="ml-2 break-all font-mono text-zinc-500">{f.vector}</span>}
          {phrases.length > 0 && <p className="mt-1 text-zinc-400">{phrases.join(" · ")}</p>}
        </Row>
      )}
      {f.cwes.length > 0 && (
        <Row label="Weakness">
          <div className="flex flex-wrap gap-1.5">
            {f.cwes.map((c) => (
              <LinkButton key={c} url={`https://cwe.mitre.org/data/definitions/${c.replace(/\D/g, "")}.html`}>
                {c}
              </LinkButton>
            ))}
          </div>
        </Row>
      )}
      <Row label="Affected">
        <span className="font-mono">
          {f.package}@{f.version}
        </span>
        {f.fixedIn.length > 0 && <span className="ml-2 text-emerald-300">upgrade to {f.fixedIn.join(" or ")}</span>}
      </Row>
      <Row label="Found in">
        <span className="font-mono">{f.files.join(", ")}</span>
      </Row>
      {f.references.length > 0 && (
        <Row label="References">
          <div className="flex flex-wrap gap-1.5">
            {f.references.map((r) => (
              <LinkButton key={r.url} url={r.url}>
                {r.kind.toLowerCase()} · {host(r.url)}
              </LinkButton>
            ))}
          </div>
        </Row>
      )}

      <div className="border-t border-zinc-800 pt-2.5">
        {!full ? (
          <div className="flex flex-wrap items-center gap-3">
            <button
              type="button"
              disabled={loading}
              onClick={() => void load()}
              className="inline-flex items-center gap-1.5 rounded-lg border border-cyan-500/40 bg-cyan-500/10 px-2.5 py-1 font-semibold text-cyan-300 hover:bg-cyan-500/20 disabled:opacity-40"
            >
              {loading && <Loader2 className="h-3 w-3 animate-spin" />}
              Load full description
            </button>
            <span className="text-zinc-500">Contacts api.osv.dev with the advisory id only.</span>
            {err && <span className="text-rose-300">{err}</span>}
          </div>
        ) : (
          <div className="space-y-2">
            {full.withdrawn && <p className="text-amber-300">This advisory was withdrawn on {day(full.withdrawn)}.</p>}
            {full.details ? (
              <pre className="max-h-72 overflow-auto whitespace-pre-wrap wrap-break-word rounded-lg border border-zinc-800 bg-black p-3 font-sans text-xs leading-relaxed text-zinc-300">
                {full.details}
              </pre>
            ) : (
              <p className="text-zinc-500">The advisory has no long description.</p>
            )}
            <div className="flex flex-wrap gap-x-4 gap-y-1 text-zinc-500">
              {full.modified && day(full.modified) && <span>Updated {day(full.modified)}</span>}
              {full.credits.length > 0 && <span>Credit: {full.credits.join(", ")}</span>}
              {full.related.length > 0 && <span>Related: {full.related.join(", ")}</span>}
              {full.packages.length > 1 && (
                <span>
                  Also affects:{" "}
                  {full.packages
                    .map(([e, n]) => `${n} (${e})`)
                    .filter((x) => !x.startsWith(f.package))
                    .slice(0, 6)
                    .join(", ")}
                </span>
              )}
            </div>
          </div>
        )}
      </div>
    </div>
  );
}
