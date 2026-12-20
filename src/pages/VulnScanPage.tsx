import { useCallback, useEffect, useMemo, useState } from "react";
import { open, save } from "@tauri-apps/plugin-dialog";
import {
  ChevronDown,
  ChevronRight,
  Database,
  Download,
  FileDown,
  FolderSearch,
  Loader2,
  PackageSearch,
  ShieldAlert,
  ShieldCheck,
  Skull,
  Trash2,
} from "lucide-react";
import { api, formatBytes } from "../lib/tauri";
import { useAutoDismiss } from "../lib/useAutoDismiss";
import type {
  LanguageCoverage,
  VulnDbProgress,
  VulnDbStatus,
  VulnFinding,
  VulnReport,
  VulnSeverity,
} from "../types/crypto";

const SEVERITIES: VulnSeverity[] = ["critical", "high", "moderate", "low", "unknown"];

const SEVERITY_STYLE: Record<VulnSeverity, string> = {
  critical: "border-rose-500/40 bg-rose-500/15 text-rose-300",
  high: "border-orange-500/40 bg-orange-500/15 text-orange-300",
  moderate: "border-amber-500/40 bg-amber-500/15 text-amber-300",
  low: "border-sky-500/40 bg-sky-500/15 text-sky-300",
  unknown: "border-zinc-600/60 bg-zinc-700/20 text-zinc-300",
};

const COVERAGE_STYLE: Record<LanguageCoverage["status"], { label: string; cls: string }> = {
  scanned: { label: "Scanned", cls: "border-emerald-500/40 bg-emerald-500/10 text-emerald-300" },
  partial: { label: "Direct only", cls: "border-amber-500/40 bg-amber-500/10 text-amber-300" },
  none: { label: "No feed", cls: "border-zinc-700 bg-zinc-800/40 text-zinc-400" },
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
  const [showDbs, setShowDbs] = useState(false);
  const [showCoverage, setShowCoverage] = useState(false);
  const [showFiles, setShowFiles] = useState(false);
  const [severityOff, setSeverityOff] = useState<Set<VulnSeverity>>(new Set());
  const [runtimeOnly, setRuntimeOnly] = useState(false);
  const [query, setQuery] = useState("");
  useAutoDismiss(error, () => setError(null), 9000);
  useAutoDismiss(notice, () => setNotice(null), 6000);

  useEffect(() => {
    api.vulnDbStatus().then(setDbs).catch(() => {});
    api.vulnCoverage().then(setCoverage).catch(() => {});
    let unlisten: (() => void) | undefined;
    api.onVulnDbProgress((p) => setProgress((prev) => ({ ...prev, [p.ecosystem]: p }))).then((fn) => {
      unlisten = fn;
    });
    return () => unlisten?.();
  }, []);

  const runScan = useCallback(async (dir: string) => {
    setBusy("scan");
    setError(null);
    try {
      const r = await api.vulnScanProject(dir);
      setReport(r);
      setDbs(await api.vulnDbStatus());
    } catch (err) {
      setError(String(err));
    } finally {
      setBusy(null);
    }
  }, []);

  const pickFolder = async () => {
    const chosen = await open({ directory: true, multiple: false, title: "Scan a project's dependencies" });
    if (!chosen || Array.isArray(chosen)) return;
    setRoot(chosen);
    setReport(null);
    await runScan(chosen);
  };

  const download = async (ids: string[]) => {
    if (ids.length === 0) return;
    setBusy("download");
    setError(null);
    setProgress({});
    try {
      setDbs(await api.downloadVulnDb(ids));
      setNotice("Vulnerability database updated.");
      if (root) await runScan(root);
    } catch (err) {
      setError(String(err));
    } finally {
      setBusy(null);
    }
  };

  const removeDb = async (id: string) => {
    try {
      setDbs(await api.removeVulnDb(id));
      if (root) await runScan(root);
    } catch (err) {
      setError(String(err));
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
      await api.exportVulnReport(report, dest);
      setNotice(`Report saved to ${dest}`);
    } catch (err) {
      setError(String(err));
    } finally {
      setBusy(null);
    }
  };

  const missing = report?.ecosystems.filter((e) => !e.dbReady) ?? [];

  const shown = useMemo(() => {
    if (!report) return [] as VulnFinding[];
    const q = query.trim().toLowerCase();
    return report.findings.filter((f) => {
      if (!f.malware && severityOff.has(f.severity)) return false;
      if (runtimeOnly && f.dev === true) return false;
      if (!q) return true;
      return [f.package, f.id, f.summary, ...f.cves].some((t) => t.toLowerCase().includes(q));
    });
  }, [report, severityOff, runtimeOnly, query]);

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
            database. Your package list never leaves this computer; only the database download goes online, and only when
            you start it.
          </p>
        </div>
        <div className="flex flex-wrap items-center gap-2">
          <button
            type="button"
            disabled={busy !== null}
            onClick={() => void pickFolder()}
            className="inline-flex items-center gap-2 rounded-xl border border-cyan-500/40 bg-cyan-500/10 px-4 py-2 text-xs font-semibold text-cyan-300 transition hover:bg-cyan-500/20 disabled:opacity-40"
          >
            {busy === "scan" ? <Loader2 className="h-3.5 w-3.5 animate-spin" /> : <FolderSearch className="h-3.5 w-3.5" />}
            Scan a project folder
          </button>
          {report && (
            <>
              <button
                type="button"
                disabled={busy !== null}
                onClick={() => root && void runScan(root)}
                className="rounded-xl border border-zinc-800 bg-zinc-900 px-3 py-2 text-xs text-zinc-300 hover:text-white disabled:opacity-40"
              >
                Scan again
              </button>
              <button
                type="button"
                disabled={busy !== null}
                onClick={() => void exportReport()}
                className="inline-flex items-center gap-1.5 rounded-xl border border-zinc-800 bg-zinc-900 px-3 py-2 text-xs text-zinc-300 hover:text-white disabled:opacity-40"
              >
                <FileDown className="h-3.5 w-3.5" /> Export report
              </button>
            </>
          )}
        </div>
        {root && <p className="truncate font-mono text-[11px] text-zinc-500">{root}</p>}
      </header>

      {error && (
        <div className="flex items-start gap-3 rounded-2xl border border-rose-500/40 bg-rose-500/10 p-4 text-sm text-rose-200">
          <ShieldAlert className="mt-0.5 h-5 w-5 shrink-0 text-rose-400" />
          <span>{error}</span>
        </div>
      )}
      {notice && (
        <div className="rounded-2xl border border-emerald-500/40 bg-emerald-500/10 p-4 text-sm text-emerald-200">{notice}</div>
      )}

      {/* Ecosystems found in the project that have no database yet */}
      {missing.length > 0 && (
        <section className="space-y-3 rounded-2xl border border-amber-500/30 bg-amber-500/5 p-5">
          <div className="flex items-start gap-3">
            <Database className="mt-0.5 h-5 w-5 shrink-0 text-amber-400" />
            <div className="min-w-0 flex-1">
              <h3 className="text-sm font-semibold text-amber-200">
                {missing.length === 1 ? "One ecosystem has" : `${missing.length} ecosystems have`} no vulnerability database yet
              </h3>
              <p className="mt-1 text-xs text-zinc-400">
                {missing.map((m) => `${m.label} (${m.packages} packages)`).join(", ")} could not be checked. Each database is
                downloaded once from osv.dev and kept on this computer; npm and PyPI are the largest and can take a few
                minutes.
              </p>
            </div>
          </div>
          <button
            type="button"
            disabled={busy !== null}
            onClick={() => void download(missing.map((m) => m.id))}
            className="inline-flex items-center gap-2 rounded-xl bg-amber-400 px-3.5 py-1.5 text-xs font-semibold text-black hover:bg-amber-300 disabled:opacity-40"
          >
            {busy === "download" ? <Loader2 className="h-3.5 w-3.5 animate-spin" /> : <Download className="h-3.5 w-3.5" />}
            Download {missing.map((m) => m.id).join(", ")}
          </button>
          {busy === "download" && <ProgressList progress={progress} />}
        </section>
      )}

      {report && (
        <>
          {/* Summary */}
          <section className="grid gap-3 sm:grid-cols-2 lg:grid-cols-4">
            <Stat label="Packages checked" value={report.packagesTotal} />
            <Stat label="Vulnerable packages" value={report.vulnerablePackages} tone={report.vulnerablePackages > 0 ? "bad" : "good"} />
            <Stat label="Critical + high" value={report.counts.critical + report.counts.high} tone={report.counts.critical + report.counts.high > 0 ? "bad" : "good"} />
            <Stat label="Malicious packages" value={report.counts.malware} tone={report.counts.malware > 0 ? "bad" : "good"} />
          </section>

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
                <h3 className="mr-2 text-sm font-semibold uppercase tracking-wider text-zinc-300">
                  Findings ({shown.length}
                  {shown.length !== report.findings.length ? ` of ${report.findings.length}` : ""})
                </h3>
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
                <label className="ml-auto flex cursor-pointer items-center gap-2 text-xs text-zinc-400">
                  <input
                    type="checkbox"
                    checked={runtimeOnly}
                    onChange={(e) => setRuntimeOnly(e.target.checked)}
                    className="accent-cyan-400"
                  />
                  Hide dev-only
                </label>
                <input
                  value={query}
                  onChange={(e) => setQuery(e.target.value)}
                  placeholder="Filter by package, CVE or text"
                  className="w-56 rounded-lg border border-zinc-800 bg-black px-2.5 py-1 text-xs text-zinc-200 outline-none focus:border-cyan-500/60"
                />
              </div>

              <div className="space-y-2">
                {shown.map((f) => (
                  <FindingCard key={`${f.ecosystem}:${f.package}:${f.version}:${f.id}`} f={f} />
                ))}
                {shown.length === 0 && <p className="py-4 text-center text-xs text-zinc-500">Nothing matches these filters.</p>}
              </div>
            </section>
          )}

          {/* Files */}
          <Collapsible open={showFiles} onToggle={() => setShowFiles((v) => !v)} title={`Files read (${report.files.length})`}>
            <div className="space-y-1.5">
              {report.files.map((f) => (
                <div key={f.path} className="flex flex-wrap items-center justify-between gap-2 rounded-lg border border-zinc-800/80 bg-black/60 px-3 py-2 text-xs">
                  <span className="min-w-0 truncate font-mono text-zinc-300">{f.path}</span>
                  <span className="text-zinc-500">
                    {f.kind} · {f.packages} packages
                    {f.devPackages > 0 ? ` (${f.devPackages} dev)` : ""}
                    {f.skipped > 0 ? ` · ${f.skipped} unpinned` : ""}
                  </span>
                </div>
              ))}
            </div>
          </Collapsible>
        </>
      )}

      {/* Databases */}
      <Collapsible open={showDbs} onToggle={() => setShowDbs((v) => !v)} title="Offline databases" icon={<Database className="h-4 w-4 text-cyan-400" />}>
        <p className="mb-3 text-xs text-zinc-400">
          Downloaded from osv.dev (GitHub advisories, RustSec, PyPA, Go and others) and stored on this computer. Update them from
          time to time: new advisories appear daily.
        </p>
        <div className="space-y-1.5">
          {dbs.map((d) => {
            const p = progress[d.id];
            const working = busy === "download" && p && p.stage !== "done" && p.stage !== "error";
            return (
              <div key={d.id} className="flex flex-wrap items-center justify-between gap-3 rounded-lg border border-zinc-800/80 bg-black/60 px-3 py-2 text-xs">
                <div className="min-w-0">
                  <span className="font-semibold text-zinc-200">{d.label}</span>
                  <span className="ml-2 text-zinc-500">
                    {d.ready ? `${d.advisories.toLocaleString()} advisories · ${formatBytes(d.bytes)} · ${when(d.updated)}` : "not downloaded"}
                  </span>
                  {working && (
                    <span className="ml-2 text-cyan-300">
                      {p.stage === "downloading" ? `downloading ${p.percent}% (${p.detail})` : `indexing… ${p.detail}`}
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
      </Collapsible>

      {/* Language coverage */}
      <Collapsible
        open={showCoverage}
        onToggle={() => setShowCoverage((v) => !v)}
        title={`Language coverage (${coverage.filter((c) => c.status !== "none").length} of ${coverage.length} languages)`}
        icon={<PackageSearch className="h-4 w-4 text-cyan-400" />}
      >
        <p className="mb-3 text-xs text-zinc-400">
          A scan needs two things: a file with exact versions, and a public advisory database for that package manager. Where
          either is missing the language is listed honestly as not covered, so a clean result is never read as a safe one.
        </p>
        <div className="grid gap-1.5 md:grid-cols-2">
          {coverage.map((c) => {
            const st = COVERAGE_STYLE[c.status];
            return (
              <div key={c.language} className="flex items-start justify-between gap-3 rounded-lg border border-zinc-800/80 bg-black/60 px-3 py-2 text-xs">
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
      </Collapsible>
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

function Collapsible({
  open,
  onToggle,
  title,
  icon,
  children,
}: {
  open: boolean;
  onToggle: () => void;
  title: string;
  icon?: React.ReactNode;
  children: React.ReactNode;
}) {
  return (
    <section className="rounded-2xl border border-zinc-800 bg-[#09090d]">
      <button type="button" onClick={onToggle} className="flex w-full items-center gap-2 px-5 py-3.5 text-left">
        {open ? <ChevronDown className="h-4 w-4 text-zinc-500" /> : <ChevronRight className="h-4 w-4 text-zinc-500" />}
        {icon}
        <span className="text-sm font-semibold text-zinc-200">{title}</span>
      </button>
      {open && <div className="px-5 pb-5">{children}</div>}
    </section>
  );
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
            <div className="h-full bg-amber-400 transition-all" style={{ width: `${p.stage === "done" ? 100 : p.percent}%` }} />
          </div>
          <span className="w-40 truncate text-right">
            {p.stage === "error" ? "failed" : p.stage === "done" ? "done" : p.stage === "indexing" ? "indexing…" : `${p.percent}%`}
          </span>
        </div>
      ))}
    </div>
  );
}

function FindingCard({ f }: { f: VulnFinding }) {
  const [open, setOpen] = useState(false);
  return (
    <div className={`rounded-xl border p-3.5 ${f.malware ? "border-fuchsia-500/40 bg-fuchsia-500/5" : "border-zinc-800/80 bg-black/70"}`}>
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
        <span className="rounded border border-zinc-700 px-1.5 py-0.5 text-[10px] text-zinc-400">{f.ecosystem}</span>
        {f.dev === true && <span className="rounded border border-zinc-700 px-1.5 py-0.5 text-[10px] text-zinc-400">dev only</span>}
        {f.dev === false && <span className="rounded border border-cyan-500/30 px-1.5 py-0.5 text-[10px] text-cyan-300">runtime</span>}
        <span className="ml-auto text-right font-mono text-[11px] text-zinc-500">{f.cves.length > 0 ? f.cves.join(", ") : f.id}</span>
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
      {open && (
        <div className="mt-2 space-y-1 rounded-lg border border-zinc-800 bg-zinc-950 p-2.5 text-[11px] text-zinc-400">
          <p>
            <span className="text-zinc-500">Advisory:</span> {f.id}
            {f.aliases.length > 0 ? ` · ${f.aliases.join(", ")}` : ""}
          </p>
          <p>
            <span className="text-zinc-500">Found in:</span> <span className="font-mono">{f.files.join(", ")}</span>
          </p>
        </div>
      )}
    </div>
  );
}
