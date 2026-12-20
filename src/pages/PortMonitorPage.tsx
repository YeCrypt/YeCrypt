import { useEffect, useMemo, useState } from "react";
import { AlertTriangle, Bookmark, Copy, Globe, Laptop, Loader2, Network, RefreshCw, ShieldAlert, Sparkles } from "lucide-react";
import { api } from "../lib/tauri";
import { useAutoDismiss } from "../lib/useAutoDismiss";
import type { PortEntry, PortReport } from "../types/crypto";

type Filter = "exposed" | "all" | "new" | "risky";

const EXPOSURE = {
  all: { label: "All networks", cls: "border-amber-500/40 bg-amber-500/10 text-amber-200", icon: Globe },
  network: { label: "One network", cls: "border-sky-500/40 bg-sky-500/10 text-sky-200", icon: Network },
  local: { label: "This PC only", cls: "border-zinc-700 bg-zinc-900 text-zinc-400", icon: Laptop },
} as const;

function Stat({ label, value, tone }: { label: string; value: number; tone: string }) {
  return (
    <div className="rounded-xl border border-zinc-800/70 bg-black/60 px-4 py-3">
      <p className="text-[11px] uppercase tracking-wider text-zinc-500">{label}</p>
      <p className={`mt-0.5 text-2xl font-semibold ${tone}`}>{value}</p>
    </div>
  );
}

/** Shows which programs accept connections on this PC and whether the network can reach them. */
export function PortMonitorPage() {
  const [report, setReport] = useState<PortReport | null>(null);
  const [busy, setBusy] = useState<"scan" | "baseline" | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [notice, setNotice] = useState<string | null>(null);
  const [filter, setFilter] = useState<Filter>("exposed");
  const [query, setQuery] = useState("");
  useAutoDismiss(error, () => setError(null), 8000);
  useAutoDismiss(notice, () => setNotice(null), 5000);

  const scan = async () => {
    setBusy("scan");
    setError(null);
    try {
      setReport(await api.scanPorts());
    } catch (e) {
      setError(String(e));
    } finally {
      setBusy(null);
    }
  };

  const saveBaseline = async () => {
    setBusy("baseline");
    setError(null);
    try {
      setReport(await api.savePortBaseline());
      setNotice("Saved: the ports open now are the expected ones. A port that opens later will be marked New.");
    } catch (e) {
      setError(String(e));
    } finally {
      setBusy(null);
    }
  };

  useEffect(() => {
    void scan();
  }, []);

  const rows = useMemo(() => {
    if (!report) return [];
    const q = query.trim().toLowerCase();
    return report.entries.filter((e) => {
      if (filter === "exposed" && e.exposure === "local") return false;
      if (filter === "new" && !e.isNew) return false;
      if (filter === "risky" && !e.risk) return false;
      if (!q) return true;
      return `${e.process} ${e.port} ${e.address} ${e.path ?? ""} ${e.pid}`.toLowerCase().includes(q);
    });
  }, [report, filter, query]);

  const copy = (e: PortEntry) => {
    const text = `${e.protocol} ${e.address}:${e.port} — ${e.process} (PID ${e.pid})${e.path ? ` — ${e.path}` : ""}`;
    void navigator.clipboard.writeText(text).then(() => setNotice("Copied."));
  };

  const FILTERS: { id: Filter; label: string; count?: number }[] = [
    { id: "exposed", label: "Reachable from the network", count: report?.exposedCount },
    { id: "new", label: "New", count: report?.newCount },
    { id: "risky", label: "Risky", count: report?.riskyCount },
    { id: "all", label: "All", count: report?.entries.length },
  ];

  return (
    <div className="space-y-6">
      <header className="space-y-3">
        <div>
          <h2 className="text-2xl font-bold tracking-tight text-white">Port Monitor</h2>
          <p className="mt-1 text-sm text-zinc-400">
            Which programs on this PC accept connections, and whether other devices can reach them. A snapshot to spot
            something unexpected: it is not a firewall or an antivirus.
          </p>
        </div>
        <div className="flex flex-wrap gap-2">
          <button
            type="button"
            disabled={busy !== null}
            onClick={() => void scan()}
            className="inline-flex items-center gap-2 rounded-xl border border-cyan-500/40 bg-cyan-500/10 px-4 py-2 text-xs font-semibold text-cyan-300 transition hover:bg-cyan-500/20 disabled:opacity-40"
          >
            {busy === "scan" ? <Loader2 className="h-3.5 w-3.5 animate-spin" /> : <RefreshCw className="h-3.5 w-3.5" />}
            Scan again
          </button>
          <button
            type="button"
            disabled={busy !== null || !report}
            onClick={() => void saveBaseline()}
            title="Remember the ports open now, so a port that opens later is marked New"
            className="inline-flex items-center gap-2 rounded-xl border border-zinc-700 bg-zinc-900 px-4 py-2 text-xs font-semibold text-zinc-100 hover:border-cyan-500/40 disabled:opacity-40"
          >
            {busy === "baseline" ? <Loader2 className="h-3.5 w-3.5 animate-spin" /> : <Bookmark className="h-3.5 w-3.5" />}
            Mark current ports as expected
          </button>
        </div>
      </header>

      {error && (
        <div className="flex items-start gap-3 rounded-2xl border border-rose-500/40 bg-rose-500/10 p-4 text-sm text-rose-200">
          <ShieldAlert className="mt-0.5 h-5 w-5 shrink-0 text-rose-400" />
          <span>{error}</span>
        </div>
      )}
      {notice && <p className="text-xs text-emerald-300">{notice}</p>}

      {report && (
        <>
          <section className="grid gap-3 sm:grid-cols-2 lg:grid-cols-4">
            <Stat label="Open ports" value={report.entries.length} tone="text-white" />
            <Stat label="Reachable from the network" value={report.exposedCount} tone="text-amber-300" />
            <Stat label="Risky" value={report.riskyCount} tone={report.riskyCount ? "text-rose-300" : "text-white"} />
            <Stat label="New since baseline" value={report.newCount} tone={report.newCount ? "text-cyan-300" : "text-white"} />
          </section>

          <p className="text-[11px] text-zinc-500">
            Scanned {new Date(report.scannedAt).toLocaleTimeString()}.{" "}
            {report.baselineAt
              ? `Compared with the ports marked as expected on ${new Date(report.baselineAt).toLocaleString()}.`
              : "No baseline yet: mark the current ports as expected to be told when a new one opens."}
            {report.hiddenPaths > 0 && ` ${report.hiddenPaths} program path(s) need administrator rights to read; the name and PID are shown.`}
          </p>

          <div className="flex flex-wrap items-center gap-2">
            {FILTERS.map((f) => (
              <button
                key={f.id}
                type="button"
                onClick={() => setFilter(f.id)}
                className={`rounded-full border px-3 py-1 text-xs font-medium transition ${
                  filter === f.id
                    ? "border-cyan-500/50 bg-cyan-500/15 text-cyan-200"
                    : "border-zinc-800 bg-zinc-900 text-zinc-400 hover:text-zinc-200"
                }`}
              >
                {f.label}
                {f.count !== undefined && <span className="ml-1.5 text-zinc-500">{f.count}</span>}
              </button>
            ))}
            <input
              type="search"
              value={query}
              onChange={(e) => setQuery(e.target.value)}
              placeholder="Filter by program, port or PID"
              className="ml-auto min-w-56 rounded-xl border border-zinc-800 bg-black px-3 py-1.5 text-xs text-white placeholder:text-zinc-500 focus:border-cyan-500 focus:outline-none"
            />
          </div>

          <section className="overflow-hidden rounded-2xl border border-zinc-800/80 bg-[#09090d]">
            {rows.length === 0 ? (
              <p className="p-6 text-center text-sm text-zinc-500">Nothing matches this filter.</p>
            ) : (
              <ul className="divide-y divide-zinc-800/70">
                {rows.map((e) => {
                  const ex = EXPOSURE[e.exposure];
                  return (
                    <li key={`${e.protocol}-${e.address}-${e.port}-${e.pid}`} className="flex flex-wrap items-center gap-3 px-4 py-3">
                      <div className="w-36 shrink-0">
                        <p className="font-mono text-sm text-white">
                          {e.port} <span className="text-[11px] text-zinc-500">{e.protocol}</span>
                        </p>
                        <p className="truncate font-mono text-[11px] text-zinc-500" title={e.address}>
                          {e.address}
                        </p>
                      </div>
                      <span className={`inline-flex shrink-0 items-center gap-1 rounded-full border px-2 py-0.5 text-[11px] ${ex.cls}`}>
                        <ex.icon className="h-3 w-3" />
                        {ex.label}
                      </span>
                      <div className="min-w-0 flex-1">
                        <p className="flex flex-wrap items-center gap-1.5 text-sm text-zinc-100">
                          {e.process}
                          <span className="text-[11px] text-zinc-500">PID {e.pid}</span>
                          {e.isYecrypt && (
                            <span className="rounded-full bg-indigo-500/15 px-2 py-0.5 text-[10px] font-semibold text-indigo-300">YeCrypt</span>
                          )}
                          {e.isNew && (
                            <span className="inline-flex items-center gap-1 rounded-full bg-cyan-500/15 px-2 py-0.5 text-[10px] font-semibold text-cyan-300">
                              <Sparkles className="h-3 w-3" /> New
                            </span>
                          )}
                        </p>
                        {e.path && (
                          <p className="truncate font-mono text-[11px] text-zinc-500" title={e.path}>
                            {e.path}
                          </p>
                        )}
                        {e.risk && (
                          <p className="mt-0.5 flex items-start gap-1 text-[11px] text-rose-300">
                            <AlertTriangle className="mt-0.5 h-3 w-3 shrink-0" />
                            {e.risk}. Make sure the Windows firewall blocks it unless you need it.
                          </p>
                        )}
                      </div>
                      <button
                        type="button"
                        onClick={() => copy(e)}
                        title="Copy details"
                        className="shrink-0 rounded-lg border border-zinc-800 p-1.5 text-zinc-400 hover:border-cyan-500/40 hover:text-cyan-300"
                      >
                        <Copy className="h-3.5 w-3.5" />
                      </button>
                    </li>
                  );
                })}
              </ul>
            )}
          </section>
        </>
      )}
    </div>
  );
}
