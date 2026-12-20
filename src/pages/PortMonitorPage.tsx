import { useEffect, useMemo, useState } from "react";
import { AlertTriangle, Bookmark, Copy, Globe, Laptop, Loader2, Network, RefreshCw, ShieldAlert, Sparkles } from "lucide-react";
import { api } from "../lib/tauri";
import { useAutoDismiss } from "../lib/useAutoDismiss";
import type { PortEntry, PortReport } from "../types/crypto";

type Filter = "exposed" | "all" | "new" | "risky";

const EXPOSURE = {
  all: { label: "All networks", cls: "bg-amber-500/15 text-amber-300", icon: Globe },
  network: { label: "One network", cls: "bg-sky-500/15 text-sky-300", icon: Network },
  local: { label: "This PC only", cls: "bg-zinc-800/80 text-zinc-400", icon: Laptop },
} as const;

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
      <header>
        <h2 className="text-2xl font-bold tracking-tight text-white">Port Monitor</h2>
        <p className="mt-1 text-sm text-zinc-400">
          See which programs on this PC accept connections and whether other devices can reach them. A snapshot to spot
          something unexpected, not a firewall or an antivirus.
        </p>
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

      {!report ? (
        <div className="rounded-2xl border border-dashed border-zinc-800/80 bg-zinc-950/50 p-14 text-center">
          <Network className="mx-auto h-10 w-10 text-zinc-600" />
          <p className="mt-3 text-sm text-zinc-400">{busy ? "Reading the open ports…" : "Click Scan Ports to list the open ports."}</p>
        </div>
      ) : (
        <div className="space-y-5">
          <div className="grid gap-4 sm:grid-cols-2 lg:grid-cols-4">
            {[
              ["Open Ports", report.entries.length, "text-zinc-100"],
              ["Reachable From Network", report.exposedCount, "text-amber-300"],
              ["Risky", report.riskyCount, report.riskyCount ? "text-rose-300" : "text-zinc-100"],
              ["New Since Baseline", report.newCount, report.newCount ? "text-cyan-300" : "text-zinc-100"],
            ].map(([k, v, tone]) => (
              <div key={k as string} className="rounded-xl border border-zinc-800/80 bg-[#09090d] p-4">
                <p className="text-[11px] uppercase tracking-wider text-zinc-500">{k}</p>
                <p className={`mt-1 text-sm font-medium ${tone}`}>{v}</p>
              </div>
            ))}
          </div>

          <section className="space-y-3 rounded-2xl border border-zinc-800/80 bg-[#09090d] p-5 shadow-xl">
            <div className="flex flex-wrap items-center justify-between gap-2">
              <span className="text-xs font-semibold uppercase tracking-wider text-zinc-400">
                Ports ({rows.length})
              </span>
              <input
                type="search"
                value={query}
                onChange={(e) => setQuery(e.target.value)}
                placeholder="Filter by program, port or PID..."
                className="min-w-56 rounded-xl border border-zinc-800/80 bg-black px-3.5 py-2 text-xs text-zinc-100 placeholder:text-zinc-600 focus:border-cyan-400 focus:outline-none"
              />
            </div>
            <div className="flex flex-wrap gap-1.5">
              {FILTERS.map((f) => (
                <button
                  key={f.id}
                  type="button"
                  onClick={() => setFilter(f.id)}
                  className={`rounded-lg border px-2.5 py-1 text-xs font-medium transition ${
                    filter === f.id
                      ? "border-cyan-500/40 bg-linear-to-r from-cyan-500/20 to-indigo-500/20 text-cyan-200"
                      : "border-zinc-800 bg-black/60 text-zinc-500 hover:border-zinc-700 hover:text-zinc-300"
                  }`}
                >
                  {f.label}
                  {f.count !== undefined && <span className="ml-1.5 opacity-70">{f.count}</span>}
                </button>
              ))}
            </div>

            {rows.length === 0 ? (
              <p className="rounded-xl border border-zinc-800/80 bg-black/60 p-6 text-center text-xs text-zinc-500">
                Nothing matches this filter.
              </p>
            ) : (
              <div className="space-y-2">
                {rows.map((e) => {
                  const ex = EXPOSURE[e.exposure];
                  return (
                    <div
                      key={`${e.protocol}-${e.address}-${e.port}-${e.pid}`}
                      className={`flex flex-wrap items-center gap-3 rounded-xl border px-4 py-3 text-xs ${
                        e.risk ? "border-rose-500/30 bg-rose-500/5" : "border-zinc-800/80 bg-black/60"
                      }`}
                    >
                      <div className="w-32 shrink-0">
                        <p className="font-mono text-sm text-white">
                          {e.port}{" "}
                          <span className="rounded-full bg-black/50 px-2 py-0.5 font-mono text-[10px] text-cyan-300">{e.protocol}</span>
                        </p>
                        <p className="mt-0.5 truncate font-mono text-[11px] text-zinc-500" title={e.address}>
                          {e.address}
                        </p>
                      </div>
                      <span className={`inline-flex shrink-0 items-center gap-1 rounded-lg px-2.5 py-1 font-semibold ${ex.cls}`}>
                        <ex.icon className="h-3 w-3" />
                        {ex.label}
                      </span>
                      <div className="min-w-0 flex-1">
                        <p className="flex flex-wrap items-center gap-2">
                          <span className="font-semibold text-white">{e.process}</span>
                          <span className="text-zinc-500">PID {e.pid}</span>
                          {e.isYecrypt && (
                            <span className="rounded-lg bg-indigo-500/15 px-2 py-0.5 text-[10px] font-semibold text-indigo-300">YeCrypt</span>
                          )}
                          {e.isNew && (
                            <span className="inline-flex items-center gap-1 rounded-lg bg-cyan-500/15 px-2 py-0.5 text-[10px] font-semibold text-cyan-300">
                              <Sparkles className="h-3 w-3" /> New
                            </span>
                          )}
                        </p>
                        {e.path && (
                          <p className="mt-0.5 truncate font-mono text-[11px] text-zinc-500" title={e.path}>
                            {e.path}
                          </p>
                        )}
                        {e.risk && (
                          <p className="mt-1 flex items-start gap-1.5 text-rose-300">
                            <AlertTriangle className="mt-0.5 h-3.5 w-3.5 shrink-0" />
                            {e.risk}. Make sure the Windows firewall blocks it unless you need it.
                          </p>
                        )}
                      </div>
                      <button
                        type="button"
                        onClick={() => copy(e)}
                        title="Copy details"
                        className="shrink-0 rounded-lg border border-zinc-800 bg-zinc-900 p-1.5 text-zinc-400 hover:border-cyan-500/40 hover:text-cyan-300"
                      >
                        <Copy className="h-3.5 w-3.5" />
                      </button>
                    </div>
                  );
                })}
              </div>
            )}

            <p className="text-[11px] leading-relaxed text-zinc-500">
              Scanned {new Date(report.scannedAt).toLocaleTimeString()}.{" "}
              {report.baselineAt
                ? `Compared with the ports marked as expected on ${new Date(report.baselineAt).toLocaleString()}.`
                : "No baseline yet: mark the current ports as expected to be told when a new one opens."}
              {report.hiddenPaths > 0 && ` ${report.hiddenPaths} program path(s) need administrator rights to read; the name and PID are shown.`}
            </p>
          </section>
        </div>
      )}

      <div className="flex flex-wrap justify-end gap-2.5">
        {report && (
          <button
            type="button"
            disabled={busy !== null}
            onClick={() => void saveBaseline()}
            title="Remember the ports open now, so a port that opens later is marked New"
            className="inline-flex items-center gap-2 rounded-xl border border-zinc-800 bg-zinc-900 px-4 py-2.5 text-sm font-medium text-zinc-100 hover:border-indigo-500/50 disabled:opacity-40"
          >
            {busy === "baseline" ? <Loader2 className="h-4 w-4 animate-spin text-indigo-400" /> : <Bookmark className="h-4 w-4 text-indigo-400" />}
            Mark as Expected
          </button>
        )}
        <button
          type="button"
          disabled={busy !== null}
          onClick={() => void scan()}
          className="inline-flex items-center gap-2 rounded-xl bg-linear-to-r from-cyan-400 to-indigo-500 px-5 py-2.5 text-sm font-semibold text-black shadow-lg shadow-indigo-500/20 hover:brightness-110 disabled:opacity-40"
        >
          {busy === "scan" ? <Loader2 className="h-4 w-4 animate-spin" /> : <RefreshCw className="h-4 w-4" />}
          {busy === "scan" ? "Scanning..." : "Scan Ports"}
        </button>
      </div>
    </div>
  );
}
