import { useEffect, useMemo, useState } from "react";
import {
  AlertTriangle,
  BadgeCheck,
  Bookmark,
  Copy,
  Globe,
  Home,
  Laptop,
  Loader2,
  Network,
  OctagonX,
  RefreshCw,
  ShieldAlert,
  ShieldQuestion,
  Sparkles,
} from "lucide-react";
import { api } from "../lib/tauri";
import { useAutoDismiss } from "../lib/useAutoDismiss";
import { useMasterConfirm } from "../components/MasterConfirm";
import type { ConnEntry, ConnReport, PortEntry, PortReport, SignatureInfo } from "../types/crypto";

type Tab = "listening" | "connections";
type PortFilter = "exposed" | "all" | "new" | "risky";
type ConnFilter = "public" | "private" | "all" | "unsigned";

const EXPOSURE = {
  all: { label: "All networks", cls: "bg-amber-500/15 text-amber-300", icon: Globe },
  network: { label: "One network", cls: "bg-sky-500/15 text-sky-300", icon: Network },
  local: { label: "This PC only", cls: "bg-zinc-800/80 text-zinc-400", icon: Laptop },
} as const;

const REMOTE = {
  public: { label: "Internet", cls: "bg-amber-500/15 text-amber-300", icon: Globe },
  private: { label: "Local network", cls: "bg-sky-500/15 text-sky-300", icon: Home },
  loopback: { label: "This PC", cls: "bg-zinc-800/80 text-zinc-400", icon: Laptop },
} as const;

const pill = (on: boolean) =>
  `rounded-lg border px-2.5 py-1 text-xs font-medium transition ${
    on
      ? "border-cyan-500/40 bg-linear-to-r from-cyan-500/20 to-indigo-500/20 text-cyan-200"
      : "border-zinc-800 bg-black/60 text-zinc-500 hover:border-zinc-700 hover:text-zinc-300"
  }`;

function SignatureBadge({ sig }: { sig: SignatureInfo | undefined | null }) {
  if (sig === null) return null; // no path to check
  if (!sig) return <span className="rounded-lg bg-zinc-800/80 px-2 py-0.5 text-[10px] text-zinc-500">Checking signature…</span>;
  if (sig.status === "signed")
    return (
      <span className="inline-flex items-center gap-1 rounded-lg bg-emerald-500/15 px-2 py-0.5 text-[10px] font-semibold text-emerald-300" title="Valid Authenticode signature">
        <BadgeCheck className="h-3 w-3" /> {sig.signer ?? "Signed"}
      </span>
    );
  if (sig.status === "invalid")
    return (
      <span className="inline-flex items-center gap-1 rounded-lg bg-rose-500/15 px-2 py-0.5 text-[10px] font-semibold text-rose-300" title="The signature is broken or not trusted: the file may have been changed">
        <ShieldAlert className="h-3 w-3" /> Bad signature
      </span>
    );
  if (sig.status === "unsigned")
    return (
      <span className="inline-flex items-center gap-1 rounded-lg bg-amber-500/15 px-2 py-0.5 text-[10px] font-semibold text-amber-300" title="No publisher signature. Not proof of malware, but worth knowing">
        <ShieldQuestion className="h-3 w-3" /> Unsigned
      </span>
    );
  return null;
}

/** Shows which programs on this PC accept connections, where they connect to, and who signed them. */
export function PortMonitorPage() {
  const [tab, setTab] = useState<Tab>("listening");
  const [report, setReport] = useState<PortReport | null>(null);
  const [conns, setConns] = useState<ConnReport | null>(null);
  const [sigs, setSigs] = useState<Record<string, SignatureInfo>>({});
  const [busy, setBusy] = useState<"scan" | "baseline" | "end" | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [notice, setNotice] = useState<string | null>(null);
  const [portFilter, setPortFilter] = useState<PortFilter>("exposed");
  const [connFilter, setConnFilter] = useState<ConnFilter>("public");
  const [query, setQuery] = useState("");
  const confirmMaster = useMasterConfirm();
  useAutoDismiss(error, () => setError(null), 8000);
  useAutoDismiss(notice, () => setNotice(null), 5000);

  const loadSignatures = (paths: (string | null)[]) => {
    const want = [...new Set(paths.filter((p): p is string => !!p))];
    if (want.length === 0) return;
    void api
      .checkSignatures(want)
      .then((list) => setSigs((prev) => ({ ...prev, ...Object.fromEntries(list.map((s) => [s.path, s])) })))
      .catch(() => {});
  };

  const scan = async () => {
    setBusy("scan");
    setError(null);
    try {
      const [p, c] = await Promise.all([api.scanPorts(), api.scanConnections()]);
      setReport(p);
      setConns(c);
      loadSignatures([...p.entries.map((e) => e.path), ...c.entries.map((e) => e.path)]);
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

  const endProcess = async (pid: number, name: string) => {
    const ok = await confirmMaster({
      title: `End ${name}?`,
      description: `${name} (PID ${pid}) will be closed right away, without saving anything it has open. Windows processes cannot be ended from here.`,
      confirmLabel: "End process",
      danger: true,
    });
    if (!ok) return;
    setBusy("end");
    setError(null);
    try {
      await api.endPortProcess(pid, name);
      setNotice(`${name} was ended.`);
      setBusy(null);
      await scan();
    } catch (e) {
      setError(String(e));
      setBusy(null);
    }
  };

  useEffect(() => {
    void scan();
  }, []);

  const sigOf = (path: string | null): SignatureInfo | undefined | null => (path ? sigs[path] : null);
  const q = query.trim().toLowerCase();

  const portRows = useMemo(() => {
    if (!report) return [];
    return report.entries.filter((e) => {
      if (portFilter === "exposed" && e.exposure === "local") return false;
      if (portFilter === "new" && !e.isNew) return false;
      if (portFilter === "risky" && !e.risk) return false;
      return !q || `${e.process} ${e.port} ${e.address} ${e.path ?? ""} ${e.pid}`.toLowerCase().includes(q);
    });
  }, [report, portFilter, q]);

  const unsignedPids = useMemo(() => {
    const set = new Set<number>();
    for (const e of conns?.entries ?? []) {
      const s = e.path ? sigs[e.path] : undefined;
      if (s && (s.status === "unsigned" || s.status === "invalid")) set.add(e.pid);
    }
    return set;
  }, [conns, sigs]);

  const connRows = useMemo(() => {
    if (!conns) return [];
    return conns.entries.filter((e) => {
      if (connFilter === "public" && e.remoteKind !== "public") return false;
      if (connFilter === "private" && e.remoteKind !== "private") return false;
      if (connFilter === "unsigned" && !unsignedPids.has(e.pid)) return false;
      return !q || `${e.process} ${e.remoteAddress} ${e.remotePort} ${e.path ?? ""} ${e.pid}`.toLowerCase().includes(q);
    });
  }, [conns, connFilter, q, unsignedPids]);

  const copy = (text: string) => void navigator.clipboard.writeText(text).then(() => setNotice("Copied."));

  const actions = (pid: number, process: string, isYecrypt: boolean, text: string) => (
    <div className="flex shrink-0 gap-1.5">
      <button
        type="button"
        onClick={() => copy(text)}
        title="Copy details"
        className="rounded-lg border border-zinc-800 bg-zinc-900 p-1.5 text-zinc-400 hover:border-cyan-500/40 hover:text-cyan-300"
      >
        <Copy className="h-3.5 w-3.5" />
      </button>
      {pid > 4 && !isYecrypt && (
        <button
          type="button"
          disabled={busy !== null}
          onClick={() => void endProcess(pid, process)}
          title="End this process"
          className="rounded-lg border border-zinc-800 bg-zinc-900 p-1.5 text-zinc-400 hover:border-rose-500/40 hover:bg-rose-500/10 hover:text-rose-300 disabled:opacity-40"
        >
          <OctagonX className="h-3.5 w-3.5" />
        </button>
      )}
    </div>
  );

  const ownerLine = (process: string, pid: number, path: string | null, isYecrypt: boolean, extra?: React.ReactNode) => (
    <>
      <p className="flex flex-wrap items-center gap-2">
        <span className="font-semibold text-white">{process}</span>
        <span className="text-zinc-500">PID {pid}</span>
        {isYecrypt && <span className="rounded-lg bg-indigo-500/15 px-2 py-0.5 text-[10px] font-semibold text-indigo-300">YeCrypt</span>}
        <SignatureBadge sig={sigOf(path)} />
        {extra}
      </p>
      {path && (
        <p className="mt-0.5 truncate font-mono text-[11px] text-zinc-500" title={path}>
          {path}
        </p>
      )}
    </>
  );

  const stats: [string, number, string][] =
    tab === "listening"
      ? [
          ["Open Ports", report?.entries.length ?? 0, "text-zinc-100"],
          ["Reachable From Network", report?.exposedCount ?? 0, "text-amber-300"],
          ["Risky", report?.riskyCount ?? 0, report?.riskyCount ? "text-rose-300" : "text-zinc-100"],
          ["New Since Baseline", report?.newCount ?? 0, report?.newCount ? "text-cyan-300" : "text-zinc-100"],
        ]
      : [
          ["Connections", conns?.entries.length ?? 0, "text-zinc-100"],
          ["To The Internet", conns?.publicCount ?? 0, "text-amber-300"],
          ["Programs", conns?.programCount ?? 0, "text-zinc-100"],
          ["Unsigned Programs", unsignedPids.size, unsignedPids.size ? "text-amber-300" : "text-zinc-100"],
        ];

  return (
    <div className="space-y-6">
      <header>
        <h2 className="text-2xl font-bold tracking-tight text-white">Port Monitor</h2>
        <p className="mt-1 text-sm text-zinc-400">
          See which programs on this PC accept connections, where they connect to, and who signed them. A snapshot to
          spot something unexpected, not a firewall or an antivirus.
        </p>
      </header>

      {error && (
        <div className="flex items-start gap-3 rounded-2xl border border-rose-500/40 bg-rose-500/10 p-4 text-sm text-rose-200">
          <ShieldAlert className="mt-0.5 h-5 w-5 shrink-0 text-rose-400" />
          <span>{error}</span>
        </div>
      )}
      {notice && <div className="rounded-2xl border border-emerald-500/40 bg-emerald-500/10 p-4 text-sm text-emerald-200">{notice}</div>}

      {!report || !conns ? (
        <div className="rounded-2xl border border-dashed border-zinc-800/80 bg-zinc-950/50 p-14 text-center">
          <Network className="mx-auto h-10 w-10 text-zinc-600" />
          <p className="mt-3 text-sm text-zinc-400">{busy ? "Reading ports and connections…" : "Click Scan Ports to list the open ports."}</p>
        </div>
      ) : (
        <div className="space-y-5">
          <div className="flex gap-1.5">
            <button type="button" onClick={() => setTab("listening")} className={pill(tab === "listening")}>
              Listening ports <span className="ml-1.5 opacity-70">{report.entries.length}</span>
            </button>
            <button type="button" onClick={() => setTab("connections")} className={pill(tab === "connections")}>
              Active connections <span className="ml-1.5 opacity-70">{conns.entries.length}</span>
            </button>
          </div>

          <div className="grid gap-4 sm:grid-cols-2 lg:grid-cols-4">
            {stats.map(([k, v, tone]) => (
              <div key={k} className="rounded-xl border border-zinc-800/80 bg-[#09090d] p-4">
                <p className="text-[11px] uppercase tracking-wider text-zinc-500">{k}</p>
                <p className={`mt-1 text-sm font-medium ${tone}`}>{v}</p>
              </div>
            ))}
          </div>

          <section className="space-y-3 rounded-2xl border border-zinc-800/80 bg-[#09090d] p-5 shadow-xl">
            <div className="flex flex-wrap items-center justify-between gap-2">
              <span className="text-xs font-semibold uppercase tracking-wider text-zinc-400">
                {tab === "listening" ? `Ports (${portRows.length})` : `Connections (${connRows.length})`}
              </span>
              <input
                type="search"
                value={query}
                onChange={(e) => setQuery(e.target.value)}
                placeholder="Filter by program, address, port or PID..."
                className="min-w-64 rounded-xl border border-zinc-800/80 bg-black px-3.5 py-2 text-xs text-zinc-100 placeholder:text-zinc-600 focus:border-cyan-400 focus:outline-none"
              />
            </div>

            <div className="flex flex-wrap gap-1.5">
              {tab === "listening"
                ? (
                    [
                      ["exposed", "Reachable from the network", report.exposedCount],
                      ["new", "New", report.newCount],
                      ["risky", "Risky", report.riskyCount],
                      ["all", "All", report.entries.length],
                    ] as [PortFilter, string, number][]
                  ).map(([id, label, n]) => (
                    <button key={id} type="button" onClick={() => setPortFilter(id)} className={pill(portFilter === id)}>
                      {label} <span className="ml-1.5 opacity-70">{n}</span>
                    </button>
                  ))
                : (
                    [
                      ["public", "Internet", conns.publicCount],
                      ["private", "Local network", conns.entries.filter((e) => e.remoteKind === "private").length],
                      ["unsigned", "Unsigned programs", conns.entries.filter((e) => unsignedPids.has(e.pid)).length],
                      ["all", "All", conns.entries.length],
                    ] as [ConnFilter, string, number][]
                  ).map(([id, label, n]) => (
                    <button key={id} type="button" onClick={() => setConnFilter(id)} className={pill(connFilter === id)}>
                      {label} <span className="ml-1.5 opacity-70">{n}</span>
                    </button>
                  ))}
            </div>

            {(tab === "listening" ? portRows.length : connRows.length) === 0 ? (
              <p className="rounded-xl border border-zinc-800/80 bg-black/60 p-6 text-center text-xs text-zinc-500">Nothing matches this filter.</p>
            ) : tab === "listening" ? (
              <div className="space-y-2">
                {portRows.map((e: PortEntry) => {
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
                          {e.port} <span className="rounded-full bg-black/50 px-2 py-0.5 font-mono text-[10px] text-cyan-300">{e.protocol}</span>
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
                        {ownerLine(
                          e.process,
                          e.pid,
                          e.path,
                          e.isYecrypt,
                          e.isNew && (
                            <span className="inline-flex items-center gap-1 rounded-lg bg-cyan-500/15 px-2 py-0.5 text-[10px] font-semibold text-cyan-300">
                              <Sparkles className="h-3 w-3" /> New
                            </span>
                          ),
                        )}
                        {e.risk && (
                          <p className="mt-1 flex items-start gap-1.5 text-rose-300">
                            <AlertTriangle className="mt-0.5 h-3.5 w-3.5 shrink-0" />
                            {e.risk}. Make sure the Windows firewall blocks it unless you need it.
                          </p>
                        )}
                      </div>
                      {actions(e.pid, e.process, e.isYecrypt, `${e.protocol} ${e.address}:${e.port} — ${e.process} (PID ${e.pid})${e.path ? ` — ${e.path}` : ""}`)}
                    </div>
                  );
                })}
              </div>
            ) : (
              <div className="space-y-2">
                {connRows.map((e: ConnEntry, i) => {
                  const rk = REMOTE[e.remoteKind];
                  const bad = unsignedPids.has(e.pid) && e.remoteKind === "public";
                  return (
                    <div
                      key={`${e.pid}-${e.localPort}-${e.remoteAddress}-${e.remotePort}-${i}`}
                      className={`flex flex-wrap items-center gap-3 rounded-xl border px-4 py-3 text-xs ${
                        bad ? "border-amber-500/30 bg-amber-500/5" : "border-zinc-800/80 bg-black/60"
                      }`}
                    >
                      <div className="w-52 shrink-0">
                        <p className="truncate font-mono text-sm text-white" title={`${e.remoteAddress}:${e.remotePort}`}>
                          {e.remoteAddress}
                          <span className="text-zinc-500">:{e.remotePort}</span>
                        </p>
                        <p className="mt-0.5 text-[11px] text-zinc-500">
                          {e.state} · from port {e.localPort}
                        </p>
                      </div>
                      <span className={`inline-flex shrink-0 items-center gap-1 rounded-lg px-2.5 py-1 font-semibold ${rk.cls}`}>
                        <rk.icon className="h-3 w-3" />
                        {rk.label}
                      </span>
                      <div className="min-w-0 flex-1">{ownerLine(e.process, e.pid, e.path, e.isYecrypt)}</div>
                      {actions(e.pid, e.process, e.isYecrypt, `${e.process} (PID ${e.pid}) → ${e.remoteAddress}:${e.remotePort} [${e.state}]${e.path ? ` — ${e.path}` : ""}`)}
                    </div>
                  );
                })}
              </div>
            )}

            <p className="text-[11px] leading-relaxed text-zinc-500">
              Scanned {new Date(report.scannedAt).toLocaleTimeString()}.{" "}
              {tab === "listening"
                ? report.baselineAt
                  ? `Compared with the ports marked as expected on ${new Date(report.baselineAt).toLocaleString()}.`
                  : "No baseline yet: mark the current ports as expected to be told when a new one opens."
                : "Addresses are shown as numbers; nothing is looked up online. An unsigned program is not proof of malware, but one talking to the internet is worth checking."}
              {tab === "listening" && report.hiddenPaths > 0 && ` ${report.hiddenPaths} program path(s) need administrator rights to read; the name and PID are shown.`}
            </p>
          </section>
        </div>
      )}

      <div className="flex flex-wrap justify-end gap-2.5">
        {report && tab === "listening" && (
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
