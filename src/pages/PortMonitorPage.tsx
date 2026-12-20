import Select from "../components/Select";
import { useEffect, useMemo, useState } from "react";
import { listen } from "@tauri-apps/api/event";
import {
  AlertTriangle,
  BadgeCheck,
  Bell,
  Bookmark,
  CheckCircle2,
  Copy,
  Download,
  Globe,
  Home,
  Laptop,
  Link2,
  Network,
  OctagonX,
  RadioTower,
  RefreshCw,
  ShieldAlert,
  ShieldBan,
  ShieldOff,
  ShieldQuestion,
  Sparkles,
} from "lucide-react";
import { save } from "@tauri-apps/plugin-dialog";
import { api } from "../lib/tauri";
import { useAutoDismiss } from "../lib/useAutoDismiss";
import { useMasterConfirm } from "../components/MasterConfirm";
import type { ConnEntry, ConnReport, PortEntry, PortMonitorStatus, PortReport, SignatureInfo } from "../types/crypto";

type Tab = "listening" | "connections";
type PortFilter = "exposed" | "all" | "new" | "risky";
type ConnFilter = "public" | "private" | "all" | "unsigned";

const EXPOSURE = {
  all: { label: "All networks", cls: "bg-amber-500/15 text-amber-300", icon: Globe },
  network: { label: "One network", cls: "bg-sky-500/15 text-sky-300", icon: Network },
  local: { label: "This PC only", cls: "bg-zinc-800 text-zinc-400", icon: Laptop },
} as const;

const REMOTE = {
  public: { label: "Internet", cls: "bg-amber-500/15 text-amber-300", icon: Globe },
  private: { label: "Local network", cls: "bg-sky-500/15 text-sky-300", icon: Home },
  loopback: { label: "This PC", cls: "bg-zinc-800 text-zinc-400", icon: Laptop },
} as const;

const chip = "inline-flex items-center gap-1 rounded-md px-2 py-0.5 text-[11px] font-medium";

const filterCls = (on: boolean) =>
  `rounded-lg border px-2.5 py-1 text-xs font-medium transition ${
    on
      ? "border-cyan-500/40 bg-linear-to-r from-cyan-500/20 to-indigo-500/20 text-cyan-200"
      : "border-zinc-800 bg-black/60 text-zinc-500 hover:border-zinc-700 hover:text-zinc-300"
  }`;

const tabCls = (on: boolean) =>
  `inline-flex items-center gap-2 rounded-xl border px-3.5 py-2 text-xs font-semibold transition ${
    on ? "border-cyan-500/50 bg-cyan-500/15 text-cyan-200" : "border-zinc-800/80 bg-[#09090d] text-zinc-400 hover:text-zinc-200"
  }`;

function SummaryTile({ icon: Icon, label, count, tone }: { icon: typeof Globe; label: string; count: number; tone: "plain" | "warn" | "bad" | "info" }) {
  const hot = count > 0 && tone !== "plain";
  const color = !hot ? "text-zinc-100" : tone === "bad" ? "text-rose-300" : tone === "warn" ? "text-amber-300" : "text-cyan-300";
  const iconColor = !hot ? "text-cyan-400" : tone === "bad" ? "text-rose-400" : tone === "warn" ? "text-amber-400" : "text-cyan-400";
  return (
    <div className="rounded-xl border border-zinc-800/80 bg-black/60 px-4 py-3">
      <div className="flex items-center gap-2 text-[11px] font-medium uppercase tracking-wider text-zinc-500">
        <Icon className={`h-3.5 w-3.5 ${iconColor}`} />
        {label}
      </div>
      <p className={`mt-1 font-mono text-2xl font-bold ${color}`}>{count}</p>
    </div>
  );
}

function SignatureBadge({ sig }: { sig: SignatureInfo | undefined | null }) {
  if (sig === null) return null; // no path to check
  if (!sig) return <span className={`${chip} bg-zinc-800 text-zinc-500`}>Checking signature…</span>;
  if (sig.status === "signed")
    return (
      <span className={`${chip} bg-emerald-500/15 text-emerald-300`} title="Valid Authenticode signature">
        <BadgeCheck className="h-3 w-3" /> {sig.signer ?? "Signed"}
      </span>
    );
  if (sig.status === "invalid")
    return (
      <span className={`${chip} bg-rose-500/15 text-rose-300`} title="The signature is broken or not trusted: the file may have been changed">
        <ShieldAlert className="h-3 w-3" /> Bad signature
      </span>
    );
  if (sig.status === "unsigned")
    return (
      <span className={`${chip} bg-amber-500/15 text-amber-300`} title="No publisher signature. Not proof of malware, but worth knowing">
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
  const [busy, setBusy] = useState<string | null>(null);
  const [firewallBlocks, setFirewallBlocks] = useState<{ name: string; program: string; direction: string }[]>([]);
  const [error, setError] = useState<string | null>(null);
  const [notice, setNotice] = useState<string | null>(null);
  const [portFilter, setPortFilter] = useState<PortFilter>("exposed");
  const [connFilter, setConnFilter] = useState<ConnFilter>("public");
  const [query, setQuery] = useState("");
  const [monitorStatus, setMonitorStatus] = useState<PortMonitorStatus | null>(null);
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
      const [p, c, fw] = await Promise.all([
        api.scanPorts(),
        api.scanConnections(),
        api.listFirewallBlocks().catch(() => []),
      ]);
      setReport(p);
      setConns(c);
      setFirewallBlocks(fw);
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

  const exportReport = async () => {
    const stamp = new Date().toISOString().slice(0, 16).replace(/[-:T]/g, "");
    const dest = await save({
      title: "Export Port Monitor report",
      defaultPath: `port-monitor-report-${stamp}.html`,
      filters: [
        { name: "HTML Report", extensions: ["html"] },
        { name: "CSV (spreadsheet)", extensions: ["csv"] },
        { name: "JSON", extensions: ["json"] },
      ],
    });
    if (!dest) return;
    setBusy("export");
    setError(null);
    try {
      await api.exportPortReport(dest);
      setNotice(`Report saved to ${dest}`);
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
    void api.getPortMonitorStatus().then(setMonitorStatus).catch(() => {});
    const unlisten = listen("port-monitor://alert", () => {
      void api.getPortMonitorStatus().then(setMonitorStatus).catch(() => {});
    });
    return () => {
      void unlisten.then((fn) => fn());
    };
  }, []);

  const updateMonitorConfig = async (patch: Partial<PortMonitorStatus>) => {
    if (!monitorStatus) return;
    try {
      const next = await api.setPortMonitorConfig(
        patch.enabled ?? monitorStatus.enabled,
        patch.intervalSecs ?? monitorStatus.intervalSecs,
        patch.alertUnsignedListening ?? monitorStatus.alertUnsignedListening,
        patch.alertUnusualConnections ?? monitorStatus.alertUnusualConnections
      );
      setMonitorStatus(next);
    } catch (e) {
      setError(String(e));
    }
  };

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

  const isFirewallBlocked = (path: string | null) =>
    Boolean(path && firewallBlocks.some((r) => r.program.toLowerCase() === path.toLowerCase()));

  const toggleFirewallBlock = async (path: string, process: string) => {
    setBusy(`fw-${process}`);
    setError(null);
    try {
      if (isFirewallBlocked(path)) {
        const next = await api.unblockProcessFirewall(path);
        setFirewallBlocks(next);
        setNotice(`Removed Windows Firewall block for ${process}.`);
      } else {
        const next = await api.blockProcessFirewall(path, process);
        setFirewallBlocks(next);
        setNotice(`Blocked ${process} (inbound & outbound) in Windows Firewall.`);
      }
    } catch (e) {
      setError(String(e));
    } finally {
      setBusy(null);
    }
  };

  const actions = (pid: number, process: string, isYecrypt: boolean, text: string, path: string | null) => {
    const blocked = isFirewallBlocked(path);
    return (
      <div className="flex shrink-0 items-center gap-2">
        <button
          type="button"
          onClick={() => copy(text)}
          title="Copy details"
          aria-label="Copy details"
          className="rounded-lg border border-zinc-800 p-1.5 text-cyan-300 transition hover:border-cyan-500/40"
        >
          <Copy className="h-3.5 w-3.5" />
        </button>
        {path && !isYecrypt && (
          <button
            type="button"
            disabled={busy !== null}
            onClick={() => void toggleFirewallBlock(path, process)}
            title={blocked ? "Unblock in Windows Firewall" : "Block network access in Windows Firewall"}
            aria-label={blocked ? "Unblock in Windows Firewall" : "Block in Windows Firewall"}
            className={`rounded-lg border p-1.5 transition disabled:opacity-40 ${
              blocked
                ? "border-emerald-500/40 bg-emerald-500/10 text-emerald-300 hover:bg-emerald-500/20"
                : "border-zinc-800 text-amber-300 hover:border-amber-500/40 hover:bg-amber-500/10"
            }`}
          >
            {blocked ? <ShieldOff className="h-3.5 w-3.5" /> : <ShieldBan className="h-3.5 w-3.5" />}
          </button>
        )}
        {pid > 4 && !isYecrypt && (
          <button
            type="button"
            disabled={busy !== null}
            onClick={() => void endProcess(pid, process)}
            title="End process"
            aria-label="End process"
            className="rounded-lg border border-zinc-800 p-1.5 text-rose-300 transition hover:border-rose-500/40 hover:bg-rose-500/10 disabled:opacity-40"
          >
            <OctagonX className="h-3.5 w-3.5" />
          </button>
        )}
      </div>
    );
  };

  const owner = (process: string, pid: number, path: string | null, isYecrypt: boolean, extra?: React.ReactNode) => (
    <div className="min-w-0 flex-1">
      <p className="flex flex-wrap items-center gap-2">
        <span className="truncate text-sm font-medium text-white">{process}</span>
        <span className="rounded-md bg-zinc-800 px-1.5 py-0.5 font-mono text-[11px] text-zinc-400">PID {pid}</span>
        {isYecrypt && <span className={`${chip} bg-indigo-500/15 text-indigo-300`}>YeCrypt</span>}
        <SignatureBadge sig={sigOf(path)} />
        {extra}
      </p>
      {path && (
        <p className="mt-0.5 truncate font-mono text-[11px] text-zinc-500" title={path}>
          {path}
        </p>
      )}
    </div>
  );

  const portFilters: [PortFilter, string, number][] = report
    ? [
        ["exposed", "Reachable from the network", report.exposedCount],
        ["new", "New", report.newCount],
        ["risky", "Risky", report.riskyCount],
        ["all", "All", report.entries.length],
      ]
    : [];
  const connFilters: [ConnFilter, string, number][] = conns
    ? [
        ["public", "Internet", conns.publicCount],
        ["private", "Local network", conns.entries.filter((e) => e.remoteKind === "private").length],
        ["unsigned", "Unsigned programs", conns.entries.filter((e) => unsignedPids.has(e.pid)).length],
        ["all", "All", conns.entries.length],
      ]
    : [];
  const shown = tab === "listening" ? portRows.length : connRows.length;

  return (
    <div className="space-y-6">
      <header>
        <div>
          <h2 className="text-2xl font-bold tracking-tight text-white">Port Monitor</h2>
          <p className="mt-1 text-sm text-zinc-400">
            See which programs on this PC accept connections, where they connect to, and who signed them. Everything is
            read locally; it is a snapshot, not a firewall or an antivirus.
          </p>
        </div>
      </header>

      {monitorStatus && (
        <section className="space-y-3 rounded-2xl border border-zinc-800/80 bg-[#09090d] p-4 shadow-lg">
          <div className="flex flex-wrap items-center justify-between gap-3">
            <div className="flex items-center gap-2.5">
              <div
                className={`flex h-9 w-9 items-center justify-center rounded-xl ${
                  monitorStatus.enabled
                    ? "bg-cyan-500/15 text-cyan-400"
                    : "bg-zinc-900 text-zinc-500"
                }`}
              >
                <Bell className="h-4 w-4" />
              </div>
              <div>
                <h3 className="text-xs font-semibold text-white">
                  Real-Time Background Monitor &amp; Windows Alerts
                </h3>
                <p className="text-[11px] text-zinc-400">
                  Periodically checks for unsigned processes opening network listening ports or making unusual public connections.
                </p>
              </div>
            </div>

            <div className="flex flex-wrap items-center gap-3 text-xs">
              <label className="flex cursor-pointer items-center gap-2 text-zinc-200">
                <input
                  type="checkbox"
                  checked={monitorStatus.enabled}
                  onChange={(e) => void updateMonitorConfig({ enabled: e.target.checked })}
                  className="h-4 w-4 accent-cyan-500"
                />
                Enabled
              </label>
              <Select
                value={monitorStatus.intervalSecs}
                onChange={(e) => void updateMonitorConfig({ intervalSecs: Number(e.target.value) })}
                aria-label="Scan interval"
                className="rounded-lg border border-zinc-800 bg-black px-2.5 py-1 text-xs text-zinc-200 focus:border-cyan-500 focus:outline-none"
              >
                <option value={5}>Every 5s</option>
                <option value={15}>Every 15s</option>
                <option value={30}>Every 30s</option>
                <option value={60}>Every 60s</option>
              </Select>
            </div>
          </div>

          <div className="flex flex-wrap items-center gap-5 border-t border-zinc-800/60 pt-2.5 text-[11px] text-zinc-300">
            <label className="flex cursor-pointer items-center gap-2">
              <input
                type="checkbox"
                checked={monitorStatus.alertUnsignedListening}
                onChange={(e) =>
                  void updateMonitorConfig({ alertUnsignedListening: e.target.checked })
                }
                className="accent-cyan-500"
              />
              Alert on unsigned listening ports
            </label>
            <label className="flex cursor-pointer items-center gap-2">
              <input
                type="checkbox"
                checked={monitorStatus.alertUnusualConnections}
                onChange={(e) =>
                  void updateMonitorConfig({ alertUnusualConnections: e.target.checked })
                }
                className="accent-cyan-500"
              />
              Alert on unsigned / risky public connections
            </label>
          </div>

          {monitorStatus.alerts.length > 0 && (
            <div className="space-y-2 border-t border-zinc-800/60 pt-3">
              <div className="flex items-center justify-between text-xs">
                <span className="font-semibold text-amber-300">
                  Recent Alerts ({monitorStatus.alerts.length})
                </span>
                <button
                  type="button"
                  onClick={() => void api.clearPortAlerts().then(setMonitorStatus)}
                  className="text-[11px] text-zinc-400 hover:text-white"
                >
                  Clear all
                </button>
              </div>
              <div className="max-h-44 space-y-1.5 overflow-y-auto">
                {monitorStatus.alerts.map((a) => (
                  <div
                    key={a.id}
                    className="flex flex-wrap items-center justify-between gap-2 rounded-xl border border-amber-500/30 bg-amber-500/5 px-3 py-2 text-xs"
                  >
                    <div className="min-w-0 flex-1">
                      <p className="font-medium text-amber-200">{a.detail}</p>
                      <p className="truncate font-mono text-[10px] text-zinc-500">
                        PID {a.pid} · {a.path ?? "Unknown path"} ·{" "}
                        {new Date(a.timestamp).toLocaleTimeString()}
                      </p>
                    </div>
                    <div className="flex shrink-0 items-center gap-1.5">
                      {a.path && (
                        <button
                          type="button"
                          disabled={busy !== null}
                          onClick={() => void toggleFirewallBlock(a.path!, a.process)}
                          className="rounded-lg border border-amber-500/40 bg-amber-500/10 px-2 py-1 text-[11px] text-amber-300 hover:bg-amber-500/20 disabled:opacity-40"
                        >
                          {isFirewallBlocked(a.path) ? "Unblock" : "Block FW"}
                        </button>
                      )}
                      {a.pid > 4 && (
                        <button
                          type="button"
                          onClick={() => void endProcess(a.pid, a.process)}
                          className="rounded-lg border border-rose-500/40 bg-rose-500/10 px-2 py-1 text-[11px] text-rose-300 hover:bg-rose-500/20"
                        >
                          End
                        </button>
                      )}
                      <button
                        type="button"
                        onClick={() => void api.dismissPortAlert(a.id).then(setMonitorStatus)}
                        className="rounded-lg border border-zinc-800 px-2 py-1 text-[11px] text-zinc-400 hover:text-white"
                      >
                        Dismiss
                      </button>
                    </div>
                  </div>
                ))}
              </div>
            </div>
          )}
        </section>
      )}

      {error && (
        <div className="flex items-start gap-3 rounded-2xl border border-rose-500/40 bg-rose-500/10 p-4 text-sm text-rose-200">
          <ShieldAlert className="mt-0.5 h-5 w-5 shrink-0 text-rose-400" />
          <span>{error}</span>
        </div>
      )}
      {notice && (
        <div className="flex items-start gap-3 rounded-2xl border border-emerald-500/40 bg-emerald-500/10 p-4 text-sm text-emerald-200">
          <CheckCircle2 className="mt-0.5 h-5 w-5 shrink-0 text-emerald-400" />
          <span>{notice}</span>
        </div>
      )}

      <nav className="flex flex-wrap items-center gap-2 border-b border-zinc-800/80 pb-3">
        <button type="button" onClick={() => setTab("listening")} className={tabCls(tab === "listening")}>
          <RadioTower className="h-3.5 w-3.5" />
          Listening Ports
        </button>
        <button type="button" onClick={() => setTab("connections")} className={tabCls(tab === "connections")}>
          <Link2 className="h-3.5 w-3.5" />
          Active Connections
        </button>
        <div className="ml-auto flex flex-wrap gap-2">
          {tab === "listening" && report && (
            <button
              type="button"
              disabled={busy !== null}
              onClick={() => void saveBaseline()}
              title="Remember the ports open now, so a port that opens later is marked New"
              className="inline-flex items-center gap-2 rounded-xl border border-zinc-800 bg-zinc-900 px-3.5 py-2 text-xs font-medium text-zinc-200 transition hover:border-indigo-500/40 disabled:opacity-40"
            >
              <Bookmark className={`h-3.5 w-3.5 ${busy === "baseline" ? "animate-pulse" : ""}`} />
              Mark as Expected
            </button>
          )}
          {report && (
            <button
              type="button"
              disabled={busy !== null}
              onClick={() => void exportReport()}
              title="Save the ports, connections and signatures as an HTML, CSV or JSON file"
              className="inline-flex items-center gap-2 rounded-xl border border-zinc-800 bg-zinc-900 px-3.5 py-2 text-xs font-medium text-zinc-200 transition hover:border-cyan-500/40 disabled:opacity-40"
            >
              <Download className={`h-3.5 w-3.5 ${busy === "export" ? "animate-pulse" : ""}`} />
              {busy === "export" ? "Exporting..." : "Export Report"}
            </button>
          )}
          <button
            type="button"
            disabled={busy !== null}
            onClick={() => void scan()}
            className="inline-flex items-center gap-2 rounded-xl border border-zinc-800 bg-zinc-900 px-3.5 py-2 text-xs font-medium text-zinc-200 transition hover:border-cyan-500/40 disabled:opacity-40"
          >
            <RefreshCw className={`h-3.5 w-3.5 ${busy === "scan" ? "animate-spin" : ""}`} />
            Re-Scan
          </button>
        </div>
      </nav>

      {!report || !conns ? (
        <section className="rounded-2xl border border-zinc-800/80 bg-[#09090d] p-10 text-center shadow-xl">
          <Network className={`mx-auto h-10 w-10 ${busy ? "animate-pulse text-cyan-400" : "text-zinc-600"}`} />
          <p className="mt-3 text-sm text-zinc-400">{busy ? "Reading ports and connections…" : "Click Re-Scan to list the open ports."}</p>
        </section>
      ) : (
        <>
          <section className="rounded-2xl border border-zinc-800/80 bg-[#09090d] p-5 shadow-xl">
            <div className="grid grid-cols-2 gap-3 md:grid-cols-4">
              {tab === "listening" ? (
                <>
                  <SummaryTile icon={RadioTower} label="Open ports" count={report.entries.length} tone="plain" />
                  <SummaryTile icon={Globe} label="Reachable" count={report.exposedCount} tone="warn" />
                  <SummaryTile icon={AlertTriangle} label="Risky" count={report.riskyCount} tone="bad" />
                  <SummaryTile icon={Sparkles} label="New since baseline" count={report.newCount} tone="info" />
                </>
              ) : (
                <>
                  <SummaryTile icon={Link2} label="Connections" count={conns.entries.length} tone="plain" />
                  <SummaryTile icon={Globe} label="To the internet" count={conns.publicCount} tone="warn" />
                  <SummaryTile icon={Laptop} label="Programs" count={conns.programCount} tone="plain" />
                  <SummaryTile icon={ShieldQuestion} label="Unsigned programs" count={unsignedPids.size} tone="warn" />
                </>
              )}
            </div>
            <p className="mt-3 text-xs text-zinc-500">
              Scanned {new Date(report.scannedAt).toLocaleTimeString()}.{" "}
              {tab === "listening"
                ? report.baselineAt
                  ? `Compared with the ports marked as expected on ${new Date(report.baselineAt).toLocaleString()}.`
                  : "No baseline yet: mark the current ports as expected to be told when a new one opens."
                : "Addresses are shown as numbers; nothing is looked up online. An unsigned program is not proof of malware, but one talking to the internet is worth checking."}
              {tab === "listening" && report.hiddenPaths > 0 && ` ${report.hiddenPaths} program path(s) need administrator rights to read; the name and PID are shown.`}
            </p>
          </section>

          <section className="space-y-3 rounded-2xl border border-zinc-800/80 bg-[#09090d] p-5 shadow-xl">
            <div className="flex flex-wrap items-center justify-between gap-2">
              <h3 className="flex items-center gap-2 text-sm font-semibold uppercase tracking-wider text-zinc-300">
                {tab === "listening" ? <RadioTower className="h-4 w-4 text-cyan-400" /> : <Link2 className="h-4 w-4 text-cyan-400" />}
                {tab === "listening" ? "Ports" : "Connections"}
                <span className="rounded-md bg-zinc-800 px-1.5 py-0.5 font-mono text-[11px] text-zinc-400">{shown}</span>
              </h3>
              <input
                type="search"
                value={query}
                onChange={(e) => setQuery(e.target.value)}
                placeholder="Filter by program, address, port or PID..."
                className="w-72 rounded-xl border border-zinc-800/80 bg-black px-3 py-2 text-xs text-white placeholder:text-zinc-600 focus:border-cyan-500 focus:outline-none"
              />
            </div>

            <div className="flex flex-wrap gap-1.5">
              {tab === "listening"
                ? portFilters.map(([id, label, n]) => (
                    <button key={id} type="button" onClick={() => setPortFilter(id)} className={filterCls(portFilter === id)}>
                      {label} <span className="ml-1 font-mono opacity-70">{n}</span>
                    </button>
                  ))
                : connFilters.map(([id, label, n]) => (
                    <button key={id} type="button" onClick={() => setConnFilter(id)} className={filterCls(connFilter === id)}>
                      {label} <span className="ml-1 font-mono opacity-70">{n}</span>
                    </button>
                  ))}
            </div>

            {shown === 0 ? (
              <p className="flex items-center gap-2 text-xs text-emerald-300/90">
                <CheckCircle2 className="h-3.5 w-3.5" />
                Nothing matches this filter.
              </p>
            ) : tab === "listening" ? (
              <ul className="space-y-2">
                {portRows.map((e: PortEntry) => {
                  const ex = EXPOSURE[e.exposure];
                  return (
                    <li
                      key={`${e.protocol}-${e.address}-${e.port}-${e.pid}`}
                      className={`rounded-xl border px-4 py-2.5 ${e.risk ? "border-rose-500/30 bg-rose-500/5" : "border-zinc-800/70 bg-black/60"}`}
                    >
                      <div className="flex flex-wrap items-center gap-3">
                        <div className="w-32 shrink-0">
                          <p className="font-mono text-sm font-semibold text-cyan-300">
                            {e.port} <span className="text-[11px] font-normal text-zinc-500">{e.protocol}</span>
                          </p>
                          <p className="truncate font-mono text-[11px] text-zinc-500" title={e.address}>
                            {e.address}
                          </p>
                        </div>
                        <span className={`${chip} shrink-0 ${ex.cls}`}>
                          <ex.icon className="h-3 w-3" />
                          {ex.label}
                        </span>
                        {owner(
                          e.process,
                          e.pid,
                          e.path,
                          e.isYecrypt,
                          e.isNew && (
                            <span className={`${chip} bg-cyan-500/15 text-cyan-300`}>
                              <Sparkles className="h-3 w-3" /> New
                            </span>
                          ),
                        )}
                        {actions(e.pid, e.process, e.isYecrypt, `${e.protocol} ${e.address}:${e.port} — ${e.process} (PID ${e.pid})${e.path ? ` — ${e.path}` : ""}`, e.path)}
                      </div>
                      {e.risk && (
                        <p className="mt-2 flex items-start gap-1.5 border-t border-zinc-800/60 pt-2 text-[11px] text-rose-300">
                          <AlertTriangle className="mt-0.5 h-3 w-3 shrink-0" />
                          {e.risk}. Make sure the Windows firewall blocks it unless you need it.
                        </p>
                      )}
                    </li>
                  );
                })}
              </ul>
            ) : (
              <ul className="space-y-2">
                {connRows.map((e: ConnEntry, i) => {
                  const rk = REMOTE[e.remoteKind];
                  const flagged = unsignedPids.has(e.pid) && e.remoteKind === "public";
                  return (
                    <li
                      key={`${e.pid}-${e.localPort}-${e.remoteAddress}-${e.remotePort}-${i}`}
                      className={`rounded-xl border px-4 py-2.5 ${flagged ? "border-amber-500/30 bg-amber-500/5" : "border-zinc-800/70 bg-black/60"}`}
                    >
                      <div className="flex flex-wrap items-center gap-3">
                        <div className="w-52 shrink-0">
                          <p className="truncate font-mono text-sm font-semibold text-cyan-300" title={`${e.remoteAddress}:${e.remotePort}`}>
                            {e.remoteAddress}
                            <span className="font-normal text-zinc-500">:{e.remotePort}</span>
                          </p>
                          <p className="text-[11px] text-zinc-500">
                            {e.state} · from port {e.localPort}
                          </p>
                        </div>
                        <span className={`${chip} shrink-0 ${rk.cls}`}>
                          <rk.icon className="h-3 w-3" />
                          {rk.label}
                        </span>
                        {owner(e.process, e.pid, e.path, e.isYecrypt)}
                        {actions(e.pid, e.process, e.isYecrypt, `${e.process} (PID ${e.pid}) → ${e.remoteAddress}:${e.remotePort} [${e.state}]${e.path ? ` — ${e.path}` : ""}`, e.path)}
                      </div>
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
