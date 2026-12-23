import { useEffect, useMemo, useState } from "react";
import {
  AlertTriangle,
  CheckCircle2,
  Lock,
  RefreshCw,
  RotateCcw,
  Router,
  Search,
  ShieldAlert,
  ShieldCheck,
  Wifi,
} from "lucide-react";
import { api } from "../lib/tauri";

type NetworkAuditReport = Awaited<ReturnType<typeof api.runNetworkSecurityAudit>>;

export function NetworkAuditPage() {
  const [report, setReport] = useState<NetworkAuditReport | null>(null);
  const [scanning, setScanning] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [arpQuery, setArpQuery] = useState("");

  const runAudit = async () => {
    setScanning(true);
    setError(null);
    try {
      const res = await api.runNetworkSecurityAudit();
      setReport(res);
    } catch (e) {
      setError(String(e));
    } finally {
      setScanning(false);
    }
  };

  useEffect(() => {
    void runAudit();
  }, []);

  const toggleArpMonitor = async () => {
    if (!report) return;
    try {
      const next = await api.setArpMonitor(!report.arpMonitorEnabled);
      setReport((prev) => (prev ? { ...prev, arpMonitorEnabled: next } : prev));
    } catch (e) {
      setError(String(e));
    }
  };

  const handleResetPin = async () => {
    try {
      await api.resetGatewayPin();
      await runAudit();
    } catch (e) {
      setError(String(e));
    }
  };

  const filteredArp = useMemo(() => {
    if (!report) return [];
    const q = arpQuery.trim().toLowerCase();
    if (!q) return report.arpEntries;
    return report.arpEntries.filter(
      (e) =>
        e.ip.toLowerCase().includes(q) ||
        e.mac.toLowerCase().includes(q) ||
        e.entryType.toLowerCase().includes(q)
    );
  }, [report, arpQuery]);

  const wifiBadge = (lvl: NetworkAuditReport["wifi"]["securityLevel"]) => {
    if (lvl === "secure") return "border-emerald-500/40 bg-emerald-500/15 text-emerald-300";
    if (lvl === "open") return "border-rose-500/40 bg-rose-500/15 text-rose-300";
    if (lvl === "weak") return "border-amber-500/40 bg-amber-500/15 text-amber-300";
    return "border-zinc-700 bg-zinc-800/70 text-zinc-400";
  };

  const dnsBadge = (status: NetworkAuditReport["dns"]["status"]) => {
    if (status === "encrypted") return "border-emerald-500/40 bg-emerald-500/15 text-emerald-300";
    if (status === "capable") return "border-cyan-500/40 bg-cyan-500/15 text-cyan-300";
    if (status === "plaintext") return "border-amber-500/40 bg-amber-500/15 text-amber-300";
    return "border-zinc-700 bg-zinc-800/70 text-zinc-400";
  };

  return (
    <div className="mx-auto max-w-6xl space-y-6">
      <div className="flex flex-wrap items-start justify-between gap-4">
        <div>
          <h1 className="text-2xl font-bold tracking-tight text-zinc-100">
            Wi-Fi &amp; Network Security Audit
          </h1>
          <p className="mt-1 text-sm text-zinc-400">
            Inspects Wi-Fi encryption (WPA3/WPA2 vs WEP/Open), DNS encryption (DoH/DoT), and monitors the local ARP table for gateway MAC spoofing.
          </p>
        </div>

        <div className="flex flex-wrap items-center gap-2">
          {report && (
            <>
              <button
                type="button"
                onClick={toggleArpMonitor}
                className={`inline-flex items-center gap-2 rounded-xl border px-3.5 py-2 text-xs font-medium transition-colors cursor-pointer ${
                  report.arpMonitorEnabled
                    ? "border-emerald-500/40 bg-emerald-500/10 text-emerald-300 hover:bg-emerald-500/20"
                    : "border-zinc-800 bg-zinc-900 text-zinc-400 hover:text-zinc-200"
                }`}
              >
                <ShieldCheck className="h-4 w-4" />
                ARP Monitor: {report.arpMonitorEnabled ? "Active" : "Paused"}
              </button>
              <button
                type="button"
                onClick={handleResetPin}
                title="Re-pin the current gateway MAC address and clear ARP alerts"
                className="inline-flex items-center gap-1.5 rounded-xl border border-zinc-800 bg-zinc-900 px-3 py-2 text-xs text-zinc-300 hover:bg-zinc-800 transition-colors cursor-pointer"
              >
                <RotateCcw className="h-3.5 w-3.5" />
                Reset Gateway Pin
              </button>
            </>
          )}
          <button
            type="button"
            onClick={runAudit}
            disabled={scanning}
            className="inline-flex items-center gap-2 rounded-xl bg-cyan-500 px-4 py-2 text-sm font-semibold text-zinc-950 hover:bg-cyan-400 disabled:opacity-50 transition-colors cursor-pointer"
          >
            <RefreshCw className={`h-4 w-4 ${scanning ? "animate-spin" : ""}`} />
            {scanning ? "Auditing..." : "Run Network Audit"}
          </button>
        </div>
      </div>

      {error && (
        <div className="rounded-xl border border-rose-500/40 bg-rose-500/10 p-3 text-sm text-rose-300">
          {error}
        </div>
      )}

      {report && (
        <>
          <div className="grid grid-cols-1 gap-4 lg:grid-cols-3">
            {/* Wi-Fi Card */}
            <div className="rounded-2xl border border-zinc-800/80 bg-zinc-900/50 p-5 space-y-3">
              <div className="flex items-center justify-between gap-2">
                <div className="flex items-center gap-2 text-sm font-semibold text-zinc-100">
                  <Wifi className="h-4 w-4 text-cyan-400" />
                  Wi-Fi Encryption
                </div>
                <span
                  className={`rounded-md border px-2 py-0.5 text-[10px] font-semibold uppercase ${wifiBadge(
                    report.wifi.securityLevel
                  )}`}
                >
                  {report.wifi.securityLevel}
                </span>
              </div>

              {report.wifi.connected ? (
                <div className="space-y-1.5 text-xs">
                  <div className="flex justify-between">
                    <span className="text-zinc-500">SSID</span>
                    <span className="font-medium text-zinc-100">{report.wifi.ssid}</span>
                  </div>
                  <div className="flex justify-between">
                    <span className="text-zinc-500">Authentication</span>
                    <span className="font-mono text-zinc-200">{report.wifi.authentication}</span>
                  </div>
                  <div className="flex justify-between">
                    <span className="text-zinc-500">Cipher</span>
                    <span className="font-mono text-zinc-200">{report.wifi.cipher}</span>
                  </div>
                  <div className="flex justify-between">
                    <span className="text-zinc-500">Signal / BSSID</span>
                    <span className="font-mono text-zinc-400">
                      {report.wifi.signalPercent !== null ? `${report.wifi.signalPercent}%` : "—"} ·{" "}
                      {report.wifi.bssid || "—"}
                    </span>
                  </div>
                </div>
              ) : (
                <div className="text-xs text-zinc-400">No active Wi-Fi interface connected.</div>
              )}

              <p className="text-[11px] text-zinc-400 border-t border-zinc-800/70 pt-2">
                {report.wifi.summary}
              </p>
            </div>

            {/* DNS Card */}
            <div className="rounded-2xl border border-zinc-800/80 bg-zinc-900/50 p-5 space-y-3">
              <div className="flex items-center justify-between gap-2">
                <div className="flex items-center gap-2 text-sm font-semibold text-zinc-100">
                  <Lock className="h-4 w-4 text-cyan-400" />
                  DNS Privacy (DoH / DoT)
                </div>
                <span
                  className={`rounded-md border px-2 py-0.5 text-[10px] font-semibold uppercase ${dnsBadge(
                    report.dns.status
                  )}`}
                >
                  {report.dns.status}
                </span>
              </div>

              <div className="space-y-1.5 text-xs">
                <div>
                  <span className="text-zinc-500 block mb-1">Configured DNS Servers</span>
                  {report.dns.servers.length > 0 ? (
                    <div className="flex flex-wrap gap-1.5">
                      {report.dns.servers.map((s) => (
                        <span
                          key={s}
                          className="rounded bg-zinc-800 px-2 py-0.5 font-mono text-[11px] text-zinc-200"
                        >
                          {s}
                        </span>
                      ))}
                    </div>
                  ) : (
                    <span className="text-zinc-400">None detected</span>
                  )}
                </div>
                {report.dns.knownEncryptedProvider && (
                  <div className="text-[11px] text-cyan-300">
                    {report.dns.knownEncryptedProvider}
                  </div>
                )}
              </div>

              <p className="text-[11px] text-zinc-400 border-t border-zinc-800/70 pt-2">
                {report.dns.summary}
              </p>
            </div>

            {/* Gateway & ARP Guard Card */}
            <div className="rounded-2xl border border-zinc-800/80 bg-zinc-900/50 p-5 space-y-3">
              <div className="flex items-center justify-between gap-2">
                <div className="flex items-center gap-2 text-sm font-semibold text-zinc-100">
                  <Router className="h-4 w-4 text-cyan-400" />
                  Gateway &amp; ARP Guard
                </div>
                {report.alerts.length > 0 || report.duplicateMacDetected ? (
                  <span className="rounded-md border border-rose-500/40 bg-rose-500/15 px-2 py-0.5 text-[10px] font-semibold uppercase text-rose-300">
                    Alert
                  </span>
                ) : (
                  <span className="rounded-md border border-emerald-500/40 bg-emerald-500/15 px-2 py-0.5 text-[10px] font-semibold uppercase text-emerald-300">
                    Protected
                  </span>
                )}
              </div>

              <div className="space-y-1.5 text-xs">
                <div className="flex justify-between">
                  <span className="text-zinc-500">Default Gateway</span>
                  <span className="font-mono text-zinc-100">{report.gatewayIp ?? "—"}</span>
                </div>
                <div className="flex justify-between">
                  <span className="text-zinc-500">Current MAC</span>
                  <span className="font-mono text-zinc-200">{report.gatewayMac ?? "—"}</span>
                </div>
                <div className="flex justify-between">
                  <span className="text-zinc-500">Pinned MAC</span>
                  <span className="font-mono text-emerald-300">
                    {report.pinnedGatewayMac ?? "—"}
                  </span>
                </div>
              </div>

              <p className="text-[11px] text-zinc-400 border-t border-zinc-800/70 pt-2">
                {report.duplicateMacDetected
                  ? "Warning: Two or more IPs share the same MAC address in your ARP cache."
                  : `Gateway MAC is pinned in memory. Audited at ${report.scannedAt}.`}
              </p>
            </div>
          </div>

          {/* ARP Alerts */}
          {report.alerts.length > 0 && (
            <div className="rounded-2xl border border-rose-500/40 bg-rose-500/10 p-4 space-y-2">
              <div className="flex items-center gap-2 text-sm font-semibold text-rose-200">
                <ShieldAlert className="h-4 w-4 text-rose-400" />
                ARP Spoofing Alerts ({report.alerts.length})
              </div>
              <div className="space-y-2">
                {report.alerts.map((a) => (
                  <div
                    key={a.id}
                    className="rounded-xl border border-rose-500/30 bg-zinc-950/70 px-3 py-2 text-xs text-rose-200 flex flex-wrap items-center justify-between gap-2"
                  >
                    <span>{a.message}</span>
                    <span className="text-[11px] text-rose-400">{a.detectedAt}</span>
                  </div>
                ))}
              </div>
            </div>
          )}

          {/* ARP Table */}
          <div className="rounded-2xl border border-zinc-800/80 bg-zinc-900/50 p-4 space-y-3">
            <div className="flex flex-wrap items-center justify-between gap-3">
              <div className="flex items-center gap-2">
                <h2 className="text-sm font-semibold text-zinc-100">
                  Local ARP Table ({report.arpEntries.length})
                </h2>
                {!report.duplicateMacDetected && report.alerts.length === 0 && (
                  <span className="inline-flex items-center gap-1 text-[11px] text-emerald-400">
                    <CheckCircle2 className="h-3.5 w-3.5" /> No duplicate MACs
                  </span>
                )}
              </div>
              <div className="relative min-w-220px">
                <Search className="pointer-events-none absolute left-3 top-1/2 h-3.5 w-3.5 -translate-y-1/2 text-zinc-500" />
                <input
                  type="text"
                  value={arpQuery}
                  onChange={(e) => setArpQuery(e.target.value)}
                  placeholder="Filter IP or MAC..."
                  className="w-full rounded-xl border border-zinc-800 bg-zinc-950/70 pl-8 pr-3 py-1.5 text-xs text-zinc-100 placeholder:text-zinc-600 focus:border-cyan-500/50 focus:outline-none"
                />
              </div>
            </div>

            <div className="overflow-x-auto">
              <table className="w-full text-left text-xs">
                <thead>
                  <tr className="border-b border-zinc-800/80 text-zinc-500">
                    <th className="py-2 pr-4 font-medium">IPv4 Address</th>
                    <th className="py-2 pr-4 font-medium">MAC Address</th>
                    <th className="py-2 pr-4 font-medium">Type</th>
                    <th className="py-2 font-medium">Status</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-zinc-800/50">
                  {filteredArp.map((e) => (
                    <tr key={`${e.ip}-${e.mac}`} className="text-zinc-300">
                      <td className="py-2 pr-4 font-mono">
                        {e.ip}
                        {e.isGateway && (
                          <span className="ml-2 rounded bg-cyan-500/15 border border-cyan-500/30 px-1.5 py-0.5 font-sans text-[10px] text-cyan-300">
                            Gateway
                          </span>
                        )}
                      </td>
                      <td className="py-2 pr-4 font-mono text-zinc-400">{e.mac}</td>
                      <td className="py-2 pr-4 capitalize text-zinc-400">{e.entryType}</td>
                      <td className="py-2">
                        {e.duplicateMac ? (
                          <span className="inline-flex items-center gap-1 rounded border border-rose-500/40 bg-rose-500/15 px-1.5 py-0.5 text-[10px] text-rose-300">
                            <AlertTriangle className="h-3 w-3" /> Duplicate MAC
                          </span>
                        ) : (
                          <span className="text-[11px] text-zinc-500">OK</span>
                        )}
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          </div>
        </>
      )}
    </div>
  );
}
