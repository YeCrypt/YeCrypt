import { useEffect, useState } from "react";
import {
  AlertTriangle,
  CheckCircle2,
  Network,
  RefreshCw,
  ShieldAlert,
  ShieldCheck,
  ShieldOff,
  Trash2,
  Wifi,
} from "lucide-react";
import Select from "../components/Select";
import { api } from "../lib/tauri";

type VpnAuditReport = Awaited<ReturnType<typeof api.auditVpnGuard>>;
type VpnGuardStatus = Awaited<ReturnType<typeof api.getVpnGuardStatus>>;

const INTERVAL_OPTIONS = [
  { value: "10", label: "Every 10 seconds" },
  { value: "15", label: "Every 15 seconds" },
  { value: "30", label: "Every 30 seconds" },
  { value: "60", label: "Every 1 minute" },
];

export function VpnGuardPage() {
  const [report, setReport] = useState<VpnAuditReport | null>(null);
  const [status, setStatus] = useState<VpnGuardStatus | null>(null);
  const [busy, setBusy] = useState<"audit" | "rule" | null>(null);
  const [savingCfg, setSavingCfg] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [notice, setNotice] = useState<string | null>(null);

  useEffect(() => {
    api.getVpnGuardStatus().then(setStatus).catch(() => {});
  }, []);

  const runAudit = async () => {
    setBusy("audit");
    setError(null);
    setNotice(null);
    try {
      const res = await api.auditVpnGuard();
      setReport(res);
      setStatus(res.status);
    } catch (e) {
      setError(String(e));
    } finally {
      setBusy(null);
    }
  };

  const updateConfig = async (
    killSwitchArmed: boolean,
    monitorEnabled: boolean,
    intervalSeconds: number
  ) => {
    setSavingCfg(true);
    setError(null);
    try {
      const next = await api.setVpnGuardConfig(killSwitchArmed, monitorEnabled, intervalSeconds);
      setStatus(next);
    } catch (e) {
      setError(String(e));
    } finally {
      setSavingCfg(false);
    }
  };

  const handleToggleRule = async (enable: boolean) => {
    setBusy("rule");
    setError(null);
    setNotice(null);
    try {
      const next = await api.toggleVpnKillswitchRule(enable);
      setStatus(next);
      setNotice(
        enable
          ? "VPN Kill-Switch firewall rule engaged (non-VPN LAN/Wi-Fi outbound traffic blocked)."
          : "VPN Kill-Switch firewall rule removed — normal outbound traffic restored."
      );
    } catch (e) {
      setError(String(e));
    } finally {
      setBusy(null);
    }
  };

  const handleClearAlerts = async () => {
    try {
      setStatus(await api.clearVpnAlerts());
    } catch (e) {
      setError(String(e));
    }
  };

  return (
    <div className="space-y-6">
      <div className="flex flex-wrap items-start justify-between gap-4">
        <div>
          <h1 className="text-2xl font-bold tracking-tight text-white">
            VPN Kill-Switch &amp; DNS Leak Guard
          </h1>
          <p className="mt-1 text-sm text-zinc-400">
            Detects active VPN tunnels, checks non-VPN adapters for plaintext/ISP DNS leaks, and
            provides a Windows Firewall Kill-Switch that blocks non-VPN outbound traffic if the
            tunnel drops.
          </p>
        </div>

        <div className="flex flex-wrap items-center gap-2">
          {status?.killSwitchRuleActive ? (
            <button
              type="button"
              disabled={busy !== null}
              onClick={() => void handleToggleRule(false)}
              className="inline-flex items-center gap-1.5 rounded-xl border border-emerald-500/40 bg-emerald-500/15 px-3.5 py-2 text-xs font-semibold text-emerald-200 hover:bg-emerald-500/25 disabled:opacity-50 cursor-pointer"
            >
              <ShieldCheck className="h-4 w-4" />
              Disengage Kill-Switch
            </button>
          ) : (
            <button
              type="button"
              disabled={busy !== null}
              onClick={() => void handleToggleRule(true)}
              className="inline-flex items-center gap-1.5 rounded-xl border border-rose-500/40 bg-rose-500/10 px-3.5 py-2 text-xs font-semibold text-rose-200 hover:bg-rose-500/20 disabled:opacity-50 cursor-pointer"
            >
              <ShieldOff className="h-4 w-4" />
              Engage Kill-Switch Now
            </button>
          )}
          <button
            type="button"
            disabled={busy !== null}
            onClick={() => void runAudit()}
            className="inline-flex items-center gap-2 rounded-xl bg-cyan-500 px-4 py-2 text-sm font-semibold text-zinc-950 hover:bg-cyan-400 disabled:opacity-50 cursor-pointer"
          >
            <RefreshCw className={`h-4 w-4 ${busy === "audit" ? "animate-spin" : ""}`} />
            {busy === "audit" ? "Auditing..." : "Audit VPN & DNS"}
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

      {status && (
        <div className="rounded-2xl border border-zinc-800/80 bg-[#09090d] p-4 flex flex-wrap items-center justify-between gap-3">
          <div className="flex flex-wrap items-center gap-5">
            <label className="inline-flex items-center gap-2 text-xs font-medium text-zinc-200 cursor-pointer">
              <input
                type="checkbox"
                checked={status.killSwitchArmed}
                disabled={savingCfg}
                onChange={(e) =>
                  void updateConfig(e.target.checked, status.monitorEnabled, status.intervalSeconds)
                }
                className="rounded border-zinc-700 bg-zinc-900 accent-cyan-500"
              />
              Auto-engage Kill-Switch if active VPN drops
            </label>
            <label className="inline-flex items-center gap-2 text-xs font-medium text-zinc-200 cursor-pointer">
              <input
                type="checkbox"
                checked={status.monitorEnabled}
                disabled={savingCfg}
                onChange={(e) =>
                  void updateConfig(status.killSwitchArmed, e.target.checked, status.intervalSeconds)
                }
                className="rounded border-zinc-700 bg-zinc-900 accent-cyan-500"
              />
              Monitor DNS leaks in background
            </label>
          </div>
          <div className="flex flex-wrap items-center gap-3">
            <span className="text-[11px] text-zinc-500">
              Last audit:{" "}
              <span className="font-mono text-zinc-300">{status.lastAuditAt ?? "Never"}</span>
            </span>
            <div className="min-w-165px">
              <Select
                value={String(status.intervalSeconds)}
                disabled={savingCfg}
                onChange={(e) =>
                  void updateConfig(
                    status.killSwitchArmed,
                    status.monitorEnabled,
                    Number(e.target.value)
                  )
                }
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
              VPN &amp; Kill-Switch Alerts ({status.alerts.length})
            </div>
            <button
              type="button"
              onClick={() => void handleClearAlerts()}
              className="inline-flex items-center gap-1 rounded-lg border border-rose-500/30 bg-zinc-950/70 px-2.5 py-1 text-xs text-rose-200 hover:bg-zinc-900 cursor-pointer"
            >
              <Trash2 className="h-3.5 w-3.5" /> Clear
            </button>
          </div>
          <div className="space-y-1.5 max-h-40 overflow-y-auto pr-1">
            {status.alerts.map((a) => (
              <div
                key={a.id}
                className="flex flex-wrap items-center justify-between gap-2 rounded-xl border border-rose-500/20 bg-zinc-950/70 px-3 py-2 text-xs"
              >
                <span className="text-zinc-200">{a.message}</span>
                <span className="font-mono text-[11px] text-rose-400">{a.detectedAt}</span>
              </div>
            ))}
          </div>
        </div>
      )}

      {!report && busy === null && (
        <div className="rounded-2xl border border-zinc-800/80 bg-[#09090d] p-10 text-center space-y-3">
          <div className="mx-auto flex h-12 w-12 items-center justify-center rounded-2xl bg-cyan-500/10 text-cyan-400">
            <Network className="h-6 w-6" />
          </div>
          <h2 className="text-base font-semibold text-zinc-200">
            Ready to audit VPN tunnels &amp; DNS leaks
          </h2>
          <p className="mx-auto max-w-lg text-xs text-zinc-400">
            Click &ldquo;Audit VPN &amp; DNS&rdquo; to inspect active network adapters, default
            routes, and per-interface DNS servers.
          </p>
        </div>
      )}

      {report && (
        <>
          <div className="grid grid-cols-1 gap-3 sm:grid-cols-3">
            <div className="rounded-2xl border border-zinc-800/80 bg-[#09090d] p-4">
              <div className="text-xs text-zinc-400">VPN Tunnel Status</div>
              <div
                className={`mt-1 text-xl font-bold ${
                  report.vpnConnected ? "text-emerald-400" : "text-amber-300"
                }`}
              >
                {report.vpnConnected ? "Connected" : "No Active VPN"}
              </div>
              <div className="mt-0.5 truncate text-[11px] text-zinc-500">
                {report.activeVpnNames.join(", ") || "No WireGuard/OpenVPN/tunnel interface up"}
              </div>
            </div>

            <div className="rounded-2xl border border-zinc-800/80 bg-[#09090d] p-4">
              <div className="text-xs text-zinc-400">DNS Leak Check</div>
              <div
                className={`mt-1 text-xl font-bold ${
                  report.dnsLeakDetected ? "text-rose-300" : "text-emerald-400"
                }`}
              >
                {report.dnsLeakDetected ? "Leak Risk Found" : "No Leak Detected"}
              </div>
              <div className="mt-0.5 text-[11px] text-zinc-500">
                {report.dnsLeakReasons[0] ?? "DNS aligned with tunnel / encrypted resolvers"}
              </div>
            </div>

            <div className="rounded-2xl border border-zinc-800/80 bg-[#09090d] p-4">
              <div className="text-xs text-zinc-400">Firewall Kill-Switch</div>
              <div
                className={`mt-1 text-xl font-bold ${
                  report.status.killSwitchRuleActive ? "text-rose-300" : "text-zinc-200"
                }`}
              >
                {report.status.killSwitchRuleActive ? "BLOCKING NON-VPN" : "Standby"}
              </div>
              <div className="mt-0.5 text-[11px] text-zinc-500">
                Auto-arm: {report.status.killSwitchArmed ? "Enabled" : "Disabled"}
              </div>
            </div>
          </div>

          {report.dnsLeakDetected && (
            <div className="rounded-2xl border border-amber-500/40 bg-amber-500/10 p-4 space-y-1.5 text-xs text-amber-200">
              <div className="flex items-center gap-2 font-semibold">
                <AlertTriangle className="h-4 w-4 text-amber-400" />
                DNS Leak Warnings
              </div>
              {report.dnsLeakReasons.map((r, i) => (
                <div key={i} className="text-amber-100/90">
                  • {r}
                </div>
              ))}
            </div>
          )}

          <div className="rounded-2xl border border-zinc-800/80 bg-[#09090d] p-4 space-y-3">
            <h2 className="text-xs font-semibold uppercase tracking-wider text-zinc-400">
              Active Network Interfaces ({report.interfaces.length})
            </h2>
            <div className="space-y-2">
              {report.interfaces.map((iface) => (
                <div
                  key={iface.name}
                  className="flex flex-wrap items-center justify-between gap-3 rounded-xl border border-zinc-800/80 bg-zinc-950/60 px-3.5 py-2.5 text-xs"
                >
                  <div className="min-w-0 flex-1 space-y-0.5">
                    <div className="flex flex-wrap items-center gap-2">
                      <Wifi className="h-3.5 w-3.5 text-cyan-400" />
                      <span className="font-semibold text-white">{iface.name}</span>
                      {iface.isVpn && (
                        <span className="rounded bg-emerald-500/15 px-1.5 py-0.5 text-[10px] font-semibold uppercase text-emerald-300">
                          VPN Tunnel
                        </span>
                      )}
                      {iface.hasDefaultRoute && (
                        <span className="rounded bg-cyan-500/15 px-1.5 py-0.5 text-[10px] font-semibold uppercase text-cyan-300">
                          Default Route
                        </span>
                      )}
                    </div>
                    <div className="truncate text-[11px] text-zinc-500">{iface.description}</div>
                  </div>
                  <div className="font-mono text-[11px] text-zinc-300">
                    DNS: {iface.dnsServers.length > 0 ? iface.dnsServers.join(", ") : "None"}
                  </div>
                </div>
              ))}
            </div>
          </div>
        </>
      )}
    </div>
  );
}
