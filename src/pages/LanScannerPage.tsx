import { useEffect, useState } from "react";
import { invoke } from "@tauri-apps/api/core";
import { listen } from "@tauri-apps/api/event";
import { trackTask } from "../lib/bgTasks";
import {
  CheckCircle2,
  Laptop,
  Network,
  Radar,
  RefreshCw,
  ShieldAlert,
  ShieldCheck,
  Trash2,
} from "lucide-react";

interface LanOpenPort {
  port: number;
  service: string;
  note: string;
  risk: string;
}

interface LanDevice {
  ip: string;
  mac: string;
  vendor: string;
  hostname: string | null;
  entryType: string;
  isGateway: boolean;
  trusted: boolean;
  customLabel: string | null;
  firstSeenAt: string;
  lastSeenAt: string;
  openPorts: LanOpenPort[];
}

interface RogueDeviceAlert {
  id: string;
  detectedAt: string;
  ip: string;
  mac: string;
  vendor: string;
  hostname: string | null;
  message: string;
}

interface LanScanReport {
  scannedAt: string;
  subnetCidr: string | null;
  gatewayIp: string | null;
  monitorEnabled: boolean;
  totalDevices: number;
  unknownDevices: number;
  devices: LanDevice[];
  alerts: RogueDeviceAlert[];
}

export function LanScannerPage() {
  const [report, setReport] = useState<LanScanReport | null>(null);
  const [scanning, setScanning] = useState(false);
  const [portScanningIp, setPortScanningIp] = useState<string | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [notice, setNotice] = useState<string | null>(null);
  const [filterUnknown, setFilterUnknown] = useState(false);

  const loadStatus = async () => {
    try {
      const res = await invoke<LanScanReport>("get_lan_scanner_status");
      setReport(res);
    } catch (e) {
      setError(String(e));
    }
  };

  useEffect(() => {
    void loadStatus();
    const unlisten = listen<RogueDeviceAlert>("lan-scanner:rogue", () => {
      void loadStatus();
    });
    return () => {
      void unlisten.then((fn) => fn());
    };
  }, []);

  const handleScan = async () => {
    setScanning(true);
    setError(null);
    setNotice(null);
    try {
      const res = await trackTask("Sweeping LAN devices", "/lan-scanner", () =>
        invoke<LanScanReport>("scan_lan_devices")
      );
      setReport(res);
      setNotice(
        `Discovered ${res.totalDevices} active device(s) on ${res.subnetCidr ?? "local LAN"}.`
      );
    } catch (e) {
      setError(String(e));
    } finally {
      setScanning(false);
    }
  };

  const handleToggleMonitor = async () => {
    if (!report) return;
    try {
      const next = await invoke<boolean>("set_lan_monitor", {
        enabled: !report.monitorEnabled,
      });
      setReport({ ...report, monitorEnabled: next });
      setNotice(
        next ? "Background rogue-device monitor armed (60s)." : "Background LAN monitor paused."
      );
    } catch (e) {
      setError(String(e));
    }
  };

  const handleTrustDevice = async (mac: string, trusted: boolean, label?: string | null) => {
    try {
      const res = await invoke<LanScanReport>("trust_lan_device", {
        mac,
        trusted,
        label: label ?? null,
      });
      setReport(res);
    } catch (e) {
      setError(String(e));
    }
  };

  const handleTrustAll = async () => {
    try {
      const res = await invoke<LanScanReport>("trust_all_lan_devices");
      setReport(res);
      setNotice("All currently visible LAN devices added to Trusted Baseline.");
    } catch (e) {
      setError(String(e));
    }
  };

  const handleScanPorts = async (dev: LanDevice) => {
    setPortScanningIp(dev.ip);
    setError(null);
    try {
      const ports = await trackTask(`Scanning LAN ports (${dev.ip})`, "/lan-scanner", () =>
        invoke<LanOpenPort[]>("scan_lan_device_ports", {
          ip: dev.ip,
          mac: dev.mac,
        })
      );
      setReport((prev) =>
        prev
          ? {
              ...prev,
              devices: prev.devices.map((d) =>
                d.mac === dev.mac ? { ...d, openPorts: ports } : d
              ),
            }
          : prev
      );
    } catch (e) {
      setError(String(e));
    } finally {
      setPortScanningIp(null);
    }
  };

  const handleClearAlerts = async () => {
    await invoke("clear_lan_alerts");
    setReport((prev) => (prev ? { ...prev, alerts: [] } : prev));
  };

  const devices = (report?.devices ?? []).filter((d) =>
    filterUnknown ? !d.trusted : true
  );

  const portBadge = (risk: string) => {
    if (risk === "High") return "border-rose-500/40 bg-rose-500/15 text-rose-300";
    if (risk === "Medium") return "border-amber-500/40 bg-amber-500/15 text-amber-300";
    return "border-cyan-500/30 bg-cyan-500/10 text-cyan-300";
  };

  return (
    <div className="space-y-6">
      <header className="flex flex-wrap items-start justify-between gap-4">
        <div>
          <h1 className="text-2xl font-bold tracking-tight text-white">
            LAN Device &amp; Port Scanner
          </h1>
          <p className="mt-1 text-sm text-zinc-400">
            Maps active hosts on your local subnet (ARP, hostname, MAC OUI vendor), alerts via
            Notification Center when an unknown device joins, and checks common open ports for
            Shadow IT exposure.
          </p>
        </div>

        <div className="flex flex-wrap items-center gap-2">
          <button
            type="button"
            onClick={handleToggleMonitor}
            className={`inline-flex items-center gap-2 rounded-xl border px-3.5 py-2 text-xs font-semibold transition ${
              report?.monitorEnabled
                ? "border-emerald-500/40 bg-emerald-500/15 text-emerald-300"
                : "border-zinc-800 bg-zinc-900 text-zinc-400"
            }`}
          >
            <Radar className="h-4 w-4" />
            {report?.monitorEnabled ? "Rogue Monitor Armed" : "Monitor Off"}
          </button>

          <button
            type="button"
            onClick={handleScan}
            disabled={scanning}
            className="inline-flex items-center gap-2 rounded-xl bg-linear-to-r from-cyan-400 to-indigo-500 px-4 py-2 text-xs font-semibold text-black hover:brightness-110 disabled:opacity-50"
          >
            <RefreshCw className={`h-4 w-4 ${scanning ? "animate-spin" : ""}`} />
            {scanning ? "Sweeping LAN..." : "Scan LAN Devices"}
          </button>
        </div>
      </header>

      {error && (
        <div className="rounded-xl border border-rose-500/40 bg-rose-500/10 px-4 py-3 text-xs text-rose-200">
          {error}
        </div>
      )}

      {notice && (
        <div className="flex items-center gap-2 rounded-xl border border-emerald-500/40 bg-emerald-500/10 px-4 py-3 text-xs text-emerald-200">
          <CheckCircle2 className="h-4 w-4 shrink-0 text-emerald-400" />
          <span>{notice}</span>
        </div>
      )}

      {/* Summary Bar */}
      <section className="grid gap-3 md:grid-cols-4">
        <div className="rounded-2xl border border-zinc-800/80 bg-[#09090d] p-4">
          <p className="text-[11px] uppercase tracking-wider text-zinc-500">Subnet</p>
          <p className="mt-1 font-mono text-sm font-semibold text-white">
            {report?.subnetCidr ?? "—"}
          </p>
        </div>
        <div className="rounded-2xl border border-zinc-800/80 bg-[#09090d] p-4">
          <p className="text-[11px] uppercase tracking-wider text-zinc-500">Gateway</p>
          <p className="mt-1 font-mono text-sm font-semibold text-cyan-300">
            {report?.gatewayIp ?? "—"}
          </p>
        </div>
        <div className="rounded-2xl border border-zinc-800/80 bg-[#09090d] p-4">
          <p className="text-[11px] uppercase tracking-wider text-zinc-500">Active Hosts</p>
          <p className="mt-1 text-lg font-bold text-white">{report?.totalDevices ?? 0}</p>
        </div>
        <div className="rounded-2xl border border-zinc-800/80 bg-[#09090d] p-4">
          <p className="text-[11px] uppercase tracking-wider text-zinc-500">Unknown / Rogue</p>
          <p
            className={`mt-1 text-lg font-bold ${
              (report?.unknownDevices ?? 0) > 0 ? "text-amber-400" : "text-emerald-400"
            }`}
          >
            {report?.unknownDevices ?? 0}
          </p>
        </div>
      </section>

      {/* Rogue Alerts */}
      {report && report.alerts.length > 0 && (
        <section className="space-y-3 rounded-2xl border border-amber-500/30 bg-amber-500/5 p-5">
          <div className="flex items-center justify-between">
            <div className="flex items-center gap-2">
              <ShieldAlert className="h-4 w-4 text-amber-400" />
              <h2 className="text-xs font-semibold uppercase tracking-wider text-amber-200">
                Rogue Device Alerts ({report.alerts.length})
              </h2>
            </div>
            <button
              type="button"
              onClick={handleClearAlerts}
              className="inline-flex items-center gap-1 rounded-lg border border-zinc-800 bg-zinc-900 px-2.5 py-1 text-[11px] text-zinc-300 hover:text-rose-300"
            >
              <Trash2 className="h-3 w-3" />
              Clear Alerts
            </button>
          </div>
          <div className="space-y-1.5">
            {report.alerts.slice(0, 8).map((a) => (
              <div
                key={a.id}
                className="flex flex-wrap items-center justify-between gap-2 rounded-xl border border-amber-500/20 bg-black/50 px-3 py-2 text-xs"
              >
                <span className="text-zinc-200">{a.message}</span>
                <span className="font-mono text-[11px] text-zinc-500">
                  {new Date(a.detectedAt).toLocaleTimeString()}
                </span>
              </div>
            ))}
          </div>
        </section>
      )}

      {/* Devices List */}
      <section className="space-y-4 rounded-2xl border border-zinc-800/80 bg-[#09090d] p-5">
        <div className="flex flex-wrap items-center justify-between gap-3">
          <div className="flex items-center gap-2">
            <Laptop className="h-4 w-4 text-cyan-400" />
            <h2 className="text-xs font-semibold uppercase tracking-wider text-zinc-300">
              Discovered Hosts ({devices.length})
            </h2>
          </div>

          <div className="flex flex-wrap items-center gap-2">
            <label className="flex items-center gap-1.5 text-xs text-zinc-400">
              <input
                type="checkbox"
                checked={filterUnknown}
                onChange={(e) => setFilterUnknown(e.target.checked)}
                className="h-3.5 w-3.5 rounded border-zinc-700 bg-black accent-amber-400"
              />
              Unknown only
            </label>
            {(report?.unknownDevices ?? 0) > 0 && (
              <button
                type="button"
                onClick={handleTrustAll}
                className="rounded-xl border border-emerald-500/30 bg-emerald-500/10 px-3 py-1.5 text-[11px] font-semibold text-emerald-300 hover:bg-emerald-500/20"
              >
                Trust All Current
              </button>
            )}
          </div>
        </div>

        {devices.length === 0 ? (
          <div className="rounded-xl border border-dashed border-zinc-800 bg-black/40 p-8 text-center">
            <p className="text-xs text-zinc-400">
              Click <strong className="text-zinc-200">Scan LAN Devices</strong> to sweep your local
              subnet and inspect active hosts &amp; open ports.
            </p>
          </div>
        ) : (
          <div className="space-y-3">
            {devices.map((dev) => (
              <div
                key={`${dev.ip}-${dev.mac}`}
                className="space-y-2.5 rounded-xl border border-zinc-800/80 bg-black/50 p-4"
              >
                <div className="flex flex-wrap items-start justify-between gap-3">
                  <div className="space-y-1">
                    <div className="flex flex-wrap items-center gap-2">
                      <span className="font-mono text-sm font-bold text-white">{dev.ip}</span>
                      {dev.isGateway && (
                        <span className="rounded-full border border-cyan-500/40 bg-cyan-500/15 px-2 py-0.5 text-[10px] font-semibold text-cyan-300">
                          GATEWAY
                        </span>
                      )}
                      {dev.trusted ? (
                        <span className="inline-flex items-center gap-1 rounded-full border border-emerald-500/30 bg-emerald-500/10 px-2 py-0.5 text-[10px] font-semibold text-emerald-300">
                          <ShieldCheck className="h-3 w-3" />
                          Trusted
                        </span>
                      ) : (
                        <span className="inline-flex items-center gap-1 rounded-full border border-amber-500/40 bg-amber-500/15 px-2 py-0.5 text-[10px] font-semibold text-amber-300">
                          <ShieldAlert className="h-3 w-3" />
                          Unknown
                        </span>
                      )}
                      {dev.hostname && (
                        <span className="text-xs font-medium text-zinc-200">{dev.hostname}</span>
                      )}
                    </div>
                    <div className="flex flex-wrap gap-3 font-mono text-[11px] text-zinc-400">
                      <span>MAC: {dev.mac}</span>
                      <span>Vendor: {dev.vendor}</span>
                    </div>
                  </div>

                  <div className="flex flex-wrap items-center gap-2">
                    <button
                      type="button"
                      disabled={portScanningIp === dev.ip}
                      onClick={() => void handleScanPorts(dev)}
                      className="inline-flex items-center gap-1.5 rounded-lg border border-zinc-800 bg-zinc-900 px-3 py-1.5 text-[11px] font-medium text-zinc-200 hover:border-cyan-500/40 disabled:opacity-40"
                    >
                      <Network className="h-3.5 w-3.5 text-cyan-400" />
                      {portScanningIp === dev.ip ? "Scanning Ports..." : "Check Ports"}
                    </button>

                    <button
                      type="button"
                      onClick={() =>
                        void handleTrustDevice(dev.mac, !dev.trusted, dev.hostname ?? dev.vendor)
                      }
                      className={`rounded-lg border px-3 py-1.5 text-[11px] font-medium ${
                        dev.trusted
                          ? "border-zinc-800 bg-zinc-900 text-zinc-400 hover:text-amber-300"
                          : "border-emerald-500/30 bg-emerald-500/10 text-emerald-300 hover:bg-emerald-500/20"
                      }`}
                    >
                      {dev.trusted ? "Untrust" : "Trust Device"}
                    </button>
                  </div>
                </div>

                {dev.openPorts.length > 0 && (
                  <div className="flex flex-wrap gap-1.5 border-t border-zinc-800/60 pt-2.5">
                    {dev.openPorts.map((p) => (
                      <span
                        key={p.port}
                        title={p.note}
                        className={`inline-flex items-center gap-1.5 rounded-lg border px-2 py-1 font-mono text-[11px] ${portBadge(
                          p.risk
                        )}`}
                      >
                        <strong>:{p.port}</strong>
                        <span>{p.service}</span>
                      </span>
                    ))}
                  </div>
                )}
              </div>
            ))}
          </div>
        )}
      </section>
    </div>
  );
}
