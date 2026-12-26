import { useEffect, useState } from "react";
import { Link } from "react-router";
import {
  AlertTriangle,
  CheckCircle2,
  Copy,
  HardDrive,
  Lock,
  RefreshCw,
  ShieldAlert,
  ShieldBan,
  ShieldCheck,
  ShieldX,
  Usb,
} from "lucide-react";
import Select from "../components/Select";
import { api, formatBytes } from "../lib/tauri";

type UsbScanReport = Awaited<ReturnType<typeof api.scanUsbDrives>>;
type UsbGuardStatus = Awaited<ReturnType<typeof api.getUsbGuardStatus>>;

const INTERVAL_OPTIONS = [
  { value: "10", label: "Every 10 seconds" },
  { value: "15", label: "Every 15 seconds" },
  { value: "30", label: "Every 30 seconds" },
  { value: "60", label: "Every 1 minute" },
];

export function UsbGuardPage() {
  const [report, setReport] = useState<UsbScanReport | null>(null);
  const [status, setStatus] = useState<UsbGuardStatus | null>(null);
  const [scanning, setScanning] = useState(false);
  const [savingCfg, setSavingCfg] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [notice, setNotice] = useState<string | null>(null);
  const [copiedHash, setCopiedHash] = useState<string | null>(null);
  const [quarantiningPath, setQuarantiningPath] = useState<string | null>(null);

  useEffect(() => {
    api.getUsbGuardStatus().then(setStatus).catch(() => {});
  }, []);

  const runScan = async () => {
    setScanning(true);
    setError(null);
    setNotice(null);
    try {
      const res = await api.scanUsbDrives();
      setReport(res);
      setStatus(res.status);
    } catch (e) {
      setError(String(e));
    } finally {
      setScanning(false);
    }
  };

  const updateConfig = async (enabled: boolean, intervalSeconds: number) => {
    setSavingCfg(true);
    setError(null);
    try {
      const next = await api.setUsbGuardConfig(enabled, intervalSeconds);
      setStatus(next);
    } catch (e) {
      setError(String(e));
    } finally {
      setSavingCfg(false);
    }
  };

  const clearAlerts = async () => {
    try {
      const next = await api.clearUsbAlerts();
      setStatus(next);
    } catch (e) {
      setError(String(e));
    }
  };

  const handleQuarantine = async (f: UsbScanReport["findings"][number]) => {
    setQuarantiningPath(f.path);
    setError(null);
    setNotice(null);
    try {
      const entry = await api.quarantineFile(f.path, "USB & Removable Media Guard", f.reason);
      setReport((prev) =>
        prev
          ? {
              ...prev,
              findings: prev.findings.filter((x) => x.path !== f.path),
            }
          : prev
      );
      setNotice(`Isolated '${entry.fileName}' into .yec Quarantine and shredded original.`);
    } catch (e) {
      setError(String(e));
    } finally {
      setQuarantiningPath(null);
    }
  };

  const riskBadge = (risk: string) => {
    if (risk === "Critical") {
      return (
        <span className="inline-flex items-center gap-1 rounded-md border border-rose-500/40 bg-rose-500/15 px-2 py-0.5 text-[10px] font-semibold uppercase text-rose-300">
          <ShieldX className="h-3 w-3" /> Critical
        </span>
      );
    }
    if (risk === "High") {
      return (
        <span className="inline-flex items-center gap-1 rounded-md border border-amber-500/40 bg-amber-500/15 px-2 py-0.5 text-[10px] font-semibold uppercase text-amber-300">
          <AlertTriangle className="h-3 w-3" /> High
        </span>
      );
    }
    if (risk === "Medium") {
      return (
        <span className="inline-flex items-center gap-1 rounded-md border border-yellow-500/30 bg-yellow-500/10 px-2 py-0.5 text-[10px] font-semibold uppercase text-yellow-200">
          Medium
        </span>
      );
    }
    return (
      <span className="inline-flex items-center gap-1 rounded-md border border-emerald-500/30 bg-emerald-500/10 px-2 py-0.5 text-[10px] font-semibold uppercase text-emerald-300">
        Low
      </span>
    );
  };

  return (
    <div className="space-y-6">
      <div className="flex flex-wrap items-start justify-between gap-4">
        <div>
          <h1 className="text-2xl font-bold tracking-tight text-white">
            USB &amp; Removable Media Guard
          </h1>
          <p className="mt-1 text-sm text-zinc-400">
            Monitors connected USB flash drives and external HDDs in real time, scanning drive roots
            for <code className="rounded bg-zinc-900 px-1.5 py-0.5 font-mono text-xs text-zinc-300">autorun.inf</code>,
            suspicious <code className="rounded bg-zinc-900 px-1.5 py-0.5 font-mono text-xs text-zinc-300">.lnk</code>{" "}
            shortcuts, and unsigned executables.
          </p>
        </div>

        <button
          type="button"
          onClick={() => void runScan()}
          disabled={scanning}
          className="inline-flex items-center gap-2 rounded-xl bg-cyan-500 px-4 py-2 text-sm font-semibold text-zinc-950 hover:bg-cyan-400 disabled:opacity-50 cursor-pointer"
        >
          <RefreshCw className={`h-4 w-4 ${scanning ? "animate-spin" : ""}`} />
          {scanning ? "Scanning Drives..." : "Scan USB Drives"}
        </button>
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
          <label className="inline-flex items-center gap-2 text-xs font-medium text-zinc-200 cursor-pointer">
            <input
              type="checkbox"
              checked={status.enabled}
              disabled={savingCfg}
              onChange={(e) => void updateConfig(e.target.checked, status.intervalSeconds)}
              className="rounded border-zinc-700 bg-zinc-900 accent-cyan-500"
            />
            Monitor for newly plugged USB drives in background
          </label>
          <div className="flex flex-wrap items-center gap-3">
            <span className="text-[11px] text-zinc-500">
              Last check: <span className="font-mono text-zinc-300">{status.lastScanAt ?? "Never"}</span>
            </span>
            <div className="min-w-165px">
              <Select
                value={String(status.intervalSeconds)}
                disabled={savingCfg}
                onChange={(e) => void updateConfig(status.enabled, Number(e.target.value))}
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
        <div className="rounded-2xl border border-amber-500/40 bg-amber-500/10 p-4 space-y-2.5">
          <div className="flex items-center justify-between gap-2">
            <div className="flex items-center gap-2 text-sm font-semibold text-amber-200">
              <Usb className="h-4 w-4 text-amber-400" />
              Removable Drive Connection Log ({status.alerts.length})
            </div>
            <button
              type="button"
              onClick={() => void clearAlerts()}
              className="rounded-lg border border-amber-500/30 bg-zinc-950/70 px-2.5 py-1 text-xs text-amber-200 hover:bg-zinc-900 cursor-pointer"
            >
              Clear
            </button>
          </div>
          <div className="space-y-1.5 max-h-40 overflow-y-auto pr-1">
            {status.alerts.slice(0, 8).map((a) => (
              <div
                key={a.id}
                className="flex flex-wrap items-center justify-between gap-2 rounded-xl border border-amber-500/20 bg-zinc-950/70 px-3 py-2 text-xs"
              >
                <span className="text-zinc-200">{a.message}</span>
                <span className="font-mono text-[11px] text-amber-400">{a.detectedAt}</span>
              </div>
            ))}
          </div>
        </div>
      )}

      {!report && !scanning && (
        <div className="rounded-2xl border border-zinc-800/80 bg-[#09090d] p-10 text-center space-y-3">
          <div className="mx-auto flex h-12 w-12 items-center justify-center rounded-2xl bg-cyan-500/10 text-cyan-400">
            <Usb className="h-6 w-6" />
          </div>
          <h2 className="text-base font-semibold text-zinc-200">
            Ready to inspect removable media
          </h2>
          <p className="mx-auto max-w-lg text-xs text-zinc-400">
            Click &ldquo;Scan USB Drives&rdquo; to inspect connected flash drives and external disks.
          </p>
        </div>
      )}

      {report && (
        <>
          {/* Connected Drives */}
          <section className="space-y-3">
            <h2 className="text-xs font-semibold uppercase tracking-wider text-zinc-400">
              Connected Removable Drives ({report.drives.length})
            </h2>
            {report.drives.length === 0 ? (
              <div className="rounded-2xl border border-zinc-800/80 bg-[#09090d] p-6 text-center text-xs text-zinc-400">
                No removable USB drives currently connected.
              </div>
            ) : (
              <div className="grid gap-3 sm:grid-cols-2">
                {report.drives.map((d) => (
                  <div
                    key={d.driveLetter}
                    className="rounded-2xl border border-zinc-800/80 bg-[#09090d] p-4 space-y-3"
                  >
                    <div className="flex items-start justify-between gap-2">
                      <div>
                        <div className="flex items-center gap-2">
                          <span className="rounded-md bg-cyan-500/15 px-2 py-0.5 font-mono text-xs font-bold text-cyan-300">
                            {d.driveLetter}
                          </span>
                          <span className="text-sm font-semibold text-white">{d.label}</span>
                        </div>
                        <p className="mt-1 text-xs text-zinc-400">
                          {d.fileSystem} · {formatBytes(d.freeBytes)} free of{" "}
                          {formatBytes(d.totalBytes)}
                        </p>
                      </div>
                      <span
                        className={`rounded-md px-2 py-0.5 text-[10px] font-semibold uppercase ${
                          d.findingCount > 0
                            ? "border border-amber-500/40 bg-amber-500/15 text-amber-300"
                            : "border border-emerald-500/30 bg-emerald-500/10 text-emerald-300"
                        }`}
                      >
                        {d.findingCount} root item(s)
                      </span>
                    </div>

                    <div className="flex flex-wrap items-center gap-2 pt-1">
                      <Link
                        to="/encrypt"
                        className="inline-flex items-center gap-1.5 rounded-xl border border-zinc-800 bg-zinc-900 px-3 py-1.5 text-xs font-medium text-zinc-200 hover:border-cyan-500/40"
                      >
                        <Lock className="h-3.5 w-3.5 text-cyan-400" /> Encrypt to .yec
                      </Link>
                      <Link
                        to="/disks"
                        className="inline-flex items-center gap-1.5 rounded-xl border border-zinc-800 bg-zinc-900 px-3 py-1.5 text-xs font-medium text-zinc-200 hover:border-indigo-500/40"
                      >
                        <HardDrive className="h-3.5 w-3.5 text-indigo-400" /> Create Hidden Disk
                      </Link>
                    </div>
                  </div>
                ))}
              </div>
            )}
          </section>

          {/* Root Findings */}
          <section className="space-y-3">
            <h2 className="text-xs font-semibold uppercase tracking-wider text-zinc-400">
              Drive Root Findings ({report.findings.length})
            </h2>
            {report.findings.length === 0 ? (
              <div className="rounded-2xl border border-zinc-800/80 bg-[#09090d] p-6 text-center text-xs text-zinc-400">
                <CheckCircle2 className="mx-auto mb-2 h-6 w-6 text-emerald-400" />
                No autorun.inf, shortcuts, or executables found in removable drive roots.
              </div>
            ) : (
              <div className="space-y-2.5">
                {report.findings.map((f) => (
                  <div
                    key={f.path}
                    className="rounded-2xl border border-zinc-800/80 bg-[#09090d] p-4 flex flex-wrap items-start justify-between gap-3"
                  >
                    <div className="min-w-0 flex-1 space-y-1">
                      <div className="flex flex-wrap items-center gap-2">
                        <span className="text-sm font-semibold text-white">{f.fileName}</span>
                        {riskBadge(f.riskLevel)}
                        <span className="rounded bg-zinc-900 px-2 py-0.5 text-[10px] uppercase text-zinc-400">
                          {f.category}
                        </span>
                        {f.signatureStatus === "Valid" && (
                          <span className="inline-flex items-center gap-1 rounded-md border border-emerald-500/30 bg-emerald-500/10 px-2 py-0.5 text-[10px] text-emerald-300">
                            <ShieldCheck className="h-3 w-3" /> Signed
                          </span>
                        )}
                        {(f.signatureStatus === "NotSigned" || f.signatureStatus === "Invalid") && (
                          <span className="inline-flex items-center gap-1 rounded-md border border-rose-500/30 bg-rose-500/10 px-2 py-0.5 text-[10px] text-rose-300">
                            <ShieldAlert className="h-3 w-3" /> {f.signatureStatus}
                          </span>
                        )}
                      </div>
                      <div className="truncate font-mono text-[11px] text-zinc-400">
                        {f.path} · {formatBytes(f.sizeBytes)}
                      </div>
                      <div className="text-xs text-zinc-400">{f.reason}</div>
                      {f.blake3 && (
                        <button
                          type="button"
                          onClick={async () => {
                            await navigator.clipboard.writeText(f.blake3!);
                            setCopiedHash(f.blake3!);
                            setTimeout(() => setCopiedHash(null), 1500);
                          }}
                          className="inline-flex items-center gap-1 font-mono text-[11px] text-zinc-500 hover:text-zinc-200 cursor-pointer"
                        >
                          BLAKE3: {f.blake3.slice(0, 16)}…
                          {copiedHash === f.blake3 ? (
                            <CheckCircle2 className="h-3 w-3 text-emerald-400" />
                          ) : (
                            <Copy className="h-3 w-3" />
                          )}
                        </button>
                      )}
                    </div>

                    <button
                      type="button"
                      disabled={quarantiningPath === f.path}
                      onClick={() => void handleQuarantine(f)}
                      className="inline-flex items-center gap-1.5 rounded-xl border border-rose-500/30 bg-rose-500/10 px-3 py-1.5 text-xs font-medium text-rose-300 hover:bg-rose-500/20 disabled:opacity-40 cursor-pointer"
                    >
                      <ShieldBan className="h-3.5 w-3.5" />
                      {quarantiningPath === f.path ? "Isolating..." : "Quarantine"}
                    </button>
                  </div>
                ))}
              </div>
            )}
          </section>
        </>
      )}
    </div>
  );
}
