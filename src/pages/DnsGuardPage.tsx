import { useEffect, useState } from "react";
import { invoke } from "@tauri-apps/api/core";
import { listen } from "@tauri-apps/api/event";
import {
  CheckCircle2,
  GlobeLock,
  Plus,
  RefreshCw,
  ShieldAlert,
  ShieldCheck,
  Trash2,
} from "lucide-react";
import { trackTask } from "../lib/bgTasks";

interface DnsInspectionReport {
  domain: string;
  checkedAt: string;
  dnssecValid: boolean;
  aRecords: string[];
  aaaaRecords: string[];
  nsRecords: string[];
  mxRecords: string[];
  spfRecord: string | null;
  spfStatus: string;
  dmarcRecord: string | null;
  dmarcStatus: string;
  securityScore: number;
  findings: string[];
}

interface MonitoredDomainEntry {
  domain: string;
  addedAt: string;
  lastCheckedAt: string;
  baselineA: string[];
  baselineNs: string[];
  baselineMx: string[];
  latest: DnsInspectionReport;
  driftDetected: boolean;
  driftDetails: string[];
}

interface DnsHijackAlert {
  id: string;
  detectedAt: string;
  domain: string;
  recordType: string;
  message: string;
}

interface DnsGuardStatus {
  monitorEnabled: boolean;
  domains: MonitoredDomainEntry[];
  alerts: DnsHijackAlert[];
}

export function DnsGuardPage() {
  const [domainInput, setDomainInput] = useState("");
  const [inspection, setInspection] = useState<DnsInspectionReport | null>(null);
  const [status, setStatus] = useState<DnsGuardStatus | null>(null);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [notice, setNotice] = useState<string | null>(null);

  const loadStatus = async () => {
    try {
      const st = await invoke<DnsGuardStatus>("get_dns_guard_status");
      setStatus(st);
    } catch (e) {
      setError(String(e));
    }
  };

  useEffect(() => {
    void loadStatus();
    const unlisten = listen<DnsHijackAlert>("dns-guard:alert", () => {
      void loadStatus();
    });
    return () => {
      void unlisten.then((fn) => fn());
    };
  }, []);

  const handleInspect = async () => {
    if (!domainInput.trim()) return;
    setBusy(true);
    setError(null);
    setNotice(null);
    try {
      const rep = await trackTask(`Inspecting DNS (${domainInput.trim()})`, "/dns-guard", () =>
        invoke<DnsInspectionReport>("inspect_domain_dns", { domain: domainInput })
      );
      setInspection(rep);
    } catch (e) {
      setError(String(e));
    } finally {
      setBusy(false);
    }
  };

  const handlePinDomain = async (dom?: string) => {
    const target = (dom ?? domainInput).trim();
    if (!target) return;
    setBusy(true);
    setError(null);
    setNotice(null);
    try {
      const st = await trackTask(`Pinning DNS baseline (${target})`, "/dns-guard", () =>
        invoke<DnsGuardStatus>("add_monitored_domain", { domain: target })
      );
      setStatus(st);
      setDomainInput("");
      setNotice(`Pinned A / NS / MX baseline for ${target}.`);
    } catch (e) {
      setError(String(e));
    } finally {
      setBusy(false);
    }
  };

  const handleCheckAll = async () => {
    setBusy(true);
    setError(null);
    setNotice(null);
    try {
      const st = await trackTask("Checking monitored DNS baselines", "/dns-guard", () =>
        invoke<DnsGuardStatus>("check_monitored_domains")
      );
      setStatus(st);
      setNotice("All monitored domains re-checked via DoH.");
    } catch (e) {
      setError(String(e));
    } finally {
      setBusy(false);
    }
  };

  const handleToggleMonitor = async () => {
    if (!status) return;
    const next = await invoke<boolean>("set_dns_monitor_enabled", {
      enabled: !status.monitorEnabled,
    });
    setStatus({ ...status, monitorEnabled: next });
  };

  const handleRemove = async (domain: string) => {
    const st = await invoke<DnsGuardStatus>("remove_monitored_domain", { domain });
    setStatus(st);
  };

  const handleAcceptDrift = async (domain: string) => {
    const st = await invoke<DnsGuardStatus>("accept_dns_baseline", { domain });
    setStatus(st);
    setNotice(`Accepted updated DNS baseline for ${domain}.`);
  };

  const handleClearAlerts = async () => {
    await invoke("clear_dns_alerts");
    setStatus((prev) => (prev ? { ...prev, alerts: [] } : prev));
  };

  return (
    <div className="space-y-6">
      <header className="flex flex-wrap items-start justify-between gap-4">
        <div>
          <h1 className="text-2xl font-bold tracking-tight text-white">
            Domain &amp; DNS Security Guard
          </h1>
          <p className="mt-1 text-sm text-zinc-400">
            Inspects <span className="font-mono text-zinc-300">DNSSEC</span>,{" "}
            <span className="font-mono text-zinc-300">SPF</span>,{" "}
            <span className="font-mono text-zinc-300">DMARC</span>, and{" "}
            <span className="font-mono text-zinc-300">A / NS / MX</span> records via
            DNS-over-HTTPS, and alerts via Notification Center on unexpected DNS changes.
          </p>
        </div>

        <div className="flex flex-wrap items-center gap-2">
          <button
            type="button"
            onClick={() => void handleToggleMonitor()}
            className={`inline-flex items-center gap-2 rounded-xl border px-3.5 py-2 text-xs font-semibold transition ${
              status?.monitorEnabled
                ? "border-emerald-500/40 bg-emerald-500/15 text-emerald-300"
                : "border-zinc-800 bg-zinc-900 text-zinc-400"
            }`}
          >
            <GlobeLock className="h-4 w-4" />
            {status?.monitorEnabled ? "Hijack Guard Armed" : "Monitor Paused"}
          </button>

          <button
            type="button"
            disabled={busy || !status?.domains.length}
            onClick={() => void handleCheckAll()}
            className="inline-flex items-center gap-2 rounded-xl bg-linear-to-r from-cyan-400 to-indigo-500 px-4 py-2 text-xs font-semibold text-black hover:brightness-110 disabled:opacity-40"
          >
            <RefreshCw className={`h-4 w-4 ${busy ? "animate-spin" : ""}`} />
            Check All Domains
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

      {/* Inspect / Pin Domain */}
      <section className="space-y-4 rounded-2xl border border-zinc-800/80 bg-[#09090d] p-5">
        <div className="flex flex-wrap gap-2">
          <input
            type="text"
            value={domainInput}
            onChange={(e) => setDomainInput(e.target.value)}
            onKeyDown={(e) => {
              if (e.key === "Enter") void handleInspect();
            }}
            placeholder="Enter domain (e.g. cloudflare.com or yourdomain.com)..."
            className="min-w-64 flex-1 rounded-xl border border-zinc-800 bg-black px-3.5 py-2 text-xs text-white focus:border-cyan-500 focus:outline-none"
          />
          <button
            type="button"
            disabled={busy || !domainInput.trim()}
            onClick={() => void handleInspect()}
            className="rounded-xl border border-zinc-800 bg-zinc-900 px-4 py-2 text-xs font-semibold text-zinc-200 hover:border-cyan-500/40 disabled:opacity-40"
          >
            Inspect DNS
          </button>
          <button
            type="button"
            disabled={busy || !domainInput.trim()}
            onClick={() => void handlePinDomain()}
            className="inline-flex items-center gap-1.5 rounded-xl border border-cyan-500/40 bg-cyan-500/15 px-4 py-2 text-xs font-semibold text-cyan-200 hover:bg-cyan-500/25 disabled:opacity-40"
          >
            <Plus className="h-4 w-4" />
            Pin &amp; Monitor
          </button>
        </div>

        {inspection && (
          <div className="space-y-3 rounded-xl border border-zinc-800 bg-black/50 p-4">
            <div className="flex flex-wrap items-center justify-between gap-2">
              <div className="flex flex-wrap items-center gap-2">
                <span className="text-sm font-bold text-white">{inspection.domain}</span>
                <span
                  className={`rounded-full border px-2.5 py-0.5 text-[10px] font-semibold ${
                    inspection.dnssecValid
                      ? "border-emerald-500/30 bg-emerald-500/10 text-emerald-300"
                      : "border-rose-500/30 bg-rose-500/10 text-rose-300"
                  }`}
                >
                  DNSSEC: {inspection.dnssecValid ? "VALID (AD)" : "NOT SIGNED"}
                </span>
                <span className="rounded-full border border-zinc-700 bg-zinc-900 px-2.5 py-0.5 text-[10px] text-zinc-300">
                  SPF: {inspection.spfStatus}
                </span>
                <span className="rounded-full border border-zinc-700 bg-zinc-900 px-2.5 py-0.5 text-[10px] text-zinc-300">
                  DMARC: {inspection.dmarcStatus}
                </span>
              </div>
              <span
                className={`text-sm font-extrabold ${
                  inspection.securityScore >= 80
                    ? "text-emerald-400"
                    : inspection.securityScore >= 50
                    ? "text-amber-400"
                    : "text-rose-400"
                }`}
              >
                Score: {inspection.securityScore}/100
              </span>
            </div>

            <div className="grid gap-2 text-[11px] md:grid-cols-3">
              <div className="rounded-lg border border-zinc-800/70 bg-[#09090d] p-2.5">
                <p className="font-semibold text-zinc-400">A / AAAA Records</p>
                <p className="mt-1 font-mono text-zinc-200">
                  {[...inspection.aRecords, ...inspection.aaaaRecords].join(", ") || "None"}
                </p>
              </div>
              <div className="rounded-lg border border-zinc-800/70 bg-[#09090d] p-2.5">
                <p className="font-semibold text-zinc-400">NS Records</p>
                <p className="mt-1 font-mono text-zinc-200">
                  {inspection.nsRecords.join(", ") || "None"}
                </p>
              </div>
              <div className="rounded-lg border border-zinc-800/70 bg-[#09090d] p-2.5">
                <p className="font-semibold text-zinc-400">MX Records</p>
                <p className="mt-1 font-mono text-zinc-200">
                  {inspection.mxRecords.join(", ") || "None"}
                </p>
              </div>
            </div>

            {inspection.findings.length > 0 && (
              <ul className="space-y-1 text-xs text-amber-300">
                {inspection.findings.map((f) => (
                  <li key={f}>&bull; {f}</li>
                ))}
              </ul>
            )}
          </div>
        )}
      </section>

      {/* Hijack Alerts */}
      {status && status.alerts.length > 0 && (
        <section className="space-y-3 rounded-2xl border border-rose-500/30 bg-rose-500/5 p-5">
          <div className="flex items-center justify-between">
            <div className="flex items-center gap-2">
              <ShieldAlert className="h-4 w-4 text-rose-400" />
              <h2 className="text-xs font-semibold uppercase tracking-wider text-rose-200">
                DNS Hijack / Drift Alerts ({status.alerts.length})
              </h2>
            </div>
            <button
              type="button"
              onClick={() => void handleClearAlerts()}
              className="inline-flex items-center gap-1 rounded-lg border border-zinc-800 bg-zinc-900 px-2.5 py-1 text-[11px] text-zinc-300 hover:text-rose-300"
            >
              <Trash2 className="h-3 w-3" />
              Clear
            </button>
          </div>
          <div className="space-y-1.5">
            {status.alerts.slice(0, 8).map((a) => (
              <div
                key={a.id}
                className="flex flex-wrap items-center justify-between gap-2 rounded-xl border border-rose-500/20 bg-black/50 px-3 py-2 text-xs"
              >
                <span className="text-zinc-200">{a.message}</span>
                <span className="font-mono text-[11px] text-zinc-500">
                  {new Date(a.detectedAt).toLocaleString()}
                </span>
              </div>
            ))}
          </div>
        </section>
      )}

      {/* Monitored Domains */}
      <section className="space-y-3 rounded-2xl border border-zinc-800/80 bg-[#09090d] p-5">
        <h2 className="text-xs font-semibold uppercase tracking-wider text-zinc-400">
          Pinned Domains ({status?.domains.length ?? 0})
        </h2>

        {!status || status.domains.length === 0 ? (
          <p className="rounded-xl border border-dashed border-zinc-800 bg-black/40 p-6 text-center text-xs text-zinc-500">
            No domains pinned yet. Pin a domain above to monitor its A, NS, and MX records for
            unexpected changes.
          </p>
        ) : (
          <div className="space-y-3">
            {status.domains.map((d) => (
              <div
                key={d.domain}
                className="space-y-2 rounded-xl border border-zinc-800/80 bg-black/50 p-4"
              >
                <div className="flex flex-wrap items-center justify-between gap-2">
                  <div className="flex flex-wrap items-center gap-2">
                    <span className="text-sm font-bold text-white">{d.domain}</span>
                    {d.driftDetected ? (
                      <span className="inline-flex items-center gap-1 rounded-full border border-rose-500/40 bg-rose-500/15 px-2.5 py-0.5 text-[10px] font-semibold text-rose-300">
                        <ShieldAlert className="h-3 w-3" />
                        RECORD DRIFT DETECTED
                      </span>
                    ) : (
                      <span className="inline-flex items-center gap-1 rounded-full border border-emerald-500/30 bg-emerald-500/10 px-2.5 py-0.5 text-[10px] font-semibold text-emerald-300">
                        <ShieldCheck className="h-3 w-3" />
                        Baseline Intact
                      </span>
                    )}
                    <span className="text-[11px] text-zinc-400">
                      DNSSEC: {d.latest.dnssecValid ? "Yes" : "No"} &bull; SPF:{" "}
                      {d.latest.spfStatus} &bull; DMARC: {d.latest.dmarcStatus}
                    </span>
                  </div>

                  <div className="flex items-center gap-2">
                    {d.driftDetected && (
                      <button
                        type="button"
                        onClick={() => void handleAcceptDrift(d.domain)}
                        className="rounded-lg border border-amber-500/30 bg-amber-500/10 px-2.5 py-1 text-[11px] font-medium text-amber-300 hover:bg-amber-500/20"
                      >
                        Accept New Baseline
                      </button>
                    )}
                    <button
                      type="button"
                      onClick={() => void handleRemove(d.domain)}
                      className="rounded-lg border border-zinc-800 bg-zinc-900 px-2.5 py-1 text-[11px] text-zinc-400 hover:text-rose-300"
                    >
                      Remove
                    </button>
                  </div>
                </div>

                {d.driftDetails.length > 0 && (
                  <p className="font-mono text-[11px] text-rose-300">
                    {d.driftDetails.join(" | ")}
                  </p>
                )}
                <p className="font-mono text-[11px] text-zinc-500">
                  A: {d.latest.aRecords.join(", ") || "—"} &bull; NS:{" "}
                  {d.latest.nsRecords.join(", ") || "—"} &bull; MX:{" "}
                  {d.latest.mxRecords.join(", ") || "—"}
                </p>
              </div>
            ))}
          </div>
        )}
      </section>
    </div>
  );
}
