import { useEffect, useMemo, useState } from "react";
import {
  AlertTriangle,
  Ban,
  CheckCircle2,
  Database,
  Globe,
  RefreshCw,
  RotateCcw,
  ShieldAlert,
  ShieldCheck,
} from "lucide-react";
import { Link } from "react-router";
import { api } from "../lib/tauri";

type SinkholeStatus = Awaited<ReturnType<typeof api.getSinkholeStatus>>;

export function SinkholePage() {
  const [status, setStatus] = useState<SinkholeStatus | null>(null);
  const [selectedIds, setSelectedIds] = useState<string[]>([]);
  const [allowlistText, setAllowlistText] = useState("");
  const [autoSync, setAutoSync] = useState(true);
  const [firewallIps, setFirewallIps] = useState(false);
  const [busy, setBusy] = useState<"apply" | "rollback" | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [notice, setNotice] = useState<string | null>(null);

  const syncFromStatus = (st: SinkholeStatus) => {
    setStatus(st);
    setSelectedIds(st.selectedDatasetIds);
    setAllowlistText(st.allowlist.join("\n"));
    setAutoSync(st.autoSyncWithDatasets);
    setFirewallIps(st.firewallBlockIps);
  };

  useEffect(() => {
    api
      .getSinkholeStatus()
      .then(syncFromStatus)
      .catch((e) => setError(String(e)));
  }, []);

  const parsedAllowlist = useMemo(
    () =>
      allowlistText
        .split(/[\r\n,]+/)
        .map((s) => s.trim().toLowerCase())
        .filter(Boolean),
    [allowlistText]
  );

  const toggleDataset = (id: string) => {
    setSelectedIds((prev) =>
      prev.includes(id) ? prev.filter((x) => x !== id) : [...prev, id]
    );
  };

  const handleApply = async () => {
    setBusy("apply");
    setError(null);
    setNotice(null);
    try {
      const next = await api.applySinkhole(
        selectedIds,
        parsedAllowlist,
        autoSync,
        firewallIps
      );
      syncFromStatus(next);
      setNotice(
        `System sinkhole applied: ${next.blockedDomainsCount.toLocaleString()} domain(s) blocked in hosts${
          next.blockedIpsCount > 0 ? ` and ${next.blockedIpsCount} IP(s) blocked in Windows Firewall` : ""
        }.`
      );
    } catch (e) {
      setError(String(e));
    } finally {
      setBusy(null);
    }
  };

  const handleRollback = async () => {
    setBusy("rollback");
    setError(null);
    setNotice(null);
    try {
      const next = await api.rollbackSinkhole();
      syncFromStatus(next);
      setNotice("Hosts file restored from backup and YeCrypt sinkhole rules removed.");
    } catch (e) {
      setError(String(e));
    } finally {
      setBusy(null);
    }
  };

  const totalSelectedEntries = useMemo(() => {
    if (!status) return 0;
    const set = new Set(selectedIds);
    return status.availableDatasets
      .filter((d) => set.has(d.id))
      .reduce((acc, d) => acc + d.entryCount, 0);
  }, [status, selectedIds]);

  return (
    <div className="mx-auto max-w-6xl space-y-6">
      <div className="flex flex-wrap items-start justify-between gap-4">
        <div>
          <h1 className="text-2xl font-bold tracking-tight text-zinc-100">
            Hosts &amp; Firewall Sinkhole
          </h1>
          <p className="mt-1 text-sm text-zinc-400">
            Blocks phishing, malware, and ransomware domains system-wide via the Windows{" "}
            <code className="rounded bg-zinc-900 px-1.5 py-0.5 font-mono text-xs text-zinc-300">
              hosts
            </code>{" "}
            file and optional Windows Firewall IP rules using your local Threat Intelligence
            datasets, with automatic backup and 1-click rollback.
          </p>
        </div>

        <div className="flex flex-wrap items-center gap-2">
          <button
            type="button"
            disabled={busy !== null || (!status?.enabled && (status?.hostsActiveCount ?? 0) === 0)}
            onClick={handleRollback}
            className="inline-flex items-center gap-1.5 rounded-xl border border-zinc-800 bg-zinc-900 px-3.5 py-2 text-xs font-medium text-zinc-200 hover:bg-zinc-800 disabled:opacity-40 transition-colors cursor-pointer"
          >
            <RotateCcw className={`h-4 w-4 text-amber-400 ${busy === "rollback" ? "animate-spin" : ""}`} />
            {busy === "rollback" ? "Rolling back..." : "1-Click Rollback"}
          </button>
          <button
            type="button"
            disabled={busy !== null || selectedIds.length === 0}
            onClick={handleApply}
            className="inline-flex items-center gap-2 rounded-xl bg-cyan-500 px-4 py-2 text-sm font-semibold text-zinc-950 hover:bg-cyan-400 disabled:opacity-50 transition-colors cursor-pointer"
          >
            <RefreshCw className={`h-4 w-4 ${busy === "apply" ? "animate-spin" : ""}`} />
            {busy === "apply" ? "Applying..." : status?.enabled ? "Sync Sinkhole" : "Enable & Apply Sinkhole"}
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

      {status?.pendingElevation && (
        <div className="flex items-center justify-between gap-3 rounded-2xl border border-amber-500/40 bg-amber-500/10 p-4 text-sm text-amber-200">
          <div className="flex items-center gap-2">
            <AlertTriangle className="h-4 w-4 shrink-0 text-amber-400" />
            <span>
              Threat datasets updated in the background. Click <strong>Sync Sinkhole</strong> to
              apply with Administrator approval.
            </span>
          </div>
        </div>
      )}

      {/* KPI Strip */}
      <div className="grid grid-cols-2 gap-3 sm:grid-cols-4">
        <div className="rounded-2xl border border-zinc-800/80 bg-[#09090d] p-4">
          <div className="flex items-center justify-between text-xs text-zinc-400">
            <span>System Sinkhole</span>
            {status?.enabled ? (
              <ShieldCheck className="h-4 w-4 text-emerald-400" />
            ) : (
              <ShieldAlert className="h-4 w-4 text-zinc-500" />
            )}
          </div>
          <div
            className={`mt-1 text-xl font-bold ${
              status?.enabled ? "text-emerald-400" : "text-zinc-300"
            }`}
          >
            {status?.enabled ? "Protected" : "Inactive"}
          </div>
          <div className="mt-0.5 text-[11px] text-zinc-500">
            {status?.lastAppliedAt ? `Applied ${status.lastAppliedAt}` : "Not applied yet"}
          </div>
        </div>

        <div className="rounded-2xl border border-zinc-800/80 bg-[#09090d] p-4">
          <div className="text-xs text-zinc-400">Active in Hosts File</div>
          <div className="mt-1 font-mono text-xl font-bold text-zinc-100">
            {(status?.hostsActiveCount ?? 0).toLocaleString()}
          </div>
          <div className="mt-0.5 text-[11px] text-zinc-500">0.0.0.0 sinkhole entries</div>
        </div>

        <div className="rounded-2xl border border-zinc-800/80 bg-[#09090d] p-4">
          <div className="text-xs text-zinc-400">Firewall IP Blocks</div>
          <div className="mt-1 font-mono text-xl font-bold text-cyan-300">
            {(status?.blockedIpsCount ?? 0).toLocaleString()}
          </div>
          <div className="mt-0.5 text-[11px] text-zinc-500">
            {firewallIps ? "Outbound rule active" : "Hosts-only mode"}
          </div>
        </div>

        <div className="rounded-2xl border border-zinc-800/80 bg-[#09090d] p-4">
          <div className="text-xs text-zinc-400">Automatic Backup</div>
          <div className="mt-1 text-xl font-bold text-zinc-100">
            {status?.hasBackup ? "Ready" : "On 1st apply"}
          </div>
          <div className="mt-0.5 text-[11px] text-zinc-500">
            {status?.backupCreatedAt ? `Saved ${status.backupCreatedAt}` : "Clean hosts snapshot"}
          </div>
        </div>
      </div>

      {/* Sync & Options */}
      <div className="rounded-2xl border border-zinc-800/80 bg-[#09090d] p-4 space-y-3">
        <div className="flex flex-wrap items-center justify-between gap-4">
          <label className="inline-flex items-center gap-2 text-xs font-medium text-zinc-200 cursor-pointer">
            <input
              type="checkbox"
              checked={autoSync}
              onChange={(e) => setAutoSync(e.target.checked)}
              className="rounded border-zinc-700 bg-zinc-900 accent-cyan-500"
            />
            Automatically sync sinkhole when scheduled Threat Intelligence datasets update
          </label>

          <label className="inline-flex items-center gap-2 text-xs font-medium text-zinc-200 cursor-pointer">
            <input
              type="checkbox"
              checked={firewallIps}
              onChange={(e) => setFirewallIps(e.target.checked)}
              className="rounded border-zinc-700 bg-zinc-900 accent-cyan-500"
            />
            Also block raw threat IPs via Windows Firewall (outbound rule)
          </label>
        </div>
      </div>

      {/* Datasets + Allowlist */}
      <div className="grid gap-4 lg:grid-cols-12">
        <section className="space-y-3 rounded-2xl border border-zinc-800/80 bg-[#09090d] p-4 lg:col-span-7">
          <div className="flex items-center justify-between">
            <div className="flex items-center gap-2">
              <Database className="h-4 w-4 text-cyan-400" />
              <h2 className="text-sm font-semibold text-zinc-100">
                Downloaded Threat Datasets ({selectedIds.length} selected ·{" "}
                {totalSelectedEntries.toLocaleString()} raw entries)
              </h2>
            </div>
            <Link to="/browser-scan" className="text-xs text-cyan-400 hover:underline">
              Manage Datasets
            </Link>
          </div>

          {!status || status.availableDatasets.length === 0 ? (
            <div className="rounded-xl border border-zinc-800/80 bg-zinc-950/60 p-6 text-center text-xs text-zinc-400 space-y-2">
              <Globe className="mx-auto h-7 w-7 text-zinc-500" />
              <p>No threat datasets downloaded yet.</p>
              <Link
                to="/browser-scan"
                className="inline-block rounded-lg border border-cyan-500/30 bg-cyan-500/10 px-3 py-1.5 text-xs font-medium text-cyan-300"
              >
                Download datasets in Browser Threat Scan
              </Link>
            </div>
          ) : (
            <div className="space-y-2 max-h-80 overflow-y-auto pr-1">
              {status.availableDatasets.map((ds) => {
                const checked = selectedIds.includes(ds.id);
                return (
                  <label
                    key={ds.id}
                    className={`flex items-center justify-between gap-3 rounded-xl border px-3.5 py-2.5 text-xs transition cursor-pointer ${
                      checked
                        ? "border-cyan-500/40 bg-cyan-500/10"
                        : "border-zinc-800/80 bg-zinc-950/60 hover:border-zinc-700"
                    }`}
                  >
                    <div className="flex min-w-0 items-center gap-3">
                      <input
                        type="checkbox"
                        checked={checked}
                        onChange={() => toggleDataset(ds.id)}
                        className="rounded border-zinc-700 bg-zinc-900 accent-cyan-500"
                      />
                      <div className="min-w-0">
                        <div className="flex flex-wrap items-center gap-1.5">
                          <span className="font-semibold text-zinc-100">{ds.name}</span>
                          <span className="rounded bg-zinc-900 px-1.5 py-0.5 text-[10px] uppercase text-zinc-400">
                            {ds.kind}
                          </span>
                          <span className="rounded bg-rose-500/15 px-1.5 py-0.5 text-[10px] uppercase text-rose-300">
                            {ds.threatType}
                          </span>
                        </div>
                        <div className="mt-0.5 text-[11px] text-zinc-500">
                          {ds.entryCount.toLocaleString()} entries
                          {ds.updatedAt ? ` · Updated ${ds.updatedAt}` : ""}
                        </div>
                      </div>
                    </div>
                  </label>
                );
              })}
            </div>
          )}
        </section>

        <section className="space-y-3 rounded-2xl border border-zinc-800/80 bg-[#09090d] p-4 lg:col-span-5">
          <div className="flex items-center gap-2">
            <Ban className="h-4 w-4 text-amber-400" />
            <h2 className="text-sm font-semibold text-zinc-100">Domain Allowlist (Exclusions)</h2>
          </div>
          <p className="text-xs text-zinc-400">
            One domain per line. Trusted core domains (e.g. google.com, microsoft.com, github.com)
            are excluded automatically.
          </p>
          <textarea
            value={allowlistText}
            onChange={(e) => setAllowlistText(e.target.value)}
            rows={10}
            placeholder={"example.org\ninternal.company.local"}
            className="w-full rounded-xl border border-zinc-800 bg-zinc-950/70 p-3 font-mono text-xs text-zinc-100 placeholder:text-zinc-600 focus:border-cyan-500/50 focus:outline-none"
          />
          <p className="text-[11px] text-zinc-500">
            {parsedAllowlist.length} custom domain(s) excluded · Click{" "}
            <strong className="text-zinc-300">
              {status?.enabled ? "Sync Sinkhole" : "Enable & Apply Sinkhole"}
            </strong>{" "}
            to apply changes.
          </p>
        </section>
      </div>
    </div>
  );
}
