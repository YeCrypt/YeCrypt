import { useEffect, useState } from "react";
import { open, save } from "@tauri-apps/plugin-dialog";
import {
  AlertTriangle,
  CheckCircle2,
  Clock,
  FileCheck2,
  FolderOpen,
  Search,
} from "lucide-react";
import Select from "../components/Select";
import { api, formatBytes } from "../lib/tauri";
import type { SigningKeySummary } from "../types/crypto";

type IocReport = Awaited<ReturnType<typeof api.extractIocsFromPath>>;
type TimelineItem = Awaited<ReturnType<typeof api.getIncidentTimeline>>[number];

export function ForensicsHubPage() {
  const [targetPath, setTargetPath] = useState("");
  const [iocReport, setIocReport] = useState<IocReport | null>(null);
  const [timeline, setTimeline] = useState<TimelineItem[]>([]);
  const [sigKeys, setSigKeys] = useState<SigningKeySummary[]>([]);
  const [selectedKeyId, setSelectedKeyId] = useState("");
  const [keyPass, setKeyPass] = useState("");

  const [busy, setBusy] = useState(false);
  const [notice, setNotice] = useState<string | null>(null);
  const [error, setError] = useState<string | null>(null);

  useEffect(() => {
    api.getIncidentTimeline().then(setTimeline).catch(() => {});
    api
      .listSigningKeys()
      .then((list) => {
        setSigKeys(list);
        if (list[0]) setSelectedKeyId(list[0].id);
      })
      .catch(() => {});
  }, []);

  const handleExtract = async (override?: string) => {
    const p = (override ?? targetPath).trim();
    if (!p) {
      setError("Select a binary, script, or log file first.");
      return;
    }
    setBusy(true);
    setError(null);
    try {
      const rep = await api.extractIocsFromPath(p);
      setIocReport(rep);
    } catch (e) {
      setError(String(e));
    } finally {
      setBusy(false);
    }
  };

  const handleExportEvidence = async () => {
    if (!selectedKeyId) {
      setError("Create or select an ML-DSA-87 signing key in Signatures first.");
      return;
    }
    const dest = await save({
      defaultPath: `yecrypt-evidence-${new Date().toISOString().slice(0, 10)}.json`,
      filters: [{ name: "JSON Evidence", extensions: ["json"] }],
    });
    if (!dest) return;
    setBusy(true);
    setError(null);
    setNotice(null);
    try {
      const res = await api.exportSignedEvidenceBundle({
        signingKeyId: selectedKeyId,
        keyPassphrase: keyPass || undefined,
        outputPath: dest,
        iocReport: iocReport ?? undefined,
      });
      setNotice(
        `Signed evidence bundle exported (${res.itemCount} timeline items) + ${res.signaturePath}`
      );
    } catch (e) {
      setError(String(e));
    } finally {
      setBusy(false);
    }
  };

  const allHits = iocReport
    ? [...iocReport.urls, ...iocReport.domains, ...iocReport.ips, ...iocReport.hashes]
    : [];

  return (
    <div className="space-y-6">
      <div>
        <h1 className="text-2xl font-bold tracking-tight text-white">
          Forensics, IoC Extractor &amp; Incident Timeline
        </h1>
        <p className="mt-1 text-sm text-zinc-400">
          Extracts IPs, URLs, domains, and hashes from binaries or logs (cross-checked against local
          threat feeds), displays a unified incident timeline, and exports ML-DSA-87 signed evidence
          bundles.
        </p>
      </div>

      {error && (
        <div className="rounded-xl border border-rose-500/40 bg-rose-500/10 p-3 text-sm text-rose-300">
          {error}
        </div>
      )}
      {notice && (
        <div className="rounded-xl border border-emerald-500/40 bg-emerald-500/10 p-3 text-sm text-emerald-300">
          {notice}
        </div>
      )}

      {/* IoC Extractor */}
      <section className="rounded-2xl border border-zinc-800/80 bg-[#09090d] p-4 space-y-4">
        <div className="flex flex-wrap gap-2">
          <input
            type="text"
            value={targetPath}
            onChange={(e) => setTargetPath(e.target.value)}
            placeholder="Select suspicious binary, script, or log to extract IoCs..."
            className="flex-1 min-w-[240px] rounded-xl border border-zinc-800 bg-zinc-950 px-3 py-2 font-mono text-xs text-zinc-100 focus:border-cyan-500/50 focus:outline-none"
          />
          <button
            type="button"
            onClick={async () => {
              const p = await open({ multiple: false });
              if (p && !Array.isArray(p)) {
                setTargetPath(p);
                void handleExtract(p);
              }
            }}
            className="inline-flex items-center gap-1.5 rounded-xl border border-zinc-800 bg-zinc-900 px-3 py-2 text-xs text-zinc-200 hover:bg-zinc-800 cursor-pointer"
          >
            <FolderOpen className="h-3.5 w-3.5 text-cyan-400" /> File
          </button>
          <button
            type="button"
            disabled={busy}
            onClick={() => void handleExtract()}
            className="inline-flex items-center gap-1.5 rounded-xl bg-cyan-500 px-4 py-2 text-xs font-semibold text-zinc-950 hover:bg-cyan-400 disabled:opacity-50 cursor-pointer"
          >
            <Search className="h-3.5 w-3.5" />
            {busy ? "Extracting..." : "Extract IoCs"}
          </button>
        </div>

        {iocReport && (
          <div className="space-y-3">
            <div className="flex flex-wrap items-center justify-between gap-2 text-xs">
              <div className="flex flex-wrap gap-2">
                <span className="rounded bg-zinc-900 px-2 py-0.5 text-zinc-300">
                  {formatBytes(iocReport.sizeBytes)}
                </span>
                <span className="rounded bg-zinc-900 px-2 py-0.5 text-zinc-300">
                  IPs: {iocReport.ips.length}
                </span>
                <span className="rounded bg-zinc-900 px-2 py-0.5 text-zinc-300">
                  URLs: {iocReport.urls.length}
                </span>
                <span className="rounded bg-zinc-900 px-2 py-0.5 text-zinc-300">
                  Domains: {iocReport.domains.length}
                </span>
                <span
                  className={`rounded px-2 py-0.5 font-semibold ${
                    iocReport.threatMatches > 0
                      ? "bg-rose-500/20 text-rose-300"
                      : "bg-emerald-500/15 text-emerald-300"
                  }`}
                >
                  Threat Matches: {iocReport.threatMatches}
                </span>
              </div>
              <span className="font-mono text-[11px] text-zinc-500">
                B3: {iocReport.blake3.slice(0, 18)}…
              </span>
            </div>

            {allHits.length > 0 && (
              <div className="max-h-56 overflow-y-auto rounded-xl border border-zinc-800/80 bg-zinc-950 divide-y divide-zinc-800/60">
                {allHits.map((h, i) => (
                  <div
                    key={`${h.kind}-${h.value}-${i}`}
                    className="flex items-center justify-between gap-3 px-3 py-1.5 text-xs"
                  >
                    <div className="flex items-center gap-2 min-w-0">
                      <span className="rounded bg-zinc-800 px-1.5 py-0.5 text-[10px] font-semibold text-zinc-300">
                        {h.kind}
                      </span>
                      <span className="truncate font-mono text-zinc-200">{h.value}</span>
                    </div>
                    {h.matchedThreat ? (
                      <span className="inline-flex items-center gap-1 shrink-0 rounded bg-rose-500/15 px-2 py-0.5 text-[10px] font-semibold text-rose-300">
                        <AlertTriangle className="h-3 w-3" /> {h.matchedThreat}
                      </span>
                    ) : (
                      <span className="shrink-0 text-[10px] text-zinc-500">No dataset match</span>
                    )}
                  </div>
                ))}
              </div>
            )}
          </div>
        )}
      </section>

      {/* Signed Evidence Bundle Export */}
      <section className="rounded-2xl border border-zinc-800/80 bg-[#09090d] p-4 space-y-3">
        <h2 className="text-xs font-semibold uppercase tracking-wider text-zinc-400">
          Export ML-DSA-87 Signed Evidence Bundle (.json + .yecsig)
        </h2>
        <div className="grid gap-3 sm:grid-cols-3">
          <Select value={selectedKeyId} onChange={(e) => setSelectedKeyId(e.target.value)}>
            {sigKeys.length === 0 ? (
              <option value="">No ML-DSA-87 signing key found</option>
            ) : (
              sigKeys.map((k) => (
                <option key={k.id} value={k.id}>
                  {k.label} ({k.algorithm})
                </option>
              ))
            )}
          </Select>
          <input
            type="password"
            value={keyPass}
            onChange={(e) => setKeyPass(e.target.value)}
            placeholder="Signing key passphrase (if any)"
            className="rounded-xl border border-zinc-800 bg-zinc-950 px-3 py-1.5 text-xs text-zinc-100 focus:border-cyan-500/50 focus:outline-none"
          />
          <button
            type="button"
            disabled={busy || !selectedKeyId}
            onClick={() => void handleExportEvidence()}
            className="inline-flex items-center justify-center gap-1.5 rounded-xl bg-emerald-500 px-4 py-2 text-xs font-semibold text-zinc-950 hover:bg-emerald-400 disabled:opacity-40 cursor-pointer"
          >
            <FileCheck2 className="h-3.5 w-3.5" />
            Export Signed Evidence
          </button>
        </div>
      </section>

      {/* Unified Incident Timeline */}
      <section className="rounded-2xl border border-zinc-800/80 bg-[#09090d] p-4 space-y-3">
        <div className="flex items-center justify-between">
          <h2 className="text-xs font-semibold uppercase tracking-wider text-zinc-400">
            Unified Incident Timeline ({timeline.length})
          </h2>
          <button
            type="button"
            onClick={() => void api.getIncidentTimeline().then(setTimeline)}
            className="text-xs text-cyan-400 hover:underline cursor-pointer"
          >
            Refresh
          </button>
        </div>
        <div className="max-h-72 overflow-y-auto space-y-2">
          {timeline.length === 0 ? (
            <p className="text-xs text-zinc-500">No incident or audit events recorded yet.</p>
          ) : (
            timeline.map((ev, i) => (
              <div
                key={`${ev.timestamp}-${i}`}
                className="flex items-start justify-between gap-3 rounded-xl border border-zinc-800/70 bg-zinc-950 px-3 py-2 text-xs"
              >
                <div className="min-w-0">
                  <div className="flex items-center gap-2">
                    {ev.severity === "high" ? (
                      <AlertTriangle className="h-3.5 w-3.5 text-rose-400 shrink-0" />
                    ) : (
                      <CheckCircle2 className="h-3.5 w-3.5 text-cyan-400 shrink-0" />
                    )}
                    <span className="font-semibold text-zinc-100">{ev.title}</span>
                    <span className="rounded bg-zinc-900 px-1.5 py-0.5 text-[10px] text-zinc-400">
                      {ev.source}
                    </span>
                  </div>
                  <p className="mt-0.5 truncate text-[11px] text-zinc-400">{ev.detail}</p>
                </div>
                <span className="inline-flex items-center gap-1 shrink-0 font-mono text-[10px] text-zinc-500">
                  <Clock className="h-3 w-3" /> {ev.timestamp.slice(0, 19)}
                </span>
              </div>
            ))
          )}
        </div>
      </section>
    </div>
  );
}
