import { useEffect, useState } from "react";
import { invoke } from "@tauri-apps/api/core";
import { save } from "@tauri-apps/plugin-dialog";
import {
  CheckCircle2,
  FileText,
  RefreshCw,
  ShieldCheck,
  XCircle,
} from "lucide-react";
import Select from "../components/Select";
import { trackTask } from "../lib/bgTasks";
import { api } from "../lib/tauri";
import type { SigningKeySummary } from "../types/crypto";

type ComplianceReport = Awaited<ReturnType<typeof api.evaluateComplianceScorecards>>;

export function CompliancePage() {
  const [report, setReport] = useState<ComplianceReport | null>(null);
  const [maxAutolock, setMaxAutolock] = useState(5);
  const [reqAtRest, setReqAtRest] = useState(true);
  const [reqBackup, setReqBackup] = useState(true);
  const [req321, setReq321] = useState(false);
  const [reqFim, setReqFim] = useState(true);
  const [reqSinkhole, setReqSinkhole] = useState(false);
  const [notice, setNotice] = useState<string | null>(null);
  const [orgName, setOrgName] = useState("");
  const [signingKeys, setSigningKeys] = useState<SigningKeySummary[]>([]);
  const [signingKeyId, setSigningKeyId] = useState("");
  const [keyPassphrase, setKeyPassphrase] = useState("");
  const [attachRfc3161, setAttachRfc3161] = useState(true);
  const [tsaUrl, setTsaUrl] = useState("http://timestamp.digicert.com");
  const [exporting, setExporting] = useState(false);
  const [exportError, setExportError] = useState<string | null>(null);
  const [exportResult, setExportResult] = useState<{
    htmlPath: string;
    signaturePath: string | null;
    sha256: string;
    blake3: string;
    overallScore: number;
    rfc3161StampedAt: string | null;
    rfc3161TsaUrl: string | null;
    timestampWarning: string | null;
  } | null>(null);

  const apply = (r: ComplianceReport) => {
    setReport(r);
    setMaxAutolock(r.policy.maxAutolockMinutes);
    setReqAtRest(r.policy.requireVaultAtRest);
    setReqBackup(r.policy.requireScheduledBackup);
    setReq321(r.policy.requireMultiCloud321);
    setReqFim(r.policy.requireFimArmed);
    setReqSinkhole(r.policy.requireSinkholeOrDns);
  };

  useEffect(() => {
    api.evaluateComplianceScorecards().then(apply).catch(() => {});
    api.listSigningKeys().then(setSigningKeys).catch(() => {});
  }, []);

  const handleExportExecutive = async () => {
    setExportError(null);
    const dest = await save({
      defaultPath: "yecrypt-compliance-report.html",
      filters: [{ name: "HTML Report (Print to PDF)", extensions: ["html"] }],
    });
    if (!dest) return;
    setExporting(true);
    try {
      const payload = {
        outputPath: dest,
        organization: orgName.trim() || null,
        signingKeyId: signingKeyId || null,
        keyPassphrase: keyPassphrase || null,
        attachRfc3161: Boolean(signingKeyId && attachRfc3161),
        tsaUrl: tsaUrl.trim() || null,
      };
      const res =
        typeof api.exportExecutiveComplianceReport === "function"
          ? await api.exportExecutiveComplianceReport(payload)
          : await trackTask("Generating signed executive compliance report", "/compliance", () =>
              invoke<NonNullable<typeof exportResult>>(
                "export_executive_compliance_report",
                payload
              )
            );
      setExportResult(res);
      setNotice("Executive Compliance Report exported successfully.");
    } catch (e) {
      setExportError(String(e));
    } finally {
      setExporting(false);
    }
  };

  const savePolicy = async () => {
    const r = await api.setGovernancePolicy({
      maxAutolockMinutes: maxAutolock,
      requireVaultAtRest: reqAtRest,
      requireScheduledBackup: reqBackup,
      requireMultiCloud321: req321,
      requireFimArmed: reqFim,
      requireSinkholeOrDns: reqSinkhole,
    });
    apply(r);
    setNotice("Corporate governance policy saved & re-evaluated.");
  };

  return (
    <div className="space-y-6">
      <div className="flex flex-wrap items-start justify-between gap-4">
        <div>
          <h1 className="text-2xl font-bold tracking-tight text-white">
            Compliance Scorecards &amp; Corporate Policies
          </h1>
          <p className="mt-1 text-sm text-zinc-400">
            Live readiness scorecards for <strong>LGPD</strong>, <strong>GDPR</strong>,{" "}
            <strong>SOC 2</strong>, and <strong>ISO/IEC 27001</strong> derived automatically from your
            active YeCrypt security posture, plus enforceable corporate vault policies.
          </p>
        </div>
        <button
          type="button"
          onClick={() => void api.evaluateComplianceScorecards().then(apply)}
          className="inline-flex items-center gap-1.5 rounded-xl border border-zinc-800 bg-zinc-900 px-3.5 py-2 text-xs font-semibold text-zinc-200 hover:border-cyan-500/40 cursor-pointer"
        >
          <RefreshCw className="h-3.5 w-3.5 text-cyan-400" /> Re-Evaluate
        </button>
      </div>

      {notice && (
        <div className="rounded-xl border border-emerald-500/40 bg-emerald-500/10 p-3 text-sm text-emerald-300">
          {notice}
        </div>
      )}

      {report && (
        <>
          {/* Framework Scorecards */}
          <div className="grid gap-4 md:grid-cols-2">
            {report.frameworks.map((fw) => (
              <section
                key={fw.id}
                className="rounded-2xl border border-zinc-800/80 bg-[#09090d] p-4 space-y-3"
              >
                <div className="flex items-center justify-between gap-2">
                  <h2 className="text-sm font-bold text-white">{fw.name}</h2>
                  <span
                    className={`rounded-full border px-2.5 py-0.5 font-mono text-xs font-bold ${
                      fw.scorePercent === 100
                        ? "border-emerald-500/40 bg-emerald-500/15 text-emerald-300"
                        : fw.scorePercent >= 50
                          ? "border-amber-500/40 bg-amber-500/15 text-amber-300"
                          : "border-rose-500/40 bg-rose-500/15 text-rose-300"
                    }`}
                  >
                    {fw.scorePercent}% ({fw.passedControls}/{fw.totalControls})
                  </span>
                </div>
                <div className="h-1.5 overflow-hidden rounded-full bg-zinc-900">
                  <div
                    className={`h-full ${
                      fw.scorePercent === 100
                        ? "bg-emerald-400"
                        : fw.scorePercent >= 50
                          ? "bg-amber-400"
                          : "bg-rose-400"
                    }`}
                    style={{ width: `${fw.scorePercent}%` }}
                  />
                </div>
                <div className="space-y-1.5">
                  {fw.controls.map((c) => (
                    <div
                      key={c.id}
                      className="flex items-center justify-between gap-2 text-xs text-zinc-300"
                    >
                      <span className="inline-flex items-center gap-1.5">
                        {c.passed ? (
                          <CheckCircle2 className="h-3.5 w-3.5 text-emerald-400" />
                        ) : (
                          <XCircle className="h-3.5 w-3.5 text-rose-400" />
                        )}
                        {c.label}
                      </span>
                      <span className="font-mono text-[11px] text-zinc-500">{c.detail}</span>
                    </div>
                  ))}
                </div>
              </section>
            ))}
          </div>

          {/* Corporate Governance Policy */}
          <section className="rounded-2xl border border-zinc-800/80 bg-[#09090d] p-5 space-y-4">
            <div className="flex flex-wrap items-center justify-between gap-2">
              <h2 className="text-xs font-semibold uppercase tracking-wider text-zinc-400">
                Corporate Vault Policy Baseline
              </h2>
              <span
                className={`inline-flex items-center gap-1.5 rounded-full border px-3 py-0.5 text-xs font-semibold ${
                  report.policyCompliant
                    ? "border-emerald-500/40 bg-emerald-500/10 text-emerald-300"
                    : "border-rose-500/40 bg-rose-500/10 text-rose-300"
                }`}
              >
                <ShieldCheck className="h-3.5 w-3.5" />
                {report.policyCompliant ? "Policy Compliant" : "Policy Non-Compliant"}
              </span>
            </div>

            <div className="flex flex-wrap items-center gap-5 text-xs text-zinc-300">
              <label className="inline-flex items-center gap-2">
                <span>Max Autolock (min):</span>
                <input
                  type="number"
                  min={1}
                  max={60}
                  value={maxAutolock}
                  onChange={(e) => setMaxAutolock(Number(e.target.value) || 5)}
                  className="w-16 rounded-lg border border-zinc-800 bg-zinc-950 px-2 py-1 font-mono text-xs text-white"
                />
              </label>
              <label className="inline-flex items-center gap-2 cursor-pointer">
                <input
                  type="checkbox"
                  checked={reqAtRest}
                  onChange={(e) => setReqAtRest(e.target.checked)}
                  className="accent-cyan-500"
                />
                Require Encryption At-Rest
              </label>
              <label className="inline-flex items-center gap-2 cursor-pointer">
                <input
                  type="checkbox"
                  checked={reqBackup}
                  onChange={(e) => setReqBackup(e.target.checked)}
                  className="accent-cyan-500"
                />
                Require Scheduled Backup
              </label>
              <label className="inline-flex items-center gap-2 cursor-pointer">
                <input
                  type="checkbox"
                  checked={req321}
                  onChange={(e) => setReq321(e.target.checked)}
                  className="accent-cyan-500"
                />
                Require 3-2-1 Multi-Cloud
              </label>
              <label className="inline-flex items-center gap-2 cursor-pointer">
                <input
                  type="checkbox"
                  checked={reqFim}
                  onChange={(e) => setReqFim(e.target.checked)}
                  className="accent-cyan-500"
                />
                Require FIM Watchdog
              </label>
              <label className="inline-flex items-center gap-2 cursor-pointer">
                <input
                  type="checkbox"
                  checked={reqSinkhole}
                  onChange={(e) => setReqSinkhole(e.target.checked)}
                  className="accent-cyan-500"
                />
                Require Sinkhole
              </label>
            </div>

            <div className="flex justify-end">
              <button
                type="button"
                onClick={() => void savePolicy()}
                className="rounded-xl bg-cyan-500 px-4 py-2 text-xs font-semibold text-zinc-950 hover:bg-cyan-400 cursor-pointer"
              >
                Save &amp; Apply Governance Policy
              </button>
            </div>
          </section>

          <section className="space-y-4 rounded-2xl border border-zinc-800/80 bg-[#09090d] p-5">
            <div>
              <h2 className="text-sm font-semibold text-white">
                Executive Compliance Report (HTML / Print-to-PDF + ML-DSA-87 + RFC 3161)
              </h2>
              <p className="mt-0.5 text-xs text-zinc-400">
                Generates a self-contained executive report with LGPD, GDPR, SOC 2, and ISO 27001
                scorecards, live watchdog status (FIM, Download Shield, LAN Scanner, Sinkhole), and
                optional ML-DSA-87 signature + RFC 3161 timestamp for audits or clients.
              </p>
            </div>

            {exportError && (
              <div className="rounded-xl border border-rose-500/40 bg-rose-500/10 px-3.5 py-2.5 text-xs text-rose-200">
                {exportError}
              </div>
            )}

            <div className="grid gap-3 md:grid-cols-3">
              <div>
                <label className="mb-1 block text-xs text-zinc-400">
                  Organization / Client Name
                </label>
                <input
                  type="text"
                  value={orgName}
                  onChange={(e) => setOrgName(e.target.value)}
                  placeholder="Acme Corp (optional)"
                  className="w-full rounded-xl border border-zinc-800 bg-black px-3 py-2 text-xs text-white focus:border-cyan-500 focus:outline-none"
                />
              </div>

              <div>
                <label className="mb-1 block text-xs text-zinc-400">
                  ML-DSA-87 Signing Key
                </label>
                <Select
                  value={signingKeyId}
                  onChange={(e) => setSigningKeyId(e.target.value)}
                  className="w-full rounded-xl border border-zinc-800 bg-black px-3 py-2 text-xs text-white focus:border-cyan-500 focus:outline-none"
                >
                  <option value="">Unsigned (HTML only)</option>
                  {signingKeys.map((k) => (
                    <option key={k.id} value={k.id}>
                      {k.label}
                    </option>
                  ))}
                </Select>
              </div>

              <div>
                <label className="mb-1 block text-xs text-zinc-400">
                  Signing Key Passphrase (if protected)
                </label>
                <input
                  type="password"
                  value={keyPassphrase}
                  onChange={(e) => setKeyPassphrase(e.target.value)}
                  disabled={!signingKeyId}
                  placeholder="Optional key passphrase"
                  className="w-full rounded-xl border border-zinc-800 bg-black px-3 py-2 text-xs text-white focus:border-cyan-500 focus:outline-none disabled:opacity-40"
                />
              </div>
            </div>

            {signingKeyId && (
              <div className="flex flex-wrap items-center gap-3 rounded-xl border border-zinc-800/70 bg-black/40 p-3">
                <label className="inline-flex items-center gap-2 text-xs text-zinc-300">
                  <input
                    type="checkbox"
                    checked={attachRfc3161}
                    onChange={(e) => setAttachRfc3161(e.target.checked)}
                    className="accent-cyan-500"
                  />
                  Attach RFC 3161 Timestamp (.yesig)
                </label>
                {attachRfc3161 && (
                  <input
                    type="url"
                    value={tsaUrl}
                    onChange={(e) => setTsaUrl(e.target.value)}
                    placeholder="TSA URL"
                    className="min-w-60 flex-1 rounded-lg border border-zinc-800 bg-black px-2.5 py-1.5 font-mono text-[11px] text-zinc-200 focus:border-cyan-500 focus:outline-none"
                  />
                )}
              </div>
            )}

            {exportResult && (
              <div className="space-y-1.5 rounded-xl border border-emerald-500/30 bg-emerald-500/10 p-3.5 text-xs text-emerald-200">
                <p className="font-semibold">
                  Report generated (Overall Readiness: {exportResult.overallScore}%)
                </p>
                <p className="break-all font-mono text-[11px]">HTML: {exportResult.htmlPath}</p>
                {exportResult.signaturePath && (
                  <p className="break-all font-mono text-[11px]">
                    Signature: {exportResult.signaturePath}
                  </p>
                )}
                {exportResult.rfc3161StampedAt && (
                  <p className="font-mono text-[11px] text-cyan-200">
                    RFC 3161 Stamped: {exportResult.rfc3161StampedAt} ({exportResult.rfc3161TsaUrl})
                  </p>
                )}
                {exportResult.timestampWarning && (
                  <p className="text-[11px] text-amber-300">{exportResult.timestampWarning}</p>
                )}
                <p className="break-all font-mono text-[11px] text-zinc-300">
                  BLAKE3: {exportResult.blake3}
                </p>
              </div>
            )}

            <div className="flex justify-end">
              <button
                type="button"
                disabled={exporting}
                onClick={() => void handleExportExecutive()}
                className="inline-flex items-center gap-2 rounded-xl bg-linear-to-r from-cyan-400 to-indigo-500 px-4 py-2 text-xs font-semibold text-black hover:brightness-110 disabled:opacity-40"
              >
                <FileText className="h-4 w-4" />
                {exporting ? "Exporting Report..." : "Export Signed Executive Report (.html)"}
              </button>
            </div>
          </section>
        </>
      )}
    </div>
  );
}
