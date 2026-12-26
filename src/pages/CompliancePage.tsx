import { useEffect, useState } from "react";
import {
  CheckCircle2,
  RefreshCw,
  ShieldCheck,
  XCircle,
} from "lucide-react";
import { api } from "../lib/tauri";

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
  }, []);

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
        </>
      )}
    </div>
  );
}
