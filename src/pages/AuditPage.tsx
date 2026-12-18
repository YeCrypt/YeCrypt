import { useCallback, useEffect, useState } from "react";
import { Link } from "react-router";
import {
  AlertTriangle,
  ArrowRight,
  CheckCircle2,
  RefreshCw,
  ShieldAlert,
  ShieldCheck,
  XCircle,
} from "lucide-react";
import { api } from "../lib/tauri";
import { useAutoDismiss } from "../lib/useAutoDismiss";
import { AuditExportPanel } from "../components/AuditExportPanel";
import { AuditBundleCard } from "../components/AuditBundleCard";
import type { SecurityAuditReport } from "../types/crypto";

export function AuditPage() {
  const [report, setReport] = useState<SecurityAuditReport | null>(null);
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState<string | null>(null);

  useAutoDismiss(error, () => setError(null), 6000);

  const runAudit = useCallback(async () => {
    setError(null);
    setLoading(true);
    try {
      setReport(await api.getSecurityAudit());
    } catch (err) {
      setError(String(err));
    } finally {
      setLoading(false);
    }
  }, []);

  useEffect(() => {
    void runAudit();
  }, [runAudit]);

  const score = report?.score ?? 0;
  const radius = 44;
  const circumference = 2 * Math.PI * radius;
  const dashOffset = circumference * (1 - score / 100);
  const scoreColor =
    score >= 80
      ? "text-emerald-400"
      : score >= 55
      ? "text-amber-400"
      : "text-rose-400";

  return (
    <div className="space-y-6">
      <header>
        <h2 className="flex items-center gap-2.5 text-2xl font-bold tracking-tight text-white">
          <ShieldCheck className="h-6 w-6 text-cyan-400" />
          <span>Security Posture Audit</span>
        </h2>
        <p className="mt-1 text-sm text-zinc-400">
          Local diagnostic scoring key passphrase protection, 2FA hash strength, Master Lock, Self-Destroy, and backup recency.
        </p>
      </header>

      {error && (
        <div className="flex items-start gap-3 rounded-2xl border border-rose-500/40 bg-rose-500/10 p-4 text-sm text-rose-200">
          <ShieldAlert className="mt-0.5 h-5 w-5 shrink-0 text-rose-400" />
          <span>{error}</span>
        </div>
      )}

      {report && (
        <>
          {/* Score Hero */}
          <section className="flex flex-col items-center gap-6 rounded-2xl border border-zinc-800/80 bg-[#09090d] p-6 shadow-xl sm:flex-row">
            <div className="relative flex h-28 w-28 shrink-0 items-center justify-center">
              <svg className="h-28 w-28 -rotate-90" viewBox="0 0 104 104">
                <circle
                  cx="52"
                  cy="52"
                  r={radius}
                  fill="none"
                  stroke="currentColor"
                  strokeWidth="8"
                  className="text-zinc-800"
                />
                <circle
                  cx="52"
                  cy="52"
                  r={radius}
                  fill="none"
                  stroke="currentColor"
                  strokeWidth="8"
                  strokeDasharray={circumference}
                  strokeDashoffset={dashOffset}
                  strokeLinecap="round"
                  className={`transition-all duration-700 ${scoreColor}`}
                />
              </svg>
              <div className="absolute text-center">
                <p className={`font-mono text-2xl font-bold ${scoreColor}`}>{score}%</p>
                <p className="text-[11px] font-semibold text-zinc-400">
                  Grade {report.grade}
                </p>
              </div>
            </div>

            <div className="grid flex-1 gap-3 sm:grid-cols-2 lg:grid-cols-4">
              <div className="rounded-xl border border-zinc-800/80 bg-black/70 p-3.5">
                <p className="text-[11px] text-zinc-500">PQC Keys</p>
                <p className="mt-1 font-mono text-sm font-semibold text-white">
                  {report.pqcTotal - report.pqcUnprotected} / {report.pqcTotal} locked
                </p>
              </div>
              <div className="rounded-xl border border-zinc-800/80 bg-black/70 p-3.5">
                <p className="text-[11px] text-zinc-500">Signing Keys</p>
                <p className="mt-1 font-mono text-sm font-semibold text-white">
                  {report.sigTotal - report.sigUnprotected} / {report.sigTotal} locked
                </p>
              </div>
              <div className="rounded-xl border border-zinc-800/80 bg-black/70 p-3.5">
                <p className="text-[11px] text-zinc-500">2FA SHA-1 Usage</p>
                <p className="mt-1 font-mono text-sm font-semibold text-white">
                  {report.otpSha1Count} / {report.otpTotal} SHA-1
                </p>
              </div>
              <div className="rounded-xl border border-zinc-800/80 bg-black/70 p-3.5">
                <p className="text-[11px] text-zinc-500">Last .yec-backup</p>
                <p className="mt-1 font-mono text-sm font-semibold text-white">
                  {report.daysSinceBackup !== null
                    ? `${report.daysSinceBackup}d ago`
                    : "Never"}
                </p>
              </div>
            </div>
          </section>

          {/* Detailed Checks */}
          <section className="space-y-3 rounded-2xl border border-zinc-800/80 bg-[#09090d] p-5 shadow-xl">
            <h3 className="text-xs font-semibold uppercase tracking-wider text-zinc-400">
              Security Findings ({report.checks.length} checks)
            </h3>

            <div className="space-y-2.5">
              {report.checks.map((chk) => {
                const Icon =
                  chk.status === "pass"
                    ? CheckCircle2
                    : chk.status === "warn"
                    ? AlertTriangle
                    : XCircle;
                const badgeCls =
                  chk.status === "pass"
                    ? "text-emerald-400 bg-emerald-500/10 border-emerald-500/30"
                    : chk.status === "warn"
                    ? "text-amber-300 bg-amber-500/10 border-amber-500/30"
                    : "text-rose-300 bg-rose-500/10 border-rose-500/30";

                return (
                  <div
                    key={chk.id}
                    className="flex flex-wrap items-center justify-between gap-4 rounded-xl border border-zinc-800/80 bg-black/70 p-4"
                  >
                    <div className="flex min-w-0 flex-1 items-start gap-3">
                      <div
                        className={`mt-0.5 flex h-8 w-8 shrink-0 items-center justify-center rounded-lg border ${badgeCls}`}
                      >
                        <Icon className="h-4 w-4" />
                      </div>
                      <div className="min-w-0 space-y-1">
                        <div className="flex flex-wrap items-center gap-2">
                          <h4 className="text-sm font-semibold text-white">
                            {chk.title}
                          </h4>
                          <span className="rounded-md border border-zinc-800 bg-zinc-900 px-1.5 py-0.5 font-mono text-[10px] text-zinc-300">
                            {chk.pointsEarned}/{chk.maxPoints} pts
                          </span>
                        </div>
                        <p className="text-xs text-zinc-300">{chk.summary}</p>
                        {chk.status !== "pass" && (
                          <p className="text-[11px] text-zinc-500">
                            Recommendation: {chk.recommendation}
                          </p>
                        )}
                      </div>
                    </div>

                    {chk.status !== "pass" && (
                      <Link
                        to={chk.actionRoute}
                        className="inline-flex items-center gap-1.5 rounded-xl border border-zinc-800 bg-zinc-900 px-3.5 py-2 text-xs font-medium text-cyan-300 hover:border-cyan-400/50"
                      >
                        <span>Review</span>
                        <ArrowRight className="h-3.5 w-3.5" />
                      </Link>
                    )}
                  </div>
                );
              })}
            </div>

            <div className="flex justify-end border-t border-zinc-800/60 pt-3">
              <button
                type="button"
                disabled={loading}
                onClick={() => void runAudit()}
                className="flex items-center gap-2 rounded-xl bg-linear-to-r from-cyan-400 to-indigo-500 px-4 py-2 text-xs font-semibold text-black hover:brightness-110 disabled:opacity-40"
              >
                <RefreshCw className={`h-3.5 w-3.5 ${loading ? "animate-spin" : ""}`} />
                Re-Run Security Audit
              </button>
            </div>
          </section>

          <AuditExportPanel />
          <AuditBundleCard />
        </>
      )}
    </div>
  );
}
