import { useCallback, useEffect, useState } from "react";
import {
  AlertTriangle,
  Copy,
  Eye,
  FileCode2,
  FileKey,
  Info,
  Loader2,
  LockKeyhole,
  ScanEye,
  ShieldCheck,
  StickyNote,
  Terminal,
  Trash2,
  Download,
} from "lucide-react";
import { save } from "@tauri-apps/plugin-dialog";
import { useMasterConfirmPassphrase } from "../components/MasterConfirm";
import { api } from "../lib/tauri";
import { DecoyCard } from "../components/DecoyCard";
import type { AccessReport } from "../types/crypto";

const KIND_ICON: Record<string, typeof Eye> = {
  password: LockKeyhole,
  note: StickyNote,
  env: FileCode2,
  otp: ShieldCheck,
  ssh: Terminal,
  attachment: FileKey,
};
const KIND_LABEL: Record<string, string> = {
  password: "Password",
  note: "Note",
  env: "Env",
  otp: "2FA",
  ssh: "SSH key",
  attachment: "Document",
};
const RANGES = [
  { days: 1, label: "24 hours" },
  { days: 7, label: "7 days" },
  { days: 30, label: "30 days" },
  { days: 90, label: "90 days" },
];

function ago(iso: string) {
  const s = Math.max(0, (Date.now() - new Date(iso).getTime()) / 1000);
  if (s < 60) return "just now";
  if (s < 3600) return `${Math.floor(s / 60)} min ago`;
  if (s < 86400) return `${Math.floor(s / 3600)} h ago`;
  return `${Math.floor(s / 86400)} d ago`;
}

export function AccessReportPage() {
  const [days, setDays] = useState(30);
  const [report, setReport] = useState<AccessReport | null>(null);
  const [error, setError] = useState<string | null>(null);
  const confirmWithPassphrase = useMasterConfirmPassphrase();
  const [busy, setBusy] = useState(false);
  const [notice, setNotice] = useState<string | null>(null);

  const load = useCallback(async () => {
    try {
      setReport(await api.getAccessReport(days));
    } catch (err) {
      setError(String(err));
    }
  }, [days]);

  useEffect(() => {
    void load();
  }, [load]);

  const exportLog = async () => {
    setError(null);
    setNotice(null);
    const dest = await save({
      title: "Export access log",
      defaultPath: `yecrypt-access-log-${new Date().toISOString().slice(0, 10)}.csv`,
      filters: [
        { name: "CSV", extensions: ["csv"] },
        { name: "JSON", extensions: ["json"] },
      ],
    });
    if (!dest) return;
    setBusy(true);
    try {
      const n = await api.exportAccessLog(dest, days);
      setNotice(`Exported ${n} event(s) from the last ${RANGES.find((r) => r.days === days)?.label} to ${dest}.`);
    } catch (err) {
      setError(String(err));
    } finally {
      setBusy(false);
    }
  };

  const clear = async () => {
    setError(null);
    const pass = await confirmWithPassphrase({
      title: "Erase the access log?",
      description:
        "Every recorded reveal and copy will be deleted. This removes the evidence of who opened what, and cannot be undone.",
      confirmLabel: "Erase log",
    });
    if (pass === null) return;
    setBusy(true);
    try {
      await api.clearAccessLog(pass || undefined);
      await load();
    } catch (err) {
      setError(String(err));
    } finally {
      setBusy(false);
    }
  };

  return (
    <div className="mx-auto max-w-5xl space-y-6">
      <header className="flex flex-wrap items-start justify-between gap-4">
        <div className="flex items-center gap-3">
          <div>
            <h1 className="text-xl font-semibold text-white">Access Report</h1>
            <p className="text-xs text-zinc-400">
              When each password, note, .env entry and 2FA code was revealed or copied. Names and
              times only; no secret is ever written to this log.
            </p>
          </div>
        </div>
        <div className="flex gap-1 rounded-xl border border-zinc-800 bg-zinc-900/70 p-1">
          {RANGES.map((r) => (
            <button
              key={r.days}
              type="button"
              onClick={() => setDays(r.days)}
              className={`rounded-lg px-3 py-1.5 text-xs font-medium transition ${
                days === r.days ? "bg-cyan-500/20 text-cyan-200" : "text-zinc-400 hover:text-zinc-200"
              }`}
            >
              {r.label}
            </button>
          ))}
        </div>
      </header>

      {error && (
        <p className="rounded-xl border border-rose-500/30 bg-rose-500/10 px-4 py-2.5 text-xs text-rose-200">
          {error}
        </p>
      )}

      <DecoyCard />

      {!report ? (
        <p className="flex items-center gap-2 text-xs text-zinc-400">
          <Loader2 className="h-4 w-4 animate-spin" /> Loading…
        </p>
      ) : (
        <>
          <div className="grid gap-3 sm:grid-cols-3">
            {[
              { label: "Events", value: report.totalEvents, icon: ScanEye },
              { label: "Revealed", value: report.reveals, icon: Eye },
              { label: "Copied", value: report.copies, icon: Copy },
            ].map((t) => (
              <div key={t.label} className="rounded-2xl border border-zinc-800/80 bg-[#09090d] p-4">
                <div className="flex items-center gap-2 text-xs text-zinc-400">
                  <t.icon className="h-3.5 w-3.5" /> {t.label}
                </div>
                <p className="mt-1 text-2xl font-semibold text-white">{t.value}</p>
              </div>
            ))}
          </div>

          <section className="space-y-2">
            <div className="flex items-center justify-between gap-3">
              <h2 className="text-sm font-semibold text-white">Unusual activity</h2>
              {report.alerts.length > 0 && (
                <button
                  type="button"
                  onClick={async () => {
                    try {
                      await api.resolveAccessAlerts();
                      await load();
                    } catch (err) {
                      setError(String(err));
                    }
                  }}
                  className="inline-flex items-center gap-1.5 rounded-lg border border-emerald-500/40 bg-emerald-500/10 px-3 py-1.5 text-[11px] font-semibold text-emerald-200 hover:bg-emerald-500/20"
                >
                  <ShieldCheck className="h-3.5 w-3.5" /> Mark as OK, resolved
                </button>
              )}
            </div>
            {report.alerts.length === 0 ? (
              <p className="flex items-center gap-2 rounded-xl border border-emerald-500/25 bg-emerald-500/5 px-4 py-3 text-xs text-emerald-200">
                <ShieldCheck className="h-4 w-4" /> Nothing unusual in the last{" "}
                {RANGES.find((r) => r.days === days)?.label}.
              </p>
            ) : (
              report.alerts.map((a, i) => (
                <div
                  key={i}
                  className={`flex items-start gap-3 rounded-xl border px-4 py-3 text-xs ${
                    a.severity === "warn"
                      ? "border-amber-500/35 bg-amber-500/8 text-amber-100"
                      : "border-zinc-700 bg-zinc-900/60 text-zinc-300"
                  }`}
                >
                  {a.severity === "warn" ? (
                    <AlertTriangle className="mt-0.5 h-4 w-4 shrink-0 text-amber-400" />
                  ) : (
                    <Info className="mt-0.5 h-4 w-4 shrink-0 text-zinc-400" />
                  )}
                  <div>
                    <p className="font-semibold">{a.title}</p>
                    <p className="mt-0.5 opacity-80">{a.detail}</p>
                  </div>
                </div>
              ))
            )}
          </section>

          <section className="space-y-2">
            <h2 className="text-sm font-semibold text-white">Most used</h2>
            {report.items.length === 0 ? (
              <p className="text-xs text-zinc-500">No secret was opened in this period.</p>
            ) : (
              <div className="overflow-hidden rounded-2xl border border-zinc-800/80">
                <table className="w-full text-left text-xs">
                  <thead className="bg-zinc-900/70 text-[10px] uppercase tracking-wider text-zinc-500">
                    <tr>
                      <th className="px-4 py-2.5">Item</th>
                      <th className="px-3 py-2.5 text-right">Revealed</th>
                      <th className="px-3 py-2.5 text-right">Copied</th>
                      <th className="px-4 py-2.5 text-right">Last</th>
                    </tr>
                  </thead>
                  <tbody className="divide-y divide-zinc-800/60 bg-[#09090d]">
                    {report.items.slice(0, 25).map((it) => {
                      const Icon = KIND_ICON[it.kind] ?? Eye;
                      return (
                        <tr key={`${it.kind}-${it.itemId}`}>
                          <td className="px-4 py-2.5">
                            <span className="inline-flex items-center gap-2 text-zinc-200">
                              <Icon className="h-3.5 w-3.5 text-cyan-400" />
                              {it.label}
                              <span className="rounded bg-zinc-800 px-1.5 py-0.5 text-[10px] text-zinc-400">
                                {KIND_LABEL[it.kind] ?? it.kind}
                              </span>
                              {it.decoy && (
                                <span className="rounded border border-rose-500/40 bg-rose-500/10 px-1.5 py-0.5 text-[10px] font-semibold text-rose-300">
                                  Decoy
                                </span>
                              )}
                            </span>
                          </td>
                          <td className="px-3 py-2.5 text-right tabular-nums text-zinc-300">{it.reveals}</td>
                          <td className="px-3 py-2.5 text-right tabular-nums text-zinc-300">{it.copies}</td>
                          <td className="px-4 py-2.5 text-right text-zinc-500">{ago(it.lastAt)}</td>
                        </tr>
                      );
                    })}
                  </tbody>
                </table>
              </div>
            )}
          </section>

          {report.failedUnlockCount > 0 && (
            <section className="space-y-2">
              <h2 className="text-sm font-semibold text-white">
                Failed unlock attempts{" "}
                <span className="font-normal text-zinc-500">({report.failedUnlockCount})</span>
              </h2>
              <div className="max-h-52 space-y-1 overflow-y-auto rounded-2xl border border-rose-500/20 bg-[#09090d] p-3">
                {report.failedUnlocks.map((e, i) => (
                  <div key={i} className="flex items-center justify-between gap-3 px-1 py-1 text-xs">
                    <span className="text-zinc-300">
                      Wrong or cancelled attempt · <span className="text-zinc-100">{e.label}</span>
                    </span>
                    <span className="shrink-0 text-zinc-500">{new Date(e.at).toLocaleString()}</span>
                  </div>
                ))}
              </div>
              <p className="text-[11px] text-zinc-500">
                A cancelled Windows Hello or security-key prompt is also recorded here.
              </p>
            </section>
          )}

          <section className="space-y-2">
            <h2 className="text-sm font-semibold text-white">Recent activity</h2>
            <div className="max-h-72 space-y-1 overflow-y-auto rounded-2xl border border-zinc-800/80 bg-[#09090d] p-3">
              {report.recent.length === 0 && <p className="text-xs text-zinc-500">Nothing yet.</p>}
              {report.recent.map((e, i) => (
                <div key={i} className="flex items-center justify-between gap-3 px-1 py-1 text-xs">
                  <span className="truncate text-zinc-300">
                    {e.action === "copy" ? "Copied" : "Revealed"}{" "}
                    <span className="text-zinc-100">{e.label}</span>{" "}
                    <span className="text-zinc-500">· {KIND_LABEL[e.kind] ?? e.kind}</span>
                  </span>
                  <span className="shrink-0 text-zinc-500">{new Date(e.at).toLocaleString()}</span>
                </div>
              ))}
            </div>
          </section>

          <footer className="flex flex-wrap items-center justify-between gap-3 text-[11px] text-zinc-500">
            <span>
              {report.loggedSince
                ? `Logging since ${new Date(report.loggedSince).toLocaleDateString()}. Keeps the last 5,000 events.`
                : "Logging starts the next time a secret is opened."}
            </span>
            <div className="flex items-center gap-2">
            <button
              type="button"
              disabled={busy}
              onClick={() => void exportLog()}
              className="inline-flex items-center gap-1.5 rounded-lg border border-zinc-800 bg-zinc-900 px-3 py-1.5 text-xs text-zinc-300 hover:border-cyan-500/40 hover:text-cyan-300 disabled:opacity-40"
            >
              <Download className="h-3.5 w-3.5" /> Export log
            </button>
            <button
              type="button"
              disabled={busy}
              onClick={() => void clear()}
              className="inline-flex items-center gap-1.5 rounded-lg border border-zinc-800 bg-zinc-900 px-3 py-1.5 text-xs text-zinc-300 hover:border-rose-500/40 hover:text-rose-300 disabled:opacity-40"
            >
              <Trash2 className="h-3.5 w-3.5" /> Clear log
            </button>
            </div>
          </footer>
          {notice && <p className="text-xs text-emerald-300">{notice}</p>}
        </>
      )}
    </div>
  );
}
