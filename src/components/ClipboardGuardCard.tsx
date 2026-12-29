import { useEffect, useState } from "react";
import { ClipboardCheck, ShieldAlert, Trash2 } from "lucide-react";
import { api } from "../lib/tauri";
import Select from "./Select";

type GuardStatus = Awaited<ReturnType<typeof api.clipboardGuardStatus>>;

export function ClipboardGuardCard() {
  const [status, setStatus] = useState<GuardStatus | null>(null);
  const [busy, setBusy] = useState(false);

  useEffect(() => {
    void api.clipboardGuardStatus().then(setStatus).catch(() => {});
  }, []);

  const update = async (
    enabled: boolean,
    autoClearSeconds: number,
    notify: boolean,
    clearWinHistory = status?.clearWinHistory ?? true
  ) => {
    setBusy(true);
    try {
      const next = await api.clipboardGuardConfigure(
        enabled,
        autoClearSeconds,
        notify,
        clearWinHistory
      );
      setStatus(next);
    } finally {
      setBusy(false);
    }
  };

  const clearNow = async () => {
    setBusy(true);
    try {
      const next = await api.clipboardGuardClearNow();
      setStatus(next);
    } finally {
      setBusy(false);
    }
  };

  if (!status) return null;

  return (
    <section className="space-y-4 rounded-2xl border border-zinc-800/80 bg-[#09090d] p-5 shadow-xl">
      <div className="flex flex-wrap items-center justify-between gap-3">
        <div className="flex items-center gap-3">
          <div className="flex h-10 w-10 items-center justify-center rounded-xl bg-cyan-500/10 text-cyan-400">
            <ClipboardCheck className="h-5 w-5" />
          </div>
          <div>
            <h3 className="text-sm font-semibold text-white">Clipboard Guard</h3>
            <p className="text-xs text-zinc-400">
              Detects copied API tokens, private keys, JWTs, seed phrases, credit cards (Luhn), IBANs, national/tax IDs, and BTC/ETH/SOL clipboard hijacking (clipper attacks).
            </p>
          </div>
        </div>
        <label className="flex cursor-pointer items-center gap-2 rounded-full border border-zinc-800 bg-black/60 px-3.5 py-1.5 text-xs font-semibold text-zinc-200 hover:border-cyan-500/40">
          <input
            type="checkbox"
            checked={status.enabled}
            disabled={busy}
            onChange={(e) =>
              void update(e.target.checked, status.autoClearSeconds, status.notify)
            }
            className="accent-cyan-400"
          />
          <span className={status.enabled ? "text-emerald-300" : "text-zinc-400"}>
            {status.enabled ? "Enabled" : "Disabled"}
          </span>
        </label>
      </div>

      <div className="flex flex-wrap items-center justify-between gap-3 rounded-xl border border-zinc-800/80 bg-black/50 px-4 py-3 text-xs">
        <div className="flex flex-wrap items-center gap-4">
          <label className="flex items-center gap-2 text-zinc-300">
            <span className="text-zinc-400">Auto-clear after:</span>
            <Select
              value={status.autoClearSeconds}
              disabled={busy}
              onChange={(e) => void update(status.enabled, Number(e.target.value), status.notify)}
              className="rounded-lg border border-zinc-800 bg-black px-2 py-1 text-xs text-zinc-100"
            >
              <option value={15}>15 seconds</option>
              <option value={30}>30 seconds</option>
              <option value={60}>60 seconds</option>
              <option value={0}>Manual only</option>
            </Select>
          </label>
          <label className="flex items-center gap-2 text-zinc-300">
            <input
              type="checkbox"
              checked={status.notify}
              disabled={busy}
              onChange={(e) => void update(status.enabled, status.autoClearSeconds, e.target.checked)}
              className="accent-cyan-400"
            />
            Windows notifications
          </label>
          <label className="flex items-center gap-2 text-zinc-300">
            <input
              type="checkbox"
              checked={status.clearWinHistory}
              disabled={busy}
              onChange={(e) =>
                void update(
                  status.enabled,
                  status.autoClearSeconds,
                  status.notify,
                  e.target.checked
                )
              }
              className="accent-cyan-400"
            />
            Clear Win+V history
          </label>
        </div>
        <div className="flex flex-wrap items-center gap-3">
          <span className="text-[11px] text-zinc-500">
            Detections: <strong className="text-zinc-300">{status.alertsCount}</strong> &bull;
            Win+V clears: <strong className="text-zinc-300">{status.winHistoryClears}</strong>
          </span>
          <button
            type="button"
            disabled={busy}
            onClick={() => void clearNow()}
            className="inline-flex items-center gap-1.5 rounded-lg border border-zinc-800 bg-zinc-900 px-2.5 py-1 text-[11px] font-medium text-zinc-200 hover:border-rose-500/40 hover:text-rose-300"
          >
            <Trash2 className="h-3 w-3" />
            Clear Clipboard &amp; Win+V
          </button>
        </div>
      </div>

      {status.pendingAlert && (
        <div className="flex flex-wrap items-center justify-between gap-3 rounded-xl border border-amber-500/35 bg-amber-500/10 px-4 py-2.5 text-xs text-amber-200">
          <div className="flex items-center gap-2">
            <ShieldAlert className="h-4 w-4 text-amber-400" />
            <span>
              <strong>{status.pendingAlert.kind}</strong> ({status.pendingAlert.preview})
              {status.pendingAlert.cleared ? " — cleared from clipboard" : ""}
            </span>
          </div>
          <button
            type="button"
            onClick={() => void api.clipboardGuardDismiss(true).then(setStatus)}
            className="inline-flex items-center gap-1 rounded-lg border border-amber-500/40 px-2.5 py-1 text-[11px] font-medium hover:bg-amber-500/20"
          >
            <Trash2 className="h-3 w-3" /> Clear & Dismiss
          </button>
        </div>
      )}
    </section>
  );
}
