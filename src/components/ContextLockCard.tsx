import { useEffect, useState } from "react";
import { MonitorSmartphone } from "lucide-react";
import { api } from "../lib/tauri";
import type { ContextLockStatus, LockConfigPublic } from "../types/crypto";

type Key = "onSleep" | "onSessionLock" | "onNetworkLoss";

const OPTIONS: Array<{ key: Key; title: string; text: string }> = [
  {
    key: "onSleep",
    title: "When the PC sleeps",
    text: "Suspend or hibernate, including closing the lid.",
  },
  {
    key: "onSessionLock",
    title: "When Windows is locked",
    text: "Win+L, or Windows locking itself. The vault is already locked when you come back.",
  },
  {
    key: "onNetworkLoss",
    title: "When the network drops",
    text: "Locks after the connection has been gone for a few seconds. Handy on public Wi-Fi; a brief reconnect doesn't trigger it.",
  },
];

/** Settings card: extra lock triggers on top of the inactivity timer. */
export function ContextLockCard({ lockCfg }: { lockCfg: LockConfigPublic }) {
  const [status, setStatus] = useState<ContextLockStatus | null>(null);
  const [error, setError] = useState<string | null>(null);

  useEffect(() => {
    api.getContextLock().then(setStatus).catch((e) => setError(String(e)));
  }, []);

  const toggle = async (key: Key, value: boolean) => {
    if (!status) return;
    setError(null);
    const next = { ...status, [key]: value };
    setStatus(next);
    try {
      setStatus(
        await api.setContextLock({
          onSleep: next.onSleep,
          onSessionLock: next.onSessionLock,
          onNetworkLoss: next.onNetworkLoss,
        })
      );
    } catch (e) {
      setStatus(status);
      setError(String(e));
    }
  };

  const supported = status?.supported ?? true;

  return (
    <section className="space-y-4 rounded-2xl border border-zinc-800/80 bg-[#09090d] p-5 shadow-xl">
      <div className="flex items-center gap-2.5">
        <MonitorSmartphone className="h-5 w-5 shrink-0 text-cyan-400" />
        <div>
          <h3 className="text-sm font-semibold text-white">Lock automatically on…</h3>
          <p className="text-xs text-zinc-400">
            Triggers on top of the inactivity timer. Each one clears the clipboard, wipes unlocked
            key passphrases, cancels running jobs and locks the screen.
          </p>
        </div>
      </div>

      {!supported && (
        <p className="rounded-xl border border-amber-500/30 bg-amber-500/10 p-3 text-xs text-amber-200">
          These triggers are only available on Windows.
        </p>
      )}
      {supported && !lockCfg.enabled && (
        <p className="rounded-xl border border-amber-500/30 bg-amber-500/10 p-3 text-xs text-amber-200">
          Master Lock is off, so these triggers will clear memory and the clipboard but there is no
          lock screen to show. Enable the Master Lock to get the full effect.
        </p>
      )}

      <div className="grid gap-3 sm:grid-cols-3">
        {OPTIONS.map((o) => (
          <label
            key={o.key}
            className={`flex cursor-pointer items-start justify-between gap-3 rounded-xl border border-zinc-800/80 bg-black/60 px-3.5 py-3 ${
              supported ? "" : "cursor-not-allowed opacity-50"
            }`}
          >
            <div>
              <p className="text-xs font-semibold text-zinc-200">{o.title}</p>
              <p className="mt-0.5 text-[11px] leading-snug text-zinc-500">{o.text}</p>
            </div>
            <input
              type="checkbox"
              disabled={!supported || !status}
              checked={status?.[o.key] ?? false}
              onChange={(e) => void toggle(o.key, e.target.checked)}
              className="mt-0.5 h-4 w-4 shrink-0 accent-cyan-500"
            />
          </label>
        ))}
      </div>

      {error && <p className="text-xs text-rose-300">{error}</p>}
    </section>
  );
}
