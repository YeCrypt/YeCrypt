import { useEffect, useState } from "react";
import { Eye, Loader2, ShieldOff } from "lucide-react";
import { api } from "../lib/tauri";

export const READ_ONLY_EVENT = "yecrypt://read-only";

/** Settings card for read-only (guest) mode: look, don't touch. */
export function GuestModeCard({ lockEnabled }: { lockEnabled: boolean }) {
  const [on, setOn] = useState(false);
  const [pass, setPass] = useState("");
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);

  useEffect(() => {
    api.getReadOnly().then((s) => setOn(s.enabled)).catch(() => {});
    const sync = (e: Event) => setOn(Boolean((e as CustomEvent<boolean>).detail));
    window.addEventListener(READ_ONLY_EVENT, sync);
    return () => window.removeEventListener(READ_ONLY_EVENT, sync);
  }, []);

  const toggle = async (next: boolean) => {
    setBusy(true);
    setError(null);
    try {
      const s = await api.setReadOnly(next, next ? undefined : pass);
      setOn(s.enabled);
      setPass("");
      window.dispatchEvent(new CustomEvent(READ_ONLY_EVENT, { detail: s.enabled }));
    } catch (err) {
      setError(String(err));
    } finally {
      setBusy(false);
    }
  };

  return (
    <section className="space-y-4 rounded-2xl border border-zinc-800/80 bg-[#09090d] p-5 shadow-xl">
      <div className="flex flex-wrap items-center justify-between gap-3">
        <div className="flex items-center gap-3">
          <div className="flex h-10 w-10 items-center justify-center rounded-xl bg-amber-500/10 text-amber-300">
            <Eye className="h-5 w-5" />
          </div>
          <div>
            <h3 className="text-sm font-semibold text-white">Read-only (guest) mode</h3>
            <p className="text-xs text-zinc-400">
              Show your vault to someone without letting them change or export anything. You can
              still view entries and copy values.
            </p>
          </div>
        </div>
        <span
          className={`rounded-full px-2.5 py-0.5 text-[10px] font-semibold uppercase ${
            on
              ? "border border-amber-500/40 bg-amber-500/15 text-amber-200"
              : "border border-zinc-700 bg-zinc-900 text-zinc-400"
          }`}
        >
          {on ? "On" : "Off"}
        </span>
      </div>

      <ul className="list-disc space-y-1 pl-5 text-[11px] leading-relaxed text-zinc-400">
        <li>Blocked: saving, editing, deleting, importing, exporting, backups, sync, encrypting files and changing settings.</li>
        <li>Enforced by the app itself, not just hidden buttons. It resets when the app restarts.</li>
        <li>
          {lockEnabled
            ? "Turning it off asks for the Master Lock passphrase."
            : "Set a Master Lock first if you want turning it off to need a passphrase."}
        </li>
      </ul>

      {on ? (
        <div className="grid gap-3 md:grid-cols-[1fr_auto] md:items-end">
          {lockEnabled && (
            <div>
              <label className="mb-1 block text-xs font-medium text-zinc-400">Master Lock passphrase</label>
              <input
                type="password"
                value={pass}
                onChange={(e) => setPass(e.target.value)}
                className="w-full rounded-xl border border-zinc-800/80 bg-black px-3.5 py-2.5 text-sm text-white focus:border-amber-500 focus:outline-none"
              />
            </div>
          )}
          <button
            type="button"
            disabled={busy || (lockEnabled && !pass)}
            onClick={() => void toggle(false)}
            className="inline-flex items-center justify-center gap-2 rounded-xl border border-amber-500/40 bg-amber-500/10 px-4 py-2.5 text-xs font-semibold text-amber-200 hover:bg-amber-500/20 disabled:opacity-40"
          >
            {busy ? <Loader2 className="h-3.5 w-3.5 animate-spin" /> : <ShieldOff className="h-3.5 w-3.5" />}
            Turn off
          </button>
        </div>
      ) : (
        <button
          type="button"
          disabled={busy}
          onClick={() => void toggle(true)}
          className="inline-flex items-center gap-2 rounded-xl border border-amber-500/40 bg-amber-500/10 px-4 py-2.5 text-xs font-semibold text-amber-200 hover:bg-amber-500/20 disabled:opacity-40"
        >
          {busy ? <Loader2 className="h-3.5 w-3.5 animate-spin" /> : <Eye className="h-3.5 w-3.5" />}
          Turn on read-only mode
        </button>
      )}

      {error && <p className="text-xs text-rose-300">{error}</p>}
    </section>
  );
}
