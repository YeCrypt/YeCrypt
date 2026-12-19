import { useEffect, useState } from "react";
import { Siren } from "lucide-react";
import { api } from "../lib/tauri";
import type { PanicHotkeyStatus } from "../types/crypto";

/** Turns a key press into the text form the backend parses, such as "Ctrl+Alt+Shift+L". */
function describe(e: React.KeyboardEvent): string | null {
  const key = e.key;
  if (["Control", "Shift", "Alt", "Meta"].includes(key)) return null;
  const parts: string[] = [];
  if (e.ctrlKey) parts.push("Ctrl");
  if (e.altKey) parts.push("Alt");
  if (e.shiftKey) parts.push("Shift");
  if (e.metaKey) parts.push("Super");
  if (parts.length === 0) return null;
  const name = key.length === 1 ? key.toUpperCase() : key.replace("Arrow", "");
  return [...parts, name === " " ? "Space" : name].join("+");
}

/** Settings card: one global shortcut that locks everything at once. */
export function PanicHotkeyCard() {
  const [st, setSt] = useState<PanicHotkeyStatus | null>(null);
  const [error, setError] = useState<string | null>(null);

  useEffect(() => {
    api.getPanicHotkey().then(setSt).catch((e) => setError(String(e)));
  }, []);

  const save = async (enabled: boolean, shortcut: string) => {
    setError(null);
    try {
      setSt(await api.setPanicHotkey(enabled, shortcut));
    } catch (e) {
      setError(String(e));
    }
  };

  return (
    <section className="space-y-4 rounded-2xl border border-zinc-800/80 bg-[#09090d] p-5 shadow-xl">
      <div className="flex items-center gap-2.5">
        <Siren className="h-5 w-5 shrink-0 text-rose-400" />
        <div>
          <h3 className="text-sm font-semibold text-white">Panic shortcut</h3>
          <p className="text-xs text-zinc-400">
            Works from any program, even with YeCrypt in the background. It locks the vault, clears the
            clipboard, cancels running jobs and ends the browser extension&apos;s session.
          </p>
        </div>
      </div>
      <div className="flex flex-wrap items-center gap-3">
        <label className="flex items-center gap-2 text-xs text-zinc-300">
          <input
            type="checkbox"
            checked={st?.enabled ?? false}
            disabled={!st}
            onChange={(e) => st && void save(e.target.checked, st.shortcut)}
            className="h-4 w-4 accent-cyan-500"
          />
          Enabled
        </label>
        <input
          readOnly
          value={st?.shortcut ?? ""}
          placeholder="Press a key combination"
          onKeyDown={(e) => {
            if (!st) return;
            const next = describe(e);
            if (next === null) return;
            e.preventDefault();
            void save(st.enabled, next);
          }}
          className="w-56 rounded-xl border border-zinc-800/80 bg-black px-3 py-2 font-mono text-xs text-white focus:border-cyan-500 focus:outline-none"
        />
        {st && st.shortcut !== st.defaultShortcut && (
          <button
            type="button"
            onClick={() => void save(st.enabled, st.defaultShortcut)}
            className="rounded-xl border border-zinc-800 bg-zinc-900 px-3 py-2 text-xs text-zinc-300 hover:border-cyan-500/40"
          >
            Reset
          </button>
        )}
      </div>
      <p className="text-[11px] text-zinc-500">Click the box and press the combination you want. It needs at least one modifier.</p>
      {(error || st?.error) && <p className="text-xs text-rose-300">{error ?? st?.error}</p>}
    </section>
  );
}
