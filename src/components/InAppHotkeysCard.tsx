import { useState } from "react";
import { Keyboard } from "lucide-react";
import {
  APP_HOTKEY_META,
  DEFAULT_APP_HOTKEYS,
  describeKeyEvent,
  saveAppHotkeys,
  useAppHotkeys,
  type AppHotkeyId,
} from "../lib/hotkeys";

/** Settings card: customize in-app keyboard shortcuts. */
export function InAppHotkeysCard() {
  const cfg = useAppHotkeys();
  const [error, setError] = useState<string | null>(null);

  const update = (id: AppHotkeyId, shortcut: string) => {
    setError(null);
    const conflict = APP_HOTKEY_META.find(
      (m) => m.id !== id && cfg[m.id].toLowerCase() === shortcut.toLowerCase()
    );
    if (conflict) {
      setError(`"${shortcut}" is already assigned to ${conflict.label}.`);
      return;
    }
    saveAppHotkeys({ ...cfg, [id]: shortcut });
  };

  return (
    <section className="space-y-4 rounded-2xl border border-zinc-800/80 bg-[#09090d] p-5 shadow-xl">
      <div className="flex items-center justify-between gap-3">
        <div className="flex items-center gap-2.5">
          <Keyboard className="h-5 w-5 shrink-0 text-indigo-400" />
          <div>
            <h3 className="text-sm font-semibold text-white">In-App Shortcuts</h3>
            <p className="text-xs text-zinc-400">
              Shortcuts active while the YeCrypt window is focused. Click any box and press a new key combination.
            </p>
          </div>
        </div>
        <button
          type="button"
          onClick={() => {
            setError(null);
            saveAppHotkeys({ ...DEFAULT_APP_HOTKEYS });
          }}
          className="shrink-0 rounded-xl border border-zinc-800 bg-zinc-900 px-3 py-1.5 text-xs text-zinc-300 hover:border-cyan-500/40"
        >
          Reset all
        </button>
      </div>

      <div className="space-y-3">
        {APP_HOTKEY_META.map((item) => (
          <div
            key={item.id}
            className="flex flex-wrap items-center justify-between gap-3 rounded-xl border border-zinc-800/70 bg-black/40 px-4 py-3"
          >
            <div className="min-w-0">
              <p className="text-xs font-semibold text-white">{item.label}</p>
              <p className="text-[11px] text-zinc-500">{item.description}</p>
            </div>
            <div className="flex items-center gap-2">
              <input
                readOnly
                value={cfg[item.id]}
                onKeyDown={(e) => {
                  const next = describeKeyEvent(e);
                  if (!next) return;
                  e.preventDefault();
                  update(item.id, next);
                }}
                className="w-44 rounded-xl border border-zinc-800/80 bg-black px-3 py-1.5 text-center font-mono text-xs text-white focus:border-cyan-500 focus:outline-none"
              />
              {cfg[item.id] !== DEFAULT_APP_HOTKEYS[item.id] && (
                <button
                  type="button"
                  onClick={() => update(item.id, DEFAULT_APP_HOTKEYS[item.id])}
                  className="rounded-xl border border-zinc-800 bg-zinc-900 px-2.5 py-1.5 text-[11px] text-zinc-300 hover:border-cyan-500/40"
                >
                  Reset
                </button>
              )}
            </div>
          </div>
        ))}
      </div>

      {error && <p className="text-xs text-rose-300">{error}</p>}
    </section>
  );
}
