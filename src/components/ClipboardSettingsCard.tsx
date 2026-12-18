import { useState } from "react";
import { ClipboardX, RotateCcw } from "lucide-react";
import {
  CLIPBOARD_KINDS,
  CLIPBOARD_MAX_SECONDS,
  getClipboardSeconds,
  resetClipboardSettings,
  setClipboardSeconds,
  type ClipboardKind,
} from "../lib/clipboard";

function snapshot(): Record<ClipboardKind, number> {
  return Object.fromEntries(
    CLIPBOARD_KINDS.map((k) => [k.kind, getClipboardSeconds(k.kind)])
  ) as Record<ClipboardKind, number>;
}

/** Per-item clipboard auto-clear delays (Settings → Security & Lock). */
export function ClipboardSettingsCard() {
  const [values, setValues] = useState(snapshot);

  const update = (kind: ClipboardKind, raw: string) => {
    const n = Number.parseInt(raw, 10);
    const seconds = Number.isFinite(n) ? Math.min(Math.max(0, n), CLIPBOARD_MAX_SECONDS) : 0;
    setClipboardSeconds(kind, seconds);
    setValues((v) => ({ ...v, [kind]: seconds }));
  };

  const reset = () => {
    resetClipboardSettings();
    setValues(snapshot());
  };

  return (
    <section className="space-y-4 rounded-2xl border border-zinc-800/80 bg-[#09090d] p-5 shadow-xl">
      <div className="flex items-start justify-between gap-3">
        <div className="flex items-center gap-3">
          <div className="flex h-10 w-10 items-center justify-center rounded-xl bg-cyan-500/10 text-cyan-400">
            <ClipboardX className="h-5 w-5" />
          </div>
          <div>
            <h3 className="text-sm font-semibold text-white">Clipboard Auto-Clear</h3>
            <p className="text-xs text-zinc-400">
              Seconds before a copied value is wiped from the clipboard, per kind of item. The
              clipboard is only cleared if it still holds what YeCrypt copied. Set 0 to never clear
              automatically. Ctrl+Shift+L always clears it immediately.
            </p>
          </div>
        </div>
        <button
          type="button"
          onClick={reset}
          className="inline-flex shrink-0 items-center gap-1.5 rounded-lg border border-zinc-800 bg-zinc-900 px-2.5 py-1.5 text-[11px] font-semibold text-zinc-300 transition hover:border-cyan-500/40"
        >
          <RotateCcw className="h-3 w-3" /> Defaults
        </button>
      </div>

      <ul className="divide-y divide-zinc-800/70">
        {CLIPBOARD_KINDS.map((k) => (
          <li key={k.kind} className="flex items-center justify-between gap-4 py-2.5">
            <div className="min-w-0">
              <p className="text-xs font-medium text-zinc-200">{k.label}</p>
              <p className="text-[11px] text-zinc-500">{k.hint}</p>
            </div>
            <div className="flex shrink-0 items-center gap-2">
              <input
                type="number"
                min={0}
                max={CLIPBOARD_MAX_SECONDS}
                value={values[k.kind]}
                onChange={(e) => update(k.kind, e.target.value)}
                aria-label={`${k.label} auto-clear seconds`}
                className="w-20 rounded-lg border border-zinc-800/80 bg-black px-2.5 py-1.5 text-right text-xs text-white focus:border-cyan-500 focus:outline-none"
              />
              <span className="w-12 text-[11px] text-zinc-500">
                {values[k.kind] === 0 ? "never" : "seconds"}
              </span>
            </div>
          </li>
        ))}
      </ul>
    </section>
  );
}
