import { useEffect, useState } from "react";
import { ShieldAlert, Trash2, X } from "lucide-react";
import { MasterPassField, useMasterGate } from "./MasterConfirm";

interface ConfirmClearModalProps {
  open: boolean;
  title: string;
  description: string;
  itemCount: number;
  busy?: boolean;
  onCancel: () => void;
  onConfirm: () => void;
}

const CONFIRM_PHRASE = "delete forever";

export function ConfirmClearModal({
  open,
  title,
  description,
  itemCount,
  busy = false,
  onCancel,
  onConfirm,
}: ConfirmClearModalProps) {
  const [typed, setTyped] = useState("");
  const gate = useMasterGate(open);

  useEffect(() => {
    if (open) {
      setTyped("");
    }
  }, [open]);

  useEffect(() => {
    if (!open) return;
    const onKeyDown = (e: KeyboardEvent) => {
      if (e.key === "Escape" && !busy) {
        onCancel();
      }
    };
    window.addEventListener("keydown", onKeyDown);
    return () => window.removeEventListener("keydown", onKeyDown);
  }, [open, busy, onCancel]);

  if (!open) return null;

  const isMatch = typed.trim().toLowerCase() === CONFIRM_PHRASE;

  const handleSubmit = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!isMatch || busy || !gate.ready || gate.checking) return;
    if (await gate.verify()) onConfirm();
  };

  return (
    <div
      className="fixed inset-0 z-50 flex items-center justify-center bg-black/80 p-4 backdrop-blur-md"
      onClick={() => {
        if (!busy) onCancel();
      }}
    >
      <form
        onSubmit={handleSubmit}
        onClick={(e) => e.stopPropagation()}
        className="relative w-full max-w-md overflow-hidden rounded-2xl border border-rose-500/35 bg-[#0b0b11] p-6 shadow-[0_24px_80px_rgba(0,0,0,0.85)]"
      >
        <div className="pointer-events-none absolute inset-x-0 top-0 h-px bg-linear-to-r from-transparent via-rose-500/60 to-transparent" />

        <div className="flex items-start justify-between gap-3">
          <div className="flex items-center gap-3">
            <div className="flex h-10 w-10 shrink-0 items-center justify-center rounded-xl border border-rose-500/30 bg-rose-500/15 text-rose-400">
              <ShieldAlert className="h-5 w-5" />
            </div>
            <div>
              <h3 className="text-base font-bold text-white">{title}</h3>
              <p className="text-xs text-rose-300/90">
                Permanent deletion · {itemCount} item(s)
              </p>
            </div>
          </div>
          <button
            type="button"
            disabled={busy}
            onClick={onCancel}
            aria-label="Close modal"
            className="rounded-lg p-1.5 text-zinc-500 transition hover:bg-white/5 hover:text-zinc-200 disabled:opacity-40"
          >
            <X className="h-4 w-4" />
          </button>
        </div>

        <p className="mt-4 text-xs leading-relaxed text-zinc-300">
          {description}
        </p>

        <div className="mt-4 space-y-2">
          <label className="block text-xs text-zinc-400">
            Type{" "}
            <code className="rounded bg-rose-500/15 px-1.5 py-0.5 font-mono font-semibold text-rose-300">
              {CONFIRM_PHRASE}
            </code>{" "}
            to confirm:
          </label>
          <input
            type="text"
            autoFocus={!gate.lockOn}
            disabled={busy}
            value={typed}
            onChange={(e) => setTyped(e.target.value)}
            placeholder={CONFIRM_PHRASE}
            autoComplete="off"
            spellCheck={false}
            className="w-full rounded-xl border border-white/10 bg-black/70 px-3.5 py-2.5 font-mono text-sm text-white placeholder:text-zinc-600 focus:border-rose-500/70 focus:outline-none focus:ring-2 focus:ring-rose-500/20 disabled:opacity-50"
          />
        </div>

        <MasterPassField gate={gate} disabled={busy} />

        <div className="mt-5 flex items-center justify-end gap-2.5">
          <button
            type="button"
            disabled={busy}
            onClick={onCancel}
            className="rounded-xl border border-zinc-800 bg-zinc-900 px-4 py-2 text-xs font-semibold text-zinc-300 transition hover:bg-zinc-800 disabled:opacity-40"
          >
            Cancel
          </button>
          <button
            type="submit"
            disabled={!isMatch || busy || !gate.ready || gate.checking || (Boolean(gate.lockOn) && !gate.pass)}
            className="inline-flex items-center gap-2 rounded-xl bg-rose-600 px-4 py-2 text-xs font-semibold text-white transition hover:bg-rose-500 disabled:cursor-not-allowed disabled:opacity-40"
          >
            <Trash2 className="h-3.5 w-3.5" />
            {busy ? "Deleting..." : "Delete Forever"}
          </button>
        </div>
      </form>
    </div>
  );
}
