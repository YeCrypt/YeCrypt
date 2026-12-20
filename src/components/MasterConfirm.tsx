import {
  createContext,
  useCallback,
  useContext,
  useEffect,
  useMemo,
  useRef,
  useState,
  type ReactNode,
} from "react";
import { KeyRound, Loader2, ShieldAlert, X } from "lucide-react";
import { api } from "../lib/tauri";

export interface MasterConfirmOptions {
  title: string;
  description: ReactNode;
  /** Button text. Defaults to "Confirm". */
  confirmLabel?: string;
  /** Red styling for destructive actions. */
  danger?: boolean;
}

/** Resolves with the verified passphrase ("" when there is no Master Lock), or null if cancelled. */
type AskPass = (opts: MasterConfirmOptions) => Promise<string | null>;
type Ask = (opts: MasterConfirmOptions) => Promise<boolean>;

const Ctx = createContext<AskPass | null>(null);

/**
 * Promise-based confirmation that asks for the Master Lock passphrase (when one is set).
 * `if (!(await confirmMaster({ title, description }))) return;`
 */
export function useMasterConfirm(): Ask {
  const ask = useContext(Ctx);
  if (!ask) throw new Error("useMasterConfirm needs <MasterConfirmProvider>");
  return useCallback((opts) => ask(opts).then((p) => p !== null), [ask]);
}

/** Like [`useMasterConfirm`] but hands back the verified passphrase for commands that need it. */
export function useMasterConfirmPassphrase(): AskPass {
  const ask = useContext(Ctx);
  if (!ask) throw new Error("useMasterConfirmPassphrase needs <MasterConfirmProvider>");
  return ask;
}

interface Pending {
  opts: MasterConfirmOptions;
  resolve: (pass: string | null) => void;
}

export function MasterConfirmProvider({ children }: { children: ReactNode }) {
  const [pending, setPending] = useState<Pending | null>(null);

  const ask = useCallback<AskPass>(
    (opts) =>
      new Promise<string | null>((resolve) => {
        setPending((prev) => {
          prev?.resolve(null);
          return { opts, resolve };
        });
      }),
    []
  );

  const finish = (pass: string | null) => {
    pending?.resolve(pass);
    setPending(null);
  };

  const value = useMemo(() => ask, [ask]);
  return (
    <Ctx.Provider value={value}>
      {children}
      {pending && <MasterConfirmModal opts={pending.opts} onDone={finish} />}
    </Ctx.Provider>
  );
}

/** The passphrase field + check shared by every confirmation. Returns whether it may proceed. */
export function useMasterGate(active: boolean) {
  const [lockOn, setLockOn] = useState<boolean | null>(null);
  const [pass, setPass] = useState("");
  const [error, setError] = useState<string | null>(null);
  const [checking, setChecking] = useState(false);

  useEffect(() => {
    if (!active) return;
    setPass("");
    setError(null);
    setLockOn(null);
    api
      .getLockStatus()
      .then((s) => setLockOn(s.enabled))
      .catch(() => setLockOn(false));
  }, [active]);

  /** Resolves true when there is no lock or the passphrase is right. */
  const verify = async (): Promise<boolean> => {
    if (!lockOn) return true;
    setChecking(true);
    setError(null);
    try {
      await api.confirmMasterPassphrase(pass);
      return true;
    } catch (err) {
      setError(String(err));
      return false;
    } finally {
      setChecking(false);
    }
  };

  return { lockOn, pass, setPass, error, checking, verify, ready: lockOn !== null };
}

/** The labelled passphrase input used inside confirmation dialogs. */
export function MasterPassField({
  gate,
  disabled,
}: {
  gate: ReturnType<typeof useMasterGate>;
  disabled?: boolean;
}) {
  if (!gate.lockOn) return null;
  return (
    <div className="mt-4 space-y-2">
      <label className="flex items-center gap-1.5 text-xs text-zinc-400">
        <KeyRound className="h-3.5 w-3.5 text-cyan-400" />
        Enter your Master Lock passphrase to confirm:
      </label>
      <input
        type="password"
        autoFocus
        disabled={disabled || gate.checking}
        value={gate.pass}
        onChange={(e) => gate.setPass(e.target.value)}
        autoComplete="off"
        placeholder="Master Lock passphrase..."
        className="w-full rounded-xl border border-white/10 bg-black/70 px-3.5 py-2.5 text-sm text-white focus:border-cyan-500/70 focus:outline-none focus:ring-2 focus:ring-cyan-500/20 disabled:opacity-50"
      />
      {gate.error && <p className="text-xs text-rose-300">{gate.error}</p>}
    </div>
  );
}

function MasterConfirmModal({
  opts,
  onDone,
}: {
  opts: MasterConfirmOptions;
  onDone: (pass: string | null) => void;
}) {
  const gate = useMasterGate(true);
  const done = useRef(false);

  useEffect(() => {
    const onKey = (e: KeyboardEvent) => {
      if (e.key === "Escape") onDone(null);
    };
    window.addEventListener("keydown", onKey);
    return () => window.removeEventListener("keydown", onKey);
  }, [onDone]);

  const submit = async (e: React.FormEvent) => {
    e.preventDefault();
    if (done.current || !gate.ready) return;
    if (await gate.verify()) {
      done.current = true;
      onDone(gate.lockOn ? gate.pass : "");
    }
  };

  const danger = opts.danger !== false;
  const needsPass = Boolean(gate.lockOn);

  return (
    <div
      className="fixed inset-0 z-200 flex items-center justify-center bg-black/80 p-4 backdrop-blur-md"
      onClick={() => onDone(null)}
    >
      <form
        onSubmit={submit}
        onClick={(e) => e.stopPropagation()}
        role="dialog"
        aria-modal="true"
        className={`relative w-full max-w-md overflow-hidden rounded-2xl border bg-[#0b0b11] p-6 shadow-[0_24px_80px_rgba(0,0,0,0.85)] ${
          danger ? "border-rose-500/35" : "border-cyan-500/35"
        }`}
      >
        <div className="flex items-start justify-between gap-3">
          <div className="flex items-center gap-3">
            <div
              className={`flex h-10 w-10 shrink-0 items-center justify-center rounded-xl border ${
                danger
                  ? "border-rose-500/30 bg-rose-500/15 text-rose-400"
                  : "border-cyan-500/30 bg-cyan-500/15 text-cyan-300"
              }`}
            >
              <ShieldAlert className="h-5 w-5" />
            </div>
            <h3 className="text-base font-bold text-white">{opts.title}</h3>
          </div>
          <button
            type="button"
            onClick={() => onDone(null)}
            aria-label="Close"
            className="rounded-lg p-1.5 text-zinc-500 hover:bg-white/5 hover:text-zinc-200"
          >
            <X className="h-4 w-4" />
          </button>
        </div>

        <div className="mt-4 text-xs leading-relaxed text-zinc-300">{opts.description}</div>

        <MasterPassField gate={gate} />

        <div className="mt-5 flex items-center justify-end gap-2.5">
          <button
            type="button"
            onClick={() => onDone(null)}
            className="rounded-xl border border-zinc-800 bg-zinc-900 px-4 py-2 text-xs font-semibold text-zinc-300 hover:bg-zinc-800"
          >
            Cancel
          </button>
          <button
            type="submit"
            disabled={!gate.ready || gate.checking || (needsPass && !gate.pass)}
            className={`inline-flex items-center gap-2 rounded-xl px-4 py-2 text-xs font-semibold text-white disabled:cursor-not-allowed disabled:opacity-40 ${
              danger ? "bg-rose-600 hover:bg-rose-500" : "bg-cyan-600 hover:bg-cyan-500"
            }`}
          >
            {gate.checking && <Loader2 className="h-3.5 w-3.5 animate-spin" />}
            {opts.confirmLabel ?? "Confirm"}
          </button>
        </div>
      </form>
    </div>
  );
}
