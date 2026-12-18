import { useEffect, useState } from "react";
import { Check, Copy, Eye, EyeOff, History, Loader2, RotateCcw, Trash2, X } from "lucide-react";
import { api } from "../lib/tauri";
import { useClipboardAutoClear } from "../lib/clipboard";
import { useVaultSession } from "../lib/session";
import type { PasswordVersionView } from "../types/crypto";

interface Props {
  entryId: string;
  service: string;
  keyId: string;
  keyPassphrase: string | null;
  entryPassphrase: string;
  onClose: () => void;
  /** Called after a version was restored or the history was forgotten, so the list can refresh. */
  onChanged: () => void;
}

const FIELD_LABEL: Record<string, string> = {
  service: "Service",
  username: "Username",
  password: "Password",
  url: "URL",
  category: "Category",
  notes: "Notes",
};

export function PasswordHistoryModal({
  entryId,
  service,
  keyId,
  keyPassphrase,
  entryPassphrase,
  onClose,
  onChanged,
}: Props) {
  const [versions, setVersions] = useState<PasswordVersionView[] | null>(null);
  const [shown, setShown] = useState<Record<number, boolean>>({});
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [confirmForget, setConfirmForget] = useState(false);
  const { copiedId, copy } = useClipboardAutoClear("password");
  const { privacyBlur } = useVaultSession();

  const load = async () => {
    try {
      setVersions(await api.getPasswordHistory(entryId, keyPassphrase, entryPassphrase));
    } catch (err) {
      setError(String(err));
    }
  };

  useEffect(() => {
    void load();
    // The secrets in this window must not outlive a panic lock.
    const onPanic = () => onClose();
    window.addEventListener("yecrypt://panic", onPanic);
    return () => window.removeEventListener("yecrypt://panic", onPanic);
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, []);

  const restore = async (v: PasswordVersionView) => {
    setBusy(true);
    setError(null);
    try {
      await api.restorePasswordVersion({
        entryId,
        versionIndex: v.index,
        keyId,
        keyPassphrase,
        entryPassphrase,
      });
      onChanged();
      await load();
    } catch (err) {
      setError(String(err));
    } finally {
      setBusy(false);
    }
  };

  const forget = async () => {
    setBusy(true);
    setError(null);
    try {
      await api.clearPasswordHistory(entryId);
      setConfirmForget(false);
      onChanged();
      await load();
    } catch (err) {
      setError(String(err));
    } finally {
      setBusy(false);
    }
  };

  return (
    <div className="fixed inset-0 z-100 flex items-center justify-center bg-black/70 p-4 backdrop-blur-sm">
      <div className="flex max-h-[85vh] w-full max-w-2xl flex-col overflow-hidden rounded-2xl border border-zinc-800 bg-[#0a0a0f] shadow-2xl">
        <div className="flex items-center justify-between border-b border-zinc-800/80 px-5 py-4">
          <div className="flex items-center gap-2.5">
            <History className="h-5 w-5 text-cyan-400" />
            <div>
              <h3 className="text-sm font-semibold text-white">Password history</h3>
              <p className="text-xs text-zinc-500">{service}</p>
            </div>
          </div>
          <button
            type="button"
            onClick={onClose}
            aria-label="Close"
            className="rounded-lg p-1.5 text-zinc-400 hover:bg-zinc-800 hover:text-white"
          >
            <X className="h-4 w-4" />
          </button>
        </div>

        <div className="flex-1 space-y-2.5 overflow-y-auto p-5">
          {!versions && !error && (
            <p className="flex items-center gap-2 text-xs text-zinc-400">
              <Loader2 className="h-4 w-4 animate-spin" /> Decrypting versions…
            </p>
          )}
          {error && (
            <p className="rounded-xl border border-rose-500/30 bg-rose-500/10 px-3.5 py-2.5 text-xs text-rose-200">
              {error}
            </p>
          )}
          {versions?.length === 1 && (
            <p className="text-xs text-zinc-400">
              No earlier versions yet. Every time you save a change, the previous version is kept
              here (up to 25).
            </p>
          )}

          {versions?.map((v) => (
            <div
              key={v.index}
              className={`rounded-xl border px-4 py-3 ${
                v.isCurrent ? "border-cyan-500/30 bg-cyan-500/5" : "border-zinc-800/80 bg-black/50"
              }`}
            >
              <div className="flex flex-wrap items-center justify-between gap-2">
                <div className="flex flex-wrap items-center gap-2 text-xs">
                  <span className="font-semibold text-white">
                    {new Date(v.savedAt).toLocaleString()}
                  </span>
                  {v.isCurrent && (
                    <span className="rounded-full border border-cyan-500/40 bg-cyan-500/10 px-2 py-0.5 text-[10px] font-semibold uppercase text-cyan-300">
                      Current
                    </span>
                  )}
                  {v.changedFields.map((f) => (
                    <span
                      key={f}
                      className="rounded-full border border-amber-500/30 bg-amber-500/10 px-2 py-0.5 text-[10px] text-amber-200"
                    >
                      {FIELD_LABEL[f] ?? f} changed
                    </span>
                  ))}
                </div>
                {!v.isCurrent && (
                  <button
                    type="button"
                    disabled={busy}
                    onClick={() => void restore(v)}
                    className="inline-flex items-center gap-1.5 rounded-lg border border-zinc-700 bg-zinc-900 px-2.5 py-1 text-[11px] font-medium text-zinc-200 hover:border-cyan-500/40 disabled:opacity-40"
                  >
                    <RotateCcw className="h-3 w-3" /> Restore this version
                  </button>
                )}
              </div>

              <div className="mt-2.5 grid gap-x-4 gap-y-1 text-xs sm:grid-cols-2">
                <p className="text-zinc-400">
                  User: <span className="text-zinc-200">{v.username || "—"}</span>
                </p>
                <div className="flex items-center gap-1.5 text-zinc-400">
                  <span>Password:</span>
                  <span
                    className={`font-mono text-zinc-200 transition-[filter] ${
                      privacyBlur ? "blur-md select-none" : ""
                    }`}
                  >
                    {shown[v.index] ? v.password : "•".repeat(Math.min(v.password.length, 14))}
                  </span>
                  <button
                    type="button"
                    onClick={() => setShown((p) => ({ ...p, [v.index]: !p[v.index] }))}
                    aria-label={shown[v.index] ? "Hide password" : "Show password"}
                    className="rounded p-1 text-zinc-500 hover:text-zinc-200"
                  >
                    {shown[v.index] ? <EyeOff className="h-3.5 w-3.5" /> : <Eye className="h-3.5 w-3.5" />}
                  </button>
                  <button
                    type="button"
                    onClick={() => {
                      void copy(`hist-${v.index}`, v.password);
                      void api.logSecretCopy("password", entryId, `${service} (history)`);
                    }}
                    aria-label="Copy password"
                    className="rounded p-1 text-zinc-500 hover:text-zinc-200"
                  >
                    {copiedId === `hist-${v.index}` ? (
                      <Check className="h-3.5 w-3.5 text-emerald-400" />
                    ) : (
                      <Copy className="h-3.5 w-3.5" />
                    )}
                  </button>
                </div>
              </div>
            </div>
          ))}
        </div>

        {versions && versions.length > 1 && (
          <div className="flex items-center justify-between gap-3 border-t border-zinc-800/80 px-5 py-3">
            <p className="text-[11px] text-zinc-500">
              Old passwords stay encrypted with the entry. Forget them if they shouldn't be kept.
            </p>
            {confirmForget ? (
              <div className="flex items-center gap-2">
                <button
                  type="button"
                  disabled={busy}
                  onClick={() => void forget()}
                  className="rounded-lg border border-rose-500/40 bg-rose-500/15 px-3 py-1.5 text-xs font-semibold text-rose-200 hover:bg-rose-500/25 disabled:opacity-40"
                >
                  Forget {versions.length - 1} old version{versions.length === 2 ? "" : "s"}
                </button>
                <button
                  type="button"
                  onClick={() => setConfirmForget(false)}
                  className="text-xs text-zinc-400 hover:text-zinc-200"
                >
                  Cancel
                </button>
              </div>
            ) : (
              <button
                type="button"
                onClick={() => setConfirmForget(true)}
                className="inline-flex items-center gap-1.5 rounded-lg border border-zinc-800 bg-zinc-900 px-3 py-1.5 text-xs text-zinc-300 hover:border-rose-500/40 hover:text-rose-300"
              >
                <Trash2 className="h-3.5 w-3.5" /> Forget old versions
              </button>
            )}
          </div>
        )}
      </div>
    </div>
  );
}
