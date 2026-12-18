import { useEffect, useState } from "react";
import { Fingerprint, Loader2, ShieldAlert } from "lucide-react";
import { api } from "../lib/tauri";
import type { HelloAvailability, LockConfigPublic } from "../types/crypto";

interface Props {
  lockCfg: LockConfigPublic;
  onChange: (cfg: LockConfigPublic) => void;
}

/** Settings card to unlock the Master Lock with Windows Hello instead of typing the passphrase. */
export function BiometricUnlockCard({ lockCfg, onChange }: Props) {
  const [hello, setHello] = useState<HelloAvailability | null>(null);
  const [pass, setPass] = useState("");
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [notice, setNotice] = useState<string | null>(null);

  useEffect(() => {
    api.biometricAvailability().then(setHello).catch(() => setHello(null));
  }, []);

  if (!lockCfg.enabled) return null;

  const enable = async () => {
    setError(null);
    setNotice(null);
    setBusy(true);
    try {
      onChange(await api.enableBiometricUnlock(pass));
      setPass("");
      setNotice("Windows Hello unlock is on.");
    } catch (err) {
      setError(String(err));
    } finally {
      setBusy(false);
    }
  };

  const disable = async () => {
    setError(null);
    setNotice(null);
    setBusy(true);
    try {
      onChange(await api.disableBiometricUnlock());
      setNotice("Windows Hello unlock is off and its credential was removed.");
    } catch (err) {
      setError(String(err));
    } finally {
      setBusy(false);
    }
  };

  const unavailable = hello !== null && !hello.available;

  return (
    <section className="space-y-4 rounded-2xl border border-zinc-800/80 bg-[#09090d] p-5 shadow-xl">
      <div className="flex flex-wrap items-center justify-between gap-3">
        <div className="flex items-center gap-2.5">
          <Fingerprint className="h-5 w-5 text-emerald-400" />
          <div>
            <h3 className="text-sm font-semibold text-white">Windows Hello unlock</h3>
            <p className="text-xs text-zinc-400">
              Unlock the Master Lock with your fingerprint, face or Windows PIN. A random token is
              kept in Windows Credential Manager and only released after Windows Hello confirms it
              is you.
            </p>
          </div>
        </div>
        <span
          className={`rounded-full px-2.5 py-0.5 text-[10px] font-semibold uppercase ${
            lockCfg.hasBiometric
              ? "border border-emerald-500/40 bg-emerald-500/15 text-emerald-300"
              : "border border-zinc-700 bg-zinc-900 text-zinc-400"
          }`}
        >
          {lockCfg.hasBiometric ? "On" : "Off"}
        </span>
      </div>

      {unavailable && (
        <p className="flex items-start gap-2 rounded-xl border border-amber-500/30 bg-amber-500/10 p-3 text-xs text-amber-200">
          <ShieldAlert className="mt-0.5 h-4 w-4 shrink-0" />
          {hello?.reason ?? "Windows Hello is not available."}
        </p>
      )}
      {lockCfg.hasDecoy && !lockCfg.hasBiometric && (
        <p className="flex items-start gap-2 rounded-xl border border-amber-500/30 bg-amber-500/10 p-3 text-xs text-amber-200">
          <ShieldAlert className="mt-0.5 h-4 w-4 shrink-0" />
          A decoy passphrase is set. Windows Hello always opens the real vault, so remove the decoy
          before turning it on.
        </p>
      )}

      {lockCfg.hasBiometric ? (
        <div className="flex flex-wrap items-center justify-between gap-3">
          <p className="text-[11px] text-zinc-500">
            Changing the Master Lock passphrase or using the recovery key turns this off.
          </p>
          <button
            type="button"
            disabled={busy}
            onClick={() => void disable()}
            className="inline-flex items-center gap-2 rounded-xl border border-rose-500/35 bg-rose-500/10 px-4 py-2 text-xs font-semibold text-rose-300 hover:bg-rose-500/20 disabled:opacity-40"
          >
            {busy && <Loader2 className="h-3.5 w-3.5 animate-spin" />}
            Turn off
          </button>
        </div>
      ) : (
        <div className="grid gap-3 md:grid-cols-[1fr_auto] md:items-end">
          <div>
            <label className="mb-1 block text-xs font-medium text-zinc-400">
              Master Lock passphrase (to confirm)
            </label>
            <input
              type="password"
              value={pass}
              onChange={(e) => setPass(e.target.value)}
              className="w-full rounded-xl border border-zinc-800/80 bg-black px-3.5 py-2.5 text-sm text-white focus:border-emerald-500 focus:outline-none"
            />
          </div>
          <button
            type="button"
            disabled={busy || unavailable || lockCfg.hasDecoy || pass.length < 4}
            onClick={() => void enable()}
            className="inline-flex items-center justify-center gap-2 rounded-xl border border-emerald-500/40 bg-emerald-500/10 px-4 py-2.5 text-xs font-semibold text-emerald-300 hover:bg-emerald-500/20 disabled:opacity-40"
          >
            {busy ? <Loader2 className="h-3.5 w-3.5 animate-spin" /> : <Fingerprint className="h-3.5 w-3.5" />}
            Turn on with Windows Hello
          </button>
        </div>
      )}

      <p className="text-[11px] leading-relaxed text-zinc-500">
        Convenience, not extra protection: the Master Lock only gates the screen, and a program
        already running as your Windows user could read the saved token without Hello. Failed
        Hello attempts do not count against the passphrase limit; your passphrase always works.
      </p>

      {error && <p className="text-xs text-rose-300">{error}</p>}
      {notice && <p className="text-xs text-emerald-300">{notice}</p>}
    </section>
  );
}
