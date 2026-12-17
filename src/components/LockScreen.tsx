import { useEffect, useState } from "react";
import { Flame, KeyRound, Lock, ShieldAlert, Unlock } from "lucide-react";
import { api } from "../lib/tauri";
import { useAutoDismiss } from "../lib/useAutoDismiss";
import yecryptLogo from "../assets/yecrypt-logo.png";

interface LockScreenProps {
  selfDestroyEnabled: boolean;
  maxAttempts: number;
  onUnlocked: () => void;
  onSelfDestroyed: () => void;
}

export function LockScreen({
  selfDestroyEnabled,
  maxAttempts,
  onUnlocked,
  onSelfDestroyed,
}: LockScreenProps) {
  const [passphrase, setPassphrase] = useState("");
  const [checking, setChecking] = useState(false);
  const [failedCount, setFailedCount] = useState(0);
  const [destroyed, setDestroyed] = useState(false);
  const [hasHwUnlock, setHasHwUnlock] = useState(false);
  const [error, setError] = useState<string | null>(null);

  useAutoDismiss(error, () => setError(null), 6000);

  useEffect(() => {
    api
      .listHardwareKeys()
      .then((list) => setHasHwUnlock(list.some((k) => k.unlockMasterLock)))
      .catch(() => {});
  }, []);

  const handleHardwareUnlock = async () => {
    setError(null);
    setChecking(true);
    try {
      const res = await api.unlockWithHardwareKey();
      if (res.unlocked) {
        setPassphrase("");
        setFailedCount(0);
        onUnlocked();
      }
    } catch (err) {
      setError(`Hardware key verification failed: ${String(err)}`);
    } finally {
      setChecking(false);
    }
  };

  const handleUnlock = async (e: React.FormEvent) => {
    e.preventDefault();
    setError(null);
    setChecking(true);
    try {
      const res = await api.verifyMasterLock(passphrase);
      if (res.unlocked) {
        setPassphrase("");
        setFailedCount(0);
        if (res.isDecoy) {
          await api.relaunchApp();
          return;
        }
        onUnlocked();
      } else if (res.selfDestroyed) {
        setPassphrase("");
        setDestroyed(true);
      } else {
        setFailedCount(res.failedAttempts);
        const remaining = Math.max(0, res.maxAttempts - res.failedAttempts);
        setError(
          selfDestroyEnabled
            ? `Incorrect passphrase (${res.failedAttempts}/${res.maxAttempts}). ${remaining} attempt(s) before vault self-destruct.`
            : `Incorrect Master Lock passphrase (attempt ${res.failedAttempts}).`
        );
      }
    } catch (err) {
      setError(String(err));
    } finally {
      setChecking(false);
    }
  };

  if (destroyed) {
    return (
      <div className="fixed inset-0 z-50 flex items-center justify-center bg-black/95 p-4 backdrop-blur-xl">
        <div className="w-full max-w-md space-y-5 rounded-2xl border border-rose-500/50 bg-[#09090d] p-7 text-center shadow-2xl">
          <div className="mx-auto flex h-12 w-12 items-center justify-center rounded-xl bg-rose-500/20 text-rose-400">
            <Flame className="h-6 w-6" />
          </div>
          <h2 className="text-lg font-bold text-rose-300">
            Self-Destroy Triggered
          </h2>
          <p className="text-xs leading-relaxed text-zinc-300">
            Maximum failed attempts ({maxAttempts}) reached. All PQC private keys in the local vault and Master Lock credentials were securely shredded (3-pass wipe).
          </p>
          <button
            type="button"
            onClick={onSelfDestroyed}
            className="inline-flex w-full items-center justify-center rounded-xl border border-zinc-800 bg-zinc-900 px-4 py-2.5 text-sm font-semibold text-zinc-200 hover:bg-zinc-800"
          >
            Acknowledge &amp; Reset
          </button>
        </div>
      </div>
    );
  }

  return (
    <div className="fixed inset-0 z-50 flex items-center justify-center bg-black/95 p-4 backdrop-blur-xl">
      <form
        onSubmit={handleUnlock}
        className="w-full max-w-sm space-y-5 rounded-2xl border border-zinc-800 bg-[#09090d] p-7 shadow-2xl"
      >
        <div className="flex flex-col items-center text-center">
          <img
            src={yecryptLogo}
            alt="YeCrypt"
            className="mb-4 h-auto w-36 select-none object-contain"
          />
          <div className="flex h-11 w-11 items-center justify-center rounded-xl bg-cyan-500/10 text-cyan-400">
            <Lock className="h-5 w-5" />
          </div>
          <h2 className="mt-3 text-lg font-bold text-white">Vault Locked</h2>
          <p className="mt-1 text-xs text-zinc-400">
            Enter your Master Lock passphrase to resume your session.
          </p>
          {selfDestroyEnabled && (
            <p className="mt-1.5 text-[11px] font-medium text-rose-400">
              Self-Destroy armed: {maxAttempts - failedCount} of {maxAttempts} attempts remaining
            </p>
          )}
        </div>

        <div>
          <input
            type="password"
            autoFocus
            value={passphrase}
            onChange={(e) => setPassphrase(e.target.value)}
            placeholder="Master Lock passphrase..."
            className="w-full rounded-xl border border-zinc-800 bg-black px-3.5 py-2.5 text-sm text-white focus:border-cyan-500 focus:outline-none"
          />
        </div>

        {error && (
          <div className="flex items-center gap-2 rounded-xl border border-rose-500/40 bg-rose-500/10 px-3 py-2 text-xs text-rose-200">
            <ShieldAlert className="h-4 w-4 shrink-0 text-rose-400" />
            <span>{error}</span>
          </div>
        )}

        <button
          type="submit"
          disabled={checking || !passphrase}
          className="inline-flex w-full items-center justify-center gap-2 rounded-xl bg-linear-to-r from-cyan-400 to-indigo-500 px-4 py-2.5 text-sm font-semibold text-black hover:brightness-110 disabled:opacity-40"
        >
          <Unlock className="h-4 w-4" />
          {checking ? "Verifying..." : "Unlock Vault"}
        </button>

        {hasHwUnlock && (
          <button
            type="button"
            disabled={checking}
            onClick={() => void handleHardwareUnlock()}
            className="inline-flex w-full items-center justify-center gap-2 rounded-xl border border-indigo-500/40 bg-indigo-500/10 px-4 py-2.5 text-xs font-semibold text-indigo-300 transition hover:bg-indigo-500/20 disabled:opacity-40"
          >
            <KeyRound className="h-4 w-4" />
            Tap YubiKey / FIDO2 Hardware Key
          </button>
        )}
      </form>
    </div>
  );
}
