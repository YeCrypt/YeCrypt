import { useState } from "react";
import { Lock, ShieldAlert, Unlock } from "lucide-react";
import { api } from "../lib/tauri";
import yecryptLogo from "../assets/yecrypt-logo.png";

interface LockScreenProps {
  onUnlocked: () => void;
}

export function LockScreen({ onUnlocked }: LockScreenProps) {
  const [passphrase, setPassphrase] = useState("");
  const [checking, setChecking] = useState(false);
  const [error, setError] = useState<string | null>(null);

  const handleUnlock = async (e: React.FormEvent) => {
    e.preventDefault();
    setError(null);
    setChecking(true);
    try {
      const ok = await api.verifyMasterLock(passphrase);
      if (ok) {
        setPassphrase("");
        onUnlocked();
      } else {
        setError("Incorrect Master Lock passphrase.");
      }
    } catch (err) {
      setError(String(err));
    } finally {
      setChecking(false);
    }
  };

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
          className="inline-flex w-full items-center justify-center gap-2 rounded-xl bg-gradient-to-r from-cyan-400 to-indigo-500 px-4 py-2.5 text-sm font-semibold text-black hover:brightness-110 disabled:opacity-40"
        >
          <Unlock className="h-4 w-4" />
          {checking ? "Verifying..." : "Unlock Vault"}
        </button>
      </form>
    </div>
  );
}
