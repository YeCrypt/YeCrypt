import { useEffect, useState } from "react";
import { Fingerprint,
  Eye,
  EyeOff,
  Flame,
  ImageUp,
  KeyRound,
  LifeBuoy,
  Lock,
  ShieldAlert,
  ShieldCheck,
  Unlock,
} from "lucide-react";
import { decodeQrFromImageFile } from "../lib/qrImage";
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
  const [showPass, setShowPass] = useState(false);
  const [checking, setChecking] = useState(false);
  const [failedCount, setFailedCount] = useState(0);
  const [destroyed, setDestroyed] = useState(false);
  const [hasHwUnlock, setHasHwUnlock] = useState(false);
  const [hasHello, setHasHello] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [recoverMode, setRecoverMode] = useState(false);
  const [recoveryText, setRecoveryText] = useState("");
  const [newPass, setNewPass] = useState("");
  const [newPass2, setNewPass2] = useState("");

  useAutoDismiss(error, () => setError(null), 6000);

  useEffect(() => {
    api
      .getLockStatus()
      .then((cfg) => setHasHello(cfg.hasBiometric))
      .catch(() => {});
    api
      .listHardwareKeys()
      .then((list) => setHasHwUnlock(list.some((k) => k.unlockMasterLock)))
      .catch(() => {});
  }, []);

  const handleHelloUnlock = async () => {
    setError(null);
    setChecking(true);
    try {
      const res = await api.unlockWithBiometric();
      if (res.unlocked) {
        setPassphrase("");
        setFailedCount(0);
        onUnlocked();
      }
    } catch (err) {
      setError(String(err));
    } finally {
      setChecking(false);
    }
  };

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

  const handleRecover = async (e: React.FormEvent) => {
    e.preventDefault();
    setError(null);
    if (newPass !== newPass2) {
      setError("The two new passphrases do not match.");
      return;
    }
    setChecking(true);
    try {
      const entries = recoveryText.split(/\r?\n/).filter((l) => l.trim());
      await api.recoverMasterLock(entries, newPass);
      const res = await api.verifyMasterLock(newPass);
      setRecoveryText("");
      setNewPass("");
      setNewPass2("");
      if (res.unlocked) onUnlocked();
      else setRecoverMode(false);
    } catch (err) {
      setError(String(err));
    } finally {
      setChecking(false);
    }
  };

  const handleRecoveryQr = async (file: File) => {
    setError(null);
    try {
      const decoded = await decodeQrFromImageFile(file);
      setRecoveryText((t) => (t.trim() ? `${t.trim()}\n${decoded}` : decoded));
    } catch (err) {
      setError(String(err));
    }
  };

  if (recoverMode) {
    return (
      <div className="fixed inset-0 z-50 flex items-center justify-center overflow-hidden bg-[#040407]/95 p-4 backdrop-blur-2xl">
        <form
          onSubmit={handleRecover}
          className="relative w-full max-w-[440px] space-y-3.5 rounded-3xl border border-white/10 bg-[#0b0c12]/90 p-7 shadow-[0_24px_80px_rgba(0,0,0,0.85)] backdrop-blur-xl"
        >
          <div className="flex flex-col items-center text-center">
            <div className="flex h-12 w-12 items-center justify-center rounded-2xl border border-cyan-500/30 bg-cyan-500/10 text-cyan-300">
              <LifeBuoy className="h-6 w-6" />
            </div>
            <h2 className="mt-3 text-xl font-bold tracking-tight text-white">Recover Access</h2>
            <p className="mt-1 text-xs leading-relaxed text-zinc-400">
              Enter your recovery key, or at least K of your Shamir shares (one per line), then choose a
              new Master Lock passphrase.
            </p>
          </div>

          <textarea
            value={recoveryText}
            onChange={(e) => setRecoveryText(e.target.value)}
            rows={4}
            autoFocus
            spellCheck={false}
            placeholder={"XXXXX-XXXXX-XXXXX-...\nor one Shamir share per line"}
            className="w-full resize-none rounded-xl border border-white/10 bg-black/60 px-3.5 py-3 font-mono text-xs text-white placeholder:text-zinc-600 focus:border-cyan-400/70 focus:outline-none"
          />
          <label className="inline-flex cursor-pointer items-center gap-2 text-[11px] font-medium text-cyan-300 hover:underline">
            <ImageUp className="h-3.5 w-3.5" /> Scan a QR image of the key or a share
            <input
              type="file"
              accept="image/*"
              className="hidden"
              onChange={(e) => {
                const f = e.target.files?.[0];
                e.target.value = "";
                if (f) void handleRecoveryQr(f);
              }}
            />
          </label>

          <input
            type="password"
            value={newPass}
            onChange={(e) => setNewPass(e.target.value)}
            placeholder="New Master Lock passphrase..."
            className="w-full rounded-xl border border-white/10 bg-black/60 px-3.5 py-3 text-sm text-white placeholder:text-zinc-500 focus:border-cyan-400/70 focus:outline-none"
          />
          <input
            type="password"
            value={newPass2}
            onChange={(e) => setNewPass2(e.target.value)}
            placeholder="Repeat new passphrase..."
            className="w-full rounded-xl border border-white/10 bg-black/60 px-3.5 py-3 text-sm text-white placeholder:text-zinc-500 focus:border-cyan-400/70 focus:outline-none"
          />

          {error && (
            <div className="flex items-start gap-2.5 rounded-xl border border-rose-500/35 bg-rose-500/10 px-3.5 py-2.5 text-xs leading-relaxed text-rose-200">
              <ShieldAlert className="mt-0.5 h-4 w-4 shrink-0 text-rose-400" />
              <span>{error}</span>
            </div>
          )}

          <button
            type="submit"
            disabled={checking || !recoveryText.trim() || !newPass}
            className="inline-flex w-full items-center justify-center gap-2 rounded-xl bg-linear-to-r from-cyan-500 via-sky-500 to-indigo-500 px-4 py-3 text-sm font-semibold text-white transition hover:brightness-110 disabled:cursor-not-allowed disabled:opacity-45"
          >
            <Unlock className="h-4 w-4" />
            {checking ? "Verifying..." : "Reset passphrase & unlock"}
          </button>
          <button
            type="button"
            onClick={() => {
              setRecoverMode(false);
              setError(null);
            }}
            className="w-full text-center text-[11px] font-medium text-zinc-400 hover:text-zinc-200"
          >
            Back to passphrase
          </button>
          <p className="text-center text-[10px] text-zinc-500">
            The recovery key is single-use. Create a new one in Settings afterwards.
          </p>
        </form>
      </div>
    );
  }

  if (destroyed) {
    return (
      <div className="fixed inset-0 z-50 flex items-center justify-center overflow-hidden bg-[#040407]/95 p-4 backdrop-blur-2xl">
        {/* Ambient crimson glow */}
        <div className="pointer-events-none absolute left-1/2 top-1/2 h-96 w-96 -translate-x-1/2 -translate-y-1/2 rounded-full bg-rose-500/12 blur-[120px]" />

        <div className="relative w-full max-w-md overflow-hidden rounded-3xl border border-rose-500/35 bg-[#0b0b11]/90 p-8 text-center shadow-[0_24px_80px_rgba(0,0,0,0.85)] backdrop-blur-xl">
          <div className="pointer-events-none absolute inset-x-0 top-0 h-px bg-linear-to-r from-transparent via-rose-400/60 to-transparent" />

          <div className="mx-auto flex h-14 w-14 items-center justify-center rounded-2xl border border-rose-500/30 bg-rose-500/15 text-rose-400 shadow-[0_0_24px_rgba(244,63,94,0.2)]">
            <Flame className="h-7 w-7" />
          </div>
          <h2 className="mt-5 text-xl font-bold tracking-tight text-rose-200">
            Self-Destroy Triggered
          </h2>
          <p className="mt-2.5 text-xs leading-relaxed text-zinc-400">
            Maximum failed attempts ({maxAttempts}) reached. All PQC private
            keys in the local vault and Master Lock credentials were securely
            shredded (3-pass wipe).
          </p>
          <button
            type="button"
            onClick={onSelfDestroyed}
            className="mt-6 inline-flex w-full items-center justify-center rounded-xl border border-zinc-700/80 bg-zinc-900/90 px-4 py-3 text-sm font-semibold text-zinc-100 transition hover:border-zinc-600 hover:bg-zinc-800"
          >
            Acknowledge &amp; Reset
          </button>
        </div>
      </div>
    );
  }

  const remainingAttempts = Math.max(0, maxAttempts - failedCount);

  return (
    <div className="fixed inset-0 z-50 flex items-center justify-center overflow-hidden bg-[#040407]/95 p-4 backdrop-blur-2xl">
      {/* Subtle ambient background glows */}
      <div className="pointer-events-none absolute -left-24 top-1/4 h-80 w-80 rounded-full bg-cyan-500/10 blur-[120px]" />
      <div className="pointer-events-none absolute -right-24 bottom-1/4 h-80 w-80 rounded-full bg-indigo-500/12 blur-[120px]" />

      <div className="relative w-full max-w-[400px]">
        <form
          onSubmit={handleUnlock}
          className="relative overflow-hidden rounded-3xl border border-white/10 bg-[#0b0c12]/90 p-7 shadow-[0_24px_80px_rgba(0,0,0,0.85)] backdrop-blur-xl"
        >
          {/* Top highlight hairline */}
          <div className="pointer-events-none absolute inset-x-0 top-0 h-px bg-linear-to-r from-transparent via-cyan-400/50 to-transparent" />

          <div className="flex flex-col items-center text-center">
            <div className="relative mb-4 flex items-center justify-center">
              <div className="pointer-events-none absolute h-16 w-28 rounded-full bg-cyan-500/15 blur-xl" />
              <img
                src={yecryptLogo}
                alt="YeCrypt"
                className="relative h-auto w-36 select-none object-contain"
              />
            </div>

            <div className="inline-flex items-center gap-1.5 rounded-full border border-cyan-500/25 bg-cyan-500/10 px-2.5 py-0.5 text-[10px] font-semibold uppercase tracking-wider text-cyan-300">
              <Lock className="h-3 w-3" />
              <span>Session Locked</span>
            </div>

            <h2 className="mt-3 text-xl font-bold tracking-tight text-white">
              Vault Locked
            </h2>
            <p className="mt-1 text-xs leading-relaxed text-zinc-400">
              Enter your Master Lock passphrase to resume your session.
            </p>

            {selfDestroyEnabled && (
              <div className="mt-3.5 inline-flex items-center gap-2 rounded-full border border-rose-500/25 bg-rose-500/10 px-3 py-1 text-[11px] font-medium text-rose-300">
                <Flame className="h-3.5 w-3.5 text-rose-400" />
                <span>
                  Self-Destroy armed: {remainingAttempts} of {maxAttempts}{" "}
                  attempts left
                </span>
              </div>
            )}
          </div>

          <div className="mt-6 space-y-3.5">
            <div className="relative">
              <Lock className="pointer-events-none absolute left-3.5 top-1/2 h-4 w-4 -translate-y-1/2 text-zinc-500" />
              <input
                type={showPass ? "text" : "password"}
                autoFocus
                value={passphrase}
                onChange={(e) => setPassphrase(e.target.value)}
                placeholder="Master Lock passphrase..."
                className="w-full rounded-xl border border-white/10 bg-black/60 py-3 pl-10 pr-10 text-sm text-white placeholder:text-zinc-500 transition focus:border-cyan-400/70 focus:bg-black/80 focus:outline-none focus:ring-2 focus:ring-cyan-500/20"
              />
              <button
                type="button"
                tabIndex={-1}
                onClick={() => setShowPass((v) => !v)}
                aria-label={showPass ? "Hide passphrase" : "Show passphrase"}
                className="absolute right-3 top-1/2 -translate-y-1/2 rounded-md p-1 text-zinc-500 transition hover:text-zinc-300"
              >
                {showPass ? (
                  <EyeOff className="h-4 w-4" />
                ) : (
                  <Eye className="h-4 w-4" />
                )}
              </button>
            </div>

            {error && (
              <div className="flex items-start gap-2.5 rounded-xl border border-rose-500/35 bg-rose-500/10 px-3.5 py-2.5 text-xs leading-relaxed text-rose-200">
                <ShieldAlert className="mt-0.5 h-4 w-4 shrink-0 text-rose-400" />
                <span>{error}</span>
              </div>
            )}

            <button
              type="submit"
              disabled={checking || !passphrase}
              className="inline-flex w-full items-center justify-center gap-2 rounded-xl bg-linear-to-r from-cyan-500 via-sky-500 to-indigo-500 px-4 py-3 text-sm font-semibold text-white shadow-[0_8px_24px_rgba(6,182,212,0.25)] transition hover:brightness-110 disabled:cursor-not-allowed disabled:opacity-45 disabled:shadow-none"
            >
              <Unlock className="h-4 w-4" />
              {checking ? "Verifying..." : "Unlock Vault"}
            </button>

            <button
              type="button"
              onClick={() => {
                setRecoverMode(true);
                setError(null);
              }}
              className="w-full text-center text-[11px] font-medium text-zinc-400 transition hover:text-cyan-300"
            >
              Forgot passphrase? Use recovery key
            </button>

            {hasHello && (
              <>
                <div className="relative flex items-center py-1">
                  <div className="h-px flex-1 bg-white/10" />
                  <span className="px-3 text-[10px] font-medium uppercase tracking-widest text-zinc-500">
                    or
                  </span>
                  <div className="h-px flex-1 bg-white/10" />
                </div>
                <button
                  type="button"
                  disabled={checking}
                  onClick={() => void handleHelloUnlock()}
                  className="inline-flex w-full items-center justify-center gap-2 rounded-xl border border-emerald-400/30 bg-emerald-500/10 px-4 py-2.5 text-xs font-semibold text-emerald-200 transition hover:border-emerald-400/50 hover:bg-emerald-500/20 disabled:opacity-45"
                >
                  <Fingerprint className="h-4 w-4 text-emerald-300" />
                  Unlock with Windows Hello
                </button>
              </>
            )}

            {hasHwUnlock && (
              <>
                <div className="relative flex items-center py-1">
                  <div className="h-px flex-1 bg-white/10" />
                  <span className="px-3 text-[10px] font-medium uppercase tracking-widest text-zinc-500">
                    or
                  </span>
                  <div className="h-px flex-1 bg-white/10" />
                </div>

                <button
                  type="button"
                  disabled={checking}
                  onClick={() => void handleHardwareUnlock()}
                  className="inline-flex w-full items-center justify-center gap-2 rounded-xl border border-indigo-400/30 bg-indigo-500/10 px-4 py-2.5 text-xs font-semibold text-indigo-200 transition hover:border-indigo-400/50 hover:bg-indigo-500/20 disabled:opacity-45"
                >
                  <KeyRound className="h-4 w-4 text-indigo-300" />
                  Tap YubiKey / FIDO2 Hardware Key
                </button>
              </>
            )}
          </div>

          <div className="mt-6 flex items-center justify-center gap-1.5 border-t border-white/5 pt-4 text-[10px] text-zinc-500">
            <ShieldCheck className="h-3.5 w-3.5 text-cyan-500/70" />
            <span>ML-KEM-1024 · XChaCha20-Poly1305 · Argon2id</span>
          </div>
        </form>
      </div>
    </div>
  );
}
