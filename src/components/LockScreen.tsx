import { useEffect, useState } from "react";
import {
  ArrowBigUp,
  Atom,
  Database,
  Gauge,
  Fingerprint,
  Eye,
  EyeOff,
  Flame,
  ImageUp,
  KeyRound,
  LifeBuoy,
  Loader2,
  Lock,
  ShieldAlert,
  Unlock,
} from "lucide-react";
import { listen } from "@tauri-apps/api/event";
import { decodeQrFromImageFile } from "../lib/qrImage";
import { api } from "../lib/tauri";
import { useAutoDismiss } from "../lib/useAutoDismiss";
import { useBrand } from "../lib/brand";
import { PassphraseRuleHint } from "./PassphraseRuleHint";
import { masterPassphraseProblem } from "../lib/passphrasePolicy";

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
  const brand = useBrand();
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
  const [capsOn, setCapsOn] = useState(false);
  const [shakeKey, setShakeKey] = useState(0);
  const [vaultReady, setVaultReady] = useState(true);
  const [vaultFido, setVaultFido] = useState(0);

  useAutoDismiss(error, () => setError(null), 6000);

  useEffect(() => {
    api
      .getLockStatus()
      .then((cfg) => setHasHello(cfg.hasBiometric))
      .catch(() => {});
    api
      .getAtRestStatus()
      .then((st) => {
        setVaultReady(st.ready);
        setVaultFido(st.fidoKeyIds.length);
      })
      .catch(() => {});
    // Not readable while the vault is still encrypted; then the envelope's key list is used.
    api
      .listHardwareKeys()
      .then((list) => setHasHwUnlock(list.some((k) => k.unlockMasterLock)))
      .catch(() => {});
  }, []);

  // The vault key can be wiped from memory while this screen is up (Settings > Encryption at rest).
  useEffect(() => {
    let unlisten: (() => void) | undefined;
    listen("vault-key-wiped", () => {
      api
        .getAtRestStatus()
        .then((st) => {
          setVaultReady(st.ready);
          setVaultFido(st.fidoKeyIds.length);
        })
        .catch(() => {});
    })
      .then((fn) => {
        unlisten = fn;
      })
      .catch(() => {});
    return () => unlisten?.();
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
        if (res.restart) {
          await api.relaunchApp();
          return;
        }
        onUnlocked();
      } else if (res.selfDestroyed) {
        setPassphrase("");
        setDestroyed(true);
      } else {
        setFailedCount(res.failedAttempts);
        setShakeKey((k) => k + 1);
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
      <div className={SHELL}>
        <Backdrop />
        <form
          onSubmit={handleRecover}
          className="relative z-10 w-full max-w-110 space-y-3.5 rounded-3xl border border-white/10 bg-[#0b0c12]/80 p-7 shadow-[0_24px_80px_rgba(0,0,0,0.85)] backdrop-blur-xl"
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
          <PassphraseRuleHint value={newPass} />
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
            disabled={checking || !recoveryText.trim() || masterPassphraseProblem(newPass) !== null}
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
      <div className={SHELL}>
        <Backdrop tone="rose" />

        <div className="relative z-10 w-full max-w-md overflow-hidden rounded-3xl border border-rose-500/35 bg-[#0b0b11]/90 p-8 text-center shadow-[0_24px_80px_rgba(0,0,0,0.85)] backdrop-blur-xl">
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
  // Always offered. While the vault is encrypted at rest and not loaded, only keys that were
  // explicitly allowed to open it (hmac-secret) work.
  const hwBlocked = !vaultReady && vaultFido === 0;
  const hwEnabled = vaultReady ? hasHwUnlock : vaultFido > 0;
  const hasAlt = true;

  return (
    <div className="fixed inset-0 z-50 flex overflow-hidden bg-[#05060a]">
      <style>{LOCK_CSS}</style>

      {/* Brand panel */}
      <aside className="relative hidden w-[46%] max-w-160 flex-col justify-between overflow-hidden border-r border-white/6 bg-[#070910] p-12 lg:flex">
        <div
          className="pointer-events-none absolute inset-0 opacity-60"
          style={{
            backgroundImage:
              "linear-gradient(rgba(34,211,238,0.07) 1px, transparent 1px), linear-gradient(90deg, rgba(34,211,238,0.07) 1px, transparent 1px)",
            backgroundSize: "44px 44px",
            maskImage: "radial-gradient(ellipse 90% 80% at 30% 40%, black, transparent 80%)",
            WebkitMaskImage: "radial-gradient(ellipse 90% 80% at 30% 40%, black, transparent 80%)",
          }}
        />
        <div className="pointer-events-none absolute -left-24 top-1/4 h-105 w-105 rounded-full bg-cyan-500/20 blur-[140px]" />
        <div className="pointer-events-none absolute -bottom-32 right-[-20%] h-95 w-95 rounded-full bg-indigo-500/25 blur-[140px]" />

        <img src={brand.logoSrc} alt="YeCrypt" className="relative h-9 w-auto self-start select-none object-contain" />

        <div className="relative">
          <div className="lock-rise relative mb-8 flex h-28 w-28 items-center justify-center rounded-4xl border border-cyan-400/30 bg-linear-to-br from-cyan-400/15 to-indigo-500/10 shadow-[0_0_80px_rgba(34,211,238,0.25)]">
            <div className="lock-ring absolute -inset-4 rounded-[2.5rem] border border-cyan-400/25" />
            <Lock className="h-12 w-12 text-cyan-200" strokeWidth={1.5} />
          </div>
          <h1 className="lock-rise text-4xl font-semibold leading-[1.1] tracking-tight text-white [animation-delay:80ms]">
            Your vault is
            <br />
            <span className="bg-linear-to-r from-cyan-300 to-indigo-400 bg-clip-text text-transparent">
              sealed.
            </span>
          </h1>
          <p className="lock-rise mt-4 max-w-sm text-sm leading-relaxed text-zinc-400 [animation-delay:140ms]">
            Keys, notes, passwords and 2FA stay encrypted until you prove it is you.
          </p>
          <ul className="lock-rise mt-8 space-y-3 [animation-delay:200ms]">
            {[
              [Atom, "Post-quantum", "ML-KEM-1024 + hybrid signatures"],
              [Database, "Encrypted at rest", "XChaCha20-Poly1305 per file"],
              [Gauge, "Hardened passphrase", "Argon2id, 128 MiB memory-hard"],
            ].map(([Icon, title, sub]) => {
              const I = Icon as typeof Atom;
              return (
                <li key={title as string} className="flex items-center gap-3">
                  <span className="flex h-9 w-9 items-center justify-center rounded-xl border border-white/10 bg-white/4 text-cyan-300">
                    <I className="h-4 w-4" />
                  </span>
                  <span>
                    <span className="block text-[13px] font-medium text-zinc-100">{title as string}</span>
                    <span className="block text-[11px] text-zinc-500">{sub as string}</span>
                  </span>
                </li>
              );
            })}
          </ul>
        </div>

        <p className="relative text-[11px] text-zinc-600">Local-first · nothing leaves this device unless you sync it.</p>
      </aside>

      {/* Form panel */}
      <main className="relative flex flex-1 items-center justify-center p-6">
        <div className="pointer-events-none absolute left-1/2 top-1/3 h-80 w-80 -translate-x-1/2 rounded-full bg-cyan-500/6 blur-[120px] lg:hidden" />
        <div className="relative w-full max-w-95">
          <img src={brand.logoSrc} alt="YeCrypt" className="mb-8 h-8 w-auto select-none object-contain lg:hidden" />

          <p className="lock-rise text-[11px] font-semibold uppercase tracking-[0.2em] text-cyan-400/80">
            Session locked
          </p>
          <h2 className="lock-rise mt-2 text-3xl font-semibold tracking-tight text-white [animation-delay:60ms]">
            Welcome back
          </h2>
          <p className="lock-rise mt-2 text-sm text-zinc-400 [animation-delay:100ms]">
            Enter your Master Lock passphrase to open the vault.
          </p>

          <form onSubmit={handleUnlock} className="lock-rise mt-8 space-y-3 [animation-delay:140ms]">
            <label className="block text-xs font-medium text-zinc-400">Passphrase</label>
            <div key={shakeKey} className={shakeKey > 0 ? "lock-shake" : ""}>
              <div className="relative">
                <input
                  type={showPass ? "text" : "password"}
                  autoFocus
                  value={passphrase}
                  onChange={(e) => setPassphrase(e.target.value)}
                  onKeyUp={(e) => setCapsOn(e.getModifierState("CapsLock"))}
                  onKeyDown={(e) => setCapsOn(e.getModifierState("CapsLock"))}
                  autoComplete="current-password"
                  placeholder="Enter your passphrase"
                  className="w-full rounded-xl border border-white/12 bg-white/4 py-3.5 pl-4 pr-12 text-[15px] text-white placeholder:text-zinc-500 transition focus:border-cyan-400/70 focus:bg-white/6 focus:outline-none focus:ring-4 focus:ring-cyan-500/10"
                />
                <button
                  type="button"
                  tabIndex={-1}
                  onClick={() => setShowPass((v) => !v)}
                  aria-label={showPass ? "Hide passphrase" : "Show passphrase"}
                  className="absolute right-2.5 top-1/2 -translate-y-1/2 rounded-lg p-2 text-zinc-500 transition hover:bg-white/5 hover:text-zinc-200"
                >
                  {showPass ? <EyeOff className="h-4 w-4" /> : <Eye className="h-4 w-4" />}
                </button>
              </div>
            </div>

            {capsOn && (
              <p className="flex items-center gap-1.5 text-[11px] font-medium text-amber-300">
                <ArrowBigUp className="h-3.5 w-3.5" /> Caps Lock is on
              </p>
            )}

            {error && (
              <div className="flex items-start gap-2.5 rounded-xl border border-rose-500/30 bg-rose-500/8 px-3.5 py-3 text-xs leading-relaxed text-rose-200">
                <ShieldAlert className="mt-0.5 h-4 w-4 shrink-0 text-rose-400" />
                <span>{error}</span>
              </div>
            )}

            <button
              type="submit"
              disabled={checking || !passphrase}
              className="inline-flex w-full items-center justify-center gap-2 rounded-xl bg-linear-to-r from-cyan-400 to-indigo-500 px-4 py-3.5 text-sm font-semibold text-[#04060b] shadow-[0_10px_30px_rgba(34,211,238,0.22)] transition hover:brightness-110 disabled:cursor-not-allowed disabled:opacity-40 disabled:shadow-none"
            >
              {checking ? <Loader2 className="h-4 w-4 animate-spin" /> : <Unlock className="h-4 w-4" />}
              {checking ? "Unlocking…" : "Unlock vault"}
            </button>
          </form>

          {hasAlt && (
            <div className="lock-rise mt-6 [animation-delay:180ms]">
              <div className="mb-3 flex items-center gap-3 text-[10px] font-medium uppercase tracking-widest text-zinc-600">
                <span className="h-px flex-1 bg-white/8" /> or continue with <span className="h-px flex-1 bg-white/8" />
              </div>
              <div className="grid gap-2.5 grid-cols-[repeat(auto-fit,minmax(0,1fr))]">
                {hasHello && (
                  <button
                    type="button"
                    disabled={checking}
                    onClick={() => void handleHelloUnlock()}
                    className="flex items-center justify-center gap-2 rounded-xl border border-white/10 bg-white/3 px-3 py-3 text-xs font-medium text-zinc-200 transition hover:border-emerald-400/40 hover:bg-emerald-500/8 disabled:opacity-40"
                  >
                    <Fingerprint className="h-4 w-4 text-emerald-300" />
                    Windows Hello
                  </button>
                )}
                <button
                  type="button"
                  disabled={checking || hwBlocked}
                  onClick={() => void handleHardwareUnlock()}
                  title={
                    hwBlocked
                      ? "No security key is allowed to open the encrypted vault. Use the passphrase once, then add one in Settings."
                      : hwEnabled
                        ? "Tap your FIDO2 security key"
                        : "No security key is enabled for unlock yet (Settings → Hardware Keys)"
                  }
                  className="flex items-center justify-center gap-2 rounded-xl border border-white/10 bg-white/3 px-3 py-3 text-xs font-medium text-zinc-200 transition hover:border-indigo-400/40 hover:bg-indigo-500/8 disabled:cursor-not-allowed disabled:opacity-40"
                >
                  <KeyRound className="h-4 w-4 text-indigo-300" />
                  Security key (FIDO2)
                </button>
              </div>
              {hwBlocked && (
                <p className="mt-2 text-[11px] leading-relaxed text-zinc-500">
                  No security key is set up for the encrypted vault yet. Use the passphrase
                  {hasHello ? " or Windows Hello" : ""}, then allow a key in Settings.
                </p>
              )}
              {!hwBlocked && !hwEnabled && (
                <p className="mt-2 text-[11px] leading-relaxed text-zinc-500">
                  No key is enabled for unlock yet. Register one in Settings first.
                </p>
              )}
            </div>
          )}

          {selfDestroyEnabled && (
            <div className="lock-rise mt-7 rounded-xl border border-white/8 bg-white/2 p-3.5 [animation-delay:220ms]">
              <div className="flex items-center justify-between text-[11px]">
                <span className="flex items-center gap-1.5 text-zinc-400">
                  <Flame className="h-3.5 w-3.5 text-rose-400" /> Self-destroy armed
                </span>
                <span className={remainingAttempts <= 2 ? "font-semibold text-rose-300" : "text-zinc-500"}>
                  {remainingAttempts} of {maxAttempts} left
                </span>
              </div>
              <div className="mt-2.5 flex gap-1" aria-hidden>
                {Array.from({ length: Math.min(maxAttempts, 12) }).map((_, i) => (
                  <span
                    key={i}
                    className={`h-1 flex-1 rounded-full transition-colors ${i < failedCount ? "bg-rose-500" : "bg-white/12"}`}
                  />
                ))}
              </div>
            </div>
          )}

          <button
            type="button"
            onClick={() => {
              setRecoverMode(true);
              setError(null);
            }}
            className="lock-rise mt-6 text-xs font-medium text-zinc-500 transition hover:text-cyan-300 [animation-delay:260ms]"
          >
            Forgot passphrase? Use recovery key
          </button>
        </div>
      </main>
    </div>
  );
}

const SHELL =
  "fixed inset-0 z-50 flex items-center justify-center overflow-hidden bg-[#05060a] p-4";

function Backdrop({ tone = "cyan" }: { tone?: "cyan" | "rose" }) {
  const glow = tone === "rose" ? "bg-rose-500/12" : "bg-cyan-500/10";
  return (
    <>
      <div
        className="pointer-events-none absolute inset-0 opacity-[0.35]"
        style={{
          backgroundImage:
            "linear-gradient(rgba(255,255,255,0.04) 1px, transparent 1px), linear-gradient(90deg, rgba(255,255,255,0.04) 1px, transparent 1px)",
          backgroundSize: "56px 56px",
          maskImage: "radial-gradient(ellipse 60% 55% at 50% 45%, black, transparent 75%)",
          WebkitMaskImage: "radial-gradient(ellipse 60% 55% at 50% 45%, black, transparent 75%)",
        }}
      />
      <div className={`pointer-events-none absolute left-1/2 top-[38%] h-105 w-105 -translate-x-1/2 -translate-y-1/2 rounded-full ${glow} blur-[130px]`} />
      <div className="pointer-events-none absolute -bottom-40 right-[-10%] h-90 w-90 rounded-full bg-indigo-500/10 blur-[130px]" />
    </>
  );
}

const LOCK_CSS = `
@keyframes lock-rise { from { opacity: 0; transform: translateY(10px); } to { opacity: 1; transform: none; } }
@keyframes lock-ring { 0% { opacity: .55; transform: scale(.94); } 70%,100% { opacity: 0; transform: scale(1.12); } }
@keyframes lock-shake { 0%,100% { transform: translateX(0); } 20% { transform: translateX(-8px); } 40% { transform: translateX(7px); } 60% { transform: translateX(-5px); } 80% { transform: translateX(3px); } }
.lock-rise { opacity: 0; animation: lock-rise .5s cubic-bezier(.2,.7,.2,1) forwards; }
.lock-ring { animation: lock-ring 3.2s ease-out infinite; }
.lock-shake { animation: lock-shake .38s ease-in-out; }
@media (prefers-reduced-motion: reduce) { .lock-rise,.lock-ring,.lock-shake { animation: none; opacity: 1; } .lock-ring { opacity: .3; } }
`;
