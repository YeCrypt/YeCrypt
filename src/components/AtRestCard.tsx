import { useEffect, useState } from "react";
import { HardDriveDownload, Loader2, LockKeyhole, ShieldAlert } from "lucide-react";
import { api } from "../lib/tauri";
import Select from "./Select";
import type { AtRestStatus, LockConfigPublic } from "../types/crypto";
import { MASTER_RULE_TEXT, MIN_MASTER_LEN } from "../lib/passphrasePolicy";

interface Props {
  lockCfg: LockConfigPublic;
  onChange: (cfg: LockConfigPublic) => void;
}

/** Settings card: encrypt the vault files on disk with a key protected by the Master Lock. */
export function AtRestCard({ lockCfg, onChange }: Props) {
  const [status, setStatus] = useState<AtRestStatus | null>(null);
  const [pass, setPass] = useState("");
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [notice, setNotice] = useState<string | null>(null);

  useEffect(() => {
    api.getAtRestStatus().then(setStatus).catch(() => setStatus(null));
  }, []);

  if (!lockCfg.enabled && !status?.enabled) return null;

  const refreshLock = async () => onChange(await api.getLockStatus());

  const enable = async () => {
    setError(null);
    setNotice(null);
    setBusy(true);
    try {
      const res = await api.enableAtRest(pass);
      setStatus(res.status);
      setPass("");
      await refreshLock();
      setNotice(
        res.recoveryReset
          ? "Vault files are now encrypted. Your old recovery key could not open the new vault key, so it was turned off: generate a new one below."
          : "Vault files are now encrypted."
      );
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
      setStatus(await api.disableAtRest(pass));
      setPass("");
      setNotice("Encryption at rest is off; the vault files were decrypted.");
    } catch (err) {
      setError(String(err));
    } finally {
      setBusy(false);
    }
  };

  const on = status?.enabled ?? false;

  return (
    <section className="space-y-4 rounded-2xl border border-zinc-800/80 bg-[#09090d] p-5 shadow-xl">
      <div className="flex flex-wrap items-center justify-between gap-3">
        <div className="flex items-center gap-2.5">
          <HardDriveDownload className="h-5 w-5 shrink-0 text-indigo-400" />
          <div>
            <h3 className="text-sm font-semibold text-white">Encrypt vault files on disk</h3>
            <p className="text-xs text-zinc-400">
              Keys, notes, passwords, .env entries, 2FA secrets, cloud tokens and history are stored
              encrypted (XChaCha20-Poly1305) with a vault key that only your Master Lock passphrase,
              recovery key or Windows Hello can open. Without it the files are unreadable, even if
              someone copies the folder or the drive.
            </p>
          </div>
        </div>
        <span
          className={`rounded-full px-2.5 py-0.5 text-[10px] font-semibold uppercase ${
            on
              ? "border border-emerald-500/40 bg-emerald-500/15 text-emerald-300"
              : "border border-zinc-700 bg-zinc-900 text-zinc-400"
          }`}
        >
          {on ? "On" : "Off"}
        </span>
      </div>

      {!on && (
        <ul className="list-disc space-y-1 pl-5 text-[11px] leading-relaxed text-zinc-400">
          <li>The vault is then opened with your passphrase at every start (about a second).</li>
          <li>
            A forgotten passphrase can only be recovered with a recovery key made <em>after</em> this
            is on. {lockCfg.hasRecovery && "Your current recovery key will be turned off."}
          </li>
          <li>Needs a Master Lock passphrase that meets the master passphrase rule ({MASTER_RULE_TEXT.charAt(0).toLowerCase() + MASTER_RULE_TEXT.slice(1, -1)}); not available with a decoy passphrase.</li>
          <li>Hardware keys (FIDO2) can no longer open the app by themselves; Windows Hello still can.</li>
          <li>
            <code className="text-cyan-400">yec</code> reads the passphrase from{" "}
            <code className="text-cyan-400">YEC_VAULT_PASSPHRASE</code>.
          </li>
        </ul>
      )}

      {on && (
        <p className="text-[11px] text-zinc-400">
          {status?.fileCount} file{status?.fileCount === 1 ? "" : "s"} protected · Windows Hello{" "}
          {status?.hasHello ? "can" : "cannot"} open it · recovery key{" "}
          {status?.hasRecovery ? "covers it" : "not set up (generate one below)"}.
        </p>
      )}

      {on && (
        <div className="rounded-xl border border-zinc-800/80 bg-black/40 p-3.5">
          <label className="block text-xs font-medium text-zinc-300">
            Forget the vault key when the screen stays locked
          </label>
          <p className="mt-0.5 text-[11px] leading-relaxed text-zinc-500">
            While locked, the key normally stays in memory so auto-sync can keep working. With a
            time set, it is erased after that long locked and the vault files become unreadable
            until the next unlock. Auto-sync and scheduled backups pause meanwhile.
          </p>
          <div className="mt-2 max-w-xs">
          <Select
            value={status?.memoryLockMinutes ?? 0}
            onChange={async (e) => {
              setError(null);
              try {
                setStatus(await api.setMemoryLockMinutes(Number(e.target.value)));
              } catch (err) {
                setError(String(err));
              }
            }}
          >
            <option value={0}>Never (keep in memory)</option>
            <option value={1}>After 1 minute</option>
            <option value={5}>After 5 minutes</option>
            <option value={15}>After 15 minutes</option>
            <option value={30}>After 30 minutes</option>
            <option value={60}>After 1 hour</option>
          </Select>
          </div>
        </div>
      )}

      {lockCfg.hasDecoy && !on && (
        <p className="flex items-start gap-2 rounded-xl border border-indigo-500/30 bg-indigo-500/10 p-3 text-xs text-indigo-200">
          <ShieldAlert className="mt-0.5 h-4 w-4 shrink-0" />
          A decoy passphrase is set. After turning this on, save the decoy passphrase again in the
          Master Lock settings so the decoy vault is encrypted too.
        </p>
      )}

      <div className="grid gap-3 md:grid-cols-[1fr_auto] md:items-end">
        <div>
          <label className="mb-1 block text-xs font-medium text-zinc-400">
            Master Lock passphrase (to confirm)
          </label>
          <input
            type="password"
            value={pass}
            onChange={(e) => setPass(e.target.value)}
            className="w-full rounded-xl border border-zinc-800/80 bg-black px-3.5 py-2.5 text-sm text-white focus:border-indigo-500 focus:outline-none"
          />
        </div>
        {on ? (
          <button
            type="button"
            disabled={busy || pass.length < 4}
            onClick={() => void disable()}
            className="inline-flex items-center justify-center gap-2 rounded-xl border border-rose-500/35 bg-rose-500/10 px-4 py-2.5 text-xs font-semibold text-rose-300 hover:bg-rose-500/20 disabled:opacity-40"
          >
            {busy && <Loader2 className="h-3.5 w-3.5 animate-spin" />}
            Turn off
          </button>
        ) : (
          <button
            type="button"
            disabled={busy || pass.length < MIN_MASTER_LEN}
            onClick={() => void enable()}
            className="inline-flex items-center justify-center gap-2 rounded-xl border border-indigo-500/40 bg-indigo-500/15 px-4 py-2.5 text-xs font-semibold text-indigo-200 hover:bg-indigo-500/25 disabled:opacity-40"
          >
            {busy ? <Loader2 className="h-3.5 w-3.5 animate-spin" /> : <LockKeyhole className="h-3.5 w-3.5" />}
            Encrypt vault files
          </button>
        )}
      </div>

      <p className="text-[11px] leading-relaxed text-zinc-500">
        This protects the files on disk (a stolen laptop, a copied folder, a synced app-data
        directory). While the app is running the vault key stays in memory, because background
        features such as auto-sync need it, so the lock screen is still what guards an open session.
        Old plaintext may linger in free disk space on SSDs.
      </p>

      {error && <p className="text-xs text-rose-300">{error}</p>}
      {notice && <p className="text-xs text-emerald-300">{notice}</p>}
    </section>
  );
}
