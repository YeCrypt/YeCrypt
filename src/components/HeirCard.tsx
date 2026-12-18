import { useCallback, useEffect, useState } from "react";
import { open, save } from "@tauri-apps/plugin-dialog";
import { Copy, HeartPulse, Hourglass, Loader2, ShieldAlert, Trash2, Unlock } from "lucide-react";
import Select from "./Select";
import { useMasterConfirm, useMasterConfirmPassphrase } from "./MasterConfirm";
import { api } from "../lib/tauri";
import { useAutoDismiss } from "../lib/useAutoDismiss";
import { SignatureBadge } from "./SignatureBadge";
import type { Contact, HeirPlan, HeirStatus, KeyPairSummary, SigningKeySummary } from "../types/crypto";

const inputCls =
  "w-full rounded-xl border border-zinc-800/80 bg-black px-3.5 py-2.5 text-sm text-white focus:border-indigo-500 focus:outline-none";
const cardCls = "space-y-4 rounded-2xl border border-zinc-800/80 bg-zinc-950/60 p-5";
const DAY_CHOICES = [30, 60, 90, 180, 365];

/** Emergency access: a recovery key sealed to a contact, released after N days without the owner. */
export function HeirCard({
  contacts,
  signers,
  onAttach,
  onError,
}: {
  contacts: Contact[];
  signers: SigningKeySummary[];
  onAttach: (contactId: string, signingPublicKeyB64: string) => Promise<void>;
  onError: (m: string) => void;
}) {
  const askPass = useMasterConfirmPassphrase();
  const confirm = useMasterConfirm();
  const [plan, setPlan] = useState<HeirPlan | null>(null);
  const [contactId, setContactId] = useState("");
  const [days, setDays] = useState(90);
  const [busy, setBusy] = useState(false);
  const [issued, setIssued] = useState<string | null>(null);
  const [signerId, setSignerId] = useState("");
  const [signerPass, setSignerPass] = useState("");
  const [notice, setNotice] = useState<string | null>(null);
  useAutoDismiss(notice, () => setNotice(null), 6000);

  const reload = useCallback(async () => {
    try {
      const p = await api.getHeirPlan();
      setPlan(p);
      if (p) setDays(p.days);
    } catch (e) {
      onError(String(e));
    }
  }, [onError]);

  useEffect(() => {
    void reload();
  }, [reload]);

  useEffect(() => {
    setContactId((cur) => (contacts.some((c) => c.id === cur) ? cur : (contacts[0]?.id ?? "")));
  }, [contacts]);

  const create = async () => {
    const contact = contacts.find((c) => c.id === contactId);
    if (!contact) return;
    const pass = await askPass({
      title: "Create the emergency package?",
      description: `A new recovery key is made for the Master Lock and sealed for ${contact.name}. The previous recovery key stops working, so print or store the new one.`,
      confirmLabel: "Create",
    });
    if (pass === null) return;
    const packagePath = await save({
      title: "Save the emergency package (give this file to your heir)",
      defaultPath: "yecrypt-emergency.yec-share",
      filters: [{ name: "YeCrypt Share", extensions: ["yec-share"] }],
    });
    if (!packagePath) return;
    const heartbeatPath = await save({
      title: "Save the heartbeat file (keep it where your heir can read it, e.g. a synced folder)",
      defaultPath: "yecrypt-heartbeat.json",
      filters: [{ name: "Heartbeat", extensions: ["json"] }],
    });
    if (!heartbeatPath) return;
    setBusy(true);
    try {
      const signer = signers.find((k) => k.id === signerId);
      const out = await api.createHeirPlan({
        contactId,
        passphrase: pass,
        days,
        packagePath,
        heartbeatPath,
        signingKeyId: signer ? signer.id : null,
        signingPassphrase: signer?.hasPassphrase ? signerPass : null,
      });
      setSignerPass("");
      setPlan(out.plan);
      setIssued(out.key);
    } catch (e) {
      onError(String(e));
    } finally {
      setBusy(false);
    }
  };

  const changeDays = async (n: number) => {
    setDays(n);
    if (!plan) return;
    try {
      setPlan(await api.updateHeirDays(n));
    } catch (e) {
      onError(String(e));
    }
  };

  const remove = async () => {
    if (!(await confirm({
      title: "End emergency access?",
      description: "The heartbeat file is deleted. The recovery key you already handed over still works until you make a new one in Settings.",
      confirmLabel: "End",
      danger: true,
    }))) return;
    try {
      await api.deleteHeirPlan();
      setPlan(null);
    } catch (e) {
      onError(String(e));
    }
  };

  // ───── heir side ─────
  const [pkg, setPkg] = useState<string | null>(null);
  const [beat, setBeat] = useState<string | null>(null);
  const [pkgKey, setPkgKey] = useState<KeyPairSummary | null>(null);
  const [keyPass, setKeyPass] = useState("");
  const [status, setStatus] = useState<HeirStatus | null>(null);

  const pickPackage = async () => {
    const chosen = await open({ multiple: false, title: "Emergency package", filters: [{ name: "YeCrypt Share", extensions: ["yec-share"] }] });
    if (!chosen || Array.isArray(chosen)) return;
    try {
      const k = await api.inspectHeirPackage(chosen);
      if (!k) throw new Error("None of your keys can open this package.");
      setPkg(chosen);
      setPkgKey(k);
      setStatus(null);
    } catch (e) {
      setPkg(null);
      onError(String(e instanceof Error ? e.message : e));
    }
  };

  const pickBeat = async () => {
    const chosen = await open({ multiple: false, title: "Heartbeat file", filters: [{ name: "Heartbeat", extensions: ["json"] }] });
    if (chosen && !Array.isArray(chosen)) {
      setBeat(chosen);
      setStatus(null);
    }
  };

  const check = async () => {
    if (!pkg || !beat) return;
    setBusy(true);
    try {
      setStatus(await api.decryptHeirPackage(pkg, beat, pkgKey?.hasPassphrase ? keyPass : null));
      setKeyPass("");
    } catch (e) {
      onError(String(e));
    } finally {
      setBusy(false);
    }
  };

  const lastSeen = plan ? new Date(plan.lastCheckin).toLocaleDateString() : "";

  return (
    <section className={cardCls}>
      <div className="flex items-center gap-2 text-sm font-semibold text-white">
        <HeartPulse className="h-4 w-4 text-rose-300" /> Emergency access
      </div>
      <p className="text-xs text-zinc-500">
        If you stay away for a number of days, a trusted contact can read your Master Lock recovery key. The key is
        sealed to their public key now; their YeCrypt only reveals it once your last unlock is old enough. This is a
        courtesy lock, not cryptography: they already hold the sealed file, so choose someone you trust with it.
      </p>
      {notice && <p className="text-xs text-emerald-300">{notice}</p>}

      {plan ? (
        <div className="space-y-3 rounded-xl border border-zinc-800 bg-black/40 p-3.5">
          <p className="text-sm text-white">
            Heir: <span className="font-semibold">{plan.contactName}</span>
          </p>
          <p className="text-xs text-zinc-400">
            Last unlock {lastSeen}. Released after {plan.days} days without one. Each unlock updates the heartbeat
            file{plan.heartbeatPath ? <> at <span className="break-all text-zinc-300">{plan.heartbeatPath}</span></> : ""}.
          </p>
          <div className="flex flex-wrap items-center gap-2">
            <Select
              value={days}
              onChange={(e) => void changeDays(Number(e.target.value))}
              className="rounded-xl border border-zinc-800/80 bg-black px-3 py-2 text-xs text-white"
            >
              {(DAY_CHOICES.includes(plan.days) ? DAY_CHOICES : [...DAY_CHOICES, plan.days].sort((a, b) => a - b)).map((d) => (
                <option key={d} value={d}>
                  After {d} days
                </option>
              ))}
            </Select>
            <button
              type="button"
              onClick={() => void api.syncHeirHeartbeat().then((p) => { setPlan(p); setNotice("Heartbeat file updated."); }).catch((e) => onError(String(e)))}
              className="rounded-lg border border-zinc-800 bg-zinc-900 px-3 py-2 text-xs text-zinc-300 hover:border-indigo-500/40"
            >
              Update heartbeat now
            </button>
            <button
              type="button"
              onClick={() => void remove()}
              className="inline-flex items-center gap-1.5 rounded-lg border border-zinc-800 bg-zinc-900 px-3 py-2 text-xs text-zinc-400 hover:border-rose-500/40 hover:text-rose-300"
            >
              <Trash2 className="h-3.5 w-3.5" /> End
            </button>
          </div>
        </div>
      ) : contacts.length === 0 ? (
        <p className="text-xs text-zinc-500">Add the heir as a contact first.</p>
      ) : (
        <div className="grid gap-3 sm:grid-cols-[1fr_auto_auto] sm:items-end">
          <div>
            <label className="mb-1 block text-xs font-medium text-zinc-400">Heir</label>
            <Select value={contactId} onChange={(e) => setContactId(e.target.value)} className={inputCls}>
              {contacts.map((c) => (
                <option key={c.id} value={c.id}>
                  {c.name}
                  {c.verified ? " (verified)" : " (not verified)"}
                </option>
              ))}
            </Select>
          </div>
          <div>
            <label className="mb-1 block text-xs font-medium text-zinc-400">Release after</label>
            <Select value={days} onChange={(e) => setDays(Number(e.target.value))} className={inputCls}>
              {DAY_CHOICES.map((d) => (
                <option key={d} value={d}>
                  {d} days
                </option>
              ))}
            </Select>
          </div>
          <button
            type="button"
            disabled={busy || !contactId || (!!signers.find((k) => k.id === signerId)?.hasPassphrase && !signerPass)}
            onClick={() => void create()}
            className="inline-flex items-center justify-center gap-2 rounded-xl border border-rose-500/40 bg-rose-500/10 px-4 py-2.5 text-xs font-semibold text-rose-200 hover:bg-rose-500/20 disabled:opacity-40"
          >
            {busy ? <Loader2 className="h-3.5 w-3.5 animate-spin" /> : <HeartPulse className="h-3.5 w-3.5" />}
            Set up
          </button>
        </div>
      )}

      {!plan && contacts.length > 0 && signers.length > 0 && (
        <div className="grid gap-3 sm:grid-cols-2">
          <div>
            <label className="mb-1 block text-xs font-medium text-zinc-400">Sign the package with</label>
            <Select value={signerId} onChange={(e) => setSignerId(e.target.value)} className={inputCls}>
              <option value="">Don't sign</option>
              {signers.map((k) => (
                <option key={k.id} value={k.id}>
                  {k.label}
                </option>
              ))}
            </Select>
          </div>
          {signers.find((k) => k.id === signerId)?.hasPassphrase && (
            <div>
              <label className="mb-1 block text-xs font-medium text-zinc-400">Signing key passphrase</label>
              <input type="password" value={signerPass} onChange={(e) => setSignerPass(e.target.value)} className={inputCls} />
            </div>
          )}
        </div>
      )}

      {issued && (
        <div className="space-y-2 rounded-xl border border-amber-500/30 bg-amber-500/10 p-3.5">
          <p className="flex items-start gap-2 text-xs text-amber-200">
            <ShieldAlert className="mt-0.5 h-4 w-4 shrink-0" />
            This is your new recovery key. It is shown once; the sealed copy for your heir is already saved. Store this
            one safely too.
          </p>
          <p className="break-words rounded-lg bg-black p-2.5 font-mono text-xs text-white">{issued}</p>
          <div className="flex gap-2">
            <button
              type="button"
              onClick={() => void navigator.clipboard.writeText(issued)}
              className="inline-flex items-center gap-1.5 rounded-lg border border-zinc-800 bg-zinc-900 px-3 py-1.5 text-xs text-zinc-300"
            >
              <Copy className="h-3.5 w-3.5" /> Copy
            </button>
            <button type="button" onClick={() => setIssued(null)} className="rounded-lg border border-zinc-800 px-3 py-1.5 text-xs text-zinc-400">
              I stored it
            </button>
          </div>
        </div>
      )}

      <div className="space-y-3 border-t border-zinc-800/60 pt-4">
        <p className="text-xs font-medium text-zinc-300">Were you named as someone's heir?</p>
        <div className="flex flex-wrap gap-2">
          <button type="button" onClick={() => void pickPackage()} className="rounded-lg border border-zinc-800 bg-zinc-900 px-3 py-1.5 text-xs text-zinc-300 hover:border-indigo-500/40">
            {pkg ? "Package chosen" : "Choose the package"}
          </button>
          <button type="button" onClick={() => void pickBeat()} className="rounded-lg border border-zinc-800 bg-zinc-900 px-3 py-1.5 text-xs text-zinc-300 hover:border-indigo-500/40">
            {beat ? "Heartbeat chosen" : "Choose the heartbeat"}
          </button>
        </div>
        {pkg && beat && (
          <div className="space-y-3">
            {pkgKey?.hasPassphrase && (
              <input type="password" value={keyPass} onChange={(e) => setKeyPass(e.target.value)} placeholder={`Passphrase of “${pkgKey.label}”`} className={inputCls} />
            )}
            <button
              type="button"
              disabled={busy || (!!pkgKey?.hasPassphrase && !keyPass)}
              onClick={() => void check()}
              className="inline-flex items-center gap-2 rounded-xl border border-indigo-500/40 bg-indigo-500/15 px-4 py-2 text-xs font-semibold text-indigo-200 hover:bg-indigo-500/25 disabled:opacity-40"
            >
              {busy ? <Loader2 className="h-3.5 w-3.5 animate-spin" /> : <Unlock className="h-3.5 w-3.5" />}
              Check
            </button>
          </div>
        )}
        {status && <SignatureBadge signature={status.signature} contacts={contacts} onAttach={onAttach} />}
        {status?.state === "waiting" && (
          <p className="flex items-start gap-2 rounded-xl border border-zinc-800 bg-black/40 p-3 text-xs text-zinc-300">
            <Hourglass className="mt-0.5 h-4 w-4 shrink-0 text-amber-300" />
            Not yet. The owner last unlocked on {new Date(status.lastCheckin).toLocaleDateString()}. The key can be read
            from {new Date(status.opensAt).toLocaleDateString()}, in about {status.daysLeft} day{status.daysLeft === 1 ? "" : "s"}.
          </p>
        )}
        {status?.state === "released" && status.key && (
          <div className="space-y-2 rounded-xl border border-emerald-500/30 bg-emerald-500/10 p-3.5">
            <p className="text-xs text-emerald-200">
              The owner has not unlocked since {new Date(status.lastCheckin).toLocaleDateString()}. Recovery key:
            </p>
            <p className="break-words rounded-lg bg-black p-2.5 font-mono text-xs text-white">{status.key}</p>
            <button
              type="button"
              onClick={() => void navigator.clipboard.writeText(status.key ?? "")}
              className="inline-flex items-center gap-1.5 rounded-lg border border-zinc-800 bg-zinc-900 px-3 py-1.5 text-xs text-zinc-300"
            >
              <Copy className="h-3.5 w-3.5" /> Copy
            </button>
          </div>
        )}
      </div>
    </section>
  );
}
