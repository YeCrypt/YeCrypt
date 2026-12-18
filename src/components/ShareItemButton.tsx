import { useEffect, useMemo, useState } from "react";
import { save } from "@tauri-apps/plugin-dialog";
import { Link } from "react-router";
import { Loader2, Share2, ShieldAlert, Users, X } from "lucide-react";
import { api } from "../lib/tauri";
import { useMasterConfirm } from "./MasterConfirm";
import Select from "./Select";
import type { Contact, ContactGroup, ShareKind, SigningKeySummary } from "../types/crypto";

const NAME_KEY = "yecrypt.share.fromName";

interface Props {
  kind: ShareKind;
  label: string;
  /** Id of the item in the vault, so the ledger can tell you later what needs changing. */
  itemId?: string;
  /** The item as it is open on screen: only what the recipient needs. */
  data: Record<string, string>;
}

/** Encrypts the open item to one or more contacts and writes a `.yec-share` file. */
export function ShareItemButton({ kind, label, itemId, data }: Props) {
  const confirmMaster = useMasterConfirm();
  const [open, setOpen] = useState(false);
  const [contacts, setContacts] = useState<Contact[]>([]);
  const [groups, setGroups] = useState<ContactGroup[]>([]);
  const [signers, setSigners] = useState<SigningKeySummary[]>([]);
  const [picked, setPicked] = useState<string[]>([]);
  const [signerId, setSignerId] = useState("");
  const [signerPass, setSignerPass] = useState("");
  const [fromName, setFromName] = useState(() => localStorage.getItem(NAME_KEY) ?? "");
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [done, setDone] = useState<string | null>(null);

  useEffect(() => {
    if (!open) return;
    setError(null);
    setDone(null);
    setPicked([]);
    Promise.all([api.listContacts(), api.listContactGroups(), api.listSigningKeys()])
      .then(([c, g, s]) => {
        setContacts(c);
        setGroups(g);
        setSigners(s);
        setSignerId((cur) => (s.some((k) => k.id === cur) ? cur : (s[0]?.id ?? "")));
      })
      .catch((e) => setError(String(e)));
  }, [open]);

  const chosen = useMemo(() => contacts.filter((c) => picked.includes(c.id)), [contacts, picked]);
  const signer = signers.find((k) => k.id === signerId);
  const unverified = chosen.filter((c) => !c.verified);

  const toggle = (id: string) => setPicked((p) => (p.includes(id) ? p.filter((x) => x !== id) : [...p, id]));
  const addGroup = (g: ContactGroup) =>
    setPicked((p) => [...new Set([...p, ...g.memberIds.filter((m) => contacts.some((c) => c.id === m))])]);

  const send = async () => {
    if (chosen.length === 0) return;
    setError(null);
    const ok = await confirmMaster({
      title: "Share this item?",
      description: `The ${kind} will be encrypted for ${chosen.map((c) => c.name).join(", ")}. Anyone holding the file and one of their private keys can read it.`,
      confirmLabel: "Share",
    });
    if (!ok) return;
    const dest = await save({
      title: "Save shared item",
      defaultPath: `${label.replace(/[^\w.-]+/g, "_") || "item"}.yec-share`,
      filters: [{ name: "YeCrypt Share", extensions: ["yec-share"] }],
    });
    if (!dest) return;
    setBusy(true);
    try {
      localStorage.setItem(NAME_KEY, fromName.trim());
      await api.exportSharedItem({
        contactIds: chosen.map((c) => c.id),
        fromName: fromName.trim(),
        kind,
        label,
        itemId: itemId ?? null,
        data,
        destPath: dest,
        signingKeyId: signer ? signer.id : null,
        signingPassphrase: signer?.hasPassphrase ? signerPass : null,
      });
      setSignerPass("");
      setDone(dest);
    } catch (e) {
      setError(String(e));
    } finally {
      setBusy(false);
    }
  };

  return (
    <>
      <button
        type="button"
        onClick={() => setOpen(true)}
        title="Encrypt this item for your contacts"
        className="inline-flex items-center gap-1.5 rounded-lg border border-zinc-800 bg-zinc-900 px-3 py-1.5 text-xs text-zinc-400 hover:border-indigo-500/40 hover:text-indigo-300"
      >
        <Share2 className="h-3.5 w-3.5" />
        Share
      </button>
      {open && (
        <div
          className="fixed inset-0 z-50 flex items-center justify-center bg-black/70 p-4"
          role="dialog"
          aria-modal="true"
          onClick={() => !busy && setOpen(false)}
        >
          <div
            className="max-h-[90vh] w-full max-w-md space-y-4 overflow-y-auto rounded-2xl border border-zinc-800 bg-zinc-950 p-5 shadow-2xl"
            onClick={(e) => e.stopPropagation()}
          >
            <div className="flex items-start justify-between gap-3">
              <div>
                <h3 className="text-base font-semibold text-white">Share “{label}”</h3>
                <p className="mt-1 text-xs text-zinc-500">
                  Encrypted with each recipient's post-quantum public key. Send the file any way you like.
                </p>
              </div>
              <button type="button" onClick={() => setOpen(false)} className="text-zinc-500 hover:text-white" aria-label="Close">
                <X className="h-4 w-4" />
              </button>
            </div>

            {contacts.length === 0 ? (
              <p className="rounded-xl border border-zinc-800 bg-zinc-900/60 p-3 text-xs text-zinc-400">
                You have no contacts yet. Add one in{" "}
                <Link to="/contacts" className="text-indigo-300 underline">
                  Contacts
                </Link>
                .
              </p>
            ) : (
              <>
                {groups.length > 0 && (
                  <div className="flex flex-wrap items-center gap-2">
                    <Users className="h-3.5 w-3.5 text-zinc-500" />
                    {groups.map((g) => (
                      <button
                        key={g.id}
                        type="button"
                        onClick={() => addGroup(g)}
                        className="rounded-full border border-zinc-800 bg-zinc-900 px-2.5 py-1 text-[11px] text-zinc-300 hover:border-indigo-500/40"
                      >
                        + {g.name}
                      </button>
                    ))}
                  </div>
                )}
                <div className="max-h-44 space-y-1 overflow-y-auto rounded-xl border border-zinc-800 bg-black/40 p-2">
                  {contacts.map((c) => (
                    <label key={c.id} className="flex cursor-pointer items-center gap-2.5 rounded-lg px-2 py-1.5 text-sm text-zinc-200 hover:bg-zinc-900">
                      <input type="checkbox" checked={picked.includes(c.id)} onChange={() => toggle(c.id)} className="accent-indigo-500" />
                      <span className="flex-1 truncate">{c.name}</span>
                      <span className={`text-[10px] ${c.verified ? "text-emerald-300" : "text-amber-300"}`}>
                        {c.verified ? "verified" : "not verified"}
                      </span>
                    </label>
                  ))}
                </div>
                {unverified.length > 0 && (
                  <p className="flex items-start gap-2 rounded-xl border border-amber-500/30 bg-amber-500/10 p-3 text-xs text-amber-200">
                    <ShieldAlert className="mt-0.5 h-4 w-4 shrink-0" />
                    {unverified.map((c) => c.name).join(", ")} {unverified.length > 1 ? "were" : "was"} not verified. Compare the
                    fingerprint words first, or the file could be readable by someone who swapped their key.
                  </p>
                )}

                <div>
                  <label className="mb-1 block text-xs font-medium text-zinc-400">Sign with</label>
                  <Select
                    value={signerId}
                    onChange={(e) => setSignerId(e.target.value)}
                    placeholder="Don't sign"
                    className="w-full rounded-xl border border-zinc-800/80 bg-black px-3.5 py-2.5 text-sm text-white"
                  >
                    <option value="">Don't sign</option>
                    {signers.map((k) => (
                      <option key={k.id} value={k.id}>
                        {k.label}
                      </option>
                    ))}
                  </Select>
                  {signer?.hasPassphrase && (
                    <input
                      type="password"
                      value={signerPass}
                      onChange={(e) => setSignerPass(e.target.value)}
                      placeholder="Passphrase of that signing key"
                      className="mt-2 w-full rounded-xl border border-zinc-800/80 bg-black px-3.5 py-2.5 text-sm text-white focus:border-indigo-500 focus:outline-none"
                    />
                  )}
                  <p className="mt-1 text-[11px] text-zinc-600">
                    {signer
                      ? "A signature lets them check it came from you, once they link your signing key to your contact card."
                      : "Without a signature your name is only a claim."}
                  </p>
                </div>
                <div>
                  <label className="mb-1 block text-xs font-medium text-zinc-400">Your name, shown to the recipients</label>
                  <input
                    value={fromName}
                    onChange={(e) => setFromName(e.target.value)}
                    maxLength={80}
                    className="w-full rounded-xl border border-zinc-800/80 bg-black px-3.5 py-2.5 text-sm text-white focus:border-indigo-500 focus:outline-none"
                  />
                </div>
              </>
            )}

            {error && <p className="text-xs text-rose-300">{error}</p>}
            {done && <p className="break-all text-xs text-emerald-300">Saved to {done}. It is listed under “What I shared” in Contacts.</p>}

            <div className="flex justify-end gap-2">
              <button type="button" onClick={() => setOpen(false)} className="rounded-xl border border-zinc-800 px-4 py-2 text-xs text-zinc-300 hover:bg-zinc-900">
                {done ? "Close" : "Cancel"}
              </button>
              {!done && (
                <button
                  type="button"
                  disabled={busy || chosen.length === 0 || (!!signer?.hasPassphrase && !signerPass)}
                  onClick={() => void send()}
                  className="inline-flex items-center gap-2 rounded-xl border border-indigo-500/40 bg-indigo-500/15 px-4 py-2 text-xs font-semibold text-indigo-200 hover:bg-indigo-500/25 disabled:opacity-40"
                >
                  {busy ? <Loader2 className="h-3.5 w-3.5 animate-spin" /> : <Share2 className="h-3.5 w-3.5" />}
                  Encrypt &amp; save file
                </button>
              )}
            </div>
          </div>
        </div>
      )}
    </>
  );
}
