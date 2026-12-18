import { useEffect, useState } from "react";
import { save } from "@tauri-apps/plugin-dialog";
import { Link } from "react-router";
import { Loader2, ShieldAlert, Share2, X } from "lucide-react";
import { api } from "../lib/tauri";
import { useMasterConfirm } from "./MasterConfirm";
import Select from "./Select";
import type { Contact, ShareKind } from "../types/crypto";

const NAME_KEY = "yecrypt.share.fromName";

interface Props {
  kind: ShareKind;
  label: string;
  /** The item as it is open on screen: only what the recipient needs. */
  data: Record<string, string>;
}

/** Encrypts the open item to a contact's public key and writes a `.yec-share` file. */
export function ShareItemButton({ kind, label, data }: Props) {
  const confirmMaster = useMasterConfirm();
  const [open, setOpen] = useState(false);
  const [contacts, setContacts] = useState<Contact[]>([]);
  const [contactId, setContactId] = useState("");
  const [fromName, setFromName] = useState(() => localStorage.getItem(NAME_KEY) ?? "");
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [done, setDone] = useState<string | null>(null);

  useEffect(() => {
    if (!open) return;
    setError(null);
    setDone(null);
    api
      .listContacts()
      .then((list) => {
        setContacts(list);
        setContactId((cur) => (list.some((c) => c.id === cur) ? cur : (list[0]?.id ?? "")));
      })
      .catch((e) => setError(String(e)));
  }, [open]);

  const contact = contacts.find((c) => c.id === contactId);

  const send = async () => {
    if (!contact) return;
    setError(null);
    const ok = await confirmMaster({
      title: "Share this item?",
      description: `The ${kind} will be encrypted for ${contact.name}. Anyone holding the file and their private key can read it.`,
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
        contactId: contact.id,
        fromName: fromName.trim(),
        kind,
        label,
        data,
        destPath: dest,
      });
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
        title="Encrypt this item for a contact"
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
            className="w-full max-w-md space-y-4 rounded-2xl border border-zinc-800 bg-zinc-950 p-5 shadow-2xl"
            onClick={(e) => e.stopPropagation()}
          >
            <div className="flex items-start justify-between gap-3">
              <div>
                <h3 className="text-base font-semibold text-white">Share “{label}”</h3>
                <p className="mt-1 text-xs text-zinc-500">
                  Encrypted with the contact's post-quantum public key. Send the file any way you like.
                </p>
              </div>
              <button type="button" onClick={() => setOpen(false)} className="text-zinc-500 hover:text-white" aria-label="Close">
                <X className="h-4 w-4" />
              </button>
            </div>

            {contacts.length === 0 ? (
              <p className="rounded-xl border border-zinc-800 bg-zinc-900/60 p-3 text-xs text-zinc-400">
                You have no contacts yet. Add one in <Link to="/contacts" className="text-indigo-300 underline">Contacts</Link>.
              </p>
            ) : (
              <>
                <div>
                  <label className="mb-1 block text-xs font-medium text-zinc-400">Recipient</label>
                  <Select
                    value={contactId}
                    onChange={(e) => setContactId(e.target.value)}
                    className="w-full rounded-xl border border-zinc-800/80 bg-black px-3.5 py-2.5 text-sm text-white"
                  >
                    {contacts.map((c) => (
                      <option key={c.id} value={c.id}>
                        {c.name}
                        {c.verified ? " (verified)" : ""}
                      </option>
                    ))}
                  </Select>
                </div>
                {contact && !contact.verified && (
                  <p className="flex items-start gap-2 rounded-xl border border-amber-500/30 bg-amber-500/10 p-3 text-xs text-amber-200">
                    <ShieldAlert className="mt-0.5 h-4 w-4 shrink-0" />
                    This contact's fingerprint was not verified. Compare it with them first, or the file could be
                    readable by someone who swapped their key.
                  </p>
                )}
                <div>
                  <label className="mb-1 block text-xs font-medium text-zinc-400">Your name, shown to the recipient</label>
                  <input
                    value={fromName}
                    onChange={(e) => setFromName(e.target.value)}
                    maxLength={80}
                    className="w-full rounded-xl border border-zinc-800/80 bg-black px-3.5 py-2.5 text-sm text-white focus:border-indigo-500 focus:outline-none"
                  />
                  <p className="mt-1 text-[11px] text-zinc-600">Not signed: the recipient can't prove it came from you.</p>
                </div>
              </>
            )}

            {error && <p className="text-xs text-rose-300">{error}</p>}
            {done && <p className="break-all text-xs text-emerald-300">Saved to {done}</p>}

            <div className="flex justify-end gap-2">
              <button
                type="button"
                onClick={() => setOpen(false)}
                className="rounded-xl border border-zinc-800 px-4 py-2 text-xs text-zinc-300 hover:bg-zinc-900"
              >
                {done ? "Close" : "Cancel"}
              </button>
              {!done && (
                <button
                  type="button"
                  disabled={busy || !contact}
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
