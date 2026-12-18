import { useCallback, useEffect, useMemo, useRef, useState } from "react";
import { useSearchParams } from "react-router";
import { open } from "@tauri-apps/plugin-dialog";
import QRCode from "qrcode";
import {
  BadgeCheck,
  Check,
  Copy,
  FileDown,
  History,
  ImageUp,
  Loader2,
  Pencil,
  QrCode,
  ShieldAlert,
  Trash2,
  UserPlus,
  Users,
  UsersRound,
  X,
} from "lucide-react";
import Select from "../components/Select";
import { useMasterConfirm } from "../components/MasterConfirm";
import { HeirCard } from "../components/HeirCard";
import { SignatureBadge } from "../components/SignatureBadge";
import { api } from "../lib/tauri";
import { decodeQrFromImageFile } from "../lib/qrImage";
import { useAutoDismiss } from "../lib/useAutoDismiss";
import type {
  Contact,
  ContactCard,
  ContactGroup,
  KeyPairSummary,
  ShareInspection,
  ShareLogEntry,
  SharedItem,
  SigningKeySummary,
} from "../types/crypto";

/** Groups a fingerprint in blocks of 4 so it can be read aloud and compared. */
function groupFingerprint(hex: string) {
  return hex.toUpperCase().match(/.{1,4}/g)?.join(" ") ?? hex;
}

const inputCls =
  "w-full rounded-xl border border-zinc-800/80 bg-black px-3.5 py-2.5 text-sm text-white focus:border-indigo-500 focus:outline-none";
function Modal({ title, onClose, children }: { title: string; onClose: () => void; children: React.ReactNode }) {
  useEffect(() => {
    const onKey = (e: KeyboardEvent) => e.key === "Escape" && onClose();
    window.addEventListener("keydown", onKey);
    return () => window.removeEventListener("keydown", onKey);
  }, [onClose]);
  return (
    <div className="fixed inset-0 z-50 flex items-center justify-center bg-black/70 p-4" role="dialog" aria-modal="true" aria-label={title} onClick={onClose}>
      <div className="max-h-[90vh] w-full max-w-lg overflow-y-auto rounded-2xl border border-zinc-800 bg-zinc-950 p-5 shadow-2xl" onClick={(e) => e.stopPropagation()}>
        <button type="button" onClick={onClose} aria-label="Close" className="float-right text-zinc-500 hover:text-white">
          <X className="h-4 w-4" />
        </button>
        {children}
      </div>
    </div>
  );
}

const cardCls = "space-y-4 rounded-2xl border border-zinc-800/80 bg-zinc-950/60 p-5";

export function ContactsPage() {
  const confirmMaster = useMasterConfirm();
  const [contacts, setContacts] = useState<Contact[]>([]);
  const [groups, setGroups] = useState<ContactGroup[]>([]);
  const [log, setLog] = useState<ShareLogEntry[]>([]);
  const [keys, setKeys] = useState<KeyPairSummary[]>([]);
  const [signers, setSigners] = useState<SigningKeySummary[]>([]);
  const [error, setError] = useState<string | null>(null);
  const [notice, setNotice] = useState<string | null>(null);
  useAutoDismiss(error, () => setError(null), 8000);
  useAutoDismiss(notice, () => setNotice(null), 6000);

  const reload = useCallback(async () => {
    try {
      const [c, g, l, k, s] = await Promise.all([
        api.listContacts(),
        api.listContactGroups(),
        api.listShareLog(),
        api.listKeys(),
        api.listSigningKeys(),
      ]);
      setContacts(c);
      setGroups(g);
      setLog(l);
      setKeys(k);
      setSigners(s);
    } catch (e) {
      setError(String(e));
    }
  }, []);

  useEffect(() => {
    void reload();
  }, [reload]);

  // ───── my card ─────
  const [keyId, setKeyId] = useState("");
  const [signingId, setSigningId] = useState("");
  const [myName, setMyName] = useState(() => localStorage.getItem("yecrypt.share.fromName") ?? "");
  const [card, setCard] = useState<ContactCard | null>(null);
  const [qr, setQr] = useState<string | null>(null);

  useEffect(() => {
    setKeyId((cur) => (keys.some((k) => k.id === cur) ? cur : (keys[0]?.id ?? "")));
  }, [keys]);

  useEffect(() => {
    if (!keyId) {
      setCard(null);
      return;
    }
    api
      .getContactCard(keyId, myName, signingId || null)
      .then(setCard)
      .catch((e) => setError(String(e)));
  }, [keyId, myName, signingId]);

  useEffect(() => {
    if (!card) {
      setQr(null);
      return;
    }
    QRCode.toDataURL(card.qrCard, { errorCorrectionLevel: "L", margin: 3, width: 300 })
      .then(setQr)
      .catch(() => setQr(null));
  }, [card]);

  // ───── add contact ─────
  const [showCard, setShowCard] = useState(false);
  const [showAdd, setShowAdd] = useState(false);
  const [pasted, setPasted] = useState("");
  const [newName, setNewName] = useState("");
  const [busy, setBusy] = useState(false);
  const fileRef = useRef<HTMLInputElement>(null);

  const addContact = async (cardText: string) => {
    setBusy(true);
    setError(null);
    try {
      const c = await api.addContact(cardText.trim(), newName.trim() || null);
      setPasted("");
      setNewName("");
      setShowAdd(false);
      setNotice(`${c.name} added. Compare the fingerprint words with them before sharing anything.`);
      await reload();
    } catch (e) {
      setError(String(e));
    } finally {
      setBusy(false);
    }
  };

  const fromQrImage = async (file: File | undefined) => {
    if (!file) return;
    try {
      await addContact(await decodeQrFromImageFile(file));
    } catch (e) {
      setError(String(e instanceof Error ? e.message : e));
    }
  };

  const sharesTo = useCallback(
    (contactId: string) => log.filter((l) => l.contactId === contactId && !l.rotatedAt),
    [log]
  );

  const toggleVerified = async (c: Contact) => {
    try {
      if (!c.verified) {
        const ok = await confirmMaster({
          title: `Mark ${c.name} as verified?`,
          description: (
            <>
              Only do this after you and {c.name} read these words to each other in person or over a call, not in the
              chat the card came from:
              <span className="mt-2 block rounded-lg bg-black p-2 font-mono text-[11px] text-white">{c.sas}</span>
            </>
          ),
          confirmLabel: "They match",
        });
        if (!ok) return;
      }
      await api.setContactVerified(c.id, !c.verified);
      await reload();
    } catch (e) {
      setError(String(e));
    }
  };

  const remove = async (c: Contact) => {
    const sent = sharesTo(c.id);
    const ok = await confirmMaster({
      title: `Remove ${c.name}?`,
      description:
        sent.length > 0 ? (
          <>
            {c.name} still holds {sent.length} item{sent.length > 1 ? "s" : ""} you sent, and removing the contact does not
            take them back: {sent.slice(0, 5).map((s) => s.label).join(", ")}
            {sent.length > 5 ? "…" : ""}. Change those secrets if this person should lose access. They stay listed under
            “What I shared”.
          </>
        ) : (
          "Nothing you shared with them is recorded."
        ),
      confirmLabel: "Remove",
      danger: true,
    });
    if (!ok) return;
    try {
      await api.deleteContact(c.id);
      await reload();
    } catch (e) {
      setError(String(e));
    }
  };

  // ───── groups ─────
  const [editing, setEditing] = useState<{ id: string | null; name: string; members: string[] } | null>(null);

  const saveGroup = async () => {
    if (!editing) return;
    try {
      await api.saveContactGroup(editing.id, editing.name, editing.members);
      setEditing(null);
      await reload();
    } catch (e) {
      setError(String(e));
    }
  };

  // ───── ledger ─────
  const toggleRotated = async (e: ShareLogEntry) => {
    try {
      await api.setShareRotated(e.id, !e.rotatedAt);
      await reload();
    } catch (err) {
      setError(String(err));
    }
  };

  const pending = useMemo(() => log.filter((l) => !l.rotatedAt), [log]);
  const contactIds = useMemo(() => new Set(contacts.map((c) => c.id)), [contacts]);

  // ───── receive ─────
  const [shareFile, setShareFile] = useState<string | null>(null);
  const [inspection, setInspection] = useState<ShareInspection | null>(null);
  const [keyPass, setKeyPass] = useState("");
  const [received, setReceived] = useState<SharedItem | null>(null);
  const [saveKeyId, setSaveKeyId] = useState("");
  const [entryPass, setEntryPass] = useState("");
  const shareKey = inspection?.key ?? null;

  const loadShare = async (chosen: string) => {
    setError(null);
    setReceived(null);
    try {
      const info = await api.inspectShareFile(chosen);
      if (!info.key) throw new Error("None of your keys can open this share.");
      setShareFile(chosen);
      setInspection(info);
      setKeyPass("");
      setSaveKeyId(info.key.id);
    } catch (e) {
      setShareFile(null);
      setInspection(null);
      setError(String(e instanceof Error ? e.message : e));
    }
  };

  const pickShare = async () => {
    const chosen = await open({
      multiple: false,
      title: "Open a shared item",
      filters: [{ name: "YeCrypt Share", extensions: ["yec-share"] }],
    });
    if (!chosen || Array.isArray(chosen)) return;
    await loadShare(chosen);
  };

  // A .yec-share opened from the file manager arrives as ?share=<path>.
  const [params, setParams] = useSearchParams();
  const incoming = params.get("share");
  useEffect(() => {
    if (!incoming) return;
    setParams({}, { replace: true });
    void loadShare(incoming);
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [incoming]);

  const openShare = async () => {
    if (!shareFile) return;
    setBusy(true);
    setError(null);
    try {
      setReceived(await api.decryptSharedItem(shareFile, shareKey?.hasPassphrase ? keyPass : null));
      setKeyPass("");
    } catch (e) {
      setError(String(e));
    } finally {
      setBusy(false);
    }
  };

  const attachSigner = async (contactId: string, pk: string) => {
    try {
      const c = await api.setContactSigningKey(contactId, pk);
      setNotice(`${c.name}'s signing key is linked. Their signed shares are recognised from now on.`);
      await reload();
      if (shareFile) {
        const info = await api.inspectShareFile(shareFile);
        setInspection(info);
        setReceived((r) => (r ? { ...r, signature: info.signature } : r));
      }
    } catch (e) {
      setError(String(e));
    }
  };

  const saveReceived = async () => {
    if (!received || !saveKeyId) return;
    const d = received.data;
    setBusy(true);
    setError(null);
    try {
      if (received.kind === "password") {
        await api.savePasswordEntry({
          keyId: saveKeyId,
          entryPassphrase: entryPass,
          entryId: null,
          service: d.service ?? received.label,
          username: d.username ?? "",
          password: d.password ?? "",
          url: d.url ?? "",
          category: d.category ?? "",
          notes: d.notes ?? "",
        });
      } else if (received.kind === "note") {
        await api.saveSecureNote(saveKeyId, entryPass, null, d.title ?? received.label, d.category ?? "", d.content ?? "");
      } else {
        await api.saveEnvEntry({
          keyId: saveKeyId,
          entryPassphrase: entryPass,
          entryId: null,
          projectName: d.projectName ?? received.label,
          environment: d.environment ?? "",
          sourcePath: d.sourcePath ?? "",
          content: d.content ?? "",
        });
      }
      setNotice(`“${received.label}” was saved to your vault.`);
      setReceived(null);
      setShareFile(null);
      setInspection(null);
      setEntryPass("");
    } catch (e) {
      setError(String(e));
    } finally {
      setBusy(false);
    }
  };

  const kindLabel: Record<string, string> = { password: "Password", note: "Secure note", env: ".env project" };

  return (
    <div className="space-y-6">
      <header>
        <h2 className="text-2xl font-bold tracking-tight text-white">Contacts &amp; Sharing</h2>
        <p className="mt-1 text-sm text-zinc-500">
          Send a password, note or .env project to one person or a group, encrypted with their post-quantum public key.
          Trust comes from the fingerprint, so compare its words with the person before you share.
        </p>
      </header>

      {error && <p className="rounded-xl border border-rose-500/30 bg-rose-500/10 p-3 text-xs text-rose-200">{error}</p>}
      {notice && <p className="rounded-xl border border-emerald-500/30 bg-emerald-500/10 p-3 text-xs text-emerald-200">{notice}</p>}

      <div className="flex flex-wrap gap-2">
        <button type="button" onClick={() => setShowCard(true)} className="inline-flex items-center gap-2 rounded-xl border border-indigo-500/40 bg-indigo-500/15 px-4 py-2 text-xs font-semibold text-indigo-200 hover:bg-indigo-500/25">
          <QrCode className="h-3.5 w-3.5" /> My contact card
        </button>
        <button type="button" onClick={() => setShowAdd(true)} className="inline-flex items-center gap-2 rounded-xl border border-zinc-800 bg-zinc-900 px-4 py-2 text-xs font-semibold text-zinc-300 hover:border-indigo-500/40">
          <UserPlus className="h-3.5 w-3.5" /> Add a contact
        </button>
      </div>

      {showCard && (
        <Modal title="My contact card" onClose={() => setShowCard(false)}>
        <section className="space-y-4">
          <div className="flex items-center gap-2 text-sm font-semibold text-white">
            <QrCode className="h-4 w-4 text-indigo-300" /> My contact card
          </div>
          {keys.length === 0 ? (
            <p className="text-xs text-zinc-500">Create a PQC key in Key Management first.</p>
          ) : (
            <>
              <div className="grid gap-3 sm:grid-cols-2">
                <div>
                  <label className="mb-1 block text-xs font-medium text-zinc-400">Key</label>
                  <Select value={keyId} onChange={(e) => setKeyId(e.target.value)} className={inputCls}>
                    {keys.map((k) => (
                      <option key={k.id} value={k.id}>
                        {k.label}
                      </option>
                    ))}
                  </Select>
                </div>
                <div>
                  <label className="mb-1 block text-xs font-medium text-zinc-400">Name on the card</label>
                  <input value={myName} onChange={(e) => setMyName(e.target.value)} maxLength={80} className={inputCls} />
                </div>
              </div>
              {signers.length > 0 && (
                <div>
                  <label className="mb-1 block text-xs font-medium text-zinc-400">Include my signing key (text card only)</label>
                  <Select value={signingId} onChange={(e) => setSigningId(e.target.value)} className={inputCls}>
                    <option value="">Don't include</option>
                    {signers.map((k) => (
                      <option key={k.id} value={k.id}>
                        {k.label}
                      </option>
                    ))}
                  </Select>
                </div>
              )}
              {card && (
                <div>
                  <p className="text-xs font-medium text-zinc-400">Read these words to your contact</p>
                  <p className="mt-1 rounded-lg bg-black p-2.5 font-mono text-[12px] leading-relaxed text-white">{card.sas}</p>
                  <p className="mt-2 break-words font-mono text-[10px] text-zinc-500">{groupFingerprint(card.fingerprintHex)}</p>
                </div>
              )}
              {qr && <img src={qr} alt="Contact card QR code" className="mx-auto h-56 w-56 rounded-xl bg-white p-1" />}
              <p className="text-[11px] text-zinc-600">
                The QR code carries the encryption key only. Copy the card to also pass on a signing key.
              </p>
              <button
                type="button"
                disabled={!card}
                onClick={() => {
                  void navigator.clipboard.writeText(card?.card ?? "");
                  setNotice("Contact card copied. It holds only public keys.");
                }}
                className="inline-flex items-center gap-1.5 rounded-lg border border-zinc-800 bg-zinc-900 px-3 py-1.5 text-xs text-zinc-300 hover:border-indigo-500/40"
              >
                <Copy className="h-3.5 w-3.5" /> Copy card
              </button>
            </>
          )}
        </section>
        </Modal>
      )}

      {showAdd && (
        <Modal title="Add a contact" onClose={() => setShowAdd(false)}>
        <section className="space-y-4">
          <div className="flex items-center gap-2 text-sm font-semibold text-white">
            <UserPlus className="h-4 w-4 text-indigo-300" /> Add a contact
          </div>
          <textarea
            value={pasted}
            onChange={(e) => setPasted(e.target.value)}
            rows={3}
            placeholder="Paste a contact card (YECONTACT…)"
            className={`${inputCls} resize-none font-mono text-xs`}
          />
          <div>
            <label className="mb-1 block text-xs font-medium text-zinc-400">Name (optional, defaults to the card's)</label>
            <input value={newName} onChange={(e) => setNewName(e.target.value)} maxLength={80} className={inputCls} />
          </div>
          <div className="flex flex-wrap gap-2">
            <button
              type="button"
              disabled={busy || !pasted.trim()}
              onClick={() => void addContact(pasted)}
              className="inline-flex items-center gap-2 rounded-xl border border-indigo-500/40 bg-indigo-500/15 px-4 py-2 text-xs font-semibold text-indigo-200 hover:bg-indigo-500/25 disabled:opacity-40"
            >
              {busy ? <Loader2 className="h-3.5 w-3.5 animate-spin" /> : <UserPlus className="h-3.5 w-3.5" />}
              Add contact
            </button>
            <button
              type="button"
              disabled={busy}
              onClick={() => fileRef.current?.click()}
              className="inline-flex items-center gap-2 rounded-xl border border-zinc-800 bg-zinc-900 px-4 py-2 text-xs text-zinc-300 hover:border-indigo-500/40 disabled:opacity-40"
            >
              <ImageUp className="h-3.5 w-3.5" /> From QR image
            </button>
            <input
              ref={fileRef}
              type="file"
              accept="image/*"
              className="hidden"
              onChange={(e) => {
                void fromQrImage(e.target.files?.[0]);
                e.target.value = "";
              }}
            />
          </div>
        </section>
        </Modal>
      )}

      <section className={cardCls}>
        <div className="flex items-center gap-2 text-sm font-semibold text-white">
          <Users className="h-4 w-4 text-indigo-300" /> Contacts
        </div>
        {contacts.length === 0 ? (
          <p className="text-xs text-zinc-500">No contacts yet.</p>
        ) : (
          <ul className="space-y-3">
            {contacts.map((c) => (
              <li key={c.id} className="rounded-xl border border-zinc-800 bg-black/40 p-3.5">
                <div className="flex flex-wrap items-center justify-between gap-2">
                  <div className="flex flex-wrap items-center gap-2">
                    <span className="text-sm font-medium text-white">{c.name}</span>
                    {c.verified ? (
                      <span className="inline-flex items-center gap-1 rounded-full bg-emerald-500/15 px-2 py-0.5 text-[10px] font-semibold text-emerald-300">
                        <BadgeCheck className="h-3 w-3" /> Verified
                      </span>
                    ) : (
                      <span className="inline-flex items-center gap-1 rounded-full bg-amber-500/15 px-2 py-0.5 text-[10px] font-semibold text-amber-300">
                        <ShieldAlert className="h-3 w-3" /> Not verified
                      </span>
                    )}
                    {c.signingFingerprintHex && (
                      <span className="rounded-full bg-indigo-500/15 px-2 py-0.5 text-[10px] font-semibold text-indigo-300">Signing key linked</span>
                    )}
                  </div>
                  <div className="flex gap-2">
                    <button
                      type="button"
                      onClick={() => void toggleVerified(c)}
                      className="rounded-lg border border-zinc-800 bg-zinc-900 px-3 py-1.5 text-xs text-zinc-300 hover:border-emerald-500/40"
                    >
                      {c.verified ? "Unverify" : "Mark verified"}
                    </button>
                    <button
                      type="button"
                      onClick={() => void remove(c)}
                      aria-label={`Remove ${c.name}`}
                      className="rounded-lg border border-zinc-800 bg-zinc-900 px-2.5 py-1.5 text-zinc-500 hover:border-rose-500/40 hover:text-rose-300"
                    >
                      <Trash2 className="h-3.5 w-3.5" />
                    </button>
                  </div>
                </div>
                <p className="mt-2 font-mono text-[11px] leading-relaxed text-zinc-300">{c.sas}</p>
                <p className="mt-1 break-words font-mono text-[10px] text-zinc-600">{groupFingerprint(c.fingerprintHex)}</p>
              </li>
            ))}
          </ul>
        )}
      </section>

      <section className={cardCls}>
        <div className="flex flex-wrap items-center justify-between gap-2">
          <div className="flex items-center gap-2 text-sm font-semibold text-white">
            <UsersRound className="h-4 w-4 text-indigo-300" /> Groups
          </div>
          <button
            type="button"
            disabled={contacts.length === 0}
            onClick={() => setEditing({ id: null, name: "", members: [] })}
            className="rounded-lg border border-zinc-800 bg-zinc-900 px-3 py-1.5 text-xs text-zinc-300 hover:border-indigo-500/40 disabled:opacity-40"
          >
            New group
          </button>
        </div>
        <p className="text-xs text-zinc-500">
          One file for everyone in a group, for a family or a team. Each member opens it with their own key. A share is a
          snapshot: later edits are not sent.
        </p>
        {groups.map((g) => (
          <div key={g.id} className="flex flex-wrap items-center justify-between gap-2 rounded-xl border border-zinc-800 bg-black/40 p-3">
            <div>
              <p className="text-sm text-white">{g.name}</p>
              <p className="text-[11px] text-zinc-500">
                {g.memberIds.map((m) => contacts.find((c) => c.id === m)?.name).filter(Boolean).join(", ") || "No members"}
              </p>
            </div>
            <div className="flex gap-2">
              <button
                type="button"
                onClick={() => setEditing({ id: g.id, name: g.name, members: g.memberIds })}
                aria-label={`Edit ${g.name}`}
                className="rounded-lg border border-zinc-800 bg-zinc-900 px-2.5 py-1.5 text-zinc-400 hover:text-white"
              >
                <Pencil className="h-3.5 w-3.5" />
              </button>
              <button
                type="button"
                onClick={() => void api.deleteContactGroup(g.id).then(reload).catch((e) => setError(String(e)))}
                aria-label={`Delete ${g.name}`}
                className="rounded-lg border border-zinc-800 bg-zinc-900 px-2.5 py-1.5 text-zinc-500 hover:text-rose-300"
              >
                <Trash2 className="h-3.5 w-3.5" />
              </button>
            </div>
          </div>
        ))}
        {editing && (
          <div className="space-y-3 rounded-xl border border-indigo-500/30 bg-indigo-500/5 p-3.5">
            <input
              value={editing.name}
              onChange={(e) => setEditing({ ...editing, name: e.target.value })}
              placeholder="Group name"
              maxLength={60}
              className={inputCls}
            />
            <div className="max-h-40 space-y-1 overflow-y-auto">
              {contacts.map((c) => (
                <label key={c.id} className="flex cursor-pointer items-center gap-2.5 rounded-lg px-2 py-1 text-sm text-zinc-200 hover:bg-zinc-900">
                  <input
                    type="checkbox"
                    className="accent-indigo-500"
                    checked={editing.members.includes(c.id)}
                    onChange={() =>
                      setEditing({
                        ...editing,
                        members: editing.members.includes(c.id)
                          ? editing.members.filter((m) => m !== c.id)
                          : [...editing.members, c.id],
                      })
                    }
                  />
                  {c.name}
                </label>
              ))}
            </div>
            <div className="flex gap-2">
              <button
                type="button"
                disabled={!editing.name.trim()}
                onClick={() => void saveGroup()}
                className="inline-flex items-center gap-1.5 rounded-lg border border-indigo-500/40 bg-indigo-500/15 px-3 py-1.5 text-xs font-semibold text-indigo-200 disabled:opacity-40"
              >
                <Check className="h-3.5 w-3.5" /> Save
              </button>
              <button type="button" onClick={() => setEditing(null)} className="rounded-lg border border-zinc-800 px-3 py-1.5 text-xs text-zinc-400">
                Cancel
              </button>
            </div>
          </div>
        )}
      </section>

      <section className={cardCls}>
        <div className="flex items-center gap-2 text-sm font-semibold text-white">
          <History className="h-4 w-4 text-indigo-300" /> What I shared
        </div>
        <p className="text-xs text-zinc-500">
          Everyone who received a copy of a secret keeps it. If you change the password afterwards, mark it here, and
          anything still unmarked is what a person you no longer trust may still hold.
          {pending.length > 0 && ` ${pending.length} not yet changed.`}
        </p>
        {log.length === 0 ? (
          <p className="text-xs text-zinc-600">Nothing shared yet.</p>
        ) : (
          <ul className="max-h-80 space-y-2 overflow-y-auto">
            {log.map((e) => (
              <li key={e.id} className="flex flex-wrap items-center justify-between gap-2 rounded-xl border border-zinc-800 bg-black/40 p-3">
                <div className="min-w-0">
                  <p className="truncate text-sm text-white">
                    {e.label} <span className="text-zinc-500">→ {e.contactName}</span>
                    {!contactIds.has(e.contactId) && <span className="ml-2 text-[10px] text-amber-300">contact removed</span>}
                  </p>
                  <p className="text-[11px] text-zinc-500">
                    {kindLabel[e.kind] ?? e.kind} · {new Date(e.at).toLocaleString()}
                    {e.signed ? " · signed" : ""}
                  </p>
                </div>
                <button
                  type="button"
                  onClick={() => void toggleRotated(e)}
                  className={`rounded-lg border px-3 py-1.5 text-xs ${
                    e.rotatedAt
                      ? "border-emerald-500/30 bg-emerald-500/10 text-emerald-300"
                      : "border-zinc-800 bg-zinc-900 text-zinc-300 hover:border-emerald-500/40"
                  }`}
                >
                  {e.rotatedAt ? "Changed since" : "I changed it"}
                </button>
              </li>
            ))}
          </ul>
        )}
      </section>

      <HeirCard contacts={contacts} signers={signers} onAttach={attachSigner} onError={setError} />

      <section className={cardCls}>
        <div className="flex items-center gap-2 text-sm font-semibold text-white">
          <FileDown className="h-4 w-4 text-indigo-300" /> Open a shared item
        </div>
        <p className="text-xs text-zinc-500">
          To share something, unlock it in Passwords, Notes or Env Variables and press Share.
        </p>
        <button
          type="button"
          onClick={() => void pickShare()}
          className="inline-flex items-center gap-2 rounded-xl border border-zinc-800 bg-zinc-900 px-4 py-2 text-xs text-zinc-300 hover:border-indigo-500/40"
        >
          <FileDown className="h-3.5 w-3.5" /> Choose a .yec-share file
        </button>

        {shareFile && inspection && shareKey && !received && (
          <div className="space-y-3 rounded-xl border border-zinc-800 bg-black/40 p-3.5">
            <p className="break-all text-xs text-zinc-400">
              {shareFile}
              <br />
              Made for your key <span className="text-white">{shareKey.label}</span>.
            </p>
            <SignatureBadge signature={inspection.signature} contacts={contacts} onAttach={attachSigner} />
            {shareKey.hasPassphrase && (
              <input
                type="password"
                value={keyPass}
                onChange={(e) => setKeyPass(e.target.value)}
                placeholder="Passphrase of that key"
                className={inputCls}
              />
            )}
            <button
              type="button"
              disabled={busy || (shareKey.hasPassphrase && !keyPass)}
              onClick={() => void openShare()}
              className="inline-flex items-center gap-2 rounded-xl border border-indigo-500/40 bg-indigo-500/15 px-4 py-2 text-xs font-semibold text-indigo-200 hover:bg-indigo-500/25 disabled:opacity-40"
            >
              {busy && <Loader2 className="h-3.5 w-3.5 animate-spin" />} Decrypt
            </button>
          </div>
        )}

        {received && (
          <div className="space-y-3 rounded-xl border border-indigo-500/30 bg-indigo-500/5 p-3.5">
            <p className="text-sm text-white">
              {kindLabel[received.kind] ?? received.kind}: <span className="font-semibold">{received.label}</span>
            </p>
            <p className="text-xs text-zinc-400">
              From “{received.fromName || "unknown"}” on {new Date(received.sharedAt).toLocaleString()}.
            </p>
            <SignatureBadge signature={received.signature} contacts={contacts} onAttach={attachSigner} />
            <div className="grid gap-3 sm:grid-cols-2">
              <div>
                <label className="mb-1 block text-xs font-medium text-zinc-400">Save with key</label>
                <Select value={saveKeyId} onChange={(e) => setSaveKeyId(e.target.value)} className={inputCls}>
                  {keys.map((k) => (
                    <option key={k.id} value={k.id}>
                      {k.label}
                    </option>
                  ))}
                </Select>
              </div>
              <div>
                <label className="mb-1 block text-xs font-medium text-zinc-400">Entry passphrase (optional)</label>
                <input type="password" value={entryPass} onChange={(e) => setEntryPass(e.target.value)} className={inputCls} />
              </div>
            </div>
            <button
              type="button"
              disabled={busy || !saveKeyId}
              onClick={() => void saveReceived()}
              className="inline-flex items-center gap-2 rounded-xl border border-emerald-500/40 bg-emerald-500/15 px-4 py-2 text-xs font-semibold text-emerald-200 hover:bg-emerald-500/25 disabled:opacity-40"
            >
              {busy && <Loader2 className="h-3.5 w-3.5 animate-spin" />} Save to my vault
            </button>
          </div>
        )}
      </section>
    </div>
  );
}
