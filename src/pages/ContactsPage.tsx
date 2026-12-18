import { useCallback, useEffect, useRef, useState } from "react";
import { useSearchParams } from "react-router";
import { open } from "@tauri-apps/plugin-dialog";
import QRCode from "qrcode";
import {
  BadgeCheck,
  Copy,
  FileDown,
  ImageUp,
  Loader2,
  QrCode,
  ShieldAlert,
  Trash2,
  UserPlus,
  Users,
} from "lucide-react";
import Select from "../components/Select";
import { useMasterConfirm } from "../components/MasterConfirm";
import { HeirCard } from "../components/HeirCard";
import { api } from "../lib/tauri";
import { decodeQrFromImageFile } from "../lib/qrImage";
import { useAutoDismiss } from "../lib/useAutoDismiss";
import type { Contact, KeyPairSummary, SharedItem } from "../types/crypto";

/** Groups a fingerprint in blocks of 4 so it can be read aloud and compared. */
function groupFingerprint(hex: string) {
  return hex.toUpperCase().match(/.{1,4}/g)?.join(" ") ?? hex;
}

const inputCls =
  "w-full rounded-xl border border-zinc-800/80 bg-black px-3.5 py-2.5 text-sm text-white focus:border-indigo-500 focus:outline-none";
const cardCls = "space-y-4 rounded-2xl border border-zinc-800/80 bg-zinc-950/60 p-5";

export function ContactsPage() {
  const confirmMaster = useMasterConfirm();
  const [contacts, setContacts] = useState<Contact[]>([]);
  const [keys, setKeys] = useState<KeyPairSummary[]>([]);
  const [error, setError] = useState<string | null>(null);
  const [notice, setNotice] = useState<string | null>(null);
  useAutoDismiss(error, () => setError(null), 8000);
  useAutoDismiss(notice, () => setNotice(null), 6000);

  const reload = useCallback(async () => {
    try {
      const [c, k] = await Promise.all([api.listContacts(), api.listKeys()]);
      setContacts(c);
      setKeys(k);
    } catch (e) {
      setError(String(e));
    }
  }, []);

  useEffect(() => {
    void reload();
  }, [reload]);

  // ───── my card ─────
  const [keyId, setKeyId] = useState("");
  const [myName, setMyName] = useState(() => localStorage.getItem("yecrypt.share.fromName") ?? "");
  const [card, setCard] = useState("");
  const [qr, setQr] = useState<string | null>(null);

  useEffect(() => {
    setKeyId((cur) => (keys.some((k) => k.id === cur) ? cur : (keys[0]?.id ?? "")));
  }, [keys]);

  useEffect(() => {
    if (!keyId) {
      setCard("");
      return;
    }
    api
      .getContactCard(keyId, myName)
      .then(setCard)
      .catch((e) => setError(String(e)));
  }, [keyId, myName]);

  useEffect(() => {
    if (!card) {
      setQr(null);
      return;
    }
    QRCode.toDataURL(card, { errorCorrectionLevel: "L", margin: 3, width: 300 })
      .then(setQr)
      .catch(() => setQr(null));
  }, [card]);

  const myKey = keys.find((k) => k.id === keyId);

  // ───── add contact ─────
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
      setNotice(`${c.name} added. Verify the fingerprint before sharing anything.`);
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

  const toggleVerified = async (c: Contact) => {
    try {
      if (!c.verified) {
        const ok = await confirmMaster({
          title: `Mark ${c.name} as verified?`,
          description: `Only do this after comparing the fingerprint ${groupFingerprint(c.fingerprintHex).slice(0, 19)}… with ${c.name} in person or over a call, not in the same chat the card came from.`,
          confirmLabel: "Mark verified",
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
    if (!(await confirmMaster({ title: `Remove ${c.name}?`, description: "Files already shared with them stay readable by them.", confirmLabel: "Remove" }))) return;
    try {
      await api.deleteContact(c.id);
      await reload();
    } catch (e) {
      setError(String(e));
    }
  };

  // ───── receive ─────
  const [shareFile, setShareFile] = useState<string | null>(null);
  const [shareKey, setShareKey] = useState<KeyPairSummary | null>(null);
  const [keyPass, setKeyPass] = useState("");
  const [received, setReceived] = useState<SharedItem | null>(null);
  const [saveKeyId, setSaveKeyId] = useState("");
  const [entryPass, setEntryPass] = useState("");

  const loadShare = async (chosen: string) => {
    setError(null);
    setReceived(null);
    try {
      const k = await api.inspectShareFile(chosen);
      if (!k) throw new Error("None of your keys can open this share.");
      setShareFile(chosen);
      setShareKey(k);
      setKeyPass("");
      setSaveKeyId(k.id);
    } catch (e) {
      setShareFile(null);
      setShareKey(null);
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
      setShareKey(null);
      setEntryPass("");
    } catch (e) {
      setError(String(e));
    } finally {
      setBusy(false);
    }
  };

  const kindLabel = { password: "Password", note: "Secure note", env: ".env project" } as const;

  return (
    <div className="space-y-6">
      <header>
        <h2 className="text-2xl font-bold tracking-tight text-white">Contacts &amp; Sharing</h2>
        <p className="mt-1 text-sm text-zinc-500">
          Send a password, note or .env project to someone, encrypted with their post-quantum public key.
          Trust comes from the fingerprint, so compare it with the person before you share.
        </p>
      </header>

      {error && <p className="rounded-xl border border-rose-500/30 bg-rose-500/10 p-3 text-xs text-rose-200">{error}</p>}
      {notice && <p className="rounded-xl border border-emerald-500/30 bg-emerald-500/10 p-3 text-xs text-emerald-200">{notice}</p>}

      <div className="grid gap-6 lg:grid-cols-2">
        <section className={cardCls}>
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
                  <input value={myName} onChange={(e) => setMyName(e.target.value)} maxLength={80} placeholder={myKey?.label} className={inputCls} />
                </div>
              </div>
              {myKey && (
                <div>
                  <p className="text-xs font-medium text-zinc-400">Fingerprint</p>
                  <p className="mt-1 break-words rounded-lg bg-black p-2.5 font-mono text-[11px] leading-relaxed text-zinc-300">
                    {groupFingerprint(myKey.fingerprintHex)}
                  </p>
                </div>
              )}
              {qr && <img src={qr} alt="Contact card QR code" className="mx-auto h-56 w-56 rounded-xl bg-white p-1" />}
              <div className="flex flex-wrap gap-2">
                <button
                  type="button"
                  onClick={() => {
                    void navigator.clipboard.writeText(card);
                    setNotice("Contact card copied. It holds only your public key.");
                  }}
                  className="inline-flex items-center gap-1.5 rounded-lg border border-zinc-800 bg-zinc-900 px-3 py-1.5 text-xs text-zinc-300 hover:border-indigo-500/40"
                >
                  <Copy className="h-3.5 w-3.5" /> Copy card
                </button>
              </div>
            </>
          )}
        </section>

        <section className={cardCls}>
          <div className="flex items-center gap-2 text-sm font-semibold text-white">
            <UserPlus className="h-4 w-4 text-indigo-300" /> Add a contact
          </div>
          <textarea
            value={pasted}
            onChange={(e) => setPasted(e.target.value)}
            rows={3}
            placeholder="Paste a contact card (YECONTACT1:…)"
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
      </div>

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
                  <div className="flex items-center gap-2">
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
                <p className="mt-2 break-words font-mono text-[11px] text-zinc-400">{groupFingerprint(c.fingerprintHex)}</p>
              </li>
            ))}
          </ul>
        )}
      </section>

      <HeirCard contacts={contacts} onError={setError} />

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

        {shareFile && shareKey && !received && (
          <div className="space-y-3 rounded-xl border border-zinc-800 bg-black/40 p-3.5">
            <p className="break-all text-xs text-zinc-400">
              {shareFile}
              <br />
              Made for your key <span className="text-white">{shareKey.label}</span>.
            </p>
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
              {kindLabel[received.kind]}: <span className="font-semibold">{received.label}</span>
            </p>
            <p className="text-xs text-zinc-400">
              From “{received.fromName || "unknown"}” on {new Date(received.sharedAt).toLocaleString()}. The name is
              whatever the sender typed: shares are not signed.
            </p>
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
