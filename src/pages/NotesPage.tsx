import Select from "../components/Select";
import { useEffect, useRef, useState } from "react";
import { useSearchParams } from "react-router";
import {
  Check,
  Copy,
  KeyRound,
  Loader2,
  Lock,
  Plus,
  ShieldAlert,
  StickyNote,
  Trash2,
  Unlock,
} from "lucide-react";
import { api } from "../lib/tauri";
import { Modal } from "../components/Modal";
import { ConfirmClearModal } from "../components/ConfirmClearModal";
import { useMasterConfirm } from "../components/MasterConfirm";
import { useProtectedItems } from "../lib/protectedItems";
import { useDecoys } from "../lib/decoys";
import { DecoyToggle } from "../components/DecoyToggle";
import { ShareItemButton } from "../components/ShareItemButton";
import { ItemAttachmentsEditor, ItemAttachmentsList } from "../components/ItemAttachments";
import { useClipboardAutoClear } from "../lib/clipboard";
import { useAutoDismiss } from "../lib/useAutoDismiss";
import { useVaultSession } from "../lib/session";
import type { DecryptedNote, ItemAttachment, KeyPairSummary, NoteMetadata } from "../types/crypto";

export function NotesPage() {
  const [showForm, setShowForm] = useState(false);
  const [keys, setKeys] = useState<KeyPairSummary[]>([]);
  const [selectedKeyId, setSelectedKeyId] = useState("");
  const [keyPassphrase, setKeyPassphrase] = useState("");
  const [notePassphrase, setNotePassphrase] = useState("");

  const [metadata, setMetadata] = useState<NoteMetadata[]>([]);
  const [unlockedNotes, setUnlockedNotes] = useState<Record<string, DecryptedNote>>({});

  const [title, setTitle] = useState("");
  const titleRef = useRef<HTMLInputElement | null>(null);
  const [searchParams, setSearchParams] = useSearchParams();
  const [category, setCategory] = useState("Recovery");
  const [content, setContent] = useState("");
  const [attachments, setAttachments] = useState<ItemAttachment[]>([]);
  const [busy, setBusy] = useState(false);
  const [confirmClear, setConfirmClear] = useState(false);
  const confirmMaster = useMasterConfirm();
  const prot = useProtectedItems("note");
  const decoys = useDecoys("note");
  const [error, setError] = useState<string | null>(null);

  useAutoDismiss(error, () => setError(null), 6000);
  const { copiedId, remaining, copy } = useClipboardAutoClear("note");
  const { getKeyPassphrase, isKeyUnlocked, rememberKeyPassphrase, privacyBlur } =
    useVaultSession();

  const loadAll = async () => {
    try {
      const [kList, mList] = await Promise.all([
        api.listKeys(),
        api.listNotesMetadata(),
      ]);
      setKeys(kList);
      setMetadata(mList);
      if (kList.length > 0 && !selectedKeyId) {
        setSelectedKeyId(kList[0].id);
      }
    } catch (err) {
      setError(String(err));
    }
  };

  useEffect(() => {
    void loadAll();
    const onPanic = () => {
      setUnlockedNotes({});
      setNotePassphrase("");
      setKeyPassphrase("");
    };
    window.addEventListener("yecrypt://panic", onPanic);
    return () => window.removeEventListener("yecrypt://panic", onPanic);
  }, []);

  // "New note" from the command palette lands here with ?new=1.
  useEffect(() => {
    if (searchParams.get("new")) {
      titleRef.current?.focus();
      titleRef.current?.scrollIntoView({ block: "center" });
      setSearchParams({}, { replace: true });
    }
  }, [searchParams, setSearchParams]);

  const selectedKey = keys.find((k) => k.id === selectedKeyId);

  const handleSaveNote = async (e: React.FormEvent) => {
    e.preventDefault();
    setError(null);
    if (!selectedKeyId) {
      setError("Select a PQC Keypair first.");
      return;
    }
    if (!title.trim() || !content.trim()) {
      setError("Title and note content are required.");
      return;
    }
    setBusy(true);
    try {
      const saved = await api.saveSecureNote(
        selectedKeyId,
        notePassphrase,
        null,
        title.trim(),
        category,
        content,
        attachments
      );
      setUnlockedNotes((prev) => ({ ...prev, [saved.id]: saved }));
      setTitle("");
      setContent("");
      setAttachments([]);
      setShowForm(false);
      await loadAll();
    } catch (err) {
      setError(String(err));
    } finally {
      setBusy(false);
    }
  };

  const handleUnlockNote = async (noteMeta: NoteMetadata) => {
    setError(null);
    if (!(await prot.guard(noteMeta.id))) return;
    const noteKey = keys.find((k) => k.id === noteMeta.keyId);
    const effectiveKeyPass = noteKey?.hasPassphrase
      ? getKeyPassphrase(noteKey.id) ?? (keyPassphrase || null)
      : null;

    setBusy(true);
    try {
      const dec = await api.decryptSecureNote(
        noteMeta.id,
        noteMeta.keyId,
        effectiveKeyPass,
        notePassphrase
      );
      if (noteKey?.hasPassphrase && effectiveKeyPass) {
        rememberKeyPassphrase(noteKey.id, effectiveKeyPass);
      }
      setUnlockedNotes((prev) => ({ ...prev, [dec.id]: dec }));
    } catch (err) {
      setError(String(err));
    } finally {
      setBusy(false);
    }
  };

  const handleDeleteNote = async (noteId: string) => {
    if (!(await confirmMaster({ title: "Delete this note?", description: "The note moves to the Trash for 30 days, then it is gone for good.", confirmLabel: "Delete" }))) return;
    try {
      await api.deleteSecureNote(noteId);
      setUnlockedNotes((prev) => {
        const next = { ...prev };
        delete next[noteId];
        return next;
      });
      await loadAll();
    } catch (err) {
      setError(String(err));
    }
  };

  const handleClearVault = async () => {
    setError(null);
    setBusy(true);
    try {
      await api.clearSecureNotes();
      setUnlockedNotes({});
      setConfirmClear(false);
      await loadAll();
    } catch (err) {
      setError(String(err));
    } finally {
      setBusy(false);
    }
  };

  return (
    <div className="space-y-6">
      <header className="space-y-3">
        <div className="min-w-0 flex-1">
          <h2 className="text-2xl font-bold tracking-tight text-white">
            Encrypted Secure Notes
          </h2>
          <p className="mt-1 text-sm text-zinc-400">
            Store seed phrases, recovery keys, and sensitive secrets encrypted on disk with ML-KEM-1024 + X25519 + Argon2id + XChaCha20-Poly1305.
          </p>
        </div>
        <div className="flex w-full flex-wrap items-center gap-2.5">
          <button type="button" onClick={() => setShowForm(true)} className="inline-flex items-center gap-2 rounded-xl bg-linear-to-r from-cyan-400 to-indigo-500 px-4 py-2 text-xs font-semibold text-black hover:brightness-110">
            <Plus className="h-4 w-4" />
            New Note
          </button>
          <button
            type="button"
            disabled={busy || metadata.length === 0}
            onClick={() => setConfirmClear(true)}
            className="ml-auto inline-flex items-center gap-2 rounded-xl border border-rose-500/30 bg-rose-500/10 px-3.5 py-2 text-xs font-semibold text-rose-300 transition hover:bg-rose-500/20 disabled:opacity-40"
          >
            <Trash2 className="h-3.5 w-3.5" />
            Clear Notes
          </button>
        </div>
      </header>

      {busy && (
        <div className="flex items-center gap-3 rounded-2xl border border-cyan-500/35 bg-cyan-500/10 px-4 py-3 text-xs font-medium text-cyan-200">
          <Loader2 className="h-4 w-4 shrink-0 animate-spin text-cyan-400" />
          <span>Processing encrypted notes operation...</span>
        </div>
      )}

      {error && !showForm && (
        <div className="flex items-start gap-3 rounded-2xl border border-rose-500/40 bg-rose-500/10 p-4 text-sm text-rose-200">
          <ShieldAlert className="mt-0.5 h-5 w-5 shrink-0 text-rose-400" />
          <span>{error}</span>
        </div>
      )}

      {/* Vault Credentials */}
      <section className="space-y-4 rounded-2xl border border-zinc-800/80 bg-[#09090d] p-5 shadow-xl">
        <h3 className="flex items-center gap-2 text-sm font-semibold uppercase tracking-wider text-zinc-300">
          <KeyRound className="h-4 w-4 text-cyan-400" />
          1. Vault Key &amp; Note Passphrase
        </h3>

        <div className="grid gap-3 md:grid-cols-2">
          <Select
            value={selectedKeyId}
            onChange={(e) => setSelectedKeyId(e.target.value)}
            className="rounded-xl border border-zinc-800/80 bg-black px-3.5 py-2.5 text-sm text-white focus:border-cyan-500 focus:outline-none"
          >
            <option value="">-- Select PQC Keypair --</option>
            {keys.map((k) => (
              <option key={k.id} value={k.id}>
                {k.label} (FP: {k.fingerprintHex.slice(0, 12)}...)
              </option>
            ))}
          </Select>

          {selectedKey?.hasPassphrase && !isKeyUnlocked(selectedKey.id) ? (
            <input
              type="password"
              value={keyPassphrase}
              onChange={(e) => setKeyPassphrase(e.target.value)}
              placeholder="Unlock PQC key once for this session..."
              className="rounded-xl border border-zinc-800/80 bg-black px-3.5 py-2.5 text-sm text-white focus:border-cyan-500 focus:outline-none"
            />
          ) : (
            <div className="flex items-center rounded-xl border border-zinc-800/80 bg-black/60 px-3.5 py-2.5 text-xs text-emerald-400">
              {selectedKey
                ? `Ready: encrypted with ML-KEM-1024 + X25519 (${selectedKey.label})`
                : "Select or create a PQC keypair in PQC Key Vault"}
            </div>
          )}
        </div>

        {Object.keys(unlockedNotes).length > 0 && (
          <div className="flex justify-end border-t border-zinc-800/60 pt-3">
            <button
              type="button"
              onClick={() => setUnlockedNotes({})}
              className="inline-flex items-center gap-1.5 rounded-xl border border-zinc-800 bg-zinc-900 px-3.5 py-2 text-xs font-medium text-cyan-300 hover:border-cyan-500/40"
            >
              <Lock className="h-3.5 w-3.5" />
              Lock All Notes in Memory
            </button>
          </div>
        )}
      </section>

      {/* New Secure Note */}
      {showForm && (
      <Modal title="Create encrypted note" wide onClose={() => setShowForm(false)}>
      <form onSubmit={handleSaveNote} className="space-y-4">
        <h3 className="text-sm font-semibold uppercase tracking-wider text-zinc-300">
          2. Create Encrypted Note
        </h3>

        <div className="grid gap-3 md:grid-cols-3">
          <input
            ref={titleRef}
            type="text"
            value={title}
            onChange={(e) => setTitle(e.target.value)}
            placeholder="Note title (encrypted on disk)..."
            className="md:col-span-2 rounded-xl border border-zinc-800/80 bg-black px-3.5 py-2.5 text-sm text-white focus:border-cyan-500 focus:outline-none"
          />
          <Select
            value={category}
            onChange={(e) => setCategory(e.target.value)}
            className="rounded-xl border border-zinc-800/80 bg-black px-3.5 py-2.5 text-sm text-zinc-200 focus:border-cyan-500 focus:outline-none"
          >
            <option value="Recovery">Recovery / Seed Phrase</option>
            <option value="Credentials">Credentials / API Keys</option>
            <option value="Private">Private Note</option>
          </Select>
        </div>

        <textarea
          rows={4}
          value={content}
          onChange={(e) => setContent(e.target.value)}
          placeholder="Sensitive content..."
          className="w-full rounded-xl border border-zinc-800/80 bg-black p-3.5 font-mono text-xs text-zinc-200 focus:border-cyan-500 focus:outline-none"
        />

        <ItemAttachmentsEditor attachments={attachments} onChange={setAttachments} />

        <div className="flex justify-end border-t border-zinc-800/60 pt-3">
          <button
            type="submit"
            disabled={busy || !selectedKeyId}
            className="inline-flex items-center gap-2 rounded-xl bg-linear-to-r from-cyan-400 to-indigo-500 px-5 py-2.5 text-xs font-semibold text-black hover:brightness-110 disabled:opacity-40"
          >
            <Plus className="h-4 w-4" />
            Encrypt &amp; Save Note
          </button>
        </div>
        {error && <p className="text-xs text-rose-300">{error}</p>}
      </form>
      </Modal>
      )}

      {/* Notes List */}
      <section className="space-y-3">
        <h3 className="text-sm font-semibold uppercase tracking-wider text-zinc-400">
          Stored Encrypted Notes ({metadata.length})
        </h3>

        {metadata.length === 0 ? (
          <div className="rounded-2xl border border-dashed border-zinc-800/80 bg-zinc-950/50 p-10 text-center text-sm text-zinc-500">
            No encrypted notes stored yet.
          </div>
        ) : (
          metadata.map((m) => {
            const dec = unlockedNotes[m.id];
            const keyLabel = keys.find((k) => k.id === m.keyId)?.label ?? m.keyId;
            return (
              <div
                key={m.id}
                className="space-y-3 rounded-2xl border border-zinc-800/80 bg-[#09090d] p-5 shadow-lg"
              >
                <div className="flex items-start justify-between gap-3">
                  <div className="flex items-center gap-3">
                    <div className="flex h-9 w-9 items-center justify-center rounded-lg bg-cyan-500/10 text-cyan-400">
                      <StickyNote className="h-4 w-4" />
                    </div>
                    <div>
                      <p className="text-sm font-semibold text-white">
                        {dec ? dec.title : `Encrypted Note #${m.id}`}
                      </p>
                      <p className="text-xs text-zinc-500">
                        Key: {keyLabel}
                        {dec ? ` \u2022 ${dec.category}` : " \u2022 Metadata & content encrypted"}
                      </p>
                    </div>
                  </div>
                </div>

                {dec && (
                  <pre
                    className={`whitespace-pre-wrap wrap-break-word rounded-xl border border-zinc-800/80 bg-black p-4 font-mono text-xs text-cyan-200 transition-[filter] duration-150 ${
                      privacyBlur ? "blur-md select-none" : ""
                    }`}
                  >
                    {dec.content}
                  </pre>
                )}
                {dec && dec.attachments && dec.attachments.length > 0 && (
                  <ItemAttachmentsList attachments={dec.attachments} blurred={privacyBlur} />
                )}

                <div className="flex flex-wrap justify-end gap-2 border-t border-zinc-800/60 pt-3">
                  {dec ? (
                    <button
                      type="button"
                      onClick={() => {
                        void copy(dec.id, dec.content);
                        void api.logSecretCopy("note", dec.id, dec.title);
                      }}
                      className="inline-flex items-center gap-1.5 rounded-lg border border-zinc-800 bg-zinc-900 px-3 py-1.5 text-xs text-zinc-200 hover:bg-zinc-800"
                    >
                      {copiedId === dec.id ? (
                        <>
                          <Check className="h-3.5 w-3.5 text-emerald-400" />
                          {remaining > 0 ? `Copied (${remaining}s)` : "Copied"}
                        </>
                      ) : (
                        <>
                          <Copy className="h-3.5 w-3.5 text-cyan-400" />
                          Copy Content
                        </>
                      )}
                    </button>
                  ) : (
                    <button
                      type="button"
                      disabled={busy}
                      onClick={() => void handleUnlockNote(m)}
                      className="inline-flex items-center gap-1.5 rounded-lg border border-zinc-800 bg-zinc-900 px-3 py-1.5 text-xs font-medium text-cyan-300 hover:border-cyan-500/50"
                    >
                      <Unlock className="h-3.5 w-3.5" />
                      Decrypt Note
                    </button>
                  )}
                  {dec && (
                    <ShareItemButton
                      kind="note"
                      label={dec.title}
                      itemId={dec.id}
                      data={{ title: dec.title, category: dec.category, content: dec.content }}
                    />
                  )}
                  <DecoyToggle
                    controls={decoys.controls}
                    isDecoy={decoys.isDecoy(m.id)}
                    onToggle={() => void decoys.toggle(m.id).catch((err) => setError(String(err)))}
                  />
                  <button
                    type="button"
                    onClick={() => void prot.toggle(m.id).catch((err) => setError(String(err)))}
                    title={prot.isProtected(m.id) ? "Sensitive: asks for the master passphrase to reveal. Click to remove." : "Mark as sensitive: ask for the master passphrase to reveal"}
                    aria-pressed={prot.isProtected(m.id)}
                    className={`inline-flex items-center gap-1.5 rounded-lg border px-3 py-1.5 text-xs ${
                      prot.isProtected(m.id)
                        ? "border-amber-500/40 bg-amber-500/10 text-amber-300"
                        : "border-zinc-800 bg-zinc-900 text-zinc-400 hover:border-amber-500/40 hover:text-amber-300"
                    }`}
                  >
                    <ShieldAlert className="h-3.5 w-3.5" />
                    {prot.isProtected(m.id) ? "Sensitive" : "Protect"}
                  </button>
                  <button
                    type="button"
                    onClick={() => void handleDeleteNote(m.id)}
                    className="inline-flex items-center rounded-lg border border-rose-500/30 bg-rose-500/10 p-1.5 text-rose-300 hover:bg-rose-500/20"
                    title="Delete note"
                  >
                    <Trash2 className="h-4 w-4" />
                  </button>
                </div>
              </div>
            );
          })
        )}
      </section>

      <ConfirmClearModal
        open={confirmClear}
        title="Clear Encrypted Secure Notes"
        description="This will permanently delete all encrypted notes, seed phrases, and recovery records from the active profile. Your PQC keypairs will remain intact."
        itemCount={metadata.length}
        busy={busy}
        onCancel={() => setConfirmClear(false)}
        onConfirm={() => void handleClearVault()}
      />
    </div>
  );
}
