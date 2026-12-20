import Select from "../components/Select";
import { useEffect, useMemo, useState } from "react";
import {
  Check,
  Copy,
  Dices,
  ExternalLink,
  Eye,
  FilePenLine,
  EyeOff,
  History,
  KeyRound,
  Loader2,
  Lock,
  Plus,
  Search,
  ShieldAlert,
  Trash2,
  Unlock,
} from "lucide-react";
import { Modal } from "../components/Modal";
import { PasswordGeneratorModal } from "../components/PasswordGeneratorModal";
import { ConfirmClearModal } from "../components/ConfirmClearModal";
import { useMasterConfirm } from "../components/MasterConfirm";
import { useProtectedItems } from "../lib/protectedItems";
import { useDecoys } from "../lib/decoys";
import { DecoyToggle } from "../components/DecoyToggle";
import { ShareItemButton } from "../components/ShareItemButton";
import { ItemAttachmentsEditor, ItemAttachmentsList } from "../components/ItemAttachments";
import { useClipboardAutoClear } from "../lib/clipboard";
import { useVaultSession } from "../lib/session";
import { trackTask } from "../lib/bgTasks";
import { api } from "../lib/tauri";
import { PasswordHistoryModal } from "../components/PasswordHistoryModal";
import { useAutoDismiss } from "../lib/useAutoDismiss";
import type {
  DecryptedPasswordEntry,
  ItemAttachment,
  KeyPairSummary,
  PasswordEntryMetadata,
} from "../types/crypto";

const CATEGORIES = ["All", "Login", "Email", "Finance", "Work", "Crypto", "Server"];

const ACTION_BTN =
  "inline-flex items-center gap-1.5 rounded-lg border border-zinc-800 bg-zinc-900 px-3 py-1.5 text-xs text-zinc-400 hover:border-cyan-500/40 hover:text-cyan-300";

export function PasswordVaultPage() {
  const [keys, setKeys] = useState<KeyPairSummary[]>([]);
  const [selectedKeyId, setSelectedKeyId] = useState("");
  const [keyPassphrase, setKeyPassphrase] = useState("");
  const [entryPassphrase, setEntryPassphrase] = useState("");

  const [metadata, setMetadata] = useState<PasswordEntryMetadata[]>([]);
  const [unlocked, setUnlocked] = useState<Record<string, DecryptedPasswordEntry>>({});
  const [revealedIds, setRevealedIds] = useState<Record<string, boolean>>({});

  const [editingId, setEditingId] = useState<string | null>(null);
  const [showForm, setShowForm] = useState(false);
  const [service, setService] = useState("");
  const [username, setUsername] = useState("");
  const [password, setPassword] = useState("");
  const [showFormPassword, setShowFormPassword] = useState(false);
  const [url, setUrl] = useState("");
  const [category, setCategory] = useState("Login");
  const [notes, setNotes] = useState("");
  const [attachments, setAttachments] = useState<ItemAttachment[]>([]);
  const [genOpen, setGenOpen] = useState(false);

  const [search, setSearch] = useState("");
  const [catFilter, setCatFilter] = useState("All");
  const [busy, setBusy] = useState(false);
  const [busyOp, setBusyOp] = useState<
    "save" | "decrypt" | "unlockAll" | "clear" | null
  >(null);
  const [busyLabel, setBusyLabel] = useState<string | null>(null);
  const [confirmClear, setConfirmClear] = useState(false);
  const confirmMaster = useMasterConfirm();
  const prot = useProtectedItems("password");
  const decoys = useDecoys("password");
  const [historyFor, setHistoryFor] = useState<DecryptedPasswordEntry | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [notice, setNotice] = useState<string | null>(null);

  useAutoDismiss(error, () => setError(null), 6000);
  useAutoDismiss(notice, () => setNotice(null), 4000);

  const { copiedId, remaining, copy } = useClipboardAutoClear("password");
  const { getKeyPassphrase, isKeyUnlocked, rememberKeyPassphrase, privacyBlur } =
    useVaultSession();

  const loadAll = async () => {
    try {
      const [kList, mList] = await Promise.all([
        api.listKeys(),
        api.listPasswordMetadata(),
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
  }, []);

  useEffect(() => {
    const onPanic = () => {
      setUnlocked({});
      setRevealedIds({});
      setKeyPassphrase("");
      setEntryPassphrase("");
    };
    window.addEventListener("yecrypt://panic", onPanic);
    return () => window.removeEventListener("yecrypt://panic", onPanic);
  }, []);

  const selectedKey = keys.find((k) => k.id === selectedKeyId);

  const resetForm = () => {
    setShowForm(false);
    setEditingId(null);
    setService("");
    setUsername("");
    setPassword("");
    setUrl("");
    setCategory("Login");
    setNotes("");
    setAttachments([]);
  };

  const handleSave = async (e: React.FormEvent) => {
    e.preventDefault();
    setError(null);
    if (!selectedKeyId) {
      setError("Create or select an ML-KEM-1024 keypair in PQC Key Vault first.");
      return;
    }
    if (!service.trim() || !password) {
      setError("Service name and password are required.");
      return;
    }
    setBusy(true);
    setBusyOp("save");
    setBusyLabel("Encrypting & saving login...");
    try {
      const meta = await api.savePasswordEntry({
        keyId: selectedKeyId,
        entryPassphrase,
        entryId: editingId,
        service: service.trim(),
        username: username.trim(),
        password,
        url: url.trim(),
        category,
        notes,
        attachments,
      });
      const dec: DecryptedPasswordEntry = {
        id: meta.id,
        keyId: meta.keyId,
        service: service.trim(),
        username: username.trim(),
        password,
        url: url.trim(),
        category,
        notes,
        attachments,
        createdAt: meta.createdAt,
        updatedAt: meta.updatedAt,
      };
      setUnlocked((prev) => ({ ...prev, [meta.id]: dec }));
      resetForm();
      setNotice("Login entry encrypted with ML-KEM-1024 + XChaCha20-Poly1305.");
      await loadAll();
    } catch (err) {
      setError(String(err));
    } finally {
      setBusy(false);
      setBusyOp(null);
      setBusyLabel(null);
    }
  };

  const handleDecryptOne = async (meta: PasswordEntryMetadata) => {
    setError(null);
    if (!(await prot.guard(meta.id))) return;
    const key = keys.find((k) => k.id === meta.keyId) ?? selectedKey;
    if (!key) {
      setError("The PQC key used to encrypt this entry is not in the vault.");
      return;
    }
    const effectiveKeyPass = key.hasPassphrase
      ? getKeyPassphrase(key.id) ?? (keyPassphrase || null)
      : null;

    setBusy(true);
    setBusyOp("decrypt");
    setBusyLabel("Decrypting login entry...");
    try {
      const dec = await api.decryptPasswordEntry(
        meta.id,
        key.id,
        effectiveKeyPass,
        entryPassphrase
      );
      if (key.hasPassphrase && effectiveKeyPass) {
        rememberKeyPassphrase(key.id, effectiveKeyPass);
      }
      setUnlocked((prev) => ({ ...prev, [meta.id]: dec }));
    } catch (err) {
      setError(String(err));
    } finally {
      setBusy(false);
      setBusyOp(null);
      setBusyLabel(null);
    }
  };

  const handleUnlockAll = async () => {
    setError(null);
    setBusy(true);
    setBusyOp("unlockAll");
    const toUnlock = metadata.filter((m) => !unlocked[m.id] && !prot.isProtected(m.id) && !decoys.isDecoy(m.id));
    let done = 0;
    setBusyLabel(`Unlocking ${toUnlock.length} entries...`);
    try {
      const next: Record<string, DecryptedPasswordEntry> = { ...unlocked };
      await trackTask(`Unlocking ${toUnlock.length} passwords`, "/passwords", async () => {
      for (const m of toUnlock) {
        const key = keys.find((k) => k.id === m.keyId) ?? selectedKey;
        if (!key) continue;
        const effectiveKeyPass = key.hasPassphrase
          ? getKeyPassphrase(key.id) ?? (keyPassphrase || null)
          : null;
        const dec = await api.decryptPasswordEntry(
          m.id,
          key.id,
          effectiveKeyPass,
          entryPassphrase,
          true
        );
        if (key.hasPassphrase && effectiveKeyPass) {
          rememberKeyPassphrase(key.id, effectiveKeyPass);
        }
        next[m.id] = dec;
        done += 1;
        if (done % 10 === 0 || done === toUnlock.length) {
          setBusyLabel(`Unlocking entries (${done} / ${toUnlock.length})...`);
        }
      }
      });
      setUnlocked(next);
    } catch (err) {
      setError(String(err));
    } finally {
      if (done > 0) void api.logBulkReveal("password", done);
      setBusy(false);
      setBusyOp(null);
      setBusyLabel(null);
    }
  };

  const handleDelete = async (id: string) => {
    setError(null);
    if (!(await confirmMaster({ title: "Delete this login?", description: "The login moves to the Trash for 30 days, then it is gone for good.", confirmLabel: "Delete" }))) return;
    try {
      await api.deletePasswordEntry(id);
      setUnlocked((prev) => {
        const copyMap = { ...prev };
        delete copyMap[id];
        return copyMap;
      });
      await loadAll();
    } catch (err) {
      setError(String(err));
    }
  };

  const handleClearVault = async () => {
    setError(null);
    setBusy(true);
    setBusyOp("clear");
    setBusyLabel("Clearing Password Vault...");
    try {
      const removed = await api.clearPasswordVault();
      setUnlocked({});
      setConfirmClear(false);
      setNotice(`Cleared ${removed} password record(s) from the vault.`);
      await loadAll();
    } catch (err) {
      setError(String(err));
    } finally {
      setBusy(false);
      setBusyOp(null);
      setBusyLabel(null);
    }
  };

  const startEdit = (dec: DecryptedPasswordEntry) => {
    setShowForm(true);
    setEditingId(dec.id);
    setService(dec.service);
    setUsername(dec.username);
    setPassword(dec.password);
    setUrl(dec.url);
    setCategory(dec.category || "Login");
    setNotes(dec.notes);
    setAttachments(dec.attachments ?? []);
  };

  const filteredMetadata = useMemo(() => {
    const q = search.trim().toLowerCase();
    return metadata.filter((m) => {
      const dec = unlocked[m.id];
      if (!dec) {
        return catFilter === "All" && !q;
      }
      if (catFilter !== "All" && dec.category !== catFilter) return false;
      if (!q) return true;
      return (
        dec.service.toLowerCase().includes(q) ||
        dec.username.toLowerCase().includes(q) ||
        dec.url.toLowerCase().includes(q) ||
        dec.notes.toLowerCase().includes(q)
      );
    });
  }, [metadata, unlocked, search, catFilter]);

  return (
    <div className="space-y-6">
      <header className="space-y-3">
        <div>
          <h2 className="text-2xl font-bold tracking-tight text-white">
            Post-Quantum Password Vault
          </h2>
          <p className="mt-1 text-sm text-zinc-400">
            Store logins encrypted with ML-KEM-1024 + XChaCha20-Poly1305 and included automatically in .yec-backup.
          </p>
        </div>
        <div className="flex w-full flex-wrap items-center gap-2.5">
          {metadata.length > 0 && (
            <button
              type="button"
              disabled={busy}
              onClick={() => void handleUnlockAll()}
              className="inline-flex items-center gap-2 rounded-xl border border-cyan-500/40 bg-cyan-500/10 px-4 py-2 text-xs font-semibold text-cyan-300 transition hover:bg-cyan-500/20 disabled:opacity-40"
            >
              {busyOp === "unlockAll" ? (
                <Loader2 className="h-3.5 w-3.5 animate-spin" />
              ) : (
                <Unlock className="h-3.5 w-3.5" />
              )}
              {busyOp === "unlockAll" ? "Unlocking..." : "Unlock All Entries"}
            </button>
          )}
          <button
            type="button"
            onClick={() => {
              resetForm();
              setShowForm(true);
            }}
            className="inline-flex items-center gap-2 rounded-xl bg-linear-to-r from-cyan-400 to-indigo-500 px-4 py-2 text-xs font-semibold text-black hover:brightness-110"
          >
            <Plus className="h-4 w-4" />
            New Login
          </button>
          <button
            type="button"
            disabled={busy || metadata.length === 0}
            onClick={() => setConfirmClear(true)}
            className="ml-auto inline-flex items-center gap-2 rounded-xl border border-rose-500/30 bg-rose-500/10 px-3.5 py-2 text-xs font-semibold text-rose-300 transition hover:bg-rose-500/20 disabled:opacity-40"
          >
            {busyOp === "clear" ? (
              <Loader2 className="h-3.5 w-3.5 animate-spin" />
            ) : (
              <Trash2 className="h-3.5 w-3.5" />
            )}
            {busyOp === "clear" ? "Clearing..." : "Clear Vault"}
          </button>
        </div>
      </header>

      {busy && (
        <div className="flex items-center gap-3 rounded-2xl border border-cyan-500/35 bg-cyan-500/10 px-4 py-3 text-xs font-medium text-cyan-200">
          <Loader2 className="h-4 w-4 shrink-0 animate-spin text-cyan-400" />
          <span>{busyLabel || "Processing encrypted vault operation..."}</span>
        </div>
      )}

      {/* Vault Key & Passphrase */}
      <section className="grid gap-4 rounded-2xl border border-zinc-800/80 bg-[#09090d] p-5 shadow-xl md:grid-cols-3">
        <div>
          <label className="mb-1.5 block text-xs font-medium text-zinc-400">
            ML-KEM-1024 Keypair
          </label>
          <Select
            value={selectedKeyId}
            onChange={(e) => setSelectedKeyId(e.target.value)}
            className="w-full rounded-xl border border-zinc-800/80 bg-black px-3 py-2.5 text-xs text-zinc-200 focus:border-cyan-500 focus:outline-none"
          >
            {keys.length === 0 && <option value="">-- No PQC keys in vault --</option>}
            {keys.map((k) => (
              <option key={k.id} value={k.id}>
                {k.label} ({k.fingerprintHex.slice(0, 10)}...)
              </option>
            ))}
          </Select>
        </div>

        <div>
          <label className="mb-1.5 block text-xs font-medium text-zinc-400">
            Key Unlock Passphrase
          </label>
          {selectedKey?.hasPassphrase && isKeyUnlocked(selectedKey.id) ? (
            <div className="flex h-9.5 items-center rounded-xl border border-emerald-500/30 bg-emerald-500/10 px-3 text-xs font-medium text-emerald-300">
              Unlocked for session
            </div>
          ) : (
            <input
              type="password"
              value={keyPassphrase}
              onChange={(e) => setKeyPassphrase(e.target.value)}
              disabled={!selectedKey?.hasPassphrase}
              placeholder={
                selectedKey?.hasPassphrase
                  ? "Passphrase for PQC private key..."
                  : "Key has no passphrase"
              }
              className="w-full rounded-xl border border-zinc-800/80 bg-black px-3 py-2 text-xs text-white focus:border-cyan-500 focus:outline-none disabled:opacity-40"
            />
          )}
        </div>

        <div>
          <label className="mb-1.5 block text-xs font-medium text-zinc-400">
            Optional Entry Passphrase (2FA)
          </label>
          <input
            type="password"
            value={entryPassphrase}
            onChange={(e) => setEntryPassphrase(e.target.value)}
            placeholder="Extra Argon2id passphrase..."
            className="w-full rounded-xl border border-zinc-800/80 bg-black px-3 py-2 text-xs text-white focus:border-cyan-500 focus:outline-none"
          />
        </div>
      </section>

      {/* Add / Edit Entry */}
      {showForm && (
      <Modal title={editingId ? "Edit Encrypted Login" : "New Encrypted Login"} wide onClose={resetForm}>
      <form onSubmit={handleSave} className="space-y-4">
        <div className="flex items-center justify-between">
          <h3 className="text-sm font-semibold uppercase tracking-wider text-zinc-300">
            {editingId ? "Edit Encrypted Login" : "New Encrypted Login"}
          </h3>
        </div>

        <div className="grid gap-3 md:grid-cols-3">
          <input
            type="text"
            value={service}
            onChange={(e) => setService(e.target.value)}
            placeholder="Service / App (e.g. Proton Mail)"
            className="rounded-xl border border-zinc-800/80 bg-black px-3.5 py-2.5 text-sm text-white focus:border-cyan-500 focus:outline-none"
          />
          <input
            type="text"
            value={username}
            onChange={(e) => setUsername(e.target.value)}
            placeholder="Username or Email"
            className="rounded-xl border border-zinc-800/80 bg-black px-3.5 py-2.5 text-sm text-white focus:border-cyan-500 focus:outline-none"
          />
          <Select
            value={category}
            onChange={(e) => setCategory(e.target.value)}
            className="rounded-xl border border-zinc-800/80 bg-black px-3.5 py-2.5 text-sm text-zinc-200 focus:border-cyan-500 focus:outline-none"
          >
            {CATEGORIES.filter((c) => c !== "All").map((c) => (
              <option key={c} value={c}>
                {c}
              </option>
            ))}
          </Select>
        </div>

        <div className="grid gap-3 md:grid-cols-2">
          <div className="flex gap-2">
            <div className="relative flex-1">
              <input
                type={showFormPassword ? "text" : "password"}
                value={password}
                onChange={(e) => setPassword(e.target.value)}
                placeholder="Password..."
                className="w-full rounded-xl border border-zinc-800/80 bg-black py-2.5 pl-3.5 pr-10 font-mono text-sm text-white focus:border-cyan-500 focus:outline-none"
              />
              <button
                type="button"
                onClick={() => setShowFormPassword((v) => !v)}
                className="absolute right-2.5 top-1/2 -translate-y-1/2 text-zinc-500 hover:text-zinc-200"
                title={showFormPassword ? "Hide password" : "Show password"}
              >
                {showFormPassword ? (
                  <EyeOff className="h-4 w-4" />
                ) : (
                  <Eye className="h-4 w-4" />
                )}
              </button>
            </div>
            <button
              type="button"
              onClick={() => setGenOpen(true)}
              className="inline-flex items-center gap-1.5 rounded-xl border border-zinc-800 bg-zinc-900 px-3.5 py-2 text-xs font-medium text-cyan-300 hover:border-cyan-500/40"
              title="Generate strong password"
            >
              <Dices className="h-4 w-4" />
              Generate
            </button>
          </div>

          <input
            type="text"
            value={url}
            onChange={(e) => setUrl(e.target.value)}
            placeholder="URL (optional, e.g. https://mail.proton.me)"
            className="rounded-xl border border-zinc-800/80 bg-black px-3.5 py-2.5 text-sm text-white focus:border-cyan-500 focus:outline-none"
          />
        </div>

        <textarea
          rows={2}
          value={notes}
          onChange={(e) => setNotes(e.target.value)}
          placeholder="Optional encrypted notes (backup codes, security questions)..."
          className="w-full resize-none rounded-xl border border-zinc-800/80 bg-black p-3.5 text-xs text-white focus:border-cyan-500 focus:outline-none"
        />

        <ItemAttachmentsEditor attachments={attachments} onChange={setAttachments} />

        <div className="flex justify-end">
          <button
            type="submit"
            disabled={busy || !selectedKeyId}
            className="inline-flex items-center gap-2 rounded-xl bg-linear-to-r from-cyan-400 to-indigo-500 px-5 py-2.5 text-xs font-semibold text-black hover:brightness-110 disabled:opacity-40"
          >
            {busyOp === "save" ? (
              <Loader2 className="h-4 w-4 animate-spin" />
            ) : (
              <Plus className="h-4 w-4" />
            )}
            {busyOp === "save"
              ? "Encrypting..."
              : editingId
                ? "Update Encrypted Login"
                : "Encrypt & Save Login"}
          </button>
        </div>
        {error && <p className="text-xs text-rose-300">{error}</p>}
      </form>
      </Modal>
      )}

      {error && !showForm && (
        <div className="flex items-start gap-3 rounded-2xl border border-rose-500/40 bg-rose-500/10 p-4 text-sm text-rose-200">
          <ShieldAlert className="mt-0.5 h-5 w-5 shrink-0 text-rose-400" />
          <span>{error}</span>
        </div>
      )}

      {notice && (
        <div className="rounded-2xl border border-emerald-500/40 bg-emerald-500/10 p-4 text-sm text-emerald-200">
          {notice}
        </div>
      )}

      {/* Filter */}
      {metadata.length > 0 && (
        <div className="flex flex-wrap items-center gap-3">
          <div className="relative min-w-60 flex-1">
            <Search className="pointer-events-none absolute left-3 top-1/2 h-4 w-4 -translate-y-1/2 text-zinc-500" />
            <input
              type="text"
              value={search}
              onChange={(e) => setSearch(e.target.value)}
              placeholder="Search unlocked logins..."
              className="w-full rounded-xl border border-zinc-800/80 bg-[#09090d] py-2 pl-9 pr-3 text-xs text-white focus:border-cyan-500 focus:outline-none"
            />
          </div>
          <div className="flex flex-wrap gap-1.5">
            {CATEGORIES.map((c) => (
              <button
                key={c}
                type="button"
                onClick={() => setCatFilter(c)}
                className={`rounded-xl px-3 py-1.5 text-xs font-medium transition ${
                  catFilter === c
                    ? "bg-cyan-500/20 text-cyan-300 ring-1 ring-cyan-500/40"
                    : "border border-zinc-800 bg-[#09090d] text-zinc-400 hover:text-white"
                }`}
              >
                {c}
              </button>
            ))}
          </div>
        </div>
      )}

      {/* Saved Entries */}
      <section className="space-y-3">
        {metadata.length === 0 ? (
          <div className="rounded-2xl border border-dashed border-zinc-800/80 bg-[#09090d] py-12 text-center text-sm text-zinc-500">
            No encrypted logins stored yet.
          </div>
        ) : (
          filteredMetadata.map((m) => {
            const dec = unlocked[m.id];
            const keyLabel = keys.find((k) => k.id === m.keyId)?.label ?? m.keyId;
            const isRevealed = Boolean(revealedIds[m.id]) && !privacyBlur;

            return (
              <div
                key={m.id}
                className="space-y-3 rounded-2xl border border-zinc-800/80 bg-[#09090d] p-5 shadow-lg"
              >
                <div className="flex flex-wrap items-start justify-between gap-3">
                  <div className="flex items-center gap-3">
                    <div className="flex h-10 w-10 items-center justify-center rounded-xl bg-indigo-500/10 text-indigo-400">
                      {dec ? <Unlock className="h-5 w-5" /> : <Lock className="h-5 w-5" />}
                    </div>
                    <div>
                      <p className="text-sm font-semibold text-white">
                        {dec ? dec.service : `Encrypted Login #${m.id}`}
                      </p>
                      <p className="text-xs text-zinc-500">
                        Key: {keyLabel}
                        {dec
                          ? ` \u2022 ${dec.category}`
                          : " \u2022 Credentials & URL encrypted"}
                      </p>
                    </div>
                  </div>

                  {dec && dec.url && (
                    <button
                      type="button"
                      onClick={() =>
                        void api
                          .openExternalUrl(dec.url)
                          .catch((err) => setError(String(err)))
                      }
                      title={`Open ${dec.url} in default browser`}
                      className="inline-flex max-w-xs cursor-pointer items-center gap-1.5 truncate rounded-lg border border-zinc-800 bg-black px-2.5 py-1 font-mono text-[11px] text-zinc-300 transition hover:border-cyan-400/50 hover:text-cyan-300"
                    >
                      <ExternalLink className="h-3 w-3 shrink-0 text-cyan-400" />
                      <span className="truncate">{dec.url}</span>
                    </button>
                  )}
                </div>

                {dec && (
                  <div className="grid gap-3 rounded-xl border border-zinc-800/80 bg-black/70 p-4 md:grid-cols-2">
                    <div className="flex items-center justify-between gap-2">
                      <div className="min-w-0">
                        <p className="text-[10px] font-semibold uppercase tracking-wider text-zinc-500">
                          Username / Email
                        </p>
                        <p
                          className={`truncate font-mono text-xs text-zinc-200 transition-[filter] duration-150 ${
                            privacyBlur ? "blur-md select-none" : ""
                          }`}
                        >
                          {dec.username || "—"}
                        </p>
                      </div>
                      {dec.username && (
                        <button
                          type="button"
                          onClick={() => void copy(`user-${dec.id}`, dec.username)}
                          className="shrink-0 rounded-lg border border-zinc-800 bg-zinc-900 px-2.5 py-1.5 text-xs text-zinc-200 hover:bg-zinc-800"
                        >
                          {copiedId === `user-${dec.id}` ? (
                            <Check className="h-3.5 w-3.5 text-emerald-400" />
                          ) : (
                            <Copy className="h-3.5 w-3.5 text-cyan-400" />
                          )}
                        </button>
                      )}
                    </div>

                    <div className="flex items-center justify-between gap-2">
                      <div className="min-w-0">
                        <p className="text-[10px] font-semibold uppercase tracking-wider text-zinc-500">
                          Password
                        </p>
                        <p
                          className={`truncate font-mono text-xs text-cyan-300 transition-[filter] duration-150 ${
                            privacyBlur ? "blur-md select-none" : ""
                          }`}
                        >
                          {isRevealed ? dec.password : "••••••••••••••••"}
                        </p>
                      </div>
                      <div className="flex shrink-0 items-center gap-1.5">
                        <button
                          type="button"
                          onClick={() =>
                            setRevealedIds((prev) => ({
                              ...prev,
                              [dec.id]: !prev[dec.id],
                            }))
                          }
                          className="rounded-lg border border-zinc-800 bg-zinc-900 p-1.5 text-zinc-300 hover:text-white"
                          title={isRevealed ? "Hide password" : "Reveal password"}
                        >
                          {isRevealed ? (
                            <EyeOff className="h-3.5 w-3.5" />
                          ) : (
                            <Eye className="h-3.5 w-3.5" />
                          )}
                        </button>
                        <button
                          type="button"
                          onClick={() => {
                            void copy(`pw-${dec.id}`, dec.password);
                            void api.logSecretCopy("password", dec.id, dec.service);
                          }}
                          className="inline-flex items-center gap-1 rounded-lg border border-zinc-800 bg-zinc-900 px-2.5 py-1.5 text-xs text-zinc-200 hover:bg-zinc-800"
                        >
                          {copiedId === `pw-${dec.id}` ? (
                            <>
                              <Check className="h-3.5 w-3.5 text-emerald-400" />
                              <span>{remaining > 0 ? `${remaining}s` : "Copied"}</span>
                            </>
                          ) : (
                            <>
                              <Copy className="h-3.5 w-3.5 text-cyan-400" />
                              <span>Copy</span>
                            </>
                          )}
                        </button>
                      </div>
                    </div>

                    {dec.notes && (
                      <div className="md:col-span-2">
                        <p className="text-[10px] font-semibold uppercase tracking-wider text-zinc-500">
                          Notes
                        </p>
                        <p
                          className={`mt-0.5 whitespace-pre-wrap text-xs text-zinc-300 transition-[filter] duration-150 ${
                            privacyBlur ? "blur-md select-none" : ""
                          }`}
                        >
                          {dec.notes}
                        </p>
                      </div>
                    )}
                    {dec.attachments && dec.attachments.length > 0 && (
                      <div className="md:col-span-2">
                        <ItemAttachmentsList attachments={dec.attachments} blurred={privacyBlur} />
                      </div>
                    )}
                  </div>
                )}

                <div className="flex flex-wrap justify-end gap-2 border-t border-zinc-800/60 pt-3">
                  {dec ? (
                    <>
                      <button
                        type="button"
                        onClick={() => setHistoryFor(dec)}
                        className={ACTION_BTN}
                      >
                        <History className="h-3.5 w-3.5" /> History
                      </button>
                      <button
                        type="button"
                        onClick={() => startEdit(dec)}
                        className={ACTION_BTN}
                      >
                        <FilePenLine className="h-3.5 w-3.5" />
                        Edit
                      </button>
                    </>
                  ) : (
                    <button
                      type="button"
                      disabled={busy}
                      onClick={() => void handleDecryptOne(m)}
                      className="inline-flex items-center gap-1.5 rounded-lg border border-cyan-500/40 bg-cyan-500/10 px-3 py-1.5 text-xs font-medium text-cyan-300 hover:bg-cyan-500/20"
                    >
                      <KeyRound className="h-3.5 w-3.5" />
                      Unlock Entry
                    </button>
                  )}
                  {dec && (
                    <ShareItemButton
                      kind="password"
                      label={dec.service}
                      itemId={dec.id}
                      data={{
                        service: dec.service,
                        username: dec.username,
                        password: dec.password,
                        url: dec.url,
                        category: dec.category,
                        notes: dec.notes,
                      }}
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
                    onClick={() => void handleDelete(m.id)}
                    className="inline-flex items-center gap-1.5 rounded-lg border border-zinc-800 bg-zinc-900 px-3 py-1.5 text-xs text-zinc-400 hover:border-rose-500/40 hover:text-rose-300"
                  >
                    <Trash2 className="h-3.5 w-3.5" />
                    Delete
                  </button>
                </div>
              </div>
            );
          })
        )}
      </section>

      <PasswordGeneratorModal
        open={genOpen}
        onClose={() => setGenOpen(false)}
        onUseSecret={(s) => setPassword(s)}
      />

      <ConfirmClearModal
        open={confirmClear}
        title="Clear Password Vault"
        description="This will permanently delete all encrypted login records from the Password Vault on the active profile. Your PQC keypairs will remain intact."
        itemCount={metadata.length}
        busy={busy}
        onCancel={() => setConfirmClear(false)}
        onConfirm={() => void handleClearVault()}
      />
      {historyFor && (() => {
        const key = keys.find((k) => k.id === historyFor.keyId) ?? selectedKey;
        const keyPass = key?.hasPassphrase
          ? (key ? getKeyPassphrase(key.id) : null) ?? (keyPassphrase || null)
          : null;
        return (
          <PasswordHistoryModal
            entryId={historyFor.id}
            service={historyFor.service}
            keyId={historyFor.keyId}
            keyPassphrase={keyPass}
            entryPassphrase={entryPassphrase}
            onClose={() => setHistoryFor(null)}
            onChanged={() => {
              // The stored entry changed: drop the decrypted copy so it is read again.
              setUnlocked((prev) => {
                const next = { ...prev };
                delete next[historyFor.id];
                return next;
              });
              void loadAll();
            }}
          />
        );
      })()}
    </div>
  );
}
