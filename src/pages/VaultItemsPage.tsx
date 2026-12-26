import Select from "../components/Select";
import { useCallback, useEffect, useMemo, useState } from "react";
import {
  Check,
  Copy,
  CreditCard,
  Eye,
  EyeOff,
  FileBadge2,
  Key,
  Lock,
  Pencil,
  Plus,
  Search,
  Trash2,
  Unlock,
  UserCheck,
  Wallet,
  X,
} from "lucide-react";
import { useAutoDismiss } from "../lib/useAutoDismiss";
import { useClipboardAutoClear } from "../lib/clipboard";
import { useVaultSession } from "../lib/session";
import { api } from "../lib/tauri";
import type {
  DecryptedVaultItem,
  KeyPairSummary,
  VaultItemFields,
  VaultItemKind,
  VaultItemMetadata,
} from "../types/crypto";

const KIND_META: Record<
  VaultItemKind,
  { label: string; short: string; icon: typeof CreditCard; color: string }
> = {
  card: { label: "Credit Cards", short: "Card", icon: CreditCard, color: "text-cyan-400 bg-cyan-500/10" },
  document: { label: "Documents", short: "Document", icon: FileBadge2, color: "text-amber-400 bg-amber-500/10" },
  api_key: { label: "API Keys & Licenses", short: "API Key", icon: Key, color: "text-purple-400 bg-purple-500/10" },
  identity: { label: "Identities", short: "Identity", icon: UserCheck, color: "text-emerald-400 bg-emerald-500/10" },
  crypto_address: { label: "Crypto Addresses", short: "Crypto", icon: Wallet, color: "text-amber-400 bg-amber-500/10" },
  seed_phrase: { label: "Seed Phrases", short: "Seed", icon: Key, color: "text-cyan-400 bg-cyan-500/10" },
  hardware_key: { label: "Hardware Keys", short: "HW Key", icon: Key, color: "text-indigo-400 bg-indigo-500/10" },
};

function defaultFields(kind: VaultItemKind): VaultItemFields {
  switch (kind) {
    case "card":
      return {
        kind: "card",
        holderName: "",
        cardNumber: "",
        expMonth: "",
        expYear: "",
        cvv: "",
        brand: "",
        billingZip: "",
      };
    case "document":
      return {
        kind: "document",
        docType: "passport",
        fullName: "",
        docNumber: "",
        issuingCountry: "",
        issueDate: "",
        expiryDate: "",
      };
    case "api_key":
      return {
        kind: "api_key",
        service: "",
        keyValue: "",
        secretValue: "",
        licenseKey: "",
        endpoint: "",
        environment: "production",
        expiresAt: "",
      };
    case "identity":
      return {
        kind: "identity",
        firstName: "",
        lastName: "",
        email: "",
        phone: "",
        company: "",
        address1: "",
        address2: "",
        city: "",
        state: "",
        postalCode: "",
        country: "",
      };
    case "crypto_address":
      return {
        kind: "crypto_address",
        network: "Bitcoin (BTC)",
        symbol: "BTC",
        address: "",
        memoTag: "",
        walletLabel: "",
        explorerUrl: "",
      };
    case "seed_phrase":
      return {
        kind: "seed_phrase",
        walletName: "",
        chain: "",
        wordCount: 12,
        phrase: "",
        passphrase25: "",
        derivationPath: "",
      };
    case "hardware_key":
      return {
        kind: "hardware_key",
        deviceName: "",
        serialNumber: "",
        pin: "",
        puk: "",
        managementKey: "",
        recoveryCodes: "",
      };
  }
}

export function VaultItemsPage({ mode = "vault" }: { mode?: "vault" | "api_keys" } = {}) {
  const isApiKeysOnly = mode === "api_keys";
  const allowedKinds = useMemo<VaultItemKind[]>(
    () => (isApiKeysOnly ? ["api_key"] : ["card", "document", "identity", "crypto_address"]),
    [isApiKeysOnly]
  );
  const [keys, setKeys] = useState<KeyPairSummary[]>([]);
  const [metaList, setMetaList] = useState<VaultItemMetadata[]>([]);
  const [unlocked, setUnlocked] = useState<Record<string, DecryptedVaultItem>>({});
  const [filterKind, setFilterKind] = useState<VaultItemKind | "all">(isApiKeysOnly ? "api_key" : "all");

  useEffect(() => {
    setFilterKind(isApiKeysOnly ? "api_key" : "all");
  }, [isApiKeysOnly]);
  const [search, setSearch] = useState("");
  const [revealed, setRevealed] = useState<Record<string, boolean>>({});
  const [keyPassInput, setKeyPassInput] = useState("");
  const itemPassInput = "";
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [notice, setNotice] = useState<string | null>(null);

  // Modal state
  const [modalOpen, setModalOpen] = useState(false);
  const [editId, setEditId] = useState<string | null>(null);
  const [selectedKeyId, setSelectedKeyId] = useState("");
  const [formTitle, setFormTitle] = useState("");
  const [formCategory, setFormCategory] = useState("");
  const [formNotes, setFormNotes] = useState("");
  const [formPass, setFormPass] = useState("");
  const [formFields, setFormFields] = useState<VaultItemFields>(() => defaultFields("card"));

  useAutoDismiss(error, () => setError(null), 6000);
  useAutoDismiss(notice, () => setNotice(null), 4000);

  const { copiedId, remaining, copy } = useClipboardAutoClear("password");
  const { getKeyPassphrase, rememberKeyPassphrase, privacyBlur } = useVaultSession();

  const loadAll = useCallback(async () => {
    try {
      const [kList, mList] = await Promise.all([
        api.listKeys(),
        api.listVaultItemMetadata(),
      ]);
      setKeys(kList);
      setMetaList(mList);
      if (kList.length > 0 && !selectedKeyId) {
        setSelectedKeyId(kList[0].id);
      }
    } catch (e) {
      setError(String(e));
    }
  }, [selectedKeyId]);

  useEffect(() => {
    void loadAll();
  }, [loadAll]);

  const consumeClipboardDraft = useCallback(() => {
    try {
      const raw = sessionStorage.getItem("yec_clipboard_guard_draft");
      if (!raw) return;
      sessionStorage.removeItem("yec_clipboard_guard_draft");
      const draft = JSON.parse(raw) as { kind?: string; secret?: string };
      if (!draft.secret) return;
      setFilterKind("api_key");
      setEditId(null);
      setFormTitle(draft.kind ? `${draft.kind}` : "Captured API Key");
      setFormCategory("Clipboard Guard");
      setFormNotes("");
      setFormPass("");
      setFormFields({
        kind: "api_key",
        service: draft.kind ?? "",
        keyValue: draft.secret,
        secretValue: "",
        licenseKey: "",
        endpoint: "",
        environment: "production",
        expiresAt: "",
      });
      if (keys.length > 0 && !selectedKeyId) {
        setSelectedKeyId(keys[0].id);
      }
      setModalOpen(true);
    } catch {
      // ignore malformed draft
    }
  }, [keys, selectedKeyId]);

  useEffect(() => {
    consumeClipboardDraft();
    window.addEventListener("yec:clipboard-guard-draft", consumeClipboardDraft);
    return () => window.removeEventListener("yec:clipboard-guard-draft", consumeClipboardDraft);
  }, [consumeClipboardDraft]);

  const handleUnlockAll = async () => {
    setError(null);
    setBusy(true);
    let count = 0;
    try {
      const keyMap = new Map(keys.map((k) => [k.id, k]));
      const next: Record<string, DecryptedVaultItem> = {};
      for (const m of scopedMetaList) {
        const k = keyMap.get(m.keyId);
        if (!k) continue;
        const kp = k.hasPassphrase ? getKeyPassphrase(k.id) ?? (keyPassInput || null) : null;
        if (k.hasPassphrase && !kp) continue;
        try {
          const dec = await api.decryptVaultItem(m.id, k.id, kp, itemPassInput, true);
          next[m.id] = dec;
          count++;
          if (k.hasPassphrase && kp) {
            rememberKeyPassphrase(k.id, kp);
          }
        } catch {
          // skip items that need a different passphrase
        }
      }
      setUnlocked((prev) => ({ ...prev, ...next }));
      if (count > 0) setNotice(`Unlocked ${count} item(s).`);
      else if (scopedMetaList.length > 0) setError("Could not unlock items. Check key/item passphrase.");
    } finally {
      setBusy(false);
    }
  };

  const handleDecryptOne = async (m: VaultItemMetadata) => {
    const k = keys.find((x) => x.id === m.keyId);
    if (!k) return;
    const kp = k.hasPassphrase ? getKeyPassphrase(k.id) ?? (keyPassInput || null) : null;
    if (k.hasPassphrase && !kp) {
      setError(`Enter the passphrase for key "${k.label}" above first.`);
      return;
    }
    setBusy(true);
    try {
      const dec = await api.decryptVaultItem(m.id, k.id, kp, itemPassInput);
      if (k.hasPassphrase && kp) rememberKeyPassphrase(k.id, kp);
      setUnlocked((prev) => ({ ...prev, [m.id]: dec }));
    } catch (e) {
      setError(String(e));
    } finally {
      setBusy(false);
    }
  };

  const openCreate = (kind: VaultItemKind) => {
    setEditId(null);
    setFormTitle("");
    setFormCategory("");
    setFormNotes("");
    setFormPass("");
    setFormFields(defaultFields(kind));
    if (keys.length > 0 && !selectedKeyId) setSelectedKeyId(keys[0].id);
    setModalOpen(true);
  };

  const openEdit = (item: DecryptedVaultItem) => {
    setEditId(item.id);
    setSelectedKeyId(item.keyId);
    setFormTitle(item.title);
    setFormCategory(item.category);
    setFormNotes(item.notes);
    setFormPass("");
    setFormFields(item.fields);
    setModalOpen(true);
  };

  const handleSave = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!selectedKeyId || !formTitle.trim()) {
      setError("Select a PQC key and enter a title.");
      return;
    }
    setBusy(true);
    setError(null);
    try {
      const saved = await api.saveVaultItem({
        keyId: selectedKeyId,
        itemPassphrase: formPass,
        itemId: editId,
        title: formTitle.trim(),
        category: formCategory.trim(),
        notes: formNotes,
        fields: formFields,
      });
      setUnlocked((prev) => ({ ...prev, [saved.id]: saved }));
      setModalOpen(false);
      setNotice("Vault item saved.");
      await loadAll();
    } catch (err) {
      setError(String(err));
    } finally {
      setBusy(false);
    }
  };

  const handleDelete = async (id: string) => {
    try {
      await api.deleteVaultItem(id);
      setUnlocked((prev) => {
        const copyMap = { ...prev };
        delete copyMap[id];
        return copyMap;
      });
      await loadAll();
      setNotice("Moved to Trash (kept for 30 days).");
    } catch (err) {
      setError(String(err));
    }
  };

  const scopedMetaList = useMemo(
    () => metaList.filter((m) => allowedKinds.includes(m.kind)),
    [metaList, allowedKinds]
  );

  const filteredMeta = useMemo(() => {
    const q = search.trim().toLowerCase();
    return scopedMetaList.filter((m) => {
      if (filterKind !== "all" && m.kind !== filterKind) return false;
      if (!q) return true;
      const dec = unlocked[m.id];
      if (!dec) return m.id.toLowerCase().includes(q);
      return (
        dec.title.toLowerCase().includes(q) ||
        dec.category.toLowerCase().includes(q) ||
        JSON.stringify(dec.fields).toLowerCase().includes(q)
      );
    });
  }, [scopedMetaList, filterKind, search, unlocked]);

  const toggleReveal = (fieldKey: string) =>
    setRevealed((prev) => ({ ...prev, [fieldKey]: !prev[fieldKey] }));

  const renderFieldRow = (id: string, label: string, value: string, secret = false) => {
    if (!value) return null;
    const key = `${id}:${label}`;
    const shown = !secret || (revealed[key] && !privacyBlur);
    const copied = copiedId === key;
    return (
      <div key={key} className="flex items-center justify-between gap-2 rounded-lg bg-black/40 px-2.5 py-1.5 text-xs">
        <span className="text-zinc-400">{label}</span>
        <div className="flex items-center gap-1.5 min-w-0">
          <span className={`truncate font-mono text-zinc-200 ${!shown ? "blur-sm select-none" : ""}`}>
            {shown ? value : "••••••••••••"}
          </span>
          {secret && (
            <button
              type="button"
              onClick={() => toggleReveal(key)}
              className="p-1 text-zinc-400 hover:text-white"
              title={shown ? "Hide" : "Reveal"}
            >
              {shown ? <EyeOff className="h-3.5 w-3.5" /> : <Eye className="h-3.5 w-3.5" />}
            </button>
          )}
          <button
            type="button"
            onClick={() => void copy(key, value)}
            className="p-1 text-zinc-400 hover:text-cyan-300"
            title="Copy"
          >
            {copied ? <Check className="h-3.5 w-3.5 text-emerald-400" /> : <Copy className="h-3.5 w-3.5" />}
          </button>
        </div>
      </div>
    );
  };

  return (
    <div className="mx-auto max-w-6xl space-y-6">
      <header className="flex flex-wrap items-center justify-between gap-4">
        <div>
          <h1 className="text-2xl font-bold text-white">
            {isApiKeysOnly ? "API Keys Vault" : "Cards & IDs Vault"}
          </h1>
          <p className="mt-1 text-sm text-zinc-400">
            {isApiKeysOnly
              ? "Store API keys, tokens, secrets, and software licenses with post-quantum encryption."
              : "Store Credit Cards, Documents (Passport / ID), Identities, and Crypto Addresses with post-quantum encryption."}
          </p>
        </div>
        <div className="flex flex-wrap items-center gap-2">
          {allowedKinds.map((k) => {
            const meta = KIND_META[k];
            const Icon = meta.icon;
            return (
              <button
                key={k}
                type="button"
                onClick={() => openCreate(k)}
                disabled={keys.length === 0}
                className="inline-flex items-center gap-1.5 rounded-xl border border-zinc-800 bg-[#0d0d14] px-3 py-2 text-xs font-medium text-zinc-200 hover:border-cyan-500/50 disabled:opacity-40"
              >
                <Plus className="h-3.5 w-3.5 text-cyan-400" />
                <Icon className="h-3.5 w-3.5" />
                {meta.short}
              </button>
            );
          })}
        </div>
      </header>

      {keys.length === 0 && (
        <div className="rounded-xl border border-amber-500/30 bg-amber-500/10 px-4 py-3 text-xs text-amber-200">
          Create a Post-Quantum Key in the Key Vault first before saving structured items.
        </div>
      )}

      {error && (
        <div className="rounded-xl border border-rose-500/30 bg-rose-500/10 px-4 py-2.5 text-xs text-rose-300">
          {error}
        </div>
      )}
      {notice && (
        <div className="rounded-xl border border-emerald-500/30 bg-emerald-500/10 px-4 py-2.5 text-xs text-emerald-300">
          {notice}
          {remaining !== null && ` · Clipboard clears in ${remaining}s`}
        </div>
      )}

      {/* Filter & Unlock bar */}
      <div className="flex flex-wrap items-center justify-between gap-3 rounded-2xl border border-zinc-800/80 bg-[#09090d] p-3">
        <div className="flex flex-wrap items-center gap-1">
          {!isApiKeysOnly && (
            <button
              type="button"
              onClick={() => setFilterKind("all")}
              className={`rounded-lg px-3 py-1.5 text-xs font-medium ${
                filterKind === "all" ? "bg-cyan-500/15 text-cyan-300" : "text-zinc-400 hover:text-zinc-200"
              }`}
            >
              All ({scopedMetaList.length})
            </button>
          )}
          {allowedKinds.map((k) => {
            const count = scopedMetaList.filter((m) => m.kind === k).length;
            return (
              <button
                key={k}
                type="button"
                onClick={() => setFilterKind(k)}
                className={`rounded-lg px-3 py-1.5 text-xs font-medium ${
                  filterKind === k ? "bg-cyan-500/15 text-cyan-300" : "text-zinc-400 hover:text-zinc-200"
                }`}
              >
                {KIND_META[k].label} ({count})
              </button>
            );
          })}
        </div>

        <div className="flex flex-wrap items-center gap-2">
          <div className="flex items-center gap-2 rounded-xl border border-zinc-800 bg-black px-3 py-1.5">
            <Search className="h-3.5 w-3.5 text-zinc-500" />
            <input
              value={search}
              onChange={(e) => setSearch(e.target.value)}
              placeholder="Filter items..."
              className="w-40 bg-transparent text-xs text-white placeholder-zinc-500 focus:outline-none"
            />
          </div>
          <input
            type="password"
            value={keyPassInput}
            onChange={(e) => setKeyPassInput(e.target.value)}
            placeholder="Key passphrase (if set)"
            className="w-44 rounded-xl border border-zinc-800 bg-black px-3 py-1.5 text-xs text-white placeholder-zinc-500 focus:outline-none"
          />
          <button
            type="button"
            disabled={busy || scopedMetaList.length === 0}
            onClick={() => void handleUnlockAll()}
            className="inline-flex items-center gap-1.5 rounded-xl bg-cyan-500 px-3 py-1.5 text-xs font-semibold text-black hover:bg-cyan-400 disabled:opacity-40"
          >
            <Unlock className="h-3.5 w-3.5" />
            Unlock All
          </button>
        </div>
      </div>

      {/* Items grid */}
      {filteredMeta.length === 0 ? (
        <div className="rounded-2xl border border-zinc-800/70 bg-[#09090d] p-12 text-center text-sm text-zinc-500">
          No items in this view yet. Use the buttons above to create a Card, Document, API Key, or Identity.
        </div>
      ) : (
        <div className="grid gap-4 md:grid-cols-2">
          {filteredMeta.map((m) => {
            const dec = unlocked[m.id];
            const meta = KIND_META[m.kind];
            const Icon = meta.icon;
            return (
              <div
                key={m.id}
                className="flex flex-col justify-between gap-3 rounded-2xl border border-zinc-800/80 bg-[#09090d] p-4 shadow-lg"
              >
                <div className="flex items-start justify-between gap-3">
                  <div className="flex items-center gap-3">
                    <div className={`flex h-9 w-9 items-center justify-center rounded-xl ${meta.color}`}>
                      <Icon className="h-4 w-4" />
                    </div>
                    <div>
                      <h3 className="text-sm font-semibold text-white">
                        {dec ? dec.title : `${meta.short} (${m.id})`}
                      </h3>
                      <p className="text-[11px] text-zinc-500">
                        {dec?.category ? `${dec.category} · ` : ""}Updated {new Date(m.updatedAt).toLocaleDateString()}
                      </p>
                    </div>
                  </div>
                  <div className="flex items-center gap-1">
                    {dec ? (
                      <button
                        type="button"
                        onClick={() => openEdit(dec)}
                        className="rounded-lg p-1.5 text-zinc-400 hover:bg-zinc-800 hover:text-white"
                        title="Edit"
                      >
                        <Pencil className="h-3.5 w-3.5" />
                      </button>
                    ) : (
                      <button
                        type="button"
                        onClick={() => void handleDecryptOne(m)}
                        className="inline-flex items-center gap-1 rounded-lg border border-zinc-800 bg-zinc-900 px-2.5 py-1 text-xs text-zinc-200 hover:border-cyan-500/40"
                      >
                        <Lock className="h-3 w-3 text-amber-400" />
                        Unlock
                      </button>
                    )}
                    <button
                      type="button"
                      onClick={() => void handleDelete(m.id)}
                      className="rounded-lg p-1.5 text-zinc-500 hover:bg-rose-500/10 hover:text-rose-400"
                      title="Delete"
                    >
                      <Trash2 className="h-3.5 w-3.5" />
                    </button>
                  </div>
                </div>

                {dec && (
                  <div className="space-y-1.5">
                    {dec.fields.kind === "card" && (
                      <>
                        {renderFieldRow(dec.id, "Holder", dec.fields.holderName)}
                        {renderFieldRow(dec.id, "Number", dec.fields.cardNumber, true)}
                        {renderFieldRow(dec.id, "Expiry", dec.fields.expMonth && dec.fields.expYear ? `${dec.fields.expMonth}/${dec.fields.expYear}` : "")}
                        {renderFieldRow(dec.id, "CVV", dec.fields.cvv, true)}
                        {renderFieldRow(dec.id, "Brand", dec.fields.brand)}
                        {renderFieldRow(dec.id, "Billing ZIP", dec.fields.billingZip)}
                      </>
                    )}
                    {dec.fields.kind === "document" && (
                      <>
                        {renderFieldRow(dec.id, "Type", dec.fields.docType)}
                        {renderFieldRow(dec.id, "Full Name", dec.fields.fullName)}
                        {renderFieldRow(dec.id, "Number", dec.fields.docNumber, true)}
                        {renderFieldRow(dec.id, "Country", dec.fields.issuingCountry)}
                        {renderFieldRow(dec.id, "Issued", dec.fields.issueDate)}
                        {renderFieldRow(dec.id, "Expires", dec.fields.expiryDate)}
                      </>
                    )}
                    {dec.fields.kind === "api_key" && (
                      <>
                        {renderFieldRow(dec.id, "Service", dec.fields.service)}
                        {renderFieldRow(dec.id, "API Key", dec.fields.keyValue, true)}
                        {renderFieldRow(dec.id, "Secret", dec.fields.secretValue, true)}
                        {renderFieldRow(dec.id, "License Key", dec.fields.licenseKey, true)}
                        {renderFieldRow(dec.id, "Endpoint", dec.fields.endpoint)}
                        {renderFieldRow(dec.id, "Environment", dec.fields.environment)}
                        {renderFieldRow(dec.id, "Expires", dec.fields.expiresAt)}
                      </>
                    )}
                    {dec.fields.kind === "identity" && (
                      <>
                        {renderFieldRow(dec.id, "Name", `${dec.fields.firstName} ${dec.fields.lastName}`.trim())}
                        {renderFieldRow(dec.id, "Email", dec.fields.email)}
                        {renderFieldRow(dec.id, "Phone", dec.fields.phone)}
                        {renderFieldRow(dec.id, "Company", dec.fields.company)}
                        {renderFieldRow(dec.id, "Address", [dec.fields.address1, dec.fields.address2].filter(Boolean).join(", "))}
                        {renderFieldRow(dec.id, "City / State", [dec.fields.city, dec.fields.state, dec.fields.postalCode].filter(Boolean).join(" "))}
                        {renderFieldRow(dec.id, "Country", dec.fields.country)}
                      </>
                    )}
                    {dec.fields.kind === "crypto_address" && (
                      <>
                        {renderFieldRow(dec.id, "Network", dec.fields.network)}
                        {renderFieldRow(dec.id, "Symbol", dec.fields.symbol)}
                        {renderFieldRow(dec.id, "Address", dec.fields.address)}
                        {renderFieldRow(dec.id, "Memo / Tag", dec.fields.memoTag, true)}
                        {renderFieldRow(dec.id, "Wallet", dec.fields.walletLabel)}
                        {renderFieldRow(dec.id, "Explorer", dec.fields.explorerUrl)}
                      </>
                    )}
                    {dec.notes && (
                      <p className="rounded-lg bg-black/30 px-2.5 py-1.5 text-xs text-zinc-400">
                        {dec.notes}
                      </p>
                    )}
                  </div>
                )}
              </div>
            );
          })}
        </div>
      )}

      {/* Create / Edit Modal */}
      {modalOpen && (
        <div className="fixed inset-0 z-50 flex items-center justify-center bg-black/75 p-4 backdrop-blur-sm">
          <form
            onSubmit={handleSave}
            className="max-h-[90vh] w-full max-w-lg space-y-4 overflow-y-auto rounded-2xl border border-zinc-800 bg-[#09090d] p-6 shadow-2xl"
          >
            <div className="flex items-center justify-between">
              <h2 className="text-base font-semibold text-white">
                {editId ? "Edit" : "New"} {KIND_META[formFields.kind].short}
              </h2>
              <button
                type="button"
                onClick={() => setModalOpen(false)}
                className="rounded-lg p-1 text-zinc-400 hover:text-white"
              >
                <X className="h-4 w-4" />
              </button>
            </div>

            <div className="grid grid-cols-2 gap-3 text-xs">
              <div>
                <label className="mb-1 block text-zinc-400">Title *</label>
                <input
                  required
                  value={formTitle}
                  onChange={(e) => setFormTitle(e.target.value)}
                  placeholder="e.g. Personal Visa / AWS Prod"
                  className="w-full rounded-xl border border-zinc-800 bg-black px-3 py-2 text-white focus:border-cyan-500 focus:outline-none"
                />
              </div>
              <div>
                <label className="mb-1 block text-zinc-400">PQC Key *</label>
                <Select
                  value={selectedKeyId}
                  onChange={(e) => setSelectedKeyId(e.target.value)}
                  className="w-full rounded-xl border border-zinc-800 bg-black px-3 py-2 text-white focus:border-cyan-500 focus:outline-none"
                >
                  {keys.map((k) => (
                    <option key={k.id} value={k.id}>
                      {k.label}
                    </option>
                  ))}
                </Select>
              </div>
            </div>

            {/* Template-specific fields */}
            {formFields.kind === "card" && (
              <div className="grid grid-cols-2 gap-3 text-xs">
                <input
                  value={formFields.holderName}
                  onChange={(e) => setFormFields({ ...formFields, holderName: e.target.value })}
                  placeholder="Cardholder Name"
                  className="col-span-2 rounded-xl border border-zinc-800 bg-black px-3 py-2 text-white focus:border-cyan-500 focus:outline-none"
                />
                <input
                  value={formFields.cardNumber}
                  onChange={(e) => setFormFields({ ...formFields, cardNumber: e.target.value })}
                  placeholder="Card Number"
                  className="col-span-2 rounded-xl border border-zinc-800 bg-black px-3 py-2 font-mono text-white focus:border-cyan-500 focus:outline-none"
                />
                <input
                  value={formFields.expMonth}
                  onChange={(e) => setFormFields({ ...formFields, expMonth: e.target.value })}
                  placeholder="Exp Month (MM)"
                  className="rounded-xl border border-zinc-800 bg-black px-3 py-2 text-white focus:border-cyan-500 focus:outline-none"
                />
                <input
                  value={formFields.expYear}
                  onChange={(e) => setFormFields({ ...formFields, expYear: e.target.value })}
                  placeholder="Exp Year (YYYY)"
                  className="rounded-xl border border-zinc-800 bg-black px-3 py-2 text-white focus:border-cyan-500 focus:outline-none"
                />
                <input
                  value={formFields.cvv}
                  onChange={(e) => setFormFields({ ...formFields, cvv: e.target.value })}
                  placeholder="CVV / CVC"
                  className="rounded-xl border border-zinc-800 bg-black px-3 py-2 font-mono text-white focus:border-cyan-500 focus:outline-none"
                />
                <input
                  value={formFields.brand}
                  onChange={(e) => setFormFields({ ...formFields, brand: e.target.value })}
                  placeholder="Brand (Visa, Mastercard...)"
                  className="rounded-xl border border-zinc-800 bg-black px-3 py-2 text-white focus:border-cyan-500 focus:outline-none"
                />
                <input
                  value={formFields.billingZip}
                  onChange={(e) => setFormFields({ ...formFields, billingZip: e.target.value })}
                  placeholder="Billing ZIP / Postal Code"
                  className="col-span-2 rounded-xl border border-zinc-800 bg-black px-3 py-2 text-white focus:border-cyan-500 focus:outline-none"
                />
              </div>
            )}

            {formFields.kind === "document" && (
              <div className="grid grid-cols-2 gap-3 text-xs">
                <Select
                  value={formFields.docType}
                  onChange={(e) => setFormFields({ ...formFields, docType: e.target.value })}
                  className="rounded-xl border border-zinc-800 bg-black px-3 py-2 text-white focus:border-cyan-500 focus:outline-none"
                >
                  <option value="passport">Passport</option>
                  <option value="drivers_license">Driver&apos;s License</option>
                  <option value="national_id">National ID</option>
                  <option value="tax_id">Tax ID / SSN</option>
                  <option value="other">Other Document</option>
                </Select>
                <input
                  value={formFields.issuingCountry}
                  onChange={(e) => setFormFields({ ...formFields, issuingCountry: e.target.value })}
                  placeholder="Issuing Country"
                  className="rounded-xl border border-zinc-800 bg-black px-3 py-2 text-white focus:border-cyan-500 focus:outline-none"
                />
                <input
                  value={formFields.fullName}
                  onChange={(e) => setFormFields({ ...formFields, fullName: e.target.value })}
                  placeholder="Full Name"
                  className="col-span-2 rounded-xl border border-zinc-800 bg-black px-3 py-2 text-white focus:border-cyan-500 focus:outline-none"
                />
                <input
                  value={formFields.docNumber}
                  onChange={(e) => setFormFields({ ...formFields, docNumber: e.target.value })}
                  placeholder="Document Number"
                  className="col-span-2 rounded-xl border border-zinc-800 bg-black px-3 py-2 font-mono text-white focus:border-cyan-500 focus:outline-none"
                />
                <input
                  value={formFields.issueDate}
                  onChange={(e) => setFormFields({ ...formFields, issueDate: e.target.value })}
                  placeholder="Issue Date (YYYY-MM-DD)"
                  className="rounded-xl border border-zinc-800 bg-black px-3 py-2 text-white focus:border-cyan-500 focus:outline-none"
                />
                <input
                  value={formFields.expiryDate}
                  onChange={(e) => setFormFields({ ...formFields, expiryDate: e.target.value })}
                  placeholder="Expiry Date (YYYY-MM-DD)"
                  className="rounded-xl border border-zinc-800 bg-black px-3 py-2 text-white focus:border-cyan-500 focus:outline-none"
                />
              </div>
            )}

            {formFields.kind === "api_key" && (
              <div className="grid grid-cols-2 gap-3 text-xs">
                <input
                  value={formFields.service}
                  onChange={(e) => setFormFields({ ...formFields, service: e.target.value })}
                  placeholder="Service / Product"
                  className="rounded-xl border border-zinc-800 bg-black px-3 py-2 text-white focus:border-cyan-500 focus:outline-none"
                />
                <input
                  value={formFields.environment}
                  onChange={(e) => setFormFields({ ...formFields, environment: e.target.value })}
                  placeholder="Environment (prod, staging)"
                  className="rounded-xl border border-zinc-800 bg-black px-3 py-2 text-white focus:border-cyan-500 focus:outline-none"
                />
                <input
                  value={formFields.keyValue}
                  onChange={(e) => setFormFields({ ...formFields, keyValue: e.target.value })}
                  placeholder="API Key / Token"
                  className="col-span-2 rounded-xl border border-zinc-800 bg-black px-3 py-2 font-mono text-white focus:border-cyan-500 focus:outline-none"
                />
                <input
                  value={formFields.secretValue}
                  onChange={(e) => setFormFields({ ...formFields, secretValue: e.target.value })}
                  placeholder="Secret Key"
                  className="col-span-2 rounded-xl border border-zinc-800 bg-black px-3 py-2 font-mono text-white focus:border-cyan-500 focus:outline-none"
                />
                <input
                  value={formFields.licenseKey}
                  onChange={(e) => setFormFields({ ...formFields, licenseKey: e.target.value })}
                  placeholder="License Key"
                  className="col-span-2 rounded-xl border border-zinc-800 bg-black px-3 py-2 font-mono text-white focus:border-cyan-500 focus:outline-none"
                />
                <input
                  value={formFields.endpoint}
                  onChange={(e) => setFormFields({ ...formFields, endpoint: e.target.value })}
                  placeholder="Endpoint URL"
                  className="rounded-xl border border-zinc-800 bg-black px-3 py-2 text-white focus:border-cyan-500 focus:outline-none"
                />
                <input
                  value={formFields.expiresAt}
                  onChange={(e) => setFormFields({ ...formFields, expiresAt: e.target.value })}
                  placeholder="Expires At"
                  className="rounded-xl border border-zinc-800 bg-black px-3 py-2 text-white focus:border-cyan-500 focus:outline-none"
                />
              </div>
            )}

            {formFields.kind === "identity" && (
              <div className="grid grid-cols-2 gap-3 text-xs">
                <input
                  value={formFields.firstName}
                  onChange={(e) => setFormFields({ ...formFields, firstName: e.target.value })}
                  placeholder="First Name"
                  className="rounded-xl border border-zinc-800 bg-black px-3 py-2 text-white focus:border-cyan-500 focus:outline-none"
                />
                <input
                  value={formFields.lastName}
                  onChange={(e) => setFormFields({ ...formFields, lastName: e.target.value })}
                  placeholder="Last Name"
                  className="rounded-xl border border-zinc-800 bg-black px-3 py-2 text-white focus:border-cyan-500 focus:outline-none"
                />
                <input
                  value={formFields.email}
                  onChange={(e) => setFormFields({ ...formFields, email: e.target.value })}
                  placeholder="Email"
                  className="rounded-xl border border-zinc-800 bg-black px-3 py-2 text-white focus:border-cyan-500 focus:outline-none"
                />
                <input
                  value={formFields.phone}
                  onChange={(e) => setFormFields({ ...formFields, phone: e.target.value })}
                  placeholder="Phone"
                  className="rounded-xl border border-zinc-800 bg-black px-3 py-2 text-white focus:border-cyan-500 focus:outline-none"
                />
                <input
                  value={formFields.company}
                  onChange={(e) => setFormFields({ ...formFields, company: e.target.value })}
                  placeholder="Company"
                  className="col-span-2 rounded-xl border border-zinc-800 bg-black px-3 py-2 text-white focus:border-cyan-500 focus:outline-none"
                />
                <input
                  value={formFields.address1}
                  onChange={(e) => setFormFields({ ...formFields, address1: e.target.value })}
                  placeholder="Address Line 1"
                  className="col-span-2 rounded-xl border border-zinc-800 bg-black px-3 py-2 text-white focus:border-cyan-500 focus:outline-none"
                />
                <input
                  value={formFields.address2}
                  onChange={(e) => setFormFields({ ...formFields, address2: e.target.value })}
                  placeholder="Address Line 2"
                  className="col-span-2 rounded-xl border border-zinc-800 bg-black px-3 py-2 text-white focus:border-cyan-500 focus:outline-none"
                />
                <input
                  value={formFields.city}
                  onChange={(e) => setFormFields({ ...formFields, city: e.target.value })}
                  placeholder="City"
                  className="rounded-xl border border-zinc-800 bg-black px-3 py-2 text-white focus:border-cyan-500 focus:outline-none"
                />
                <input
                  value={formFields.state}
                  onChange={(e) => setFormFields({ ...formFields, state: e.target.value })}
                  placeholder="State / Province"
                  className="rounded-xl border border-zinc-800 bg-black px-3 py-2 text-white focus:border-cyan-500 focus:outline-none"
                />
                <input
                  value={formFields.postalCode}
                  onChange={(e) => setFormFields({ ...formFields, postalCode: e.target.value })}
                  placeholder="Postal Code / ZIP"
                  className="rounded-xl border border-zinc-800 bg-black px-3 py-2 text-white focus:border-cyan-500 focus:outline-none"
                />
                <input
                  value={formFields.country}
                  onChange={(e) => setFormFields({ ...formFields, country: e.target.value })}
                  placeholder="Country"
                  className="rounded-xl border border-zinc-800 bg-black px-3 py-2 text-white focus:border-cyan-500 focus:outline-none"
                />
              </div>
            )}

            {formFields.kind === "crypto_address" && (
              <div className="grid grid-cols-2 gap-3 text-xs">
                <Select
                  value={formFields.network}
                  onChange={(e) => setFormFields({ ...formFields, network: e.target.value })}
                >
                  <option value="Bitcoin (BTC)">Bitcoin (BTC)</option>
                  <option value="Ethereum / EVM">Ethereum / EVM</option>
                  <option value="Solana (SOL)">Solana (SOL)</option>
                  <option value="BNB Smart Chain (BSC)">BNB Smart Chain (BSC)</option>
                  <option value="Polygon (POL)">Polygon (POL)</option>
                  <option value="Arbitrum / Optimism / Base">Arbitrum / Optimism / Base</option>
                  <option value="TRON (TRC-20)">TRON (TRC-20)</option>
                  <option value="TON">TON</option>
                  <option value="Litecoin (LTC)">Litecoin (LTC)</option>
                  <option value="Monero (XMR)">Monero (XMR)</option>
                  <option value="Ripple (XRP)">Ripple (XRP)</option>
                  <option value="Other">Other</option>
                </Select>
                <input
                  value={formFields.symbol}
                  onChange={(e) => setFormFields({ ...formFields, symbol: e.target.value.toUpperCase() })}
                  placeholder="Token Symbol (BTC, ETH, USDT...)"
                  className="rounded-xl border border-zinc-800 bg-black px-3 py-2 font-mono text-white focus:border-cyan-500 focus:outline-none"
                />
                <input
                  value={formFields.address}
                  onChange={(e) => setFormFields({ ...formFields, address: e.target.value })}
                  placeholder="Public Wallet Address"
                  className="col-span-2 rounded-xl border border-zinc-800 bg-black px-3 py-2 font-mono text-white focus:border-cyan-500 focus:outline-none"
                />
                <input
                  value={formFields.memoTag}
                  onChange={(e) => setFormFields({ ...formFields, memoTag: e.target.value })}
                  placeholder="Memo / Destination Tag (optional)"
                  className="rounded-xl border border-zinc-800 bg-black px-3 py-2 font-mono text-white focus:border-cyan-500 focus:outline-none"
                />
                <input
                  value={formFields.walletLabel}
                  onChange={(e) => setFormFields({ ...formFields, walletLabel: e.target.value })}
                  placeholder="Wallet / Exchange (e.g. Ledger, MetaMask)"
                  className="rounded-xl border border-zinc-800 bg-black px-3 py-2 text-white focus:border-cyan-500 focus:outline-none"
                />
                <input
                  value={formFields.explorerUrl}
                  onChange={(e) => setFormFields({ ...formFields, explorerUrl: e.target.value })}
                  placeholder="Explorer URL (optional)"
                  className="col-span-2 rounded-xl border border-zinc-800 bg-black px-3 py-2 text-white focus:border-cyan-500 focus:outline-none"
                />
              </div>
            )}

            <div className="grid grid-cols-2 gap-3 text-xs">
              <input
                value={formCategory}
                onChange={(e) => setFormCategory(e.target.value)}
                placeholder="Category (optional)"
                className="rounded-xl border border-zinc-800 bg-black px-3 py-2 text-white focus:border-cyan-500 focus:outline-none"
              />
              <input
                type="password"
                value={formPass}
                onChange={(e) => setFormPass(e.target.value)}
                placeholder="Item passphrase (optional)"
                className="rounded-xl border border-zinc-800 bg-black px-3 py-2 text-white focus:border-cyan-500 focus:outline-none"
              />
            </div>

            <textarea
              rows={2}
              value={formNotes}
              onChange={(e) => setFormNotes(e.target.value)}
              placeholder="Notes (optional)"
              className="w-full rounded-xl border border-zinc-800 bg-black px-3 py-2 text-xs text-white focus:border-cyan-500 focus:outline-none"
            />

            <div className="flex justify-end gap-2">
              <button
                type="button"
                onClick={() => setModalOpen(false)}
                className="rounded-xl border border-zinc-800 px-4 py-2 text-xs text-zinc-300 hover:bg-zinc-900"
              >
                Cancel
              </button>
              <button
                type="submit"
                disabled={busy}
                className="rounded-xl bg-cyan-500 px-4 py-2 text-xs font-semibold text-black hover:bg-cyan-400 disabled:opacity-50"
              >
                {busy ? "Saving..." : "Save Item"}
              </button>
            </div>
          </form>
        </div>
      )}
    </div>
  );
}
