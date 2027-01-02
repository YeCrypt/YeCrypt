import Select from "../components/Select";
import { useEffect, useMemo, useRef, useState } from "react";
import { open, save } from "@tauri-apps/plugin-dialog";
import {
  Check,
  Copy,
  Download,
  FilePenLine,
  FolderSearch,
  KeyRound,
  Loader2,
  Lock,
  Pencil,
  Plus,
  Search,
  ShieldAlert,
  Trash2,
  Unlock,
} from "lucide-react";
import { useClipboardAutoClear } from "../lib/clipboard";
import { useVaultSession } from "../lib/session";
import { trackTask } from "../lib/bgTasks";
import { api, formatBytes } from "../lib/tauri";
import { Modal } from "../components/Modal";
import { ConfirmClearModal } from "../components/ConfirmClearModal";
import { useMasterConfirm } from "../components/MasterConfirm";
import { takeEnvDraft } from "../lib/envDraft";
import { useProtectedItems } from "../lib/protectedItems";
import { useDecoys } from "../lib/decoys";
import { DecoyToggle } from "../components/DecoyToggle";
import { ShareItemButton } from "../components/ShareItemButton";
import { useAutoDismiss } from "../lib/useAutoDismiss";
import type {
  DecryptedEnvEntry,
  EnvEntryMetadata,
  EnvScanItem,
  KeyPairSummary,
} from "../types/crypto";

const ENVIRONMENTS = ["Production", "Staging", "Development", "Local", "Test"];

function parseEnvVars(content: string): Array<{ key: string; value: string }> {
  const vars: Array<{ key: string; value: string }> = [];
  for (const line of content.split(/\r?\n/)) {
    const trimmed = line.trim();
    if (!trimmed || trimmed.startsWith("#")) continue;
    const cleaned = trimmed.startsWith("export ") ? trimmed.slice(7) : trimmed;
    const eqIdx = cleaned.indexOf("=");
    if (eqIdx <= 0) continue;
    vars.push({
      key: cleaned.slice(0, eqIdx).trim(),
      value: cleaned.slice(eqIdx + 1).trim(),
    });
  }
  return vars;
}

const ACTION_BTN =
  "inline-flex items-center gap-1.5 rounded-lg border border-zinc-800 bg-zinc-900 px-3 py-1.5 text-xs text-zinc-400 hover:border-cyan-500/40 hover:text-cyan-300";

export function EnvVaultPage() {
  const [keys, setKeys] = useState<KeyPairSummary[]>([]);
  const [selectedKeyId, setSelectedKeyId] = useState("");
  const [keyPassphrase, setKeyPassphrase] = useState("");
  const [entryPassphrase, setEntryPassphrase] = useState("");

  const [metadata, setMetadata] = useState<EnvEntryMetadata[]>([]);
  const [unlocked, setUnlocked] = useState<Record<string, DecryptedEnvEntry>>({});
  const [scanResults, setScanResults] = useState<EnvScanItem[]>([]);
  const [shredScannedOriginal, setShredScannedOriginal] = useState(false);

  const [showForm, setShowForm] = useState(false);
  const [editingId, setEditingId] = useState<string | null>(null);
  const [renamingId, setRenamingId] = useState<string | null>(null);
  const [renameValue, setRenameValue] = useState("");
  const [projectName, setProjectName] = useState("");
  const [environment, setEnvironment] = useState("Production");
  const [sourcePath, setSourcePath] = useState("");
  const [content, setContent] = useState("");

  const [search, setSearch] = useState("");
  const [busy, setBusy] = useState(false);
  const [confirmClear, setConfirmClear] = useState(false);
  const confirmMaster = useMasterConfirm();
  const prot = useProtectedItems("env");
  const decoys = useDecoys("env");
  const [error, setError] = useState<string | null>(null);
  const [notice, setNotice] = useState<string | null>(null);

  useAutoDismiss(error, () => setError(null), 6000);
  useAutoDismiss(notice, () => setNotice(null), 5000);

  const { copiedId, remaining, copy } = useClipboardAutoClear("env");
  const { getKeyPassphrase, isKeyUnlocked, rememberKeyPassphrase, privacyBlur } =
    useVaultSession();

  const loadAll = async () => {
    try {
      const [kList, mList] = await Promise.all([
        api.listKeys(),
        api.listEnvMetadata(),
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

  // Secrets sent over by the Code Scanner arrive as a draft to review and encrypt.
  useEffect(() => {
    const draft = takeEnvDraft();
    if (!draft) return;
    setProjectName(draft.projectName);
    setContent(draft.lines.join("\n"));
    setShowForm(true);
    setNotice(`Loaded ${draft.lines.length} secret(s) from the Code Scanner into the draft. Review it, then Encrypt & Save.`);
  }, []);

  useEffect(() => {
    const onPanic = () => {
      setUnlocked({});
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
    setProjectName("");
    setEnvironment("Production");
    setSourcePath("");
    setContent("");
  };

  const handleScanFolder = async () => {
    setError(null);
    const chosen = await open({
      directory: true,
      multiple: false,
      title: "Select Project Root Folder to Scan for .env Files",
    });
    if (!chosen || Array.isArray(chosen)) return;
    setBusy(true);
    try {
      const found = await api.scanEnvFiles(chosen);
      setScanResults(found);
      if (found.length === 0) {
        setNotice("No .env files found in the selected folder.");
      }
    } catch (err) {
      setError(String(err));
    } finally {
      setBusy(false);
    }
  };

  const handleImportScanned = async (item: EnvScanItem) => {
    setError(null);
    if (!selectedKeyId) {
      setError("Create or select an ML-KEM-1024 keypair in PQC Key Vault first.");
      return;
    }
    setBusy(true);
    try {
      await api.importEnvFile({
        keyId: selectedKeyId,
        entryPassphrase,
        filePath: item.path,
        projectName: item.projectName,
        environment: item.environment,
        shredSource: shredScannedOriginal,
      });
      setScanResults((prev) => prev.filter((x) => x.path !== item.path));
      setNotice(
        `Imported "${item.projectName} (${item.environment})" into Env Vault${
          shredScannedOriginal ? " and shredded original .env (3-pass)." : "."
        }`
      );
      await loadAll();
    } catch (err) {
      setError(String(err));
    } finally {
      setBusy(false);
    }
  };

  const handleSave = async (e: React.FormEvent) => {
    e.preventDefault();
    setError(null);
    if (!selectedKeyId) {
      setError("Create or select an ML-KEM-1024 keypair in PQC Key Vault first.");
      return;
    }
    if (!projectName.trim() || !content.trim()) {
      setError("Project name and .env content are required.");
      return;
    }
    setBusy(true);
    try {
      const meta = await api.saveEnvEntry({
        keyId: selectedKeyId,
        entryPassphrase,
        entryId: editingId,
        projectName: projectName.trim(),
        environment,
        sourcePath: sourcePath.trim(),
        content,
      });
      setUnlocked((prev) => ({
        ...prev,
        [meta.id]: {
          id: meta.id,
          keyId: meta.keyId,
          projectName: projectName.trim(),
          environment,
          sourcePath: sourcePath.trim(),
          content,
          createdAt: meta.createdAt,
          updatedAt: meta.updatedAt,
        },
      }));
      resetForm();
      setNotice("Env variables encrypted with ML-KEM-1024 + XChaCha20-Poly1305.");
      await loadAll();
    } catch (err) {
      setError(String(err));
    } finally {
      setBusy(false);
    }
  };

  const handleDecryptOne = async (meta: EnvEntryMetadata) => {
    if (!(await prot.guard(meta.id))) return;
    setError(null);
    const key = keys.find((k) => k.id === meta.keyId) ?? selectedKey;
    if (!key) {
      setError("The PQC key used to encrypt this entry is not in the vault.");
      return;
    }
    const effectiveKeyPass = key.hasPassphrase
      ? getKeyPassphrase(key.id) ?? (keyPassphrase || null)
      : null;

    setBusy(true);
    try {
      const dec = await api.decryptEnvEntry(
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
    }
  };

  const handleUnlockAll = async () => {
    let done = 0;
    setError(null);
    setBusy(true);
    try {
      const next: Record<string, DecryptedEnvEntry> = { ...unlocked };
      await trackTask("Unlocking .env entries", "/env", async () => {
      for (const m of metadata) {
        if (next[m.id] || prot.isProtected(m.id) || decoys.isDecoy(m.id)) continue;
        const key = keys.find((k) => k.id === m.keyId) ?? selectedKey;
        if (!key) continue;
        const effectiveKeyPass = key.hasPassphrase
          ? getKeyPassphrase(key.id) ?? (keyPassphrase || null)
          : null;
        const dec = await api.decryptEnvEntry(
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
      }
      });
      setUnlocked(next);
    } catch (err) {
      setError(String(err));
    } finally {
      if (done > 0) void api.logBulkReveal("env", done);
      setBusy(false);
    }
  };

  const handleExportEnv = async (dec: DecryptedEnvEntry) => {
    const dest = await save({
      title: `Restore .env for ${dec.projectName}`,
      defaultPath: dec.sourcePath || ".env",
    });
    if (!dest) return;
    try {
      await api.exportChecksums(dest, dec.content);
      setNotice(`Restored .env to ${dest}`);
    } catch (err) {
      setError(String(err));
    }
  };

  const handleDelete = async (id: string) => {
    setError(null);
    if (!(await confirmMaster({ title: "Delete this .env entry?", description: "The .env entry moves to the Trash for 30 days, then it is gone for good.", confirmLabel: "Delete" }))) return;
    try {
      await api.deleteEnvEntry(id);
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
    try {
      const removed = await api.clearEnvVault();
      setUnlocked({});
      setConfirmClear(false);
      setNotice(`Cleared ${removed} .env record(s) from the vault.`);
      await loadAll();
    } catch (err) {
      setError(String(err));
    } finally {
      setBusy(false);
    }
  };

  const submitRename = async (dec: DecryptedEnvEntry) => {
    const name = renameValue.trim();
    if (!name) return;
    if (name === dec.projectName) {
      setRenamingId(null);
      return;
    }
    setError(null);
    setBusy(true);
    try {
      const meta = await api.saveEnvEntry({
        keyId: dec.keyId,
        entryPassphrase,
        entryId: dec.id,
        projectName: name,
        environment: dec.environment,
        sourcePath: dec.sourcePath,
        content: dec.content,
      });
      setUnlocked((prev) => ({
        ...prev,
        [dec.id]: { ...dec, projectName: name, updatedAt: meta.updatedAt },
      }));
      setRenamingId(null);
      setNotice(`Renamed to "${name}".`);
      await loadAll();
    } catch (err) {
      setError(String(err));
    } finally {
      setBusy(false);
    }
  };

  const startEdit = (dec: DecryptedEnvEntry) => {
    setEditingId(dec.id);
    setProjectName(dec.projectName);
    setEnvironment(dec.environment || "Production");
    setSourcePath(dec.sourcePath);
    setContent(dec.content);
    setShowForm(true);
  };

  const filteredMetadata = useMemo(() => {
    const q = search.trim().toLowerCase();
    if (!q) return metadata;
    return metadata.filter((m) => {
      const dec = unlocked[m.id];
      if (!dec) return false;
      return (
        dec.projectName.toLowerCase().includes(q) ||
        dec.environment.toLowerCase().includes(q) ||
        dec.content.toLowerCase().includes(q)
      );
    });
  }, [metadata, unlocked, search]);

  return (
    <div className="space-y-6">
      <header className="space-y-3">
        <div>
          <h2 className="flex items-center gap-2.5 text-2xl font-bold tracking-tight text-white">
            <span>Env Variables Vault</span>
          </h2>
          <p className="mt-1 text-sm text-zinc-400">
            Scan projects for exposed .env files and store environment secrets encrypted with ML-KEM-1024 + XChaCha20-Poly1305.
          </p>
        </div>

        <div className="flex w-full flex-wrap items-center gap-2.5">
          <button
            type="button"
            disabled={busy}
            onClick={() => void handleScanFolder()}
            className="inline-flex items-center gap-2 rounded-xl border border-indigo-500/40 bg-indigo-500/10 px-4 py-2 text-xs font-semibold text-indigo-300 transition hover:bg-indigo-500/20 disabled:opacity-40"
          >
            <FolderSearch className="h-3.5 w-3.5" />
            Scan Folder for .env
          </button>
          {metadata.length > 0 && (
            <button
              type="button"
              disabled={busy}
              onClick={() => void handleUnlockAll()}
              className="inline-flex items-center gap-2 rounded-xl border border-cyan-500/40 bg-cyan-500/10 px-4 py-2 text-xs font-semibold text-cyan-300 transition hover:bg-cyan-500/20 disabled:opacity-40"
            >
              <Unlock className="h-3.5 w-3.5" />
              Unlock All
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
            New Project
          </button>
          <button
            type="button"
            disabled={busy || metadata.length === 0}
            onClick={() => setConfirmClear(true)}
            className="ml-auto inline-flex items-center gap-2 rounded-xl border border-rose-500/30 bg-rose-500/10 px-3.5 py-2 text-xs font-semibold text-rose-300 transition hover:bg-rose-500/20 disabled:opacity-40"
          >
            <Trash2 className="h-3.5 w-3.5" />
            Clear Vault
          </button>
        </div>
      </header>

      {busy && (
        <div className="flex items-center gap-3 rounded-2xl border border-cyan-500/35 bg-cyan-500/10 px-4 py-3 text-xs font-medium text-cyan-200">
          <Loader2 className="h-4 w-4 shrink-0 animate-spin text-cyan-400" />
          <span>Processing .env vault operation...</span>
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
            Optional Env Passphrase (2FA)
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

      {/* Scanner Results */}
      {scanResults.length > 0 && (
        <section className="space-y-3 rounded-2xl border border-cyan-500/30 bg-[#09090d] p-5 shadow-xl">
          <div className="flex flex-wrap items-center justify-between gap-3">
            <div>
              <h3 className="text-sm font-semibold uppercase tracking-wider text-cyan-300">
                Discovered .env Files ({scanResults.length})
              </h3>
              <p className="text-xs text-zinc-400">
                Skipped node_modules, target, .git, and dist automatically.
              </p>
            </div>
            <label className="inline-flex cursor-pointer items-center gap-2 rounded-xl border border-zinc-800 bg-black px-3 py-1.5 text-xs text-zinc-300">
              <input
                type="checkbox"
                checked={shredScannedOriginal}
                onChange={(e) => setShredScannedOriginal(e.target.checked)}
                className="h-3.5 w-3.5 accent-rose-500"
              />
              <span>Shred original .env on import (3-Pass)</span>
            </label>
          </div>

          <div className="max-h-72 space-y-2 overflow-y-auto pr-1">
            {scanResults.map((item) => (
              <div
                key={item.path}
                className="flex flex-wrap items-center justify-between gap-3 rounded-xl border border-zinc-800/80 bg-black/70 p-3.5"
              >
                <div className="min-w-0 flex-1 space-y-1">
                  <div className="flex flex-wrap items-center gap-2">
                    <span className="text-xs font-semibold text-white">
                      {item.projectName}
                    </span>
                    <span className="rounded-md border border-cyan-500/30 bg-cyan-500/10 px-2 py-0.5 text-[10px] font-medium text-cyan-300">
                      {item.environment}
                    </span>
                    <span className="font-mono text-[11px] text-zinc-400">
                      {item.varCount} vars &bull; {formatBytes(item.fileSize)}
                    </span>
                    {item.isTemplate && (
                      <span className="rounded-md border border-zinc-700 bg-zinc-900 px-1.5 py-0.5 text-[10px] text-zinc-400">
                        Template
                      </span>
                    )}
                  </div>
                  <p className="truncate font-mono text-[11px] text-zinc-500">
                    {item.path}
                  </p>
                  {item.sensitiveKeys.length > 0 && (
                    <div className="flex flex-wrap gap-1 pt-0.5">
                      {item.sensitiveKeys.map((sk) => (
                        <span
                          key={sk}
                          className="rounded border border-amber-500/30 bg-amber-500/10 px-1.5 py-0.5 font-mono text-[10px] text-amber-300"
                        >
                          {sk}
                        </span>
                      ))}
                    </div>
                  )}
                </div>

                <button
                  type="button"
                  disabled={busy || !selectedKeyId}
                  onClick={() => void handleImportScanned(item)}
                  className="shrink-0 rounded-xl bg-cyan-500 px-3.5 py-1.5 text-xs font-semibold text-black hover:bg-cyan-400 disabled:opacity-40"
                >
                  Import to Vault
                </button>
              </div>
            ))}
          </div>
        </section>
      )}

      {/* New / Edit Form */}
      {showForm && (
      <Modal title={editingId ? "Edit Encrypted .env Project" : "New Encrypted .env Project"} wide onClose={resetForm}>
      <form onSubmit={handleSave} className="space-y-4">
        <div className="grid gap-3 md:grid-cols-3">
          <input
            type="text"
            value={projectName}
            onChange={(e) => setProjectName(e.target.value)}
            placeholder="Project Name (e.g. YeCrypt API)"
            className="rounded-xl border border-zinc-800/80 bg-black px-3.5 py-2.5 text-sm text-white focus:border-cyan-500 focus:outline-none"
          />
          <Select
            value={environment}
            onChange={(e) => setEnvironment(e.target.value)}
            className="rounded-xl border border-zinc-800/80 bg-black px-3.5 py-2.5 text-sm text-zinc-200 focus:border-cyan-500 focus:outline-none"
          >
            {ENVIRONMENTS.map((env) => (
              <option key={env} value={env}>
                {env}
              </option>
            ))}
          </Select>
          <input
            type="text"
            value={sourcePath}
            onChange={(e) => setSourcePath(e.target.value)}
            placeholder="Original path (optional, e.g. D:\App\.env)"
            className="rounded-xl border border-zinc-800/80 bg-black px-3.5 py-2.5 font-mono text-xs text-white focus:border-cyan-500 focus:outline-none"
          />
        </div>

        <EnvSyntaxEditor
          value={content}
          onChange={setContent}
          placeholder={"DATABASE_URL=postgres://...\nSTRIPE_SECRET_KEY=sk_live_...\nJWT_SECRET=..."}
        />

        <div className="flex justify-end">
          <button
            type="submit"
            disabled={busy || !selectedKeyId}
            className="inline-flex items-center gap-2 rounded-xl bg-linear-to-r from-cyan-400 to-indigo-500 px-5 py-2.5 text-xs font-semibold text-black hover:brightness-110 disabled:opacity-40"
          >
            <Plus className="h-4 w-4" />
            {editingId ? "Update Encrypted .env" : "Encrypt & Save .env"}
          </button>
        </div>
        {error && <p className="text-xs text-rose-300">{error}</p>}
      </form>
      </Modal>
      )}

      {/* Search */}
      {metadata.length > 0 && (
        <div className="relative">
          <Search className="pointer-events-none absolute left-3 top-1/2 h-4 w-4 -translate-y-1/2 text-zinc-500" />
          <input
            type="text"
            value={search}
            onChange={(e) => setSearch(e.target.value)}
            placeholder="Search unlocked projects or variable names..."
            className="w-full rounded-xl border border-zinc-800/80 bg-[#09090d] py-2 pl-9 pr-3 text-xs text-white focus:border-cyan-500 focus:outline-none"
          />
        </div>
      )}

      {/* Stored Entries */}
      <section className="space-y-3">
        {metadata.length === 0 ? (
          <div className="rounded-2xl border border-dashed border-zinc-800/80 bg-[#09090d] py-12 text-center text-sm text-zinc-500">
            No encrypted .env projects stored yet. Scan a folder or add one above.
          </div>
        ) : (
          filteredMetadata.map((m) => {
            const dec = unlocked[m.id];
            const keyLabel = keys.find((k) => k.id === m.keyId)?.label ?? m.keyId;
            const parsedVars = dec ? parseEnvVars(dec.content) : [];

            return (
              <div
                key={m.id}
                className="space-y-3 rounded-2xl border border-zinc-800/80 bg-[#09090d] p-5 shadow-lg"
              >
                <div className="flex flex-wrap items-start justify-between gap-3">
                  <div className="flex items-center gap-3">
                    <div className="flex h-10 w-10 items-center justify-center rounded-xl bg-cyan-500/10 text-cyan-400">
                      {dec ? <Unlock className="h-5 w-5" /> : <Lock className="h-5 w-5" />}
                    </div>
                    <div>
                      {dec && renamingId === dec.id ? (
                        <form
                          className="flex items-center gap-1.5"
                          onSubmit={(e) => {
                            e.preventDefault();
                            void submitRename(dec);
                          }}
                        >
                          <input
                            autoFocus
                            value={renameValue}
                            onChange={(e) => setRenameValue(e.target.value)}
                            onKeyDown={(e) => {
                              if (e.key === "Escape") setRenamingId(null);
                            }}
                            className="w-56 rounded-lg border border-cyan-500/40 bg-black px-2.5 py-1 text-sm text-white outline-none"
                            aria-label="Project name"
                          />
                          <button
                            type="submit"
                            disabled={busy || !renameValue.trim()}
                            className="rounded-lg border border-cyan-500/40 bg-cyan-500/10 px-2.5 py-1 text-xs font-medium text-cyan-300 hover:bg-cyan-500/20 disabled:opacity-50"
                          >
                            Save
                          </button>
                          <button
                            type="button"
                            onClick={() => setRenamingId(null)}
                            className="rounded-lg border border-zinc-800 bg-zinc-900 px-2.5 py-1 text-xs text-zinc-300 hover:bg-zinc-800"
                          >
                            Cancel
                          </button>
                        </form>
                      ) : (
                        <p className="text-sm font-semibold text-white">
                          {dec ? `${dec.projectName} (${dec.environment})` : `Encrypted Env #${m.id}`}
                        </p>
                      )}
                      <p className="text-xs text-zinc-500">
                        Key: {keyLabel}
                        {dec
                          ? ` \u2022 ${parsedVars.length} variable(s)`
                          : " \u2022 Variables & project metadata encrypted"}
                      </p>
                    </div>
                  </div>

                  {dec?.sourcePath && (
                    <span className="max-w-xs truncate rounded-lg border border-zinc-800 bg-black px-2.5 py-1 font-mono text-[11px] text-zinc-400">
                      {dec.sourcePath}
                    </span>
                  )}
                </div>

                {dec && (
                  <div className="max-h-64 space-y-1.5 overflow-y-auto rounded-xl border border-zinc-800/80 bg-black/70 p-3">
                    {parsedVars.length > 0 ? (
                      parsedVars.map((v, idx) => (
                        <div
                          key={`${v.key}-${idx}`}
                          className="flex items-center justify-between gap-3 rounded-lg px-2.5 py-1.5 text-xs hover:bg-zinc-900/70"
                        >
                          <div className="flex min-w-0 flex-1 items-center gap-2 font-mono">
                            <span className="shrink-0 font-semibold text-cyan-300">
                              {v.key}
                            </span>
                            <span className="text-zinc-600">=</span>
                            <span
                              className={`truncate text-zinc-300 transition-[filter] duration-150 ${
                                privacyBlur ? "blur-md select-none" : ""
                              }`}
                            >
                              {v.value}
                            </span>
                          </div>
                          <button
                            type="button"
                            onClick={() => {
                              void copy(`var-${dec.id}-${idx}`, v.value);
                              void api.logSecretCopy("env", dec.id, dec.projectName);
                            }}
                            className="shrink-0 rounded-md border border-zinc-800 bg-zinc-900 px-2 py-1 text-[11px] text-zinc-300 hover:border-cyan-500/40"
                            title="Copy variable value"
                          >
                            {copiedId === `var-${dec.id}-${idx}` ? (
                              <Check className="h-3 w-3 text-emerald-400" />
                            ) : (
                              <Copy className="h-3 w-3" />
                            )}
                          </button>
                        </div>
                      ))
                    ) : (
                      <pre
                        className={`whitespace-pre-wrap font-mono text-xs text-zinc-300 transition-[filter] duration-150 ${
                          privacyBlur ? "blur-md select-none" : ""
                        }`}
                      >
                        {dec.content}
                      </pre>
                    )}
                  </div>
                )}

                <div className="flex flex-wrap justify-end gap-2 border-t border-zinc-800/60 pt-3">
                  {dec ? (
                    <>
                      <button
                        type="button"
                        onClick={() => {
                          void copy(`full-${dec.id}`, dec.content);
                          void api.logSecretCopy("env", dec.id, dec.projectName);
                        }}
                        className={ACTION_BTN}
                      >
                        {copiedId === `full-${dec.id}` ? (
                          <>
                            <Check className="h-3.5 w-3.5 text-emerald-400" />
                            {remaining > 0 ? `Copied (${remaining}s)` : "Copied"}
                          </>
                        ) : (
                          <>
                            <Copy className="h-3.5 w-3.5" />
                            Copy Full .env
                          </>
                        )}
                      </button>
                      <button
                        type="button"
                        onClick={() => void handleExportEnv(dec)}
                        className={ACTION_BTN}
                      >
                        <Download className="h-3.5 w-3.5" />
                        Restore .env
                      </button>
                      <button
                        type="button"
                        onClick={() => {
                          setRenamingId(dec.id);
                          setRenameValue(dec.projectName);
                        }}
                        className={ACTION_BTN}
                      >
                        <Pencil className="h-3.5 w-3.5" />
                        Rename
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
                      Unlock Env
                    </button>
                  )}
                  {dec && (
                    <ShareItemButton
                      kind="env"
                      label={dec.projectName}
                      itemId={dec.id}
                      data={{
                        projectName: dec.projectName,
                        environment: dec.environment,
                        sourcePath: dec.sourcePath,
                        content: dec.content,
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

      <ConfirmClearModal
        open={confirmClear}
        title="Clear Env Variables Vault"
        description="This will permanently delete all encrypted .env projects and environment secrets from the active profile. Your PQC keypairs will remain intact."
        itemCount={metadata.length}
        busy={busy}
        onCancel={() => setConfirmClear(false)}
        onConfirm={() => void handleClearVault()}
      />
    </div>
  );
}

function renderEnvLine(line: string, idx: number) {
  const trimmed = line.trimStart();
  if (trimmed.startsWith("#")) {
    return (
      <span key={idx} className="text-zinc-500 italic">
        {line}
      </span>
    );
  }
  const eqIdx = line.indexOf("=");
  if (eqIdx === -1) {
    return (
      <span key={idx} className="text-zinc-300">
        {line}
      </span>
    );
  }
  const rawKey = line.slice(0, eqIdx);
  const val = line.slice(eqIdx + 1);
  const exportMatch = rawKey.match(/^(\s*export\s+)(.*)$/);
  const valTrim = val.trim();
  const isQuoted =
    (valTrim.startsWith('"') && valTrim.endsWith('"')) ||
    (valTrim.startsWith("'") && valTrim.endsWith("'"));
  const isBoolOrNum = /^(true|false|null|\d+(\.\d+)?)$/i.test(valTrim);
  const valClass = isQuoted
    ? "text-emerald-300"
    : isBoolOrNum
      ? "text-amber-300"
      : "text-zinc-200";

  return (
    <span key={idx}>
      {exportMatch ? (
        <>
          <span className="text-purple-400">{exportMatch[1]}</span>
          <span className="font-semibold text-cyan-300">{exportMatch[2]}</span>
        </>
      ) : (
        <span className="font-semibold text-cyan-300">{rawKey}</span>
      )}
      <span className="text-zinc-500">=</span>
      <span className={valClass}>{val}</span>
    </span>
  );
}

function EnvSyntaxEditor({
  value,
  onChange,
  placeholder,
}: {
  value: string;
  onChange: (next: string) => void;
  placeholder?: string;
}) {
  const preRef = useRef<HTMLPreElement>(null);
  const taRef = useRef<HTMLTextAreaElement>(null);

  const syncScroll = () => {
    if (preRef.current && taRef.current) {
      preRef.current.scrollTop = taRef.current.scrollTop;
      preRef.current.scrollLeft = taRef.current.scrollLeft;
    }
  };

  const lines = value.split("\n");

  return (
    <div className="relative h-72 w-full overflow-hidden rounded-xl border border-zinc-800/80 bg-black focus-within:border-cyan-500">
      <pre
        ref={preRef}
        aria-hidden="true"
        className="pointer-events-none absolute inset-0 m-0 overflow-hidden whitespace-pre-wrap wrap-break-word p-3.5 font-mono text-xs leading-5"
      >
        {value ? (
          lines.map((line, i) => (
            <span key={i}>
              {renderEnvLine(line, i)}
              {i < lines.length - 1 ? "\n" : ""}
            </span>
          ))
        ) : (
          <span className="text-zinc-600">{placeholder}</span>
        )}
      </pre>
      <textarea
        ref={taRef}
        value={value}
        onChange={(e) => onChange(e.target.value)}
        onScroll={syncScroll}
        spellCheck={false}
        autoCapitalize="off"
        autoComplete="off"
        autoCorrect="off"
        className="relative z-10 h-full w-full resize-none overflow-auto whitespace-pre-wrap wrap-break-word bg-transparent p-3.5 font-mono text-xs leading-5 text-transparent caret-cyan-400 selection:bg-cyan-500/25 focus:outline-none"
      />
    </div>
  );
}
