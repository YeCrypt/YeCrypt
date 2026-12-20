import Select from "../components/Select";
import { useCallback, useEffect, useState } from "react";
import { open, save } from "@tauri-apps/plugin-dialog";
import {
  Check,
  Copy,
  Download,
  FileUp,
  KeyRound,
  Loader2,
  Pencil,
  Plus,
  ShieldAlert,
  Terminal,
  Trash2,
} from "lucide-react";
import { api, formatBytes } from "../lib/tauri";
import { useVaultSession } from "../lib/session";
import { Modal } from "../components/Modal";
import { useMasterConfirm } from "../components/MasterConfirm";
import { useProtectedItems, type ProtectedKind } from "../lib/protectedItems";
import { useDecoys } from "../lib/decoys";
import { DecoyToggle } from "../components/DecoyToggle";
import { useAutoDismiss } from "../lib/useAutoDismiss";
import type { FileEntryMetadata, KeyPairSummary } from "../types/crypto";

type Tab = "file" | "ssh";

const LIFETIMES = [
  { value: "15", label: "15 minutes" },
  { value: "60", label: "1 hour" },
  { value: "480", label: "8 hours" },
  { value: "0", label: "Until removed" },
];

function daysUntil(date: string): number {
  const end = new Date(`${date}T00:00:00`).getTime();
  const today = new Date();
  today.setHours(0, 0, 0, 0);
  return Math.round((end - today.getTime()) / 86_400_000);
}

function ExpiryBadge({ date }: { date: string | null }) {
  if (!date) return null;
  const left = daysUntil(date);
  const tone =
    left < 0
      ? "border-rose-500/40 bg-rose-500/10 text-rose-300"
      : left <= 30
        ? "border-amber-500/40 bg-amber-500/10 text-amber-300"
        : "border-zinc-700 bg-zinc-900 text-zinc-400";
  const text =
    left < 0
      ? `Expired ${-left} day${left === -1 ? "" : "s"} ago`
      : left === 0
        ? "Expires today"
        : `Expires in ${left} day${left === 1 ? "" : "s"} · ${date}`;
  return <span className={`rounded-md border px-2 py-0.5 text-[10px] font-medium ${tone}`}>{text}</span>;
}

function FilesVaultPage({ tab }: { tab: Tab }) {
  const [keys, setKeys] = useState<KeyPairSummary[]>([]);
  const [selectedKeyId, setSelectedKeyId] = useState("");
  const [keyPassphrase, setKeyPassphrase] = useState("");
  const [entryPassphrase, setEntryPassphrase] = useState("");
  const [entries, setEntries] = useState<FileEntryMetadata[]>([]);

  const [label, setLabel] = useState("");
  const [comment, setComment] = useState("");
  const [expiresAt, setExpiresAt] = useState("");

  const [editingId, setEditingId] = useState<string | null>(null);
  const [showAdd, setShowAdd] = useState(false);
  const [editLabel, setEditLabel] = useState("");
  const [editExpiry, setEditExpiry] = useState("");

  const [lifetime, setLifetime] = useState("60");
  const [confirmEachUse, setConfirmEachUse] = useState(false);
  const [copied, setCopied] = useState<string | null>(null);

  const [busy, setBusy] = useState<string | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [notice, setNotice] = useState<string | null>(null);
  const [agentStatus, setAgentStatus] = useState<Awaited<ReturnType<typeof api.sshAgentStatus>> | null>(null);
  const [gitStatus, setGitStatus] = useState<Awaited<ReturnType<typeof api.getGitIntegrationStatus>> | null>(null);
  useAutoDismiss(error, () => setError(null), 7000);
  useAutoDismiss(notice, () => setNotice(null), 6000);

  const confirmMaster = useMasterConfirm();
  const protFiles = useProtectedItems("attachment" as ProtectedKind);
  const protSsh = useProtectedItems("ssh" as ProtectedKind);
  const decoyFiles = useDecoys("attachment");
  const decoySsh = useDecoys("ssh");
  const prot = tab === "ssh" ? protSsh : protFiles;
  const decoys = tab === "ssh" ? decoySsh : decoyFiles;
  const { getKeyPassphrase, isKeyUnlocked, rememberKeyPassphrase } = useVaultSession();

  const load = useCallback(async () => {
    try {
      const [k, e] = await Promise.all([api.listKeys(), api.listFileEntries()]);
      setKeys(k);
      setEntries(e);
      setSelectedKeyId((cur) => cur || k[0]?.id || "");
      if (tab === "ssh") {
        const [ag, gt] = await Promise.all([
          api.sshAgentStatus().catch(() => null),
          api.getGitIntegrationStatus().catch(() => null),
        ]);
        if (ag) setAgentStatus(ag);
        if (gt) setGitStatus(gt);
      }
    } catch (err) {
      setError(String(err));
    }
  }, [tab]);

  useEffect(() => {
    void load();
  }, [load]);

  const selectedKey = keys.find((k) => k.id === selectedKeyId);
  const shown = entries.filter((e) => e.kind === tab);

  const keyPassFor = (key: KeyPairSummary) =>
    key.hasPassphrase ? (getKeyPassphrase(key.id) ?? (keyPassphrase || null)) : null;

  const resetForm = () => {
    setShowAdd(false);
    setLabel("");
    setComment("");
    setExpiresAt("");
  };

  const requireKey = (): KeyPairSummary | null => {
    if (!selectedKey) {
      setError("Create a PQC key in the Key Vault first.");
      return null;
    }
    if (!label.trim()) {
      setError("Give it a label.");
      return null;
    }
    return selectedKey;
  };

  const run = async (id: string, work: () => Promise<void>) => {
    setError(null);
    setNotice(null);
    setBusy(id);
    try {
      await work();
    } catch (err) {
      setError(String(err));
    } finally {
      setBusy(null);
    }
  };

  const addFile = async () => {
    if (!requireKey()) return;
    const chosen = await open({ multiple: false, title: "Choose the file to store (up to 10 MiB)" });
    if (!chosen || Array.isArray(chosen)) return;
    await run("add", async () => {
      await api.saveFileEntry({
        keyId: selectedKeyId,
        entryPassphrase,
        label,
        expiresAt: expiresAt || null,
        filePath: chosen,
      });
      resetForm();
      setNotice("Encrypted and stored. The original file is untouched; delete it yourself if you no longer need it.");
      await load();
    });
  };

  const generate = async () => {
    if (!requireKey()) return;
    await run("gen", async () => {
      await api.generateSshKey({
        keyId: selectedKeyId,
        entryPassphrase,
        label,
        comment,
        expiresAt: expiresAt || null,
      });
      resetForm();
      setNotice("Ed25519 key generated. The private key never touched the disk.");
      await load();
    });
  };

  const importKey = async () => {
    if (!requireKey()) return;
    const chosen = await open({ multiple: false, title: "Choose an OpenSSH private key file" });
    if (!chosen || Array.isArray(chosen)) return;
    await run("imp", async () => {
      await api.importSshKey({
        keyId: selectedKeyId,
        entryPassphrase,
        label,
        expiresAt: expiresAt || null,
        filePath: chosen,
      });
      resetForm();
      setNotice("Key imported. Delete the original file once you have checked it works.");
      await load();
    });
  };

  const secretArgs = (m: FileEntryMetadata) => {
    const key = keys.find((k) => k.id === m.keyId) ?? selectedKey;
    if (!key) throw new Error("The PQC key used to encrypt this entry is not in the vault.");
    return { key, pass: keyPassFor(key) };
  };

  const saveToDisk = async (m: FileEntryMetadata) => {
    if (!(await prot.guard(m.id))) return;
    // The saved file keeps its original name, which is inside the ciphertext.
    const dest = await save({
      title: m.kind === "ssh" ? "Save the private key" : "Save the decrypted file",
      defaultPath: m.kind === "ssh" ? "id_ed25519" : m.label,
    });
    if (!dest) return;
    await run(m.id, async () => {
      const { key, pass } = secretArgs(m);
      const bytes = await api.exportFileEntry(m.id, key.id, pass, entryPassphrase, dest);
      if (key.hasPassphrase && pass) rememberKeyPassphrase(key.id, pass);
      setNotice(`Saved ${formatBytes(bytes)} to ${dest}.`);
    });
  };

  const addToAgent = async (m: FileEntryMetadata) => {
    if (!(await prot.guard(m.id))) return;
    await run(m.id, async () => {
      const { key, pass } = secretArgs(m);
      const st = await api.sshAgentLoadKey({
        entryId: m.id,
        keyId: key.id,
        keyPassphrase: pass,
        entryPassphrase,
        confirmEachUse,
      });
      if (key.hasPassphrase && pass) rememberKeyPassphrase(key.id, pass);
      setAgentStatus(st);
      setNotice(`"${m.label}" loaded into YeCrypt SSH Agent (${st.pipeName}).`);
    });
  };

  const addToSystemAgent = async (m: FileEntryMetadata) => {
    if (!(await prot.guard(m.id))) return;
    await run(m.id, async () => {
      const { key, pass } = secretArgs(m);
      const minutes = Number(lifetime);
      const message = await api.runSshAgentAdd({
        entryId: m.id,
        keyId: key.id,
        keyPassphrase: pass,
        entryPassphrase,
        lifetimeMinutes: minutes > 0 ? minutes : null,
        confirmEachUse,
      });
      if (key.hasPassphrase && pass) rememberKeyPassphrase(key.id, pass);
      setNotice(message);
    });
  };

  const toggleBuiltInAgent = async () => {
    await run("agent-toggle", async () => {
      const st = agentStatus?.running ? await api.sshAgentStop() : await api.sshAgentStart();
      setAgentStatus(st);
      setNotice(st.running ? `YeCrypt SSH Agent listening on ${st.pipeName}` : "YeCrypt SSH Agent stopped.");
    });
  };

  const setupGitSigning = async (publicKey: string, labelName: string) => {
    await run("git-sign", async () => {
      const st = await api.configureGitSshSigning(publicKey);
      setGitStatus(st);
      setNotice(`Git commit/tag signing configured with "${labelName}" (gpg.format = ssh).`);
    });
  };

  const setupGitCreds = async () => {
    await run("git-cred", async () => {
      const st = await api.configureGitCredentialHelper();
      setGitStatus(st);
      setNotice("Git credential.helper configured to use yec git-credential.");
    });
  };

  const copyPublic = async (m: FileEntryMetadata) => {
    if (!m.publicKey) return;
    await navigator.clipboard.writeText(m.publicKey);
    setCopied(m.id);
    window.setTimeout(() => setCopied((c) => (c === m.id ? null : c)), 2000);
  };

  const startEdit = (m: FileEntryMetadata) => {
    setEditingId(m.id);
    setEditLabel(m.label);
    setEditExpiry(m.expiresAt ?? "");
  };

  const saveEdit = async () => {
    if (!editingId) return;
    await run(editingId, async () => {
      await api.updateFileEntry(editingId, editLabel, editExpiry || null);
      setEditingId(null);
      await load();
    });
  };

  const remove = async (m: FileEntryMetadata) => {
    const ok = await confirmMaster({
      title: m.kind === "ssh" ? "Delete this SSH key?" : "Delete this attachment?",
      description: "It moves to the Trash for 30 days, then it is gone for good.",
      confirmLabel: "Delete",
      danger: true,
    });
    if (!ok) return;
    await run(m.id, async () => {
      await api.deleteFileEntry(m.id);
      setNotice("Moved to the Trash.");
      await load();
    });
  };

  const input =
    "w-full rounded-xl border border-zinc-800/80 bg-black px-3 py-2 text-xs text-white focus:border-cyan-500 focus:outline-none";
  const btn =
    "inline-flex items-center gap-1.5 rounded-lg border border-zinc-800 bg-zinc-900 px-3 py-1.5 text-xs text-zinc-200 hover:border-cyan-500/40 disabled:opacity-50";

  return (
    <div className="space-y-6">
      <header className="space-y-3">
        <div className="min-w-0 flex-1">
        <h1 className="text-2xl font-bold tracking-tight text-white">
          {tab === "ssh" ? "SSH Keys" : "Encrypted Files"}
        </h1>
        <p className="mt-1 text-sm text-zinc-400">
          {tab === "ssh"
            ? "Keep SSH keys in the vault and load them into ssh-agent only when you need them, for a limited time."
            : "Keep a passport scan or a contract inside the vault, with an expiry date that reminds you to renew it."}
        </p>
        </div>
        <button type="button" onClick={() => setShowAdd(true)} className="inline-flex items-center gap-2 rounded-xl bg-linear-to-r from-cyan-400 to-indigo-500 px-4 py-2 text-xs font-semibold text-black hover:brightness-110">
          <Plus className="h-4 w-4" />
          {tab === "ssh" ? "Add SSH Key" : "Store File"}
        </button>
      </header>

      {tab === "ssh" && (
        <section className="space-y-4 rounded-2xl border border-zinc-800/80 bg-[#09090d] p-5">
          <div className="flex flex-wrap items-center justify-between gap-3">
            <div className="flex items-center gap-3">
              <div className="flex h-9 w-9 items-center justify-center rounded-xl border border-cyan-500/30 bg-cyan-500/10 text-cyan-300">
                <Terminal className="h-4 w-4" />
              </div>
              <div>
                <div className="flex items-center gap-2">
                  <h2 className="text-sm font-semibold text-white">Built-in Windows SSH Agent & Git Integration</h2>
                  <span
                    className={`rounded-full border px-2 py-0.5 text-[10px] font-medium ${
                      agentStatus?.running
                        ? "border-emerald-500/40 bg-emerald-500/10 text-emerald-300"
                        : "border-zinc-700 bg-zinc-900 text-zinc-400"
                    }`}
                  >
                    {agentStatus?.running ? "Running" : "Stopped"}
                  </span>
                </div>
                <p className="text-[11px] text-zinc-400">
                  Serves unlocked Ed25519 keys on <code className="text-zinc-300">{agentStatus?.pipeName ?? "\\\\.\\pipe\\openssh-ssh-agent"}</code> without writing private keys to disk.
                </p>
              </div>
            </div>
            <div className="flex flex-wrap items-center gap-2">
              {agentStatus && agentStatus.keys.length > 0 && (
                <button
                  type="button"
                  disabled={busy !== null}
                  onClick={() => void run("unload-all", async () => setAgentStatus(await api.sshAgentUnloadAll()))}
                  className={btn}
                >
                  Unload All ({agentStatus.keys.length})
                </button>
              )}
              <button
                type="button"
                disabled={busy !== null}
                onClick={() => void toggleBuiltInAgent()}
                className={`inline-flex items-center gap-1.5 rounded-xl px-3.5 py-2 text-xs font-semibold transition disabled:opacity-50 ${
                  agentStatus?.running
                    ? "border border-rose-500/40 bg-rose-500/10 text-rose-300 hover:bg-rose-500/20"
                    : "border border-cyan-500/40 bg-cyan-500/15 text-cyan-200 hover:bg-cyan-500/25"
                }`}
              >
                {agentStatus?.running ? "Stop Agent" : "Start SSH Agent"}
              </button>
            </div>
          </div>

          {agentStatus && agentStatus.keys.length > 0 && (
            <div className="space-y-1.5 rounded-xl border border-zinc-800/80 bg-black/50 p-3">
              <p className="text-[10px] font-semibold uppercase tracking-wider text-zinc-500">
                Loaded in RAM ({agentStatus.keys.length})
              </p>
              {agentStatus.keys.map((k) => (
                <div key={k.entryId} className="flex flex-wrap items-center justify-between gap-2 text-xs">
                  <div className="flex items-center gap-2">
                    <span className="font-medium text-zinc-200">{k.label}</span>
                    <span className="font-mono text-[10px] text-zinc-500">{k.fingerprint}</span>
                    {k.confirmEachUse && (
                      <span className="rounded bg-amber-500/15 px-1.5 py-0.5 text-[10px] text-amber-300">
                        Confirm each use
                      </span>
                    )}
                    <span className="text-[10px] text-zinc-500">{k.signCount} sign(s)</span>
                  </div>
                  <button
                    type="button"
                    onClick={() => void run(k.entryId, async () => setAgentStatus(await api.sshAgentUnloadKey(k.entryId)))}
                    className="text-[11px] text-zinc-400 hover:text-rose-300"
                  >
                    Unload
                  </button>
                </div>
              ))}
            </div>
          )}

          {gitStatus?.gitAvailable && (
            <div className="flex flex-wrap items-center justify-between gap-3 rounded-xl border border-zinc-800/80 bg-black/40 px-3.5 py-2.5 text-xs">
              <div className="flex flex-wrap items-center gap-x-4 gap-y-1 text-zinc-400">
                <span>
                  Commit signing:{" "}
                  <strong className={gitStatus.gpgFormat === "ssh" && gitStatus.commitGpgsign === "true" ? "text-emerald-300" : "text-zinc-200"}>
                    {gitStatus.gpgFormat === "ssh" && gitStatus.commitGpgsign === "true" ? "SSH enabled" : "Not configured"}
                  </strong>
                </span>
                <span>
                  Credential helper:{" "}
                  <strong className={gitStatus.credentialHelper?.includes("git-credential") ? "text-emerald-300" : "text-zinc-200"}>
                    {gitStatus.credentialHelper ?? "None"}
                  </strong>
                </span>
              </div>
              <button
                type="button"
                disabled={busy !== null}
                onClick={() => void setupGitCreds()}
                className={btn}
              >
                Enable Git Credential Helper
              </button>
            </div>
          )}
        </section>
      )}

      <section className="grid gap-4 rounded-2xl border border-zinc-800/80 bg-[#09090d] p-5 md:grid-cols-3">
        <div>
          <label className="mb-1.5 block text-xs font-medium text-zinc-400">ML-KEM-1024 keypair</label>
          <Select
            value={selectedKeyId}
            onChange={(e) => setSelectedKeyId(e.target.value)}
            className="w-full rounded-xl border border-zinc-800/80 bg-black px-3 py-2.5 text-xs text-zinc-200"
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
          <label className="mb-1.5 block text-xs font-medium text-zinc-400">Key unlock passphrase</label>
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
              placeholder={selectedKey?.hasPassphrase ? "Passphrase for the PQC key..." : "Key has no passphrase"}
              className={`${input} disabled:opacity-40`}
            />
          )}
        </div>
        <div>
          <label className="mb-1.5 block text-xs font-medium text-zinc-400">Optional entry passphrase</label>
          <input
            type="password"
            value={entryPassphrase}
            onChange={(e) => setEntryPassphrase(e.target.value)}
            placeholder="Extra Argon2id passphrase..."
            className={input}
          />
        </div>
      </section>

      {error && !showAdd && (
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

      {showAdd && (
      <Modal title={tab === "ssh" ? "Add an SSH key" : "Store a file"} wide onClose={() => setShowAdd(false)}>
      <section className="space-y-3">
        <h2 className="text-sm font-semibold text-white">
          {tab === "ssh" ? "Add an SSH key" : "Store a file"}
        </h2>
        <div className={`grid gap-3 ${tab === "ssh" ? "md:grid-cols-3" : "md:grid-cols-2"}`}>
          <div>
            <label className="mb-1.5 block text-xs font-medium text-zinc-400">Label</label>
            <input
              value={label}
              onChange={(e) => setLabel(e.target.value)}
              placeholder={tab === "ssh" ? "GitHub work laptop" : "Passport"}
              className={input}
            />
          </div>
          {tab === "ssh" && (
            <div>
              <label className="mb-1.5 block text-xs font-medium text-zinc-400">Comment (optional)</label>
              <input
                value={comment}
                onChange={(e) => setComment(e.target.value)}
                placeholder="me@laptop"
                className={input}
              />
            </div>
          )}
          <div>
            <label className="mb-1.5 block text-xs font-medium text-zinc-400">
              {tab === "ssh" ? "Rotate by (optional)" : "Expires on (optional)"}
            </label>
            <input
              type="date"
              value={expiresAt}
              onChange={(e) => setExpiresAt(e.target.value)}
              className={`${input} scheme-dark`}
            />
          </div>
        </div>
        <p className="text-[11px] text-zinc-500">
          The label and the date are stored in the clear so the list and the reminders work without
          unlocking anything. The file name and the contents are encrypted
          {tab === "ssh" ? ", and the public key and its fingerprint are shown because they are public." : "."}
        </p>
        <div className="flex flex-wrap gap-2">
          {tab === "file" ? (
            <button
              type="button"
              disabled={busy !== null}
              onClick={() => void addFile()}
              className="inline-flex items-center gap-2 rounded-xl bg-cyan-500 px-4 py-2 text-xs font-semibold text-black hover:bg-cyan-400 disabled:opacity-50"
            >
              {busy === "add" ? <Loader2 className="h-3.5 w-3.5 animate-spin" /> : <FileUp className="h-3.5 w-3.5" />}
              Choose file and encrypt
            </button>
          ) : (
            <>
              <button
                type="button"
                disabled={busy !== null}
                onClick={() => void generate()}
                className="inline-flex items-center gap-2 rounded-xl bg-cyan-500 px-4 py-2 text-xs font-semibold text-black hover:bg-cyan-400 disabled:opacity-50"
              >
                {busy === "gen" ? <Loader2 className="h-3.5 w-3.5 animate-spin" /> : <Plus className="h-3.5 w-3.5" />}
                Generate Ed25519 key
              </button>
              <button
                type="button"
                disabled={busy !== null}
                onClick={() => void importKey()}
                className={btn}
              >
                {busy === "imp" ? <Loader2 className="h-3.5 w-3.5 animate-spin" /> : <FileUp className="h-3.5 w-3.5" />}
                Import a key file
              </button>
            </>
          )}
        </div>
      </section>
      {error && <p className="text-xs text-rose-300">{error}</p>}
      </Modal>
      )}

      {tab === "ssh" && (
        <section className="flex flex-wrap items-center gap-4 rounded-2xl border border-zinc-800/80 bg-[#09090d] px-5 py-3.5">
          <span className="text-xs font-medium text-zinc-300">Loading into ssh-agent</span>
          <div className="w-44">
            <Select
              value={lifetime}
              onChange={(e) => setLifetime(e.target.value)}
              className="w-full rounded-xl border border-zinc-800/80 bg-black px-3 py-1.5 text-xs text-zinc-200"
            >
              {LIFETIMES.map((l) => (
                <option key={l.value} value={l.value}>
                  {l.label}
                </option>
              ))}
            </Select>
          </div>
          <label className="inline-flex cursor-pointer items-center gap-2 text-xs text-zinc-300">
            <input
              type="checkbox"
              checked={confirmEachUse}
              onChange={(e) => setConfirmEachUse(e.target.checked)}
              className="h-3.5 w-3.5 accent-cyan-500"
            />
            Ask before each use
          </label>
          <span className="text-[11px] text-zinc-500">
            Needs the OpenSSH agent running. The key goes to ssh-add through a pipe, never a file.
          </span>
        </section>
      )}

      <section className="space-y-3">
        {shown.length === 0 ? (
          <p className="rounded-2xl border border-dashed border-zinc-800 px-4 py-10 text-center text-xs text-zinc-500">
            {tab === "ssh" ? "No SSH keys stored yet." : "No files stored yet."}
          </p>
        ) : (
          shown.map((m) => (
            <div key={m.id} className="space-y-3 rounded-2xl border border-zinc-800/80 bg-[#09090d] p-4">
              {editingId === m.id ? (
                <div className="flex flex-wrap items-end gap-3">
                  <div className="min-w-48 flex-1">
                    <label className="mb-1.5 block text-xs font-medium text-zinc-400">Label</label>
                    <input value={editLabel} onChange={(e) => setEditLabel(e.target.value)} className={input} />
                  </div>
                  <div>
                    <label className="mb-1.5 block text-xs font-medium text-zinc-400">Date</label>
                    <input
                      type="date"
                      value={editExpiry}
                      onChange={(e) => setEditExpiry(e.target.value)}
                      className={`${input} scheme-dark`}
                    />
                  </div>
                  <button type="button" onClick={() => void saveEdit()} disabled={busy !== null} className={btn}>
                    <Check className="h-3.5 w-3.5 text-emerald-400" /> Save
                  </button>
                  <button type="button" onClick={() => setEditingId(null)} className={btn}>
                    Cancel
                  </button>
                </div>
              ) : (
                <div className="flex flex-wrap items-center gap-2">
                  <p className="text-sm font-semibold text-white">{m.label}</p>
                  <span className="text-[11px] text-zinc-500">
                    {m.kind === "ssh" ? m.algorithm : formatBytes(m.size)} · added{" "}
                    {new Date(m.createdAt).toLocaleDateString()}
                  </span>
                  <ExpiryBadge date={m.expiresAt} />
                </div>
              )}

              {m.kind === "ssh" && m.fingerprint && (
                <div className="space-y-1 rounded-xl border border-zinc-800/80 bg-black/60 p-3">
                  <p className="font-mono text-[11px] text-zinc-300">{m.fingerprint}</p>
                  <p className="break-all font-mono text-[10px] text-zinc-500">{m.publicKey}</p>
                </div>
              )}

              <div className="flex flex-wrap gap-2">
                {m.kind === "ssh" ? (
                  <>
                    <button
                      type="button"
                      disabled={busy !== null}
                      onClick={() => void addToAgent(m)}
                      className="inline-flex items-center gap-1.5 rounded-lg border border-cyan-500/40 bg-cyan-500/10 px-3 py-1.5 text-xs font-medium text-cyan-300 hover:bg-cyan-500/20 disabled:opacity-50"
                    >
                      {busy === m.id ? <Loader2 className="h-3.5 w-3.5 animate-spin" /> : <KeyRound className="h-3.5 w-3.5" />}
                      Load into YeCrypt Agent
                    </button>
                    <button
                      type="button"
                      disabled={busy !== null}
                      onClick={() => void addToSystemAgent(m)}
                      className={btn}
                    >
                      Load into OS ssh-agent
                    </button>
                    {m.publicKey && gitStatus?.gitAvailable && (
                      <button
                        type="button"
                        disabled={busy !== null}
                        onClick={() => void setupGitSigning(m.publicKey!, m.label)}
                        className={btn}
                      >
                        Use for Git Signing
                      </button>
                    )}
                    <button type="button" onClick={() => void copyPublic(m)} className={btn}>
                      {copied === m.id ? <Check className="h-3.5 w-3.5 text-emerald-400" /> : <Copy className="h-3.5 w-3.5 text-cyan-400" />}
                      {copied === m.id ? "Copied" : "Copy public key"}
                    </button>
                    <button type="button" disabled={busy !== null} onClick={() => void saveToDisk(m)} className={btn}>
                      <Download className="h-3.5 w-3.5 text-indigo-400" /> Save private key
                    </button>
                  </>
                ) : (
                  <button
                    type="button"
                    disabled={busy !== null}
                    onClick={() => void saveToDisk(m)}
                    className="inline-flex items-center gap-1.5 rounded-lg border border-cyan-500/40 bg-cyan-500/10 px-3 py-1.5 text-xs font-medium text-cyan-300 hover:bg-cyan-500/20 disabled:opacity-50"
                  >
                    {busy === m.id ? <Loader2 className="h-3.5 w-3.5 animate-spin" /> : <Download className="h-3.5 w-3.5" />}
                    Decrypt and save
                  </button>
                )}
                <button type="button" onClick={() => startEdit(m)} className={btn}>
                  <Pencil className="h-3.5 w-3.5" /> Edit
                </button>
                <DecoyToggle
                  controls={decoys.controls}
                  isDecoy={decoys.isDecoy(m.id)}
                  onToggle={() => void decoys.toggle(m.id).catch((err) => setError(String(err)))}
                />
                <button
                  type="button"
                  onClick={() => void prot.toggle(m.id).catch((err) => setError(String(err)))}
                  aria-pressed={prot.isProtected(m.id)}
                  title={
                    prot.isProtected(m.id)
                      ? "Sensitive: asks for the master passphrase first. Click to remove."
                      : "Mark as sensitive: ask for the master passphrase first"
                  }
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
                  onClick={() => void remove(m)}
                  className="inline-flex items-center gap-1.5 rounded-lg border border-zinc-800 bg-zinc-900 px-3 py-1.5 text-xs text-zinc-400 hover:border-rose-500/40 hover:text-rose-300"
                >
                  <Trash2 className="h-3.5 w-3.5" /> Delete
                </button>
              </div>
            </div>
          ))
        )}
      </section>
    </div>
  );
}

export function FilesPage() {
  return <FilesVaultPage tab="file" />;
}

export function SshKeysPage() {
  return <FilesVaultPage tab="ssh" />;
}
