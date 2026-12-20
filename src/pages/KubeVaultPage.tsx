import Select from "../components/Select";
import { useCallback, useEffect, useState } from "react";
import { open } from "@tauri-apps/plugin-dialog";
import {
  Check,
  Container,
  Copy,
  FileUp,
  KeyRound,
  Plus,
  ShieldAlert,
  Trash2,
  Unlock,
} from "lucide-react";
import { api } from "../lib/tauri";
import { useVaultSession } from "../lib/session";
import { useMasterConfirm } from "../components/MasterConfirm";
import { useAutoDismiss } from "../lib/useAutoDismiss";
import type { KeyPairSummary } from "../types/crypto";

interface KubeMeta {
  id: string;
  keyId: string;
  createdAt: string;
  updatedAt: string;
}

interface DecryptedKube {
  id: string;
  keyId: string;
  name: string;
  kind: string;
  target: string;
  sourcePath: string;
  content: string;
  createdAt: string;
  updatedAt: string;
}

export function KubeVaultPage() {
  const [keys, setKeys] = useState<KeyPairSummary[]>([]);
  const [selectedKeyId, setSelectedKeyId] = useState("");
  const [keyPassphrase, setKeyPassphrase] = useState("");
  const [entryPassphrase, setEntryPassphrase] = useState("");

  const [items, setItems] = useState<KubeMeta[]>([]);
  const [decrypted, setDecrypted] = useState<Record<string, DecryptedKube>>({});

  const [name, setName] = useState("");
  const [kind, setKind] = useState<"kubeconfig" | "docker">("kubeconfig");
  const [target, setTarget] = useState("");
  const [sourcePath, setSourcePath] = useState("");
  const [content, setContent] = useState("");
  const [shredSource, setShredSource] = useState(false);

  const [copied, setCopied] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [notice, setNotice] = useState<string | null>(null);

  useAutoDismiss(error, () => setError(null), 7000);
  useAutoDismiss(notice, () => setNotice(null), 5000);

  const confirmMaster = useMasterConfirm();
  const { getKeyPassphrase, isKeyUnlocked, rememberKeyPassphrase } = useVaultSession();

  const load = useCallback(async () => {
    try {
      const [k, m] = await Promise.all([api.listKeys(), api.listKubeMetadata()]);
      setKeys(k);
      setItems(m);
      setSelectedKeyId((cur) => cur || k[0]?.id || "");
    } catch (e) {
      setError(String(e));
    }
  }, []);

  useEffect(() => {
    void load();
  }, [load]);

  const selectedKey = keys.find((k) => k.id === selectedKeyId);

  const importDefault = async (targetKind: "kubeconfig" | "docker") => {
    setError(null);
    try {
      const [path, raw] = await api.readDefaultKubeOrDocker(targetKind);
      setKind(targetKind);
      setSourcePath(path);
      setContent(raw);
      if (!name) {
        setName(targetKind === "docker" ? "docker-registries" : "prod-cluster");
      }
      setNotice(`Loaded ${path}. Save it to encrypt and optionally shred the plaintext file.`);
    } catch (e) {
      setError(String(e));
    }
  };

  const importFile = async () => {
    const chosen = await open({
      multiple: false,
      title: "Choose kubeconfig or Docker config.json",
    });
    if (!chosen || Array.isArray(chosen)) return;
    setSourcePath(chosen);
    setNotice(`Selected ${chosen}. Paste or load its contents below.`);
  };

  const saveContext = async () => {
    if (!selectedKeyId) {
      setError("Select an ML-KEM-1024 keypair first.");
      return;
    }
    if (entryPassphrase.length < 4) {
      setError("Entry passphrase must be at least 4 characters.");
      return;
    }
    if (!name.trim() || !content.trim()) {
      setError("Name and context content are required.");
      return;
    }
    setBusy(true);
    setError(null);
    try {
      await api.saveKubeEntry({
        keyId: selectedKeyId,
        entryPassphrase,
        name: name.trim(),
        kind,
        target: target.trim(),
        sourcePath,
        content,
        shredSource,
      });
      setName("");
      setTarget("");
      setSourcePath("");
      setContent("");
      setNotice(
        shredSource
          ? "Encrypted context saved and original plaintext file shredded."
          : "Encrypted context saved."
      );
      await load();
    } catch (e) {
      setError(String(e));
    } finally {
      setBusy(false);
    }
  };

  const decryptItem = async (m: KubeMeta) => {
    if (!entryPassphrase) {
      setError("Enter the entry passphrase first.");
      return;
    }
    const key = keys.find((k) => k.id === m.keyId) ?? selectedKey;
    if (!key) {
      setError("PQC key not found.");
      return;
    }
    const kp = key.hasPassphrase ? keyPassphrase || getKeyPassphrase(key.id) || null : null;
    setBusy(true);
    setError(null);
    try {
      const dec = await api.decryptKubeEntry({
        id: m.id,
        keyId: key.id,
        keyPassphrase: kp,
        entryPassphrase,
      });
      if (key.hasPassphrase && kp) rememberKeyPassphrase(key.id, kp);
      setDecrypted((prev) => ({ ...prev, [m.id]: dec }));
    } catch (e) {
      setError(String(e));
    } finally {
      setBusy(false);
    }
  };

  const removeItem = async (m: KubeMeta) => {
    const ok = await confirmMaster({
      title: "Delete this Kube/Docker context?",
      description: "It moves to the Trash for 30 days.",
      confirmLabel: "Delete",
      danger: true,
    });
    if (!ok) return;
    await api.deleteKubeEntry(m.id);
    setDecrypted((prev) => {
      const next = { ...prev };
      delete next[m.id];
      return next;
    });
    await load();
  };

  const copyCmd = (id: string, cmd: string) => {
    void navigator.clipboard.writeText(cmd);
    setCopied(id);
    window.setTimeout(() => setCopied((c) => (c === id ? null : c)), 2000);
  };

  return (
    <div className="space-y-6">
      <header>
        <h1 className="flex items-center gap-2.5 text-2xl font-bold tracking-tight text-white">
          <Container className="h-6 w-6 text-cyan-400" />
          Kubernetes & Docker Context Vault
        </h1>
        <p className="mt-1 text-sm text-zinc-400">
          Store encrypted <code className="text-cyan-300">kubeconfig</code> and Docker registry{" "}
          <code className="text-cyan-300">config.json</code> files. Inject them on demand via{" "}
          <code className="text-zinc-300">yec shell --kube</code> or{" "}
          <code className="text-zinc-300">yec env run --docker</code> without leaving plaintext tokens in{" "}
          <code className="text-zinc-400">%USERPROFILE%\.kube</code>.
        </p>
      </header>

      {error && (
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

      <section className="grid gap-4 rounded-2xl border border-zinc-800/80 bg-[#09090d] p-5 md:grid-cols-3">
        <div>
          <label className="mb-1.5 block text-xs font-medium text-zinc-400">ML-KEM-1024 keypair</label>
          <Select
            value={selectedKeyId}
            onChange={(e) => setSelectedKeyId(e.target.value)}
            className="w-full rounded-xl border border-zinc-800/80 bg-black px-3 py-2.5 text-xs text-zinc-200"
          >
            {keys.map((k) => (
              <option key={k.id} value={k.id}>
                {k.label} ({k.fingerprintHex.slice(0, 12)}…)
              </option>
            ))}
          </Select>
        </div>
        <div>
          <label className="mb-1.5 block text-xs font-medium text-zinc-400">
            PQC key passphrase {selectedKey && isKeyUnlocked(selectedKey.id) ? "(unlocked)" : ""}
          </label>
          <input
            type="password"
            value={keyPassphrase}
            onChange={(e) => setKeyPassphrase(e.target.value)}
            disabled={!selectedKey?.hasPassphrase}
            placeholder={selectedKey?.hasPassphrase ? "Private key passphrase" : "Not needed"}
            className="w-full rounded-xl border border-zinc-800/80 bg-black px-3 py-2.5 text-xs text-white disabled:opacity-40"
          />
        </div>
        <div>
          <label className="mb-1.5 block text-xs font-medium text-zinc-400">Entry passphrase (Argon2id)</label>
          <input
            type="password"
            value={entryPassphrase}
            onChange={(e) => setEntryPassphrase(e.target.value)}
            placeholder="Min. 4 characters"
            className="w-full rounded-xl border border-zinc-800/80 bg-black px-3 py-2.5 text-xs text-white"
          />
        </div>
      </section>

      <section className="space-y-4 rounded-2xl border border-zinc-800/80 bg-[#09090d] p-5">
        <div className="flex flex-wrap items-center justify-between gap-2">
          <h2 className="text-sm font-semibold text-white">Add Context</h2>
          <div className="flex flex-wrap gap-2">
            <button
              type="button"
              onClick={() => void importDefault("kubeconfig")}
              className="inline-flex items-center gap-1.5 rounded-lg border border-zinc-800 bg-zinc-900 px-3 py-1.5 text-xs text-zinc-200 hover:border-cyan-500/40"
            >
              <FileUp className="h-3.5 w-3.5 text-cyan-400" /> Import ~/.kube/config
            </button>
            <button
              type="button"
              onClick={() => void importDefault("docker")}
              className="inline-flex items-center gap-1.5 rounded-lg border border-zinc-800 bg-zinc-900 px-3 py-1.5 text-xs text-zinc-200 hover:border-cyan-500/40"
            >
              <FileUp className="h-3.5 w-3.5 text-indigo-400" /> Import ~/.docker/config.json
            </button>
            <button
              type="button"
              onClick={() => void importFile()}
              className="inline-flex items-center gap-1.5 rounded-lg border border-zinc-800 bg-zinc-900 px-3 py-1.5 text-xs text-zinc-200 hover:border-cyan-500/40"
            >
              Browse…
            </button>
          </div>
        </div>

        <div className="grid gap-3 md:grid-cols-3">
          <input
            type="text"
            value={name}
            onChange={(e) => setName(e.target.value)}
            placeholder="Context name (e.g. prod-eks)"
            className="rounded-xl border border-zinc-800/80 bg-black px-3 py-2 text-xs text-white"
          />
          <Select
            value={kind}
            onChange={(e) => setKind(e.target.value as "kubeconfig" | "docker")}
            className="rounded-xl border border-zinc-800/80 bg-black px-3 py-2 text-xs text-zinc-200"
          >
            <option value="kubeconfig">Kubernetes (kubeconfig)</option>
            <option value="docker">Docker Registry (config.json)</option>
          </Select>
          <input
            type="text"
            value={target}
            onChange={(e) => setTarget(e.target.value)}
            placeholder="Cluster URL or Registry (optional)"
            className="rounded-xl border border-zinc-800/80 bg-black px-3 py-2 text-xs text-white"
          />
        </div>

        <textarea
          rows={6}
          value={content}
          onChange={(e) => setContent(e.target.value)}
          placeholder="Paste kubeconfig YAML or Docker config.json..."
          className="w-full rounded-xl border border-zinc-800/80 bg-black p-3 font-mono text-xs text-zinc-200 focus:border-cyan-500 focus:outline-none"
        />

        <div className="flex flex-wrap items-center justify-between gap-3">
          <label className="flex cursor-pointer items-center gap-2 text-xs text-zinc-300">
            <input
              type="checkbox"
              checked={shredSource}
              disabled={!sourcePath}
              onChange={(e) => setShredSource(e.target.checked)}
              className="accent-rose-500"
            />
            Shred plaintext source file after encrypting ({sourcePath || "no source file"})
          </label>
          <button
            type="button"
            disabled={busy}
            onClick={() => void saveContext()}
            className="inline-flex items-center gap-2 rounded-xl bg-linear-to-r from-cyan-400 to-indigo-500 px-4 py-2 text-xs font-semibold text-black hover:brightness-110 disabled:opacity-40"
          >
            <Plus className="h-4 w-4" /> Encrypt & Save Context
          </button>
        </div>
      </section>

      <section className="space-y-3">
        {items.length === 0 ? (
          <p className="rounded-2xl border border-dashed border-zinc-800 px-4 py-10 text-center text-xs text-zinc-500">
            No Kubernetes or Docker contexts stored yet.
          </p>
        ) : (
          items.map((m) => {
            const dec = decrypted[m.id];
            const cliCmd = dec
              ? dec.kind === "docker"
                ? `yec shell --docker "${dec.name}"`
                : `yec shell --kube "${dec.name}"`
              : `yec shell --kube ${m.id}`;
            return (
              <div key={m.id} className="space-y-3 rounded-2xl border border-zinc-800/80 bg-[#09090d] p-4">
                <div className="flex flex-wrap items-center justify-between gap-2">
                  <div className="flex items-center gap-2">
                    <KeyRound className="h-4 w-4 text-cyan-400" />
                    <span className="text-sm font-semibold text-white">
                      {dec ? dec.name : m.id}
                    </span>
                    {dec && (
                      <span className="rounded bg-cyan-500/15 px-2 py-0.5 text-[10px] font-medium text-cyan-300">
                        {dec.kind}
                      </span>
                    )}
                    {dec?.target && (
                      <span className="text-xs text-zinc-400">{dec.target}</span>
                    )}
                  </div>
                  <div className="flex flex-wrap items-center gap-2">
                    {!dec && (
                      <button
                        type="button"
                        disabled={busy}
                        onClick={() => void decryptItem(m)}
                        className="inline-flex items-center gap-1.5 rounded-lg border border-cyan-500/40 bg-cyan-500/10 px-3 py-1.5 text-xs font-medium text-cyan-300 hover:bg-cyan-500/20"
                      >
                        <Unlock className="h-3.5 w-3.5" /> Decrypt
                      </button>
                    )}
                    <button
                      type="button"
                      onClick={() => copyCmd(m.id, cliCmd)}
                      className="inline-flex items-center gap-1.5 rounded-lg border border-zinc-800 bg-zinc-900 px-3 py-1.5 text-xs text-zinc-200 hover:border-cyan-500/40"
                    >
                      {copied === m.id ? (
                        <Check className="h-3.5 w-3.5 text-emerald-400" />
                      ) : (
                        <Copy className="h-3.5 w-3.5 text-cyan-400" />
                      )}
                      {copied === m.id ? "Copied CLI" : cliCmd}
                    </button>
                    <button
                      type="button"
                      onClick={() => void removeItem(m)}
                      className="inline-flex items-center gap-1 rounded-lg border border-zinc-800 bg-zinc-950 px-2.5 py-1.5 text-xs text-zinc-400 hover:border-rose-500/40 hover:text-rose-300"
                    >
                      <Trash2 className="h-3.5 w-3.5" />
                    </button>
                  </div>
                </div>
                {dec && (
                  <pre className="max-h-48 overflow-auto rounded-xl border border-zinc-800 bg-black p-3 font-mono text-[11px] text-zinc-300">
                    {dec.content}
                  </pre>
                )}
              </div>
            );
          })
        )}
      </section>
    </div>
  );
}
