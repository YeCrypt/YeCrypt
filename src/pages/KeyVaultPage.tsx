import { useEffect, useState } from "react";
import { open, save } from "@tauri-apps/plugin-dialog";
import {
  Check,
  Copy,
  Download,
  KeyRound,
  Lock,
  Plus,
  ShieldAlert,
  Trash2,
  Upload,
} from "lucide-react";
import { api } from "../lib/tauri";
import { useTauriDrop } from "../hooks/useTauriDrop";
import type { KeyPairSummary } from "../types/crypto";

export function KeyVaultPage() {
  const [keys, setKeys] = useState<KeyPairSummary[]>([]);
  const [label, setLabel] = useState("");
  const [passphrase, setPassphrase] = useState("");
  const [busy, setBusy] = useState(false);
  const [copiedId, setCopiedId] = useState<string | null>(null);
  const [error, setError] = useState<string | null>(null);

  const load = async () => {
    try {
      setKeys(await api.listKeys());
    } catch (err) {
      setError(String(err));
    }
  };

  useEffect(() => {
    load();
  }, []);

  const handleGenerate = async (e: React.FormEvent) => {
    e.preventDefault();
    setError(null);
    if (!label.trim()) {
      setError("Enter a label to identify this keypair.");
      return;
    }
    setBusy(true);
    try {
      await api.generateKey(label.trim(), passphrase.trim() || null);
      setLabel("");
      setPassphrase("");
      await load();
    } catch (err) {
      setError(String(err));
    } finally {
      setBusy(false);
    }
  };

  const handleCopy = async (k: KeyPairSummary) => {
    await navigator.clipboard.writeText(k.publicKeyB64);
    setCopiedId(k.id);
    setTimeout(() => setCopiedId(null), 2000);
  };

  const handleExport = async (k: KeyPairSummary) => {
    const dest = await save({
      title: "Export YeCrypt keypair",
      defaultPath: `${k.label.replace(/\s+/g, "_")}.yecrypt-key`,
      filters: [{ name: "YeCrypt Key", extensions: ["yecrypt-key", "json"] }],
    });
    if (!dest) return;
    try {
      await api.exportKey(k.id, dest);
    } catch (err) {
      setError(String(err));
    }
  };

  useTauriDrop((paths) => {
    const keyFile = paths.find((p) => /\.(yecrypt-key|json)$/i.test(p));
    if (!keyFile) return;
    setError(null);
    api
      .importKey(keyFile)
      .then(() => load())
      .catch((err) => setError(String(err)));
  });

  const handleImport = async () => {
    setError(null);
    const src = await open({
      directory: false,
      multiple: false,
      title: "Import YeCrypt keypair",
      filters: [{ name: "YeCrypt Key", extensions: ["yecrypt-key", "json"] }],
    });
    if (!src || Array.isArray(src)) return;
    try {
      await api.importKey(src);
      await load();
    } catch (err) {
      setError(String(err));
    }
  };

  const handleDelete = async (id: string) => {
    try {
      await api.deleteKey(id);
      await load();
    } catch (err) {
      setError(String(err));
    }
  };

  return (
    <div className="space-y-6">
      <header>
        <h2 className="text-2xl font-bold tracking-tight text-white">
          Post-Quantum Key Vault
        </h2>
        <p className="mt-1 text-sm text-zinc-400">
          Generate and manage hybrid ML-KEM-1024 (NIST FIPS 203) + X25519 keypairs with Argon2id protection.
        </p>
      </header>

      <form
        onSubmit={handleGenerate}
        className="space-y-4 rounded-2xl border border-zinc-800/80 bg-[#09090d] p-5 shadow-xl"
      >
        <h3 className="text-sm font-semibold uppercase tracking-wider text-zinc-300">
          Generate New ML-KEM-1024 + X25519 Keypair
        </h3>
        <div className="grid gap-4 md:grid-cols-2">
          <div>
            <label className="mb-1.5 block text-xs font-medium text-zinc-400">
              Key Label
            </label>
            <input
              type="text"
              value={label}
              onChange={(e) => setLabel(e.target.value)}
              placeholder="e.g. Personal Vault 2026"
              className="w-full rounded-xl border border-zinc-800/80 bg-black px-3.5 py-2.5 text-sm text-white focus:border-cyan-500 focus:outline-none"
            />
          </div>
          <div>
            <label className="mb-1.5 block text-xs font-medium text-zinc-400">
              Private Key Passphrase (Optional, Argon2id)
            </label>
            <input
              type="password"
              value={passphrase}
              onChange={(e) => setPassphrase(e.target.value)}
              placeholder="Leave empty or lock private key"
              className="w-full rounded-xl border border-zinc-800/80 bg-black px-3.5 py-2.5 text-sm text-white focus:border-cyan-500 focus:outline-none"
            />
          </div>
        </div>
        <div className="flex flex-wrap justify-end gap-2.5 pt-1">
          <button
            type="button"
            onClick={handleImport}
            className="inline-flex items-center gap-2 rounded-xl border border-zinc-800 bg-zinc-900 px-4 py-2.5 text-sm font-medium text-zinc-100 hover:border-cyan-500/50"
          >
            <Upload className="h-4 w-4 text-cyan-400" />
            Import Key
          </button>
          <button
            type="submit"
            disabled={busy}
            className="inline-flex items-center gap-2 rounded-xl bg-gradient-to-r from-cyan-400 to-indigo-500 px-5 py-2.5 text-sm font-semibold text-black shadow-lg shadow-indigo-500/20 transition hover:brightness-110 disabled:opacity-40"
          >
            <Plus className="h-4 w-4" />
            {busy ? "Generating keys..." : "Generate Post-Quantum Keypair"}
          </button>
        </div>
      </form>

      {error && (
        <div className="flex items-start gap-3 rounded-2xl border border-rose-500/40 bg-rose-500/10 p-4 text-sm text-rose-200">
          <ShieldAlert className="mt-0.5 h-5 w-5 shrink-0 text-rose-400" />
          <span>{error}</span>
        </div>
      )}

      <div className="space-y-3">
        {keys.length === 0 ? (
          <div className="rounded-2xl border border-dashed border-zinc-800/80 bg-zinc-950/50 p-10 text-center text-sm text-zinc-500">
            No keys generated yet. Create your first ML-KEM-1024 keypair above.
          </div>
        ) : (
          keys.map((k) => (
            <div
              key={k.id}
              className="rounded-2xl border border-zinc-800/80 bg-[#09090d] p-5 shadow-lg transition hover:border-zinc-800"
            >
              <div className="flex flex-col gap-4">
                <div className="flex items-start gap-3.5">
                  <div className="flex h-10 w-10 shrink-0 items-center justify-center rounded-xl bg-cyan-500/10 text-cyan-400">
                    <KeyRound className="h-5 w-5" />
                  </div>
                  <div className="min-w-0 flex-1">
                    <div className="flex items-center gap-2">
                      <h4 className="font-semibold text-white">{k.label}</h4>
                      {k.hasPassphrase && (
                        <span className="inline-flex items-center gap-1 rounded-full bg-indigo-500/15 px-2 py-0.5 text-[10px] font-medium text-indigo-300">
                          <Lock className="h-3 w-3" /> Protected
                        </span>
                      )}
                    </div>
                    <p className="text-xs text-zinc-400">{k.algorithm}</p>
                    <p className="mt-1 break-all font-mono text-[11px] text-cyan-300">
                      SHA3-256 Fingerprint: {k.fingerprintHex}
                    </p>
                  </div>
                </div>

                <div className="flex flex-wrap items-center justify-end gap-2 border-t border-zinc-800/60 pt-3">
                  <button
                    type="button"
                    onClick={() => handleCopy(k)}
                    className="inline-flex items-center gap-1.5 rounded-lg border border-zinc-800 bg-zinc-900 px-3 py-1.5 text-xs font-medium text-zinc-200 hover:bg-zinc-800"
                  >
                    {copiedId === k.id ? (
                      <>
                        <Check className="h-3.5 w-3.5 text-emerald-400" />
                        Copied
                      </>
                    ) : (
                      <>
                        <Copy className="h-3.5 w-3.5 text-cyan-400" />
                        Copy Public Key
                      </>
                    )}
                  </button>
                  <button
                    type="button"
                    onClick={() => handleExport(k)}
                    className="inline-flex items-center gap-1.5 rounded-lg border border-zinc-800 bg-zinc-900 px-3 py-1.5 text-xs font-medium text-zinc-200 hover:bg-zinc-800"
                  >
                    <Download className="h-3.5 w-3.5" />
                    Export
                  </button>
                  <button
                    type="button"
                    onClick={() => handleDelete(k.id)}
                    className="inline-flex items-center rounded-lg border border-rose-500/30 bg-rose-500/10 p-1.5 text-rose-300 hover:bg-rose-500/20"
                    title="Delete key"
                  >
                    <Trash2 className="h-4 w-4" />
                  </button>
                </div>
              </div>
            </div>
          ))
        )}
      </div>
    </div>
  );
}
