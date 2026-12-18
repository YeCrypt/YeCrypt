import { useEffect, useState } from "react";
import { open, save } from "@tauri-apps/plugin-dialog";
import {
  Check,
  Copy,
  Dices,
  Download,
  KeyRound,
  Loader2,
  Lock,
  Plus,
  QrCode,
  ShieldAlert,
  Trash2,
  Upload,
  X,
} from "lucide-react";
import { api } from "../lib/tauri";
import { useClipboardAutoClear } from "../lib/clipboard";
import { useAutoDismiss } from "../lib/useAutoDismiss";
import { useVaultSession } from "../lib/session";
import { estimateEntropy } from "../lib/entropy";
import { useTauriDrop } from "../hooks/useTauriDrop";
import { Modal } from "../components/Modal";
import { PasswordGeneratorModal } from "../components/PasswordGeneratorModal";
import { QrCodeModal } from "../components/QrCodeModal";
import { ConfirmClearModal } from "../components/ConfirmClearModal";
import { MasterPassField, useMasterGate } from "../components/MasterConfirm";
import type { KeyPairSummary } from "../types/crypto";

export function KeyVaultPage() {
  const [showForm, setShowForm] = useState(false);
  const [keys, setKeys] = useState<KeyPairSummary[]>([]);
  const [label, setLabel] = useState("");
  const [protectKey, setProtectKey] = useState(false);
  const [passphrase, setPassphrase] = useState("");
  const [busy, setBusy] = useState(false);
  const [confirmClear, setConfirmClear] = useState(false);
  const { copiedId, remaining, copy } = useClipboardAutoClear("other");
  const [keyToDelete, setKeyToDelete] = useState<KeyPairSummary | null>(null);
  const deleteGate = useMasterGate(keyToDelete !== null);
  const [deleting, setDeleting] = useState(false);
  const [genOpen, setGenOpen] = useState(false);
  const [qrKey, setQrKey] = useState<KeyPairSummary | null>(null);
  const [error, setError] = useState<string | null>(null);
  const { rememberKeyPassphrase } = useVaultSession();

  useAutoDismiss(error, () => setError(null), 6000);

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

  useEffect(() => {
    if (!keyToDelete) return;
    const onKeyDown = (e: KeyboardEvent) => {
      if (e.key === "Escape" && !deleting) setKeyToDelete(null);
    };
    window.addEventListener("keydown", onKeyDown);
    return () => window.removeEventListener("keydown", onKeyDown);
  }, [keyToDelete, deleting]);

  const handleGenerate = async (e: React.FormEvent) => {
    e.preventDefault();
    setError(null);
    if (!label.trim()) {
      setError("Enter a label to identify this keypair.");
      return;
    }
    setBusy(true);
    try {
      const pw = protectKey ? passphrase.trim() || null : null;
      const created = await api.generateKey(label.trim(), pw);
      if (pw) rememberKeyPassphrase(created.id, pw);
      setLabel("");
      setPassphrase("");
      setProtectKey(false);
      setShowForm(false);
      await load();
    } catch (err) {
      setError(String(err));
    } finally {
      setBusy(false);
    }
  };

  const handleCopy = async (k: KeyPairSummary) => {
    await copy(k.id, k.publicKeyB64);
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

  const handleConfirmDelete = async () => {
    if (!keyToDelete) return;
    setError(null);
    if (!(await deleteGate.verify())) return;
    setDeleting(true);
    try {
      await api.deleteKey(keyToDelete.id);
      setKeyToDelete(null);
      await load();
    } catch (err) {
      setError(String(err));
    } finally {
      setDeleting(false);
    }
  };

  const handleClearVault = async () => {
    setError(null);
    setBusy(true);
    try {
      await api.clearKeyVault();
      setConfirmClear(false);
      await load();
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
            Post-Quantum Key Vault
          </h2>
          <p className="mt-1 text-sm text-zinc-400">
            Generate and manage hybrid ML-KEM-1024 (NIST FIPS 203) + X25519 keypairs with Argon2id protection.
          </p>
        </div>
        <div className="flex w-full flex-wrap items-center gap-2.5">
          <button type="button" onClick={() => setShowForm(true)} className="inline-flex items-center gap-2 rounded-xl bg-linear-to-r from-cyan-400 to-indigo-500 px-4 py-2 text-xs font-semibold text-black hover:brightness-110">
            <Plus className="h-4 w-4" />
            New Keypair
          </button>
          <button
            type="button"
            disabled={busy || keys.length === 0}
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
          <span>Processing Post-Quantum Key Vault operation...</span>
        </div>
      )}

      {showForm && (
      <Modal title="Generate keypair" wide onClose={() => setShowForm(false)}>
      <form onSubmit={handleGenerate} className="space-y-4">
        <h3 className="text-sm font-semibold uppercase tracking-wider text-zinc-300">
          Generate New ML-KEM-1024 + X25519 Keypair
        </h3>
        <div className="space-y-3">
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

          <label className="flex cursor-pointer items-center gap-2.5 text-xs text-zinc-400">
            <input
              type="checkbox"
              checked={protectKey}
              onChange={(e) => setProtectKey(e.target.checked)}
              className="h-3.5 w-3.5 accent-cyan-400"
            />
            <span>Also lock private key with a passphrase (optional)</span>
          </label>

          {protectKey && (
            <div>
              <div className="mb-1.5 flex items-center justify-between">
                <label className="text-xs font-medium text-zinc-400">
                  Private Key Passphrase (Argon2id)
                </label>
                <button
                  type="button"
                  onClick={() => setGenOpen(true)}
                  className="inline-flex items-center gap-1 text-[11px] font-medium text-cyan-400 hover:text-cyan-300"
                >
                  <Dices className="h-3.5 w-3.5" />
                  Generate
                </button>
              </div>
              <input
                type="password"
                value={passphrase}
                onChange={(e) => setPassphrase(e.target.value)}
                placeholder="Enter private key passphrase..."
                className="w-full rounded-xl border border-zinc-800/80 bg-black px-3.5 py-2.5 text-sm text-white focus:border-cyan-500 focus:outline-none"
              />
              {passphrase && (
                <div className="mt-2 space-y-1">
                  <div className="flex items-center justify-between text-[11px]">
                    <span className="text-zinc-400">
                      Strength: <strong className="text-cyan-300">{estimateEntropy(passphrase).label}</strong>
                    </span>
                    <span className="font-mono text-zinc-500">~{estimateEntropy(passphrase).bits} bits</span>
                  </div>
                  <div className="h-1 w-full overflow-hidden rounded-full bg-zinc-900">
                    <div
                      className={`h-full transition-all duration-200 ${estimateEntropy(passphrase).colorClass}`}
                      style={{ width: `${estimateEntropy(passphrase).percent}%` }}
                    />
                  </div>
                </div>
              )}
            </div>
          )}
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
            className="inline-flex items-center gap-2 rounded-xl bg-linear-to-r from-cyan-400 to-indigo-500 px-5 py-2.5 text-sm font-semibold text-black shadow-lg shadow-indigo-500/20 transition hover:brightness-110 disabled:opacity-40"
          >
            <Plus className="h-4 w-4" />
            {busy ? "Generating keys..." : "Generate Post-Quantum Keypair"}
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
                    onClick={() => setQrKey(k)}
                    className="inline-flex items-center gap-1.5 rounded-lg border border-zinc-800 bg-zinc-900 px-3 py-1.5 text-xs font-medium text-zinc-200 hover:border-cyan-500/40"
                  >
                    <QrCode className="h-3.5 w-3.5 text-indigo-400" />
                    QR Code
                  </button>
                  <button
                    type="button"
                    onClick={() => handleCopy(k)}
                    className="inline-flex items-center gap-1.5 rounded-lg border border-zinc-800 bg-zinc-900 px-3 py-1.5 text-xs font-medium text-zinc-200 hover:bg-zinc-800"
                  >
                    {copiedId === k.id ? (
                      <>
                        <Check className="h-3.5 w-3.5 text-emerald-400" />
                        {remaining > 0 ? `Copied (${remaining}s)` : "Copied"}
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
                    onClick={() => setKeyToDelete(k)}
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

      {keyToDelete && (
        <div
          className="fixed inset-0 z-50 flex items-center justify-center bg-black/80 p-4 backdrop-blur-sm"
          onClick={() => {
            if (!deleting) setKeyToDelete(null);
          }}
        >
          <div
            role="dialog"
            aria-modal="true"
            aria-labelledby="delete-key-title"
            className="w-full max-w-md rounded-2xl border border-zinc-800 bg-[#09090d] p-6 shadow-2xl"
            onClick={(e) => e.stopPropagation()}
          >
            <div className="flex items-start justify-between gap-3">
              <div className="flex items-center gap-3">
                <div className="flex h-10 w-10 shrink-0 items-center justify-center rounded-xl bg-rose-500/15 text-rose-400">
                  <ShieldAlert className="h-5 w-5" />
                </div>
                <div>
                  <h3 id="delete-key-title" className="text-base font-semibold text-white">
                    Delete Keypair
                  </h3>
                  <p className="text-xs text-zinc-400">This action cannot be undone.</p>
                </div>
              </div>
              <button
                type="button"
                disabled={deleting}
                onClick={() => setKeyToDelete(null)}
                className="rounded-lg p-1 text-zinc-500 hover:bg-zinc-900 hover:text-zinc-200 disabled:opacity-40"
                title="Close"
              >
                <X className="h-4 w-4" />
              </button>
            </div>

            <div className="mt-4 rounded-xl border border-zinc-800/80 bg-black/80 p-3.5 text-xs">
              <p className="font-semibold text-white">{keyToDelete.label}</p>
              <p className="mt-1 break-all font-mono text-[11px] text-cyan-300">
                FP: {keyToDelete.fingerprintHex}
              </p>
            </div>

            <p className="mt-3 text-xs leading-relaxed text-zinc-400">
              Any binaries encrypted with this public key cannot be decrypted without an exported
              backup of this keypair.
            </p>

            <MasterPassField gate={deleteGate} disabled={deleting} />

            <div className="mt-5 flex justify-end gap-2.5 border-t border-zinc-800/60 pt-4">
              <button
                type="button"
                disabled={deleting}
                onClick={() => setKeyToDelete(null)}
                className="rounded-xl border border-zinc-800 bg-zinc-900 px-4 py-2 text-xs font-medium text-zinc-200 hover:bg-zinc-800 disabled:opacity-40"
              >
                Cancel
              </button>
              <button
                type="button"
                disabled={deleting || !deleteGate.ready || deleteGate.checking || (Boolean(deleteGate.lockOn) && !deleteGate.pass)}
                onClick={handleConfirmDelete}
                className="inline-flex items-center gap-1.5 rounded-xl bg-rose-600 px-4 py-2 text-xs font-semibold text-white hover:bg-rose-500 disabled:opacity-40"
              >
                <Trash2 className="h-3.5 w-3.5" />
                {deleting ? "Deleting..." : "Delete Keypair"}
              </button>
            </div>
          </div>
        </div>
      )}

      <PasswordGeneratorModal
        open={genOpen}
        onClose={() => setGenOpen(false)}
        onUseSecret={(secret) => setPassphrase(secret)}
      />

      <QrCodeModal
        open={Boolean(qrKey)}
        title={qrKey ? `Public Key: ${qrKey.label}` : ""}
        subtitle={qrKey ? `FP: ${qrKey.fingerprintHex.slice(0, 24)}...` : ""}
        value={qrKey?.publicKeyB64 ?? ""}
        onClose={() => setQrKey(null)}
      />

      <ConfirmClearModal
        open={confirmClear}
        title="Clear Post-Quantum Key Vault"
        description="This will permanently delete all ML-KEM-1024 + X25519 keypairs from the active profile. Without a .yec-backup, encrypted files and vaults locked with these keys cannot be recovered."
        itemCount={keys.length}
        busy={busy}
        onCancel={() => setConfirmClear(false)}
        onConfirm={() => void handleClearVault()}
      />
    </div>
  );
}
