import Select from "../components/Select";
import { useEffect, useState } from "react";
import {
  Check,
  Copy,
  MessageSquareLock,
  Plus,
  ShieldAlert,
  Sparkles,
  Unlock,
  X,
} from "lucide-react";
import { PasswordGeneratorModal } from "../components/PasswordGeneratorModal";
import { useClipboardAutoClear } from "../lib/clipboard";
import { useVaultSession } from "../lib/session";
import { api } from "../lib/tauri";
import { useAutoDismiss } from "../lib/useAutoDismiss";
import type {
  CipherSuite,
  KdfPreset,
  KeyMode,
  KeyPairSummary,
  TextDecryptResult,
  TextInspectReport,
} from "../types/crypto";

export function TextCryptoPage() {
  const [tab, setTab] = useState<"encrypt" | "decrypt">("encrypt");
  const [keys, setKeys] = useState<KeyPairSummary[]>([]);
  const { getKeyPassphrase, isKeyUnlocked, rememberKeyPassphrase, privacyBlur } =
    useVaultSession();
  const { copiedId, remaining, copy } = useClipboardAutoClear("note");

  // Encrypt state
  const [plaintext, setPlaintext] = useState("");
  const [cipher, setCipher] = useState<CipherSuite>("XChaCha20Poly1305");
  const [keyMode, setKeyMode] = useState<KeyMode>("DualFactor");
  const [kdfPreset] = useState<KdfPreset>("Standard");
  const [selectedKeyIds, setSelectedKeyIds] = useState<string[]>([]);
  const [externalKeys, setExternalKeys] = useState<string[]>([]);
  const [externalDraft, setExternalDraft] = useState("");
  const [passphrase, setPassphrase] = useState("");
  const [genOpen, setGenOpen] = useState(false);
  const [armoredOutput, setArmoredOutput] = useState("");

  // Decrypt state
  const [armoredInput, setArmoredInput] = useState("");
  const [inspectInfo, setInspectInfo] = useState<TextInspectReport | null>(null);
  const [decKeyId, setDecKeyId] = useState("");
  const [decKeyPass, setDecKeyPass] = useState("");
  const [decPassphrase, setDecPassphrase] = useState("");
  const [decryptedResult, setDecryptedResult] = useState<TextDecryptResult | null>(null);

  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);

  useAutoDismiss(error, () => setError(null), 6000);

  useEffect(() => {
    api
      .listKeys()
      .then((list) => {
        setKeys(list);
        if (list[0]) {
          setSelectedKeyIds([list[0].id]);
          setDecKeyId(list[0].id);
        }
      })
      .catch(() => {});
  }, []);

  useEffect(() => {
    const trimmed = armoredInput.trim();
    if (!trimmed.includes("-----BEGIN YECRYPT MESSAGE-----")) {
      setInspectInfo(null);
      return;
    }
    api
      .inspectTextMessage(trimmed)
      .then((rep) => {
        setInspectInfo(rep);
        if (rep.recipientFingerprintsHex.length > 0 && keys.length > 0) {
          const match = keys.find((k) =>
            rep.recipientFingerprintsHex.includes(k.fingerprintHex)
          );
          if (match) setDecKeyId(match.id);
        }
      })
      .catch(() => setInspectInfo(null));
  }, [armoredInput, keys]);

  const toggleKey = (id: string) => {
    setSelectedKeyIds((prev) =>
      prev.includes(id) ? prev.filter((x) => x !== id) : [...prev, id]
    );
  };

  const handleAddExternal = () => {
    const trimmed = externalDraft.trim();
    if (!trimmed) return;
    if (!externalKeys.includes(trimmed)) {
      setExternalKeys((prev) => [...prev, trimmed]);
    }
    setExternalDraft("");
  };

  const handleEncrypt = async () => {
    setError(null);
    setArmoredOutput("");
    const recipientPublicKeysB64 = [
      ...keys
        .filter((k) => selectedKeyIds.includes(k.id))
        .map((k) => k.publicKeyB64),
      ...externalKeys,
    ];
    setBusy(true);
    try {
      const armored = await api.encryptTextMessage({
        plaintext,
        cipher,
        keyMode,
        kdfPreset,
        passphrase: keyMode === "PqcHybrid" ? null : passphrase,
        recipientPublicKeysB64,
      });
      setArmoredOutput(armored);
    } catch (err) {
      setError(String(err));
    } finally {
      setBusy(false);
    }
  };

  const selectedDecKey = keys.find((k) => k.id === decKeyId);
  const effectiveDecKeyPass =
    decKeyPass || (decKeyId ? getKeyPassphrase(decKeyId) ?? "" : "");

  const handleDecrypt = async () => {
    setError(null);
    setDecryptedResult(null);
    setBusy(true);
    try {
      const res = await api.decryptTextMessage({
        armoredMessage: armoredInput,
        passphrase: inspectInfo?.requiresPassphrase ? decPassphrase : decPassphrase || null,
        keyId: inspectInfo?.requiresPqcKey !== false ? decKeyId || null : null,
        keyPassphrase: selectedDecKey?.hasPassphrase
          ? effectiveDecKeyPass || null
          : null,
      });
      if (selectedDecKey?.hasPassphrase && effectiveDecKeyPass) {
        rememberKeyPassphrase(decKeyId, effectiveDecKeyPass);
      }
      setDecryptedResult(res);
    } catch (err) {
      setError(String(err));
    } finally {
      setBusy(false);
    }
  };

  return (
    <div className="space-y-6">
      <header className="flex flex-wrap items-start justify-between gap-4">
        <div>
          <h2 className="flex items-center gap-2.5 text-2xl font-bold tracking-tight text-white">
            <MessageSquareLock className="h-6 w-6 text-cyan-400" />
            <span>Text &amp; Message Encryption (PGP-Style)</span>
          </h2>
          <p className="mt-1 text-sm text-zinc-400">
            Encrypt and decrypt short messages as ASCII-armored{" "}
            <code className="text-cyan-400">-----BEGIN YECRYPT MESSAGE-----</code> blocks for WhatsApp, Telegram, Signal, or email.
          </p>
        </div>

        <div className="flex items-center gap-2.5">
          {copiedId && (
            <span className="rounded-xl border border-emerald-500/30 bg-emerald-500/10 px-3 py-1.5 text-xs font-medium text-emerald-300">
              {remaining > 0 ? `Clipboard clears in ${remaining}s` : "Copied (not auto-cleared)"}
            </span>
          )}
          <div className="flex rounded-xl border border-zinc-800 bg-[#09090d] p-1">
            <button
              type="button"
              onClick={() => setTab("encrypt")}
              className={`rounded-lg px-3.5 py-1.5 text-xs font-semibold transition ${
                tab === "encrypt"
                  ? "bg-cyan-500/15 text-cyan-300"
                  : "text-zinc-400 hover:text-zinc-200"
              }`}
            >
              Encrypt Text
            </button>
            <button
              type="button"
              onClick={() => setTab("decrypt")}
              className={`rounded-lg px-3.5 py-1.5 text-xs font-semibold transition ${
                tab === "decrypt"
                  ? "bg-indigo-500/15 text-indigo-300"
                  : "text-zinc-400 hover:text-zinc-200"
              }`}
            >
              Decrypt Text
            </button>
          </div>
        </div>
      </header>

      {error && (
        <div className="flex items-start gap-3 rounded-2xl border border-rose-500/40 bg-rose-500/10 p-4 text-sm text-rose-200">
          <ShieldAlert className="mt-0.5 h-5 w-5 shrink-0 text-rose-400" />
          <span>{error}</span>
        </div>
      )}

      {tab === "encrypt" ? (
        <section className="space-y-4 rounded-2xl border border-zinc-800/80 bg-[#09090d] p-5 shadow-xl">
          <div className="grid gap-4 sm:grid-cols-2">
            <div>
              <label className="mb-1.5 block text-xs font-medium text-zinc-400">
                Key Mode
              </label>
              <Select
                value={keyMode}
                onChange={(e) => setKeyMode(e.target.value as KeyMode)}
                className="w-full rounded-xl border border-zinc-800 bg-black px-3 py-2 text-xs text-zinc-100 focus:border-cyan-400 focus:outline-none"
              >
                <option value="PqcHybrid">ML-KEM-1024 + X25519 (Asymmetric)</option>
                <option value="DualFactor">Dual Factor (PQC + Argon2id Passphrase)</option>
                <option value="Passphrase">Argon2id Passphrase Only</option>
              </Select>
            </div>
            <div>
              <label className="mb-1.5 block text-xs font-medium text-zinc-400">
                Cipher Suite
              </label>
              <Select
                value={cipher}
                onChange={(e) => setCipher(e.target.value as CipherSuite)}
                className="w-full rounded-xl border border-zinc-800 bg-black px-3 py-2 text-xs text-zinc-100 focus:border-cyan-400 focus:outline-none"
              >
                <option value="XChaCha20Poly1305">XChaCha20-Poly1305</option>
                <option value="Aes256Gcm">AES-256-GCM</option>
              </Select>
            </div>
          </div>

          {keyMode !== "Passphrase" && (
            <div className="space-y-2.5">
              <label className="block text-xs font-medium text-zinc-400">
                Recipients (ML-KEM-1024 + X25519)
              </label>
              <div className="flex flex-wrap gap-2">
                {keys.map((k) => {
                  const active = selectedKeyIds.includes(k.id);
                  return (
                    <button
                      key={k.id}
                      type="button"
                      onClick={() => toggleKey(k.id)}
                      className={`rounded-xl border px-3 py-1.5 text-xs font-medium transition ${
                        active
                          ? "border-cyan-500/40 bg-cyan-500/15 text-cyan-300"
                          : "border-zinc-800 bg-black text-zinc-400 hover:text-zinc-200"
                      }`}
                    >
                      {k.label}
                    </button>
                  );
                })}
              </div>
              <div className="flex gap-2">
                <input
                  type="text"
                  value={externalDraft}
                  onChange={(e) => setExternalDraft(e.target.value)}
                  placeholder="Optional: paste recipient's Base64 public key (YEPK...)"
                  className="min-w-0 flex-1 rounded-xl border border-zinc-800/80 bg-black px-3 py-1.5 font-mono text-xs text-zinc-200 placeholder:text-zinc-600 focus:border-cyan-400 focus:outline-none"
                />
                <button
                  type="button"
                  onClick={handleAddExternal}
                  className="flex items-center gap-1 rounded-xl border border-zinc-800 bg-zinc-900 px-3 py-1.5 text-xs font-medium text-zinc-200 hover:border-cyan-400/50"
                >
                  <Plus className="h-3.5 w-3.5" />
                  Add
                </button>
              </div>
              {externalKeys.length > 0 && (
                <div className="flex flex-wrap gap-1.5">
                  {externalKeys.map((pk) => (
                    <span
                      key={pk}
                      className="inline-flex items-center gap-1.5 rounded-lg border border-indigo-500/30 bg-indigo-500/10 px-2 py-1 font-mono text-[10px] text-indigo-300"
                    >
                      {pk.slice(0, 18)}...
                      <button
                        type="button"
                        onClick={() =>
                          setExternalKeys((prev) => prev.filter((x) => x !== pk))
                        }
                      >
                        <X className="h-3 w-3" />
                      </button>
                    </span>
                  ))}
                </div>
              )}
            </div>
          )}

          {keyMode !== "PqcHybrid" && (
            <div>
              <div className="mb-1.5 flex items-center justify-between">
                <label className="text-xs font-medium text-zinc-400">
                  Argon2id Passphrase
                </label>
                <button
                  type="button"
                  onClick={() => setGenOpen(true)}
                  className="flex items-center gap-1 text-[11px] font-medium text-cyan-400 hover:text-cyan-300"
                >
                  <Sparkles className="h-3 w-3" />
                  Generate
                </button>
              </div>
              <input
                type="password"
                value={passphrase}
                onChange={(e) => setPassphrase(e.target.value)}
                placeholder="Enter passphrase..."
                className="w-full rounded-xl border border-zinc-800/80 bg-black px-3.5 py-2 text-sm text-zinc-100 focus:border-cyan-400 focus:outline-none"
              />
            </div>
          )}

          <div>
            <label className="mb-1.5 block text-xs font-medium text-zinc-400">
              Plaintext Message
            </label>
            <textarea
              rows={4}
              value={plaintext}
              onChange={(e) => setPlaintext(e.target.value)}
              placeholder="Write your confidential message here..."
              className="w-full rounded-xl border border-zinc-800/80 bg-black p-3.5 text-sm text-zinc-100 placeholder:text-zinc-600 focus:border-cyan-400 focus:outline-none"
            />
          </div>

          {armoredOutput && (
            <div className="space-y-2 rounded-xl border border-emerald-500/30 bg-black/80 p-4">
              <div className="flex items-center justify-between">
                <span className="text-xs font-semibold text-emerald-300">
                  Encrypted Armored Message
                </span>
                <button
                  type="button"
                  onClick={() => void copy("armored-out", armoredOutput)}
                  className="flex items-center gap-1.5 rounded-lg border border-zinc-800 bg-zinc-900 px-3 py-1 text-xs font-medium text-cyan-300 hover:border-cyan-400/50"
                >
                  {copiedId === "armored-out" ? (
                    <>
                      <Check className="h-3.5 w-3.5 text-emerald-400" />
                      Copied
                    </>
                  ) : (
                    <>
                      <Copy className="h-3.5 w-3.5" />
                      Copy Block
                    </>
                  )}
                </button>
              </div>
              <pre className="max-h-56 overflow-y-auto font-mono text-[11px] leading-relaxed text-cyan-200 select-all">
                {armoredOutput}
              </pre>
            </div>
          )}

          <div className="flex justify-end border-t border-zinc-800/60 pt-3">
            <button
              type="button"
              disabled={busy || !plaintext.trim()}
              onClick={() => void handleEncrypt()}
              className="rounded-xl bg-linear-to-r from-cyan-400 to-indigo-500 px-5 py-2.5 text-xs font-semibold text-black hover:brightness-110 disabled:opacity-40"
            >
              {busy ? "Encrypting..." : "Encrypt Message"}
            </button>
          </div>
        </section>
      ) : (
        <section className="space-y-4 rounded-2xl border border-zinc-800/80 bg-[#09090d] p-5 shadow-xl">
          <div>
            <label className="mb-1.5 block text-xs font-medium text-zinc-400">
              Paste Armored Message (-----BEGIN YECRYPT MESSAGE-----)
            </label>
            <textarea
              rows={6}
              value={armoredInput}
              onChange={(e) => setArmoredInput(e.target.value)}
              placeholder={"-----BEGIN YECRYPT MESSAGE-----\n...\n-----END YECRYPT MESSAGE-----"}
              className="w-full rounded-xl border border-zinc-800/80 bg-black p-3.5 font-mono text-xs text-zinc-100 placeholder:text-zinc-600 focus:border-indigo-400 focus:outline-none"
            />
          </div>

          {inspectInfo && (
            <div className="flex flex-wrap items-center gap-3 rounded-xl border border-zinc-800 bg-black/70 px-4 py-2.5 text-xs text-zinc-300">
              <span>
                Mode: <strong className="text-cyan-300">{inspectInfo.keyMode}</strong>
              </span>
              <span>·</span>
              <span>
                Cipher: <strong className="text-indigo-300">{inspectInfo.cipher}</strong>
              </span>
              {inspectInfo.recipientCount > 0 && (
                <>
                  <span>·</span>
                  <span>{inspectInfo.recipientCount} PQC recipient(s)</span>
                </>
              )}
            </div>
          )}

          <div className="grid gap-4 sm:grid-cols-2">
            {(!inspectInfo || inspectInfo.requiresPqcKey) && (
              <div>
                <label className="mb-1.5 block text-xs font-medium text-zinc-400">
                  ML-KEM-1024 Private Key
                </label>
                <Select
                  value={decKeyId}
                  onChange={(e) => setDecKeyId(e.target.value)}
                  className="w-full rounded-xl border border-zinc-800 bg-black px-3 py-2 text-xs text-zinc-100 focus:border-indigo-400 focus:outline-none"
                >
                  <option value="">-- Select PQC key --</option>
                  {keys.map((k) => (
                    <option key={k.id} value={k.id}>
                      {k.label}
                    </option>
                  ))}
                </Select>
                {selectedDecKey?.hasPassphrase && !isKeyUnlocked(decKeyId) && (
                  <input
                    type="password"
                    value={decKeyPass}
                    onChange={(e) => setDecKeyPass(e.target.value)}
                    placeholder="Private key unlock passphrase..."
                    className="mt-2 w-full rounded-xl border border-zinc-800/80 bg-black px-3 py-2 text-xs text-zinc-100 focus:border-indigo-400 focus:outline-none"
                  />
                )}
              </div>
            )}

            {(!inspectInfo || inspectInfo.requiresPassphrase) && (
              <div>
                <label className="mb-1.5 block text-xs font-medium text-zinc-400">
                  Message Passphrase (Argon2id)
                </label>
                <input
                  type="password"
                  value={decPassphrase}
                  onChange={(e) => setDecPassphrase(e.target.value)}
                  placeholder="Enter message passphrase..."
                  className="w-full rounded-xl border border-zinc-800/80 bg-black px-3.5 py-2 text-sm text-zinc-100 focus:border-indigo-400 focus:outline-none"
                />
              </div>
            )}
          </div>

          {decryptedResult && (
            <div className="space-y-2 rounded-xl border border-emerald-500/40 bg-emerald-500/10 p-4">
              <div className="flex items-center justify-between">
                <span className="flex items-center gap-1.5 text-xs font-semibold text-emerald-300">
                  <Unlock className="h-3.5 w-3.5" />
                  Decrypted Message
                </span>
                <button
                  type="button"
                  onClick={() => void copy("plain-out", decryptedResult.plaintext)}
                  className="flex items-center gap-1.5 rounded-lg border border-zinc-800 bg-zinc-900 px-3 py-1 text-xs font-medium text-emerald-300 hover:border-emerald-400/50"
                >
                  {copiedId === "plain-out" ? (
                    <>
                      <Check className="h-3.5 w-3.5" />
                      Copied
                    </>
                  ) : (
                    <>
                      <Copy className="h-3.5 w-3.5" />
                      Copy Plaintext
                    </>
                  )}
                </button>
              </div>
              <p
                className={`whitespace-pre-wrap wrap-break-word text-sm text-white transition-[filter] duration-150 ${
                  privacyBlur ? "blur-md select-none" : ""
                }`}
              >
                {decryptedResult.plaintext}
              </p>
            </div>
          )}

          <div className="flex justify-end border-t border-zinc-800/60 pt-3">
            <button
              type="button"
              disabled={busy || !armoredInput.trim()}
              onClick={() => void handleDecrypt()}
              className="rounded-xl bg-linear-to-r from-cyan-400 to-indigo-500 px-5 py-2.5 text-xs font-semibold text-black hover:brightness-110 disabled:opacity-40"
            >
              {busy ? "Decrypting..." : "Decrypt Message"}
            </button>
          </div>
        </section>
      )}

      <PasswordGeneratorModal
        open={genOpen}
        onClose={() => setGenOpen(false)}
        onUseSecret={(secret) => {
          setPassphrase(secret);
          setGenOpen(false);
        }}
      />
    </div>
  );
}
