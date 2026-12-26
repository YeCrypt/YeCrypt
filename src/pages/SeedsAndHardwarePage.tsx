import { useEffect, useState } from "react";
import {
  CheckCircle2,
  Copy,
  Dices,
  KeyRound,
  Lock,
  ShieldAlert,
  ShieldCheck,
  Trash2,
  Unlock,
  Usb,
} from "lucide-react";
import Select from "../components/Select";
import { api } from "../lib/tauri";
import type { DecryptedVaultItem, VaultItemMetadata } from "../types/crypto";

type Bip39Result = Awaited<ReturnType<typeof api.validateBip39Phrase>>;
type PqcKey = Awaited<ReturnType<typeof api.listKeys>>[number];

export function SeedsAndHardwarePage() {
  const [tab, setTab] = useState<"seed" | "hw">("seed");
  const [pqcKeys, setPqcKeys] = useState<PqcKey[]>([]);
  const [selectedKeyId, setSelectedKeyId] = useState("");
  const [entryPass, setEntryPass] = useState("");
  const [keyPass, setKeyPass] = useState("");

  // BIP-39 Seed state
  const [walletName, setWalletName] = useState("");
  const [chain, setChain] = useState("Bitcoin / EVM");
  const [phrase, setPhrase] = useState("");
  const [passphrase25, setPassphrase25] = useState("");
  const [derivationPath, setDerivationPath] = useState("m/84'/0'/0'");
  const [seedNotes, setSeedNotes] = useState("");
  const [validation, setValidation] = useState<Bip39Result | null>(null);

  // Hardware Key state
  const [deviceName, setDeviceName] = useState("YubiKey 5C NFC");
  const [serialNumber, setSerialNumber] = useState("");
  const [pin, setPin] = useState("");
  const [puk, setPuk] = useState("");
  const [managementKey, setManagementKey] = useState("");
  const [recoveryCodes, setRecoveryCodes] = useState("");
  const [hwNotes, setHwNotes] = useState("");

  // Stored items
  const [items, setItems] = useState<VaultItemMetadata[]>([]);
  const [unlocked, setUnlocked] = useState<Record<string, DecryptedVaultItem>>({});
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [notice, setNotice] = useState<string | null>(null);
  const [copiedId, setCopiedId] = useState<string | null>(null);

  const loadVault = async () => {
    try {
      const [keys, allItems] = await Promise.all([
        api.listKeys().catch(() => []),
        api.listVaultItemMetadata().catch(() => []),
      ]);
      setPqcKeys(keys);
      if (keys.length > 0 && !selectedKeyId) setSelectedKeyId(keys[0].id);
      setItems(
        allItems.filter((i) => i.kind === "seed_phrase" || i.kind === "hardware_key")
      );
    } catch (e) {
      setError(String(e));
    }
  };

  useEffect(() => {
    void loadVault();
  }, []);

  useEffect(() => {
    if (!phrase.trim()) {
      setValidation(null);
      return;
    }
    void api.validateBip39Phrase(phrase).then(setValidation).catch(() => {});
  }, [phrase]);

  const handleGenerateSeed = async (words: number) => {
    setError(null);
    try {
      setPhrase(await api.generateBip39Phrase(words));
    } catch (e) {
      setError(String(e));
    }
  };

  const handleSaveSeed = async () => {
    if (!selectedKeyId) {
      setError("Create or select a PQC Key first.");
      return;
    }
    if (!entryPass.trim()) {
      setError("Enter an Argon2id entry passphrase to seal this seed.");
      return;
    }
    if (!phrase.trim()) {
      setError("Enter or generate a BIP-39 seed phrase.");
      return;
    }
    setBusy(true);
    setError(null);
    setNotice(null);
    try {
      const words = phrase.trim().split(/\s+/).length;
      await api.saveVaultItem({
        keyId: selectedKeyId,
        itemPassphrase: entryPass,
        itemId: null,
        title: walletName.trim() || "BIP-39 Seed Phrase",
        category: chain.trim() || "Crypto",
        notes: seedNotes,
        fields: {
          kind: "seed_phrase",
          walletName: walletName.trim() || "Wallet",
          chain,
          wordCount: words,
          phrase: phrase.trim(),
          passphrase25,
          derivationPath,
        },
      });
      setWalletName("");
      setPhrase("");
      setPassphrase25("");
      setSeedNotes("");
      setNotice("BIP-39 Seed Phrase encrypted with ML-KEM-1024 + XChaCha20-Poly1305.");
      await loadVault();
    } catch (e) {
      setError(String(e));
    } finally {
      setBusy(false);
    }
  };

  const handleSaveHardwareKey = async () => {
    if (!selectedKeyId) {
      setError("Create or select a PQC Key first.");
      return;
    }
    if (!entryPass.trim()) {
      setError("Enter an Argon2id entry passphrase to seal these codes.");
      return;
    }
    setBusy(true);
    setError(null);
    setNotice(null);
    try {
      await api.saveVaultItem({
        keyId: selectedKeyId,
        itemPassphrase: entryPass,
        itemId: null,
        title: deviceName.trim() || "Hardware Key",
        category: "FIDO2 / YubiKey",
        notes: hwNotes,
        fields: {
          kind: "hardware_key",
          deviceName: deviceName.trim() || "Hardware Key",
          serialNumber,
          pin,
          puk,
          managementKey,
          recoveryCodes,
        },
      });
      setSerialNumber("");
      setPin("");
      setPuk("");
      setManagementKey("");
      setRecoveryCodes("");
      setHwNotes("");
      setNotice("Hardware Key PIN/PUK & Recovery Codes sealed in PQC Vault.");
      await loadVault();
    } catch (e) {
      setError(String(e));
    } finally {
      setBusy(false);
    }
  };

  const handleUnlock = async (item: VaultItemMetadata) => {
    if (!entryPass.trim()) {
      setError("Enter your entry passphrase in the Vault Lock bar to decrypt.");
      return;
    }
    setError(null);
    try {
      const dec = await api.decryptVaultItem(item.id, item.keyId, keyPass || null, entryPass);
      setUnlocked((prev) => ({ ...prev, [item.id]: dec }));
    } catch (e) {
      setError(String(e));
    }
  };

  const handleDelete = async (id: string) => {
    try {
      await api.deleteVaultItem(id);
      setUnlocked((prev) => {
        const next = { ...prev };
        delete next[id];
        return next;
      });
      await loadVault();
    } catch (e) {
      setError(String(e));
    }
  };

  return (
    <div className="space-y-6">
      <div className="flex flex-wrap items-start justify-between gap-4">
        <div>
          <h1 className="text-2xl font-bold tracking-tight text-white">
            BIP-39 Seeds &amp; Hardware Key Codes
          </h1>
          <p className="mt-1 text-sm text-zinc-400">
            100% offline BIP-39 mnemonic validator (2048-word dictionary &amp; SHA-256 checksum) and
            PQC-encrypted vault for wallet seeds, YubiKey / FIDO2 PIN/PUK, and critical recovery
            codes.
          </p>
        </div>

        <div className="flex items-center gap-1 rounded-xl border border-zinc-800 bg-zinc-900/70 p-1">
          <button
            type="button"
            onClick={() => setTab("seed")}
            className={`inline-flex items-center gap-1.5 rounded-lg px-3 py-1.5 text-xs font-medium cursor-pointer ${
              tab === "seed" ? "bg-cyan-500/20 text-cyan-300" : "text-zinc-400 hover:text-zinc-200"
            }`}
          >
            <KeyRound className="h-3.5 w-3.5" /> BIP-39 Validator &amp; Seed
          </button>
          <button
            type="button"
            onClick={() => setTab("hw")}
            className={`inline-flex items-center gap-1.5 rounded-lg px-3 py-1.5 text-xs font-medium cursor-pointer ${
              tab === "hw" ? "bg-cyan-500/20 text-cyan-300" : "text-zinc-400 hover:text-zinc-200"
            }`}
          >
            <Usb className="h-3.5 w-3.5" /> Hardware Key PIN/PUK
          </button>
        </div>
      </div>

      {error && (
        <div className="rounded-xl border border-rose-500/40 bg-rose-500/10 p-3 text-sm text-rose-300">
          {error}
        </div>
      )}
      {notice && (
        <div className="flex items-center gap-2 rounded-xl border border-emerald-500/40 bg-emerald-500/10 p-3 text-sm text-emerald-200">
          <CheckCircle2 className="h-4 w-4 shrink-0 text-emerald-400" />
          <span>{notice}</span>
        </div>
      )}

      {/* Vault Key & Passphrase Bar */}
      <section className="rounded-2xl border border-zinc-800/80 bg-[#09090d] p-4 grid gap-3 sm:grid-cols-3">
        <div>
          <label className="mb-1 block text-[11px] text-zinc-400">PQC Encryption Key</label>
          <Select value={selectedKeyId} onChange={(e) => setSelectedKeyId(e.target.value)}>
            {pqcKeys.map((k) => (
              <option key={k.id} value={k.id}>
                {k.label}
              </option>
            ))}
          </Select>
        </div>
        <div>
          <label className="mb-1 block text-[11px] text-zinc-400">Entry Argon2id Passphrase</label>
          <input
            type="password"
            value={entryPass}
            onChange={(e) => setEntryPass(e.target.value)}
            placeholder="Used to seal & unlock entries..."
            className="w-full rounded-xl border border-zinc-800 bg-zinc-950 px-3 py-1.5 text-xs text-zinc-100 focus:border-cyan-500/50 focus:outline-none"
          />
        </div>
        <div>
          <label className="mb-1 block text-[11px] text-zinc-400">PQC Key Passphrase (optional)</label>
          <input
            type="password"
            value={keyPass}
            onChange={(e) => setKeyPass(e.target.value)}
            placeholder="If your PQC key is locked..."
            className="w-full rounded-xl border border-zinc-800 bg-zinc-950 px-3 py-1.5 text-xs text-zinc-100 focus:border-cyan-500/50 focus:outline-none"
          />
        </div>
      </section>

      {tab === "seed" ? (
        <section className="rounded-2xl border border-zinc-800/80 bg-[#09090d] p-5 space-y-4">
          <div className="flex flex-wrap items-center justify-between gap-2">
            <h2 className="text-xs font-semibold uppercase tracking-wider text-zinc-400">
              Offline BIP-39 Validator &amp; Seed Storage
            </h2>
            <div className="flex items-center gap-2">
              <button
                type="button"
                onClick={() => void handleGenerateSeed(12)}
                className="inline-flex items-center gap-1 rounded-xl border border-zinc-800 bg-zinc-900 px-3 py-1.5 text-xs text-zinc-300 hover:bg-zinc-800 cursor-pointer"
              >
                <Dices className="h-3.5 w-3.5 text-cyan-400" /> Generate 12 words
              </button>
              <button
                type="button"
                onClick={() => void handleGenerateSeed(24)}
                className="inline-flex items-center gap-1 rounded-xl border border-zinc-800 bg-zinc-900 px-3 py-1.5 text-xs text-zinc-300 hover:bg-zinc-800 cursor-pointer"
              >
                <Dices className="h-3.5 w-3.5 text-indigo-400" /> Generate 24 words
              </button>
            </div>
          </div>

          <textarea
            value={phrase}
            onChange={(e) => setPhrase(e.target.value)}
            rows={3}
            spellCheck={false}
            placeholder="Paste 12, 15, 18, 21, or 24 BIP-39 words separated by spaces to validate checksum offline..."
            className="w-full rounded-xl border border-zinc-800 bg-zinc-950 p-3 font-mono text-xs text-zinc-100 focus:border-cyan-500/50 focus:outline-none"
          />

          {validation && (
            <div
              className={`rounded-xl border p-3 text-xs flex items-start gap-2 ${
                validation.valid
                  ? "border-emerald-500/40 bg-emerald-500/10 text-emerald-200"
                  : "border-rose-500/40 bg-rose-500/10 text-rose-200"
              }`}
            >
              {validation.valid ? (
                <ShieldCheck className="h-4 w-4 shrink-0 text-emerald-400" />
              ) : (
                <ShieldAlert className="h-4 w-4 shrink-0 text-rose-400" />
              )}
              <div>
                <div className="font-semibold">{validation.message}</div>
                <div className="mt-0.5 text-[11px] opacity-80">
                  Words: {validation.wordCount} · Dictionary:{" "}
                  {validation.invalidWords.length === 0 ? "OK" : "Errors"} · SHA-256 Checksum:{" "}
                  {validation.checksumValid ? "Valid" : "Invalid"}
                </div>
              </div>
            </div>
          )}

          <div className="grid gap-3 sm:grid-cols-4">
            <input
              type="text"
              value={walletName}
              onChange={(e) => setWalletName(e.target.value)}
              placeholder="Wallet label (e.g. Ledger Main)"
              className="rounded-xl border border-zinc-800 bg-zinc-950 px-3 py-1.5 text-xs text-zinc-100"
            />
            <input
              type="text"
              value={chain}
              onChange={(e) => setChain(e.target.value)}
              placeholder="Chain / Network"
              className="rounded-xl border border-zinc-800 bg-zinc-950 px-3 py-1.5 text-xs text-zinc-100"
            />
            <input
              type="password"
              value={passphrase25}
              onChange={(e) => setPassphrase25(e.target.value)}
              placeholder="25th word passphrase (opt.)"
              className="rounded-xl border border-zinc-800 bg-zinc-950 px-3 py-1.5 text-xs text-zinc-100"
            />
            <input
              type="text"
              value={derivationPath}
              onChange={(e) => setDerivationPath(e.target.value)}
              placeholder="Derivation path"
              className="rounded-xl border border-zinc-800 bg-zinc-950 px-3 py-1.5 font-mono text-xs text-zinc-100"
            />
          </div>

          <div className="flex flex-wrap items-center justify-between gap-3">
            <input
              type="text"
              value={seedNotes}
              onChange={(e) => setSeedNotes(e.target.value)}
              placeholder="Optional notes..."
              className="flex-1 min-w-220px rounded-xl border border-zinc-800 bg-zinc-950 px-3 py-1.5 text-xs text-zinc-100"
            />
            <button
              type="button"
              disabled={busy}
              onClick={() => void handleSaveSeed()}
              className="inline-flex items-center gap-2 rounded-xl bg-cyan-500 px-4 py-2 text-sm font-semibold text-zinc-950 hover:bg-cyan-400 disabled:opacity-50 cursor-pointer"
            >
              <Lock className="h-4 w-4" />
              Encrypt &amp; Save Seed
            </button>
          </div>
        </section>
      ) : (
        <section className="rounded-2xl border border-zinc-800/80 bg-[#09090d] p-5 space-y-4">
          <h2 className="text-xs font-semibold uppercase tracking-wider text-zinc-400">
            Hardware Key PIN / PUK &amp; Recovery Codes
          </h2>
          <div className="grid gap-3 sm:grid-cols-2">
            <input
              type="text"
              value={deviceName}
              onChange={(e) => setDeviceName(e.target.value)}
              placeholder="Device name (e.g. YubiKey 5C NFC Primary)"
              className="rounded-xl border border-zinc-800 bg-zinc-950 px-3 py-1.5 text-xs text-zinc-100"
            />
            <input
              type="text"
              value={serialNumber}
              onChange={(e) => setSerialNumber(e.target.value)}
              placeholder="Serial number"
              className="rounded-xl border border-zinc-800 bg-zinc-950 px-3 py-1.5 font-mono text-xs text-zinc-100"
            />
            <input
              type="password"
              value={pin}
              onChange={(e) => setPin(e.target.value)}
              placeholder="FIDO2 / PIV PIN"
              className="rounded-xl border border-zinc-800 bg-zinc-950 px-3 py-1.5 font-mono text-xs text-zinc-100"
            />
            <input
              type="password"
              value={puk}
              onChange={(e) => setPuk(e.target.value)}
              placeholder="PUK (PIN Unblocking Key)"
              className="rounded-xl border border-zinc-800 bg-zinc-950 px-3 py-1.5 font-mono text-xs text-zinc-100"
            />
          </div>
          <input
            type="password"
            value={managementKey}
            onChange={(e) => setManagementKey(e.target.value)}
            placeholder="PIV Management Key (optional)"
            className="w-full rounded-xl border border-zinc-800 bg-zinc-950 px-3 py-1.5 font-mono text-xs text-zinc-100"
          />
          <textarea
            value={recoveryCodes}
            onChange={(e) => setRecoveryCodes(e.target.value)}
            rows={4}
            placeholder="Critical account recovery codes (GitHub, Proton, AWS root, etc.)..."
            className="w-full rounded-xl border border-zinc-800 bg-zinc-950 p-3 font-mono text-xs text-zinc-100"
          />
          <div className="flex flex-wrap items-center justify-between gap-3">
            <input
              type="text"
              value={hwNotes}
              onChange={(e) => setHwNotes(e.target.value)}
              placeholder="Optional notes..."
              className="flex-1 min-w-220px rounded-xl border border-zinc-800 bg-zinc-950 px-3 py-1.5 text-xs text-zinc-100"
            />
            <button
              type="button"
              disabled={busy}
              onClick={() => void handleSaveHardwareKey()}
              className="inline-flex items-center gap-2 rounded-xl bg-cyan-500 px-4 py-2 text-sm font-semibold text-zinc-950 hover:bg-cyan-400 disabled:opacity-50 cursor-pointer"
            >
              <Lock className="h-4 w-4" />
              Encrypt &amp; Save Hardware Key
            </button>
          </div>
        </section>
      )}

      {/* Encrypted Vault List */}
      <section className="rounded-2xl border border-zinc-800/80 bg-[#09090d] p-4 space-y-3">
        <h2 className="text-xs font-semibold uppercase tracking-wider text-zinc-400">
          Stored Seeds &amp; Hardware Key Records ({items.length})
        </h2>
        {items.length === 0 ? (
          <p className="text-xs text-zinc-500">No encrypted seeds or hardware key codes saved yet.</p>
        ) : (
          <div className="space-y-2.5">
            {items.map((item) => {
              const dec = unlocked[item.id];
              return (
                <div
                  key={item.id}
                  className="rounded-xl border border-zinc-800/80 bg-zinc-950/60 p-3.5 space-y-2 text-xs"
                >
                  <div className="flex flex-wrap items-center justify-between gap-2">
                    <div className="flex items-center gap-2">
                      <span className="rounded bg-cyan-500/15 px-2 py-0.5 text-[10px] font-semibold uppercase text-cyan-300">
                        {item.kind === "seed_phrase" ? "BIP-39 Seed" : "Hardware Key"}
                      </span>
                      <span className="font-semibold text-white">
                        {dec ? dec.title : `Encrypted Item #${item.id.slice(0, 8)}`}
                      </span>
                      <span className="font-mono text-[11px] text-zinc-500">
                        {item.updatedAt.slice(0, 10)}
                      </span>
                    </div>
                    <div className="flex items-center gap-2">
                      {!dec && (
                        <button
                          type="button"
                          onClick={() => void handleUnlock(item)}
                          className="inline-flex items-center gap-1 rounded-lg border border-cyan-500/40 bg-cyan-500/10 px-2.5 py-1 text-[11px] text-cyan-200 hover:bg-cyan-500/20 cursor-pointer"
                        >
                          <Unlock className="h-3 w-3" /> Unlock
                        </button>
                      )}
                      <button
                        type="button"
                        onClick={() => void handleDelete(item.id)}
                        className="rounded p-1 text-zinc-500 hover:text-rose-400 cursor-pointer"
                      >
                        <Trash2 className="h-3.5 w-3.5" />
                      </button>
                    </div>
                  </div>

                  {dec && dec.fields.kind === "seed_phrase" && (
                    <div className="space-y-1.5 border-t border-zinc-800/60 pt-2">
                      <div className="text-[11px] text-zinc-400">
                        {dec.fields.chain} · {dec.fields.wordCount} words · Path:{" "}
                        <span className="font-mono text-zinc-300">{dec.fields.derivationPath}</span>
                      </div>
                      <div className="flex items-center justify-between gap-2 rounded-lg border border-zinc-800 bg-black p-2.5 font-mono text-xs text-cyan-100">
                        <span className="break-all">{dec.fields.phrase}</span>
                        <button
                          type="button"
                          onClick={async () => {
                            if (dec.fields.kind !== "seed_phrase") return;
                            await navigator.clipboard.writeText(dec.fields.phrase);
                            setCopiedId(item.id);
                            setTimeout(() => setCopiedId(null), 1500);
                          }}
                          className="shrink-0 text-cyan-400 hover:underline cursor-pointer"
                        >
                          <Copy className="h-3.5 w-3.5" />
                        </button>
                      </div>
                      {copiedId === item.id && (
                        <span className="text-[10px] text-emerald-400">Copied to clipboard</span>
                      )}
                    </div>
                  )}

                  {dec && dec.fields.kind === "hardware_key" && (
                    <div className="grid gap-2 border-t border-zinc-800/60 pt-2 font-mono text-[11px] sm:grid-cols-2">
                      <div>Serial: {dec.fields.serialNumber || "—"}</div>
                      <div>PIN: {dec.fields.pin || "—"}</div>
                      <div>PUK: {dec.fields.puk || "—"}</div>
                      <div>Mgmt Key: {dec.fields.managementKey || "—"}</div>
                      {dec.fields.recoveryCodes && (
                        <pre className="sm:col-span-2 whitespace-pre-wrap rounded-lg border border-zinc-800 bg-black p-2 text-zinc-200">
                          {dec.fields.recoveryCodes}
                        </pre>
                      )}
                    </div>
                  )}
                </div>
              );
            })}
          </div>
        )}
      </section>
    </div>
  );
}
