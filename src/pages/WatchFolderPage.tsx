import { useCallback, useEffect, useState } from "react";
import { open } from "@tauri-apps/plugin-dialog";
import {
  CheckCircle2,
  FolderCog,
  FolderOpen,
  Play,
  ShieldAlert,
  Square,
} from "lucide-react";
import { loadEncryptionPresets, type EncryptionPreset } from "../lib/presets";
import { api, formatBytes } from "../lib/tauri";
import { useAutoDismiss } from "../lib/useAutoDismiss";
import type {
  CipherSuite,
  KdfPreset,
  KeyMode,
  KeyPairSummary,
  WatchStatus,
} from "../types/crypto";

export function WatchFolderPage() {
  const [status, setStatus] = useState<WatchStatus>({
    active: false,
    watchDir: null,
    outputDir: null,
    processedCount: 0,
    lastError: null,
    recentEvents: [],
  });
  const [watchDir, setWatchDir] = useState("");
  const [outputDir, setOutputDir] = useState("");
  const [presets] = useState<EncryptionPreset[]>(() => loadEncryptionPresets());
  const [selectedPresetId, setSelectedPresetId] = useState("");

  const [keys, setKeys] = useState<KeyPairSummary[]>([]);
  const [selectedKeyIds, setSelectedKeyIds] = useState<string[]>([]);
  const [externalKeys, setExternalKeys] = useState<string[]>([]);
  const [cipher, setCipher] = useState<CipherSuite>("XChaCha20Poly1305");
  const [keyMode, setKeyMode] = useState<KeyMode>("PqcHybrid");
  const [kdfPreset, setKdfPreset] = useState<KdfPreset>("Standard");
  const [extension, setExtension] = useState<".yec" | ".bin">(".yec");
  const [compress, setCompress] = useState(true);
  const [shredOriginal, setShredOriginal] = useState(true);
  const [shredPasses, setShredPasses] = useState(3);
  const [selfDestroy, setSelfDestroy] = useState(false);
  const [maxFailedAttempts, setMaxFailedAttempts] = useState(3);
  const [passphrase, setPassphrase] = useState("");

  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [notice, setNotice] = useState<string | null>(null);

  useAutoDismiss(error, () => setError(null), 6000);
  useAutoDismiss(notice, () => setNotice(null), 5000);

  const refreshStatus = useCallback(async () => {
    try {
      const s = await api.getWatchStatus();
      setStatus(s);
      if (s.watchDir && !watchDir) setWatchDir(s.watchDir);
      if (s.outputDir && !outputDir) setOutputDir(s.outputDir);
    } catch {
      // ignore background poll errors
    }
  }, [watchDir, outputDir]);

  useEffect(() => {
    api
      .listKeys()
      .then((list) => {
        setKeys(list);
        if (list[0]) setSelectedKeyIds([list[0].id]);
      })
      .catch(() => {});
    void refreshStatus();
    const id = window.setInterval(() => {
      void refreshStatus();
    }, 2000);
    return () => window.clearInterval(id);
  }, [refreshStatus]);

  const applyPreset = (presetId: string) => {
    setSelectedPresetId(presetId);
    const p = presets.find((x) => x.id === presetId);
    if (!p) return;
    setExtension(p.extension);
    setCipher(p.cipher);
    setKeyMode(p.keyMode);
    setKdfPreset(p.kdfPreset);
    setCompress(p.compress);
    setSelectedKeyIds(p.selectedKeyIds);
    setExternalKeys(p.externalKeys);
    setShredOriginal(p.shredOriginal);
    setShredPasses(p.shredPasses);
    setSelfDestroy(p.selfDestroy);
    setMaxFailedAttempts(p.maxFailedAttempts);
    setNotice(`Applied preset "${p.name}".`);
  };

  const handlePickDir = async (target: "watch" | "output") => {
    const dir = await open({
      directory: true,
      multiple: false,
      title:
        target === "watch"
          ? "Select Watch Folder (Auto-Encrypt)"
          : "Select Output Folder for .yec Binaries",
    });
    if (!dir || Array.isArray(dir)) return;
    if (target === "watch") setWatchDir(dir);
    else setOutputDir(dir);
  };

  const handleStart = async () => {
    setError(null);
    setNotice(null);
    if (!watchDir.trim()) {
      setError("Select a folder to watch.");
      return;
    }
    const recipientPublicKeys = [
      ...keys
        .filter((k) => selectedKeyIds.includes(k.id))
        .map((k) => k.publicKeyB64),
      ...externalKeys,
    ];
    setBusy(true);
    try {
      const next = await api.startWatchFolder({
        watchDir: watchDir.trim(),
        outputDir: outputDir.trim() || null,
        extension,
        cipher,
        keyMode,
        kdfPreset,
        passphrase: keyMode === "PqcHybrid" ? null : passphrase,
        recipientPublicKeys,
        compress,
        shredOriginal,
        shredPasses,
        maxFailedAttempts: selfDestroy ? maxFailedAttempts : 0,
      });
      setStatus(next);
      setNotice("Watch Folder active. New files dropped in it will be auto-encrypted.");
    } catch (err) {
      setError(String(err));
    } finally {
      setBusy(false);
    }
  };

  const handleStop = async () => {
    setBusy(true);
    try {
      const next = await api.stopWatchFolder();
      setStatus(next);
      setNotice("Watch Folder stopped.");
    } catch (err) {
      setError(String(err));
    } finally {
      setBusy(false);
    }
  };

  const toggleKey = (id: string) => {
    setSelectedKeyIds((prev) =>
      prev.includes(id) ? prev.filter((x) => x !== id) : [...prev, id]
    );
  };

  return (
    <div className="space-y-6">
      <header className="flex flex-wrap items-start justify-between gap-4">
        <div>
          <h2 className="flex items-center gap-2.5 text-2xl font-bold tracking-tight text-white">
            <FolderCog className="h-6 w-6 text-cyan-400" />
            <span>Watch Folder (Auto-Encrypt)</span>
          </h2>
          <p className="mt-1 text-sm text-zinc-400">
            Monitor a local folder and automatically encrypt every incoming file into a{" "}
            <code className="text-cyan-400">.yec</code> container using your chosen profile.
          </p>
        </div>

        <span
          className={`inline-flex items-center gap-2 rounded-full px-3.5 py-1.5 text-xs font-semibold ${
            status.active
              ? "border border-emerald-500/30 bg-emerald-500/15 text-emerald-300"
              : "border border-zinc-800 bg-[#09090d] text-zinc-400"
          }`}
        >
          <span
            className={`h-2 w-2 rounded-full ${
              status.active ? "animate-pulse bg-emerald-400" : "bg-zinc-600"
            }`}
          />
          {status.active
            ? `Watching (${status.processedCount} processed)`
            : "Stopped"}
        </span>
      </header>

      {(error || status.lastError) && (
        <div className="flex items-start gap-3 rounded-2xl border border-rose-500/40 bg-rose-500/10 p-4 text-sm text-rose-200">
          <ShieldAlert className="mt-0.5 h-5 w-5 shrink-0 text-rose-400" />
          <span>{error || status.lastError}</span>
        </div>
      )}

      {notice && (
        <div className="flex items-start gap-3 rounded-2xl border border-emerald-500/40 bg-emerald-500/10 p-4 text-sm text-emerald-200">
          <CheckCircle2 className="mt-0.5 h-5 w-5 shrink-0 text-emerald-400" />
          <span>{notice}</span>
        </div>
      )}

      {/* Configuration */}
      <section className="space-y-4 rounded-2xl border border-zinc-800/80 bg-[#09090d] p-5 shadow-xl">
        <div className="grid gap-4 sm:grid-cols-2">
          <div>
            <label className="mb-1.5 block text-xs font-medium text-zinc-400">
              Watched Folder
            </label>
            <div className="flex gap-2">
              <input
                type="text"
                readOnly
                value={watchDir}
                placeholder="Select folder to monitor..."
                className="min-w-0 flex-1 rounded-xl border border-zinc-800/80 bg-black px-3 py-2 font-mono text-xs text-zinc-200"
              />
              <button
                type="button"
                disabled={status.active}
                onClick={() => void handlePickDir("watch")}
                className="rounded-xl border border-zinc-800 bg-zinc-900 px-3 py-2 text-xs font-medium text-zinc-200 hover:border-cyan-400/50 disabled:opacity-40"
              >
                <FolderOpen className="h-4 w-4" />
              </button>
            </div>
          </div>

          <div>
            <label className="mb-1.5 block text-xs font-medium text-zinc-400">
              Output Folder (optional, defaults to watched folder)
            </label>
            <div className="flex gap-2">
              <input
                type="text"
                readOnly
                value={outputDir}
                placeholder="Same as watched folder"
                className="min-w-0 flex-1 rounded-xl border border-zinc-800/80 bg-black px-3 py-2 font-mono text-xs text-zinc-200"
              />
              <button
                type="button"
                disabled={status.active}
                onClick={() => void handlePickDir("output")}
                className="rounded-xl border border-zinc-800 bg-zinc-900 px-3 py-2 text-xs font-medium text-zinc-200 hover:border-cyan-400/50 disabled:opacity-40"
              >
                <FolderOpen className="h-4 w-4" />
              </button>
            </div>
          </div>
        </div>

        <div className="grid gap-4 sm:grid-cols-3">
          <div>
            <label className="mb-1.5 block text-xs font-medium text-zinc-400">
              Apply Encryption Preset
            </label>
            <select
              disabled={status.active}
              value={selectedPresetId}
              onChange={(e) => applyPreset(e.target.value)}
              className="w-full rounded-xl border border-zinc-800 bg-black px-3 py-2 text-xs text-zinc-100 focus:border-cyan-400 focus:outline-none disabled:opacity-40"
            >
              <option value="">-- Custom / Manual --</option>
              {presets.map((p) => (
                <option key={p.id} value={p.id}>
                  {p.name}
                </option>
              ))}
            </select>
          </div>

          <div>
            <label className="mb-1.5 block text-xs font-medium text-zinc-400">
              Key Mode
            </label>
            <select
              disabled={status.active}
              value={keyMode}
              onChange={(e) => setKeyMode(e.target.value as KeyMode)}
              className="w-full rounded-xl border border-zinc-800 bg-black px-3 py-2 text-xs text-zinc-100 focus:border-cyan-400 focus:outline-none disabled:opacity-40"
            >
              <option value="PqcHybrid">ML-KEM-1024 + X25519 (No passphrase needed)</option>
              <option value="DualFactor">Dual Factor (PQC + Argon2id Passphrase)</option>
              <option value="Passphrase">Argon2id Passphrase Only</option>
            </select>
          </div>

          <div>
            <label className="mb-1.5 block text-xs font-medium text-zinc-400">
              Cipher Suite
            </label>
            <select
              disabled={status.active}
              value={cipher}
              onChange={(e) => setCipher(e.target.value as CipherSuite)}
              className="w-full rounded-xl border border-zinc-800 bg-black px-3 py-2 text-xs text-zinc-100 focus:border-cyan-400 focus:outline-none disabled:opacity-40"
            >
              <option value="XChaCha20Poly1305">XChaCha20-Poly1305</option>
              <option value="Aes256Gcm">AES-256-GCM</option>
            </select>
          </div>
        </div>

        {keyMode !== "Passphrase" && (
          <div className="space-y-2">
            <label className="block text-xs font-medium text-zinc-400">
              PQC Recipients ({selectedKeyIds.length} selected)
            </label>
            <div className="flex flex-wrap gap-2">
              {keys.map((k) => {
                const active = selectedKeyIds.includes(k.id);
                return (
                  <button
                    key={k.id}
                    type="button"
                    disabled={status.active}
                    onClick={() => toggleKey(k.id)}
                    className={`rounded-xl border px-3 py-1.5 text-xs font-medium transition disabled:opacity-40 ${
                      active
                        ? "border-cyan-500/40 bg-cyan-500/15 text-cyan-300"
                        : "border-zinc-800 bg-black text-zinc-400 hover:text-zinc-200"
                    }`}
                  >
                    {k.label}
                  </button>
                );
              })}
              {keys.length === 0 && (
                <span className="text-xs text-zinc-500">
                  No PQC keys in vault — generate one or use PassphraseOnly mode.
                </span>
              )}
            </div>
          </div>
        )}

        {keyMode !== "PqcHybrid" && (
          <div>
            <label className="mb-1.5 block text-xs font-medium text-zinc-400">
              Argon2id Passphrase (kept in memory only while watching)
            </label>
            <input
              type="password"
              disabled={status.active}
              value={passphrase}
              onChange={(e) => setPassphrase(e.target.value)}
              placeholder="Enter passphrase for auto-encryption..."
              className="w-full rounded-xl border border-zinc-800/80 bg-black px-3.5 py-2 text-sm text-zinc-100 placeholder:text-zinc-600 focus:border-cyan-400 focus:outline-none disabled:opacity-40"
            />
          </div>
        )}

        <div className="flex flex-wrap gap-5 pt-1 text-xs text-zinc-300">
          <label className="flex cursor-pointer items-center gap-2">
            <input
              type="checkbox"
              disabled={status.active}
              checked={shredOriginal}
              onChange={(e) => setShredOriginal(e.target.checked)}
              className="h-4 w-4 accent-rose-500"
            />
            <span>Shred original file after encrypting ({shredPasses}-pass)</span>
          </label>
          <label className="flex cursor-pointer items-center gap-2">
            <input
              type="checkbox"
              disabled={status.active}
              checked={compress}
              onChange={(e) => setCompress(e.target.checked)}
              className="h-4 w-4 accent-cyan-400"
            />
            <span>Deflate compression</span>
          </label>
          <label className="flex cursor-pointer items-center gap-2">
            <input
              type="checkbox"
              disabled={status.active}
              checked={selfDestroy}
              onChange={(e) => setSelfDestroy(e.target.checked)}
              className="h-4 w-4 accent-rose-500"
            />
            <span>Self-Destroy after {maxFailedAttempts} failed attempts</span>
          </label>
        </div>

        <div className="flex justify-end gap-2.5 border-t border-zinc-800/60 pt-3">
          {status.active ? (
            <button
              type="button"
              disabled={busy}
              onClick={() => void handleStop()}
              className="flex items-center gap-2 rounded-xl bg-rose-500 px-5 py-2.5 text-xs font-semibold text-white hover:bg-rose-400 disabled:opacity-40"
            >
              <Square className="h-3.5 w-3.5" />
              Stop Watching
            </button>
          ) : (
            <button
              type="button"
              disabled={busy || !watchDir}
              onClick={() => void handleStart()}
              className="flex items-center gap-2 rounded-xl bg-linear-to-r from-cyan-400 to-indigo-500 px-5 py-2.5 text-xs font-semibold text-black hover:brightness-110 disabled:opacity-40"
            >
              <Play className="h-3.5 w-3.5" />
              Start Watching Folder
            </button>
          )}
        </div>
      </section>

      {/* Recent Auto-Encrypted Events */}
      {status.recentEvents.length > 0 && (
        <section className="space-y-3 rounded-2xl border border-zinc-800/80 bg-[#09090d] p-5 shadow-xl">
          <h3 className="text-xs font-semibold uppercase tracking-wider text-zinc-400">
            Recent Auto-Encrypted Files
          </h3>
          <div className="space-y-2">
            {status.recentEvents.map((ev, idx) => (
              <div
                key={`${ev.timestamp}-${idx}`}
                className="flex flex-wrap items-center justify-between gap-2 rounded-xl border border-zinc-800/80 bg-black/70 px-4 py-2.5 text-xs"
              >
                <div className="min-w-0">
                  <span className="font-semibold text-white">{ev.sourceName}</span>
                  <span className="mx-2 text-zinc-600">→</span>
                  <span className="font-mono text-cyan-300">{ev.outputPath}</span>
                </div>
                <div className="flex items-center gap-2 text-[11px] text-zinc-400">
                  <span>{formatBytes(ev.encryptedSize)}</span>
                  {ev.shredded && (
                    <span className="rounded bg-rose-500/15 px-1.5 py-0.5 text-rose-300">
                      Original Shredded
                    </span>
                  )}
                </div>
              </div>
            ))}
          </div>
        </section>
      )}
    </div>
  );
}
