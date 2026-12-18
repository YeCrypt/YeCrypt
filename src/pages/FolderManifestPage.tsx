import Select from "../components/Select";
import { useEffect, useState } from "react";
import { open, save } from "@tauri-apps/plugin-dialog";
import {
  CheckCircle2,
  FileDiff,
  FilePlus2,
  FolderCheck,
  FolderOpen,
  MinusCircle,
  ShieldAlert,
  ShieldCheck,
  XCircle,
} from "lucide-react";
import { useVaultSession } from "../lib/session";
import { api, formatBytes } from "../lib/tauri";
import { useAutoDismiss } from "../lib/useAutoDismiss";
import type {
  ManifestCreateResult,
  ManifestVerifyReport,
  SigningKeySummary,
} from "../types/crypto";

export function FolderManifestPage() {
  const [mode, setMode] = useState<"create" | "verify">("create");
  const [keys, setKeys] = useState<SigningKeySummary[]>([]);
  const { getKeyPassphrase, isKeyUnlocked, rememberKeyPassphrase } = useVaultSession();

  // Create state
  const [createFolder, setCreateFolder] = useState("");
  const [selectedKeyId, setSelectedKeyId] = useState("");
  const [keyPass, setKeyPass] = useState("");
  const [createRes, setCreateRes] = useState<ManifestCreateResult | null>(null);

  // Verify state
  const [verifyFolder, setVerifyFolder] = useState("");
  const [manifestFile, setManifestFile] = useState("");
  const [verifyRep, setVerifyRep] = useState<ManifestVerifyReport | null>(null);

  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);

  useAutoDismiss(error, () => setError(null), 6000);

  useEffect(() => {
    api
      .listSigningKeys()
      .then((list) => {
        setKeys(list);
        if (list[0]) setSelectedKeyId(list[0].id);
      })
      .catch(() => {});
  }, []);

  const selectedKey = keys.find((k) => k.id === selectedKeyId);
  const effectivePass =
    keyPass || (selectedKeyId ? getKeyPassphrase(selectedKeyId) ?? "" : "");

  const handleBrowseFolder = async (target: "create" | "verify") => {
    const dir = await open({
      directory: true,
      multiple: false,
      title: "Select Folder",
    });
    if (!dir || Array.isArray(dir)) return;
    if (target === "create") {
      setCreateFolder(dir);
      setCreateRes(null);
    } else {
      setVerifyFolder(dir);
      setVerifyRep(null);
    }
  };

  const handleBrowseManifest = async () => {
    const f = await open({
      multiple: false,
      title: "Select Signed .yec-manifest",
      filters: [{ name: "YeCrypt Folder Manifest", extensions: ["yec-manifest"] }],
    });
    if (f && !Array.isArray(f)) {
      setManifestFile(f);
      setVerifyRep(null);
    }
  };

  const handleCreate = async () => {
    setError(null);
    setCreateRes(null);
    if (!createFolder || !selectedKeyId) {
      setError("Select a folder and an ML-DSA-87 signing key.");
      return;
    }
    const dest = await save({
      title: "Save Signed Folder Snapshot",
      defaultPath: "folder-snapshot.yec-manifest",
      filters: [{ name: "YeCrypt Folder Manifest", extensions: ["yec-manifest"] }],
    });
    if (!dest) return;
    setBusy(true);
    try {
      const res = await api.createFolderManifest(
        createFolder,
        dest,
        selectedKeyId,
        selectedKey?.hasPassphrase ? effectivePass || null : null
      );
      if (selectedKey?.hasPassphrase && effectivePass) {
        rememberKeyPassphrase(selectedKeyId, effectivePass);
      }
      setCreateRes(res);
    } catch (err) {
      setError(String(err));
    } finally {
      setBusy(false);
    }
  };

  const handleVerify = async () => {
    setError(null);
    setVerifyRep(null);
    if (!verifyFolder || !manifestFile) {
      setError("Select both the target folder and the .yec-manifest file.");
      return;
    }
    setBusy(true);
    try {
      setVerifyRep(await api.verifyFolderManifest(verifyFolder, manifestFile));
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
            <FolderCheck className="h-6 w-6 text-cyan-400" />
            <span>Folder Snapshot &amp; Integrity (.yec-manifest)</span>
          </h2>
          <p className="mt-1 text-sm text-zinc-400">
            Sign a folder&rsquo;s entire SHA3-256 file tree with{" "}
            <strong className="text-cyan-300">ML-DSA-87 + Ed25519</strong> and detect added, removed, or modified files later.
          </p>
        </div>

        <div className="flex rounded-xl border border-zinc-800 bg-[#09090d] p-1">
          <button
            type="button"
            onClick={() => setMode("create")}
            className={`rounded-lg px-3.5 py-1.5 text-xs font-semibold transition ${
              mode === "create"
                ? "bg-cyan-500/15 text-cyan-300"
                : "text-zinc-400 hover:text-zinc-200"
            }`}
          >
            Create Snapshot
          </button>
          <button
            type="button"
            onClick={() => setMode("verify")}
            className={`rounded-lg px-3.5 py-1.5 text-xs font-semibold transition ${
              mode === "verify"
                ? "bg-indigo-500/15 text-indigo-300"
                : "text-zinc-400 hover:text-zinc-200"
            }`}
          >
            Verify &amp; Diff Folder
          </button>
        </div>
      </header>

      {error && (
        <div className="flex items-start gap-3 rounded-2xl border border-rose-500/40 bg-rose-500/10 p-4 text-sm text-rose-200">
          <ShieldAlert className="mt-0.5 h-5 w-5 shrink-0 text-rose-400" />
          <span>{error}</span>
        </div>
      )}

      {mode === "create" ? (
        <section className="space-y-4 rounded-2xl border border-zinc-800/80 bg-[#09090d] p-5 shadow-xl">
          <div className="grid gap-4 sm:grid-cols-2">
            <div>
              <label className="mb-1.5 block text-xs font-medium text-zinc-400">
                Target Folder to Snapshot
              </label>
              <div className="flex gap-2">
                <input
                  type="text"
                  readOnly
                  value={createFolder}
                  placeholder="Select folder..."
                  className="min-w-0 flex-1 rounded-xl border border-zinc-800/80 bg-black px-3 py-2 font-mono text-xs text-zinc-200"
                />
                <button
                  type="button"
                  onClick={() => void handleBrowseFolder("create")}
                  className="rounded-xl border border-zinc-800 bg-zinc-900 px-3 py-2 text-xs text-zinc-200 hover:border-cyan-400/50"
                >
                  <FolderOpen className="h-4 w-4" />
                </button>
              </div>
            </div>

            <div>
              <label className="mb-1.5 block text-xs font-medium text-zinc-400">
                ML-DSA-87 + Ed25519 Signing Key
              </label>
              <Select
                value={selectedKeyId}
                onChange={(e) => setSelectedKeyId(e.target.value)}
                className="w-full rounded-xl border border-zinc-800 bg-black px-3 py-2 text-xs text-zinc-100 focus:border-cyan-400 focus:outline-none"
              >
                {keys.length === 0 && <option value="">No signing keys in vault</option>}
                {keys.map((k) => (
                  <option key={k.id} value={k.id}>
                    {k.label} ({k.fingerprintHex.slice(0, 12)}...)
                  </option>
                ))}
              </Select>
            </div>
          </div>

          {selectedKey?.hasPassphrase && !isKeyUnlocked(selectedKeyId) && (
            <div>
              <label className="mb-1.5 block text-xs font-medium text-zinc-400">
                Signing Key Passphrase
              </label>
              <input
                type="password"
                value={keyPass}
                onChange={(e) => setKeyPass(e.target.value)}
                placeholder="Unlock passphrase for selected signing key..."
                className="w-full rounded-xl border border-zinc-800/80 bg-black px-3.5 py-2 text-sm text-zinc-100 focus:border-cyan-400 focus:outline-none"
              />
            </div>
          )}

          {createRes && (
            <div className="flex items-start gap-3 rounded-xl border border-emerald-500/40 bg-emerald-500/10 p-4 text-xs text-emerald-200">
              <CheckCircle2 className="mt-0.5 h-4 w-4 shrink-0 text-emerald-400" />
              <div className="space-y-1">
                <p className="font-semibold text-emerald-300">
                  Signed snapshot created ({createRes.fileCount} files ·{" "}
                  {formatBytes(createRes.totalSize)})
                </p>
                <p className="font-mono break-all text-zinc-300">
                  {createRes.manifestPath}
                </p>
              </div>
            </div>
          )}

          <div className="flex justify-end border-t border-zinc-800/60 pt-3">
            <button
              type="button"
              disabled={busy || !createFolder || !selectedKeyId}
              onClick={() => void handleCreate()}
              className="rounded-xl bg-linear-to-r from-cyan-400 to-indigo-500 px-5 py-2.5 text-xs font-semibold text-black hover:brightness-110 disabled:opacity-40"
            >
              {busy ? "Signing Snapshot..." : "Sign & Export .yec-manifest"}
            </button>
          </div>
        </section>
      ) : (
        <section className="space-y-4 rounded-2xl border border-zinc-800/80 bg-[#09090d] p-5 shadow-xl">
          <div className="grid gap-4 sm:grid-cols-2">
            <div>
              <label className="mb-1.5 block text-xs font-medium text-zinc-400">
                Folder to Verify
              </label>
              <div className="flex gap-2">
                <input
                  type="text"
                  readOnly
                  value={verifyFolder}
                  placeholder="Select folder..."
                  className="min-w-0 flex-1 rounded-xl border border-zinc-800/80 bg-black px-3 py-2 font-mono text-xs text-zinc-200"
                />
                <button
                  type="button"
                  onClick={() => void handleBrowseFolder("verify")}
                  className="rounded-xl border border-zinc-800 bg-zinc-900 px-3 py-2 text-xs text-zinc-200 hover:border-indigo-400/50"
                >
                  <FolderOpen className="h-4 w-4" />
                </button>
              </div>
            </div>

            <div>
              <label className="mb-1.5 block text-xs font-medium text-zinc-400">
                Signed Manifest (.yec-manifest)
              </label>
              <div className="flex gap-2">
                <input
                  type="text"
                  readOnly
                  value={manifestFile}
                  placeholder="Select .yec-manifest..."
                  className="min-w-0 flex-1 rounded-xl border border-zinc-800/80 bg-black px-3 py-2 font-mono text-xs text-zinc-200"
                />
                <button
                  type="button"
                  onClick={() => void handleBrowseManifest()}
                  className="rounded-xl border border-zinc-800 bg-zinc-900 px-3 py-2 text-xs font-medium text-zinc-200 hover:border-indigo-400/50"
                >
                  Browse
                </button>
              </div>
            </div>
          </div>

          {verifyRep && (
            <div className="space-y-3 rounded-xl border border-zinc-800/80 bg-black/70 p-4 text-xs">
              <div className="flex flex-wrap items-center justify-between gap-2">
                <div className="flex items-center gap-2">
                  {verifyRep.isClean ? (
                    <ShieldCheck className="h-5 w-5 text-emerald-400" />
                  ) : (
                    <XCircle className="h-5 w-5 text-rose-400" />
                  )}
                  <span
                    className={`text-sm font-semibold ${
                      verifyRep.isClean ? "text-emerald-300" : "text-rose-300"
                    }`}
                  >
                    {verifyRep.isClean
                      ? `Folder Integrity Verified (${verifyRep.matchedCount}/${verifyRep.totalExpected} files match)`
                      : !verifyRep.signatureValid
                      ? "Manifest Signature INVALID (Tampered Manifest)"
                      : "Folder Changes Detected"}
                  </span>
                </div>
                <span className="font-mono text-[11px] text-zinc-400">
                  Signer: {verifyRep.signerLabel} · ML-DSA-87:{" "}
                  {verifyRep.mlDsaValid ? "OK" : "FAIL"} · Ed25519:{" "}
                  {verifyRep.ed25519Valid ? "OK" : "FAIL"}
                </span>
              </div>

              {verifyRep.modified.length > 0 && (
                <div className="space-y-1 border-t border-zinc-800/60 pt-2">
                  <p className="flex items-center gap-1.5 font-semibold text-amber-300">
                    <FileDiff className="h-3.5 w-3.5" />
                    Modified ({verifyRep.modified.length})
                  </p>
                  {verifyRep.modified.map((m) => (
                    <p key={m.relativePath} className="font-mono text-[11px] text-zinc-300">
                      {m.relativePath} ({formatBytes(m.expectedSize)} →{" "}
                      {formatBytes(m.actualSize)})
                    </p>
                  ))}
                </div>
              )}

              {verifyRep.added.length > 0 && (
                <div className="space-y-1 border-t border-zinc-800/60 pt-2">
                  <p className="flex items-center gap-1.5 font-semibold text-cyan-300">
                    <FilePlus2 className="h-3.5 w-3.5" />
                    Added ({verifyRep.added.length})
                  </p>
                  {verifyRep.added.map((p) => (
                    <p key={p} className="font-mono text-[11px] text-zinc-300">
                      + {p}
                    </p>
                  ))}
                </div>
              )}

              {verifyRep.removed.length > 0 && (
                <div className="space-y-1 border-t border-zinc-800/60 pt-2">
                  <p className="flex items-center gap-1.5 font-semibold text-rose-300">
                    <MinusCircle className="h-3.5 w-3.5" />
                    Removed ({verifyRep.removed.length})
                  </p>
                  {verifyRep.removed.map((p) => (
                    <p key={p} className="font-mono text-[11px] text-zinc-300">
                      - {p}
                    </p>
                  ))}
                </div>
              )}
            </div>
          )}

          <div className="flex justify-end border-t border-zinc-800/60 pt-3">
            <button
              type="button"
              disabled={busy || !verifyFolder || !manifestFile}
              onClick={() => void handleVerify()}
              className="rounded-xl bg-linear-to-r from-cyan-400 to-indigo-500 px-5 py-2.5 text-xs font-semibold text-black hover:brightness-110 disabled:opacity-40"
            >
              {busy ? "Verifying Folder..." : "Verify Signature & Compare"}
            </button>
          </div>
        </section>
      )}
    </div>
  );
}
