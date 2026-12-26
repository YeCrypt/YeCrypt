import { useEffect, useState } from "react";
import { open } from "@tauri-apps/plugin-dialog";
import {
  AlertTriangle,
  CheckCircle2,
  FileCheck2,
  FileSignature,
  FolderOpen,
  ShieldAlert,
  ShieldCheck,
  ShieldX,
} from "lucide-react";
import Select from "../components/Select";
import { api, formatBytes } from "../lib/tauri";
import type { SigningKeySummary } from "../types/crypto";

type GenerateReleaseResult = Awaited<ReturnType<typeof api.generateReleaseChecksums>>;
type VerifyReleaseReport = Awaited<ReturnType<typeof api.verifyReleaseChecksums>>;

export function ReleaseChecksumsPage() {
  const [mode, setMode] = useState<"generate" | "verify">("generate");
  const [sigKeys, setSigKeys] = useState<SigningKeySummary[]>([]);
  const [selectedKeyId, setSelectedKeyId] = useState("");
  const [keyPassphrase, setKeyPassphrase] = useState("");
  const [recursive, setRecursive] = useState(true);

  const [genFolder, setGenFolder] = useState("");
  const [genResult, setGenResult] = useState<GenerateReleaseResult | null>(null);

  const [verFolder, setVerFolder] = useState("");
  const [verManifest, setVerManifest] = useState("");
  const [verSig, setVerSig] = useState("");
  const [verResult, setVerResult] = useState<VerifyReleaseReport | null>(null);

  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);

  useEffect(() => {
    api
      .listSigningKeys()
      .then((list) => {
        setSigKeys(list);
        if (list.length > 0) setSelectedKeyId(list[0].id);
      })
      .catch(() => {});
  }, []);

  const handleGenerate = async () => {
    if (!genFolder.trim()) {
      setError("Select a release folder first.");
      return;
    }
    if (!selectedKeyId) {
      setError("Select an ML-DSA-87 + Ed25519 signing key.");
      return;
    }
    setBusy(true);
    setError(null);
    setGenResult(null);
    try {
      const res = await api.generateReleaseChecksums({
        folderPath: genFolder,
        signingKeyId: selectedKeyId,
        keyPassphrase: keyPassphrase || undefined,
        recursive,
      });
      setGenResult(res);
    } catch (e) {
      setError(String(e));
    } finally {
      setBusy(false);
    }
  };

  const handleVerify = async () => {
    if (!verFolder.trim()) {
      setError("Select the received release folder to verify.");
      return;
    }
    setBusy(true);
    setError(null);
    setVerResult(null);
    try {
      const res = await api.verifyReleaseChecksums({
        folderPath: verFolder,
        manifestPath: verManifest || undefined,
        signaturePath: verSig || undefined,
      });
      setVerResult(res);
    } catch (e) {
      setError(String(e));
    } finally {
      setBusy(false);
    }
  };

  return (
    <div className="space-y-6">
      <div className="flex flex-wrap items-start justify-between gap-4">
        <div>
          <h1 className="text-2xl font-bold tracking-tight text-white">
            Signed Release Checksums
          </h1>
          <p className="mt-1 text-sm text-zinc-400">
            Generate a <code className="rounded bg-zinc-900 px-1.5 py-0.5 font-mono text-xs text-zinc-300">SHA-256 + BLAKE3</code>{" "}
            release manifest (<code className="rounded bg-zinc-900 px-1.5 py-0.5 font-mono text-xs text-zinc-300">RELEASE-CHECKSUMS.json</code>) signed with{" "}
            <code className="rounded bg-zinc-900 px-1.5 py-0.5 font-mono text-xs text-zinc-300">ML-DSA-87 + Ed25519</code>{" "}
            (<code className="rounded bg-zinc-900 px-1.5 py-0.5 font-mono text-xs text-zinc-300">.yecsig</code>), and batch-verify received release packages in 1 click.
          </p>
        </div>

        <div className="flex items-center gap-1 rounded-xl border border-zinc-800 bg-zinc-900/70 p-1">
          <button
            type="button"
            onClick={() => setMode("generate")}
            className={`inline-flex items-center gap-1.5 rounded-lg px-3 py-1.5 text-xs font-medium cursor-pointer ${
              mode === "generate"
                ? "bg-cyan-500/20 text-cyan-300"
                : "text-zinc-400 hover:text-zinc-200"
            }`}
          >
            <FileSignature className="h-3.5 w-3.5" /> Generate &amp; Sign
          </button>
          <button
            type="button"
            onClick={() => setMode("verify")}
            className={`inline-flex items-center gap-1.5 rounded-lg px-3 py-1.5 text-xs font-medium cursor-pointer ${
              mode === "verify"
                ? "bg-cyan-500/20 text-cyan-300"
                : "text-zinc-400 hover:text-zinc-200"
            }`}
          >
            <FileCheck2 className="h-3.5 w-3.5" /> Batch Verify
          </button>
        </div>
      </div>

      {error && (
        <div className="rounded-xl border border-rose-500/40 bg-rose-500/10 p-3 text-sm text-rose-300">
          {error}
        </div>
      )}

      {mode === "generate" ? (
        <div className="space-y-4">
          <section className="rounded-2xl border border-zinc-800/80 bg-[#09090d] p-5 space-y-4">
            <div className="grid gap-3 sm:grid-cols-2">
              <div>
                <label className="mb-1 block text-[11px] text-zinc-400">Release Folder</label>
                <div className="flex gap-2">
                  <input
                    type="text"
                    value={genFolder}
                    onChange={(e) => setGenFolder(e.target.value)}
                    placeholder="Select build/release folder..."
                    className="flex-1 rounded-xl border border-zinc-800 bg-zinc-950 px-3 py-1.5 font-mono text-xs text-zinc-100 focus:border-cyan-500/50 focus:outline-none"
                  />
                  <button
                    type="button"
                    onClick={async () => {
                      const p = await open({ directory: true, multiple: false });
                      if (p && !Array.isArray(p)) setGenFolder(p);
                    }}
                    className="inline-flex items-center gap-1 rounded-xl border border-zinc-800 bg-zinc-900 px-3 py-1.5 text-xs text-zinc-300 hover:bg-zinc-800 cursor-pointer"
                  >
                    <FolderOpen className="h-3.5 w-3.5 text-cyan-400" /> Browse
                  </button>
                </div>
              </div>

              <div>
                <label className="mb-1 block text-[11px] text-zinc-400">
                  Signing Key (ML-DSA-87 + Ed25519)
                </label>
                <Select value={selectedKeyId} onChange={(e) => setSelectedKeyId(e.target.value)}>
                  {sigKeys.length === 0 ? (
                    <option value="">No signing keys in vault</option>
                  ) : (
                    sigKeys.map((k) => (
                      <option key={k.id} value={k.id}>
                        {k.label}
                      </option>
                    ))
                  )}
                </Select>
              </div>
            </div>

            <div className="flex flex-wrap items-center justify-between gap-3">
              <div className="flex flex-wrap items-center gap-4">
                <input
                  type="password"
                  value={keyPassphrase}
                  onChange={(e) => setKeyPassphrase(e.target.value)}
                  placeholder="Signing key passphrase (if locked)"
                  className="w-60 rounded-xl border border-zinc-800 bg-zinc-950 px-3 py-1.5 text-xs text-zinc-100 focus:border-cyan-500/50 focus:outline-none"
                />
                <label className="inline-flex items-center gap-2 text-xs text-zinc-300 cursor-pointer">
                  <input
                    type="checkbox"
                    checked={recursive}
                    onChange={(e) => setRecursive(e.target.checked)}
                    className="rounded border-zinc-700 bg-zinc-900 accent-cyan-500"
                  />
                  Include subfolders recursively
                </label>
              </div>

              <button
                type="button"
                disabled={busy}
                onClick={() => void handleGenerate()}
                className="inline-flex items-center gap-2 rounded-xl bg-cyan-500 px-4 py-2 text-sm font-semibold text-zinc-950 hover:bg-cyan-400 disabled:opacity-50 cursor-pointer"
              >
                <FileSignature className="h-4 w-4" />
                {busy ? "Hashing & Signing..." : "Generate & Sign Manifest"}
              </button>
            </div>
          </section>

          {genResult && (
            <section className="rounded-2xl border border-emerald-500/30 bg-[#09090d] p-5 space-y-3">
              <div className="flex flex-wrap items-center justify-between gap-2">
                <div className="flex items-center gap-2 text-sm font-semibold text-emerald-300">
                  <CheckCircle2 className="h-4 w-4" />
                  Manifest generated &amp; signed ({genResult.fileCount} files ·{" "}
                  {formatBytes(genResult.totalBytes)})
                </div>
                <span className="text-xs text-zinc-400">Signer: {genResult.signerLabel}</span>
              </div>
              <div className="rounded-xl border border-zinc-800 bg-zinc-950 p-3 font-mono text-[11px] text-zinc-300 space-y-1">
                <div>Manifest: {genResult.manifestPath}</div>
                <div>Signature: {genResult.signaturePath}</div>
              </div>
              <div className="overflow-x-auto rounded-xl border border-zinc-800/80 bg-zinc-950/60">
                <table className="w-full text-left text-xs">
                  <thead>
                    <tr className="border-b border-zinc-800 text-[11px] text-zinc-500">
                      <th className="px-3 py-2">File</th>
                      <th className="px-3 py-2">Size</th>
                      <th className="px-3 py-2">SHA-256</th>
                      <th className="px-3 py-2">BLAKE3</th>
                    </tr>
                  </thead>
                  <tbody className="divide-y divide-zinc-800/60">
                    {genResult.files.map((f) => (
                      <tr key={f.relativePath}>
                        <td className="px-3 py-1.5 font-mono text-zinc-200">{f.relativePath}</td>
                        <td className="px-3 py-1.5 font-mono text-zinc-400">
                          {formatBytes(f.sizeBytes)}
                        </td>
                        <td className="px-3 py-1.5 font-mono text-[11px] text-cyan-200">
                          {f.sha256.slice(0, 16)}…
                        </td>
                        <td className="px-3 py-1.5 font-mono text-[11px] text-indigo-200">
                          {f.blake3.slice(0, 16)}…
                        </td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            </section>
          )}
        </div>
      ) : (
        <div className="space-y-4">
          <section className="rounded-2xl border border-zinc-800/80 bg-[#09090d] p-5 space-y-3">
            <div>
              <label className="mb-1 block text-[11px] text-zinc-400">
                Received Release Folder
              </label>
              <div className="flex gap-2">
                <input
                  type="text"
                  value={verFolder}
                  onChange={(e) => setVerFolder(e.target.value)}
                  placeholder="Select folder containing RELEASE-CHECKSUMS.json and .yecsig..."
                  className="flex-1 rounded-xl border border-zinc-800 bg-zinc-950 px-3 py-1.5 font-mono text-xs text-zinc-100 focus:border-cyan-500/50 focus:outline-none"
                />
                <button
                  type="button"
                  onClick={async () => {
                    const p = await open({ directory: true, multiple: false });
                    if (p && !Array.isArray(p)) setVerFolder(p);
                  }}
                  className="inline-flex items-center gap-1 rounded-xl border border-zinc-800 bg-zinc-900 px-3 py-1.5 text-xs text-zinc-300 hover:bg-zinc-800 cursor-pointer"
                >
                  <FolderOpen className="h-3.5 w-3.5 text-cyan-400" /> Browse
                </button>
              </div>
            </div>

            <div className="grid gap-3 sm:grid-cols-2">
              <input
                type="text"
                value={verManifest}
                onChange={(e) => setVerManifest(e.target.value)}
                placeholder="Custom manifest path (default: RELEASE-CHECKSUMS.json)"
                className="rounded-xl border border-zinc-800 bg-zinc-950 px-3 py-1.5 font-mono text-xs text-zinc-100 focus:border-cyan-500/50 focus:outline-none"
              />
              <input
                type="text"
                value={verSig}
                onChange={(e) => setVerSig(e.target.value)}
                placeholder="Custom .yecsig path (default: <manifest>.yecsig)"
                className="rounded-xl border border-zinc-800 bg-zinc-950 px-3 py-1.5 font-mono text-xs text-zinc-100 focus:border-cyan-500/50 focus:outline-none"
              />
            </div>

            <div className="flex justify-end">
              <button
                type="button"
                disabled={busy}
                onClick={() => void handleVerify()}
                className="inline-flex items-center gap-2 rounded-xl bg-cyan-500 px-4 py-2 text-sm font-semibold text-zinc-950 hover:bg-cyan-400 disabled:opacity-50 cursor-pointer"
              >
                <FileCheck2 className="h-4 w-4" />
                {busy ? "Verifying..." : "Verify Signature & All Files"}
              </button>
            </div>
          </section>

          {verResult && (
            <section className="rounded-2xl border border-zinc-800/80 bg-[#09090d] p-5 space-y-4">
              <div className="flex flex-wrap items-center justify-between gap-3">
                <div className="flex items-center gap-2">
                  {verResult.allPassed ? (
                    <span className="inline-flex items-center gap-1.5 rounded-lg border border-emerald-500/40 bg-emerald-500/15 px-3 py-1 text-xs font-semibold text-emerald-300">
                      <ShieldCheck className="h-4 w-4" /> ALL CHECKS PASSED
                    </span>
                  ) : (
                    <span className="inline-flex items-center gap-1.5 rounded-lg border border-rose-500/40 bg-rose-500/15 px-3 py-1 text-xs font-semibold text-rose-300">
                      <ShieldX className="h-4 w-4" /> VERIFICATION FAILED
                    </span>
                  )}
                  <span
                    className={`rounded-md border px-2 py-0.5 text-[11px] font-medium ${
                      verResult.signatureValid
                        ? "border-emerald-500/30 bg-emerald-500/10 text-emerald-300"
                        : "border-rose-500/40 bg-rose-500/15 text-rose-300"
                    }`}
                  >
                    Signature: {verResult.signatureValid ? "Valid ML-DSA-87" : "Invalid / Missing"}
                  </span>
                </div>

                <div className="text-xs text-zinc-400">
                  OK: <strong className="text-emerald-300">{verResult.okCount}</strong> · Modified:{" "}
                  <strong className="text-rose-300">{verResult.modifiedCount}</strong> · Missing:{" "}
                  <strong className="text-amber-300">{verResult.missingCount}</strong> · Extra:{" "}
                  <strong className="text-amber-300">{verResult.extraFiles.length}</strong>
                </div>
              </div>

              {verResult.signatureError && (
                <div className="rounded-xl border border-rose-500/40 bg-rose-500/10 p-3 text-xs text-rose-200">
                  <ShieldAlert className="mr-1.5 inline h-3.5 w-3.5" />
                  {verResult.signatureError}
                </div>
              )}

              {verResult.signerLabel && (
                <div className="text-xs text-zinc-400">
                  Signed by <strong className="text-zinc-200">{verResult.signerLabel}</strong> (
                  <span className="font-mono">{verResult.signerFingerprint?.slice(0, 16)}…</span>) ·{" "}
                  {verResult.algorithm}
                </div>
              )}

              {verResult.extraFiles.length > 0 && (
                <div className="rounded-xl border border-amber-500/40 bg-amber-500/10 p-3 text-xs text-amber-200">
                  <AlertTriangle className="mr-1.5 inline h-3.5 w-3.5" />
                  Unexpected extra files not in manifest:{" "}
                  <span className="font-mono">{verResult.extraFiles.join(", ")}</span>
                </div>
              )}

              <div className="space-y-1.5">
                {verResult.files.map((f) => (
                  <div
                    key={f.relativePath}
                    className="flex flex-wrap items-center justify-between gap-2 rounded-xl border border-zinc-800/80 bg-zinc-950/60 px-3 py-2 text-xs"
                  >
                    <span className="font-mono text-zinc-200">{f.relativePath}</span>
                    <span
                      className={`rounded px-2 py-0.5 text-[10px] font-semibold uppercase ${
                        f.status === "ok"
                          ? "bg-emerald-500/15 text-emerald-300"
                          : f.status === "modified"
                            ? "bg-rose-500/20 text-rose-300"
                            : "bg-amber-500/20 text-amber-300"
                      }`}
                    >
                      {f.status}
                    </span>
                  </div>
                ))}
              </div>
            </section>
          )}
        </div>
      )}
    </div>
  );
}
