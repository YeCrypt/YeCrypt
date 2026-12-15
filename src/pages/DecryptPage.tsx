import { useEffect, useState } from "react";
import { open } from "@tauri-apps/plugin-dialog";
import {
  CheckCircle2,
  Cpu,
  FileKey2,
  FolderOpen,
  ShieldAlert,
  Unlock,
  X,
} from "lucide-react";
import { api, formatBytes } from "../lib/tauri";
import { useTauriDrop } from "../hooks/useTauriDrop";
import type {
  CryptoProgress,
  DecryptResult,
  InspectReport,
  KeyPairSummary,
} from "../types/crypto";

export function DecryptPage() {
  const [binaryPath, setBinaryPath] = useState("");
  const [report, setReport] = useState<InspectReport | null>(null);
  const [outputDir, setOutputDir] = useState("");

  const [passphrase, setPassphrase] = useState("");
  const [keys, setKeys] = useState<KeyPairSummary[]>([]);
  const [selectedKeyId, setSelectedKeyId] = useState("");
  const [keyPassphrase, setKeyPassphrase] = useState("");

  const [busy, setBusy] = useState(false);
  const [progress, setProgress] = useState<CryptoProgress | null>(null);
  const [result, setResult] = useState<DecryptResult | null>(null);
  const [error, setError] = useState<string | null>(null);

  useEffect(() => {
    api.listKeys().then(setKeys).catch(() => {});
    let unlisten: (() => void) | undefined;
    api.onProgress((p) => setProgress(p)).then((fn) => {
      unlisten = fn;
    });
    return () => {
      unlisten?.();
    };
  }, []);

  const loadBinaryPath = async (selected: string) => {
    setError(null);
    setResult(null);
    setBinaryPath(selected);
    const parent = selected.replace(/[\\/][^\\/]+$/, "");
    if (!outputDir && parent) setOutputDir(parent);

    try {
      const info = await api.inspectTarget(selected);
      setReport(info);
      if (info.recipientFingerprintHex && keys.length > 0) {
        const match = keys.find((k) => k.fingerprintHex === info.recipientFingerprintHex);
        if (match) setSelectedKeyId(match.id);
      }
    } catch (err) {
      setReport(null);
      setError(String(err));
    }
  };

  const isDragging = useTauriDrop((paths) => {
    if (paths[0]) void loadBinaryPath(paths[0]);
  });

  const clearBinary = () => {
    setBinaryPath("");
    setReport(null);
    setResult(null);
    setError(null);
  };

  const handleSelectBinary = async () => {
    const selected = await open({
      directory: false,
      multiple: false,
      title: "Select YeCrypt binary (.yec / .bin)",
      filters: [{ name: "YeCrypt Binary", extensions: ["yec", "bin"] }],
    });
    if (!selected || Array.isArray(selected)) return;
    await loadBinaryPath(selected);
  };

  const handleSelectOutputDir = async () => {
    const dir = await open({
      directory: true,
      multiple: false,
      title: "Select destination folder",
    });
    if (dir && !Array.isArray(dir)) setOutputDir(dir);
  };

  const needsPassphrase =
    report?.keyMode.includes("Passphrase") || report?.keyMode.includes("Dual-Factor");
  const needsPqcKey = report?.keyMode.includes("ML-KEM-1024");
  const selectedKey = keys.find((k) => k.id === selectedKeyId);

  const handleDecrypt = async () => {
    setError(null);
    setResult(null);
    if (!binaryPath || !outputDir) {
      setError("Select both the encrypted binary and a destination folder.");
      return;
    }

    setBusy(true);
    setProgress({
      stage: "Reading binary header",
      percent: 5,
      processedBytes: 0,
      totalBytes: report?.fileSize ?? 0,
    });
    try {
      const res = await api.decryptTarget({
        inputPath: binaryPath,
        outputDir,
        passphrase: needsPassphrase ? passphrase : null,
        keyId: needsPqcKey ? selectedKeyId || null : null,
        keyPassphrase: selectedKey?.hasPassphrase ? keyPassphrase : null,
      });
      setResult(res);
    } catch (err) {
      setError(String(err));
    } finally {
      setBusy(false);
    }
  };

  return (
    <div className="space-y-6">
      <header>
        <h2 className="text-2xl font-bold tracking-tight text-white">
          Decrypt Binary
        </h2>
        <p className="mt-1 text-sm text-zinc-400">
          Verify AEAD integrity and restore original files or folders from `.yec` or `.bin` containers.
        </p>
      </header>

      <section className="space-y-4 rounded-2xl border border-zinc-800/80 bg-[#09090d] p-5 shadow-xl">
        <div className="flex flex-wrap items-center justify-between gap-3">
          <div>
            <h3 className="text-sm font-semibold uppercase tracking-wider text-zinc-300">
              1. Encrypted Binary File
            </h3>
            <p className="text-xs text-zinc-400">
              The YECR header is automatically parsed to detect required cryptographic parameters.
            </p>
          </div>
          <button
            type="button"
            onClick={handleSelectBinary}
            className="inline-flex items-center gap-2 rounded-xl border border-zinc-800 bg-zinc-900 px-4 py-2 text-sm font-medium text-zinc-100 hover:border-cyan-500/50"
          >
            <FileKey2 className="h-4 w-4 text-cyan-400" />
            Select Binary
          </button>
        </div>

        {report ? (
          <div className="flex items-start justify-between gap-4 rounded-xl border border-zinc-800/80 bg-black/80 p-4 text-xs">
            <div className="grid flex-1 gap-3 sm:grid-cols-2 lg:grid-cols-4">
              <div>
                <p className="text-zinc-500">Key Mode</p>
                <p className="mt-0.5 font-medium text-cyan-300">{report.keyMode}</p>
              </div>
              <div>
                <p className="text-zinc-500">AEAD Cipher</p>
                <p className="mt-0.5 font-medium text-zinc-200">{report.cipher}</p>
              </div>
              <div>
                <p className="text-zinc-500">Payload Type</p>
                <p className="mt-0.5 font-medium text-zinc-200">{report.sourceKind}</p>
              </div>
              <div>
                <p className="text-zinc-500">Binary Size</p>
                <p className="mt-0.5 font-mono font-medium text-zinc-200">
                  {formatBytes(report.fileSize)}
                </p>
              </div>
            </div>
            <button
              type="button"
              onClick={clearBinary}
              title="Remove binary"
              className="inline-flex h-8 w-8 shrink-0 items-center justify-center rounded-lg border border-zinc-800 bg-zinc-900 text-zinc-400 transition hover:border-rose-500/40 hover:bg-rose-500/10 hover:text-rose-300"
            >
              <X className="h-4 w-4" />
            </button>
          </div>
        ) : (
          <div
            className={`rounded-xl border border-dashed py-6 text-center text-sm transition ${
              isDragging
                ? "border-cyan-400 bg-cyan-500/10 text-cyan-200"
                : "border-zinc-800/80 bg-black/50 text-zinc-500"
            }`}
          >
            {isDragging
              ? "Drop .yec or .bin binary here..."
              : "Drag & drop a .yec or .bin file here, or click Select Binary."}
          </div>
        )}

        <div className="flex items-end gap-3">
          <div className="flex-1">
            <label className="mb-1 block text-xs font-medium text-zinc-400">
              Restore Destination Folder
            </label>
            <input
              type="text"
              value={outputDir}
              onChange={(e) => setOutputDir(e.target.value)}
              placeholder="Select destination folder..."
              className="w-full rounded-xl border border-zinc-800/80 bg-black px-3.5 py-2 font-mono text-xs text-zinc-200 focus:border-cyan-500 focus:outline-none"
            />
          </div>
          <button
            type="button"
            onClick={handleSelectOutputDir}
            className="inline-flex items-center gap-2 rounded-xl border border-zinc-800 bg-zinc-900 px-3.5 py-2 text-xs font-medium text-zinc-200 hover:bg-zinc-800"
          >
            <FolderOpen className="h-4 w-4 text-indigo-400" />
            Browse...
          </button>
        </div>
      </section>

      {report && (
        <section className="space-y-4 rounded-2xl border border-zinc-800/80 bg-[#09090d] p-5 shadow-xl">
          <h3 className="text-sm font-semibold uppercase tracking-wider text-zinc-300">
            2. Decryption Credentials
          </h3>

          {needsPqcKey && (
            <div className="space-y-3 rounded-xl border border-zinc-800/80 bg-black/80 p-4">
              <label className="block text-xs font-medium text-zinc-300">
                ML-KEM-1024 + X25519 Private Key (PQC Vault)
              </label>
              <select
                value={selectedKeyId}
                onChange={(e) => setSelectedKeyId(e.target.value)}
                className="w-full rounded-xl border border-zinc-800/80 bg-zinc-950 px-3.5 py-2.5 text-sm text-white focus:border-cyan-500 focus:outline-none"
              >
                <option value="">-- Select private key --</option>
                {keys.map((k) => (
                  <option key={k.id} value={k.id}>
                    {k.label} (FP: {k.fingerprintHex.slice(0, 14)}...)
                    {report.recipientFingerprintHex === k.fingerprintHex ? " \u2713 Matched" : ""}
                  </option>
                ))}
              </select>

              {selectedKey?.hasPassphrase && (
                <div>
                  <label className="mb-1 block text-xs text-zinc-400">
                    Private Key Unlock Passphrase
                  </label>
                  <input
                    type="password"
                    value={keyPassphrase}
                    onChange={(e) => setKeyPassphrase(e.target.value)}
                    placeholder="Enter private key passphrase..."
                    className="w-full rounded-xl border border-zinc-800/80 bg-zinc-950 px-3.5 py-2 text-sm text-white focus:border-cyan-500 focus:outline-none"
                  />
                </div>
              )}
            </div>
          )}

          {needsPassphrase && (
            <div>
              <label className="mb-1.5 block text-xs font-medium text-zinc-300">
                Container Passphrase (Argon2id)
              </label>
              <input
                type="password"
                value={passphrase}
                onChange={(e) => setPassphrase(e.target.value)}
                placeholder="Enter the passphrase used during encryption..."
                className="w-full rounded-xl border border-zinc-800/80 bg-black px-3.5 py-2.5 text-sm text-white focus:border-cyan-500 focus:outline-none"
              />
            </div>
          )}
        </section>
      )}

      {progress && busy && (
        <div className="rounded-2xl border border-cyan-500/30 bg-zinc-950/90 p-4">
          <div className="flex items-center justify-between text-xs font-medium">
            <span className="flex items-center gap-2 text-cyan-300">
              <Cpu className="h-4 w-4 animate-pulse" />
              {progress.stage}
            </span>
            <span className="font-mono text-zinc-300">{progress.percent}%</span>
          </div>
          <div className="mt-2 h-2 w-full overflow-hidden rounded-full bg-zinc-900">
            <div
              className="h-full bg-gradient-to-r from-cyan-400 to-indigo-500 transition-all duration-200"
              style={{ width: `${progress.percent}%` }}
            />
          </div>
        </div>
      )}

      {error && (
        <div className="flex items-start gap-3 rounded-2xl border border-rose-500/40 bg-rose-500/10 p-4 text-sm text-rose-200">
          <ShieldAlert className="mt-0.5 h-5 w-5 shrink-0 text-rose-400" />
          <span>{error}</span>
        </div>
      )}

      {result && (
        <div className="rounded-2xl border border-emerald-500/40 bg-emerald-500/10 p-5">
          <div className="flex items-center gap-2.5 font-semibold text-emerald-300">
            <CheckCircle2 className="h-5 w-5" />
            <span>Files Authenticated and Restored!</span>
          </div>
          <p className="mt-2 text-xs text-zinc-300">
            Original: <strong className="text-white">{result.originalName}</strong> ({formatBytes(result.originalSize)}, {result.itemCount} item(s)) in {result.durationMs} ms
          </p>
          <p className="mt-1 break-all font-mono text-xs text-emerald-200">
            Restored to: {result.restoredPath}
          </p>
        </div>
      )}

      <div className="flex justify-end">
        <button
          type="button"
          disabled={busy || !report}
          onClick={handleDecrypt}
          className="inline-flex items-center gap-2.5 rounded-xl bg-gradient-to-r from-cyan-400 to-indigo-500 px-6 py-3 text-sm font-semibold text-black shadow-lg shadow-indigo-500/20 transition hover:brightness-110 disabled:cursor-not-allowed disabled:opacity-40"
        >
          <Unlock className="h-4 w-4" />
          {busy ? "Decrypting..." : "Decrypt Binary"}
        </button>
      </div>
    </div>
  );
}
