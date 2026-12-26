import { useEffect, useState } from "react";
import { open, save } from "@tauri-apps/plugin-dialog";
import {
  CheckCircle2,
  Cloud,
  Copy,
  FileLock2,
  Flame,
  FolderOpen,
  KeyRound,
  Link2,
  MessageSquareLock,
} from "lucide-react";
import Select from "../components/Select";
import { api, formatBytes } from "../lib/tauri";
import type { CloudProvider, CloudProviderStatus } from "../types/crypto";

type BurnTextResult = Awaited<ReturnType<typeof api.createBurnText>>;
type BurnFileResult = Awaited<ReturnType<typeof api.createBurnFile>>;
type CloudDropResult = Awaited<ReturnType<typeof api.createCloudDrop>>;

const DROP_PROVIDERS: Array<{ id: CloudProvider; label: string; hint: string }> = [
  { id: "r2", label: "Cloudflare R2", hint: "SigV4 Presigned URL" },
  { id: "s3", label: "Amazon S3", hint: "SigV4 Presigned URL" },
  { id: "googleDrive", label: "Google Drive", hint: "CloudDrops Share Link" },
];

const TTL_OPTIONS = [
  { value: "15", label: "15 minutes" },
  { value: "60", label: "1 hour" },
  { value: "360", label: "6 hours" },
  { value: "1440", label: "24 hours" },
  { value: "10080", label: "7 days" },
];

export function BurnSharePage() {
  const [mode, setMode] = useState<"text" | "file" | "cloud">("text");
  const [ttlMinutes, setTtlMinutes] = useState("60");
  const [maxAttempts, setMaxAttempts] = useState(3);
  const [recipientPk, setRecipientPk] = useState("");
  const [recipientLabel, setRecipientLabel] = useState("");

  const [secretText, setSecretText] = useState("");
  const [textResult, setTextResult] = useState<BurnTextResult | null>(null);

  const [inputPath, setInputPath] = useState("");
  const [outputPath, setOutputPath] = useState("");
  const [shredOriginal, setShredOriginal] = useState(false);
  const [fileResult, setFileResult] = useState<BurnFileResult | null>(null);

  const [cloudAccounts, setCloudAccounts] = useState<CloudProviderStatus[]>([]);
  const [dropProvider, setDropProvider] = useState<CloudProvider>("r2");
  const [dropSourceMode, setDropSourceMode] = useState<"text" | "file">("file");
  const [dropResult, setDropResult] = useState<CloudDropResult | null>(null);

  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [copiedKey, setCopiedKey] = useState<string | null>(null);

  useEffect(() => {
    api
      .getCloudStatus()
      .then((accounts) => {
        setCloudAccounts(accounts);
        const firstConnected = DROP_PROVIDERS.find((p) =>
          accounts.some((a) => a.provider === p.id && a.connected)
        );
        if (firstConnected) setDropProvider(firstConnected.id);
      })
      .catch(() => {});
  }, []);

  const copy = async (label: string, value: string) => {
    await navigator.clipboard.writeText(value);
    setCopiedKey(label);
    setTimeout(() => setCopiedKey(null), 1500);
  };

  const handleGenerateText = async () => {
    setBusy(true);
    setError(null);
    setTextResult(null);
    try {
      const res = await api.createBurnText({
        secretText,
        ttlMinutes: Number(ttlMinutes),
        maxFailedAttempts: maxAttempts,
        recipientPublicKeyB64: recipientPk || undefined,
        recipientLabel: recipientLabel.trim() || undefined,
      });
      setTextResult(res);
    } catch (e) {
      setError(String(e));
    } finally {
      setBusy(false);
    }
  };

  const handleGenerateFile = async () => {
    if (!inputPath.trim()) {
      setError("Select a file or folder first.");
      return;
    }
    setBusy(true);
    setError(null);
    setFileResult(null);
    try {
      const res = await api.createBurnFile({
        inputPath,
        outputPath: outputPath || undefined,
        ttlMinutes: Number(ttlMinutes),
        maxFailedAttempts: maxAttempts,
        shredOriginal,
        recipientPublicKeyB64: recipientPk || undefined,
      });
      setFileResult(res);
    } catch (e) {
      setError(String(e));
    } finally {
      setBusy(false);
    }
  };

  const handleCloudDrop = async () => {
    if (dropSourceMode === "file" && !inputPath.trim()) {
      setError("Select a file or folder first.");
      return;
    }
    if (dropSourceMode === "text" && !secretText.trim()) {
      setError("Enter secret text first.");
      return;
    }
    setBusy(true);
    setError(null);
    setDropResult(null);
    try {
      const res = await api.createCloudDrop({
        provider: dropProvider,
        mode: dropSourceMode,
        secretText: dropSourceMode === "text" ? secretText : undefined,
        inputPath: dropSourceMode === "file" ? inputPath : undefined,
        ttlMinutes: Number(ttlMinutes),
        maxFailedAttempts: maxAttempts,
        shredOriginal: dropSourceMode === "file" ? shredOriginal : true,
        recipientPublicKeyB64: recipientPk || undefined,
        recipientLabel: recipientLabel.trim() || undefined,
      });
      setDropResult(res);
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
            Burn-After-Reading Share
          </h1>
          <p className="mt-1 text-sm text-zinc-400">
            Quickly seal a one-off secret message or <code className="rounded bg-zinc-900 px-1.5 py-0.5 font-mono text-xs text-zinc-300">.yec</code>{" "}
            package without adding a permanent contact — with short TTL, Self-Destroy attempt limit,
            and a fresh disposable passphrase or ephemeral PQC public key.
          </p>
        </div>

        <div className="flex items-center gap-1 rounded-xl border border-zinc-800 bg-zinc-900/70 p-1">
          <button
            type="button"
            onClick={() => setMode("text")}
            className={`inline-flex items-center gap-1.5 rounded-lg px-3 py-1.5 text-xs font-medium cursor-pointer ${
              mode === "text" ? "bg-cyan-500/20 text-cyan-300" : "text-zinc-400 hover:text-zinc-200"
            }`}
          >
            <MessageSquareLock className="h-3.5 w-3.5" /> Secret Text
          </button>
          <button
            type="button"
            onClick={() => setMode("file")}
            className={`inline-flex items-center gap-1.5 rounded-lg px-3 py-1.5 text-xs font-medium cursor-pointer ${
              mode === "file" ? "bg-cyan-500/20 text-cyan-300" : "text-zinc-400 hover:text-zinc-200"
            }`}
          >
            <FileLock2 className="h-3.5 w-3.5" /> Ephemeral .yec File
          </button>
          <button
            type="button"
            onClick={() => setMode("cloud")}
            className={`inline-flex items-center gap-1.5 rounded-lg px-3 py-1.5 text-xs font-medium cursor-pointer ${
              mode === "cloud" ? "bg-cyan-500/20 text-cyan-300" : "text-zinc-400 hover:text-zinc-200"
            }`}
          >
            <Cloud className="h-3.5 w-3.5" /> Cloud Drop (URL)
          </button>
        </div>
      </div>

      {error && (
        <div className="rounded-xl border border-rose-500/40 bg-rose-500/10 p-3 text-sm text-rose-300">
          {error}
        </div>
      )}

      {/* Shared Ephemeral Policy */}
      <section className="rounded-2xl border border-zinc-800/80 bg-[#09090d] p-4 grid gap-3 sm:grid-cols-2 lg:grid-cols-4">
        <div>
          <label className="mb-1 block text-[11px] text-zinc-400">Expires After (TTL)</label>
          <Select value={ttlMinutes} onChange={(e) => setTtlMinutes(e.target.value)}>
            {TTL_OPTIONS.map((o) => (
              <option key={o.value} value={o.value}>
                {o.label}
              </option>
            ))}
          </Select>
        </div>

        <div>
          <label className="mb-1 block text-[11px] text-zinc-400">
            Self-Destroy After Failed Attempts
          </label>
          <input
            type="number"
            min={1}
            max={10}
            value={maxAttempts}
            onChange={(e) => setMaxAttempts(Math.max(1, Math.min(10, Number(e.target.value) || 3)))}
            className="w-full rounded-xl border border-zinc-800 bg-zinc-950 px-3 py-1.5 text-xs text-zinc-100 focus:border-cyan-500/50 focus:outline-none"
          />
        </div>

        <div>
          <label className="mb-1 block text-[11px] text-zinc-400">
            Optional Recipient PQC Public Key (B64)
          </label>
          <input
            type="text"
            value={recipientPk}
            onChange={(e) => setRecipientPk(e.target.value)}
            placeholder="Leave empty to generate disposable passphrase"
            className="w-full rounded-xl border border-zinc-800 bg-zinc-950 px-3 py-1.5 font-mono text-xs text-zinc-100 placeholder:text-zinc-600 focus:border-cyan-500/50 focus:outline-none"
          />
        </div>

        <div>
          <label className="mb-1 block text-[11px] text-zinc-400">
            Leak Watermark Recipient (optional)
          </label>
          <input
            type="text"
            value={recipientLabel}
            onChange={(e) => setRecipientLabel(e.target.value)}
            placeholder="e.g. Partner Acme / Alice"
            className="w-full rounded-xl border border-zinc-800 bg-zinc-950 px-3 py-1.5 text-xs text-zinc-100 placeholder:text-zinc-600 focus:border-cyan-500/50 focus:outline-none"
          />
        </div>
      </section>

      {mode === "text" ? (
        <div className="grid gap-4 lg:grid-cols-2">
          <section className="rounded-2xl border border-zinc-800/80 bg-[#09090d] p-4 space-y-3">
            <h2 className="text-xs font-semibold uppercase tracking-wider text-zinc-400">
              Secret Payload
            </h2>
            <textarea
              value={secretText}
              onChange={(e) => setSecretText(e.target.value)}
              rows={9}
              placeholder="Paste API key, password, recovery code, or private note..."
              className="w-full rounded-xl border border-zinc-800 bg-zinc-950 p-3 font-mono text-xs text-zinc-100 placeholder:text-zinc-600 focus:border-cyan-500/50 focus:outline-none"
            />
            <button
              type="button"
              disabled={busy}
              onClick={() => void handleGenerateText()}
              className="inline-flex items-center gap-2 rounded-xl bg-cyan-500 px-4 py-2 text-sm font-semibold text-zinc-950 hover:bg-cyan-400 disabled:opacity-50 cursor-pointer"
            >
              <Flame className="h-4 w-4" />
              {busy ? "Sealing..." : "Seal Burn Message"}
            </button>
          </section>

          <section className="rounded-2xl border border-zinc-800/80 bg-[#09090d] p-4 space-y-3">
            <h2 className="text-xs font-semibold uppercase tracking-wider text-zinc-400">
              Sealed Output
            </h2>
            {!textResult ? (
              <div className="flex h-56 items-center justify-center rounded-xl border border-dashed border-zinc-800 text-xs text-zinc-500">
                Sealed armored message and disposable passphrase will appear here.
              </div>
            ) : (
              <div className="space-y-3">
                {textResult.disposablePassphrase && (
                  <div className="rounded-xl border border-amber-500/40 bg-amber-500/10 p-3 space-y-1">
                    <div className="flex items-center justify-between text-[11px] font-semibold text-amber-300">
                      <span className="inline-flex items-center gap-1">
                        <KeyRound className="h-3.5 w-3.5" /> One-Time Disposable Passphrase
                      </span>
                      <button
                        type="button"
                        onClick={() => void copy("pw", textResult.disposablePassphrase!)}
                        className="inline-flex items-center gap-1 text-amber-200 hover:underline cursor-pointer"
                      >
                        <Copy className="h-3 w-3" /> {copiedKey === "pw" ? "Copied" : "Copy"}
                      </button>
                    </div>
                    <div className="font-mono text-xs text-white select-all">
                      {textResult.disposablePassphrase}
                    </div>
                  </div>
                )}

                <div className="text-[11px] text-zinc-400">
                  Expires: <span className="font-mono text-zinc-200">{textResult.expiresAtHuman}</span>{" "}
                  · Max attempts: <span className="font-mono text-zinc-200">{textResult.maxFailedAttempts}</span>
                  {textResult.watermarkCode && (
                    <span className="ml-2 rounded bg-cyan-500/15 px-1.5 py-0.5 font-mono text-cyan-300">
                      Watermark: {textResult.watermarkCode}
                    </span>
                  )}
                </div>

                <textarea
                  readOnly
                  value={textResult.armoredMessage}
                  rows={7}
                  className="w-full rounded-xl border border-zinc-800 bg-zinc-950 p-3 font-mono text-[11px] text-cyan-100"
                />
                <button
                  type="button"
                  onClick={() => void copy("msg", textResult.armoredMessage)}
                  className="inline-flex items-center gap-1.5 rounded-xl border border-zinc-800 bg-zinc-900 px-3 py-1.5 text-xs font-medium text-zinc-200 hover:bg-zinc-800 cursor-pointer"
                >
                  <Copy className="h-3.5 w-3.5 text-cyan-400" />
                  {copiedKey === "msg" ? "Copied Armored Text" : "Copy Armored Text"}
                </button>
              </div>
            )}
          </section>
        </div>
      ) : (
        <section className="rounded-2xl border border-zinc-800/80 bg-[#09090d] p-5 space-y-4">
          <div className="grid gap-3 sm:grid-cols-2">
            <div>
              <label className="mb-1 block text-[11px] text-zinc-400">Input File or Folder</label>
              <div className="flex gap-2">
                <input
                  type="text"
                  value={inputPath}
                  onChange={(e) => setInputPath(e.target.value)}
                  placeholder="Select file or folder..."
                  className="flex-1 rounded-xl border border-zinc-800 bg-zinc-950 px-3 py-1.5 font-mono text-xs text-zinc-100 focus:border-cyan-500/50 focus:outline-none"
                />
                <button
                  type="button"
                  onClick={async () => {
                    const p = await open({ multiple: false });
                    if (p && !Array.isArray(p)) setInputPath(p);
                  }}
                  className="inline-flex items-center gap-1 rounded-xl border border-zinc-800 bg-zinc-900 px-3 py-1.5 text-xs text-zinc-300 hover:bg-zinc-800 cursor-pointer"
                >
                  <FolderOpen className="h-3.5 w-3.5 text-cyan-400" /> File
                </button>
              </div>
            </div>

            <div>
              <label className="mb-1 block text-[11px] text-zinc-400">
                Output .yec Path (optional)
              </label>
              <div className="flex gap-2">
                <input
                  type="text"
                  value={outputPath}
                  onChange={(e) => setOutputPath(e.target.value)}
                  placeholder="Default: <input>.burn.yec"
                  className="flex-1 rounded-xl border border-zinc-800 bg-zinc-950 px-3 py-1.5 font-mono text-xs text-zinc-100 focus:border-cyan-500/50 focus:outline-none"
                />
                <button
                  type="button"
                  onClick={async () => {
                    const p = await save({
                      defaultPath: "ephemeral.burn.yec",
                      filters: [{ name: "YeCrypt Container", extensions: ["yec"] }],
                    });
                    if (p) setOutputPath(p);
                  }}
                  className="rounded-xl border border-zinc-800 bg-zinc-900 px-3 py-1.5 text-xs text-zinc-300 hover:bg-zinc-800 cursor-pointer"
                >
                  Save As
                </button>
              </div>
            </div>
          </div>

          <div className="flex flex-wrap items-center justify-between gap-3">
            <label className="inline-flex items-center gap-2 text-xs text-zinc-300 cursor-pointer">
              <input
                type="checkbox"
                checked={shredOriginal}
                onChange={(e) => setShredOriginal(e.target.checked)}
                className="rounded border-zinc-700 bg-zinc-900 accent-cyan-500"
              />
              Shred original source after creating burn package (3-pass)
            </label>

            <button
              type="button"
              disabled={busy}
              onClick={() => void handleGenerateFile()}
              className="inline-flex items-center gap-2 rounded-xl bg-cyan-500 px-4 py-2 text-sm font-semibold text-zinc-950 hover:bg-cyan-400 disabled:opacity-50 cursor-pointer"
            >
              <Flame className="h-4 w-4" />
              {busy ? "Creating..." : "Create Burn .yec"}
            </button>
          </div>

          {fileResult && (
            <div className="rounded-xl border border-emerald-500/40 bg-emerald-500/10 p-4 space-y-2 text-xs">
              <div className="flex items-center gap-2 font-semibold text-emerald-200">
                <CheckCircle2 className="h-4 w-4 text-emerald-400" />
                Burn package created: <span className="font-mono">{fileResult.outputPath}</span> (
                {formatBytes(fileResult.outputSize)})
              </div>
              <div className="text-zinc-300">
                Auto-shreds after expiry: <span className="font-mono">{fileResult.expiresAtHuman}</span>{" "}
                · Self-Destroys after {fileResult.maxFailedAttempts} failed unlock(s)
              </div>
              {fileResult.disposablePassphrase && (
                <div className="flex flex-wrap items-center justify-between gap-2 rounded-lg border border-amber-500/40 bg-zinc-950/80 px-3 py-2">
                  <span className="font-mono text-amber-200">
                    Passphrase: {fileResult.disposablePassphrase}
                  </span>
                  <button
                    type="button"
                    onClick={() => void copy("file-pw", fileResult.disposablePassphrase!)}
                    className="inline-flex items-center gap-1 text-amber-300 hover:underline cursor-pointer"
                  >
                    <Copy className="h-3 w-3" /> {copiedKey === "file-pw" ? "Copied" : "Copy"}
                  </button>
                </div>
              )}
            </div>
          )}
        </section>
      )}

      {mode === "cloud" && (
        <section className="rounded-2xl border border-zinc-800/80 bg-[#09090d] p-5 space-y-4">
          <div className="flex flex-wrap items-center justify-between gap-3">
            <div>
              <h2 className="text-sm font-semibold text-white">
                Cloud Drop &amp; Share (S3 / R2 / Google Drive)
              </h2>
              <p className="text-xs text-zinc-400">
                Encrypts locally as <code className="text-zinc-300">.burn.yec</code>, uploads to a dedicated{" "}
                <code className="text-zinc-300">cloud-drops/</code> folder, and generates a temporary share URL.
              </p>
            </div>
            <span className="text-xs text-zinc-400">
              Configure in <span className="font-medium text-cyan-400">Sync &amp; Sharing → Cloud Sync</span>
            </span>
          </div>

          <div className="grid gap-2.5 sm:grid-cols-3">
            {DROP_PROVIDERS.map((p) => {
              const acc = cloudAccounts.find((a) => a.provider === p.id);
              const connected = Boolean(acc?.connected);
              const active = dropProvider === p.id;
              return (
                <button
                  key={p.id}
                  type="button"
                  onClick={() => setDropProvider(p.id)}
                  className={`flex flex-col items-start gap-1 rounded-xl border p-3 text-left transition cursor-pointer ${
                    active
                      ? "border-cyan-500/50 bg-cyan-500/10"
                      : "border-zinc-800 bg-zinc-950/60 hover:border-zinc-700"
                  }`}
                >
                  <div className="flex w-full items-center justify-between gap-2">
                    <span className="text-xs font-semibold text-zinc-100">{p.label}</span>
                    <span
                      className={`rounded-full px-2 py-0.5 text-[10px] font-medium ${
                        connected
                          ? "bg-emerald-500/15 text-emerald-300"
                          : "bg-zinc-800 text-zinc-400"
                      }`}
                    >
                      {connected ? "Connected" : "Not connected"}
                    </span>
                  </div>
                  <span className="text-[11px] text-zinc-400">{p.hint}</span>
                </button>
              );
            })}
          </div>

          <div className="flex items-center gap-2">
            <button
              type="button"
              onClick={() => setDropSourceMode("file")}
              className={`inline-flex items-center gap-1.5 rounded-lg border px-3 py-1.5 text-xs font-medium cursor-pointer ${
                dropSourceMode === "file"
                  ? "border-cyan-500/40 bg-cyan-500/15 text-cyan-200"
                  : "border-zinc-800 text-zinc-400 hover:text-zinc-200"
              }`}
            >
              <FileLock2 className="h-3.5 w-3.5" /> File / Folder
            </button>
            <button
              type="button"
              onClick={() => setDropSourceMode("text")}
              className={`inline-flex items-center gap-1.5 rounded-lg border px-3 py-1.5 text-xs font-medium cursor-pointer ${
                dropSourceMode === "text"
                  ? "border-cyan-500/40 bg-cyan-500/15 text-cyan-200"
                  : "border-zinc-800 text-zinc-400 hover:text-zinc-200"
              }`}
            >
              <MessageSquareLock className="h-3.5 w-3.5" /> Secret Text
            </button>
          </div>

          {dropSourceMode === "file" ? (
            <div className="space-y-3">
              <div className="flex gap-2">
                <input
                  type="text"
                  value={inputPath}
                  onChange={(e) => setInputPath(e.target.value)}
                  placeholder="Select file or folder to seal & drop..."
                  className="flex-1 rounded-xl border border-zinc-800 bg-zinc-950 px-3 py-1.5 font-mono text-xs text-zinc-100 focus:border-cyan-500/50 focus:outline-none"
                />
                <button
                  type="button"
                  onClick={async () => {
                    const p = await open({ multiple: false });
                    if (p && !Array.isArray(p)) setInputPath(p);
                  }}
                  className="inline-flex items-center gap-1 rounded-xl border border-zinc-800 bg-zinc-900 px-3 py-1.5 text-xs text-zinc-300 hover:bg-zinc-800 cursor-pointer"
                >
                  <FolderOpen className="h-3.5 w-3.5 text-cyan-400" /> File
                </button>
              </div>
              <label className="inline-flex items-center gap-2 text-xs text-zinc-300 cursor-pointer">
                <input
                  type="checkbox"
                  checked={shredOriginal}
                  onChange={(e) => setShredOriginal(e.target.checked)}
                  className="rounded border-zinc-700 bg-zinc-900 accent-cyan-500"
                />
                Shred original source after uploading Cloud Drop (3-pass)
              </label>
            </div>
          ) : (
            <textarea
              value={secretText}
              onChange={(e) => setSecretText(e.target.value)}
              rows={6}
              placeholder="Paste secret text, credentials, or recovery codes to seal into a .burn.yec Cloud Drop..."
              className="w-full rounded-xl border border-zinc-800 bg-zinc-950 p-3 font-mono text-xs text-zinc-100 placeholder:text-zinc-600 focus:border-cyan-500/50 focus:outline-none"
            />
          )}

          <div className="flex justify-end">
            <button
              type="button"
              disabled={busy}
              onClick={() => void handleCloudDrop()}
              className="inline-flex items-center gap-2 rounded-xl bg-cyan-500 px-4 py-2 text-sm font-semibold text-zinc-950 hover:bg-cyan-400 disabled:opacity-50 cursor-pointer"
            >
              <Link2 className="h-4 w-4" />
              {busy ? "Encrypting & Uploading..." : "Seal & Generate Ephemeral Link"}
            </button>
          </div>

          {dropResult && (
            <div className="rounded-xl border border-emerald-500/40 bg-emerald-500/10 p-4 space-y-3 text-xs">
              <div className="flex flex-wrap items-center justify-between gap-2">
                <span className="inline-flex items-center gap-2 font-semibold text-emerald-200">
                  <CheckCircle2 className="h-4 w-4 text-emerald-400" />
                  {dropResult.linkKind} Ready ({formatBytes(dropResult.outputSize)})
                </span>
                <span className="font-mono text-[11px] text-zinc-400">
                  {dropResult.remotePath}
                </span>
              </div>

              <div className="flex flex-wrap items-center gap-2 rounded-lg border border-cyan-500/30 bg-zinc-950/80 p-2.5">
                <input
                  readOnly
                  value={dropResult.shareUrl}
                  className="flex-1 bg-transparent font-mono text-[11px] text-cyan-200 focus:outline-none"
                />
                <button
                  type="button"
                  onClick={() => void copy("drop-url", dropResult.shareUrl)}
                  className="inline-flex items-center gap-1 rounded-md border border-cyan-500/40 bg-cyan-500/15 px-2.5 py-1 text-[11px] font-medium text-cyan-200 hover:bg-cyan-500/25 cursor-pointer"
                >
                  <Copy className="h-3 w-3" /> {copiedKey === "drop-url" ? "Copied" : "Copy Link"}
                </button>
              </div>

              {dropResult.disposablePassphrase && (
                <div className="flex flex-wrap items-center justify-between gap-2 rounded-lg border border-amber-500/40 bg-zinc-950/80 px-3 py-2">
                  <span className="font-mono text-amber-200">
                    Passphrase: {dropResult.disposablePassphrase}
                  </span>
                  <div className="flex items-center gap-3">
                    <button
                      type="button"
                      onClick={() => void copy("drop-pw", dropResult.disposablePassphrase!)}
                      className="inline-flex items-center gap-1 text-amber-300 hover:underline cursor-pointer"
                    >
                      <Copy className="h-3 w-3" /> {copiedKey === "drop-pw" ? "Copied" : "Copy Passphrase"}
                    </button>
                    <button
                      type="button"
                      onClick={() =>
                        void copy(
                          "drop-both",
                          `YeCrypt Cloud Drop (${dropResult.fileName})\nURL: ${dropResult.shareUrl}\nPassphrase: ${dropResult.disposablePassphrase}\nExpires: ${dropResult.expiresAtHuman}`
                        )
                      }
                      className="inline-flex items-center gap-1 text-cyan-300 hover:underline cursor-pointer"
                    >
                      <Copy className="h-3 w-3" /> {copiedKey === "drop-both" ? "Copied" : "Copy Both"}
                    </button>
                  </div>
                </div>
              )}

              <div className="flex flex-wrap items-center justify-between gap-2 text-[11px] text-zinc-400">
                <span>
                  Expires: <span className="font-mono text-zinc-200">{dropResult.expiresAtHuman}</span>{" "}
                  · Self-Destroys after {dropResult.maxFailedAttempts} failed unlock(s)
                  {dropResult.watermarkCode && (
                    <span className="ml-2 rounded bg-cyan-500/15 px-1.5 py-0.5 font-mono text-cyan-300">
                      Watermark: {dropResult.watermarkCode}
                    </span>
                  )}
                </span>
                <span className="font-mono">BLAKE3: {dropResult.blake3.slice(0, 16)}…</span>
              </div>
            </div>
          )}
        </section>
      )}
    </div>
  );
}
