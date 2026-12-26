import { useState } from "react";
import { open, save } from "@tauri-apps/plugin-dialog";
import {
  CheckCircle2,
  Copy,
  Eraser,
  FileText,
  FolderOpen,
} from "lucide-react";
import { api, formatBytes } from "../lib/tauri";

type TextReport = Awaited<ReturnType<typeof api.redactTextPayload>>;
type FileReport = Awaited<ReturnType<typeof api.redactFilePayload>>;

export function PiiRedactorPage() {
  const [mode, setMode] = useState<"text" | "file">("text");

  const [redactApiKeys, setRedactApiKeys] = useState(true);
  const [redactJwt, setRedactJwt] = useState(true);
  const [redactPrivateIps, setRedactPrivateIps] = useState(true);
  const [redactAllIps, setRedactAllIps] = useState(false);
  const [redactEmails, setRedactEmails] = useState(true);
  const [redactCards, setRedactCards] = useState(true);
  const [deterministicTokens, setDeterministicTokens] = useState(true);

  const [rawText, setRawText] = useState("");
  const [textReport, setTextReport] = useState<TextReport | null>(null);

  const [inputPath, setInputPath] = useState("");
  const [outputPath, setOutputPath] = useState("");
  const [fileReport, setFileReport] = useState<FileReport | null>(null);

  const [busy, setBusy] = useState(false);
  const [copied, setCopied] = useState(false);
  const [error, setError] = useState<string | null>(null);

  const options = () => ({
    redactApiKeys,
    redactJwt,
    redactPrivateIps,
    redactAllIps,
    redactEmails,
    redactCards,
    deterministicTokens,
  });

  const handleRedactText = async () => {
    setBusy(true);
    setError(null);
    setTextReport(null);
    try {
      const rep = await api.redactTextPayload({
        text: rawText,
        options: options(),
      });
      setTextReport(rep);
    } catch (e) {
      setError(String(e));
    } finally {
      setBusy(false);
    }
  };

  const handleRedactFile = async () => {
    if (!inputPath.trim()) {
      setError("Select a .log, .txt, .json, or .csv file first.");
      return;
    }
    setBusy(true);
    setError(null);
    setFileReport(null);
    try {
      const rep = await api.redactFilePayload({
        inputPath: inputPath.trim(),
        outputPath: outputPath.trim() || undefined,
        options: options(),
      });
      setFileReport(rep);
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
            Offline PII &amp; Secret Redactor
          </h1>
          <p className="mt-1 text-sm text-zinc-400">
            Masks API keys, Bearer tokens, JWTs, private/public IPs, emails, and Luhn-validated
            card numbers in <code className="text-zinc-300">.log</code>,{" "}
            <code className="text-zinc-300">.txt</code>, <code className="text-zinc-300">.json</code>
            , and <code className="text-zinc-300">.csv</code> 100% offline before sharing with
            support or LLMs.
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
            <Eraser className="h-3.5 w-3.5" /> Text / Log Snippet
          </button>
          <button
            type="button"
            onClick={() => setMode("file")}
            className={`inline-flex items-center gap-1.5 rounded-lg px-3 py-1.5 text-xs font-medium cursor-pointer ${
              mode === "file" ? "bg-cyan-500/20 text-cyan-300" : "text-zinc-400 hover:text-zinc-200"
            }`}
          >
            <FileText className="h-3.5 w-3.5" /> File (.log / .json / .csv)
          </button>
        </div>
      </div>

      {error && (
        <div className="rounded-xl border border-rose-500/40 bg-rose-500/10 p-3 text-sm text-rose-300">
          {error}
        </div>
      )}

      <section className="rounded-2xl border border-zinc-800/80 bg-[#09090d] p-4 flex flex-wrap gap-4 text-xs text-zinc-300">
        <label className="inline-flex items-center gap-2 cursor-pointer">
          <input
            type="checkbox"
            checked={redactApiKeys}
            onChange={(e) => setRedactApiKeys(e.target.checked)}
            className="accent-cyan-500"
          />
          API Keys &amp; Credentials
        </label>
        <label className="inline-flex items-center gap-2 cursor-pointer">
          <input
            type="checkbox"
            checked={redactJwt}
            onChange={(e) => setRedactJwt(e.target.checked)}
            className="accent-cyan-500"
          />
          JWT Tokens
        </label>
        <label className="inline-flex items-center gap-2 cursor-pointer">
          <input
            type="checkbox"
            checked={redactPrivateIps}
            onChange={(e) => setRedactPrivateIps(e.target.checked)}
            className="accent-cyan-500"
          />
          Private IPs (RFC1918)
        </label>
        <label className="inline-flex items-center gap-2 cursor-pointer">
          <input
            type="checkbox"
            checked={redactAllIps}
            onChange={(e) => setRedactAllIps(e.target.checked)}
            className="accent-amber-500"
          />
          All IPv4s (incl. Public)
        </label>
        <label className="inline-flex items-center gap-2 cursor-pointer">
          <input
            type="checkbox"
            checked={redactEmails}
            onChange={(e) => setRedactEmails(e.target.checked)}
            className="accent-cyan-500"
          />
          Emails
        </label>
        <label className="inline-flex items-center gap-2 cursor-pointer">
          <input
            type="checkbox"
            checked={redactCards}
            onChange={(e) => setRedactCards(e.target.checked)}
            className="accent-cyan-500"
          />
          Cards (Luhn)
        </label>
        <label className="inline-flex items-center gap-2 cursor-pointer text-cyan-300">
          <input
            type="checkbox"
            checked={deterministicTokens}
            onChange={(e) => setDeterministicTokens(e.target.checked)}
            className="accent-cyan-500"
          />
          Deterministic [TAG_xxxxxx] placeholders
        </label>
      </section>

      {mode === "text" ? (
        <div className="grid gap-4 lg:grid-cols-2">
          <section className="rounded-2xl border border-zinc-800/80 bg-[#09090d] p-4 space-y-3">
            <h2 className="text-xs font-semibold uppercase tracking-wider text-zinc-400">
              Raw Log / JSON / CSV Input
            </h2>
            <textarea
              value={rawText}
              onChange={(e) => setRawText(e.target.value)}
              rows={12}
              placeholder='Paste logs, stack traces, JSON, or CSV containing secrets, IPs, emails, JWTs...'
              className="w-full rounded-xl border border-zinc-800 bg-zinc-950 p-3 font-mono text-xs text-zinc-100 placeholder:text-zinc-600 focus:border-cyan-500/50 focus:outline-none"
            />
            <button
              type="button"
              disabled={busy}
              onClick={() => void handleRedactText()}
              className="inline-flex items-center gap-2 rounded-xl bg-cyan-500 px-4 py-2 text-xs font-semibold text-zinc-950 hover:bg-cyan-400 disabled:opacity-50 cursor-pointer"
            >
              <Eraser className="h-3.5 w-3.5" />
              {busy ? "Redacting..." : "Redact PII & Secrets"}
            </button>
          </section>

          <section className="rounded-2xl border border-zinc-800/80 bg-[#09090d] p-4 space-y-3">
            <div className="flex items-center justify-between">
              <h2 className="text-xs font-semibold uppercase tracking-wider text-zinc-400">
                Sanitized Output
              </h2>
              {textReport && (
                <button
                  type="button"
                  onClick={async () => {
                    await navigator.clipboard.writeText(textReport.redactedText);
                    setCopied(true);
                    setTimeout(() => setCopied(false), 1500);
                  }}
                  className="inline-flex items-center gap-1 text-xs text-cyan-300 hover:underline cursor-pointer"
                >
                  <Copy className="h-3.5 w-3.5" /> {copied ? "Copied" : "Copy Output"}
                </button>
              )}
            </div>

            {!textReport ? (
              <div className="flex h-64 items-center justify-center rounded-xl border border-dashed border-zinc-800 text-xs text-zinc-500">
                Redacted output and mask counters will appear here.
              </div>
            ) : (
              <>
                <div className="flex flex-wrap gap-2 text-[11px]">
                  <span className="rounded bg-cyan-500/15 px-2 py-0.5 font-semibold text-cyan-300">
                    Total: {textReport.totalRedactions}
                  </span>
                  <span className="rounded bg-zinc-900 px-2 py-0.5 text-zinc-300">
                    Keys: {textReport.counts.apiKeys}
                  </span>
                  <span className="rounded bg-zinc-900 px-2 py-0.5 text-zinc-300">
                    JWT: {textReport.counts.jwts}
                  </span>
                  <span className="rounded bg-zinc-900 px-2 py-0.5 text-zinc-300">
                    IPs: {textReport.counts.ips}
                  </span>
                  <span className="rounded bg-zinc-900 px-2 py-0.5 text-zinc-300">
                    Emails: {textReport.counts.emails}
                  </span>
                  <span className="rounded bg-zinc-900 px-2 py-0.5 text-zinc-300">
                    Cards: {textReport.counts.cards}
                  </span>
                </div>
                <textarea
                  readOnly
                  value={textReport.redactedText}
                  rows={11}
                  className="w-full rounded-xl border border-zinc-800 bg-zinc-950 p-3 font-mono text-xs text-emerald-200"
                />
              </>
            )}
          </section>
        </div>
      ) : (
        <section className="rounded-2xl border border-zinc-800/80 bg-[#09090d] p-5 space-y-4">
          <div className="grid gap-3 md:grid-cols-2">
            <div>
              <label className="mb-1 block text-[11px] text-zinc-400">
                Input File (.log, .txt, .json, .csv)
              </label>
              <div className="flex gap-2">
                <input
                  type="text"
                  value={inputPath}
                  onChange={(e) => setInputPath(e.target.value)}
                  placeholder="Select log or dataset file..."
                  className="flex-1 rounded-xl border border-zinc-800 bg-zinc-950 px-3 py-2 font-mono text-xs text-zinc-100 focus:border-cyan-500/50 focus:outline-none"
                />
                <button
                  type="button"
                  onClick={async () => {
                    const p = await open({
                      multiple: false,
                      filters: [{ name: "Text / Logs", extensions: ["log", "txt", "json", "csv"] }],
                    });
                    if (p && !Array.isArray(p)) setInputPath(p);
                  }}
                  className="inline-flex items-center gap-1 rounded-xl border border-zinc-800 bg-zinc-900 px-3 py-2 text-xs text-zinc-200 hover:bg-zinc-800 cursor-pointer"
                >
                  <FolderOpen className="h-3.5 w-3.5 text-cyan-400" /> File
                </button>
              </div>
            </div>

            <div>
              <label className="mb-1 block text-[11px] text-zinc-400">
                Output File Path (optional)
              </label>
              <div className="flex gap-2">
                <input
                  type="text"
                  value={outputPath}
                  onChange={(e) => setOutputPath(e.target.value)}
                  placeholder="Default: <name>.redacted.<ext>"
                  className="flex-1 rounded-xl border border-zinc-800 bg-zinc-950 px-3 py-2 font-mono text-xs text-zinc-100 focus:border-cyan-500/50 focus:outline-none"
                />
                <button
                  type="button"
                  onClick={async () => {
                    const p = await save({ defaultPath: "sanitized.redacted.log" });
                    if (p) setOutputPath(p);
                  }}
                  className="rounded-xl border border-zinc-800 bg-zinc-900 px-3 py-2 text-xs text-zinc-200 hover:bg-zinc-800 cursor-pointer"
                >
                  Save As
                </button>
              </div>
            </div>
          </div>

          <div className="flex justify-end">
            <button
              type="button"
              disabled={busy}
              onClick={() => void handleRedactFile()}
              className="inline-flex items-center gap-2 rounded-xl bg-cyan-500 px-4 py-2 text-xs font-semibold text-zinc-950 hover:bg-cyan-400 disabled:opacity-50 cursor-pointer"
            >
              <Eraser className="h-3.5 w-3.5" />
              {busy ? "Processing..." : "Redact & Save Clean Copy"}
            </button>
          </div>

          {fileReport && (
            <div className="rounded-xl border border-emerald-500/40 bg-emerald-500/10 p-4 text-xs space-y-1.5">
              <div className="flex items-center gap-2 font-semibold text-emerald-200">
                <CheckCircle2 className="h-4 w-4 text-emerald-400" />
                Saved redacted file: <span className="font-mono">{fileReport.outputPath}</span> (
                {formatBytes(fileReport.outputSize)})
              </div>
              <div className="text-zinc-300">
                Total redactions: <strong>{fileReport.totalRedactions}</strong> (Keys{" "}
                {fileReport.counts.apiKeys} · JWT {fileReport.counts.jwts} · IPs{" "}
                {fileReport.counts.ips} · Emails {fileReport.counts.emails} · Cards{" "}
                {fileReport.counts.cards})
              </div>
              <div className="font-mono text-[11px] text-zinc-400">
                BLAKE3: {fileReport.blake3}
              </div>
            </div>
          )}
        </section>
      )}
    </div>
  );
}
