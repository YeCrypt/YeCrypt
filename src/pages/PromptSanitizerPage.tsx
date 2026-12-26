import { useState } from "react";
import {
  Copy,
  RefreshCw,
  ShieldCheck,
  Sparkles,
  Trash2,
} from "lucide-react";
import { api } from "../lib/tauri";

type SanitizeResult = Awaited<ReturnType<typeof api.sanitizePromptWithMap>>;
type RehydrateResult = Awaited<ReturnType<typeof api.rehydrateAiResponse>>;

export function PromptSanitizerPage() {
  const [prompt, setPrompt] = useState("");
  const [maskSecrets, setMaskSecrets] = useState(true);
  const [maskEmails, setMaskEmails] = useState(true);
  const [maskIps, setMaskIps] = useState(true);
  const [maskPaths, setMaskPaths] = useState(true);

  const [sanitized, setSanitized] = useState<SanitizeResult | null>(null);
  const [aiResponse, setAiResponse] = useState("");
  const [rehydrated, setRehydrated] = useState<RehydrateResult | null>(null);

  const [copiedKey, setCopiedKey] = useState<string | null>(null);
  const [error, setError] = useState<string | null>(null);

  const copy = async (k: string, v: string) => {
    await navigator.clipboard.writeText(v);
    setCopiedKey(k);
    setTimeout(() => setCopiedKey(null), 1500);
  };

  const handleSanitize = async () => {
    setError(null);
    setRehydrated(null);
    try {
      const res = await api.sanitizePromptWithMap({
        prompt,
        sessionId: sanitized?.sessionId,
        options: { maskSecrets, maskEmails, maskIps, maskPaths },
      });
      setSanitized(res);
    } catch (e) {
      setError(String(e));
    }
  };

  const handleRehydrate = async () => {
    if (!sanitized) return;
    setError(null);
    try {
      const res = await api.rehydrateAiResponse(sanitized.sessionId, aiResponse);
      setRehydrated(res);
    } catch (e) {
      setError(String(e));
    }
  };

  const handleClear = async () => {
    if (sanitized) {
      await api.clearPromptSession(sanitized.sessionId).catch(() => {});
    }
    setSanitized(null);
    setRehydrated(null);
    setAiResponse("");
  };

  return (
    <div className="space-y-6">
      <div className="flex flex-wrap items-start justify-between gap-4">
        <div>
          <h1 className="text-2xl font-bold tracking-tight text-white">
            Prompt Sanitizer &amp; Local Re-Hydration
          </h1>
          <p className="mt-1 text-sm text-zinc-400">
            Masks secrets, tokens, emails, IPs, and user paths with reversible local tokens before
            pasting into ChatGPT, Claude, or Gemini — then restores real values locally inside the
            AI&apos;s response.
          </p>
        </div>

        {sanitized && (
          <button
            type="button"
            onClick={() => void handleClear()}
            className="inline-flex items-center gap-1.5 rounded-xl border border-zinc-800 bg-zinc-900 px-3 py-1.5 text-xs text-zinc-300 hover:border-rose-500/40 hover:text-rose-300 cursor-pointer"
          >
            <Trash2 className="h-3.5 w-3.5" /> Clear Session Map
          </button>
        )}
      </div>

      {error && (
        <div className="rounded-xl border border-rose-500/40 bg-rose-500/10 p-3 text-sm text-rose-300">
          {error}
        </div>
      )}

      <section className="rounded-2xl border border-zinc-800/80 bg-[#09090d] p-4 flex flex-wrap gap-5 text-xs text-zinc-300">
        <label className="inline-flex items-center gap-2 cursor-pointer">
          <input
            type="checkbox"
            checked={maskSecrets}
            onChange={(e) => setMaskSecrets(e.target.checked)}
            className="accent-cyan-500"
          />
          API Keys, JWTs &amp; Passwords
        </label>
        <label className="inline-flex items-center gap-2 cursor-pointer">
          <input
            type="checkbox"
            checked={maskEmails}
            onChange={(e) => setMaskEmails(e.target.checked)}
            className="accent-cyan-500"
          />
          Emails
        </label>
        <label className="inline-flex items-center gap-2 cursor-pointer">
          <input
            type="checkbox"
            checked={maskIps}
            onChange={(e) => setMaskIps(e.target.checked)}
            className="accent-cyan-500"
          />
          IPv4 Addresses
        </label>
        <label className="inline-flex items-center gap-2 cursor-pointer">
          <input
            type="checkbox"
            checked={maskPaths}
            onChange={(e) => setMaskPaths(e.target.checked)}
            className="accent-cyan-500"
          />
          User Home Paths (C:\Users\..., /home/...)
        </label>
      </section>

      {/* Step 1: Sanitize Prompt */}
      <div className="grid gap-4 lg:grid-cols-2">
        <section className="rounded-2xl border border-zinc-800/80 bg-[#09090d] p-4 space-y-3">
          <h2 className="text-xs font-semibold uppercase tracking-wider text-zinc-400">
            1. Original Code / Prompt / Stack Trace
          </h2>
          <textarea
            value={prompt}
            onChange={(e) => setPrompt(e.target.value)}
            rows={10}
            placeholder="Paste code, .env snippet, or error logs containing real secrets..."
            className="w-full rounded-xl border border-zinc-800 bg-zinc-950 p-3 font-mono text-xs text-zinc-100 placeholder:text-zinc-600 focus:border-cyan-500/50 focus:outline-none"
          />
          <button
            type="button"
            onClick={() => void handleSanitize()}
            className="inline-flex items-center gap-2 rounded-xl bg-cyan-500 px-4 py-2 text-xs font-semibold text-zinc-950 hover:bg-cyan-400 cursor-pointer"
          >
            <Sparkles className="h-3.5 w-3.5" />
            Sanitize for AI (Keep Local Map)
          </button>
        </section>

        <section className="rounded-2xl border border-zinc-800/80 bg-[#09090d] p-4 space-y-3">
          <div className="flex items-center justify-between">
            <h2 className="text-xs font-semibold uppercase tracking-wider text-zinc-400">
              2. Safe Prompt (Copy to LLM)
            </h2>
            {sanitized && (
              <button
                type="button"
                onClick={() => void copy("prompt", sanitized.sanitizedPrompt)}
                className="inline-flex items-center gap-1 text-xs text-cyan-300 hover:underline cursor-pointer"
              >
                <Copy className="h-3.5 w-3.5" /> {copiedKey === "prompt" ? "Copied" : "Copy Safe Prompt"}
              </button>
            )}
          </div>
          {!sanitized ? (
            <div className="flex h-56 items-center justify-center rounded-xl border border-dashed border-zinc-800 text-xs text-zinc-500">
              Sanitized prompt with __SECRET_xxxxxx__ placeholders will appear here.
            </div>
          ) : (
            <>
              <textarea
                readOnly
                value={sanitized.sanitizedPrompt}
                rows={9}
                className="w-full rounded-xl border border-zinc-800 bg-zinc-950 p-3 font-mono text-xs text-emerald-200"
              />
              <div className="flex flex-wrap items-center gap-2 text-[11px] text-zinc-400">
                <span className="rounded bg-cyan-500/15 px-2 py-0.5 font-semibold text-cyan-300">
                  {sanitized.replacementCount} replacement(s)
                </span>
                {sanitized.mappings.slice(0, 6).map((m) => (
                  <span key={m.placeholder} className="rounded bg-zinc-900 px-2 py-0.5 font-mono">
                    {m.placeholder} ({m.category}: {m.maskedPreview})
                  </span>
                ))}
              </div>
            </>
          )}
        </section>
      </div>

      {/* Step 2: Re-hydrate AI Response */}
      {sanitized && (
        <div className="grid gap-4 lg:grid-cols-2">
          <section className="rounded-2xl border border-zinc-800/80 bg-[#09090d] p-4 space-y-3">
            <h2 className="text-xs font-semibold uppercase tracking-wider text-zinc-400">
              3. Paste AI Response (with __TAG_xxxxxx__ placeholders)
            </h2>
            <textarea
              value={aiResponse}
              onChange={(e) => setAiResponse(e.target.value)}
              rows={8}
              placeholder="Paste the code or answer returned by the LLM here to restore your original values locally..."
              className="w-full rounded-xl border border-zinc-800 bg-zinc-950 p-3 font-mono text-xs text-zinc-100 placeholder:text-zinc-600 focus:border-cyan-500/50 focus:outline-none"
            />
            <button
              type="button"
              onClick={() => void handleRehydrate()}
              className="inline-flex items-center gap-2 rounded-xl border border-emerald-500/40 bg-emerald-500/15 px-4 py-2 text-xs font-semibold text-emerald-200 hover:bg-emerald-500/25 cursor-pointer"
            >
              <RefreshCw className="h-3.5 w-3.5" />
              Re-Hydrate Original Values Locally
            </button>
          </section>

          <section className="rounded-2xl border border-zinc-800/80 bg-[#09090d] p-4 space-y-3">
            <div className="flex items-center justify-between">
              <h2 className="text-xs font-semibold uppercase tracking-wider text-zinc-400">
                4. Restored Local Output
              </h2>
              {rehydrated && (
                <button
                  type="button"
                  onClick={() => void copy("rehydrated", rehydrated.rehydratedText)}
                  className="inline-flex items-center gap-1 text-xs text-emerald-300 hover:underline cursor-pointer"
                >
                  <Copy className="h-3.5 w-3.5" /> {copiedKey === "rehydrated" ? "Copied" : "Copy Output"}
                </button>
              )}
            </div>
            {!rehydrated ? (
              <div className="flex h-48 items-center justify-center rounded-xl border border-dashed border-zinc-800 text-xs text-zinc-500">
                Restored response will appear here (100% local).
              </div>
            ) : (
              <>
                <div className="inline-flex items-center gap-1.5 text-xs text-emerald-300">
                  <ShieldCheck className="h-4 w-4" />
                  Restored {rehydrated.restoredCount} placeholder(s) locally.
                </div>
                <textarea
                  readOnly
                  value={rehydrated.rehydratedText}
                  rows={8}
                  className="w-full rounded-xl border border-zinc-800 bg-zinc-950 p-3 font-mono text-xs text-zinc-100"
                />
              </>
            )}
          </section>
        </div>
      )}
    </div>
  );
}
