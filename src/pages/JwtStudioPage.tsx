import { useState } from "react";
import {
  BadgeCheck,
  Check,
  CheckCircle2,
  Copy,
  ShieldAlert,
  ShieldCheck,
  Sparkles,
} from "lucide-react";
import Select from "../components/Select";
import { api } from "../lib/tauri";
import { useAutoDismiss } from "../lib/useAutoDismiss";

type InspectRes = Awaited<ReturnType<typeof api.inspectJwt>>;
type SignRes = Awaited<ReturnType<typeof api.signJwt>>;

export function JwtStudioPage() {
  const [tab, setTab] = useState<"inspect" | "generate">("inspect");

  // Inspect state
  const [tokenInput, setTokenInput] = useState("");
  const [verifyKey, setVerifyKey] = useState("");
  const [inspected, setInspected] = useState<InspectRes | null>(null);

  // Generate state
  const [alg, setAlg] = useState<"HS256" | "EdDSA" | "ES256">("HS256");
  const [payloadJson, setPayloadJson] = useState(
    '{\n  "sub": "user_123",\n  "role": "developer",\n  "iss": "yecrypt-local"\n}'
  );
  const [signingKey, setSigningKey] = useState("");
  const [expirySecs, setExpirySecs] = useState(3600);
  const [signed, setSigned] = useState<SignRes | null>(null);

  const [copied, setCopied] = useState<string | null>(null);
  const [error, setError] = useState<string | null>(null);
  useAutoDismiss(error, () => setError(null), 6000);

  const runInspect = async (tok = tokenInput, key = verifyKey) => {
    setError(null);
    if (!tok.trim()) {
      setInspected(null);
      return;
    }
    try {
      setInspected(await api.inspectJwt(tok, key));
    } catch (e) {
      setInspected(null);
      setError(String(e));
    }
  };

  const runSign = async () => {
    setError(null);
    try {
      const res = await api.signJwt({
        algorithm: alg,
        payloadJson,
        signingKey,
        expiresInSeconds: expirySecs > 0 ? expirySecs : null,
      });
      setSigned(res);
    } catch (e) {
      setError(String(e));
    }
  };

  const copyText = (id: string, text: string) => {
    void navigator.clipboard.writeText(text);
    setCopied(id);
    window.setTimeout(() => setCopied((c) => (c === id ? null : c)), 2000);
  };

  return (
    <div className="space-y-6">
      <header className="flex flex-wrap items-start justify-between gap-4">
        <div>
          <h1 className="flex items-center gap-2.5 text-2xl font-bold tracking-tight text-white">
            <BadgeCheck className="h-6 w-6 text-cyan-400" />
            JWT Studio (100% Offline)
          </h1>
          <p className="mt-1 text-sm text-zinc-400">
            Decode, inspect claims, and verify or sign <code>HS256</code>, <code>EdDSA</code>, and{" "}
            <code>ES256</code> tokens completely offline without pasting secrets into external websites.
          </p>
        </div>

        <div className="flex rounded-xl border border-zinc-800 bg-[#09090d] p-1 text-xs">
          <button
            type="button"
            onClick={() => setTab("inspect")}
            className={`rounded-lg px-3.5 py-1.5 font-semibold transition ${
              tab === "inspect" ? "bg-cyan-400 text-black" : "text-zinc-400 hover:text-white"
            }`}
          >
            Inspect &amp; Verify
          </button>
          <button
            type="button"
            onClick={() => setTab("generate")}
            className={`rounded-lg px-3.5 py-1.5 font-semibold transition ${
              tab === "generate" ? "bg-cyan-400 text-black" : "text-zinc-400 hover:text-white"
            }`}
          >
            Generate &amp; Sign
          </button>
        </div>
      </header>

      {error && (
        <div className="flex items-start gap-3 rounded-2xl border border-rose-500/40 bg-rose-500/10 p-4 text-sm text-rose-200">
          <ShieldAlert className="mt-0.5 h-5 w-5 shrink-0 text-rose-400" />
          <span>{error}</span>
        </div>
      )}

      {tab === "inspect" ? (
        <div className="space-y-4">
          <section className="space-y-3 rounded-2xl border border-zinc-800/80 bg-[#09090d] p-5">
            <label className="block text-xs font-medium text-zinc-400">Encoded JWT</label>
            <textarea
              rows={4}
              value={tokenInput}
              onChange={(e) => {
                setTokenInput(e.target.value);
                void runInspect(e.target.value, verifyKey);
              }}
              placeholder="eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9..."
              className="w-full rounded-xl border border-zinc-800/80 bg-black p-3 font-mono text-xs text-cyan-300 focus:border-cyan-500 focus:outline-none"
            />
            <div className="flex flex-wrap items-end gap-3">
              <div className="min-w-60 flex-1">
                <label className="mb-1 block text-xs font-medium text-zinc-400">
                  Verification Key (optional — HMAC secret, ssh-ed25519 / hex / base64 public key)
                </label>
                <input
                  type="text"
                  value={verifyKey}
                  onChange={(e) => setVerifyKey(e.target.value)}
                  placeholder="Enter secret or public key to verify signature..."
                  className="w-full rounded-xl border border-zinc-800/80 bg-black px-3 py-2 font-mono text-xs text-white focus:border-cyan-500 focus:outline-none"
                />
              </div>
              <button
                type="button"
                onClick={() => void runInspect()}
                className="inline-flex items-center gap-1.5 rounded-xl border border-cyan-500/40 bg-cyan-500/15 px-4 py-2 text-xs font-semibold text-cyan-200 hover:bg-cyan-500/25"
              >
                <ShieldCheck className="h-4 w-4" /> Verify Signature
              </button>
            </div>
          </section>

          {inspected && (
            <>
              <div className="flex flex-wrap items-center gap-2 text-xs">
                <span className="rounded-lg border border-zinc-800 bg-[#09090d] px-2.5 py-1 font-mono text-cyan-300">
                  alg: {inspected.algorithm}
                </span>
                {inspected.expiresAt !== null && (
                  <span
                    className={`rounded-lg border px-2.5 py-1 font-medium ${
                      inspected.expired
                        ? "border-rose-500/40 bg-rose-500/10 text-rose-300"
                        : "border-emerald-500/40 bg-emerald-500/10 text-emerald-300"
                    }`}
                  >
                    {inspected.expired
                      ? "Expired"
                      : `Valid (${inspected.expiresInSeconds}s left)`}
                  </span>
                )}
                {inspected.signatureValid !== null && (
                  <span
                    className={`inline-flex items-center gap-1.5 rounded-lg border px-2.5 py-1 font-semibold ${
                      inspected.signatureValid
                        ? "border-emerald-500/40 bg-emerald-500/10 text-emerald-300"
                        : "border-rose-500/40 bg-rose-500/10 text-rose-300"
                    }`}
                  >
                    {inspected.signatureValid ? (
                      <CheckCircle2 className="h-3.5 w-3.5" />
                    ) : (
                      <ShieldAlert className="h-3.5 w-3.5" />
                    )}
                    {inspected.verificationDetail}
                  </span>
                )}
              </div>

              <div className="grid gap-4 md:grid-cols-2">
                <div className="space-y-2 rounded-2xl border border-zinc-800/80 bg-[#09090d] p-4">
                  <p className="text-xs font-semibold uppercase tracking-wider text-zinc-400">
                    Header
                  </p>
                  <pre className="overflow-auto rounded-xl border border-zinc-800 bg-black p-3 font-mono text-xs text-rose-300">
                    {inspected.headerJson}
                  </pre>
                </div>
                <div className="space-y-2 rounded-2xl border border-zinc-800/80 bg-[#09090d] p-4">
                  <p className="text-xs font-semibold uppercase tracking-wider text-zinc-400">
                    Payload (Claims)
                  </p>
                  <pre className="overflow-auto rounded-xl border border-zinc-800 bg-black p-3 font-mono text-xs text-indigo-300">
                    {inspected.payloadJson}
                  </pre>
                </div>
              </div>
            </>
          )}
        </div>
      ) : (
        <div className="space-y-4">
          <section className="space-y-4 rounded-2xl border border-zinc-800/80 bg-[#09090d] p-5">
            <div className="grid gap-4 sm:grid-cols-2">
              <div>
                <label className="mb-1.5 block text-xs font-medium text-zinc-400">
                  Signing Algorithm
                </label>
                <Select
                  value={alg}
                  onChange={(e) => setAlg(e.target.value as "HS256" | "EdDSA" | "ES256")}
                  className="w-full rounded-xl border border-zinc-800 bg-black px-3 py-2 text-xs text-zinc-100"
                >
                  <option value="HS256">HS256 (HMAC-SHA256)</option>
                  <option value="EdDSA">EdDSA (Ed25519 / OpenSSH Key)</option>
                  <option value="ES256">ES256 (P-256 ECDSA)</option>
                </Select>
              </div>
              <div>
                <label className="mb-1.5 block text-xs font-medium text-zinc-400">
                  Expiration (exp)
                </label>
                <Select
                  value={expirySecs}
                  onChange={(e) => setExpirySecs(Number(e.target.value))}
                  className="w-full rounded-xl border border-zinc-800 bg-black px-3 py-2 text-xs text-zinc-100"
                >
                  <option value={900}>15 minutes</option>
                  <option value={3600}>1 hour</option>
                  <option value={86400}>24 hours</option>
                  <option value={604800}>7 days</option>
                  <option value={0}>No expiration</option>
                </Select>
              </div>
            </div>

            <div>
              <label className="mb-1.5 block text-xs font-medium text-zinc-400">
                Payload JSON
              </label>
              <textarea
                rows={5}
                value={payloadJson}
                onChange={(e) => setPayloadJson(e.target.value)}
                className="w-full rounded-xl border border-zinc-800/80 bg-black p-3 font-mono text-xs text-zinc-200 focus:border-cyan-500 focus:outline-none"
              />
            </div>

            <div>
              <label className="mb-1.5 block text-xs font-medium text-zinc-400">
                {alg === "HS256"
                  ? "HMAC Secret"
                  : "Private Key (OpenSSH PEM / 32-byte hex or leave blank to auto-generate)"}
              </label>
              <textarea
                rows={2}
                value={signingKey}
                onChange={(e) => setSigningKey(e.target.value)}
                placeholder={
                  alg === "HS256"
                    ? "Enter HMAC secret..."
                    : "Paste private key or leave blank to auto-generate an ephemeral keypair"
                }
                className="w-full rounded-xl border border-zinc-800/80 bg-black p-3 font-mono text-xs text-white focus:border-cyan-500 focus:outline-none"
              />
            </div>

            <div className="flex justify-end">
              <button
                type="button"
                onClick={() => void runSign()}
                className="inline-flex items-center gap-2 rounded-xl bg-linear-to-r from-cyan-400 to-indigo-500 px-5 py-2 text-xs font-semibold text-black hover:brightness-110"
              >
                <Sparkles className="h-4 w-4" /> Sign JWT Offline
              </button>
            </div>
          </section>

          {signed && (
            <section className="space-y-3 rounded-2xl border border-emerald-500/35 bg-emerald-500/5 p-5 text-xs">
              <div className="flex flex-wrap items-center justify-between gap-2">
                <span className="font-semibold text-emerald-200">
                  Signed {signed.algorithm} Token
                </span>
                <div className="flex gap-2">
                  <button
                    type="button"
                    onClick={() => {
                      setTokenInput(signed.token);
                      if (signed.publicKeyHint) setVerifyKey(signed.publicKeyHint);
                      else if (alg === "HS256") setVerifyKey(signingKey);
                      setTab("inspect");
                      void runInspect(
                        signed.token,
                        signed.publicKeyHint ?? (alg === "HS256" ? signingKey : "")
                      );
                    }}
                    className="rounded-lg border border-cyan-500/40 bg-cyan-500/15 px-3 py-1 font-medium text-cyan-200 hover:bg-cyan-500/25"
                  >
                    Inspect &amp; Verify
                  </button>
                  <button
                    type="button"
                    onClick={() => copyText("tok", signed.token)}
                    className="inline-flex items-center gap-1 rounded-lg border border-zinc-700 bg-zinc-900 px-3 py-1 text-zinc-200"
                  >
                    {copied === "tok" ? <Check className="h-3.5 w-3.5 text-emerald-400" /> : <Copy className="h-3.5 w-3.5" />}
                    {copied === "tok" ? "Copied" : "Copy Token"}
                  </button>
                </div>
              </div>
              <p className="break-all rounded-xl border border-zinc-800 bg-black p-3 font-mono text-cyan-300">
                {signed.token}
              </p>
              {signed.publicKeyHint && (
                <div className="space-y-1">
                  <div className="flex items-center justify-between">
                    <span className="text-zinc-400">Public Key (for verification):</span>
                    <button
                      type="button"
                      onClick={() => copyText("pk", signed.publicKeyHint!)}
                      className="text-cyan-400 hover:underline"
                    >
                      {copied === "pk" ? "Copied!" : "Copy Public Key"}
                    </button>
                  </div>
                  <p className="break-all font-mono text-[11px] text-zinc-300">
                    {signed.publicKeyHint}
                  </p>
                </div>
              )}
            </section>
          )}
        </div>
      )}
    </div>
  );
}
