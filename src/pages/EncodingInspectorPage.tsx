import { useEffect, useState } from "react";
import { ArrowLeftRight, Copy } from "lucide-react";
import Select from "../components/Select";
import { api } from "../lib/tauri";

type InspectResult = Awaited<ReturnType<typeof api.inspectEncodingPayload>>;

export function EncodingInspectorPage() {
  const [input, setInput] = useState("");
  const [inputFormat, setInputFormat] = useState("auto");
  const [bech32Hrp, setBech32Hrp] = useState("yec");
  const [result, setResult] = useState<InspectResult | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [copiedKey, setCopiedKey] = useState<string | null>(null);

  useEffect(() => {
    if (!input.trim()) {
      setResult(null);
      setError(null);
      return;
    }
    const timer = window.setTimeout(() => {
      api
        .inspectEncodingPayload({
          input,
          inputFormat,
          bech32Hrp,
        })
        .then((rep) => {
          setResult(rep);
          setError(null);
        })
        .catch((e) => {
          setError(String(e));
        });
    }, 120);
    return () => window.clearTimeout(timer);
  }, [input, inputFormat, bech32Hrp]);

  const copy = async (key: string, val: string) => {
    await navigator.clipboard.writeText(val);
    setCopiedKey(key);
    setTimeout(() => setCopiedKey(null), 1400);
  };

  return (
    <div className="space-y-6">
      <div>
        <h1 className="text-2xl font-bold tracking-tight text-white">
          Offline Encoding Converter &amp; Inspector
        </h1>
        <p className="mt-1 text-sm text-zinc-400">
          Convert and inspect strings, hashes, public keys, and binary payloads between{" "}
          <code className="text-zinc-300">UTF-8</code>, <code className="text-zinc-300">Hex</code>,{" "}
          <code className="text-zinc-300">Base64</code>,{" "}
          <code className="text-zinc-300">Base64URL</code>, and{" "}
          <code className="text-zinc-300">Bech32</code> 100% locally — zero network exposure.
        </p>
      </div>

      <section className="rounded-2xl border border-zinc-800/80 bg-[#09090d] p-4 space-y-3">
        <div className="grid gap-3 sm:grid-cols-3">
          <div>
            <label className="mb-1 block text-[11px] text-zinc-400">Input Encoding</label>
            <Select value={inputFormat} onChange={(e) => setInputFormat(e.target.value)}>
              <option value="auto">Auto-Detect</option>
              <option value="utf8">UTF-8 Text</option>
              <option value="hex">Hexadecimal</option>
              <option value="base64">Base64 (Standard)</option>
              <option value="base64url">Base64URL (No Pad)</option>
              <option value="bech32">Bech32 / Bech32m</option>
            </Select>
          </div>
          <div>
            <label className="mb-1 block text-[11px] text-zinc-400">
              Bech32 HRP (Prefix)
            </label>
            <input
              type="text"
              value={bech32Hrp}
              onChange={(e) => setBech32Hrp(e.target.value)}
              placeholder="yec, age, npub, bc..."
              className="w-full rounded-xl border border-zinc-800 bg-zinc-950 px-3 py-1.5 font-mono text-xs text-zinc-100 focus:border-cyan-500/50 focus:outline-none"
            />
          </div>
          <div className="flex items-end justify-end">
            {result && (
              <div className="inline-flex items-center gap-2 rounded-xl border border-cyan-500/30 bg-cyan-500/10 px-3 py-1.5 text-xs text-cyan-200">
                <ArrowLeftRight className="h-3.5 w-3.5" />
                Detected: <strong className="uppercase">{result.detectedFormat}</strong> ·{" "}
                {result.byteLength} B ({result.bitLength} bits)
              </div>
            )}
          </div>
        </div>

        <textarea
          value={input}
          onChange={(e) => setInput(e.target.value)}
          rows={4}
          placeholder="Paste UTF-8 text, hex, Base64, Base64URL, or Bech32 key/payload..."
          className="w-full rounded-xl border border-zinc-800 bg-zinc-950 p-3 font-mono text-xs text-zinc-100 placeholder:text-zinc-600 focus:border-cyan-500/50 focus:outline-none"
        />

        {error && (
          <div className="rounded-xl border border-rose-500/40 bg-rose-500/10 p-2.5 text-xs text-rose-300">
            {error}
          </div>
        )}
      </section>

      {result && (
        <div className="space-y-4">
          <div className="grid gap-3 md:grid-cols-2">
            {(
              [
                {
                  id: "utf8",
                  label: result.utf8Valid ? "UTF-8 Text (Valid)" : "UTF-8 Text (Lossy Binary)",
                  val: result.utf8Text,
                },
                { id: "hex", label: "Hexadecimal (lowercase)", val: result.hex },
                { id: "b64", label: "Base64 (Standard)", val: result.base64 },
                { id: "b64url", label: "Base64URL (No Padding)", val: result.base64Url },
                {
                  id: "bech32",
                  label: `Bech32 (hrp: ${result.bech32Hrp})`,
                  val: result.bech32,
                },
                { id: "blake3", label: "BLAKE3 Digest", val: result.blake3 },
                { id: "sha256", label: "SHA-256 Digest", val: result.sha256 },
                { id: "sha3", label: "SHA3-256 Digest", val: result.sha3256 },
              ] as const
            ).map((row) => (
              <div
                key={row.id}
                className="rounded-xl border border-zinc-800/80 bg-[#09090d] p-3 space-y-1.5"
              >
                <div className="flex items-center justify-between text-[11px] font-semibold text-zinc-400">
                  <span>{row.label}</span>
                  <button
                    type="button"
                    onClick={() => void copy(row.id, row.val)}
                    className="inline-flex items-center gap-1 text-cyan-300 hover:underline cursor-pointer"
                  >
                    <Copy className="h-3 w-3" /> {copiedKey === row.id ? "Copied" : "Copy"}
                  </button>
                </div>
                <div className="break-all rounded-lg border border-zinc-800/70 bg-zinc-950 px-2.5 py-2 font-mono text-xs text-zinc-100 select-all">
                  {row.val || "—"}
                </div>
              </div>
            ))}
          </div>

          <section className="rounded-2xl border border-zinc-800/80 bg-[#09090d] p-4 space-y-2">
            <h2 className="text-xs font-semibold uppercase tracking-wider text-zinc-400">
              Byte Hex Dump (first 512 bytes)
            </h2>
            <pre className="overflow-x-auto rounded-xl border border-zinc-800/80 bg-zinc-950 p-3 font-mono text-[11px] text-cyan-100">
              {result.hexDump}
            </pre>
          </section>
        </div>
      )}
    </div>
  );
}
