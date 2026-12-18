import Select from "./Select";
import { useCallback, useEffect, useState } from "react";
import { Check, Copy, Dices, KeyRound, RefreshCw, X } from "lucide-react";
import { api } from "../lib/tauri";
import { useClipboardAutoClear } from "../lib/clipboard";
import type { GeneratedSecret, GeneratorMode } from "../types/crypto";

interface PasswordGeneratorModalProps {
  open: boolean;
  onClose: () => void;
  onUseSecret: (secret: string) => void;
}

export function PasswordGeneratorModal({
  open,
  onClose,
  onUseSecret,
}: PasswordGeneratorModalProps) {
  const [mode, setMode] = useState<GeneratorMode>("diceware");
  const [wordCount, setWordCount] = useState(7);
  const [separator, setSeparator] = useState("-");
  const [capitalize, setCapitalize] = useState(true);
  const [appendNumber, setAppendNumber] = useState(true);

  const [length, setLength] = useState(24);
  const [uppercase, setUppercase] = useState(true);
  const [lowercase, setLowercase] = useState(true);
  const [digits, setDigits] = useState(true);
  const [symbols, setSymbols] = useState(true);

  const [generated, setGenerated] = useState<GeneratedSecret | null>(null);
  const { copiedId, remaining, copy } = useClipboardAutoClear("password");
  const copied = copiedId === "secret";

  const regenerate = useCallback(async () => {
    try {
      const res = await api.generateSecret({
        mode,
        wordCount,
        separator,
        capitalize,
        appendNumber,
        length,
        uppercase,
        lowercase,
        digits,
        symbols,
      });
      setGenerated(res);
    } catch {
      // Keep previous value if no charset selected
    }
  }, [
    mode,
    wordCount,
    separator,
    capitalize,
    appendNumber,
    length,
    uppercase,
    lowercase,
    digits,
    symbols,
  ]);

  useEffect(() => {
    if (open) void regenerate();
  }, [open, regenerate]);

  useEffect(() => {
    if (!open) return;
    const onKeyDown = (e: KeyboardEvent) => {
      if (e.key === "Escape") onClose();
    };
    window.addEventListener("keydown", onKeyDown);
    return () => window.removeEventListener("keydown", onKeyDown);
  }, [open, onClose]);

  if (!open) return null;

  const entropyPct = generated
    ? Math.min(100, Math.round((generated.entropyBits / 128) * 100))
    : 0;

  const handleCopy = async () => {
    if (!generated) return;
    await copy("secret", generated.secret);
  };

  return (
    <div
      className="fixed inset-0 z-50 flex items-center justify-center bg-black/80 p-4 backdrop-blur-sm"
      onClick={onClose}
    >
      <div
        role="dialog"
        aria-modal="true"
        aria-labelledby="gen-modal-title"
        className="w-full max-w-lg rounded-2xl border border-zinc-800 bg-[#09090d] p-6 shadow-2xl space-y-5"
        onClick={(e) => e.stopPropagation()}
      >
        <div className="flex items-start justify-between gap-3">
          <div className="flex items-center gap-3">
            <div className="flex h-10 w-10 items-center justify-center rounded-xl bg-cyan-500/10 text-cyan-400">
              <Dices className="h-5 w-5" />
            </div>
            <div>
              <h3 id="gen-modal-title" className="text-base font-semibold text-white">
                SysRng Secret Generator
              </h3>
              <p className="text-xs text-zinc-400">
                Unbiased OS CSPRNG entropy (Diceware or random characters).
              </p>
            </div>
          </div>
          <button
            type="button"
            onClick={onClose}
            className="rounded-lg p-1 text-zinc-500 hover:bg-zinc-900 hover:text-zinc-200"
          >
            <X className="h-4 w-4" />
          </button>
        </div>

        {/* Mode Toggle */}
        <div className="grid grid-cols-2 gap-2 rounded-xl border border-zinc-800/80 bg-black p-1">
          <button
            type="button"
            onClick={() => setMode("diceware")}
            className={`rounded-lg py-2 text-xs font-semibold transition ${
              mode === "diceware"
                ? "bg-linear-to-r from-cyan-500/20 to-indigo-500/20 text-cyan-300 ring-1 ring-cyan-500/30"
                : "text-zinc-400 hover:text-zinc-200"
            }`}
          >
            Diceware Passphrase
          </button>
          <button
            type="button"
            onClick={() => setMode("password")}
            className={`rounded-lg py-2 text-xs font-semibold transition ${
              mode === "password"
                ? "bg-linear-to-r from-cyan-500/20 to-indigo-500/20 text-cyan-300 ring-1 ring-cyan-500/30"
                : "text-zinc-400 hover:text-zinc-200"
            }`}
          >
            Random Password
          </button>
        </div>

        {/* Generated Output + Entropy Meter */}
        <div className="space-y-2.5 rounded-xl border border-zinc-800/80 bg-black p-4">
          <p className="min-h-11 break-all font-mono text-sm leading-relaxed text-cyan-200">
            {generated?.secret ?? "..."}
          </p>
          <div className="space-y-1.5 pt-1">
            <div className="flex items-center justify-between text-[11px]">
              <span className="font-medium text-indigo-300">
                {generated?.strength ?? "Computing"}
              </span>
              <span className="font-mono text-zinc-400">
                {generated?.entropyBits ?? 0} bits of entropy
              </span>
            </div>
            <div className="h-1.5 w-full overflow-hidden rounded-full bg-zinc-900">
              <div
                className="h-full bg-linear-to-r from-cyan-400 to-indigo-500 transition-all duration-200"
                style={{ width: `${entropyPct}%` }}
              />
            </div>
          </div>
        </div>

        {/* Controls */}
        {mode === "diceware" ? (
          <div className="space-y-3 text-xs">
            <div className="flex items-center justify-between">
              <span className="text-zinc-300">Words: {wordCount}</span>
              <input
                type="range"
                min={4}
                max={16}
                value={wordCount}
                onChange={(e) => setWordCount(Number(e.target.value))}
                className="w-48 accent-cyan-400"
              />
            </div>
            <div className="grid grid-cols-3 gap-2">
              <Select
                value={separator}
                onChange={(e) => setSeparator(e.target.value)}
                className="rounded-xl border border-zinc-800 bg-black px-3 py-2 text-zinc-200"
              >
                <option value="-">Hyphen (-)</option>
                <option value="_">Underscore (_)</option>
                <option value=".">Dot (.)</option>
                <option value=" ">Space ( )</option>
              </Select>
              <label className="flex cursor-pointer items-center justify-between rounded-xl border border-zinc-800 bg-black px-3 py-2 text-zinc-300">
                <span>Capitalize</span>
                <input
                  type="checkbox"
                  checked={capitalize}
                  onChange={(e) => setCapitalize(e.target.checked)}
                  className="accent-indigo-500"
                />
              </label>
              <label className="flex cursor-pointer items-center justify-between rounded-xl border border-zinc-800 bg-black px-3 py-2 text-zinc-300">
                <span>+ Number</span>
                <input
                  type="checkbox"
                  checked={appendNumber}
                  onChange={(e) => setAppendNumber(e.target.checked)}
                  className="accent-indigo-500"
                />
              </label>
            </div>
          </div>
        ) : (
          <div className="space-y-3 text-xs">
            <div className="flex items-center justify-between">
              <span className="text-zinc-300">Length: {length} chars</span>
              <input
                type="range"
                min={12}
                max={64}
                value={length}
                onChange={(e) => setLength(Number(e.target.value))}
                className="w-48 accent-cyan-400"
              />
            </div>
            <div className="grid grid-cols-4 gap-2">
              {[
                ["A-Z", uppercase, setUppercase] as const,
                ["a-z", lowercase, setLowercase] as const,
                ["0-9", digits, setDigits] as const,
                ["!@#", symbols, setSymbols] as const,
              ].map(([lbl, val, setter]) => (
                <label
                  key={lbl}
                  className="flex cursor-pointer items-center justify-between rounded-xl border border-zinc-800 bg-black px-3 py-2 text-zinc-300"
                >
                  <span className="font-mono">{lbl}</span>
                  <input
                    type="checkbox"
                    checked={val}
                    onChange={(e) => setter(e.target.checked)}
                    className="accent-indigo-500"
                  />
                </label>
              ))}
            </div>
          </div>
        )}

        {/* Bottom Action Bar */}
        <div className="flex flex-wrap justify-end gap-2 border-t border-zinc-800/60 pt-4">
          <button
            type="button"
            onClick={() => void regenerate()}
            className="inline-flex items-center gap-1.5 rounded-xl border border-zinc-800 bg-zinc-900 px-3.5 py-2 text-xs font-medium text-zinc-200 hover:bg-zinc-800"
          >
            <RefreshCw className="h-3.5 w-3.5 text-cyan-400" />
            Regenerate
          </button>
          <button
            type="button"
            onClick={handleCopy}
            className="inline-flex items-center gap-1.5 rounded-xl border border-zinc-800 bg-zinc-900 px-3.5 py-2 text-xs font-medium text-zinc-200 hover:bg-zinc-800"
          >
            {copied ? (
              <>
                <Check className="h-3.5 w-3.5 text-emerald-400" />
                {remaining > 0 ? `Copied (${remaining}s)` : "Copied"}
              </>
            ) : (
              <>
                <Copy className="h-3.5 w-3.5" />
                Copy
              </>
            )}
          </button>
          <button
            type="button"
            disabled={!generated}
            onClick={() => {
              if (generated) {
                onUseSecret(generated.secret);
                onClose();
              }
            }}
            className="inline-flex items-center gap-1.5 rounded-xl bg-linear-to-r from-cyan-400 to-indigo-500 px-4 py-2 text-xs font-semibold text-black hover:brightness-110 disabled:opacity-40"
          >
            <KeyRound className="h-3.5 w-3.5" />
            Use Secret
          </button>
        </div>
      </div>
    </div>
  );
}
