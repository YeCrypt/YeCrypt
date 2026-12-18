import { useEffect, useState } from "react";
import { ShieldQuestion } from "lucide-react";
import { api } from "../lib/tauri";
import type { PasswordCheckReport } from "../types/crypto";

/** Offline weak & breached password checker: nothing leaves the device. */
export function PasswordCheckerPage() {
  const [input, setInput] = useState("");
  const [report, setReport] = useState<PasswordCheckReport | null>(null);

  useEffect(() => {
    if (!input) {
      setReport(null);
      return;
    }
    api.checkPasswordStrength(input).then(setReport).catch(() => {});
  }, [input]);

  return (
    <div className="mx-auto max-w-3xl space-y-6">
      <header className="flex items-start gap-3">
        <div className="flex h-11 w-11 items-center justify-center rounded-2xl border border-cyan-500/25 bg-cyan-500/10 text-cyan-300">
          <ShieldQuestion className="h-5 w-5" />
        </div>
        <div>
          <h1 className="text-xl font-semibold text-white">Password Checker</h1>
          <p className="text-xs text-zinc-400">
            Test any passphrase locally against common leaked passwords, leetspeak substitutions and
            keyboard walks. Zero network calls.
          </p>
        </div>
      </header>

      <section className="space-y-4 rounded-2xl border border-zinc-800/80 bg-[#09090d] p-5 shadow-xl">
        <input
          type="password"
          autoFocus
          autoComplete="off"
          value={input}
          onChange={(e) => setInput(e.target.value)}
          placeholder="Type a passphrase to inspect locally..."
          className="w-full rounded-xl border border-zinc-800/80 bg-black px-3.5 py-2.5 text-sm text-zinc-100 focus:border-cyan-400 focus:outline-none"
        />

        {report && (
          <div className="space-y-2 rounded-xl border border-zinc-800/80 bg-black/70 p-4 text-xs">
            <div className="flex items-center justify-between">
              <span className="text-zinc-400">
                Verdict:{" "}
                <strong
                  className={
                    report.score >= 65
                      ? "text-emerald-400"
                      : report.score >= 35
                        ? "text-amber-300"
                        : "text-rose-400"
                  }
                >
                  {report.verdict} ({report.score}/100)
                </strong>
              </span>
              {report.isCommonBreach && (
                <span className="rounded-md bg-rose-500/15 px-2 py-0.5 font-semibold text-rose-300">
                  Common Leaked Pattern!
                </span>
              )}
            </div>
            {report.warnings.length > 0 && (
              <ul className="list-disc space-y-1 pl-4 text-zinc-400">
                {report.warnings.map((w) => (
                  <li key={w}>{w}</li>
                ))}
              </ul>
            )}
          </div>
        )}
      </section>
    </div>
  );
}
