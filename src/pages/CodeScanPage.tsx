import { useState } from "react";
import { useNavigate } from "react-router";
import { open } from "@tauri-apps/plugin-dialog";
import { Code2, Loader2, ShieldAlert } from "lucide-react";
import { api } from "../lib/tauri";
import { queueEnvDraft } from "../lib/envDraft";
import { useVaultSession } from "../lib/session";
import { useAutoDismiss } from "../lib/useAutoDismiss";
import type { HardcodedSecretFinding } from "../types/crypto";

/** Looks through source code for credentials written straight into it. */
export function CodeScanPage() {
  const navigate = useNavigate();
  const { privacyBlur } = useVaultSession();
  const [findings, setFindings] = useState<HardcodedSecretFinding[]>([]);
  const [project, setProject] = useState("");
  const [scanned, setScanned] = useState(false);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [notice, setNotice] = useState<string | null>(null);
  useAutoDismiss(error, () => setError(null), 7000);
  useAutoDismiss(notice, () => setNotice(null), 6000);

  const scan = async () => {
    setError(null);
    setNotice(null);
    const chosen = await open({
      directory: true,
      multiple: false,
      title: "Scan Source Code for Hardcoded Secrets",
    });
    if (!chosen || Array.isArray(chosen)) return;
    setBusy(true);
    try {
      const found = await api.scanHardcodedSecrets(chosen);
      setFindings(found);
      setProject(chosen.split(/[\\/]/).pop() || "Project");
      setScanned(true);
      if (found.length === 0) setNotice("No hardcoded secrets detected in source code.");
    } catch (err) {
      setError(String(err));
    } finally {
      setBusy(false);
    }
  };

  const sendToEnvVault = (list: HardcodedSecretFinding[]) => {
    if (list.length === 0) return;
    queueEnvDraft({
      projectName: project,
      lines: list.map((f) => `${f.variableHint}=${f.extractedValue}`),
    });
    navigate("/env");
  };

  return (
    <div className="space-y-6">
      <header className="space-y-3">
        <div>
          <h2 className="text-2xl font-bold tracking-tight text-white">Code Scanner</h2>
          <p className="mt-1 text-sm text-zinc-400">
            Find passwords, tokens and keys written directly into source code, then move them into the
            encrypted Env Variables vault as a draft you review before saving.
          </p>
        </div>
        <button
          type="button"
          disabled={busy}
          onClick={() => void scan()}
          className="inline-flex items-center gap-2 rounded-xl border border-amber-500/40 bg-amber-500/10 px-4 py-2 text-xs font-semibold text-amber-300 transition hover:bg-amber-500/20 disabled:opacity-40"
        >
          {busy ? <Loader2 className="h-3.5 w-3.5 animate-spin" /> : <Code2 className="h-3.5 w-3.5" />}
          Scan a code folder
        </button>
      </header>

      {error && (
        <div className="flex items-start gap-3 rounded-2xl border border-rose-500/40 bg-rose-500/10 p-4 text-sm text-rose-200">
          <ShieldAlert className="mt-0.5 h-5 w-5 shrink-0 text-rose-400" />
          <span>{error}</span>
        </div>
      )}
      {notice && (
        <div className="rounded-2xl border border-emerald-500/40 bg-emerald-500/10 p-4 text-sm text-emerald-200">
          {notice}
        </div>
      )}

      {/* Hardcoded Code Secrets Results */}
      {findings.length > 0 && (
        <section className="space-y-3 rounded-2xl border border-amber-500/30 bg-[#09090d] p-5 shadow-xl">
          <div className="flex flex-wrap items-center justify-between gap-3">
            <div>
              <h3 className="text-sm font-semibold uppercase tracking-wider text-amber-300">
                Hardcoded Secrets Found in Code ({findings.length})
              </h3>
              <p className="text-xs text-zinc-400">
                Move hardcoded credentials into your encrypted Env Vault, then replace them in the code with env lookups.
              </p>
            </div>
            <div className="flex items-center gap-2">
              <button
                type="button"
                onClick={() => sendToEnvVault(findings)}
                className="rounded-xl bg-amber-400 px-3.5 py-1.5 text-xs font-semibold text-black hover:bg-amber-300"
              >
                Send all to Env Vault
              </button>
              <button
                type="button"
                onClick={() => setFindings([])}
                className="rounded-xl border border-zinc-800 bg-zinc-900 px-3 py-1.5 text-xs text-zinc-400 hover:text-white"
              >
                Dismiss
              </button>
            </div>
          </div>

          <div className="space-y-2">
            {findings.map((f, idx) => (
              <div
                key={`${f.filePath}:${f.lineNumber}:${idx}`}
                className="flex flex-wrap items-center justify-between gap-3 rounded-xl border border-zinc-800/80 bg-black/70 p-3.5"
              >
                <div className="min-w-0 flex-1 space-y-1">
                  <div className="flex flex-wrap items-center gap-2">
                    <span
                      className={`rounded-md px-2 py-0.5 text-[10px] font-bold uppercase ${
                        f.severity === "critical"
                          ? "border border-rose-500/40 bg-rose-500/15 text-rose-300"
                          : "border border-amber-500/40 bg-amber-500/15 text-amber-300"
                      }`}
                    >
                      {f.severity}
                    </span>
                    <span className="text-xs font-semibold text-white">{f.rule}</span>
                    <span className="rounded border border-cyan-500/30 bg-cyan-500/10 px-1.5 py-0.5 font-mono text-[10px] text-cyan-300">
                      {f.variableHint}
                    </span>
                  </div>
                  <p className="truncate font-mono text-[11px] text-zinc-400">
                    {f.relativePath}:{f.lineNumber}
                  </p>
                  <div
                    className={`overflow-x-auto rounded-lg border border-zinc-800/80 bg-zinc-950 px-2.5 py-1.5 font-mono text-[11px] text-rose-200/90 transition-[filter] duration-150 ${
                      privacyBlur ? "blur-sm select-none" : ""
                    }`}
                  >
                    <span className="mr-2 select-none text-zinc-500">
                      L{f.lineNumber}
                    </span>
                    <span>{f.lineContent}</span>
                  </div>
                </div>

                <button
                  type="button"
                  onClick={() => sendToEnvVault([f])}
                  className="shrink-0 rounded-xl border border-cyan-500/40 bg-cyan-500/10 px-3 py-1.5 text-xs font-semibold text-cyan-300 hover:bg-cyan-500/20"
                >
                  Send to Env Vault
                </button>
              </div>
            ))}
          </div>
        </section>
      )}


      {scanned && findings.length === 0 && !notice && (
        <p className="text-xs text-zinc-500">Nothing left to review.</p>
      )}
    </div>
  );
}
