import { useState } from "react";
import { open } from "@tauri-apps/plugin-dialog";
import {
  AlertTriangle,
  CheckCircle2,
  Copy,
  FolderOpen,
  GitBranch,
  Search,
} from "lucide-react";
import Select from "../components/Select";
import { api } from "../lib/tauri";

type AuditReport = Awaited<ReturnType<typeof api.scanGitHistorySecrets>>;

export function GitHistoryAuditPage() {
  const [repoDir, setRepoDir] = useState("");
  const [maxCommits, setMaxCommits] = useState(200);
  const [report, setReport] = useState<AuditReport | null>(null);
  const [busy, setBusy] = useState(false);
  const [copied, setCopied] = useState(false);
  const [error, setError] = useState<string | null>(null);

  const handleScan = async (override?: string) => {
    const dir = (override ?? repoDir).trim();
    if (!dir) {
      setError("Select a local Git repository folder first.");
      return;
    }
    setBusy(true);
    setError(null);
    try {
      const rep = await api.scanGitHistorySecrets(dir, maxCommits);
      setReport(rep);
    } catch (e) {
      setError(String(e));
    } finally {
      setBusy(false);
    }
  };

  return (
    <div className="space-y-6">
      <div>
        <h1 className="text-2xl font-bold tracking-tight text-white">
          Git History Secret Leak Auditor
        </h1>
        <p className="mt-1 text-sm text-zinc-400">
          Walks past commits in a local <code className="text-zinc-300">.git</code> repository to
          uncover forgotten API keys, JWTs, PEM private keys, and{" "}
          <code className="text-zinc-300">.env</code> files — generating a ready-to-run{" "}
          <code className="text-zinc-300">git filter-repo</code> remediation plan &amp; rotation
          checklist.
        </p>
      </div>

      {error && (
        <div className="rounded-xl border border-rose-500/40 bg-rose-500/10 p-3 text-sm text-rose-300">
          {error}
        </div>
      )}

      <section className="rounded-2xl border border-zinc-800/80 bg-[#09090d] p-4 flex flex-wrap gap-2">
        <input
          type="text"
          value={repoDir}
          onChange={(e) => setRepoDir(e.target.value)}
          placeholder="Select local Git repository folder..."
          className="flex-1 min-w-[240px] rounded-xl border border-zinc-800 bg-zinc-950 px-3 py-2 font-mono text-xs text-zinc-100 focus:border-cyan-500/50 focus:outline-none"
        />
        <button
          type="button"
          onClick={async () => {
            const p = await open({ directory: true, multiple: false });
            if (p && !Array.isArray(p)) {
              setRepoDir(p);
              void handleScan(p);
            }
          }}
          className="inline-flex items-center gap-1.5 rounded-xl border border-zinc-800 bg-zinc-900 px-3 py-2 text-xs text-zinc-200 hover:bg-zinc-800 cursor-pointer"
        >
          <FolderOpen className="h-3.5 w-3.5 text-cyan-400" /> Repo Folder
        </button>
        <div className="w-44">
          <Select
            value={String(maxCommits)}
            onChange={(e) => setMaxCommits(Number(e.target.value))}
          >
            <option value="50">Last 50 commits</option>
            <option value="200">Last 200 commits</option>
            <option value="500">Last 500 commits</option>
            <option value="2000">Last 2000 commits</option>
          </Select>
        </div>
        <button
          type="button"
          disabled={busy}
          onClick={() => void handleScan()}
          className="inline-flex items-center gap-1.5 rounded-xl bg-cyan-500 px-4 py-2 text-xs font-semibold text-zinc-950 hover:bg-cyan-400 disabled:opacity-50 cursor-pointer"
        >
          <Search className="h-3.5 w-3.5" />
          {busy ? "Scanning History..." : "Audit Git History"}
        </button>
      </section>

      {report && (
        <div className="space-y-4">
          <div
            className={`rounded-2xl border p-4 text-xs flex items-center justify-between gap-2 ${
              report.totalFindings > 0
                ? "border-rose-500/40 bg-rose-500/10 text-rose-100"
                : "border-emerald-500/40 bg-emerald-500/10 text-emerald-100"
            }`}
          >
            <span className="inline-flex items-center gap-2 font-semibold">
              {report.totalFindings > 0 ? (
                <AlertTriangle className="h-4 w-4 text-rose-400" />
              ) : (
                <CheckCircle2 className="h-4 w-4 text-emerald-400" />
              )}
              {report.totalFindings > 0
                ? `Found ${report.totalFindings} leaked secret(s) across ${report.affectedFiles.length} file(s)`
                : `Clean! Scanned ${report.commitsScanned} commit(s) with 0 secret leaks detected.`}
            </span>
            <span className="inline-flex items-center gap-1 font-mono text-[11px]">
              <GitBranch className="h-3.5 w-3.5" /> {report.commitsScanned} commits
            </span>
          </div>

          {report.findings.length > 0 && (
            <>
              <div className="overflow-x-auto rounded-2xl border border-zinc-800/80 bg-[#09090d]">
                <table className="w-full text-left text-xs">
                  <thead className="border-b border-zinc-800/80 text-[11px] uppercase text-zinc-500">
                    <tr>
                      <th className="px-4 py-2.5">Commit</th>
                      <th className="px-4 py-2.5">Author</th>
                      <th className="px-4 py-2.5">File</th>
                      <th className="px-4 py-2.5">Category</th>
                      <th className="px-4 py-2.5">Masked</th>
                    </tr>
                  </thead>
                  <tbody className="divide-y divide-zinc-800/60">
                    {report.findings.map((f, idx) => (
                      <tr key={`${f.commitHash}-${idx}`} className="hover:bg-zinc-900/40">
                        <td className="px-4 py-2 font-mono text-cyan-300">{f.shortHash}</td>
                        <td className="px-4 py-2 text-zinc-300">{f.author}</td>
                        <td className="px-4 py-2 font-mono text-zinc-200">{f.filePath}</td>
                        <td className="px-4 py-2">
                          <span className="rounded bg-rose-500/15 px-2 py-0.5 text-[10px] font-semibold text-rose-300">
                            {f.category}
                          </span>
                        </td>
                        <td className="px-4 py-2 font-mono text-zinc-400">{f.maskedPreview}</td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>

              <div className="grid gap-4 lg:grid-cols-2">
                <section className="rounded-2xl border border-zinc-800/80 bg-[#09090d] p-4 space-y-2">
                  <div className="flex items-center justify-between">
                    <h2 className="text-xs font-semibold uppercase tracking-wider text-zinc-400">
                      Remediation Commands (git filter-repo)
                    </h2>
                    <button
                      type="button"
                      onClick={async () => {
                        await navigator.clipboard.writeText(report.filterRepoCommands.join("\n"));
                        setCopied(true);
                        setTimeout(() => setCopied(false), 1500);
                      }}
                      className="inline-flex items-center gap-1 text-xs text-cyan-300 hover:underline cursor-pointer"
                    >
                      <Copy className="h-3 w-3" /> {copied ? "Copied" : "Copy All"}
                    </button>
                  </div>
                  <pre className="overflow-x-auto rounded-xl border border-zinc-800 bg-zinc-950 p-3 font-mono text-[11px] text-amber-200">
                    {report.filterRepoCommands.join("\n")}
                  </pre>
                </section>

                <section className="rounded-2xl border border-zinc-800/80 bg-[#09090d] p-4 space-y-2">
                  <h2 className="text-xs font-semibold uppercase tracking-wider text-zinc-400">
                    Key Rotation Checklist
                  </h2>
                  <ul className="space-y-1.5 text-xs text-zinc-300">
                    {report.rotationChecklist.map((item, i) => (
                      <li key={i}>• {item}</li>
                    ))}
                  </ul>
                </section>
              </div>
            </>
          )}
        </div>
      )}
    </div>
  );
}
