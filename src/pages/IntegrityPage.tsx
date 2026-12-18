import { useCallback, useEffect, useState } from "react";
import {
  AlertTriangle,
  CheckCircle2,
  FileSearch,
  FolderOpen,
  Loader2,
  Lock,
  RefreshCw,
  ShieldAlert,
  XCircle,
} from "lucide-react";
import { open } from "@tauri-apps/plugin-dialog";
import { GuidedRepairCard } from "../components/GuidedRepairCard";
import { api, formatBytes } from "../lib/tauri";
import type { BackupComparison, IntegrityFile, IntegrityReport } from "../types/crypto";

const STATUS: Record<
  IntegrityFile["status"],
  { label: string; cls: string; icon: typeof CheckCircle2 }
> = {
  ok: { label: "Intact", cls: "text-emerald-300", icon: CheckCircle2 },
  corrupt: { label: "Damaged", cls: "text-rose-300", icon: XCircle },
  locked: { label: "Locked", cls: "text-zinc-400", icon: Lock },
  plaintext: { label: "Not encrypted", cls: "text-amber-300", icon: AlertTriangle },
  warning: { label: "Warning", cls: "text-amber-300", icon: AlertTriangle },
};

export function IntegrityPage() {
  const [report, setReport] = useState<IntegrityReport | null>(null);
  const [running, setRunning] = useState(false);
  const [error, setError] = useState<string | null>(null);

  const [backupPath, setBackupPath] = useState("");
  const [backupPass, setBackupPass] = useState("");
  const [comparing, setComparing] = useState(false);
  const [diff, setDiff] = useState<BackupComparison | null>(null);
  const [restoring, setRestoring] = useState(false);
  const [notice, setNotice] = useState<string | null>(null);

  const run = useCallback(async () => {
    setRunning(true);
    setError(null);
    try {
      setReport(await api.verifyVaultIntegrity());
    } catch (err) {
      setError(String(err));
    } finally {
      setRunning(false);
    }
  }, []);

  useEffect(() => {
    void run();
  }, [run]);

  const pick = async () => {
    const sel = await open({
      multiple: false,
      filters: [{ name: "YeCrypt backup", extensions: ["yec-backup"] }],
    });
    if (typeof sel === "string") {
      setBackupPath(sel);
      setDiff(null);
    }
  };

  const compare = async () => {
    setComparing(true);
    setError(null);
    setNotice(null);
    try {
      setDiff(await api.compareBackupWithVault(backupPath, backupPass));
    } catch (err) {
      setError(String(err));
    } finally {
      setComparing(false);
    }
  };

  const restoreMissing = async () => {
    setRestoring(true);
    setError(null);
    try {
      // Merge mode only adds what the vault doesn't have; nothing is overwritten.
      await api.importVaultBackup(backupPath, backupPass, true);
      setNotice("Missing items were restored from the backup.");
      setDiff(await api.compareBackupWithVault(backupPath, backupPass));
      await run();
    } catch (err) {
      setError(String(err));
    } finally {
      setRestoring(false);
    }
  };

  const damaged = report?.files.filter((f) => f.status === "corrupt") ?? [];

  return (
    <div className="mx-auto max-w-5xl space-y-6">
      <header className="flex flex-wrap items-start justify-between gap-4">
        <div className="flex items-center gap-3">
          <div className="flex h-11 w-11 items-center justify-center rounded-2xl border border-emerald-500/25 bg-emerald-500/10 text-emerald-300">
            <FileSearch className="h-5 w-5" />
          </div>
          <div>
            <h1 className="text-xl font-semibold text-white">Vault Integrity</h1>
            <p className="text-xs text-zinc-400">
              Reads every vault file, checks that encrypted ones still authenticate, and compares the
              vault with a backup. Checking changes nothing; repairs are previewed first and can be undone.
            </p>
          </div>
        </div>
        <button
          type="button"
          disabled={running}
          onClick={() => void run()}
          className="inline-flex items-center gap-2 rounded-xl border border-zinc-700 bg-zinc-900 px-4 py-2 text-xs font-semibold text-zinc-100 hover:border-emerald-500/40 disabled:opacity-50"
        >
          {running ? <Loader2 className="h-3.5 w-3.5 animate-spin" /> : <RefreshCw className="h-3.5 w-3.5" />}
          Check again
        </button>
      </header>

      {error && (
        <p className="rounded-xl border border-rose-500/30 bg-rose-500/10 px-4 py-2.5 text-xs text-rose-200">
          {error}
        </p>
      )}
      {notice && (
        <p className="rounded-xl border border-emerald-500/30 bg-emerald-500/10 px-4 py-2.5 text-xs text-emerald-200">
          {notice}
        </p>
      )}

      {report && (
        <>
          <div
            className={`flex items-start gap-3 rounded-2xl border px-5 py-4 ${
              report.problems > 0
                ? "border-rose-500/35 bg-rose-500/8"
                : "border-emerald-500/30 bg-emerald-500/8"
            }`}
          >
            {report.problems > 0 ? (
              <ShieldAlert className="mt-0.5 h-5 w-5 shrink-0 text-rose-400" />
            ) : (
              <CheckCircle2 className="mt-0.5 h-5 w-5 shrink-0 text-emerald-400" />
            )}
            <div className="text-xs">
              <p className="text-sm font-semibold text-white">
                {report.problems > 0
                  ? `${report.problems} problem${report.problems === 1 ? "" : "s"} found`
                  : "Everything checked is intact"}
              </p>
              <p className="mt-0.5 text-zinc-300">
                {report.ok} file{report.ok === 1 ? "" : "s"} intact
                {report.locked > 0 && `, ${report.locked} locked (unlock the vault to check them)`}.{" "}
                {report.atRestEnabled
                  ? "Encryption at rest is on, so a damaged or altered file fails authentication."
                  : "Encryption at rest is off: files are checked for readability and structure only, because plain files carry no tamper seal."}
              </p>
            </div>
          </div>

          <div className="overflow-hidden rounded-2xl border border-zinc-800/80">
            <table className="w-full text-left text-xs">
              <thead className="bg-zinc-900/70 text-[10px] uppercase tracking-wider text-zinc-500">
                <tr>
                  <th className="px-4 py-2.5">File</th>
                  <th className="px-3 py-2.5">Status</th>
                  <th className="px-3 py-2.5">Details</th>
                  <th className="px-4 py-2.5 text-right">Size</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-zinc-800/60 bg-[#09090d]">
                {report.files.map((f) => {
                  const st = STATUS[f.status];
                  return (
                    <tr key={f.name}>
                      <td className="px-4 py-2.5 font-mono text-zinc-200">
                        {f.name}
                        {f.encrypted && <Lock className="ml-1.5 inline h-3 w-3 text-cyan-400" />}
                      </td>
                      <td className={`px-3 py-2.5 ${st.cls}`}>
                        <span className="inline-flex items-center gap-1.5 font-medium">
                          <st.icon className="h-3.5 w-3.5" /> {st.label}
                        </span>
                      </td>
                      <td className="px-3 py-2.5 text-zinc-400">
                        {f.detail}
                        {f.restorableFromBackup && (
                          <span className="mt-1 block text-[11px] text-cyan-300">
                            A backup can bring back: {f.restorableFromBackup}
                          </span>
                        )}
                      </td>
                      <td className="px-4 py-2.5 text-right tabular-nums text-zinc-500">
                        {formatBytes(f.size)}
                      </td>
                    </tr>
                  );
                })}
              </tbody>
            </table>
          </div>

          {report.leftovers.length > 0 && (
            <p className="rounded-xl border border-amber-500/30 bg-amber-500/8 px-4 py-2.5 text-xs text-amber-100">
              Half-written temporary files were left behind (a crash while saving):{" "}
              <span className="font-mono">{report.leftovers.join(", ")}</span>. They are safe to
              delete; the real files are not affected.
            </p>
          )}
        </>
      )}

      <GuidedRepairCard report={report} onChanged={() => void run()} />

      <section className="space-y-3 rounded-2xl border border-zinc-800/80 bg-[#09090d] p-5">
        <div>
          <h2 className="text-sm font-semibold text-white">Compare with a backup</h2>
          <p className="mt-0.5 text-xs text-zinc-400">
            Opens a <code className="text-cyan-400">.yec-backup</code> without touching the vault and
            shows what it holds that the vault doesn't.
            {damaged.length > 0 && " Some files are damaged: a backup is the way to bring them back."}
          </p>
        </div>
        <div className="grid gap-2 md:grid-cols-[1fr_220px_auto_auto]">
          <input
            readOnly
            value={backupPath}
            placeholder="Choose a backup file…"
            className="rounded-xl border border-zinc-800/80 bg-black px-3.5 py-2 text-xs text-zinc-200"
          />
          <input
            type="password"
            value={backupPass}
            onChange={(e) => setBackupPass(e.target.value)}
            placeholder="Backup passphrase"
            className="rounded-xl border border-zinc-800/80 bg-black px-3.5 py-2 text-xs text-white focus:border-cyan-500 focus:outline-none"
          />
          <button
            type="button"
            onClick={() => void pick()}
            className="inline-flex items-center justify-center gap-2 rounded-xl border border-zinc-700 bg-zinc-900 px-3.5 py-2 text-xs text-zinc-200 hover:border-cyan-500/40"
          >
            <FolderOpen className="h-3.5 w-3.5" /> Browse
          </button>
          <button
            type="button"
            disabled={comparing || !backupPath || !backupPass}
            onClick={() => void compare()}
            className="inline-flex items-center justify-center gap-2 rounded-xl bg-linear-to-r from-cyan-400 to-indigo-500 px-4 py-2 text-xs font-semibold text-black hover:brightness-110 disabled:opacity-40"
          >
            {comparing && <Loader2 className="h-3.5 w-3.5 animate-spin" />}
            Compare
          </button>
        </div>

        {diff && (
          <div className="space-y-3">
            <p className="text-xs text-zinc-400">
              Backup made {new Date(diff.exportedAt).toLocaleString()}.{" "}
              {diff.identical
                ? "It matches the vault exactly."
                : `${diff.restorable} item${diff.restorable === 1 ? "" : "s"} can be restored from it.`}
            </p>
            <div className="overflow-hidden rounded-xl border border-zinc-800/80">
              <table className="w-full text-left text-xs">
                <thead className="bg-zinc-900/70 text-[10px] uppercase tracking-wider text-zinc-500">
                  <tr>
                    <th className="px-4 py-2">Category</th>
                    <th className="px-3 py-2 text-right">In backup</th>
                    <th className="px-3 py-2 text-right">In vault</th>
                    <th className="px-3 py-2 text-right">Missing from vault</th>
                    <th className="px-3 py-2 text-right">Only in vault</th>
                    <th className="px-4 py-2 text-right">Differ</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-zinc-800/60">
                  {diff.categories.map((c) => (
                    <tr key={c.category}>
                      <td className="px-4 py-2 text-zinc-200">{c.category}</td>
                      <td className="px-3 py-2 text-right tabular-nums text-zinc-400">{c.inBackup}</td>
                      <td className="px-3 py-2 text-right tabular-nums text-zinc-400">{c.inVault}</td>
                      <td className={`px-3 py-2 text-right tabular-nums ${c.missingInVault ? "font-semibold text-cyan-300" : "text-zinc-500"}`}>
                        {c.missingInVault}
                      </td>
                      <td className="px-3 py-2 text-right tabular-nums text-zinc-400">{c.onlyInVault}</td>
                      <td className="px-4 py-2 text-right tabular-nums text-zinc-400">{c.changed}</td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
            {diff.restorable > 0 && (
              <div className="flex flex-wrap items-center gap-3">
                <button
                  type="button"
                  disabled={restoring}
                  onClick={() => void restoreMissing()}
                  className="inline-flex items-center gap-2 rounded-xl border border-cyan-500/40 bg-cyan-500/10 px-4 py-2 text-xs font-semibold text-cyan-200 hover:bg-cyan-500/20 disabled:opacity-50"
                >
                  {restoring && <Loader2 className="h-3.5 w-3.5 animate-spin" />}
                  Restore the {diff.restorable} missing item{diff.restorable === 1 ? "" : "s"}
                </button>
                <span className="text-[11px] text-zinc-500">
                  Merge only: it adds what is missing and never overwrites what you have.
                </span>
              </div>
            )}
          </div>
        )}
      </section>
    </div>
  );
}
