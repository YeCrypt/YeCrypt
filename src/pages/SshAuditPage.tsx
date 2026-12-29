import { useEffect, useState } from "react";
import { invoke } from "@tauri-apps/api/core";
import { open } from "@tauri-apps/plugin-dialog";
import {
  AlertTriangle,
  CheckCircle2,
  FolderOpen,
  KeyRound,
  Lock,
  RefreshCw,
  ShieldAlert,
  ShieldCheck,
  Terminal,
} from "lucide-react";
import Select from "../components/Select";
import { trackTask } from "../lib/bgTasks";
import { api } from "../lib/tauri";
import type { KeyPairSummary } from "../types/crypto";

interface SshKeyAuditItem {
  fileName: string;
  path: string;
  algorithm: string;
  bits: number | null;
  hasPassphrase: boolean;
  weakAlgorithm: boolean;
  permissionsOk: boolean;
  permissionsDetail: string;
  riskLevel: string;
  issues: string[];
}

interface SshAuthorizedKeyItem {
  lineNumber: number;
  keyType: string;
  comment: string;
  weakAlgorithm: boolean;
  preview: string;
}

interface SshConfigIssue {
  lineNumber: number;
  directive: string;
  severity: string;
  detail: string;
}

interface SshAuditReport {
  sshDir: string;
  exists: boolean;
  keys: SshKeyAuditItem[];
  authorizedKeysCount: number;
  authorizedKeys: SshAuthorizedKeyItem[];
  configExists: boolean;
  configHostCount: number;
  configIssues: SshConfigIssue[];
  securityScore: number;
  summaryFindings: string[];
}

export function SshAuditPage() {
  const [customDir, setCustomDir] = useState("");
  const [report, setReport] = useState<SshAuditReport | null>(null);
  const [pqcKeys, setPqcKeys] = useState<KeyPairSummary[]>([]);
  const [targetKeyId, setTargetKeyId] = useState("");
  const [vaultPassphrase, setVaultPassphrase] = useState("");
  const [busy, setBusy] = useState(false);
  const [busyPath, setBusyPath] = useState<string | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [notice, setNotice] = useState<string | null>(null);

  const runAudit = async (dirOverride?: string) => {
    setBusy(true);
    setError(null);
    setNotice(null);
    try {
      const target = dirOverride ?? (customDir.trim() || null);
      const rep = await trackTask("Auditing ~/.ssh directory", "/ssh-audit", () =>
        invoke<SshAuditReport>("audit_ssh_directory", { customDir: target })
      );
      setReport(rep);
    } catch (e) {
      setError(String(e));
    } finally {
      setBusy(false);
    }
  };

  useEffect(() => {
    void runAudit();
    api
      .listKeys()
      .then((list) => {
        setPqcKeys(list);
        if (list.length > 0) setTargetKeyId(list[0].id);
      })
      .catch(() => {});
  }, []);

  const handleHardenAcl = async (filePath: string) => {
    setBusyPath(filePath);
    setError(null);
    setNotice(null);
    try {
      const msg = await invoke<string>("harden_ssh_key_permissions", { filePath });
      setNotice(msg);
      await runAudit();
    } catch (e) {
      setError(String(e));
    } finally {
      setBusyPath(null);
    }
  };

  const handleImportToPqc = async (k: SshKeyAuditItem) => {
    if (!targetKeyId) {
      setError("Create or select a PQC Key in Key Vault first.");
      return;
    }
    if (vaultPassphrase.length < 4) {
      setError("Enter a vault entry passphrase (at least 4 chars) to seal the SSH key.");
      return;
    }
    setBusyPath(k.path);
    setError(null);
    setNotice(null);
    try {
      await api.importSshKey({
        keyId: targetKeyId,
        entryPassphrase: vaultPassphrase,
        label: `SSH: ${k.fileName}`,
        expiresAt: null,
        filePath: k.path,
      });
      setNotice(`Imported and encrypted ${k.fileName} into your PQC SSH Key Vault.`);
    } catch (e) {
      setError(String(e));
    } finally {
      setBusyPath(null);
    }
  };

  const riskBadge = (risk: string) => {
    if (risk === "Critical") return "border-rose-500/40 bg-rose-500/15 text-rose-300";
    if (risk === "High") return "border-amber-500/40 bg-amber-500/15 text-amber-300";
    if (risk === "Medium") return "border-yellow-500/40 bg-yellow-500/15 text-yellow-300";
    return "border-emerald-500/30 bg-emerald-500/10 text-emerald-300";
  };

  return (
    <div className="space-y-6">
      <header className="flex flex-wrap items-start justify-between gap-4">
        <div>
          <h1 className="text-2xl font-bold tracking-tight text-white">
            ~/.ssh &amp; Key Permissions Auditor
          </h1>
          <p className="mt-1 text-sm text-zinc-400">
            Audits <span className="font-mono text-zinc-300">~/.ssh/config</span>,{" "}
            <span className="font-mono text-zinc-300">authorized_keys</span>, and local private
            keys for missing passphrases, weak algorithms (RSA &lt; 2048 / DSA), and loose Windows
            ACLs — with 1-click hardening and PQC Vault import.
          </p>
        </div>

        <button
          type="button"
          disabled={busy}
          onClick={() => void runAudit()}
          className="inline-flex items-center gap-2 rounded-xl bg-linear-to-r from-cyan-400 to-indigo-500 px-4 py-2 text-xs font-semibold text-black hover:brightness-110 disabled:opacity-40"
        >
          <RefreshCw className={`h-4 w-4 ${busy ? "animate-spin" : ""}`} />
          {busy ? "Auditing ~/.ssh..." : "Re-Scan ~/.ssh"}
        </button>
      </header>

      {error && (
        <div className="rounded-xl border border-rose-500/40 bg-rose-500/10 px-4 py-3 text-xs text-rose-200">
          {error}
        </div>
      )}

      {notice && (
        <div className="flex items-center gap-2 rounded-xl border border-emerald-500/40 bg-emerald-500/10 px-4 py-3 text-xs text-emerald-200">
          <CheckCircle2 className="h-4 w-4 shrink-0 text-emerald-400" />
          <span>{notice}</span>
        </div>
      )}

      {/* Folder & PQC Import Target */}
      <section className="grid gap-4 rounded-2xl border border-zinc-800/80 bg-[#09090d] p-5 md:grid-cols-3">
        <div>
          <label className="mb-1 block text-xs text-zinc-400">Target .ssh Directory</label>
          <div className="flex gap-2">
            <input
              type="text"
              value={customDir}
              onChange={(e) => setCustomDir(e.target.value)}
              placeholder={report?.sshDir ?? "~/.ssh"}
              className="min-w-0 flex-1 rounded-xl border border-zinc-800 bg-black px-3 py-2 font-mono text-xs text-zinc-200 focus:border-cyan-500 focus:outline-none"
            />
            <button
              type="button"
              onClick={async () => {
                const sel = await open({ directory: true, multiple: false });
                if (sel && !Array.isArray(sel)) {
                  setCustomDir(sel);
                  void runAudit(sel);
                }
              }}
              className="rounded-xl border border-zinc-800 bg-zinc-900 px-3 py-2 text-xs text-zinc-200 hover:border-cyan-500/40"
              title="Browse folder"
            >
              <FolderOpen className="h-4 w-4" />
            </button>
          </div>
        </div>

        <div>
          <label className="mb-1 block text-xs text-zinc-400">
            PQC Key (for Vault Import)
          </label>
          <Select
            value={targetKeyId}
            onChange={(e) => setTargetKeyId(e.target.value)}
            className="w-full rounded-xl border border-zinc-800 bg-black px-3 py-2 text-xs text-white focus:border-cyan-500 focus:outline-none"
          >
            {pqcKeys.length === 0 && <option value="">No PQC keys found</option>}
            {pqcKeys.map((k) => (
              <option key={k.id} value={k.id}>
                {k.label}
              </option>
            ))}
          </Select>
        </div>

        <div>
          <label className="mb-1 block text-xs text-zinc-400">
            Vault Entry Passphrase (for Import)
          </label>
          <input
            type="password"
            value={vaultPassphrase}
            onChange={(e) => setVaultPassphrase(e.target.value)}
            placeholder="Passphrase to seal imported SSH key..."
            className="w-full rounded-xl border border-zinc-800 bg-black px-3 py-2 text-xs text-white focus:border-cyan-500 focus:outline-none"
          />
        </div>
      </section>

      {report && (
        <>
          {/* Summary */}
          <section className="grid gap-3 md:grid-cols-4">
            <div className="rounded-2xl border border-zinc-800/80 bg-[#09090d] p-4">
              <p className="text-[11px] uppercase tracking-wider text-zinc-500">SSH Score</p>
              <p
                className={`mt-1 text-xl font-extrabold ${
                  report.securityScore >= 80
                    ? "text-emerald-400"
                    : report.securityScore >= 50
                    ? "text-amber-400"
                    : "text-rose-400"
                }`}
              >
                {report.securityScore}/100
              </p>
            </div>
            <div className="rounded-2xl border border-zinc-800/80 bg-[#09090d] p-4">
              <p className="text-[11px] uppercase tracking-wider text-zinc-500">Private Keys</p>
              <p className="mt-1 text-xl font-bold text-white">{report.keys.length}</p>
            </div>
            <div className="rounded-2xl border border-zinc-800/80 bg-[#09090d] p-4">
              <p className="text-[11px] uppercase tracking-wider text-zinc-500">authorized_keys</p>
              <p className="mt-1 text-xl font-bold text-white">{report.authorizedKeysCount}</p>
            </div>
            <div className="rounded-2xl border border-zinc-800/80 bg-[#09090d] p-4">
              <p className="text-[11px] uppercase tracking-wider text-zinc-500">Config Hosts</p>
              <p className="mt-1 text-xl font-bold text-white">{report.configHostCount}</p>
            </div>
          </section>

          {/* Local Private Keys */}
          <section className="space-y-3 rounded-2xl border border-zinc-800/80 bg-[#09090d] p-5">
            <div className="flex items-center gap-2">
              <KeyRound className="h-4 w-4 text-cyan-400" />
              <h2 className="text-xs font-semibold uppercase tracking-wider text-zinc-300">
                Local Private Keys ({report.keys.length})
              </h2>
            </div>

            {report.keys.length === 0 ? (
              <p className="rounded-xl border border-dashed border-zinc-800 bg-black/40 p-6 text-center text-xs text-zinc-500">
                No private key files found in <span className="font-mono">{report.sshDir}</span>.
              </p>
            ) : (
              <div className="space-y-3">
                {report.keys.map((k) => (
                  <div
                    key={k.path}
                    className="space-y-2 rounded-xl border border-zinc-800/80 bg-black/50 p-4"
                  >
                    <div className="flex flex-wrap items-start justify-between gap-3">
                      <div className="space-y-1">
                        <div className="flex flex-wrap items-center gap-2">
                          <span
                            className={`inline-flex items-center gap-1 rounded-full border px-2.5 py-0.5 text-[10px] font-semibold uppercase ${riskBadge(
                              k.riskLevel
                            )}`}
                          >
                            {k.riskLevel === "Low" ? (
                              <ShieldCheck className="h-3 w-3" />
                            ) : (
                              <ShieldAlert className="h-3 w-3" />
                            )}
                            {k.riskLevel}
                          </span>
                          <span className="font-mono text-sm font-bold text-white">
                            {k.fileName}
                          </span>
                          <span className="rounded-md bg-zinc-900 px-2 py-0.5 font-mono text-[11px] text-cyan-300">
                            {k.algorithm}
                            {k.bits ? ` ${k.bits}b` : ""}
                          </span>
                          <span
                            className={`rounded-md px-2 py-0.5 text-[11px] ${
                              k.hasPassphrase
                                ? "bg-emerald-500/10 text-emerald-300"
                                : "bg-rose-500/15 text-rose-300"
                            }`}
                          >
                            {k.hasPassphrase ? "Passphrase Protected" : "No Passphrase"}
                          </span>
                        </div>
                        <p className="font-mono text-[11px] text-zinc-500">
                          {k.path} &bull; ACL: {k.permissionsDetail}
                        </p>
                      </div>

                      <div className="flex flex-wrap items-center gap-2">
                        {!k.permissionsOk && (
                          <button
                            type="button"
                            disabled={busyPath === k.path}
                            onClick={() => void handleHardenAcl(k.path)}
                            className="inline-flex items-center gap-1 rounded-lg border border-amber-500/40 bg-amber-500/15 px-3 py-1.5 text-[11px] font-semibold text-amber-200 hover:bg-amber-500/25 disabled:opacity-40"
                          >
                            <Lock className="h-3.5 w-3.5" />
                            Harden ACLs
                          </button>
                        )}
                        <button
                          type="button"
                          disabled={busyPath === k.path}
                          onClick={() => void handleImportToPqc(k)}
                          className="inline-flex items-center gap-1 rounded-lg border border-cyan-500/40 bg-cyan-500/15 px-3 py-1.5 text-[11px] font-semibold text-cyan-200 hover:bg-cyan-500/25 disabled:opacity-40"
                        >
                          Import to PQC Vault
                        </button>
                      </div>
                    </div>

                    {k.issues.length > 0 && (
                      <ul className="space-y-0.5 text-xs text-amber-300">
                        {k.issues.map((iss) => (
                          <li key={iss}>&bull; {iss}</li>
                        ))}
                      </ul>
                    )}
                  </div>
                ))}
              </div>
            )}
          </section>

          {/* Config Issues & Authorized Keys */}
          <div className="grid gap-4 md:grid-cols-2">
            <section className="space-y-3 rounded-2xl border border-zinc-800/80 bg-[#09090d] p-5">
              <div className="flex items-center gap-2">
                <Terminal className="h-4 w-4 text-cyan-400" />
                <h2 className="text-xs font-semibold uppercase tracking-wider text-zinc-300">
                  ~/.ssh/config Audit ({report.configIssues.length} issues)
                </h2>
              </div>
              {!report.configExists ? (
                <p className="text-xs text-zinc-500">No ~/.ssh/config file found.</p>
              ) : report.configIssues.length === 0 ? (
                <p className="text-xs text-emerald-300">
                  No insecure directives detected across {report.configHostCount} Host block(s).
                </p>
              ) : (
                <div className="space-y-2">
                  {report.configIssues.map((ci) => (
                    <div
                      key={`${ci.lineNumber}-${ci.directive}`}
                      className="rounded-xl border border-amber-500/30 bg-amber-500/5 p-3 text-xs"
                    >
                      <p className="font-mono font-semibold text-amber-200">
                        Line {ci.lineNumber}: {ci.directive}
                      </p>
                      <p className="mt-1 text-zinc-400">{ci.detail}</p>
                    </div>
                  ))}
                </div>
              )}
            </section>

            <section className="space-y-3 rounded-2xl border border-zinc-800/80 bg-[#09090d] p-5">
              <div className="flex items-center gap-2">
                <AlertTriangle className="h-4 w-4 text-cyan-400" />
                <h2 className="text-xs font-semibold uppercase tracking-wider text-zinc-300">
                  authorized_keys ({report.authorizedKeys.length})
                </h2>
              </div>
              {report.authorizedKeys.length === 0 ? (
                <p className="text-xs text-zinc-500">No authorized_keys entries found.</p>
              ) : (
                <div className="max-h-60 space-y-2 overflow-y-auto pr-1">
                  {report.authorizedKeys.map((ak) => (
                    <div
                      key={`${ak.lineNumber}-${ak.preview}`}
                      className="flex items-center justify-between gap-2 rounded-xl border border-zinc-800/70 bg-black/50 px-3 py-2 text-xs"
                    >
                      <div className="min-w-0">
                        <p className="truncate font-medium text-zinc-200">{ak.comment}</p>
                        <p className="truncate font-mono text-[11px] text-zinc-500">
                          {ak.keyType} &bull; {ak.preview}
                        </p>
                      </div>
                      {ak.weakAlgorithm && (
                        <span className="shrink-0 rounded-full border border-amber-500/40 bg-amber-500/15 px-2 py-0.5 text-[10px] text-amber-300">
                          Weak
                        </span>
                      )}
                    </div>
                  ))}
                </div>
              )}
            </section>
          </div>
        </>
      )}
    </div>
  );
}
