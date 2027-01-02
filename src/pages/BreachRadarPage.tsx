import { useEffect, useMemo, useState } from "react";
import { useNavigate } from "react-router";
import { open } from "@tauri-apps/plugin-dialog";
import {
  AlertTriangle,
  CheckCircle2,
  Database,
  FileUp,
  Globe,
  KeyRound,
  Loader2,
  MailWarning,
  Radar,
  Search,
  ShieldAlert,
  ShieldCheck,
  Trash2,
} from "lucide-react";
import Select from "../components/Select";
import { useVaultSession } from "../lib/session";
import { api } from "../lib/tauri";
import { useAutoDismiss } from "../lib/useAutoDismiss";
import type {
  BreachRadarDbStatus,
  BreachRadarFinding,
  BreachRadarReport,
  KeyPairSummary,
  SingleBreachCheckResult,
} from "../types/crypto";

function priorityBadge(priority: BreachRadarFinding["priority"]) {
  if (priority === "critical") {
    return "border-rose-500/40 bg-rose-500/15 text-rose-300";
  }
  if (priority === "high") {
    return "border-amber-500/40 bg-amber-500/15 text-amber-300";
  }
  if (priority === "medium") {
    return "border-cyan-500/40 bg-cyan-500/15 text-cyan-300";
  }
  return "border-zinc-700 bg-zinc-900 text-zinc-300";
}

export function BreachRadarPage() {
  const navigate = useNavigate();
  const { getKeyPassphrase, isKeyUnlocked, rememberKeyPassphrase } = useVaultSession();

  const [activeTab, setActiveTab] = useState<"audit" | "database" | "quick">("audit");
  const [keys, setKeys] = useState<KeyPairSummary[]>([]);
  const [selectedKeyId, setSelectedKeyId] = useState("");
  const [keyPassphrase, setKeyPassphrase] = useState("");
  const [entryPassphrase, setEntryPassphrase] = useState("");
  const [useHibpOnline, setUseHibpOnline] = useState(true);

  const [dbStatus, setDbStatus] = useState<BreachRadarDbStatus | null>(null);
  const [report, setReport] = useState<BreachRadarReport | null>(null);
  const [progress, setProgress] = useState<{ done: number; total: number; phase: string } | null>(null);
  const [priorityFilter, setPriorityFilter] = useState<"all" | "critical" | "high" | "medium">("all");
  const [queueQuery, setQueueQuery] = useState("");

  // Offline DB import state
  const [importSourceName, setImportSourceName] = useState("");
  const [importMode, setImportMode] = useState("auto");
  const [importText, setImportText] = useState("");

  // Quick single check state
  const [quickKind, setQuickKind] = useState<"password" | "email">("password");
  const [quickValue, setQuickValue] = useState("");
  const [quickHibp, setQuickHibp] = useState(true);
  const [quickResult, setQuickResult] = useState<SingleBreachCheckResult | null>(null);

  const [busy, setBusy] = useState(false);
  const [message, setMessage] = useState<string | null>(null);
  const [error, setError] = useState<string | null>(null);

  useAutoDismiss(error, () => setError(null), 7000);
  useAutoDismiss(message, () => setMessage(null), 5000);

  const refreshDbStatus = () => {
    api.getBreachRadarStatus().then(setDbStatus).catch(() => {});
  };

  useEffect(() => {
    api
      .listKeys()
      .then((list) => {
        setKeys(list);
        setSelectedKeyId((cur) => cur || list[0]?.id || "");
      })
      .catch((err) => setError(String(err)));
    refreshDbStatus();
  }, []);

  useEffect(() => {
    let unlisten: (() => void) | undefined;
    let disposed = false;
    api
      .onBreachRadarProgress(setProgress)
      .then((fn) => {
        if (disposed) fn();
        else unlisten = fn;
      })
      .catch(() => {});
    return () => {
      disposed = true;
      unlisten?.();
    };
  }, []);

  useEffect(() => {
    const onPanic = () => {
      setReport(null);
      setQuickResult(null);
      setQuickValue("");
      setKeyPassphrase("");
      setEntryPassphrase("");
    };
    window.addEventListener("yecrypt://panic", onPanic);
    return () => window.removeEventListener("yecrypt://panic", onPanic);
  }, []);

  const selectedKey = keys.find((k) => k.id === selectedKeyId);

  const handleScanVault = async () => {
    setError(null);
    setMessage(null);
    if (keys.length === 0) {
      setError("Create a PQC keypair in the PQC Key Vault first.");
      return;
    }
    const passphrases: Record<string, string> = {};
    for (const k of keys) {
      if (!k.hasPassphrase) continue;
      const pass = getKeyPassphrase(k.id) ?? (k.id === selectedKeyId ? keyPassphrase : "");
      if (pass) passphrases[k.id] = pass;
    }

    setBusy(true);
    setProgress(null);
    try {
      const res = await api.scanBreachRadar(passphrases, entryPassphrase, useHibpOnline);
      if (selectedKey?.hasPassphrase && passphrases[selectedKey.id] && res.analyzed > 0) {
        rememberKeyPassphrase(selectedKey.id, passphrases[selectedKey.id]);
      }
      setReport(res);
      refreshDbStatus();
      setMessage(
        res.queue.length === 0
          ? `Scanned ${res.analyzed} vault account(s): no breaches detected.`
          : `Found ${res.queue.length} account(s) requiring attention across ${res.analyzed} analyzed entries.`
      );
    } catch (err) {
      setError(String(err));
    } finally {
      setBusy(false);
      setProgress(null);
    }
  };

  const handleImportFile = async () => {
    setError(null);
    setMessage(null);
    const selected = await open({
      title: "Import Offline Breach List (.txt / .csv)",
      multiple: false,
      filters: [{ name: "Breach Lists", extensions: ["txt", "csv", "lst"] }],
    });
    if (!selected || Array.isArray(selected)) return;
    setBusy(true);
    try {
      const res = await api.importBreachList({
        sourceName: importSourceName.trim() || selected.split(/[/\\]/).pop() || "Imported List",
        mode: importMode,
        filePath: selected,
      });
      setDbStatus(res.status);
      setImportSourceName("");
      setMessage(
        `Imported "${res.source.name}": +${res.addedHashes} hashes, +${res.addedEmails} emails, +${res.addedDomains} domains.`
      );
    } catch (err) {
      setError(String(err));
    } finally {
      setBusy(false);
    }
  };

  const handleImportText = async () => {
    setError(null);
    setMessage(null);
    if (!importText.trim()) {
      setError("Paste hashes, leaked passwords, emails, or domains to import.");
      return;
    }
    setBusy(true);
    try {
      const res = await api.importBreachList({
        sourceName: importSourceName.trim() || "Manual Breach List",
        mode: importMode,
        rawText: importText,
      });
      setDbStatus(res.status);
      setImportText("");
      setImportSourceName("");
      setMessage(
        `Imported "${res.source.name}": +${res.addedHashes} hashes, +${res.addedEmails} emails, +${res.addedDomains} domains.`
      );
    } catch (err) {
      setError(String(err));
    } finally {
      setBusy(false);
    }
  };

  const handleClearDb = async () => {
    setError(null);
    setMessage(null);
    setBusy(true);
    try {
      const next = await api.clearBreachRadarDb();
      setDbStatus(next);
      setMessage("Cleared all imported offline breach lists.");
    } catch (err) {
      setError(String(err));
    } finally {
      setBusy(false);
    }
  };

  const handleQuickCheck = async (e: React.FormEvent) => {
    e.preventDefault();
    setError(null);
    setQuickResult(null);
    setBusy(true);
    try {
      const res = await api.checkBreachSingle(quickValue, quickKind, quickHibp);
      setQuickResult(res);
    } catch (err) {
      setError(String(err));
    } finally {
      setBusy(false);
    }
  };

  const filteredQueue = useMemo(() => {
    if (!report) return [];
    const q = queueQuery.trim().toLowerCase();
    return report.queue.filter((item) => {
      if (priorityFilter !== "all" && item.priority !== priorityFilter) return false;
      if (!q) return true;
      return (
        item.service.toLowerCase().includes(q) ||
        item.username.toLowerCase().includes(q) ||
        item.reasons.some((r) => r.toLowerCase().includes(q))
      );
    });
  }, [report, priorityFilter, queueQuery]);

  return (
    <div className="space-y-6">
      <header className="flex flex-wrap items-end justify-between gap-4 border-b border-zinc-800/80 pb-4">
        <div>
          <div className="flex items-center gap-2.5">
            <Radar className="h-6 w-6 text-cyan-400" />
            <h2 className="text-2xl font-bold tracking-tight text-white">Breach Radar</h2>
          </div>
          <p className="mt-1 text-sm text-zinc-400">
            Audit vault passwords and emails against HIBP k-Anonymity (only the 5-char SHA-1 prefix leaves your device) and imported offline breach lists, generating a prioritized rotation queue.
          </p>
        </div>

        <div className="flex items-center gap-1.5 rounded-xl border border-zinc-800 bg-[#09090d] p-1">
          {(
            [
              { id: "audit", label: "Vault Audit" },
              {
                id: "database",
                label: `Offline DB (${
                  (dbStatus?.passwordHashCount ?? 0) +
                  (dbStatus?.emailCount ?? 0) +
                  (dbStatus?.domainCount ?? 0)
                })`,
              },
              { id: "quick", label: "Quick Check" },
            ] as const
          ).map((t) => (
            <button
              key={t.id}
              type="button"
              onClick={() => setActiveTab(t.id)}
              className={`rounded-lg px-3 py-1.5 text-xs font-semibold transition ${
                activeTab === t.id
                  ? "bg-cyan-500/20 text-cyan-200"
                  : "text-zinc-400 hover:text-zinc-200"
              }`}
            >
              {t.label}
            </button>
          ))}
        </div>
      </header>

      {error && (
        <div className="flex items-start gap-2.5 rounded-xl border border-rose-500/35 bg-rose-500/10 px-4 py-3 text-xs text-rose-200">
          <AlertTriangle className="mt-0.5 h-4 w-4 shrink-0 text-rose-400" />
          <span>{error}</span>
        </div>
      )}

      {message && (
        <div className="flex items-center gap-2.5 rounded-xl border border-emerald-500/35 bg-emerald-500/10 px-4 py-3 text-xs text-emerald-200">
          <CheckCircle2 className="h-4 w-4 shrink-0 text-emerald-400" />
          <span>{message}</span>
        </div>
      )}

      {activeTab === "audit" && (
        <>
          <section className="grid gap-4 rounded-2xl border border-zinc-800/80 bg-[#09090d] p-5 shadow-xl md:grid-cols-2">
            <div>
              <label className="mb-1.5 block text-xs font-medium text-zinc-400">
                ML-KEM-1024 Keypair
              </label>
              <Select
                value={selectedKeyId}
                onChange={(e) => setSelectedKeyId(e.target.value)}
                className="w-full rounded-xl border border-zinc-800/80 bg-black px-3.5 py-2.5 text-xs text-white focus:border-cyan-500 focus:outline-none"
              >
                {keys.length === 0 ? (
                  <option value="">No PQC keys found</option>
                ) : (
                  keys.map((k) => (
                    <option key={k.id} value={k.id}>
                      {k.label} {isKeyUnlocked(k.id) ? "(Unlocked)" : ""}
                    </option>
                  ))
                )}
              </Select>
            </div>

            <div>
              <label className="mb-1.5 block text-xs font-medium text-zinc-400">
                Key Unlock Passphrase {selectedKey && isKeyUnlocked(selectedKey.id) ? "(Session active)" : ""}
              </label>
              <input
                type="password"
                value={keyPassphrase}
                onChange={(e) => setKeyPassphrase(e.target.value)}
                disabled={Boolean(selectedKey && (!selectedKey.hasPassphrase || isKeyUnlocked(selectedKey.id)))}
                placeholder={
                  selectedKey && isKeyUnlocked(selectedKey.id)
                    ? "Using unlocked session key..."
                    : "Enter key passphrase if protected..."
                }
                className="w-full rounded-xl border border-zinc-800/80 bg-black px-3.5 py-2.5 text-xs text-white focus:border-cyan-500 focus:outline-none disabled:opacity-50"
              />
            </div>

            <div>
              <label className="mb-1.5 block text-xs font-medium text-zinc-400">
                Optional Entry Passphrase (2FA)
              </label>
              <input
                type="password"
                value={entryPassphrase}
                onChange={(e) => setEntryPassphrase(e.target.value)}
                placeholder="Extra vault entry passphrase (if used)..."
                className="w-full rounded-xl border border-zinc-800/80 bg-black px-3.5 py-2.5 text-xs text-white focus:border-cyan-500 focus:outline-none"
              />
            </div>

            <div className="flex flex-col justify-between gap-3">
              <label className="flex cursor-pointer items-start gap-2.5 rounded-xl border border-zinc-800/80 bg-black/60 p-3 text-xs text-zinc-300">
                <input
                  type="checkbox"
                  checked={useHibpOnline}
                  onChange={(e) => setUseHibpOnline(e.target.checked)}
                  className="mt-0.5 h-4 w-4 accent-cyan-400"
                />
                <span>
                  <strong className="text-white">HIBP k-Anonymity Lookup</strong>
                  <span className="mt-0.5 block text-[11px] text-zinc-500">
                    Sends only the first 5 SHA-1 hex characters with padding. Full hashes and passwords never leave your machine.
                  </span>
                </span>
              </label>
            </div>

            <div className="flex flex-wrap items-center justify-between gap-3 border-t border-zinc-800/60 pt-3 md:col-span-2">
              <p className="text-xs text-zinc-500">
                Offline DB loaded:{" "}
                <strong className="font-mono text-zinc-300">
                  {dbStatus?.passwordHashCount ?? 0}
                </strong>{" "}
                hashes &bull;{" "}
                <strong className="font-mono text-zinc-300">
                  {dbStatus?.emailCount ?? 0}
                </strong>{" "}
                emails &bull;{" "}
                <strong className="font-mono text-zinc-300">
                  {dbStatus?.domainCount ?? 0}
                </strong>{" "}
                domains
              </p>
              <button
                type="button"
                disabled={busy || keys.length === 0}
                onClick={() => void handleScanVault()}
                className="inline-flex items-center gap-2 rounded-xl bg-linear-to-r from-cyan-400 to-indigo-500 px-5 py-2.5 text-xs font-semibold text-black hover:brightness-110 disabled:opacity-40"
              >
                {busy ? (
                  <Loader2 className="h-4 w-4 animate-spin" />
                ) : (
                  <Radar className="h-4 w-4" />
                )}
                {busy
                  ? progress?.phase === "hibp"
                    ? "Querying HIBP k-Anonymity..."
                    : progress
                    ? `Decrypting ${progress.done}/${progress.total}...`
                    : "Scanning..."
                  : "Run Breach Radar"}
              </button>
            </div>
          </section>

          {report && (
            <>
              {report.hibpError && (
                <div className="flex items-start gap-2.5 rounded-xl border border-amber-500/35 bg-amber-500/10 px-4 py-3 text-xs text-amber-200">
                  <AlertTriangle className="mt-0.5 h-4 w-4 shrink-0 text-amber-400" />
                  <span>
                    HIBP online lookup had errors ({report.hibpFailed} unchecked): {report.hibpError}
                  </span>
                </div>
              )}

              <div className="grid gap-3 sm:grid-cols-3 lg:grid-cols-6">
                {[
                  { label: "Critical", value: report.criticalCount, bad: report.criticalCount > 0 },
                  { label: "High Risk", value: report.highCount, bad: report.highCount > 0 },
                  { label: "Medium", value: report.mediumCount, bad: report.mediumCount > 0 },
                  { label: "Leaked Passwords", value: report.breachedPasswordsCount, bad: report.breachedPasswordsCount > 0 },
                  { label: "Leaked Emails", value: report.breachedEmailsCount, bad: report.breachedEmailsCount > 0 },
                  { label: "Reused & Breached", value: report.reusedCompromisedCount, bad: report.reusedCompromisedCount > 0 },
                ].map((tile) => (
                  <div
                    key={tile.label}
                    className="rounded-xl border border-zinc-800/80 bg-[#09090d] px-4 py-3"
                  >
                    <p className="text-[11px] font-medium uppercase tracking-wider text-zinc-500">
                      {tile.label}
                    </p>
                    <p
                      className={`mt-1 font-mono text-2xl font-bold ${
                        tile.bad ? "text-rose-300" : "text-emerald-300"
                      }`}
                    >
                      {tile.value}
                    </p>
                  </div>
                ))}
              </div>

              <section className="space-y-4 rounded-2xl border border-zinc-800/80 bg-[#09090d] p-5 shadow-xl">
                <div className="flex flex-wrap items-center justify-between gap-3 border-b border-zinc-800/60 pb-4">
                  <div>
                    <h3 className="text-sm font-semibold text-white">
                      Prioritized Remediation Queue ({filteredQueue.length})
                    </h3>
                    <p className="text-xs text-zinc-500">
                      Analyzed {report.analyzed} of {report.totalEntries} vault entries
                      {report.skipped > 0 ? ` (${report.skipped} skipped due to locked keys)` : ""}.
                    </p>
                  </div>

                  <div className="flex flex-wrap items-center gap-2">
                    <div className="flex items-center rounded-xl border border-zinc-800 bg-black px-3 py-1.5">
                      <Search className="mr-2 h-3.5 w-3.5 text-zinc-500" />
                      <input
                        type="text"
                        value={queueQuery}
                        onChange={(e) => setQueueQuery(e.target.value)}
                        placeholder="Filter accounts..."
                        className="w-40 bg-transparent text-xs text-white placeholder-zinc-500 focus:outline-none"
                      />
                    </div>

                    <div className="flex items-center gap-1 rounded-xl border border-zinc-800 bg-black p-1">
                      {(["all", "critical", "high", "medium"] as const).map((lvl) => (
                        <button
                          key={lvl}
                          type="button"
                          onClick={() => setPriorityFilter(lvl)}
                          className={`rounded-lg px-2.5 py-1 text-[11px] font-semibold capitalize ${
                            priorityFilter === lvl
                              ? "bg-cyan-500/20 text-cyan-200"
                              : "text-zinc-400 hover:text-zinc-200"
                          }`}
                        >
                          {lvl}
                        </button>
                      ))}
                    </div>
                  </div>
                </div>

                {filteredQueue.length === 0 ? (
                  <div className="flex items-center gap-2.5 rounded-xl border border-emerald-500/25 bg-emerald-500/5 p-4 text-xs text-emerald-300">
                    <ShieldCheck className="h-4 w-4 shrink-0" />
                    <span>No compromised or flagged accounts match the current filter.</span>
                  </div>
                ) : (
                  <div className="space-y-3">
                    {filteredQueue.map((item) => (
                      <div
                        key={item.id}
                        className="space-y-2.5 rounded-xl border border-zinc-800/80 bg-black/60 p-4"
                      >
                        <div className="flex flex-wrap items-start justify-between gap-3">
                          <div className="min-w-0">
                            <div className="flex flex-wrap items-center gap-2">
                              <span
                                className={`rounded-md border px-2 py-0.5 text-[10px] font-bold uppercase ${priorityBadge(
                                  item.priority
                                )}`}
                              >
                                {item.priority} ({item.priorityScore}/100)
                              </span>
                              <h4 className="truncate text-sm font-semibold text-white">
                                {item.service}
                              </h4>
                              {item.hibpCount > 0 && (
                                <span className="rounded-md bg-rose-500/15 px-2 py-0.5 font-mono text-[10px] font-semibold text-rose-300">
                                  HIBP: {item.hibpCount.toLocaleString()}x
                                </span>
                              )}
                              {item.reuseCount > 1 && (
                                <span className="rounded-md bg-amber-500/15 px-2 py-0.5 font-mono text-[10px] font-semibold text-amber-300">
                                  Reused {item.reuseCount}x
                                </span>
                              )}
                            </div>
                            <p className="mt-1 truncate font-mono text-xs text-zinc-400">
                              {item.username || "(no username)"}
                              {item.url ? ` · ${item.url}` : ""}
                            </p>
                          </div>

                          <button
                            type="button"
                            onClick={() => navigate("/passwords")}
                            className="inline-flex shrink-0 items-center gap-1.5 rounded-xl border border-cyan-500/35 bg-cyan-500/10 px-3 py-1.5 text-xs font-semibold text-cyan-200 hover:bg-cyan-500/20"
                          >
                            <KeyRound className="h-3.5 w-3.5" />
                            Rotate in Vault
                          </button>
                        </div>

                        <ul className="flex flex-wrap gap-1.5">
                          {item.reasons.map((r) => (
                            <li
                              key={r}
                              className="rounded-lg border border-zinc-800 bg-zinc-900/90 px-2.5 py-1 text-[11px] text-zinc-300"
                            >
                              {r}
                            </li>
                          ))}
                        </ul>

                        <p className="text-xs text-zinc-400">
                          <strong className="text-zinc-200">Action:</strong>{" "}
                          {item.recommendedAction}
                        </p>
                      </div>
                    ))}
                  </div>
                )}
              </section>
            </>
          )}
        </>
      )}

      {activeTab === "database" && (
        <div className="space-y-5">
          <section className="grid gap-3 sm:grid-cols-3">
            <div className="rounded-2xl border border-zinc-800/80 bg-[#09090d] p-4">
              <div className="flex items-center gap-2 text-xs text-zinc-400">
                <Database className="h-4 w-4 text-cyan-400" />
                Password SHA-1 Hashes
              </div>
              <p className="mt-1 font-mono text-2xl font-bold text-white">
                {dbStatus?.passwordHashCount ?? 0}
              </p>
            </div>
            <div className="rounded-2xl border border-zinc-800/80 bg-[#09090d] p-4">
              <div className="flex items-center gap-2 text-xs text-zinc-400">
                <MailWarning className="h-4 w-4 text-amber-400" />
                Breached Emails
              </div>
              <p className="mt-1 font-mono text-2xl font-bold text-white">
                {dbStatus?.emailCount ?? 0}
              </p>
            </div>
            <div className="rounded-2xl border border-zinc-800/80 bg-[#09090d] p-4">
              <div className="flex items-center gap-2 text-xs text-zinc-400">
                <Globe className="h-4 w-4 text-indigo-400" />
                Breached Domains
              </div>
              <p className="mt-1 font-mono text-2xl font-bold text-white">
                {dbStatus?.domainCount ?? 0}
              </p>
            </div>
          </section>

          <section className="space-y-4 rounded-2xl border border-zinc-800/80 bg-[#09090d] p-5 shadow-xl">
            <div>
              <h3 className="text-sm font-semibold text-white">
                Import Offline Breach List
              </h3>
              <p className="mt-0.5 text-xs text-zinc-400">
                Import local `.txt` or `.csv` breach feeds (SHA-1 hashes, `HASH:COUNT` HIBP ranges, emails, domains, or leaked passwords). Plaintext passwords are immediately converted to SHA-1 hashes before saving.
              </p>
            </div>

            <div className="grid gap-4 sm:grid-cols-2">
              <div>
                <label className="mb-1.5 block text-xs font-medium text-zinc-400">
                  Source Label
                </label>
                <input
                  type="text"
                  value={importSourceName}
                  onChange={(e) => setImportSourceName(e.target.value)}
                  placeholder="e.g. Corp Breach 2026, RockYou Subset..."
                  className="w-full rounded-xl border border-zinc-800/80 bg-black px-3.5 py-2 text-xs text-white focus:border-cyan-500 focus:outline-none"
                />
              </div>

              <div>
                <label className="mb-1.5 block text-xs font-medium text-zinc-400">
                  Input Format
                </label>
                <Select
                  value={importMode}
                  onChange={(e) => setImportMode(e.target.value)}
                  className="w-full rounded-xl border border-zinc-800/80 bg-black px-3.5 py-2 text-xs text-white focus:border-cyan-500 focus:outline-none"
                >
                  <option value="auto">Auto-detect (SHA-1 hashes, emails, passwords)</option>
                  <option value="hashes">SHA-1 Hashes / HASH:COUNT</option>
                  <option value="passwords">Plaintext Passwords (hashed to SHA-1)</option>
                  <option value="emails">Breached Email Addresses</option>
                  <option value="domains">Breached Domains</option>
                </Select>
              </div>
            </div>

            <div>
              <label className="mb-1.5 block text-xs font-medium text-zinc-400">
                Paste Entries (one per line)
              </label>
              <textarea
                rows={5}
                value={importText}
                onChange={(e) => setImportText(e.target.value)}
                placeholder={"5BAA61E4C9B93F3F0682250B6CF8331B7EE68FD8:1234\nalice@company.com\nleaked-password-123"}
                className="w-full resize-none rounded-xl border border-zinc-800/80 bg-black px-3.5 py-2.5 font-mono text-xs text-zinc-100 focus:border-cyan-500 focus:outline-none"
              />
            </div>

            <div className="flex flex-wrap justify-between gap-2 border-t border-zinc-800/60 pt-3">
              <button
                type="button"
                disabled={busy || (dbStatus?.sources.length ?? 0) === 0}
                onClick={() => void handleClearDb()}
                className="inline-flex items-center gap-1.5 rounded-xl border border-rose-500/35 bg-rose-500/10 px-3.5 py-2 text-xs font-semibold text-rose-300 hover:bg-rose-500/20 disabled:opacity-40"
              >
                <Trash2 className="h-3.5 w-3.5" />
                Clear Offline DB
              </button>

              <div className="flex flex-wrap gap-2">
                <button
                  type="button"
                  disabled={busy}
                  onClick={() => void handleImportFile()}
                  className="inline-flex items-center gap-1.5 rounded-xl border border-zinc-800 bg-zinc-900 px-4 py-2 text-xs font-semibold text-zinc-200 hover:border-cyan-500/40"
                >
                  <FileUp className="h-3.5 w-3.5" />
                  Import File...
                </button>
                <button
                  type="button"
                  disabled={busy || !importText.trim()}
                  onClick={() => void handleImportText()}
                  className="inline-flex items-center gap-1.5 rounded-xl bg-linear-to-r from-cyan-400 to-indigo-500 px-4 py-2 text-xs font-semibold text-black hover:brightness-110 disabled:opacity-40"
                >
                  <Database className="h-3.5 w-3.5" />
                  Import Pasted List
                </button>
              </div>
            </div>
          </section>

          {dbStatus && dbStatus.sources.length > 0 && (
            <section className="space-y-3 rounded-2xl border border-zinc-800/80 bg-[#09090d] p-5">
              <h3 className="text-sm font-semibold text-white">
                Imported Breach Sources ({dbStatus.sources.length})
              </h3>
              <div className="space-y-2">
                {dbStatus.sources.map((src) => (
                  <div
                    key={src.id}
                    className="flex flex-wrap items-center justify-between gap-2 rounded-xl border border-zinc-800/80 bg-black/60 px-4 py-2.5 text-xs"
                  >
                    <div>
                      <p className="font-semibold text-white">{src.name}</p>
                      <p className="text-[11px] text-zinc-500">
                        Mode: {src.kind} &bull; {new Date(src.importedAt).toLocaleString()}
                      </p>
                    </div>
                    <span className="rounded-lg bg-zinc-900 px-2.5 py-1 font-mono text-[11px] text-cyan-300">
                      +{src.entryCount} entries
                    </span>
                  </div>
                ))}
              </div>
            </section>
          )}
        </div>
      )}

      {activeTab === "quick" && (
        <section className="space-y-4 rounded-2xl border border-zinc-800/80 bg-[#09090d] p-5 shadow-xl">
          <div>
            <h3 className="text-sm font-semibold text-white">
              Quick Single Credential Check
            </h3>
            <p className="mt-0.5 text-xs text-zinc-400">
              Test a single password or email against your imported Offline Breach DB and optional HIBP k-Anonymity.
            </p>
          </div>

          <form onSubmit={handleQuickCheck} className="space-y-3">
            <div className="grid gap-3 sm:grid-cols-[160px_minmax(0,1fr)]">
              <Select
                value={quickKind}
                onChange={(e) => {
                  setQuickKind(e.target.value as "password" | "email");
                  setQuickResult(null);
                }}
                className="w-full rounded-xl border border-zinc-800/80 bg-black px-3 py-2 text-xs text-white focus:border-cyan-500 focus:outline-none"
              >
                <option value="password">Password</option>
                <option value="email">Email Address</option>
              </Select>
              <input
                type={quickKind === "password" ? "password" : "email"}
                value={quickValue}
                onChange={(e) => setQuickValue(e.target.value)}
                placeholder={
                  quickKind === "password"
                    ? "Enter password to check..."
                    : "Enter email address (e.g. alice@company.com)..."
                }
                className="w-full rounded-xl border border-zinc-800/80 bg-black px-3.5 py-2 text-xs text-white focus:border-cyan-500 focus:outline-none"
              />
            </div>

            {quickKind === "password" && (
              <label className="flex cursor-pointer items-center gap-2 text-xs text-zinc-300">
                <input
                  type="checkbox"
                  checked={quickHibp}
                  onChange={(e) => setQuickHibp(e.target.checked)}
                  className="h-3.5 w-3.5 accent-cyan-400"
                />
                <span>Also query HIBP k-Anonymity (5-char SHA-1 prefix only)</span>
              </label>
            )}

            <div className="flex justify-end">
              <button
                type="submit"
                disabled={busy || !quickValue.trim()}
                className="inline-flex items-center gap-2 rounded-xl bg-linear-to-r from-cyan-400 to-indigo-500 px-4 py-2 text-xs font-semibold text-black hover:brightness-110 disabled:opacity-40"
              >
                <Radar className="h-3.5 w-3.5" />
                Check Now
              </button>
            </div>
          </form>

          {quickResult && (
            <div className="space-y-2 rounded-xl border border-zinc-800/80 bg-black/70 p-4 text-xs">
              {quickResult.hibpError && (
                <p className="text-amber-300">HIBP lookup error: {quickResult.hibpError}</p>
              )}
              <div className="flex flex-wrap items-center gap-2">
                {quickResult.hibpCount > 0 || quickResult.offlineSource || quickResult.isCommonPattern ? (
                  <span className="inline-flex items-center gap-1.5 rounded-lg bg-rose-500/15 px-2.5 py-1 font-semibold text-rose-300">
                    <ShieldAlert className="h-3.5 w-3.5" />
                    Exposure Detected
                  </span>
                ) : (
                  <span className="inline-flex items-center gap-1.5 rounded-lg bg-emerald-500/15 px-2.5 py-1 font-semibold text-emerald-300">
                    <ShieldCheck className="h-3.5 w-3.5" />
                    No Match Found
                  </span>
                )}

                {quickResult.passwordScore !== null && (
                  <span className="rounded-lg bg-zinc-900 px-2.5 py-1 font-mono text-zinc-300">
                    Strength: {quickResult.passwordScore}/100
                  </span>
                )}
              </div>

              <ul className="space-y-1 text-zinc-400">
                {quickResult.hibpChecked && (
                  <li>
                    HIBP k-Anonymity:{" "}
                    <strong className="text-zinc-200">
                      {quickResult.hibpCount > 0
                        ? `Found ${quickResult.hibpCount.toLocaleString()} times`
                        : "0 matches"}
                    </strong>
                  </li>
                )}
                <li>
                  Offline Breach DB:{" "}
                  <strong className="text-zinc-200">
                    {quickResult.offlineSource
                      ? `Matched in "${quickResult.offlineSource}"`
                      : "No match"}
                  </strong>
                </li>
                {quickResult.kind === "password" && (
                  <li>
                    Common leaked pattern:{" "}
                    <strong className="text-zinc-200">
                      {quickResult.isCommonPattern ? "Yes" : "No"}
                    </strong>
                  </li>
                )}
              </ul>
            </div>
          )}
        </section>
      )}
    </div>
  );
}
