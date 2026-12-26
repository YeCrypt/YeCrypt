import { useEffect, useState } from "react";
import {
  CheckCircle2,
  CloudUpload,
  Plus,
  Rocket,
  Trash2,
  XCircle,
} from "lucide-react";
import Select from "../components/Select";
import { api } from "../lib/tauri";
import type { EnvEntryMetadata, KeyPairSummary, VaultItemMetadata } from "../types/crypto";

type CicdTarget = Awaited<ReturnType<typeof api.listCicdTargets>>[number];
type SyncReport = Awaited<ReturnType<typeof api.syncEnvEntryToCicd>>;

export function CicdSyncPage() {
  const [targets, setTargets] = useState<CicdTarget[]>([]);
  const [selectedTargetId, setSelectedTargetId] = useState("");
  const [apiToken, setApiToken] = useState("");

  // Add target form
  const [tName, setTName] = useState("");
  const [tProvider, setTProvider] = useState<"github" | "gitlab" | "cloudflare">("github");
  const [tRef, setTRef] = useState("");
  const [tBaseUrl, setTBaseUrl] = useState("");

  // Vault sources
  const [sourceKind, setSourceKind] = useState<"env" | "apikey">("env");
  const [keys, setKeys] = useState<KeyPairSummary[]>([]);
  const [keyId, setKeyId] = useState("");
  const [keyPass, setKeyPass] = useState("");

  const [envList, setEnvList] = useState<EnvEntryMetadata[]>([]);
  const [envId, setEnvId] = useState("");
  const [apiKeyList, setApiKeyList] = useState<VaultItemMetadata[]>([]);
  const [itemId, setItemId] = useState("");
  const [secretName, setSecretName] = useState("");
  const [entryPass, setEntryPass] = useState("");

  const [report, setReport] = useState<SyncReport | null>(null);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);

  useEffect(() => {
    api
      .listCicdTargets()
      .then((list) => {
        setTargets(list);
        if (list[0]) setSelectedTargetId(list[0].id);
      })
      .catch(() => {});
    api
      .listKeys()
      .then((list) => {
        setKeys(list);
        if (list[0]) setKeyId(list[0].id);
      })
      .catch(() => {});
    api
      .listEnvMetadata()
      .then((list) => {
        setEnvList(list);
        if (list[0]) setEnvId(list[0].id);
      })
      .catch(() => {});
    api
      .listVaultItemMetadata()
      .then((list) => {
        const filtered = list.filter((i) => i.kind === "api_key");
        setApiKeyList(filtered);
        if (filtered[0]) setItemId(filtered[0].id);
      })
      .catch(() => {});
  }, []);

  const handleAddTarget = async () => {
    if (!tRef.trim()) {
      setError("Enter the target repository or account/worker identifier.");
      return;
    }
    setError(null);
    const next = await api.addCicdTarget({
      name: tName,
      provider: tProvider,
      targetRef: tRef,
      baseUrl: tBaseUrl || undefined,
    });
    setTargets(next);
    if (next[next.length - 1]) setSelectedTargetId(next[next.length - 1].id);
    setTName("");
    setTRef("");
    setTBaseUrl("");
  };

  const handleSync = async () => {
    if (!selectedTargetId || !apiToken.trim()) {
      setError("Select a CI/CD target and enter your Personal Access Token / API Token.");
      return;
    }
    setBusy(true);
    setError(null);
    setReport(null);
    try {
      const rep =
        sourceKind === "env"
          ? await api.syncEnvEntryToCicd({
              targetId: selectedTargetId,
              apiToken,
              envEntryId: envId,
              keyId,
              keyPassphrase: keyPass || undefined,
              entryPassphrase: entryPass,
            })
          : await api.syncApiKeyToCicd({
              targetId: selectedTargetId,
              apiToken,
              itemId,
              secretName,
              keyId,
              keyPassphrase: keyPass || undefined,
              itemPassphrase: entryPass,
            });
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
          CI/CD Direct Secret Sync (GitHub / GitLab / Cloudflare)
        </h1>
        <p className="mt-1 text-sm text-zinc-400">
          Decrypts variables from your <strong>Env Vault</strong> or <strong>API Keys</strong>{" "}
          locally and pushes them directly to GitHub Actions Secrets (sealed with NaCl{" "}
          <code className="text-zinc-300">crypto_box_seal</code>), GitLab CI/CD Variables, or
          Cloudflare Workers Secrets.
        </p>
      </div>

      {error && (
        <div className="rounded-xl border border-rose-500/40 bg-rose-500/10 p-3 text-sm text-rose-300">
          {error}
        </div>
      )}

      {/* Add Target */}
      <section className="rounded-2xl border border-zinc-800/80 bg-[#09090d] p-4 space-y-3">
        <h2 className="text-xs font-semibold uppercase tracking-wider text-zinc-400">
          CI/CD Targets ({targets.length})
        </h2>
        <div className="grid gap-2 md:grid-cols-5">
          <Select
            value={tProvider}
            onChange={(e) => setTProvider(e.target.value as "github" | "gitlab" | "cloudflare")}
          >
            <option value="github">GitHub Actions</option>
            <option value="gitlab">GitLab CI/CD</option>
            <option value="cloudflare">Cloudflare Workers</option>
          </Select>
          <input
            type="text"
            value={tName}
            onChange={(e) => setTName(e.target.value)}
            placeholder="Label (e.g. Prod API)"
            className="rounded-xl border border-zinc-800 bg-zinc-950 px-3 py-2 text-xs text-zinc-100"
          />
          <input
            type="text"
            value={tRef}
            onChange={(e) => setTRef(e.target.value)}
            placeholder={
              tProvider === "github"
                ? "owner/repo"
                : tProvider === "gitlab"
                  ? "group/project or ID"
                  : "account_id/worker_name"
            }
            className="rounded-xl border border-zinc-800 bg-zinc-950 px-3 py-2 font-mono text-xs text-zinc-100 md:col-span-2"
          />
          <button
            type="button"
            onClick={() => void handleAddTarget()}
            className="inline-flex items-center justify-center gap-1.5 rounded-xl bg-cyan-500 px-3 py-2 text-xs font-semibold text-zinc-950 hover:bg-cyan-400 cursor-pointer"
          >
            <Plus className="h-3.5 w-3.5" /> Add Target
          </button>
        </div>

        {targets.length > 0 && (
          <div className="flex flex-wrap gap-2 pt-1">
            {targets.map((t) => (
              <div
                key={t.id}
                onClick={() => setSelectedTargetId(t.id)}
                className={`inline-flex items-center gap-2 rounded-xl border px-3 py-1.5 text-xs cursor-pointer ${
                  t.id === selectedTargetId
                    ? "border-cyan-500/50 bg-cyan-500/15 text-cyan-200"
                    : "border-zinc-800 bg-zinc-950 text-zinc-400"
                }`}
              >
                <span className="uppercase text-[10px] font-bold">{t.provider}</span>
                <span className="font-semibold text-zinc-100">{t.name}</span>
                <span className="font-mono text-[11px] text-zinc-400">({t.targetRef})</span>
                <button
                  type="button"
                  onClick={(ev) => {
                    ev.stopPropagation();
                    void api.removeCicdTarget(t.id).then(setTargets);
                  }}
                  className="text-zinc-500 hover:text-rose-400 cursor-pointer"
                >
                  <Trash2 className="h-3 w-3" />
                </button>
              </div>
            ))}
          </div>
        )}
      </section>

      {/* Push Secrets */}
      <section className="rounded-2xl border border-zinc-800/80 bg-[#09090d] p-5 space-y-4">
        <div className="flex flex-wrap items-center justify-between gap-2">
          <h2 className="text-xs font-semibold uppercase tracking-wider text-zinc-400">
            Select Vault Secret Source &amp; Authenticate
          </h2>
          <div className="flex gap-1 rounded-xl border border-zinc-800 bg-zinc-950 p-1">
            <button
              type="button"
              onClick={() => setSourceKind("env")}
              className={`rounded-lg px-3 py-1 text-xs font-medium cursor-pointer ${
                sourceKind === "env" ? "bg-cyan-500/20 text-cyan-300" : "text-zinc-400"
              }`}
            >
              Env Vault (.env)
            </button>
            <button
              type="button"
              onClick={() => setSourceKind("apikey")}
              className={`rounded-lg px-3 py-1 text-xs font-medium cursor-pointer ${
                sourceKind === "apikey" ? "bg-cyan-500/20 text-cyan-300" : "text-zinc-400"
              }`}
            >
              API Key
            </button>
          </div>
        </div>

        <div className="grid gap-3 md:grid-cols-2">
          <div>
            <label className="mb-1 block text-[11px] text-zinc-400">
              {sourceKind === "env" ? "Env Vault Entry" : "API Key Item"}
            </label>
            {sourceKind === "env" ? (
              <Select value={envId} onChange={(e) => setEnvId(e.target.value)}>
                {envList.map((e) => (
                  <option key={e.id} value={e.id}>
                    Env #{e.id.slice(0, 8)} ({e.updatedAt.slice(0, 10)})
                  </option>
                ))}
              </Select>
            ) : (
              <Select value={itemId} onChange={(e) => setItemId(e.target.value)}>
                {apiKeyList.map((i) => (
                  <option key={i.id} value={i.id}>
                    API Key #{i.id.slice(0, 8)} ({i.updatedAt.slice(0, 10)})
                  </option>
                ))}
              </Select>
            )}
          </div>

          <div>
            <label className="mb-1 block text-[11px] text-zinc-400">
              Provider API Token (kept in memory only)
            </label>
            <input
              type="password"
              value={apiToken}
              onChange={(e) => setApiToken(e.target.value)}
              placeholder="ghp_..., glpat-..., or Cloudflare API Token"
              className="w-full rounded-xl border border-zinc-800 bg-zinc-950 px-3 py-2 font-mono text-xs text-zinc-100"
            />
          </div>
        </div>

        {sourceKind === "apikey" && (
          <div>
            <label className="mb-1 block text-[11px] text-zinc-400">
              Target Secret Name (e.g. STRIPE_API_KEY)
            </label>
            <input
              type="text"
              value={secretName}
              onChange={(e) => setSecretName(e.target.value)}
              placeholder="STRIPE_API_KEY"
              className="w-full rounded-xl border border-zinc-800 bg-zinc-950 px-3 py-2 font-mono text-xs text-zinc-100"
            />
          </div>
        )}

        <div className="grid gap-3 md:grid-cols-3">
          <div>
            <label className="mb-1 block text-[11px] text-zinc-400">PQC Unlock Key</label>
            <Select value={keyId} onChange={(e) => setKeyId(e.target.value)}>
              {keys.map((k) => (
                <option key={k.id} value={k.id}>
                  {k.label}
                </option>
              ))}
            </Select>
          </div>
          <div>
            <label className="mb-1 block text-[11px] text-zinc-400">
              Key Passphrase (if any)
            </label>
            <input
              type="password"
              value={keyPass}
              onChange={(e) => setKeyPass(e.target.value)}
              placeholder="Optional..."
              className="w-full rounded-xl border border-zinc-800 bg-zinc-950 px-3 py-2 text-xs text-zinc-100"
            />
          </div>
          <div>
            <label className="mb-1 block text-[11px] text-zinc-400">
              Entry Passphrase (2FA)
            </label>
            <input
              type="password"
              value={entryPass}
              onChange={(e) => setEntryPass(e.target.value)}
              placeholder="Vault entry passphrase..."
              className="w-full rounded-xl border border-zinc-800 bg-zinc-950 px-3 py-2 text-xs text-zinc-100"
            />
          </div>
        </div>

        <div className="flex justify-end pt-1">
          <button
            type="button"
            disabled={busy || !selectedTargetId}
            onClick={() => void handleSync()}
            className="inline-flex items-center gap-2 rounded-xl bg-cyan-500 px-5 py-2 text-xs font-semibold text-zinc-950 hover:bg-cyan-400 disabled:opacity-40 cursor-pointer"
          >
            <Rocket className="h-3.5 w-3.5" />
            {busy ? "Pushing Secrets..." : "Push & Rotate Secrets"}
          </button>
        </div>
      </section>

      {report && (
        <section className="rounded-2xl border border-zinc-800/80 bg-[#09090d] p-4 space-y-3 text-xs">
          <div className="flex items-center justify-between font-semibold text-zinc-200">
            <span className="inline-flex items-center gap-2">
              <CloudUpload className="h-4 w-4 text-cyan-400" />
              {report.provider.toUpperCase()} ({report.targetRef})
            </span>
            <span>
              {report.pushedCount} synced · {report.failedCount} failed
            </span>
          </div>
          <div className="space-y-1.5">
            {report.results.map((r) => (
              <div
                key={r.key}
                className={`flex items-center justify-between gap-2 rounded-lg border px-3 py-1.5 ${
                  r.ok
                    ? "border-emerald-500/30 bg-emerald-500/10 text-emerald-100"
                    : "border-rose-500/30 bg-rose-500/10 text-rose-200"
                }`}
              >
                <span className="inline-flex items-center gap-1.5 font-mono font-semibold">
                  {r.ok ? (
                    <CheckCircle2 className="h-3.5 w-3.5 text-emerald-400" />
                  ) : (
                    <XCircle className="h-3.5 w-3.5 text-rose-400" />
                  )}
                  {r.key}
                </span>
                <span className="truncate text-[11px] opacity-85">{r.message}</span>
              </div>
            ))}
          </div>
        </section>
      )}
    </div>
  );
}
