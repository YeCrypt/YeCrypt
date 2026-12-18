import Select from "./Select";
import { useEffect, useState } from "react";
import { save } from "@tauri-apps/plugin-dialog";
import { CheckCircle2, Download, FileSignature, ShieldAlert } from "lucide-react";
import { api } from "../lib/tauri";
import { useVaultSession } from "../lib/session";
import { useAutoDismiss } from "../lib/useAutoDismiss";
import type { AuditExportResult, SigningKeySummary } from "../types/crypto";

interface AuditExportPanelProps {
  onExported?: () => void;
}

export function AuditExportPanel({ onExported }: AuditExportPanelProps) {
  const [signingKeys, setSigningKeys] = useState<SigningKeySummary[]>([]);
  const [format, setFormat] = useState<"md" | "json">("md");
  const [selectedKeyId, setSelectedKeyId] = useState("");
  const [keyPassphrase, setKeyPassphrase] = useState("");
  const [busy, setBusy] = useState(false);
  const [result, setResult] = useState<AuditExportResult | null>(null);
  const [error, setError] = useState<string | null>(null);

  const { getKeyPassphrase, isKeyUnlocked, rememberKeyPassphrase } = useVaultSession();

  useAutoDismiss(result, () => setResult(null), 7000);
  useAutoDismiss(error, () => setError(null), 6000);

  useEffect(() => {
    api
      .listSigningKeys()
      .then((keys) => {
        setSigningKeys(keys);
        if (keys.length > 0) {
          setSelectedKeyId(keys[0].id);
        }
      })
      .catch(() => {});
  }, []);

  const selectedKey = signingKeys.find((k) => k.id === selectedKeyId) ?? null;

  const handleExport = async () => {
    setError(null);
    setResult(null);

    const today = new Date().toISOString().slice(0, 10);
    const dest = await save({
      title: "Export Security & Compliance Audit Report",
      defaultPath: `yecrypt-audit-${today}.${format}`,
      filters: [
        format === "md"
          ? { name: "Markdown Report", extensions: ["md"] }
          : { name: "JSON Report", extensions: ["json"] },
      ],
    });
    if (!dest) return;

    setBusy(true);
    try {
      const effectivePass = selectedKey?.hasPassphrase
        ? getKeyPassphrase(selectedKey.id) ?? (keyPassphrase || null)
        : null;
      const res = await api.exportAuditReport(
        dest,
        format,
        selectedKey ? selectedKey.id : null,
        effectivePass
      );
      if (selectedKey?.hasPassphrase && effectivePass) {
        rememberKeyPassphrase(selectedKey.id, effectivePass);
      }
      setResult(res);
      onExported?.();
    } catch (err) {
      setError(String(err));
    } finally {
      setBusy(false);
    }
  };

  return (
    <section className="space-y-4 rounded-2xl border border-zinc-800/80 bg-[#09090d] p-5 shadow-xl">
      <div className="flex flex-wrap items-start justify-between gap-3">
        <div>
          <h3 className="flex items-center gap-2 text-sm font-semibold uppercase tracking-wider text-zinc-200">
            <FileSignature className="h-4 w-4 text-cyan-400" />
            Export Signed Compliance Report (.md / .json)
          </h3>
          <p className="mt-0.5 text-xs text-zinc-400">
            Exports Security Posture Audit + Audit History and optionally signs with ML-DSA-87 (FIPS 204) + Ed25519 (.yecsig).
          </p>
        </div>

        <div className="flex rounded-xl border border-zinc-800 bg-black p-1 text-xs">
          <button
            type="button"
            onClick={() => setFormat("md")}
            className={`rounded-lg px-3 py-1.5 font-medium transition ${
              format === "md"
                ? "bg-cyan-500/20 text-cyan-300"
                : "text-zinc-400 hover:text-zinc-200"
            }`}
          >
            Markdown (.md)
          </button>
          <button
            type="button"
            onClick={() => setFormat("json")}
            className={`rounded-lg px-3 py-1.5 font-medium transition ${
              format === "json"
                ? "bg-cyan-500/20 text-cyan-300"
                : "text-zinc-400 hover:text-zinc-200"
            }`}
          >
            JSON (.json)
          </button>
        </div>
      </div>

      <div className="grid gap-3 md:grid-cols-2">
        <div>
          <label className="mb-1.5 block text-xs font-medium text-zinc-400">
            ML-DSA-87 Signing Key (Optional)
          </label>
          <Select
            value={selectedKeyId}
            onChange={(e) => setSelectedKeyId(e.target.value)}
            className="w-full rounded-xl border border-zinc-800/80 bg-black px-3.5 py-2.5 text-xs text-zinc-200 focus:border-cyan-500 focus:outline-none"
          >
            <option value="">Unsigned (Report file only)</option>
            {signingKeys.map((k) => (
              <option key={k.id} value={k.id}>
                {k.label} (FP: {k.fingerprintHex.slice(0, 12)}...)
              </option>
            ))}
          </Select>
        </div>

        {selectedKey?.hasPassphrase && !isKeyUnlocked(selectedKey.id) && (
          <div>
            <label className="mb-1.5 block text-xs font-medium text-zinc-400">
              Signing Key Passphrase
            </label>
            <input
              type="password"
              value={keyPassphrase}
              onChange={(e) => setKeyPassphrase(e.target.value)}
              placeholder="Enter signing key unlock passphrase..."
              className="w-full rounded-xl border border-zinc-800/80 bg-black px-3.5 py-2.5 text-xs text-white focus:border-cyan-500 focus:outline-none"
            />
          </div>
        )}
      </div>

      {error && (
        <div className="flex items-start gap-2.5 rounded-xl border border-rose-500/40 bg-rose-500/10 p-3 text-xs text-rose-200">
          <ShieldAlert className="mt-0.5 h-4 w-4 shrink-0 text-rose-400" />
          <span>{error}</span>
        </div>
      )}

      {result && (
        <div className="space-y-1 rounded-xl border border-emerald-500/40 bg-emerald-500/10 p-3.5 text-xs text-emerald-200">
          <div className="flex items-center gap-2 font-semibold text-emerald-300">
            <CheckCircle2 className="h-4 w-4 shrink-0" />
            <span>
              Exported {result.format.toUpperCase()} report (Score {result.score}/100 &bull;{" "}
              {result.entryCount} history entries)
            </span>
          </div>
          <p className="break-all font-mono text-[11px] text-zinc-300">
            Report: {result.reportPath}
          </p>
          {result.signaturePath && (
            <p className="break-all font-mono text-[11px] text-cyan-300">
              ML-DSA-87 Signature ({result.signerLabel}): {result.signaturePath}
            </p>
          )}
        </div>
      )}

      <div className="flex justify-end">
        <button
          type="button"
          disabled={busy}
          onClick={() => void handleExport()}
          className="inline-flex items-center gap-2 rounded-xl bg-linear-to-r from-cyan-400 to-indigo-500 px-4 py-2.5 text-xs font-semibold text-black shadow-lg shadow-indigo-500/20 transition hover:brightness-110 disabled:opacity-40"
        >
          <Download className="h-3.5 w-3.5" />
          {busy
            ? "Exporting..."
            : selectedKey
            ? `Export & Sign (.${format} + .yecsig)`
            : `Export Report (.${format})`}
        </button>
      </div>
    </section>
  );
}
