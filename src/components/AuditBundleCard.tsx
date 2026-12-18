import { useEffect, useState } from "react";
import { save } from "@tauri-apps/plugin-dialog";
import { Download, FileSignature, Loader2, PackageOpen } from "lucide-react";
import { api } from "../lib/tauri";
import { collectAuditBundle, renderAuditMarkdown } from "../lib/auditBundle";
import Select from "./Select";
import { useMasterConfirm } from "./MasterConfirm";
import { useVaultSession } from "../lib/session";
import type { SigningKeySummary } from "../types/crypto";

const RANGES = [
  { days: 7, label: "7 days" },
  { days: 30, label: "30 days" },
  { days: 90, label: "90 days" },
  { days: 365, label: "1 year" },
];

/** Exports every audit view (security audit, rotation, integrity, access, history) in one file. */
export function AuditBundleCard() {
  const confirmMaster = useMasterConfirm();
  const [days, setDays] = useState(30);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [notice, setNotice] = useState<string | null>(null);
  const [signKeys, setSignKeys] = useState<SigningKeySummary[]>([]);
  const [signKeyId, setSignKeyId] = useState("");
  const [signPass, setSignPass] = useState("");
  const { getKeyPassphrase, rememberKeyPassphrase } = useVaultSession();

  useEffect(() => {
    api
      .listSigningKeys()
      .then(setSignKeys)
      .catch(() => {});
  }, []);
  const signKey = signKeys.find((k) => k.id === signKeyId) ?? null;
  const signPassNeeded = Boolean(signKey?.hasPassphrase && !getKeyPassphrase(signKey.id));

  const run = async () => {
    setError(null);
    setNotice(null);
    const dest = await save({
      title: "Export all audit data",
      defaultPath: `yecrypt-audit-bundle-${new Date().toISOString().slice(0, 10)}.md`,
      filters: [
        { name: "Markdown", extensions: ["md"] },
        { name: "JSON", extensions: ["json"] },
      ],
    });
    if (!dest) return;
    if (
      !(await confirmMaster({
        title: "Export all audit data?",
        description:
          "The file lists item names, access times and operation history in plain text. It holds no passwords or secrets, but it shows how you use your vault.",
        confirmLabel: "Export",
        danger: false,
      }))
    )
      return;
    setBusy(true);
    try {
      const bundle = await collectAuditBundle(days);
      const json = dest.toLowerCase().endsWith(".json");
      await api.exportChecksums(
        dest,
        json ? JSON.stringify(bundle, null, 2) : renderAuditMarkdown(bundle, days)
      );
      const skipped = Object.keys(bundle.unavailable);
      let signed = "";
      if (signKey) {
        const pass = signKey.hasPassphrase ? getKeyPassphrase(signKey.id) ?? (signPass || null) : null;
        const sigPath = `${dest}.yecsig`;
        await api.signFile(dest, sigPath, signKey.id, pass);
        if (signKey.hasPassphrase && pass) rememberKeyPassphrase(signKey.id, pass);
        setSignPass("");
        signed = ` Signed with "${signKey.label}": ${sigPath}.`;
      }
      setNotice(
        `Audit bundle saved to ${dest}.${signed}` +
          (skipped.length ? ` Not available: ${skipped.join(", ")}.` : "")
      );
    } catch (err) {
      setError(String(err));
    } finally {
      setBusy(false);
    }
  };

  return (
    <section className="space-y-3 rounded-2xl border border-zinc-800/80 bg-[#09090d] p-5 shadow-xl">
      <div className="flex flex-wrap items-center justify-between gap-3">
        <div className="flex items-center gap-3">
          <div className="flex h-10 w-10 items-center justify-center rounded-xl bg-cyan-500/10 text-cyan-300">
            <PackageOpen className="h-5 w-5" />
          </div>
          <div>
            <h3 className="text-sm font-semibold text-white">Export all audit data</h3>
            <p className="text-xs text-zinc-400">
              Security audit, rotation, vault integrity, access report and operation history in a
              single Markdown or JSON file.
            </p>
          </div>
        </div>
        <div className="flex items-center gap-2">
          <Select value={days} onChange={(e) => setDays(Number(e.target.value))}>
            {RANGES.map((r) => (
              <option key={r.days} value={r.days}>
                Access: {r.label}
              </option>
            ))}
          </Select>
          <button
            type="button"
            disabled={busy}
            onClick={() => void run()}
            className="inline-flex items-center gap-2 rounded-xl bg-linear-to-r from-cyan-400 to-indigo-500 px-4 py-2 text-xs font-semibold text-black hover:brightness-110 disabled:opacity-40"
          >
            {busy ? <Loader2 className="h-3.5 w-3.5 animate-spin" /> : <Download className="h-3.5 w-3.5" />}
            Export everything
          </button>
        </div>
      </div>
      <div className="grid gap-2 md:grid-cols-[1fr_1fr]">
        <div>
          <label className="mb-1 flex items-center gap-1.5 text-[11px] font-medium text-zinc-400">
            <FileSignature className="h-3.5 w-3.5" /> Sign it (ML-DSA-87 + Ed25519)
          </label>
          <Select value={signKeyId} onChange={(e) => setSignKeyId(e.target.value)}>
            <option value="">Don't sign</option>
            {signKeys.map((k) => (
              <option key={k.id} value={k.id}>
                {k.label}
              </option>
            ))}
          </Select>
        </div>
        {signPassNeeded && (
          <div>
            <label className="mb-1 block text-[11px] font-medium text-zinc-400">Signing key passphrase</label>
            <input
              type="password"
              value={signPass}
              onChange={(e) => setSignPass(e.target.value)}
              className="w-full rounded-xl border border-zinc-800/80 bg-black px-3.5 py-2 text-xs text-white focus:border-cyan-500 focus:outline-none"
            />
          </div>
        )}
      </div>
      {signKey && (
        <p className="text-[11px] text-zinc-500">
          A <code className="text-cyan-400">.yecsig</code> file is saved next to the report. Verify
          it in Digital Signatures; any change to the report breaks it.
        </p>
      )}
      <p className="text-[11px] text-zinc-500">
        Password Health is not included: it needs your entry passphrase, so export it from its own
        page.
      </p>
      {error && <p className="text-xs text-rose-300">{error}</p>}
      {notice && <p className="text-xs text-emerald-300">{notice}</p>}
    </section>
  );
}
