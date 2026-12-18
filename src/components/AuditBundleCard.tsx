import { useState } from "react";
import { save } from "@tauri-apps/plugin-dialog";
import { Download, Loader2, PackageOpen } from "lucide-react";
import { api } from "../lib/tauri";
import { collectAuditBundle, renderAuditMarkdown } from "../lib/auditBundle";
import Select from "./Select";
import { useMasterConfirm } from "./MasterConfirm";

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
      setNotice(
        `Audit bundle saved to ${dest}.` +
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
      <p className="text-[11px] text-zinc-500">
        Password Health is not included: it needs your entry passphrase, so export it from its own
        page.
      </p>
      {error && <p className="text-xs text-rose-300">{error}</p>}
      {notice && <p className="text-xs text-emerald-300">{notice}</p>}
    </section>
  );
}
