import { useState } from "react";
import { save } from "@tauri-apps/plugin-dialog";
import {
  Check,
  CheckCircle2,
  Copy,
  Dices,
  Download,
  KeyRound,
  Printer,
  QrCode,
  ShieldAlert,
  Split,
} from "lucide-react";
import { api } from "../lib/tauri";
import {
  generatePaperBackupHtml,
  printPaperBackupHtml,
  savePaperBackupHtml,
} from "../lib/paperBackupKit";
import { useClipboardAutoClear } from "../lib/clipboard";
import { useAutoDismiss } from "../lib/useAutoDismiss";
import { useVaultSession } from "../lib/session";
import { PasswordGeneratorModal } from "../components/PasswordGeneratorModal";
import { QrCodeModal } from "../components/QrCodeModal";

export function ShamirPage() {
  const [secret, setSecret] = useState("");
  const [threshold, setThreshold] = useState(3);
  const [total, setTotal] = useState(5);
  const [shares, setShares] = useState<string[]>([]);
  const [holderNames, setHolderNames] = useState<string[]>([]);
  const [genOpen, setGenOpen] = useState(false);

  const [sharesInput, setSharesInput] = useState("");
  const [recovered, setRecovered] = useState<string | null>(null);
  const [exportedPath, setExportedPath] = useState<string | null>(null);
  const [qrShare, setQrShare] = useState<{ index: number; value: string } | null>(null);
  const [error, setError] = useState<string | null>(null);
  const { privacyBlur } = useVaultSession();

  useAutoDismiss(error, () => setError(null), 6000);
  useAutoDismiss(exportedPath, () => setExportedPath(null), 5000);

  const { copiedId, remaining, copy } = useClipboardAutoClear("key");

  const handleSplit = async (e: React.FormEvent) => {
    e.preventDefault();
    setError(null);
    setExportedPath(null);
    try {
      const out = await api.shamirSplit(secret, threshold, total);
      setShares(out);
      setHolderNames(out.map((_, i) => `Person ${i + 1}`));
    } catch (err) {
      setError(String(err));
    }
  };

  const handleCombine = async (e: React.FormEvent) => {
    e.preventDefault();
    setError(null);
    setRecovered(null);
    const lines = sharesInput
      .split(/\r?\n/)
      .map((l) => l.trim())
      .filter(Boolean);
    try {
      const res = await api.shamirCombine(lines);
      setRecovered(res);
    } catch (err) {
      setError(String(err));
    }
  };

  const handleExportShares = async () => {
    if (shares.length === 0) return;
    const dest = await save({
      title: "Export Shamir Secret Shares",
      defaultPath: `shamir-${threshold}-of-${total}-shares.txt`,
      filters: [{ name: "Text File", extensions: ["txt"] }],
    });
    if (!dest) return;
    const content = [
      `# YeCrypt Shamir's Secret Sharing (${threshold}-of-${total})`,
      `# Any ${threshold} of these ${total} shares reconstruct the original secret.`,
      "",
      ...shares.map((s, i) => `# Share ${i + 1}\n${s}\n`),
    ].join("\n");
    try {
      await api.exportChecksums(dest, content);
      setExportedPath(dest);
    } catch (err) {
      setError(String(err));
    }
  };

  const buildShamirKitHtml = () =>
    generatePaperBackupHtml({
      title: "YeCrypt Shamir Paper Backup Kit",
      subtitle: `${threshold}-of-${total} GF(2^8) Split Secret — One dedicated sheet per holder`,
      createdAt: new Date().toISOString(),
      threshold,
      total,
      sheets: shares.map((s, i) => ({
        holderLabel: holderNames[i]?.trim() || `Person ${i + 1}`,
        shareBadge: `Share ${i + 1} of ${total}`,
        secretText: s,
      })),
      instructions: [
        "Distribute one printed sheet to each designated holder. Keep each sheet in a separate physical safe.",
        `To reconstruct the secret, gather at least ${threshold} of the ${total} holders and open YeCrypt -> Sync & Sharing -> Secret Sharing.`,
        "Paste each holder's share (or scan the offline QR code) into Section 2: Reconstruct Secret from K Shares.",
        "Verify your PQC Key Vault fingerprints against the table above before decrypting any containers.",
      ],
    });

  return (
    <div className="space-y-6">
      <header>
        <h2 className="text-2xl font-bold tracking-tight text-white">
          Shamir&apos;s Secret Sharing (K-of-N)
        </h2>
        <p className="mt-1 text-sm text-zinc-400">
          Split a master passphrase or recovery key into N shares over GF(2^8), requiring any K shares to reconstruct it.
        </p>
      </header>

      {error && (
        <div className="flex items-start gap-3 rounded-2xl border border-rose-500/40 bg-rose-500/10 p-4 text-sm text-rose-200">
          <ShieldAlert className="mt-0.5 h-5 w-5 shrink-0 text-rose-400" />
          <span>{error}</span>
        </div>
      )}

      {/* 1. Split Secret */}
      <form
        onSubmit={handleSplit}
        className="space-y-4 rounded-2xl border border-zinc-800/80 bg-[#09090d] p-5 shadow-xl"
      >
        <div className="flex items-center justify-between">
          <h3 className="text-sm font-semibold uppercase tracking-wider text-zinc-300">
            1. Split Secret into Shares
          </h3>
          <button
            type="button"
            onClick={() => setGenOpen(true)}
            className="inline-flex items-center gap-1 text-xs font-medium text-cyan-400 hover:text-cyan-300"
          >
            <Dices className="h-3.5 w-3.5" />
            Generate Secret
          </button>
        </div>

        <textarea
          rows={3}
          value={secret}
          onChange={(e) => setSecret(e.target.value)}
          placeholder="Enter master passphrase, recovery seed, or secret to split..."
          className="w-full rounded-xl border border-zinc-800/80 bg-black p-3.5 font-mono text-xs text-white focus:border-cyan-500 focus:outline-none"
        />

        <div className="grid gap-4 sm:grid-cols-2">
          <div>
            <label className="mb-1.5 block text-xs font-medium text-zinc-400">
              Threshold K (required shares): {threshold}
            </label>
            <input
              type="range"
              min={2}
              max={total}
              value={threshold}
              onChange={(e) => setThreshold(Number(e.target.value))}
              className="w-full accent-cyan-400"
            />
          </div>
          <div>
            <label className="mb-1.5 block text-xs font-medium text-zinc-400">
              Total N (generated shares): {total}
            </label>
            <input
              type="range"
              min={2}
              max={15}
              value={total}
              onChange={(e) => {
                const nextN = Number(e.target.value);
                setTotal(nextN);
                if (threshold > nextN) setThreshold(nextN);
              }}
              className="w-full accent-indigo-500"
            />
          </div>
        </div>

        {shares.length > 0 && (
          <div className="space-y-2 pt-2">
            {shares.map((s, idx) => (
              <div
                key={s}
                className="flex items-center justify-between gap-3 rounded-xl border border-zinc-800/80 bg-black/80 px-3.5 py-2.5"
              >
                <div className="min-w-0 flex-1 space-y-1">
                  <div className="flex flex-wrap items-center gap-2">
                    <span className="text-[10px] font-semibold uppercase text-indigo-300">
                      Share {idx + 1} of {total}
                    </span>
                    <input
                      type="text"
                      value={holderNames[idx] ?? `Person ${idx + 1}`}
                      onChange={(e) =>
                        setHolderNames((prev) => {
                          const next = [...prev];
                          next[idx] = e.target.value;
                          return next;
                        })
                      }
                      placeholder={`Holder ${idx + 1} name`}
                      className="rounded-lg border border-zinc-800 bg-zinc-950 px-2 py-0.5 text-[11px] text-zinc-200 focus:border-cyan-500 focus:outline-none"
                    />
                  </div>
                  <p
                    className={`break-all font-mono text-xs text-cyan-300 transition-[filter] duration-150 ${
                      privacyBlur ? "blur-md select-none" : ""
                    }`}
                  >
                    {s}
                  </p>
                </div>
                <div className="flex shrink-0 items-center gap-2">
                  <button
                    type="button"
                    onClick={() => setQrShare({ index: idx + 1, value: s })}
                    className="inline-flex items-center gap-1.5 rounded-lg border border-zinc-800 bg-zinc-900 px-3 py-1.5 text-xs text-zinc-200 hover:border-cyan-500/40"
                  >
                    <QrCode className="h-3.5 w-3.5 text-indigo-400" />
                    QR
                  </button>
                  <button
                    type="button"
                    onClick={() => void copy(`share-${idx}`, s)}
                    className="inline-flex items-center gap-1.5 rounded-lg border border-zinc-800 bg-zinc-900 px-3 py-1.5 text-xs text-zinc-200 hover:bg-zinc-800"
                  >
                  {copiedId === `share-${idx}` ? (
                    <>
                      <Check className="h-3.5 w-3.5 text-emerald-400" />
                      {remaining > 0 ? `Copied (${remaining}s)` : "Copied"}
                    </>
                  ) : (
                    <>
                      <Copy className="h-3.5 w-3.5 text-cyan-400" />
                      Copy
                    </>
                  )}
                  </button>
                </div>
              </div>
            ))}
          </div>
        )}

        {exportedPath && (
          <div className="flex items-center gap-2 rounded-xl border border-emerald-500/40 bg-emerald-500/10 p-3 text-xs text-emerald-300">
            <CheckCircle2 className="h-4 w-4 shrink-0" />
            <span className="break-all font-mono">Exported: {exportedPath}</span>
          </div>
        )}

        <div className="flex flex-wrap justify-end gap-2 border-t border-zinc-800/60 pt-3">
          {shares.length > 0 && (
            <>
              <button
                type="button"
                onClick={() => void buildShamirKitHtml().then(printPaperBackupHtml)}
                className="inline-flex items-center gap-1.5 rounded-xl border border-indigo-500/40 bg-indigo-500/15 px-4 py-2 text-xs font-medium text-indigo-200 hover:bg-indigo-500/25"
              >
                <Printer className="h-3.5 w-3.5" />
                Print / PDF Kit
              </button>
              <button
                type="button"
                onClick={() =>
                  void buildShamirKitHtml().then(async (html) => {
                    const p = await savePaperBackupHtml(html, `yecrypt-shamir-${threshold}-of-${total}-kit.html`);
                    if (p) setExportedPath(p);
                  })
                }
                className="inline-flex items-center gap-1.5 rounded-xl border border-zinc-800 bg-zinc-900 px-4 py-2 text-xs font-medium text-zinc-200 hover:border-cyan-500/40"
              >
                <Download className="h-3.5 w-3.5 text-cyan-400" />
                Save HTML Kit
              </button>
              <button
                type="button"
                onClick={handleExportShares}
                className="inline-flex items-center gap-1.5 rounded-xl border border-zinc-800 bg-zinc-900 px-4 py-2 text-xs font-medium text-zinc-200 hover:border-cyan-500/40"
              >
                <Download className="h-3.5 w-3.5 text-cyan-400" />
                Export Shares (.txt)
              </button>
            </>
          )}
          <button
            type="submit"
            disabled={!secret}
            className="inline-flex items-center gap-2 rounded-xl bg-linear-to-r from-cyan-400 to-indigo-500 px-5 py-2 text-xs font-semibold text-black hover:brightness-110 disabled:opacity-40"
          >
            <Split className="h-4 w-4" />
            Split into {total} Shares ({threshold}-of-{total})
          </button>
        </div>
      </form>

      {/* 2. Reconstruct Secret */}
      <form
        onSubmit={handleCombine}
        className="space-y-4 rounded-2xl border border-zinc-800/80 bg-[#09090d] p-5 shadow-xl"
      >
        <h3 className="text-sm font-semibold uppercase tracking-wider text-zinc-300">
          2. Reconstruct Secret from K Shares
        </h3>

        <textarea
          rows={4}
          value={sharesInput}
          onChange={(e) => setSharesInput(e.target.value)}
          placeholder="Paste at least K shares (YESSS1-...), one per line..."
          className="w-full rounded-xl border border-zinc-800/80 bg-black p-3.5 font-mono text-xs text-zinc-200 focus:border-cyan-500 focus:outline-none"
        />

        {recovered !== null && (
          <div className="space-y-2 rounded-xl border border-emerald-500/40 bg-emerald-500/10 p-4">
            <div className="flex items-center justify-between">
              <span className="flex items-center gap-2 text-xs font-semibold text-emerald-300">
                <CheckCircle2 className="h-4 w-4" />
                Secret Reconstructed Successfully
              </span>
              <button
                type="button"
                onClick={() => void copy("recovered", recovered)}
                className="inline-flex items-center gap-1.5 rounded-lg border border-emerald-500/30 bg-black/50 px-3 py-1 text-xs text-emerald-200"
              >
                {copiedId === "recovered" ? (
                  <>
                    <Check className="h-3.5 w-3.5" />
                    {remaining > 0 ? `Copied (${remaining}s)` : "Copied"}
                  </>
                ) : (
                  <>
                    <Copy className="h-3.5 w-3.5" />
                    Copy
                  </>
                )}
              </button>
            </div>
            <p
              className={`break-all font-mono text-sm text-white transition-[filter] duration-150 ${
                privacyBlur ? "blur-md select-none" : ""
              }`}
            >
              {recovered}
            </p>
          </div>
        )}

        <div className="flex justify-end border-t border-zinc-800/60 pt-3">
          <button
            type="submit"
            disabled={!sharesInput.trim()}
            className="inline-flex items-center gap-2 rounded-xl border border-zinc-800 bg-zinc-900 px-5 py-2 text-xs font-semibold text-zinc-100 hover:border-cyan-500/50 disabled:opacity-40"
          >
            <KeyRound className="h-4 w-4 text-cyan-400" />
            Reconstruct Secret
          </button>
        </div>
      </form>

      <PasswordGeneratorModal
        open={genOpen}
        onClose={() => setGenOpen(false)}
        onUseSecret={(s) => setSecret(s)}
      />

      <QrCodeModal
        open={Boolean(qrShare)}
        title={qrShare ? `Shamir Share ${qrShare.index} of ${total}` : ""}
        subtitle={`Threshold: any ${threshold} of ${total} shares`}
        value={qrShare?.value ?? ""}
        onClose={() => setQrShare(null)}
      />
    </div>
  );
}
