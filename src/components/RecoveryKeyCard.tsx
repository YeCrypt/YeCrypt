import { useEffect, useState } from "react";
import QRCode from "qrcode";
import { AlertTriangle, LifeBuoy, Loader2, Printer, ShieldOff } from "lucide-react";
import Select from "./Select";
import { api } from "../lib/tauri";
import type { LockConfigPublic, RecoveryBundle } from "../types/crypto";

interface Props {
  lockCfg: LockConfigPublic;
  onChange: (cfg: LockConfigPublic) => void;
}

interface Sheet {
  title: string;
  text: string;
  qr: string;
}

const esc = (s: string) =>
  s.replace(/[&<>"']/g, (c) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" })[c]!);

/** Prints through a throw-away iframe so only the recovery sheet(s) reach the printer. */
function printSheets(sheets: Sheet[], createdAt: string) {
  const pages = sheets
    .map(
      (s) => `<section>
<h1>YeCrypt Recovery ${esc(s.title)}</h1>
<p>Resets the Master Lock passphrase if you forget it. Created ${esc(new Date(createdAt).toLocaleString())}.</p>
<img src="${s.qr}" alt="QR code" />
<pre>${esc(s.text)}</pre>
<p class="warn">Store this sheet somewhere safe and private (a safe, a sealed envelope). Anyone who has it
${sheets.length > 1 ? "together with enough other shares " : ""}can reset your lock. Do not photograph it or keep it on this computer.</p>
</section>`
    )
    .join("");
  const frame = document.createElement("iframe");
  frame.style.cssText = "position:fixed;width:0;height:0;border:0;visibility:hidden";
  frame.srcdoc = `<!doctype html><html><head><meta charset="utf-8"><style>
body{font-family:system-ui,sans-serif;color:#000;margin:0}
section{page-break-after:always;padding:36px;max-width:560px;margin:0 auto}
img{width:260px;height:260px;display:block;margin:18px 0}
pre{font:600 15px/1.6 ui-monospace,Consolas,monospace;white-space:pre-wrap;word-break:break-all}
.warn{border:1px solid #000;padding:10px;font-size:12px}
</style></head><body>${pages}</body></html>`;
  frame.onload = () => {
    frame.contentWindow?.focus();
    frame.contentWindow?.print();
    window.setTimeout(() => frame.remove(), 60_000);
  };
  document.body.appendChild(frame);
}

export function RecoveryKeyCard({ lockCfg, onChange }: Props) {
  const [passphrase, setPassphrase] = useState("");
  const [split, setSplit] = useState(false);
  const [threshold, setThreshold] = useState(2);
  const [total, setTotal] = useState(3);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [bundle, setBundle] = useState<RecoveryBundle | null>(null);
  const [sheets, setSheets] = useState<Sheet[]>([]);

  // The key is shown once; drop it on panic or when leaving the page.
  useEffect(() => {
    const wipe = () => {
      setBundle(null);
      setSheets([]);
      setPassphrase("");
    };
    window.addEventListener("yecrypt://panic", wipe);
    return () => {
      window.removeEventListener("yecrypt://panic", wipe);
      wipe();
    };
  }, []);

  const generate = async () => {
    setError(null);
    setBusy(true);
    try {
      const b = await api.generateRecoveryKey(
        passphrase,
        split ? threshold : null,
        split ? total : null
      );
      const qr = (text: string) =>
        QRCode.toDataURL(text, { errorCorrectionLevel: "M", margin: 2, width: 360 });
      const list: Sheet[] =
        b.shares.length > 0
          ? await Promise.all(
              b.shares.map(async (share, i) => ({
                title: `share ${i + 1} of ${b.shares.length} (any ${b.threshold} recover)`,
                text: share,
                qr: await qr(share),
              }))
            )
          : [{ title: "key", text: b.key, qr: await qr(b.qrPayload) }];
      setSheets(list);
      setBundle(b);
      onChange(b.lock);
      setPassphrase("");
    } catch (err) {
      setError(String(err));
    } finally {
      setBusy(false);
    }
  };

  const revoke = async () => {
    setError(null);
    setBusy(true);
    try {
      onChange(await api.revokeRecoveryKey(passphrase));
      setBundle(null);
      setSheets([]);
      setPassphrase("");
    } catch (err) {
      setError(String(err));
    } finally {
      setBusy(false);
    }
  };

  const inputClass =
    "w-full rounded-xl border border-zinc-800/80 bg-black px-3 py-2 text-xs text-white focus:border-cyan-500 focus:outline-none";

  return (
    <section className="space-y-4 rounded-2xl border border-zinc-800/80 bg-[#09090d] p-5 shadow-xl">
      <div className="flex items-center gap-3">
        <div className="flex h-10 w-10 items-center justify-center rounded-xl bg-cyan-500/10 text-cyan-400">
          <LifeBuoy className="h-5 w-5" />
        </div>
        <div>
          <h3 className="text-sm font-semibold text-white">Recovery Key</h3>
          <p className="text-xs text-zinc-400">
            A printable code or QR that resets the Master Lock passphrase if you forget it. Optionally
            split it with Shamir so several people or places must agree.
          </p>
        </div>
      </div>

      {!lockCfg.enabled ? (
        <p className="text-xs text-zinc-500">Enable the Master Lock above to create a recovery key.</p>
      ) : (
        <>
          <p className="text-xs text-zinc-400">
            {lockCfg.hasRecovery
              ? `A recovery key exists (created ${new Date(lockCfg.recoveryCreatedAt ?? "").toLocaleDateString()}). Generating a new one replaces it.`
              : "No recovery key yet. Without one, a forgotten passphrase cannot be reset."}
          </p>

          {error && (
            <div className="flex items-start gap-2 rounded-xl border border-rose-500/30 bg-rose-500/10 px-3.5 py-2.5 text-xs text-rose-200">
              <AlertTriangle className="mt-0.5 h-3.5 w-3.5 shrink-0" />
              <span>{error}</span>
            </div>
          )}

          {!bundle && (
            <div className="space-y-3">
              <div className="grid gap-3 sm:grid-cols-2">
                <div>
                  <label className="mb-1.5 block text-xs font-medium text-zinc-400">Current Master Lock passphrase</label>
                  <input
                    type="password"
                    value={passphrase}
                    onChange={(e) => setPassphrase(e.target.value)}
                    placeholder="Required to create or revoke..."
                    className={inputClass}
                  />
                </div>
                <div>
                  <label className="mb-1.5 block text-xs font-medium text-zinc-400">Format</label>
                  <Select
                    value={split ? "split" : "single"}
                    onChange={(e) => setSplit(e.target.value === "split")}
                    className={inputClass}
                  >
                    <option value="single">One printable key + QR</option>
                    <option value="split">Split into Shamir shares</option>
                  </Select>
                </div>
              </div>
              {split && (
                <div className="grid max-w-md grid-cols-2 gap-3">
                  <div>
                    <label className="mb-1.5 block text-xs font-medium text-zinc-400">Shares needed (K)</label>
                    <input type="number" min={2} max={total} value={threshold} onChange={(e) => setThreshold(Number(e.target.value))} className={inputClass} />
                  </div>
                  <div>
                    <label className="mb-1.5 block text-xs font-medium text-zinc-400">Shares created (N)</label>
                    <input type="number" min={2} max={10} value={total} onChange={(e) => setTotal(Number(e.target.value))} className={inputClass} />
                  </div>
                </div>
              )}
              <div className="flex flex-wrap gap-2">
                <button
                  type="button"
                  onClick={() => void generate()}
                  disabled={busy || !passphrase}
                  className="inline-flex items-center gap-2 rounded-xl bg-linear-to-r from-cyan-500 to-indigo-500 px-4 py-2.5 text-xs font-semibold text-white shadow-lg transition hover:brightness-110 disabled:opacity-50"
                >
                  {busy ? <Loader2 className="h-4 w-4 animate-spin" /> : <LifeBuoy className="h-4 w-4" />}
                  {lockCfg.hasRecovery ? "Generate new recovery key" : "Generate recovery key"}
                </button>
                {lockCfg.hasRecovery && (
                  <button
                    type="button"
                    onClick={() => void revoke()}
                    disabled={busy || !passphrase}
                    className="inline-flex items-center gap-2 rounded-xl border border-rose-500/40 bg-rose-500/10 px-4 py-2.5 text-xs font-semibold text-rose-300 transition hover:bg-rose-500/20 disabled:opacity-50"
                  >
                    <ShieldOff className="h-4 w-4" /> Revoke
                  </button>
                )}
              </div>
            </div>
          )}

          {bundle && (
            <div className="space-y-4 rounded-xl border border-amber-500/30 bg-amber-500/5 p-4">
              <p className="flex items-start gap-2 text-xs font-medium text-amber-200">
                <AlertTriangle className="mt-0.5 h-3.5 w-3.5 shrink-0" />
                This is the only time it is shown. YeCrypt keeps just a hash. Print it now and store it
                offline; it works once.
              </p>
              <div className="grid gap-4 sm:grid-cols-2">
                {sheets.map((s) => (
                  <div key={s.title} className="space-y-2 rounded-xl border border-zinc-800 bg-black/60 p-3">
                    <p className="text-[11px] font-semibold uppercase tracking-wider text-zinc-400">{s.title}</p>
                    <img src={s.qr} alt="Recovery QR code" className="mx-auto h-44 w-44 rounded-lg bg-white p-1.5" />
                    <p className="break-all font-mono text-[11px] leading-relaxed text-zinc-200">{s.text}</p>
                  </div>
                ))}
              </div>
              <div className="flex flex-wrap gap-2">
                <button
                  type="button"
                  onClick={() => printSheets(sheets, bundle.createdAt)}
                  className="inline-flex items-center gap-2 rounded-xl bg-linear-to-r from-cyan-500 to-indigo-500 px-4 py-2.5 text-xs font-semibold text-white shadow-lg transition hover:brightness-110"
                >
                  <Printer className="h-4 w-4" /> Print {sheets.length > 1 ? "all shares" : "sheet"}
                </button>
                <button
                  type="button"
                  onClick={() => {
                    setBundle(null);
                    setSheets([]);
                  }}
                  className="rounded-xl border border-zinc-800 bg-zinc-900 px-4 py-2.5 text-xs font-semibold text-zinc-200 transition hover:border-cyan-500/40"
                >
                  I stored it safely, hide
                </button>
              </div>
            </div>
          )}
        </>
      )}
    </section>
  );
}
