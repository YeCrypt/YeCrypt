import { useState, type ClipboardEvent } from "react";
import jsQR from "jsqr";
import {
  AlertTriangle,
  ArrowRight,
  CheckCircle2,
  ImagePlus,
  Link2,
  QrCode,
  ShieldAlert,
} from "lucide-react";
import { api } from "../lib/tauri";

type LinkReport = Awaited<ReturnType<typeof api.inspectUrlAndRedirects>>;

export function LinkInspectorPage() {
  const [urlInput, setUrlInput] = useState("");
  const [expandRedirects, setExpandRedirects] = useState(true);
  const [qrDecoded, setQrDecoded] = useState<string | null>(null);
  const [report, setReport] = useState<LinkReport | null>(null);

  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);

  const inspectUrl = async (override?: string) => {
    const val = (override ?? urlInput).trim();
    if (!val) {
      setError("Paste a URL or upload/paste a QR Code image first.");
      return;
    }
    setBusy(true);
    setError(null);
    try {
      const rep = await api.inspectUrlAndRedirects(val, expandRedirects);
      setReport(rep);
    } catch (e) {
      setError(String(e));
    } finally {
      setBusy(false);
    }
  };

  const decodeQrFile = async (file: File) => {
    setError(null);
    setQrDecoded(null);
    try {
      const bitmap = await createImageBitmap(file);
      const canvas = document.createElement("canvas");
      canvas.width = bitmap.width;
      canvas.height = bitmap.height;
      const ctx = canvas.getContext("2d");
      if (!ctx) throw new Error("Canvas context unavailable.");
      ctx.drawImage(bitmap, 0, 0);
      const imgData = ctx.getImageData(0, 0, canvas.width, canvas.height);
      const code = jsQR(imgData.data, imgData.width, imgData.height);
      if (!code || !code.data) {
        setError("No QR Code found in this image.");
        return;
      }
      setQrDecoded(code.data);
      setUrlInput(code.data);
      await inspectUrl(code.data);
    } catch (e) {
      setError(`QR decode failed: ${String(e)}`);
    }
  };

  const handlePaste = (e: ClipboardEvent) => {
    const items = e.clipboardData?.items;
    if (!items) return;
    for (const item of items) {
      if (item.type.startsWith("image/")) {
        const f = item.getAsFile();
        if (f) {
          e.preventDefault();
          void decodeQrFile(f);
          return;
        }
      }
    }
  };

  return (
    <div className="space-y-6" onPaste={handlePaste}>
      <div>
        <h1 className="text-2xl font-bold tracking-tight text-white">
          QR Code &amp; Suspicious Link Verifier
        </h1>
        <p className="mt-1 text-sm text-zinc-400">
          Decodes QR Code images 100% locally (or inspects shortened/raw URLs), safely expands HTTP
          redirects without executing scripts, detects Punycode/homograph tricks, and checks every
          hop against your local threat datasets (YecBot Catalog, URLhaus, OpenPhish).
        </p>
      </div>

      {error && (
        <div className="rounded-xl border border-rose-500/40 bg-rose-500/10 p-3 text-sm text-rose-300">
          {error}
        </div>
      )}

      <div className="grid gap-4 lg:grid-cols-3">
        {/* QR Image Drop / Upload */}
        <label className="flex flex-col items-center justify-center gap-2 rounded-2xl border border-dashed border-zinc-700 bg-[#09090d] p-5 text-center hover:border-cyan-500/50 cursor-pointer">
          <QrCode className="h-7 w-7 text-cyan-400" />
          <div className="text-xs font-semibold text-zinc-200">
            Upload or Paste (Ctrl+V) QR Image
          </div>
          <div className="text-[11px] text-zinc-500">PNG, JPEG, WebP — decoded offline</div>
          <input
            type="file"
            accept="image/*"
            className="hidden"
            onChange={(e) => {
              const f = e.target.files?.[0];
              if (f) void decodeQrFile(f);
            }}
          />
          <span className="inline-flex items-center gap-1 rounded-lg border border-zinc-800 bg-zinc-900 px-2.5 py-1 text-[11px] text-zinc-300">
            <ImagePlus className="h-3 w-3 text-cyan-400" /> Choose Image
          </span>
        </label>

        {/* URL Input */}
        <section className="rounded-2xl border border-zinc-800/80 bg-[#09090d] p-4 space-y-3 lg:col-span-2">
          <label className="block text-xs font-semibold uppercase tracking-wider text-zinc-400">
            URL or Decoded QR Payload
          </label>
          <div className="flex flex-wrap gap-2">
            <input
              type="text"
              value={urlInput}
              onChange={(e) => setUrlInput(e.target.value)}
              placeholder="https://bit.ly/... or any suspicious link / QR payload"
              className="flex-1 min-w-220px rounded-xl border border-zinc-800 bg-zinc-950 px-3 py-2 font-mono text-xs text-zinc-100 focus:border-cyan-500/50 focus:outline-none"
            />
            <button
              type="button"
              disabled={busy}
              onClick={() => void inspectUrl()}
              className="inline-flex items-center gap-1.5 rounded-xl bg-cyan-500 px-4 py-2 text-xs font-semibold text-zinc-950 hover:bg-cyan-400 disabled:opacity-50 cursor-pointer"
            >
              <Link2 className="h-3.5 w-3.5" />
              {busy ? "Inspecting..." : "Verify Link"}
            </button>
          </div>

          <div className="flex flex-wrap items-center justify-between gap-2 text-xs text-zinc-300">
            <label className="inline-flex items-center gap-2 cursor-pointer">
              <input
                type="checkbox"
                checked={expandRedirects}
                onChange={(e) => setExpandRedirects(e.target.checked)}
                className="accent-cyan-500"
              />
              Expand shortened URLs &amp; HTTP redirects (HEAD/GET without JS)
            </label>
            {qrDecoded && (
              <span className="font-mono text-[11px] text-cyan-300">
                QR decoded locally
              </span>
            )}
          </div>
        </section>
      </div>

      {report && (
        <div className="space-y-4">
          <div
            className={`rounded-2xl border p-4 text-xs space-y-2 ${
              report.riskLevel === "malicious"
                ? "border-rose-500/50 bg-rose-500/15 text-rose-100"
                : report.riskLevel === "suspicious"
                  ? "border-amber-500/40 bg-amber-500/10 text-amber-100"
                  : "border-emerald-500/40 bg-emerald-500/10 text-emerald-100"
            }`}
          >
            <div className="flex flex-wrap items-center justify-between gap-2">
              <span className="inline-flex items-center gap-2 text-sm font-bold">
                {report.riskLevel === "malicious" ? (
                  <ShieldAlert className="h-5 w-5 text-rose-400" />
                ) : report.riskLevel === "suspicious" ? (
                  <AlertTriangle className="h-5 w-5 text-amber-400" />
                ) : (
                  <CheckCircle2 className="h-5 w-5 text-emerald-400" />
                )}
                {report.riskLevel === "malicious"
                  ? "MALICIOUS DESTINATION DETECTED"
                  : report.riskLevel === "suspicious"
                    ? "SUSPICIOUS HEURISTICS DETECTED"
                    : "NO THREAT MATCHES FOUND"}
              </span>
              <span className="font-mono text-[11px]">
                Checked against {report.datasetEntries.toLocaleString()} threat rules ·{" "}
                {report.hopCount} hop(s)
              </span>
            </div>

            <div className="font-mono text-xs break-all">
              Final Destination: <strong>{report.finalUrl}</strong>
            </div>

            {report.threatMatches.map((m, i) => (
              <div key={i} className="font-semibold text-rose-200">
                • {m}
              </div>
            ))}
            {report.warnings.map((w, i) => (
              <div key={i} className="text-amber-200">
                • {w}
              </div>
            ))}
          </div>

          <section className="rounded-2xl border border-zinc-800/80 bg-[#09090d] p-4 space-y-2.5">
            <h2 className="text-xs font-semibold uppercase tracking-wider text-zinc-400">
              Redirect Chain ({report.hops.length} hop{report.hops.length > 1 ? "s" : ""})
            </h2>
            <div className="space-y-2">
              {report.hops.map((h) => (
                <div
                  key={h.step}
                  className={`flex flex-wrap items-center justify-between gap-2 rounded-xl border px-3 py-2 text-xs ${
                    h.threatMatch
                      ? "border-rose-500/40 bg-rose-500/10"
                      : "border-zinc-800/70 bg-zinc-950"
                  }`}
                >
                  <div className="flex items-center gap-2 min-w-0">
                    <span className="rounded bg-zinc-900 px-1.5 py-0.5 font-mono text-[10px] text-zinc-400">
                      #{h.step} {h.statusCode ? `HTTP ${h.statusCode}` : "Static"}
                    </span>
                    <ArrowRight className="h-3 w-3 text-zinc-600 shrink-0" />
                    <span className="truncate font-mono text-zinc-200">{h.url}</span>
                  </div>
                  {h.threatMatch ? (
                    <span className="rounded bg-rose-500/20 px-2 py-0.5 text-[10px] font-semibold text-rose-300">
                      {h.threatMatch}
                    </span>
                  ) : (
                    <span className="font-mono text-[10px] text-zinc-500">{h.host}</span>
                  )}
                </div>
              ))}
            </div>
          </section>
        </div>
      )}
    </div>
  );
}
