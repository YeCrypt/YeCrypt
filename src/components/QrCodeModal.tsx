import { useEffect, useState } from "react";
import { save } from "@tauri-apps/plugin-dialog";
import QRCode from "qrcode";
import { Check, Copy, Download, Eye, EyeOff, QrCode, ShieldAlert, X } from "lucide-react";
import { useClipboardAutoClear } from "../lib/clipboard";
import { api } from "../lib/tauri";
import { useAutoDismiss } from "../lib/useAutoDismiss";

interface QrCodeModalProps {
  open: boolean;
  title: string;
  subtitle?: string;
  value: string;
  onClose: () => void;
}

export function QrCodeModal({
  open,
  title,
  subtitle,
  value,
  onClose,
}: QrCodeModalProps) {
  const [dataUrl, setDataUrl] = useState<string | null>(null);
  const [revealText, setRevealText] = useState(false);
  const [savedNotice, setSavedNotice] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const { copiedId, remaining, copy } = useClipboardAutoClear("key");

  useEffect(() => {
    if (!open) {
      setRevealText(false);
      setSavedNotice(false);
    }
  }, [open]);

  const handleSavePng = async () => {
    if (!dataUrl) return;
    setError(null);
    const dest = await save({
      title: "Save QR Code PNG",
      defaultPath: "yecrypt-qr.png",
      filters: [{ name: "PNG Image", extensions: ["png"] }],
    });
    if (!dest) return;
    try {
      await api.saveBase64Png(dest, dataUrl);
      setSavedNotice(true);
      window.setTimeout(() => setSavedNotice(false), 3000);
    } catch (err) {
      setError(String(err));
    }
  };

  useAutoDismiss(error, () => setError(null), 6000);

  useEffect(() => {
    if (!open || !value) return;
    setError(null);
    const ecLevel = value.length > 1400 ? "L" : "M";
    QRCode.toDataURL(value, {
      errorCorrectionLevel: ecLevel,
      margin: 3,
      width: 340,
      color: {
        dark: "#000000",
        light: "#ffffff",
      },
    })
      .then(setDataUrl)
      .catch((err) => {
        setDataUrl(null);
        setError(String(err));
      });
  }, [open, value]);

  useEffect(() => {
    if (!open) return;
    const onKeyDown = (e: KeyboardEvent) => {
      if (e.key === "Escape") onClose();
    };
    window.addEventListener("keydown", onKeyDown);
    return () => window.removeEventListener("keydown", onKeyDown);
  }, [open, onClose]);

  if (!open) return null;

  return (
    <div
      className="fixed inset-0 z-50 flex items-center justify-center bg-black/80 p-4 backdrop-blur-sm"
      onClick={onClose}
    >
      <div
        role="dialog"
        aria-modal="true"
        className="w-full max-w-md space-y-4 rounded-2xl border border-zinc-800 bg-[#09090d] p-6 shadow-2xl"
        onClick={(e) => e.stopPropagation()}
      >
        <div className="flex items-start justify-between gap-3">
          <div className="flex min-w-0 flex-1 items-start gap-3">
            <div className="flex h-10 w-10 shrink-0 items-center justify-center rounded-xl bg-cyan-500/10 text-cyan-400">
              <QrCode className="h-5 w-5" />
            </div>
            <div className="min-w-0 flex-1">
              <h3 className="truncate text-base font-semibold text-white">{title}</h3>
              {subtitle && (
                <p className="mt-0.5 text-xs leading-relaxed text-zinc-400">
                  {subtitle}
                </p>
              )}
            </div>
          </div>
          <button
            type="button"
            onClick={onClose}
            className="shrink-0 rounded-lg p-1 text-zinc-500 hover:bg-zinc-900 hover:text-zinc-200"
          >
            <X className="h-4 w-4" />
          </button>
        </div>

        <div className="flex flex-col items-center justify-center rounded-2xl border border-zinc-800/80 bg-black p-5">
          {error ? (
            <div className="flex items-center gap-2 text-xs text-rose-300">
              <ShieldAlert className="h-4 w-4 shrink-0" />
              <span>{error}</span>
            </div>
          ) : dataUrl ? (
            <div className="rounded-2xl bg-white p-3 shadow-xl">
              <img
                src={dataUrl}
                alt={title}
                className="h-52 w-52 select-none object-contain"
              />
            </div>
          ) : (
            <div className="flex h-56 w-56 items-center justify-center text-xs text-zinc-500">
              Generating QR Code...
            </div>
          )}
          <p className="mt-3 text-center font-mono text-[11px] text-zinc-500">
            {value.length} characters &bull; 100% offline transfer
          </p>
          {revealText && (
            <p className="mt-2 w-full rounded-xl border border-zinc-800 bg-[#09090d] px-3 py-2 text-center font-mono text-xs break-all text-cyan-300 select-all">
              {value}
            </p>
          )}
        </div>

        <div className="flex flex-wrap items-center justify-between gap-2 border-t border-zinc-800/60 pt-3">
          <div className="flex items-center gap-2">
            <button
              type="button"
              onClick={() => setRevealText((v) => !v)}
              className="inline-flex items-center gap-1.5 rounded-xl border border-zinc-800 bg-zinc-900 px-3 py-2 text-xs font-medium text-zinc-300 hover:bg-zinc-800"
            >
              {revealText ? (
                <>
                  <EyeOff className="h-3.5 w-3.5 text-zinc-400" />
                  Hide
                </>
              ) : (
                <>
                  <Eye className="h-3.5 w-3.5 text-zinc-400" />
                  Reveal
                </>
              )}
            </button>
            {dataUrl && (
              <button
                type="button"
                onClick={() => void handleSavePng()}
                className="inline-flex items-center gap-1.5 rounded-xl border border-zinc-800 bg-zinc-900 px-3 py-2 text-xs font-medium text-zinc-300 hover:bg-zinc-800"
              >
                {savedNotice ? (
                  <>
                    <Check className="h-3.5 w-3.5 text-emerald-400" />
                    Saved
                  </>
                ) : (
                  <>
                    <Download className="h-3.5 w-3.5 text-cyan-400" />
                    Save PNG
                  </>
                )}
              </button>
            )}
          </div>

          <div className="flex items-center gap-2">
            <button
              type="button"
              onClick={() => void copy("qr-val", value)}
              className="inline-flex items-center gap-1.5 rounded-xl border border-zinc-800 bg-zinc-900 px-3.5 py-2 text-xs font-medium text-zinc-200 hover:bg-zinc-800"
            >
              {copiedId === "qr-val" ? (
                <>
                  <Check className="h-3.5 w-3.5 text-emerald-400" />
                  {remaining > 0 ? `Copied (${remaining}s)` : "Copied"}
                </>
              ) : (
                <>
                  <Copy className="h-3.5 w-3.5 text-cyan-400" />
                  Copy Text
                </>
              )}
            </button>
            <button
              type="button"
              onClick={onClose}
              className="rounded-xl bg-linear-to-r from-cyan-400 to-indigo-500 px-4 py-2 text-xs font-semibold text-black hover:brightness-110"
            >
              Close
            </button>
          </div>
        </div>
      </div>
    </div>
  );
}
