import { useEffect } from "react";
import { Check, Copy, Eye, FileText, Image, ShieldCheck, X } from "lucide-react";
import { useClipboardAutoClear } from "../lib/clipboard";
import { useVaultSession } from "../lib/session";
import { formatBytes } from "../lib/tauri";
import type { InMemoryPreviewResult } from "../types/crypto";

interface SecureViewerModalProps {
  preview: InMemoryPreviewResult | null;
  onClose: () => void;
}

export function SecureViewerModal({ preview, onClose }: SecureViewerModalProps) {
  const { copiedId, remaining, copy } = useClipboardAutoClear("note");
  const { privacyBlur } = useVaultSession();

  useEffect(() => {
    if (!preview) return;
    const onKey = (e: KeyboardEvent) => {
      if (e.key === "Escape") onClose();
    };
    const onPanic = () => onClose();
    window.addEventListener("keydown", onKey);
    window.addEventListener("yecrypt://panic", onPanic);
    return () => {
      window.removeEventListener("keydown", onKey);
      window.removeEventListener("yecrypt://panic", onPanic);
    };
  }, [preview, onClose]);

  if (!preview) return null;

  const dataUrl =
    preview.dataB64 && preview.previewKind !== "text"
      ? `data:${preview.mimeType};base64,${preview.dataB64}`
      : null;

  return (
    <div
      className="fixed inset-0 z-50 flex items-center justify-center bg-black/85 p-4 backdrop-blur-md"
      onClick={onClose}
    >
      <div
        className="flex max-h-[90vh] w-full max-w-4xl flex-col overflow-hidden rounded-2xl border border-cyan-500/30 bg-[#09090d] shadow-2xl"
        onClick={(e) => e.stopPropagation()}
      >
        {/* Header */}
        <div className="flex flex-wrap items-center justify-between gap-3 border-b border-zinc-800/80 px-5 py-3.5">
          <div className="flex min-w-0 items-center gap-3">
            <div className="flex h-9 w-9 shrink-0 items-center justify-center rounded-xl bg-cyan-500/10 text-cyan-400">
              {preview.previewKind === "image" ? (
                <Image className="h-4 w-4" />
              ) : preview.previewKind === "pdf" ? (
                <FileText className="h-4 w-4" />
              ) : (
                <Eye className="h-4 w-4" />
              )}
            </div>
            <div className="min-w-0">
              <p className="truncate text-sm font-semibold text-white">
                {preview.originalName}
              </p>
              <p className="flex items-center gap-2 text-[11px] text-zinc-400">
                <span>{preview.mimeType}</span>
                <span>&bull;</span>
                <span>{formatBytes(preview.byteSize)}</span>
              </p>
            </div>
          </div>

          <div className="flex items-center gap-2">
            <span className="hidden items-center gap-1.5 rounded-full border border-emerald-500/30 bg-emerald-500/10 px-2.5 py-1 text-[10px] font-semibold text-emerald-300 sm:inline-flex">
              <ShieldCheck className="h-3 w-3" />
              In-Memory Only · Zero Disk Writes
            </span>
            {preview.previewKind === "text" && preview.textContent !== null && (
              <button
                type="button"
                onClick={() => void copy("preview-text", preview.textContent!)}
                className="inline-flex items-center gap-1.5 rounded-xl border border-zinc-800 bg-zinc-900 px-3 py-1.5 text-xs text-zinc-200 hover:border-cyan-500/40"
              >
                {copiedId === "preview-text" ? (
                  <>
                    <Check className="h-3.5 w-3.5 text-emerald-400" />
                    <span>{remaining > 0 ? `Copied (${remaining}s)` : "Copied"}</span>
                  </>
                ) : (
                  <>
                    <Copy className="h-3.5 w-3.5 text-cyan-400" />
                    <span>Copy</span>
                  </>
                )}
              </button>
            )}
            <button
              type="button"
              onClick={onClose}
              className="rounded-xl border border-zinc-800 bg-zinc-900 p-1.5 text-zinc-400 hover:text-white"
              title="Close (Esc)"
            >
              <X className="h-4 w-4" />
            </button>
          </div>
        </div>

        {/* Body */}
        <div
          className={`flex-1 overflow-auto bg-black/70 p-4 transition-[filter] duration-150 ${
            privacyBlur ? "blur-lg select-none" : ""
          }`}
        >
          {preview.previewKind === "image" && dataUrl && (
            <div className="flex items-center justify-center">
              <img
                src={dataUrl}
                alt={preview.originalName}
                className="max-h-[72vh] rounded-xl border border-zinc-800 object-contain"
              />
            </div>
          )}

          {preview.previewKind === "pdf" && dataUrl && (
            <iframe
              src={dataUrl}
              title={preview.originalName}
              className="h-[72vh] w-full rounded-xl border border-zinc-800 bg-white"
            />
          )}

          {preview.previewKind === "text" && (
            <pre className="whitespace-pre-wrap wrap-break-word rounded-xl border border-zinc-800/80 bg-[#050508] p-4 font-mono text-xs leading-relaxed text-zinc-200">
              {preview.textContent ?? ""}
            </pre>
          )}
        </div>
      </div>
    </div>
  );
}
