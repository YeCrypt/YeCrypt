import { useState } from "react";
import { open, save } from "@tauri-apps/plugin-dialog";
import {
  CheckCircle2,
  EyeOff,
  FileArchive,
  FileAudio,
  Image as ImageIcon,
  ShieldAlert,
  Upload,
} from "lucide-react";
import { useTauriDrop } from "../hooks/useTauriDrop";
import { api, formatBytes } from "../lib/tauri";
import { useAutoDismiss } from "../lib/useAutoDismiss";
import type {
  PathInfo,
  StegoCapacityReport,
  StegoEmbedResult,
  StegoExtractResult,
} from "../types/crypto";

export function StegoPage() {
  const [mode, setMode] = useState<"embed" | "extract">("embed");

  // Embed state
  const [carrierPath, setCarrierPath] = useState("");
  const [capacity, setCapacity] = useState<StegoCapacityReport | null>(null);
  const [payloadInfo, setPayloadInfo] = useState<PathInfo | null>(null);
  const [embedResult, setEmbedResult] = useState<StegoEmbedResult | null>(null);

  // Extract state
  const [stegoCarrierPath, setStegoCarrierPath] = useState("");
  const [extractResult, setExtractResult] = useState<StegoExtractResult | null>(null);

  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);

  useAutoDismiss(error, () => setError(null), 6000);

  const loadCarrier = async (path: string) => {
    setError(null);
    setEmbedResult(null);
    try {
      const cap = await api.stegoCapacity(path);
      setCarrierPath(path);
      setCapacity(cap);
    } catch (err) {
      setError(String(err));
    }
  };

  const loadPayload = async (path: string) => {
    setError(null);
    setEmbedResult(null);
    try {
      const info = await api.getPathInfo(path);
      if (info.isDir) {
        setError("Encrypt folders into a .yec binary first before hiding inside a carrier.");
        return;
      }
      setPayloadInfo(info);
    } catch (err) {
      setError(String(err));
    }
  };

  const isDragging = useTauriDrop((paths) => {
    const p = paths[0];
    if (!p) return;
    if (mode === "extract") {
      setStegoCarrierPath(p);
      setExtractResult(null);
      return;
    }
    const lower = p.toLowerCase();
    if (
      lower.endsWith(".png") ||
      lower.endsWith(".jpg") ||
      lower.endsWith(".jpeg") ||
      lower.endsWith(".webp") ||
      lower.endsWith(".wav")
    ) {
      void loadCarrier(p);
    } else {
      void loadPayload(p);
    }
  });

  const handleBrowseCarrier = async () => {
    const selected = await open({
      multiple: false,
      title: "Select Cover Image or WAV Audio",
      filters: [
        {
          name: "Cover Media",
          extensions: ["png", "jpg", "jpeg", "webp", "wav"],
        },
      ],
    });
    if (selected && !Array.isArray(selected)) {
      if (mode === "embed") {
        await loadCarrier(selected);
      } else {
        setStegoCarrierPath(selected);
        setExtractResult(null);
      }
    }
  };

  const handleBrowsePayload = async () => {
    const selected = await open({
      multiple: false,
      title: "Select .yec / Binary Payload to Hide",
    });
    if (selected && !Array.isArray(selected)) {
      await loadPayload(selected);
    }
  };

  const handleEmbed = async () => {
    if (!carrierPath || !payloadInfo) return;
    setError(null);
    setEmbedResult(null);
    const isWav = carrierPath.toLowerCase().endsWith(".wav");
    const dest = await save({
      title: "Save Stego Carrier",
      defaultPath: isWav ? "stego-audio.wav" : "stego-image.png",
      filters: [
        isWav
          ? { name: "WAV Audio", extensions: ["wav"] }
          : { name: "Lossless PNG", extensions: ["png"] },
      ],
    });
    if (!dest) return;
    setBusy(true);
    try {
      const res = await api.stegoEmbed(carrierPath, payloadInfo.path, dest);
      setEmbedResult(res);
    } catch (err) {
      setError(String(err));
    } finally {
      setBusy(false);
    }
  };

  const handleExtract = async () => {
    if (!stegoCarrierPath) return;
    setError(null);
    setExtractResult(null);
    const dest = await save({
      title: "Save Extracted Binary",
      defaultPath: "extracted.yec",
    });
    if (!dest) return;
    setBusy(true);
    try {
      const res = await api.stegoExtract(stegoCarrierPath, dest);
      setExtractResult(res);
    } catch (err) {
      setError(String(err));
    } finally {
      setBusy(false);
    }
  };

  const usagePct =
    capacity && payloadInfo && capacity.capacityBytes > 0
      ? Math.min(100, Math.round((payloadInfo.size / capacity.capacityBytes) * 100))
      : 0;
  const overCapacity =
    Boolean(capacity && payloadInfo && payloadInfo.size > capacity.capacityBytes);

  return (
    <div className="space-y-6">
      <header className="flex flex-wrap items-start justify-between gap-4">
        <div>
          <h2 className="flex items-center gap-2.5 text-2xl font-bold tracking-tight text-white">
            <EyeOff className="h-6 w-6 text-cyan-400" />
            <span>Post-Quantum Steganography</span>
          </h2>
          <p className="mt-1 text-sm text-zinc-400">
            Hide encrypted <code className="text-cyan-400">.yec</code> binaries inside ordinary PNG images or 16-bit WAV audio using LSB embedding.
          </p>
        </div>

        <div className="flex rounded-xl border border-zinc-800 bg-[#09090d] p-1">
          <button
            type="button"
            onClick={() => setMode("embed")}
            className={`rounded-lg px-3.5 py-1.5 text-xs font-semibold transition ${
              mode === "embed"
                ? "bg-cyan-500/15 text-cyan-300"
                : "text-zinc-400 hover:text-zinc-200"
            }`}
          >
            Hide (.yec → Media)
          </button>
          <button
            type="button"
            onClick={() => setMode("extract")}
            className={`rounded-lg px-3.5 py-1.5 text-xs font-semibold transition ${
              mode === "extract"
                ? "bg-indigo-500/15 text-indigo-300"
                : "text-zinc-400 hover:text-zinc-200"
            }`}
          >
            Extract (Media → .yec)
          </button>
        </div>
      </header>

      {error && (
        <div className="flex items-start gap-3 rounded-2xl border border-rose-500/40 bg-rose-500/10 p-4 text-sm text-rose-200">
          <ShieldAlert className="mt-0.5 h-5 w-5 shrink-0 text-rose-400" />
          <span>{error}</span>
        </div>
      )}

      {mode === "embed" ? (
        <section
          className={`space-y-5 rounded-2xl border bg-[#09090d] p-5 shadow-xl transition ${
            isDragging ? "border-cyan-400 bg-cyan-500/5" : "border-zinc-800/80"
          }`}
        >
          <div className="grid gap-4 md:grid-cols-2">
            {/* Carrier Picker */}
            <div className="space-y-3 rounded-xl border border-zinc-800/80 bg-black/60 p-4">
              <div className="flex items-center justify-between">
                <span className="text-xs font-semibold uppercase tracking-wider text-zinc-400">
                  1. Cover Media (PNG / JPG / WebP / WAV)
                </span>
                <div className="flex items-center gap-1.5 text-cyan-400">
                  <ImageIcon className="h-4 w-4" />
                  <FileAudio className="h-4 w-4" />
                </div>
              </div>
              <p className="truncate font-mono text-xs text-zinc-300">
                {carrierPath || "No cover media selected (or drag & drop)"}
              </p>
              {capacity && (
                <div className="rounded-lg border border-zinc-800 bg-[#09090d] px-3 py-2 text-xs text-zinc-400">
                  <p className="font-medium text-cyan-300">{capacity.carrierKind}</p>
                  <p className="mt-0.5">
                    Max hidden capacity:{" "}
                    <strong className="font-mono text-white">
                      {formatBytes(capacity.capacityBytes)}
                    </strong>
                  </p>
                </div>
              )}
              <div className="flex justify-end pt-1">
                <button
                  type="button"
                  onClick={() => void handleBrowseCarrier()}
                  className="rounded-xl border border-zinc-800 bg-zinc-900 px-3.5 py-2 text-xs font-medium text-zinc-200 hover:border-cyan-400/50 hover:text-cyan-300"
                >
                  Select Cover Media
                </button>
              </div>
            </div>

            {/* Payload Picker */}
            <div className="space-y-3 rounded-xl border border-zinc-800/80 bg-black/60 p-4">
              <div className="flex items-center justify-between">
                <span className="text-xs font-semibold uppercase tracking-wider text-zinc-400">
                  2. Secret Payload (.yec / Binary)
                </span>
                <FileArchive className="h-4 w-4 text-indigo-400" />
              </div>
              <p className="truncate font-mono text-xs text-zinc-300">
                {payloadInfo
                  ? `${payloadInfo.name} (${formatBytes(payloadInfo.size)})`
                  : "No payload selected (or drag & drop)"}
              </p>
              {capacity && payloadInfo && (
                <div className="space-y-1.5">
                  <div className="flex justify-between text-[11px]">
                    <span className={overCapacity ? "text-rose-400" : "text-zinc-400"}>
                      {overCapacity ? "Payload exceeds cover capacity!" : "Capacity used"}
                    </span>
                    <span className="font-mono text-zinc-300">{usagePct}%</span>
                  </div>
                  <div className="h-1.5 overflow-hidden rounded-full bg-zinc-800">
                    <div
                      className={`h-full transition-all ${
                        overCapacity ? "bg-rose-500" : "bg-cyan-400"
                      }`}
                      style={{ width: `${usagePct}%` }}
                    />
                  </div>
                </div>
              )}
              <div className="flex justify-end pt-1">
                <button
                  type="button"
                  onClick={() => void handleBrowsePayload()}
                  className="rounded-xl border border-zinc-800 bg-zinc-900 px-3.5 py-2 text-xs font-medium text-zinc-200 hover:border-indigo-400/50 hover:text-indigo-300"
                >
                  Select Payload File
                </button>
              </div>
            </div>
          </div>

          {embedResult && (
            <div className="flex items-start gap-3 rounded-xl border border-emerald-500/40 bg-emerald-500/10 p-4 text-xs text-emerald-200">
              <CheckCircle2 className="mt-0.5 h-4 w-4 shrink-0 text-emerald-400" />
              <div className="space-y-1">
                <p className="font-semibold text-emerald-300">
                  Hidden payload embedded successfully ({embedResult.carrierKind})
                </p>
                <p className="font-mono break-all text-zinc-300">{embedResult.outputPath}</p>
                <p className="text-zinc-400">
                  Payload: {formatBytes(embedResult.payloadSize)} · Output:{" "}
                  {formatBytes(embedResult.outputSize)}
                </p>
              </div>
            </div>
          )}

          <div className="flex justify-end border-t border-zinc-800/60 pt-3">
            <button
              type="button"
              disabled={busy || !carrierPath || !payloadInfo || overCapacity}
              onClick={() => void handleEmbed()}
              className="rounded-xl bg-linear-to-r from-cyan-400 to-indigo-500 px-5 py-2.5 text-xs font-semibold text-black hover:brightness-110 disabled:opacity-40"
            >
              {busy ? "Embedding..." : "Hide Payload in Cover Media"}
            </button>
          </div>
        </section>
      ) : (
        <section
          className={`space-y-5 rounded-2xl border bg-[#09090d] p-5 shadow-xl transition ${
            isDragging ? "border-indigo-400 bg-indigo-500/5" : "border-zinc-800/80"
          }`}
        >
          <div className="flex flex-col items-center justify-center rounded-xl border border-dashed border-zinc-800 bg-black/60 p-8 text-center">
            <Upload className="mb-2.5 h-7 w-7 text-indigo-400" />
            <p className="text-sm font-semibold text-white">
              {stegoCarrierPath ? stegoCarrierPath : "Drop stego PNG or WAV here"}
            </p>
            <p className="mt-1 text-xs text-zinc-500">
              Extracts the hidden payload and verifies its SHA3-256 checksum automatically.
            </p>
            <button
              type="button"
              onClick={() => void handleBrowseCarrier()}
              className="mt-4 rounded-xl border border-zinc-800 bg-zinc-900 px-4 py-2 text-xs font-medium text-zinc-200 hover:border-indigo-400/50 hover:text-indigo-300"
            >
              Browse Stego Media
            </button>
          </div>

          {extractResult && (
            <div className="flex items-start gap-3 rounded-xl border border-emerald-500/40 bg-emerald-500/10 p-4 text-xs text-emerald-200">
              <CheckCircle2 className="mt-0.5 h-4 w-4 shrink-0 text-emerald-400" />
              <div className="space-y-1">
                <p className="font-semibold text-emerald-300">
                  Payload extracted &amp; SHA3-256 verified ({formatBytes(extractResult.payloadSize)})
                </p>
                <p className="font-mono break-all text-zinc-300">{extractResult.outputPath}</p>
                <p className="font-mono text-[11px] text-zinc-400">
                  SHA3-256: {extractResult.sha3256Hex}
                </p>
              </div>
            </div>
          )}

          <div className="flex justify-end border-t border-zinc-800/60 pt-3">
            <button
              type="button"
              disabled={busy || !stegoCarrierPath}
              onClick={() => void handleExtract()}
              className="rounded-xl bg-linear-to-r from-cyan-400 to-indigo-500 px-5 py-2.5 text-xs font-semibold text-black hover:brightness-110 disabled:opacity-40"
            >
              {busy ? "Extracting..." : "Extract Hidden Payload"}
            </button>
          </div>
        </section>
      )}
    </div>
  );
}
