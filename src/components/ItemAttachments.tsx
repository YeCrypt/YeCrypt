import { useEffect, useRef, useState } from "react";
import { save } from "@tauri-apps/plugin-dialog";
import Select from "./Select";
import { usePermissionPrompt } from "./CustomPermissionModal";
import { useCustomDownload } from "./CustomDownloadModal";
import {
  Check,
  Download,
  Eye,
  FileText,
  Mic,
  Paperclip,
  Pause,
  Play,
  RotateCcw,
  Square,
  Trash2,
  Volume2,
  VolumeX,
  X,
} from "lucide-react";
import { api } from "../lib/tauri";
import type { ItemAttachment } from "../types/crypto";

const MAX_BYTES = 2 * 1024 * 1024;
const MAX_FILES = 5;

function formatBytes(n: number): string {
  if (n < 1024) return `${n} B`;
  if (n < 1024 * 1024) return `${(n / 1024).toFixed(1)} KB`;
  return `${(n / (1024 * 1024)).toFixed(2)} MB`;
}

function arrayBufferToBase64(buf: ArrayBuffer): string {
  const bytes = new Uint8Array(buf);
  let bin = "";
  for (let i = 0; i < bytes.length; i++) {
    bin += String.fromCharCode(bytes[i]);
  }
  return btoa(bin);
}

function isPreviewableText(att: ItemAttachment): boolean {
  return (
    att.mimeType.startsWith("text/") ||
    /\.(txt|md|pem|key|pub|crt|cer|json|env|ini|conf|yaml|yml|xml|csv)$/i.test(att.name)
  );
}

function isPreviewableImage(att: ItemAttachment): boolean {
  return (
    att.mimeType.startsWith("image/") ||
    /\.(png|jpe?g|webp|gif|svg)$/i.test(att.name)
  );
}

function isPreviewableAudio(att: ItemAttachment): boolean {
  return (
    att.mimeType.startsWith("audio/") ||
    /\.(webm|ogg|wav|mp3|m4a)$/i.test(att.name)
  );
}

function formatTime(sec: number): string {
  if (!Number.isFinite(sec) || sec < 0) return "0:00";
  const m = Math.floor(sec / 60);
  const s = Math.floor(sec % 60);
  return `${m}:${String(s).padStart(2, "0")}`;
}

function DarkAudioPlayer({ src, autoPlay = false }: { src: string; autoPlay?: boolean }) {
  const audioRef = useRef<HTMLAudioElement | null>(null);
  const [playing, setPlaying] = useState(false);
  const [muted, setMuted] = useState(false);
  const [speed, setSpeed] = useState<1 | 1.5 | 2>(1);
  const [current, setCurrent] = useState(0);
  const [duration, setDuration] = useState(0);

  useEffect(() => {
    const el = audioRef.current;
    if (!el) return;
    setPlaying(false);
    setCurrent(0);
    setDuration(0);
    if (autoPlay) {
      void el.play().then(() => setPlaying(true)).catch(() => {});
    }
  }, [src, autoPlay]);

  const togglePlay = () => {
    const el = audioRef.current;
    if (!el) return;
    if (playing) {
      el.pause();
      setPlaying(false);
    } else {
      void el.play().then(() => setPlaying(true)).catch(() => {});
    }
  };

  const toggleMute = () => {
    const el = audioRef.current;
    if (!el) return;
    el.muted = !muted;
    setMuted(!muted);
  };

  const cycleSpeed = () => {
    const next: 1 | 1.5 | 2 = speed === 1 ? 1.5 : speed === 1.5 ? 2 : 1;
    setSpeed(next);
    if (audioRef.current) audioRef.current.playbackRate = next;
  };

  const seek = (e: React.MouseEvent<HTMLDivElement>) => {
    const el = audioRef.current;
    if (!el || !Number.isFinite(duration) || duration <= 0) return;
    const rect = e.currentTarget.getBoundingClientRect();
    const ratio = Math.min(1, Math.max(0, (e.clientX - rect.left) / rect.width));
    el.currentTime = ratio * duration;
    setCurrent(el.currentTime);
  };

  const pct =
    Number.isFinite(duration) && duration > 0
      ? Math.min(100, (current / duration) * 100)
      : 0;

  return (
    <div className="flex items-center gap-3 rounded-xl border border-zinc-800/90 bg-black/80 px-3 py-2">
      <audio
        ref={audioRef}
        src={src}
        preload="metadata"
        onLoadedMetadata={(e) => {
          const d = e.currentTarget.duration;
          if (Number.isFinite(d)) setDuration(d);
        }}
        onDurationChange={(e) => {
          const d = e.currentTarget.duration;
          if (Number.isFinite(d)) setDuration(d);
        }}
        onTimeUpdate={(e) => setCurrent(e.currentTarget.currentTime)}
        onEnded={() => setPlaying(false)}
      />
      <button
        type="button"
        onClick={togglePlay}
        aria-label={playing ? "Pause" : "Play"}
        className="flex h-8 w-8 shrink-0 items-center justify-center rounded-full bg-linear-to-r from-cyan-400 to-indigo-500 text-black shadow-md transition hover:brightness-110"
      >
        {playing ? <Pause className="h-3.5 w-3.5" /> : <Play className="ml-0.5 h-3.5 w-3.5" />}
      </button>
      <span className="shrink-0 font-mono text-[11px] text-zinc-300">
        {formatTime(current)}
        {Number.isFinite(duration) && duration > 0 ? ` / ${formatTime(duration)}` : ""}
      </span>
      <div
        onClick={seek}
        className="relative h-2 flex-1 cursor-pointer overflow-hidden rounded-full bg-zinc-800/90"
        title="Seek"
      >
        <div
          className="h-full rounded-full bg-linear-to-r from-cyan-400 to-indigo-500 transition-all duration-75"
          style={{ width: `${pct}%` }}
        />
      </div>
      <button
        type="button"
        onClick={cycleSpeed}
        className="shrink-0 rounded-md border border-zinc-800 bg-zinc-900 px-1.5 py-0.5 font-mono text-[10px] text-zinc-300 hover:border-cyan-500/40"
        title="Playback speed"
      >
        {speed}x
      </button>
      <button
        type="button"
        onClick={toggleMute}
        aria-label={muted ? "Unmute" : "Mute"}
        className="shrink-0 p-1 text-zinc-400 transition hover:text-cyan-300"
      >
        {muted ? <VolumeX className="h-4 w-4 text-rose-400" /> : <Volume2 className="h-4 w-4" />}
      </button>
    </div>
  );
}

export function ItemAttachmentsEditor({
  attachments,
  onChange,
}: {
  attachments: ItemAttachment[];
  onChange: (next: ItemAttachment[]) => void;
}) {
  const inputRef = useRef<HTMLInputElement | null>(null);
  const recorderRef = useRef<MediaRecorder | null>(null);
  const streamRef = useRef<MediaStream | null>(null);
  const audioCtxRef = useRef<AudioContext | null>(null);
  const rafRef = useRef<number | null>(null);
  const chunksRef = useRef<Blob[]>([]);
  const discardOnStopRef = useRef(false);

  const requestPermission = usePermissionPrompt();
  const [recording, setRecording] = useState(false);
  const [paused, setPaused] = useState(false);
  const [recSecs, setRecSecs] = useState(0);
  const [levels, setLevels] = useState<number[]>(() => Array(16).fill(8));
  const [mics, setMics] = useState<MediaDeviceInfo[]>([]);
  const [selectedMicId, setSelectedMicId] = useState("");
  const [draftMemo, setDraftMemo] = useState<{
    name: string;
    mimeType: string;
    size: number;
    dataB64: string;
    previewUrl: string;
  } | null>(null);
  const [err, setErr] = useState<string | null>(null);

  useEffect(() => {
    if (!recording || paused) return;
    const id = window.setInterval(() => setRecSecs((s) => s + 1), 1000);
    return () => window.clearInterval(id);
  }, [recording, paused]);

  useEffect(() => {
    navigator.mediaDevices
      ?.enumerateDevices?.()
      .then((devs) => {
        const inputs = devs.filter((d) => d.kind === "audioinput");
        setMics(inputs);
      })
      .catch(() => {});
    return () => {
      if (rafRef.current !== null) cancelAnimationFrame(rafRef.current);
      if (recorderRef.current && recorderRef.current.state !== "inactive") {
        discardOnStopRef.current = true;
        recorderRef.current.stop();
      }
      streamRef.current?.getTracks().forEach((t) => t.stop());
      void audioCtxRef.current?.close();
    };
  }, []);

  useEffect(() => {
    return () => {
      if (draftMemo?.previewUrl) URL.revokeObjectURL(draftMemo.previewUrl);
    };
  }, [draftMemo]);

  const stopMeter = () => {
    if (rafRef.current !== null) {
      cancelAnimationFrame(rafRef.current);
      rafRef.current = null;
    }
    void audioCtxRef.current?.close();
    audioCtxRef.current = null;
    setLevels(Array(16).fill(8));
  };

  const startMeter = (stream: MediaStream) => {
    try {
      const ctx = new AudioContext();
      audioCtxRef.current = ctx;
      const src = ctx.createMediaStreamSource(stream);
      const analyser = ctx.createAnalyser();
      analyser.fftSize = 64;
      src.connect(analyser);
      const bins = new Uint8Array(analyser.frequencyBinCount);
      const tick = () => {
        analyser.getByteFrequencyData(bins);
        const next: number[] = [];
        for (let i = 0; i < 16; i++) {
          const val = bins[i] ?? 0;
          next.push(Math.max(8, Math.round((val / 255) * 100)));
        }
        setLevels(next);
        rafRef.current = requestAnimationFrame(tick);
      };
      rafRef.current = requestAnimationFrame(tick);
    } catch {
      // ignore if AudioContext is unavailable
    }
  };

  const startVoiceMemo = async () => {
    if (attachments.length >= MAX_FILES) {
      setErr(`Max ${MAX_FILES} attachments per item.`);
      return;
    }
    setErr(null);
    if (draftMemo) {
      URL.revokeObjectURL(draftMemo.previewUrl);
      setDraftMemo(null);
    }
    discardOnStopRef.current = false;
    const allowed = await requestPermission(
      "microphone",
      "YeCrypt Voice Memo needs microphone access to record encrypted audio in RAM."
    );
    if (!allowed) {
      setErr("Microphone permission denied.");
      return;
    }
    try {
      const audioConstraint: boolean | MediaTrackConstraints = selectedMicId
        ? { deviceId: { exact: selectedMicId } }
        : true;
      const stream = await navigator.mediaDevices.getUserMedia({ audio: audioConstraint });
      streamRef.current = stream;
      chunksRef.current = [];
      const mimeType = MediaRecorder.isTypeSupported("audio/webm;codecs=opus")
        ? "audio/webm;codecs=opus"
        : MediaRecorder.isTypeSupported("audio/webm")
          ? "audio/webm"
          : "";
      const recorder = mimeType ? new MediaRecorder(stream, { mimeType }) : new MediaRecorder(stream);
      recorderRef.current = recorder;
      recorder.ondataavailable = (ev) => {
        if (ev.data && ev.data.size > 0) chunksRef.current.push(ev.data);
      };
      recorder.onstop = async () => {
        stopMeter();
        stream.getTracks().forEach((t) => t.stop());
        streamRef.current = null;
        const shouldDiscard = discardOnStopRef.current;
        discardOnStopRef.current = false;
        if (shouldDiscard) {
          chunksRef.current = [];
          return;
        }
        const blob = new Blob(chunksRef.current, { type: recorder.mimeType || "audio/webm" });
        chunksRef.current = [];
        if (blob.size === 0) return;
        if (blob.size > MAX_BYTES) {
          setErr("Voice memo exceeds the 2 MiB attachment limit.");
          return;
        }
        const buf = await blob.arrayBuffer();
        const stamp = new Date().toISOString().replace(/[:.]/g, "-").slice(0, 19);
        const ext = (recorder.mimeType || "").includes("ogg") ? "ogg" : "webm";
        const previewUrl = URL.createObjectURL(blob);
        setDraftMemo({
          name: `voice-memo-${stamp}.${ext}`,
          mimeType: recorder.mimeType || "audio/webm",
          size: blob.size,
          dataB64: arrayBufferToBase64(buf),
          previewUrl,
        });
      };
      setRecSecs(0);
      setPaused(false);
      recorder.start(250);
      startMeter(stream);
      setRecording(true);
    } catch (e) {
      setErr(`Microphone unavailable: ${String(e)}`);
    }
  };

  const togglePause = () => {
    const rec = recorderRef.current;
    if (!rec) return;
    if (paused) {
      rec.resume();
      setPaused(false);
    } else {
      rec.pause();
      setPaused(true);
    }
  };

  const stopVoiceMemo = () => {
    setRecording(false);
    setPaused(false);
    recorderRef.current?.stop();
  };

  const cancelVoiceMemo = () => {
    discardOnStopRef.current = true;
    setRecording(false);
    setPaused(false);
    recorderRef.current?.stop();
  };

  const attachDraftMemo = () => {
    if (!draftMemo) return;
    onChange([
      ...attachments,
      {
        id: `voice-${Date.now()}`,
        name: draftMemo.name.trim() || `voice-memo-${Date.now()}.webm`,
        mimeType: draftMemo.mimeType,
        size: draftMemo.size,
        dataB64: draftMemo.dataB64,
      },
    ]);
    URL.revokeObjectURL(draftMemo.previewUrl);
    setDraftMemo(null);
  };

  const handleFiles = async (files: FileList | null) => {
    if (!files || files.length === 0) return;
    setErr(null);
    const next = [...attachments];
    for (const file of Array.from(files)) {
      if (next.length >= MAX_FILES) {
        setErr(`Max ${MAX_FILES} attachments per item.`);
        break;
      }
      if (file.size > MAX_BYTES) {
        setErr(`"${file.name}" exceeds the 2 MiB limit.`);
        continue;
      }
      const buf = await file.arrayBuffer();
      next.push({
        id: `att-${Date.now()}-${Math.random().toString(36).slice(2, 7)}`,
        name: file.name,
        mimeType: file.type || "application/octet-stream",
        size: file.size,
        dataB64: arrayBufferToBase64(buf),
      });
    }
    onChange(next);
    if (inputRef.current) inputRef.current.value = "";
  };

  return (
    <div className="space-y-2">
      <div className="flex items-center justify-between">
        <span className="text-xs font-medium text-zinc-400">
          Attachments ({attachments.length}/{MAX_FILES}, max 2 MiB each)
        </span>
        <input
          ref={inputRef}
          type="file"
          multiple
          className="hidden"
          onChange={(e) => void handleFiles(e.target.files)}
        />
        <div className="flex flex-wrap items-center gap-1.5">
          {!recording && mics.length > 1 && (
            <Select
              value={selectedMicId}
              onChange={(e) => setSelectedMicId(e.target.value)}
              aria-label="Microphone"
              className="max-w-36 truncate rounded-lg border border-zinc-800 bg-black px-2 py-1 text-[11px] text-zinc-300"
            >
              <option value="">Default mic</option>
              {mics.map((m, idx) => (
                <option key={m.deviceId || idx} value={m.deviceId}>
                  {m.label || `Mic ${idx + 1}`}
                </option>
              ))}
            </Select>
          )}
          {!recording && (
            <button
              type="button"
              disabled={attachments.length >= MAX_FILES}
              onClick={() => void startVoiceMemo()}
              className="inline-flex items-center gap-1.5 rounded-lg border border-zinc-800 bg-zinc-900 px-2.5 py-1 text-[11px] font-medium text-zinc-200 hover:border-rose-500/40 disabled:opacity-40"
            >
              <Mic className="h-3 w-3 text-rose-400" />
              Record Voice Memo
            </button>
          )}
          <button
            type="button"
            disabled={attachments.length >= MAX_FILES || recording}
            onClick={() => inputRef.current?.click()}
            className="inline-flex items-center gap-1.5 rounded-lg border border-zinc-800 bg-zinc-900 px-2.5 py-1 text-[11px] font-medium text-zinc-200 hover:border-cyan-500/40 disabled:opacity-40"
          >
            <Paperclip className="h-3 w-3 text-cyan-400" />
            Attach file
          </button>
        </div>
      </div>

      {recording && (
        <div className="space-y-2.5 rounded-xl border border-rose-500/35 bg-rose-500/5 p-3">
          <div className="flex flex-wrap items-center justify-between gap-2">
            <div className="flex items-center gap-2 text-xs">
              <span
                className={`h-2 w-2 rounded-full ${
                  paused ? "bg-amber-400" : "animate-pulse bg-rose-500"
                }`}
              />
              <span className="font-semibold text-rose-200">
                {paused ? "Paused" : "Recording in RAM"}
              </span>
              <span className="font-mono text-zinc-300">
                {String(Math.floor(recSecs / 60)).padStart(2, "0")}:
                {String(recSecs % 60).padStart(2, "0")}
              </span>
            </div>
            <div className="flex items-center gap-1.5">
              <button
                type="button"
                onClick={togglePause}
                className="inline-flex items-center gap-1 rounded-lg border border-zinc-700 bg-zinc-900 px-2.5 py-1 text-[11px] text-zinc-200 hover:border-amber-400/40"
              >
                {paused ? <Play className="h-3 w-3" /> : <Pause className="h-3 w-3" />}
                {paused ? "Resume" : "Pause"}
              </button>
              <button
                type="button"
                onClick={stopVoiceMemo}
                className="inline-flex items-center gap-1 rounded-lg bg-rose-500 px-2.5 py-1 text-[11px] font-semibold text-white hover:bg-rose-400"
              >
                <Square className="h-3 w-3" /> Stop
              </button>
              <button
                type="button"
                onClick={cancelVoiceMemo}
                className="inline-flex items-center gap-1 rounded-lg border border-zinc-800 px-2 py-1 text-[11px] text-zinc-400 hover:text-white"
              >
                <X className="h-3 w-3" />
              </button>
            </div>
          </div>
          <div className="flex h-7 items-end gap-1 rounded-lg bg-black/60 px-2 py-1">
            {levels.map((lvl, idx) => (
              <div
                key={idx}
                className="flex-1 rounded-full bg-linear-to-t from-rose-500 to-cyan-400 transition-all duration-75"
                style={{ height: `${paused ? 10 : lvl}%` }}
              />
            ))}
          </div>
        </div>
      )}

      {draftMemo && !recording && (
        <div className="space-y-2.5 rounded-xl border border-cyan-500/35 bg-cyan-500/5 p-3 text-xs">
          <div className="flex flex-wrap items-center justify-between gap-2">
            <input
              type="text"
              value={draftMemo.name}
              onChange={(e) =>
                setDraftMemo((prev) => (prev ? { ...prev, name: e.target.value } : null))
              }
              className="min-w-44 flex-1 rounded-lg border border-zinc-800 bg-black px-2.5 py-1 font-mono text-[11px] text-zinc-200 focus:border-cyan-500 focus:outline-none"
            />
            <span className="text-[11px] text-zinc-400">{formatBytes(draftMemo.size)}</span>
          </div>
          <DarkAudioPlayer src={draftMemo.previewUrl} />
          <div className="flex flex-wrap justify-end gap-2">
            <button
              type="button"
              onClick={() => {
                URL.revokeObjectURL(draftMemo.previewUrl);
                setDraftMemo(null);
                void startVoiceMemo();
              }}
              className="inline-flex items-center gap-1 rounded-lg border border-zinc-800 bg-zinc-900 px-2.5 py-1 text-[11px] text-zinc-300 hover:text-white"
            >
              <RotateCcw className="h-3 w-3" /> Re-record
            </button>
            <button
              type="button"
              onClick={() => {
                URL.revokeObjectURL(draftMemo.previewUrl);
                setDraftMemo(null);
              }}
              className="inline-flex items-center gap-1 rounded-lg border border-zinc-800 bg-zinc-950 px-2.5 py-1 text-[11px] text-zinc-400 hover:text-rose-300"
            >
              <Trash2 className="h-3 w-3" /> Discard
            </button>
            <button
              type="button"
              onClick={attachDraftMemo}
              className="inline-flex items-center gap-1 rounded-lg bg-cyan-400 px-3 py-1 text-[11px] font-semibold text-black hover:brightness-110"
            >
              <Check className="h-3 w-3" /> Attach Voice Memo
            </button>
          </div>
        </div>
      )}

      {err && <p className="text-[11px] text-rose-400">{err}</p>}

      {attachments.length > 0 && (
        <div className="flex flex-wrap gap-1.5">
          {attachments.map((att) => (
            <span
              key={att.id}
              className="inline-flex items-center gap-1.5 rounded-lg border border-zinc-800 bg-black/60 px-2.5 py-1 text-[11px] text-zinc-200"
            >
              <FileText className="h-3 w-3 text-cyan-400" />
              <span className="max-w-44 truncate">{att.name}</span>
              <span className="text-zinc-500">({formatBytes(att.size)})</span>
              <button
                type="button"
                onClick={() => onChange(attachments.filter((x) => x.id !== att.id))}
                className="text-zinc-500 hover:text-rose-400"
                title="Remove attachment"
              >
                <X className="h-3 w-3" />
              </button>
            </span>
          ))}
        </div>
      )}
    </div>
  );
}

export function ItemAttachmentsList({
  attachments,
  blurred = false,
}: {
  attachments?: ItemAttachment[];
  blurred?: boolean;
}) {
  const customDownload = useCustomDownload();
  const [preview, setPreview] = useState<ItemAttachment | null>(null);
  const [err, setErr] = useState<string | null>(null);

  if (!attachments || attachments.length === 0) return null;

  const handleDownload = async (att: ItemAttachment) => {
    setErr(null);
    try {
      if (customDownload) {
        await customDownload({ fileName: att.name, dataB64: att.dataB64, size: att.size });
        return;
      }
      const dest = await save({ defaultPath: att.name });
      if (!dest) return;
      await api.saveItemAttachment(dest, att.dataB64);
    } catch (e) {
      setErr(String(e));
    }
  };

  return (
    <div className={`space-y-1.5 ${blurred ? "blur-sm select-none" : ""}`}>
      <p className="text-[11px] font-medium text-zinc-400">
        Attachments ({attachments.length})
      </p>
      <div className="flex flex-wrap gap-1.5">
        {attachments.map((att) => (
          <div
            key={att.id}
            className="inline-flex items-center gap-1.5 rounded-lg border border-zinc-800/80 bg-black/50 px-2.5 py-1 text-[11px] text-zinc-200"
          >
            <Paperclip className="h-3 w-3 text-cyan-400" />
            <span className="max-w-40 truncate">{att.name}</span>
            <span className="text-zinc-500">{formatBytes(att.size)}</span>
            {(isPreviewableImage(att) || isPreviewableText(att) || isPreviewableAudio(att)) && (
              <button
                type="button"
                onClick={() => setPreview(preview?.id === att.id ? null : att)}
                className="p-0.5 text-zinc-400 hover:text-cyan-300"
                title={isPreviewableAudio(att) ? "Play in memory" : "Preview"}
              >
                {isPreviewableAudio(att) ? <Volume2 className="h-3 w-3" /> : <Eye className="h-3 w-3" />}
              </button>
            )}
            <button
              type="button"
              onClick={() => void handleDownload(att)}
              className="p-0.5 text-zinc-400 hover:text-emerald-300"
              title="Save file"
            >
              <Download className="h-3 w-3" />
            </button>
          </div>
        ))}
      </div>
      {err && <p className="text-[11px] text-rose-400">{err}</p>}
      {preview && (
        <div className="mt-2 rounded-xl border border-zinc-800 bg-black p-3">
          <div className="mb-2 flex items-center justify-between text-[11px] text-zinc-400">
            <span>{preview.name}</span>
            <button
              type="button"
              onClick={() => setPreview(null)}
              className="text-zinc-500 hover:text-white"
            >
              <X className="h-3.5 w-3.5" />
            </button>
          </div>
          {isPreviewableImage(preview) ? (
            <img
              src={`data:${preview.mimeType};base64,${preview.dataB64}`}
              alt={preview.name}
              className="max-h-56 rounded-lg object-contain"
            />
          ) : isPreviewableAudio(preview) ? (
            <DarkAudioPlayer
              src={`data:${preview.mimeType};base64,${preview.dataB64}`}
              autoPlay
            />
          ) : (
            <pre className="max-h-48 overflow-auto whitespace-pre-wrap font-mono text-[11px] text-zinc-200">
              {atob(preview.dataB64)}
            </pre>
          )}
        </div>
      )}
    </div>
  );
}
