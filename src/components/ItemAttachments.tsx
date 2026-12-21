import { useEffect, useRef, useState } from "react";
import { save } from "@tauri-apps/plugin-dialog";
import { Download, Eye, FileText, Mic, Paperclip, Square, Volume2, X } from "lucide-react";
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
  const chunksRef = useRef<Blob[]>([]);
  const [recording, setRecording] = useState(false);
  const [recSecs, setRecSecs] = useState(0);
  const [err, setErr] = useState<string | null>(null);

  useEffect(() => {
    if (!recording) return;
    const id = window.setInterval(() => setRecSecs((s) => s + 1), 1000);
    return () => window.clearInterval(id);
  }, [recording]);

  useEffect(() => {
    return () => {
      recorderRef.current?.stop();
      streamRef.current?.getTracks().forEach((t) => t.stop());
    };
  }, []);

  const startVoiceMemo = async () => {
    if (attachments.length >= MAX_FILES) {
      setErr(`Max ${MAX_FILES} attachments per item.`);
      return;
    }
    setErr(null);
    try {
      const stream = await navigator.mediaDevices.getUserMedia({ audio: true });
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
        stream.getTracks().forEach((t) => t.stop());
        streamRef.current = null;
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
        onChange([
          ...attachments,
          {
            id: `voice-${Date.now()}`,
            name: `voice-memo-${stamp}.${ext}`,
            mimeType: recorder.mimeType || "audio/webm",
            size: blob.size,
            dataB64: arrayBufferToBase64(buf),
          },
        ]);
      };
      setRecSecs(0);
      recorder.start();
      setRecording(true);
    } catch (e) {
      setErr(`Microphone unavailable: ${String(e)}`);
    }
  };

  const stopVoiceMemo = () => {
    setRecording(false);
    recorderRef.current?.stop();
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
          {recording ? (
            <button
              type="button"
              onClick={stopVoiceMemo}
              className="inline-flex items-center gap-1.5 rounded-lg border border-rose-500/40 bg-rose-500/15 px-2.5 py-1 text-[11px] font-semibold text-rose-300 hover:bg-rose-500/25"
            >
              <Square className="h-3 w-3 animate-pulse" />
              Stop &amp; Attach ({String(Math.floor(recSecs / 60)).padStart(2, "0")}:
              {String(recSecs % 60).padStart(2, "0")})
            </button>
          ) : (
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
  const [preview, setPreview] = useState<ItemAttachment | null>(null);
  const [err, setErr] = useState<string | null>(null);

  if (!attachments || attachments.length === 0) return null;

  const handleDownload = async (att: ItemAttachment) => {
    setErr(null);
    try {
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
            <audio
              controls
              autoPlay
              src={`data:${preview.mimeType};base64,${preview.dataB64}`}
              className="w-full"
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
