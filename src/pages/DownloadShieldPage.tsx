import { useEffect, useState } from "react";
import { invoke } from "@tauri-apps/api/core";
import { listen } from "@tauri-apps/api/event";
import { open } from "@tauri-apps/plugin-dialog";
import {
  CheckCircle2,
  Copy,
  FolderPlus,
  HardDriveDownload,
  RefreshCw,
  ShieldAlert,
  ShieldBan,
  ShieldCheck,
  ShieldX,
  Trash2,
} from "lucide-react";
import { api, formatBytes } from "../lib/tauri";
import { trackTask } from "../lib/bgTasks";

interface DownloadShieldEvent {
  id: string;
  fileName: string;
  path: string;
  extension: string;
  sizeBytes: number;
  detectedAt: string;
  sha256: string;
  blake3: string;
  signatureStatus: string;
  signer: string | null;
  doubleExtension: string | null;
  rloSpoof: boolean;
  riskLevel: string;
  expectedChecksum: string | null;
  checksumMatch: boolean | null;
}

export function DownloadShieldPage() {
  const [enabled, setEnabled] = useState(true);
  const [watchedFolders, setWatchedFolders] = useState<string[]>([]);
  const [events, setEvents] = useState<DownloadShieldEvent[]>([]);
  const [lastEventAt, setLastEventAt] = useState<string | null>(null);
  const [scanning, setScanning] = useState(false);
  const [busyId, setBusyId] = useState<string | null>(null);
  const [checksumInputs, setChecksumInputs] = useState<Record<string, string>>({});
  const [copied, setCopied] = useState<string | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [notice, setNotice] = useState<string | null>(null);

  const loadStatus = async () => {
    try {
      const st =
        typeof api.getDownloadShieldStatus === "function"
          ? await api.getDownloadShieldStatus()
          : await invoke<{
              enabled: boolean;
              watchedFolders: string[];
              lastEventAt: string | null;
              events: DownloadShieldEvent[];
            }>("get_download_shield_status");
      setEnabled(st.enabled);
      setWatchedFolders(st.watchedFolders);
      setLastEventAt(st.lastEventAt);
      setEvents(st.events);
    } catch (e) {
      setError(String(e));
    }
  };

  useEffect(() => {
    void loadStatus();
    const unlistenPromise = listen<DownloadShieldEvent>("download-shield:new", (ev) => {
      setEvents((prev) => [ev.payload, ...prev.filter((p) => p.id !== ev.payload.id)]);
      setLastEventAt(ev.payload.detectedAt);
    });
    return () => {
      void unlistenPromise.then((fn) => fn());
    };
  }, []);

  const saveShieldConfig = async (nextEnabled: boolean, folders: string[]) =>
    typeof api.setDownloadShieldConfig === "function"
      ? api.setDownloadShieldConfig(nextEnabled, folders)
      : invoke<{
          enabled: boolean;
          watchedFolders: string[];
          lastEventAt: string | null;
          events: DownloadShieldEvent[];
        }>("set_download_shield_config", {
          enabled: nextEnabled,
          watchedFolders: folders,
        });

  const handleToggle = async () => {
    setError(null);
    try {
      const st = await saveShieldConfig(!enabled, watchedFolders);
      setEnabled(st.enabled);
      setNotice(st.enabled ? "Real-time Download Shield armed." : "Download Shield paused.");
    } catch (e) {
      setError(String(e));
    }
  };

  const handleAddFolder = async () => {
    const sel = await open({ directory: true, multiple: false });
    if (sel && !Array.isArray(sel) && !watchedFolders.includes(sel)) {
      const next = [...watchedFolders, sel];
      const st = await saveShieldConfig(enabled, next);
      setWatchedFolders(st.watchedFolders);
    }
  };

  const handleRemoveFolder = async (folder: string) => {
    if (watchedFolders.length <= 1) return;
    const next = watchedFolders.filter((f) => f !== folder);
    const st = await saveShieldConfig(enabled, next);
    setWatchedFolders(st.watchedFolders);
  };

  const handleScanNow = async () => {
    setScanning(true);
    setError(null);
    setNotice(null);
    try {
      const found =
        typeof api.scanDownloadsNow === "function"
          ? await api.scanDownloadsNow()
          : await trackTask("Scanning Downloads folder", "/download-shield", () =>
              invoke<DownloadShieldEvent[]>("scan_downloads_now")
            );
      await loadStatus();
      setNotice(
        found.length > 0
          ? `Inspected ${found.length} new download(s).`
          : "No new uninspected downloads found in the last 7 days."
      );
    } catch (e) {
      setError(String(e));
    } finally {
      setScanning(false);
    }
  };

  const handleVerifyChecksum = async (eventId: string) => {
    const expected = checksumInputs[eventId]?.trim();
    if (!expected) return;
    setBusyId(eventId);
    setError(null);
    try {
      const updated =
        typeof api.verifyDownloadChecksum === "function"
          ? await api.verifyDownloadChecksum(eventId, expected)
          : await invoke<DownloadShieldEvent>("verify_download_checksum", {
              eventId,
              expectedChecksum: expected,
            });
      setEvents((prev) => prev.map((e) => (e.id === eventId ? updated : e)));
    } catch (e) {
      setError(String(e));
    } finally {
      setBusyId(null);
    }
  };

  const handleQuarantine = async (ev: DownloadShieldEvent) => {
    setBusyId(ev.id);
    setError(null);
    setNotice(null);
    try {
      await api.quarantineFile(
        ev.path,
        "Download Shield",
        `Download Shield (${ev.riskLevel}: ${ev.signatureStatus}${ev.doubleExtension ? `, ${ev.doubleExtension}` : ""})`
      );
      setNotice(`Moved ${ev.fileName} to Encrypted Quarantine & shredded original.`);
    } catch (e) {
      setError(String(e));
    } finally {
      setBusyId(null);
    }
  };

  const handleClear = async () => {
    if (typeof api.clearDownloadShieldEvents === "function") {
      await api.clearDownloadShieldEvents();
    } else {
      await invoke("clear_download_shield_events");
    }
    setEvents([]);
  };

  const riskBadge = (risk: string) => {
    if (risk === "Critical") return "border-rose-500/40 bg-rose-500/15 text-rose-300";
    if (risk === "High") return "border-amber-500/40 bg-amber-500/15 text-amber-300";
    return "border-emerald-500/30 bg-emerald-500/10 text-emerald-300";
  };

  return (
    <div className="space-y-6">
      <header className="flex flex-wrap items-start justify-between gap-4">
        <div>
          <h1 className="text-2xl font-bold tracking-tight text-white">
            Real-Time Download Shield
          </h1>
          <p className="mt-1 text-sm text-zinc-400">
            Continuously watches <span className="font-mono text-zinc-300">Downloads</span> for
            completed <span className="font-mono text-zinc-300">.exe</span>,{" "}
            <span className="font-mono text-zinc-300">.msi</span>,{" "}
            <span className="font-mono text-zinc-300">.ps1</span>, and{" "}
            <span className="font-mono text-zinc-300">.zip</span> files — automatically computing
            BLAKE3 &amp; SHA-256, checking Authenticode signatures, and flagging double extensions.
          </p>
        </div>

        <div className="flex flex-wrap items-center gap-2">
          <button
            type="button"
            onClick={handleToggle}
            className={`inline-flex items-center gap-2 rounded-xl border px-3.5 py-2 text-xs font-semibold transition ${
              enabled
                ? "border-emerald-500/40 bg-emerald-500/15 text-emerald-300"
                : "border-zinc-800 bg-zinc-900 text-zinc-400"
            }`}
          >
            {enabled ? <ShieldCheck className="h-4 w-4" /> : <ShieldX className="h-4 w-4" />}
            {enabled ? "Watchdog Armed" : "Watchdog Paused"}
          </button>

          <button
            type="button"
            onClick={handleScanNow}
            disabled={scanning}
            className="inline-flex items-center gap-2 rounded-xl bg-linear-to-r from-cyan-400 to-indigo-500 px-4 py-2 text-xs font-semibold text-black hover:brightness-110 disabled:opacity-50"
          >
            <RefreshCw className={`h-4 w-4 ${scanning ? "animate-spin" : ""}`} />
            {scanning ? "Scanning..." : "Scan Downloads Now"}
          </button>
        </div>
      </header>

      {error && (
        <div className="rounded-xl border border-rose-500/40 bg-rose-500/10 px-4 py-3 text-xs text-rose-200">
          {error}
        </div>
      )}

      {notice && (
        <div className="flex items-center gap-2 rounded-xl border border-emerald-500/40 bg-emerald-500/10 px-4 py-3 text-xs text-emerald-200">
          <CheckCircle2 className="h-4 w-4 shrink-0 text-emerald-400" />
          <span>{notice}</span>
        </div>
      )}

      {/* Watched Folders */}
      <section className="space-y-3 rounded-2xl border border-zinc-800/80 bg-[#09090d] p-5">
        <div className="flex flex-wrap items-center justify-between gap-2">
          <div>
            <h2 className="text-xs font-semibold uppercase tracking-wider text-zinc-400">
              Watched Folders ({watchedFolders.length})
            </h2>
            {lastEventAt && (
              <p className="mt-0.5 text-[11px] text-zinc-500">
                Last inspected download: {new Date(lastEventAt).toLocaleString()}
              </p>
            )}
          </div>
          <button
            type="button"
            onClick={handleAddFolder}
            className="inline-flex items-center gap-1.5 rounded-xl border border-zinc-800 bg-zinc-900 px-3 py-1.5 text-xs text-zinc-200 hover:border-cyan-500/40"
          >
            <FolderPlus className="h-3.5 w-3.5 text-cyan-400" />
            Add Folder
          </button>
        </div>

        <div className="flex flex-wrap gap-2">
          {watchedFolders.map((folder) => (
            <div
              key={folder}
              className="inline-flex items-center gap-2 rounded-xl border border-zinc-800 bg-black px-3 py-1.5 font-mono text-xs text-zinc-300"
            >
              <span>{folder}</span>
              {watchedFolders.length > 1 && (
                <button
                  type="button"
                  onClick={() => void handleRemoveFolder(folder)}
                  className="text-zinc-500 hover:text-rose-400"
                  title="Remove folder"
                >
                  &times;
                </button>
              )}
            </div>
          ))}
        </div>
      </section>

      {/* Inspected Downloads */}
      <section className="space-y-4 rounded-2xl border border-zinc-800/80 bg-[#09090d] p-5">
        <div className="flex items-center justify-between">
          <div className="flex items-center gap-2">
            <HardDriveDownload className="h-4 w-4 text-cyan-400" />
            <h2 className="text-xs font-semibold uppercase tracking-wider text-zinc-300">
              Inspected Downloads ({events.length})
            </h2>
          </div>
          {events.length > 0 && (
            <button
              type="button"
              onClick={handleClear}
              className="inline-flex items-center gap-1.5 rounded-lg border border-zinc-800 bg-zinc-900 px-2.5 py-1 text-[11px] text-zinc-400 hover:text-rose-300"
            >
              <Trash2 className="h-3 w-3" />
              Clear Log
            </button>
          )}
        </div>

        {events.length === 0 ? (
          <div className="rounded-xl border border-dashed border-zinc-800 bg-black/40 p-8 text-center">
            <p className="text-xs text-zinc-400">
              No new downloads recorded yet. New <span className="font-mono text-zinc-300">.exe</span>,{" "}
              <span className="font-mono text-zinc-300">.msi</span>,{" "}
              <span className="font-mono text-zinc-300">.ps1</span>,{" "}
              <span className="font-mono text-zinc-300">.zip</span> files finished in
              your watched folders will appear here automatically.
            </p>
          </div>
        ) : (
          <div className="space-y-3">
            {events.map((ev) => (
              <div
                key={ev.id}
                className="space-y-3 rounded-xl border border-zinc-800/80 bg-black/50 p-4"
              >
                <div className="flex flex-wrap items-start justify-between gap-3">
                  <div className="min-w-0 flex-1">
                    <div className="flex flex-wrap items-center gap-2">
                      <span
                        className={`inline-flex items-center gap-1 rounded-full border px-2.5 py-0.5 text-[10px] font-semibold uppercase ${riskBadge(
                          ev.riskLevel
                        )}`}
                      >
                        <ShieldAlert className="h-3 w-3" />
                        {ev.riskLevel}
                      </span>
                      <span className="text-sm font-semibold text-white">{ev.fileName}</span>
                      <span className="text-xs text-zinc-500">{formatBytes(ev.sizeBytes)}</span>
                      {ev.doubleExtension && (
                        <span className="rounded-full border border-rose-500/40 bg-rose-500/15 px-2 py-0.5 font-mono text-[10px] text-rose-300">
                          Double Ext: {ev.doubleExtension}
                        </span>
                      )}
                    </div>
                    <p className="mt-1 truncate font-mono text-[11px] text-zinc-500">{ev.path}</p>
                  </div>

                  <div className="flex items-center gap-2">
                    <span
                      className={`rounded-lg border px-2.5 py-1 text-[11px] font-medium ${
                        ev.signatureStatus === "Valid"
                          ? "border-emerald-500/30 bg-emerald-500/10 text-emerald-300"
                          : "border-amber-500/30 bg-amber-500/10 text-amber-300"
                      }`}
                    >
                      {ev.signatureStatus === "Valid"
                        ? `Signed: ${ev.signer ?? "Valid"}`
                        : `Authenticode: ${ev.signatureStatus}`}
                    </span>
                    <button
                      type="button"
                      disabled={busyId === ev.id}
                      onClick={() => void handleQuarantine(ev)}
                      className="inline-flex items-center gap-1 rounded-lg border border-rose-500/30 bg-rose-500/10 px-2.5 py-1 text-[11px] font-medium text-rose-300 hover:bg-rose-500/20 disabled:opacity-40"
                    >
                      <ShieldBan className="h-3.5 w-3.5" />
                      Quarantine
                    </button>
                  </div>
                </div>

                {/* Hashes */}
                <div className="grid gap-2 text-[11px] md:grid-cols-2">
                  <div className="flex items-center justify-between gap-2 rounded-lg border border-zinc-800/70 bg-[#09090d] px-2.5 py-1.5">
                    <span className="truncate font-mono text-zinc-400">
                      <strong className="text-zinc-300">SHA-256:</strong> {ev.sha256}
                    </span>
                    <button
                      type="button"
                      onClick={() => {
                        void navigator.clipboard.writeText(ev.sha256);
                        setCopied(`s:${ev.id}`);
                        setTimeout(() => setCopied(null), 1500);
                      }}
                      className="shrink-0 text-zinc-500 hover:text-cyan-400"
                    >
                      {copied === `s:${ev.id}` ? (
                        <CheckCircle2 className="h-3.5 w-3.5 text-emerald-400" />
                      ) : (
                        <Copy className="h-3.5 w-3.5" />
                      )}
                    </button>
                  </div>

                  <div className="flex items-center justify-between gap-2 rounded-lg border border-zinc-800/70 bg-[#09090d] px-2.5 py-1.5">
                    <span className="truncate font-mono text-zinc-400">
                      <strong className="text-zinc-300">BLAKE3:</strong> {ev.blake3}
                    </span>
                    <button
                      type="button"
                      onClick={() => {
                        void navigator.clipboard.writeText(ev.blake3);
                        setCopied(`b:${ev.id}`);
                        setTimeout(() => setCopied(null), 1500);
                      }}
                      className="shrink-0 text-zinc-500 hover:text-cyan-400"
                    >
                      {copied === `b:${ev.id}` ? (
                        <CheckCircle2 className="h-3.5 w-3.5 text-emerald-400" />
                      ) : (
                        <Copy className="h-3.5 w-3.5" />
                      )}
                    </button>
                  </div>
                </div>

                {/* Official Checksum Compare */}
                <div className="flex flex-wrap items-center gap-2 pt-1">
                  <input
                    type="text"
                    value={checksumInputs[ev.id] ?? ev.expectedChecksum ?? ""}
                    onChange={(e) =>
                      setChecksumInputs((prev) => ({ ...prev, [ev.id]: e.target.value }))
                    }
                    placeholder="Paste official SHA-256 or BLAKE3 checksum to verify..."
                    className="min-w-64 flex-1 rounded-lg border border-zinc-800 bg-[#09090d] px-3 py-1.5 font-mono text-[11px] text-zinc-200 focus:border-cyan-500 focus:outline-none"
                  />
                  <button
                    type="button"
                    disabled={busyId === ev.id}
                    onClick={() => void handleVerifyChecksum(ev.id)}
                    className="rounded-lg border border-zinc-800 bg-zinc-900 px-3 py-1.5 text-[11px] font-semibold text-zinc-200 hover:border-cyan-500/40"
                  >
                    Compare Checksum
                  </button>
                  {ev.checksumMatch !== null && (
                    <span
                      className={`rounded-lg border px-2.5 py-1 text-[11px] font-semibold ${
                        ev.checksumMatch
                          ? "border-emerald-500/40 bg-emerald-500/15 text-emerald-300"
                          : "border-rose-500/40 bg-rose-500/15 text-rose-300"
                      }`}
                    >
                      {ev.checksumMatch ? "MATCHES OFFICIAL HASH" : "CHECKSUM MISMATCH"}
                    </span>
                  )}
                </div>
              </div>
            ))}
          </div>
        )}
      </section>
    </div>
  );
}
