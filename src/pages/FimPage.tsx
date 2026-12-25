import { useEffect, useState } from "react";
import { open } from "@tauri-apps/plugin-dialog";
import {
  CheckCircle2,
  FileCheck2,
  FolderPlus,
  FolderSearch,
  RefreshCw,
  ShieldAlert,
  ShieldBan,
  Trash2,
} from "lucide-react";
import Select from "../components/Select";
import { api } from "../lib/tauri";

type FimStatus = Awaited<ReturnType<typeof api.getFimStatus>>;

const INTERVAL_OPTIONS = [
  { value: "30", label: "Every 30 seconds" },
  { value: "60", label: "Every 1 minute" },
  { value: "300", label: "Every 5 minutes" },
  { value: "900", label: "Every 15 minutes" },
];

export function FimPage() {
  const [status, setStatus] = useState<FimStatus | null>(null);
  const [busy, setBusy] = useState<"scan" | "baseline" | "save" | null>(null);
  const [error, setError] = useState<string | null>(null);

  const load = async () => {
    try {
      const s = await api.getFimStatus();
      setStatus(s);
    } catch (e) {
      setError(String(e));
    }
  };

  useEffect(() => {
    void load();
  }, []);

  const saveConfig = async (enabled: boolean, intervalSeconds: number, folders: string[]) => {
    setBusy("save");
    setError(null);
    try {
      const next = await api.setFimConfig(enabled, intervalSeconds, folders);
      setStatus(next);
    } catch (e) {
      setError(String(e));
    } finally {
      setBusy(null);
    }
  };

  const handleAddFolder = async () => {
    if (!status) return;
    try {
      const chosen = await open({ directory: true, multiple: false, title: "Watch sensitive folder" });
      if (!chosen || typeof chosen !== "string") return;
      if (status.folders.includes(chosen)) return;
      await saveConfig(status.enabled, status.intervalSeconds, [...status.folders, chosen]);
    } catch (e) {
      setError(String(e));
    }
  };

  const handleAddDefaults = async () => {
    if (!status) return;
    try {
      const defaults = await api.getDefaultFimFolders();
      const merged = Array.from(new Set([...status.folders, ...defaults]));
      await saveConfig(status.enabled, status.intervalSeconds, merged);
    } catch (e) {
      setError(String(e));
    }
  };

  const handleRemoveFolder = async (folder: string) => {
    if (!status) return;
    await saveConfig(
      status.enabled,
      status.intervalSeconds,
      status.folders.filter((f) => f !== folder)
    );
  };

  const handleScanNow = async () => {
    setBusy("scan");
    setError(null);
    try {
      const next = await api.scanFimNow();
      setStatus(next);
    } catch (e) {
      setError(String(e));
    } finally {
      setBusy(null);
    }
  };

  const handleRebuildBaseline = async () => {
    setBusy("baseline");
    setError(null);
    try {
      const next = await api.rebuildFimBaseline();
      setStatus(next);
    } catch (e) {
      setError(String(e));
    } finally {
      setBusy(null);
    }
  };

  const handleClearAlerts = async () => {
    try {
      const next = await api.clearFimAlerts();
      setStatus(next);
    } catch (e) {
      setError(String(e));
    }
  };

  const kindBadge = (k: FimStatus["alerts"][number]["kind"]) => {
    if (k === "modified") return "border-amber-500/40 bg-amber-500/15 text-amber-300";
    if (k === "deleted") return "border-rose-500/40 bg-rose-500/15 text-rose-300";
    return "border-cyan-500/40 bg-cyan-500/15 text-cyan-300";
  };

  return (
    <div className="space-y-6">
      <div className="flex flex-wrap items-start justify-between gap-4">
        <div>
          <h1 className="text-2xl font-bold tracking-tight text-white">
            File Integrity Monitor (FIM)
          </h1>
          <p className="mt-1 text-sm text-zinc-400">
            Monitors sensitive folders (.ssh, .kube, .aws, .gnupg, .docker) via BLAKE3 in the background and alerts if files are created, modified, or deleted outside YeCrypt.
          </p>
        </div>

        <div className="flex flex-wrap items-center gap-2">
          <button
            type="button"
            disabled={busy !== null}
            onClick={handleRebuildBaseline}
            className="inline-flex items-center gap-1.5 rounded-xl border border-zinc-800 bg-zinc-900 px-3.5 py-2 text-xs font-medium text-zinc-300 hover:bg-zinc-800 disabled:opacity-50 transition-colors cursor-pointer"
          >
            <FileCheck2 className="h-4 w-4 text-cyan-400" />
            {busy === "baseline" ? "Hashing..." : "Rebuild Baseline"}
          </button>
          <button
            type="button"
            disabled={busy !== null}
            onClick={handleScanNow}
            className="inline-flex items-center gap-2 rounded-xl bg-cyan-500 px-4 py-2 text-sm font-semibold text-zinc-950 hover:bg-cyan-400 disabled:opacity-50 transition-colors cursor-pointer"
          >
            <RefreshCw className={`h-4 w-4 ${busy === "scan" ? "animate-spin" : ""}`} />
            {busy === "scan" ? "Checking..." : "Scan Now"}
          </button>
        </div>
      </div>

      {error && (
        <div className="rounded-xl border border-rose-500/40 bg-rose-500/10 p-3 text-sm text-rose-300">
          {error}
        </div>
      )}

      {status && (
        <>
          {/* KPIs */}
          <div className="grid grid-cols-2 gap-3 sm:grid-cols-4">
            <div className="rounded-2xl border border-zinc-800/80 bg-[#09090d] p-4">
              <div className="text-xs text-zinc-400">Watched Folders</div>
              <div className="mt-1 text-2xl font-bold text-zinc-100">{status.folders.length}</div>
            </div>
            <div className="rounded-2xl border border-zinc-800/80 bg-[#09090d] p-4">
              <div className="text-xs text-zinc-400">Baselined Files</div>
              <div className="mt-1 text-2xl font-bold text-cyan-200">
                {status.baselineCount.toLocaleString()}
              </div>
              <div className="mt-0.5 text-[11px] text-zinc-500">BLAKE3 verified</div>
            </div>
            <div className="rounded-2xl border border-zinc-800/80 bg-[#09090d] p-4">
              <div className="text-xs text-zinc-400">Integrity Alerts</div>
              <div
                className={`mt-1 text-2xl font-bold ${
                  status.alerts.length > 0 ? "text-rose-300" : "text-emerald-300"
                }`}
              >
                {status.alerts.length}
              </div>
            </div>
            <div className="rounded-2xl border border-zinc-800/80 bg-[#09090d] p-4">
              <div className="text-xs text-zinc-400">Last Scan</div>
              <div className="mt-1 text-xs font-mono text-zinc-200">
                {status.lastScanAt ?? "Never"}
              </div>
              <div className="mt-1 text-[11px] text-zinc-500">
                Watchdog: {status.enabled ? "Active" : "Paused"}
              </div>
            </div>
          </div>

          {/* Configuration & Folders */}
          <div className="rounded-2xl border border-zinc-800/80 bg-[#09090d] p-4 space-y-4">
            <div className="flex flex-wrap items-center justify-between gap-3">
              <label className="inline-flex items-center gap-2 text-xs font-medium text-zinc-200 cursor-pointer">
                <input
                  type="checkbox"
                  checked={status.enabled}
                  onChange={(e) =>
                    void saveConfig(e.target.checked, status.intervalSeconds, status.folders)
                  }
                  className="rounded border-zinc-700 bg-zinc-900 accent-cyan-500"
                />
                Enable background BLAKE3 watchdog &amp; desktop alerts
              </label>

              <div className="flex flex-wrap items-center gap-2">
                <div className="min-w-170px">
                  <Select
                    value={String(status.intervalSeconds)}
                    onChange={(e) =>
                      void saveConfig(status.enabled, Number(e.target.value), status.folders)
                    }
                  >
                    {INTERVAL_OPTIONS.map((o) => (
                      <option key={o.value} value={o.value}>
                        {o.label}
                      </option>
                    ))}
                  </Select>
                </div>
                <button
                  type="button"
                  onClick={handleAddDefaults}
                  className="inline-flex items-center gap-1.5 rounded-xl border border-zinc-800 bg-zinc-950/70 px-3 py-1.5 text-xs text-zinc-300 hover:bg-zinc-800 cursor-pointer"
                >
                  <FolderSearch className="h-3.5 w-3.5 text-cyan-400" />
                  Add Defaults
                </button>
                <button
                  type="button"
                  onClick={handleAddFolder}
                  className="inline-flex items-center gap-1.5 rounded-xl border border-cyan-500/30 bg-cyan-500/10 px-3 py-1.5 text-xs font-medium text-cyan-300 hover:bg-cyan-500/20 cursor-pointer"
                >
                  <FolderPlus className="h-3.5 w-3.5" />
                  Add Folder
                </button>
              </div>
            </div>

            {status.folders.length === 0 ? (
              <div className="text-xs text-zinc-500">
                No folders configured yet. Click &ldquo;Add Defaults&rdquo; or &ldquo;Add Folder&rdquo;.
              </div>
            ) : (
              <div className="grid grid-cols-1 gap-2 sm:grid-cols-2">
                {status.folders.map((f) => (
                  <div
                    key={f}
                    className="flex items-center justify-between gap-2 rounded-xl border border-zinc-800/80 bg-zinc-950/60 px-3 py-2 text-xs"
                  >
                    <span className="font-mono text-zinc-300 truncate">{f}</span>
                    <button
                      type="button"
                      onClick={() => void handleRemoveFolder(f)}
                      title="Stop watching folder"
                      className="rounded p-1 text-zinc-500 hover:text-rose-400 cursor-pointer"
                    >
                      <Trash2 className="h-3.5 w-3.5" />
                    </button>
                  </div>
                ))}
              </div>
            )}
          </div>

          {/* Alerts */}
          <div className="rounded-2xl border border-zinc-800/80 bg-[#09090d] p-4 space-y-3">
            <div className="flex items-center justify-between gap-2">
              <div className="flex items-center gap-2 text-sm font-semibold text-zinc-100">
                <ShieldAlert className="h-4 w-4 text-cyan-400" />
                Integrity Alerts ({status.alerts.length})
              </div>
              {status.alerts.length > 0 && (
                <button
                  type="button"
                  onClick={handleClearAlerts}
                  className="rounded-lg border border-zinc-800 bg-zinc-950 px-2.5 py-1 text-xs text-zinc-400 hover:text-zinc-200 cursor-pointer"
                >
                  Clear Alerts
                </button>
              )}
            </div>

            {status.alerts.length === 0 ? (
              <div className="rounded-xl border border-emerald-500/30 bg-emerald-500/5 p-6 text-center space-y-1">
                <CheckCircle2 className="mx-auto h-6 w-6 text-emerald-400" />
                <div className="text-xs font-medium text-emerald-200">
                  No unauthorized file modifications detected
                </div>
              </div>
            ) : (
              <div className="space-y-2.5">
                {status.alerts.map((a) => (
                  <div
                    key={a.id}
                    className="rounded-xl border border-zinc-800/80 bg-zinc-950/70 p-3 space-y-1.5"
                  >
                    <div className="flex flex-wrap items-center justify-between gap-2">
                      <div className="flex items-center gap-2">
                        <span
                          className={`rounded border px-2 py-0.5 text-[10px] font-semibold uppercase ${kindBadge(
                            a.kind
                          )}`}
                        >
                          {a.kind}
                        </span>
                        <span className="font-mono text-xs text-zinc-100 break-all">{a.path}</span>
                      </div>
                      <div className="flex items-center gap-2">
                        {a.kind !== "deleted" && (
                          <button
                            type="button"
                            onClick={async () => {
                              setError(null);
                              try {
                                await api.quarantineFile(
                                  a.path,
                                  "File Integrity Monitor",
                                  `FIM ${a.kind} alert detected at ${a.detectedAt}`
                                );
                              } catch (err) {
                                setError(String(err));
                              }
                            }}
                            className="inline-flex items-center gap-1 rounded-lg border border-rose-500/30 bg-rose-500/10 px-2 py-0.5 text-[11px] font-medium text-rose-300 hover:bg-rose-500/20 cursor-pointer"
                            title="Encrypt file to .yec Quarantine and shred original"
                          >
                            <ShieldBan className="h-3 w-3" /> Quarantine
                          </button>
                        )}
                        <span className="text-[11px] text-zinc-500">{a.detectedAt}</span>
                      </div>
                    </div>
                    {(a.oldHash || a.newHash) && (
                      <div className="font-mono text-[10px] text-zinc-500 break-all">
                        {a.oldHash ? `Old: ${a.oldHash.slice(0, 16)}…` : ""}
                        {a.oldHash && a.newHash ? "  →  " : ""}
                        {a.newHash ? `New: ${a.newHash.slice(0, 16)}…` : ""}
                      </div>
                    )}
                  </div>
                ))}
              </div>
            )}
          </div>
        </>
      )}
    </div>
  );
}
