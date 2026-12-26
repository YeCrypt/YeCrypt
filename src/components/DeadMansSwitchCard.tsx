import { useEffect, useState } from "react";
import { open } from "@tauri-apps/plugin-dialog";
import { AlertTriangle, FolderOpen, HeartHandshake, RefreshCw, ShieldAlert } from "lucide-react";
import { api } from "../lib/tauri";
import Select from "./Select";

type DmsStatus = Awaited<ReturnType<typeof api.getDeadMansSwitchStatus>>;

export function DeadMansSwitchCard() {
  const [status, setStatus] = useState<DmsStatus | null>(null);
  const [busy, setBusy] = useState(false);

  useEffect(() => {
    void api.getDeadMansSwitchStatus().then(setStatus).catch(() => {});
  }, []);

  if (!status) return null;

  const save = async (patch: Partial<DmsStatus>) => {
    setBusy(true);
    try {
      const next = await api.configureDeadMansSwitch({
        enabled: patch.enabled ?? status.enabled,
        checkInDays: patch.checkInDays ?? status.checkInDays,
        uploadHeirPackageToCloud:
          patch.uploadHeirPackageToCloud ?? status.uploadHeirPackageToCloud,
        exportFolder:
          patch.exportFolder !== undefined ? patch.exportFolder : status.exportFolder,
        dismountVirtualDisks:
          patch.dismountVirtualDisks ?? status.dismountVirtualDisks,
        invalidateExtensionSessions:
          patch.invalidateExtensionSessions ?? status.invalidateExtensionSessions,
        lockVault: patch.lockVault ?? status.lockVault,
      });
      setStatus(next);
    } finally {
      setBusy(false);
    }
  };

  const handleCheckIn = async () => {
    setBusy(true);
    try {
      setStatus(await api.checkinDeadMansSwitch());
    } finally {
      setBusy(false);
    }
  };

  const handleTriggerNow = async () => {
    setBusy(true);
    try {
      setStatus(await api.triggerLostDeviceLockdown());
    } finally {
      setBusy(false);
    }
  };

  return (
    <section className="space-y-4 rounded-2xl border border-zinc-800/80 bg-[#09090d] p-5 shadow-xl">
      <div className="flex flex-wrap items-center justify-between gap-3">
        <div className="flex items-center gap-3">
          <div className="flex h-10 w-10 items-center justify-center rounded-xl bg-amber-500/10 text-amber-400">
            <HeartHandshake className="h-5 w-5" />
          </div>
          <div>
            <h3 className="text-sm font-semibold text-white">
              Dead Man&apos;s Switch & Lost-Device Lockdown
            </h3>
            <p className="text-xs text-zinc-400">
              Requires a periodic check-in. On prolonged absence or manual lockdown, dismounts virtual drives, ends extension sessions, locks the vault and uploads your sealed Heir package to Cloud Sync.
            </p>
          </div>
        </div>
        <button
          type="button"
          disabled={busy}
          onClick={() => void save({ enabled: !status.enabled })}
          className={`rounded-full px-3.5 py-1 text-xs font-semibold transition ${
            status.enabled
              ? "bg-emerald-500/15 text-emerald-300 ring-1 ring-emerald-500/30"
              : "bg-zinc-900 text-zinc-400 ring-1 ring-zinc-800 hover:text-zinc-200"
          }`}
        >
          {status.enabled ? "Enabled" : "Disabled"}
        </button>
      </div>

      <div className="grid gap-3 rounded-xl border border-zinc-800/80 bg-black/50 p-4 text-xs sm:grid-cols-2">
        <label className="flex items-center justify-between gap-2 text-zinc-300">
          <span className="text-zinc-400">Check-in deadline</span>
          <Select
            value={status.checkInDays}
            disabled={busy}
            onChange={(e) => void save({ checkInDays: Number(e.target.value) })}
            className="rounded-lg border border-zinc-800 bg-black px-2.5 py-1 text-xs text-zinc-100"
          >
            <option value={3}>Every 3 days</option>
            <option value={7}>Every 7 days</option>
            <option value={14}>Every 14 days</option>
            <option value={30}>Every 30 days</option>
            <option value={90}>Every 90 days</option>
          </Select>
        </label>

        <div className="flex items-center justify-between text-zinc-400">
          <span>
            Last check-in:{" "}
            <strong className="text-zinc-200">
              {new Date(status.lastCheckinAt).toLocaleDateString()}
            </strong>{" "}
            ({status.daysRemaining}d remaining)
          </span>
          <button
            type="button"
            disabled={busy}
            onClick={() => void handleCheckIn()}
            className="inline-flex items-center gap-1 rounded-lg border border-cyan-500/40 bg-cyan-500/10 px-2.5 py-1 text-[11px] font-medium text-cyan-300 hover:bg-cyan-500/20"
          >
            <RefreshCw className="h-3 w-3" /> Check in now
          </button>
        </div>

        <label className="flex items-center gap-2 text-zinc-300">
          <input
            type="checkbox"
            checked={status.uploadHeirPackageToCloud}
            disabled={busy}
            onChange={(e) => void save({ uploadHeirPackageToCloud: e.target.checked })}
            className="accent-cyan-400"
          />
          Upload sealed Heir package to Cloud Sync
        </label>
        <label className="flex items-center gap-2 text-zinc-300">
          <input
            type="checkbox"
            checked={status.dismountVirtualDisks}
            disabled={busy}
            onChange={(e) => void save({ dismountVirtualDisks: e.target.checked })}
            className="accent-cyan-400"
          />
          Dismount all virtual drives
        </label>

        <div className="sm:col-span-2 flex flex-wrap items-center justify-between gap-2 pt-2 border-t border-zinc-800/60">
          <div className="min-w-0 flex-1">
            <span className="text-zinc-400">Local inheritance export folder: </span>
            <span className="font-mono text-[11px] text-zinc-200">
              {status.exportFolder ?? "Not set (Cloud Sync only)"}
            </span>
          </div>
          <div className="flex items-center gap-2">
            <button
              type="button"
              disabled={busy}
              onClick={async () => {
                const picked = await open({ directory: true, multiple: false });
                if (picked && !Array.isArray(picked)) {
                  await save({ exportFolder: picked });
                }
              }}
              className="inline-flex items-center gap-1 rounded-lg border border-zinc-800 bg-zinc-900 px-2.5 py-1 text-[11px] text-zinc-200 hover:bg-zinc-800 cursor-pointer"
            >
              <FolderOpen className="h-3 w-3 text-cyan-400" /> Choose Folder
            </button>
            {status.exportFolder && (
              <button
                type="button"
                disabled={busy}
                onClick={() => void save({ exportFolder: null })}
                className="rounded-lg border border-zinc-800 bg-zinc-900 px-2 py-1 text-[11px] text-zinc-400 hover:text-zinc-200 cursor-pointer"
              >
                Clear
              </button>
            )}
          </div>
        </div>
        <label className="flex items-center gap-2 text-zinc-300">
          <input
            type="checkbox"
            checked={status.invalidateExtensionSessions}
            disabled={busy}
            onChange={(e) =>
              void save({ invalidateExtensionSessions: e.target.checked })
            }
            className="accent-cyan-400"
          />
          Invalidate browser extension sessions
        </label>
        <label className="flex items-center gap-2 text-zinc-300">
          <input
            type="checkbox"
            checked={status.lockVault}
            disabled={busy}
            onChange={(e) => void save({ lockVault: e.target.checked })}
            className="accent-cyan-400"
          />
          Lock vault & wipe memory
        </label>
      </div>

      {status.lastActionSummary && (
        <div className="flex items-start gap-2 rounded-xl border border-rose-500/35 bg-rose-500/10 px-4 py-2.5 text-xs text-rose-200">
          <ShieldAlert className="mt-0.5 h-4 w-4 shrink-0 text-rose-400" />
          <span>{status.lastActionSummary}</span>
        </div>
      )}

      <div className="flex justify-end">
        <button
          type="button"
          disabled={busy}
          onClick={() => void handleTriggerNow()}
          className="inline-flex items-center gap-1.5 rounded-xl border border-rose-500/40 bg-rose-500/10 px-3.5 py-2 text-xs font-semibold text-rose-300 hover:bg-rose-500/20 disabled:opacity-40"
        >
          <AlertTriangle className="h-3.5 w-3.5" />
          Trigger Lost-Device Lockdown Now
        </button>
      </div>
    </section>
  );
}
