import { useEffect, useState } from "react";
import { open, save } from "@tauri-apps/plugin-dialog";
import {
  AlertTriangle,
  CheckCircle2,
  FolderOpen,
  Plane,
  RotateCcw,
} from "lucide-react";
import { api } from "../lib/tauri";

type TravelStatus = Awaited<ReturnType<typeof api.getTravelModeStatus>>;

export function TravelModePage() {
  const [status, setStatus] = useState<TravelStatus | null>(null);
  const [backupPath, setBackupPath] = useState("");
  const [passphrase, setPassphrase] = useState("");
  const [cleanLabel, setCleanLabel] = useState("Work / Travel Profile");
  const [shredPasses, setShredPasses] = useState(3);

  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [notice, setNotice] = useState<string | null>(null);

  useEffect(() => {
    api
      .getTravelModeStatus()
      .then((st) => {
        setStatus(st);
        if (st.backupPath) setBackupPath(st.backupPath);
      })
      .catch(() => {});
  }, []);

  const handleActivate = async () => {
    if (!backupPath.trim()) {
      setError("Choose an external / USB / cloud-synced destination for the .yec-backup file.");
      return;
    }
    if (passphrase.length < 8) {
      setError("Enter a passphrase of at least 8 characters to protect the travel backup.");
      return;
    }
    setBusy(true);
    setError(null);
    setNotice(null);
    try {
      const next = await api.activateTravelMode({
        backupPath: backupPath.trim(),
        passphrase,
        shredPasses,
        cleanProfileLabel: cleanLabel.trim() || undefined,
      });
      setStatus(next);
      setPassphrase("");
      setNotice("Travel Mode active! Sensitive vaults backed up & shredded locally.");
    } catch (e) {
      setError(String(e));
    } finally {
      setBusy(false);
    }
  };

  const handleRestore = async () => {
    if (!backupPath.trim() || !passphrase) {
      setError("Provide the travel .yec-backup file path and passphrase to restore.");
      return;
    }
    setBusy(true);
    setError(null);
    setNotice(null);
    try {
      const next = await api.restoreFromTravelMode({
        backupPath: backupPath.trim(),
        passphrase,
      });
      setStatus(next);
      setPassphrase("");
      setNotice("Vaults restored from travel backup. Travel Mode deactivated.");
    } catch (e) {
      setError(String(e));
    } finally {
      setBusy(false);
    }
  };

  return (
    <div className="space-y-6">
      <div>
        <h1 className="text-2xl font-bold tracking-tight text-white">
          Travel Mode (Border &amp; Transit Protection)
        </h1>
        <p className="mt-1 text-sm text-zinc-400">
          Before traveling, export an encrypted <code className="text-zinc-300">.yec-backup</code>{" "}
          to external media or Cloud Sync, securely shred sensitive local vaults from this machine,
          and keep only a clean secondary profile active until you return.
        </p>
      </div>

      {error && (
        <div className="rounded-xl border border-rose-500/40 bg-rose-500/10 p-3 text-sm text-rose-300">
          {error}
        </div>
      )}
      {notice && (
        <div className="rounded-xl border border-emerald-500/40 bg-emerald-500/10 p-3 text-sm text-emerald-300">
          {notice}
        </div>
      )}

      {status && (
        <section
          className={`rounded-2xl border p-4 flex flex-wrap items-center justify-between gap-3 ${
            status.active
              ? "border-amber-500/40 bg-amber-500/10"
              : "border-zinc-800/80 bg-[#09090d]"
          }`}
        >
          <div className="flex items-center gap-3">
            <Plane className={`h-5 w-5 ${status.active ? "text-amber-400" : "text-cyan-400"}`} />
            <div>
              <div className="text-sm font-bold text-white">
                {status.active ? "Travel Mode ACTIVE" : "Travel Mode Inactive (Full Vaults Loaded)"}
              </div>
              <div className="text-xs text-zinc-400">
                {status.active
                  ? `Active profile: ${status.cleanProfileLabel} · Activated ${status.activatedAt}`
                  : "All vaults remain on this device until you activate Travel Mode."}
              </div>
            </div>
          </div>
          {status.active && status.shreddedVaults.length > 0 && (
            <span className="rounded-full border border-amber-500/40 bg-black/40 px-3 py-1 text-[11px] font-mono text-amber-200">
              {status.shreddedVaults.length} vault(s) cleared
            </span>
          )}
        </section>
      )}

      <section className="rounded-2xl border border-zinc-800/80 bg-[#09090d] p-5 space-y-4">
        <div className="grid gap-3 md:grid-cols-2">
          <div>
            <label className="mb-1 block text-[11px] text-zinc-400">
              Travel Backup File (.yec-backup — USB, Cloud folder, or offline media)
            </label>
            <div className="flex gap-2">
              <input
                type="text"
                value={backupPath}
                onChange={(e) => setBackupPath(e.target.value)}
                placeholder="Select destination or existing travel .yec-backup..."
                className="flex-1 rounded-xl border border-zinc-800 bg-zinc-950 px-3 py-2 font-mono text-xs text-zinc-100 focus:border-cyan-500/50 focus:outline-none"
              />
              <button
                type="button"
                onClick={async () => {
                  const p = status?.active
                    ? await open({
                        multiple: false,
                        filters: [{ name: "YeCrypt Backup", extensions: ["yec-backup"] }],
                      })
                    : await save({
                        defaultPath: `yecrypt-travel-${new Date().toISOString().slice(0, 10)}.yec-backup`,
                        filters: [{ name: "YeCrypt Backup", extensions: ["yec-backup"] }],
                      });
                  if (p && !Array.isArray(p)) setBackupPath(p);
                }}
                className="inline-flex items-center gap-1 rounded-xl border border-zinc-800 bg-zinc-900 px-3 py-2 text-xs text-zinc-200 hover:bg-zinc-800 cursor-pointer"
              >
                <FolderOpen className="h-3.5 w-3.5 text-cyan-400" /> Browse
              </button>
            </div>
          </div>

          <div>
            <label className="mb-1 block text-[11px] text-zinc-400">
              Travel Backup Passphrase (min. 8 chars)
            </label>
            <input
              type="password"
              value={passphrase}
              onChange={(e) => setPassphrase(e.target.value)}
              placeholder="Strong passphrase to seal/unseal travel backup..."
              className="w-full rounded-xl border border-zinc-800 bg-zinc-950 px-3 py-2 text-xs text-zinc-100 focus:border-cyan-500/50 focus:outline-none"
            />
          </div>
        </div>

        {!status?.active && (
          <div className="grid gap-3 md:grid-cols-2">
            <div>
              <label className="mb-1 block text-[11px] text-zinc-400">Clean Profile Label</label>
              <input
                type="text"
                value={cleanLabel}
                onChange={(e) => setCleanLabel(e.target.value)}
                className="w-full rounded-xl border border-zinc-800 bg-zinc-950 px-3 py-2 text-xs text-zinc-100 focus:border-cyan-500/50 focus:outline-none"
              />
            </div>
            <div>
              <label className="mb-1 block text-[11px] text-zinc-400">Shred Passes</label>
              <select
                value={shredPasses}
                onChange={(e) => setShredPasses(Number(e.target.value))}
                className="w-full rounded-xl border border-zinc-800 bg-zinc-950 px-3 py-2 text-xs text-zinc-200"
              >
                <option value={1}>1 pass (SSD / NVMe)</option>
                <option value={3}>3 passes (Standard)</option>
              </select>
            </div>
          </div>
        )}

        <div className="flex flex-wrap items-center justify-between gap-3 border-t border-zinc-800/70 pt-3">
          <div className="flex items-center gap-2 text-xs text-amber-300">
            <AlertTriangle className="h-4 w-4 shrink-0" />
            <span>
              Store the `.yec-backup` off this device before boarding; activating clears local vault
              secrets.
            </span>
          </div>
          <div className="flex gap-2">
            {!status?.active ? (
              <button
                type="button"
                disabled={busy}
                onClick={() => void handleActivate()}
                className="inline-flex items-center gap-2 rounded-xl bg-amber-500 px-4 py-2 text-xs font-semibold text-zinc-950 hover:bg-amber-400 disabled:opacity-50 cursor-pointer"
              >
                <Plane className="h-3.5 w-3.5" />
                {busy ? "Activating..." : "Activate Travel Mode"}
              </button>
            ) : (
              <button
                type="button"
                disabled={busy}
                onClick={() => void handleRestore()}
                className="inline-flex items-center gap-2 rounded-xl bg-emerald-500 px-4 py-2 text-xs font-semibold text-zinc-950 hover:bg-emerald-400 disabled:opacity-50 cursor-pointer"
              >
                <RotateCcw className="h-3.5 w-3.5" />
                {busy ? "Restoring..." : "Restore Full Vaults"}
              </button>
            )}
          </div>
        </div>
      </section>

      {status?.active && (
        <div className="rounded-xl border border-emerald-500/30 bg-emerald-500/5 p-3 text-xs text-emerald-200 flex items-center gap-2">
          <CheckCircle2 className="h-4 w-4 text-emerald-400" />
          Clean travel profile active. When you arrive safely, click Restore Full Vaults with your
          travel `.yec-backup`.
        </div>
      )}
    </div>
  );
}
