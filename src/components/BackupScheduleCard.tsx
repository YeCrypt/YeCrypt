import { useEffect, useState } from "react";
import {
  AlertTriangle,
  CalendarClock,
  CheckCircle2,
  Cloud,
  FolderOpen,
  Loader2,
  Play,
  RefreshCw,
  RotateCcw,
  Upload,
  ShieldCheck,
  XCircle,
} from "lucide-react";
import { open } from "@tauri-apps/plugin-dialog";
import { api, formatBytes } from "../lib/tauri";
import { startBgTask } from "../lib/bgTasks";
import Select from "./Select";
import { useMasterConfirm } from "./MasterConfirm";
import type { BackupScheduleStatus, CloudProvider } from "../types/crypto";

const INTERVALS = [
  { v: 1, l: "Every hour" },
  { v: 6, l: "Every 6 hours" },
  { v: 24, l: "Daily" },
  { v: 72, l: "Every 3 days" },
  { v: 168, l: "Weekly" },
];
const PROVIDERS: Array<{ v: CloudProvider; l: string }> = [
  { v: "googleDrive", l: "Google Drive" },
  { v: "dropbox", l: "Dropbox" },
  { v: "oneDrive", l: "OneDrive" },
  { v: "s3", l: "Amazon S3" },
  { v: "r2", l: "Cloudflare R2" },
  { v: "sftp", l: "SFTP" },
];

/** Settings card: automatic encrypted backups with retention and a restore test on every run. */
export function BackupScheduleCard() {
  const [st, setSt] = useState<BackupScheduleStatus | null>(null);
  const [enabled, setEnabled] = useState(false);
  const [hours, setHours] = useState(24);
  const [keep, setKeep] = useState(7);
  const [folder, setFolder] = useState("");
  const [clouds, setClouds] = useState<CloudProvider[]>([]);
  const [pass, setPass] = useState("");
  const [busy, setBusy] = useState<"save" | "run" | "verify" | "verifyCloud" | "restore" | "restoreFile" | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [notice, setNotice] = useState<string | null>(null);

  const apply = (s: BackupScheduleStatus) => {
    setSt(s);
    setEnabled(s.config.enabled);
    setHours(s.config.intervalHours);
    setKeep(s.config.keep);
    setFolder(s.config.folder ?? "");
    const list =
      s.config.cloudProviders && s.config.cloudProviders.length > 0
        ? s.config.cloudProviders
        : s.config.cloudProvider
          ? [s.config.cloudProvider]
          : [];
    setClouds(list);
  };

  const toggleCloud = (p: CloudProvider) => {
    setClouds((prev) => (prev.includes(p) ? prev.filter((x) => x !== p) : [...prev, p]));
  };

  useEffect(() => {
    api.getBackupSchedule().then(apply).catch((e) => setError(String(e)));
  }, []);

  // Pick up a run that finished in the background.
  useEffect(() => {
    const t = window.setInterval(() => {
      api.getBackupSchedule().then((s) => setSt((cur) => (cur ? { ...cur, config: s.config, nextRunAt: s.nextRunAt, backups: s.backups, running: s.running } : s))).catch(() => {});
    }, 15000);
    return () => window.clearInterval(t);
  }, []);

  const save = async () => {
    setBusy("save");
    setError(null);
    setNotice(null);
    try {
      const s = await api.setBackupSchedule({
        enabled,
        intervalHours: hours,
        keep,
        folder: folder.trim() || null,
        cloudProvider: clouds[0] ?? null,
        cloudProviders: clouds,
        passphrase: pass || undefined,
      });
      setPass("");
      apply(s);
      setNotice(enabled ? "Schedule saved." : "Schedule saved (off).");
    } catch (err) {
      setError(String(err));
    } finally {
      setBusy(null);
    }
  };

  const runNow = async () => {
    setBusy("run");
    setError(null);
    setNotice(null);
    try {
      const msg = await startBgTask(
        {
          id: "backup-now",
          label: "Backing up the vault",
          route: "/settings?tab=vault",
          doneMessage: (m: string) => `Backup done: ${m}.`,
        },
        () => api.runBackupNow()
      );
      setNotice(`Backup done: ${msg}.`);
    } catch (err) {
      setError(String(err));
    } finally {
      setBusy(null);
      api.getBackupSchedule().then(apply).catch(() => {});
    }
  };

  const restoreTest = async () => {
    setBusy("restore");
    setError(null);
    setNotice(null);
    try {
      setNotice(`Restore test passed: ${await api.runRestoreTestNow()}.`);
    } catch (err) {
      setError(String(err));
    } finally {
      setBusy(null);
      api.getBackupSchedule().then(apply).catch(() => {});
    }
  };

  const verifyCloud = async () => {
    setBusy("verifyCloud");
    setError(null);
    setNotice(null);
    try {
      const s = await api.verifyCloudReplication();
      apply(s);
      const reps = s.config.cloudReplication ?? [];
      const diverged = reps.filter((r) => r.diverged || !r.ok);
      if (diverged.length > 0) {
        setError(`BLAKE3 divergence or failure detected on ${diverged.length} provider(s).`);
      } else {
        setNotice(`All ${reps.length} cloud copies match BLAKE3 hash.`);
      }
    } catch (err) {
      setError(String(err));
    } finally {
      setBusy(null);
    }
  };

  const verify = async (path: string) => {
    setBusy("verify");
    setError(null);
    setNotice(null);
    try {
      const v = await api.verifyBackupFile(path);
      setNotice(`Restore test passed: opened with the saved passphrase, ${v.items} items.`);
    } catch (err) {
      setError(`Restore test failed: ${String(err)}`);
    } finally {
      setBusy(null);
    }
  };

  const confirmMaster = useMasterConfirm();
  const restore = async (path: string, name: string) => {
    const ok = await confirmMaster({
      title: "Restore this backup?",
      description: `${name} will be restored into the vault with the saved backup passphrase. Items the vault already has are kept; the ones it is missing are added.`,
      confirmLabel: "Restore",
    });
    if (!ok) return;
    setBusy("restoreFile");
    setError(null);
    setNotice(null);
    try {
      const r = await api.restoreBackupFile(path, true);
      if (name.endsWith(".yec-snapshot")) {
        setNotice(
          `Restored locked snapshot ${name}: ${r.fileCount} encrypted vault file(s) restored. Missing files were added without overwriting existing data.`
        );
      } else {
        setNotice(
          `Restored ${name}: ${r.passwordCount} passwords, ${r.otpCount} 2FA entries, ${r.noteCount} notes, ${r.pqcKeyCount} PQC keys, ${r.signingKeyCount} signing keys, ${r.envCount} env entries, ${r.fileCount} files.`
        );
      }
    } catch (err) {
      setError(`Restore failed: ${String(err)}`);
    } finally {
      setBusy(null);
    }
  };

  const cfg = st?.config;

  return (
    <section className="space-y-4 rounded-2xl border border-zinc-800/80 bg-[#09090d] p-5 shadow-xl">
      <div className="flex flex-wrap items-center justify-between gap-3">
        <div className="flex items-center gap-3">
          <div className="flex h-10 w-10 items-center justify-center rounded-xl bg-emerald-500/10 text-emerald-400">
            <CalendarClock className="h-5 w-5" />
          </div>
          <div>
            <h3 className="text-sm font-semibold text-white">Scheduled backups</h3>
            <p className="text-xs text-zinc-400">
              Encrypted backups on a timer, to a folder and/or the cloud. Each one is opened again
              right after it is written to prove it can be restored.
            </p>
          </div>
        </div>
        <label className="inline-flex cursor-pointer items-center gap-2 text-xs text-zinc-200">
          <input
            type="checkbox"
            checked={enabled}
            onChange={(e) => setEnabled(e.target.checked)}
            className="h-4 w-4 accent-emerald-400"
          />
          Enabled
        </label>
      </div>

      <div className="grid gap-3 md:grid-cols-2">
        <div>
          <label className="mb-1 block text-xs font-medium text-zinc-400">How often</label>
          <Select value={String(hours)} onChange={(e) => setHours(Number(e.target.value))}>
            {INTERVALS.map((i) => (
              <option key={i.v} value={String(i.v)}>
                {i.l}
              </option>
            ))}
          </Select>
        </div>
        <div>
          <label className="mb-1 block text-xs font-medium text-zinc-400">Keep the last</label>
          <Select value={String(keep)} onChange={(e) => setKeep(Number(e.target.value))}>
            {[3, 7, 14, 30, 60].map((n) => (
              <option key={n} value={String(n)}>
                {n} backups
              </option>
            ))}
          </Select>
        </div>
        <div className="md:col-span-2">
          <label className="mb-1 block text-xs font-medium text-zinc-400">Folder</label>
          <div className="flex gap-2">
            <input
              value={folder}
              onChange={(e) => setFolder(e.target.value)}
              placeholder="Choose where to save backups…"
              className="min-w-0 flex-1 rounded-xl border border-zinc-800/80 bg-black px-3.5 py-2 text-xs text-white focus:border-emerald-500 focus:outline-none"
            />
            <button
              type="button"
              onClick={async () => {
                const sel = await open({ directory: true, multiple: false });
                if (typeof sel === "string") setFolder(sel);
              }}
              className="inline-flex items-center gap-2 rounded-xl border border-zinc-700 bg-zinc-900 px-3.5 py-2 text-xs text-zinc-200 hover:border-emerald-500/40"
            >
              <FolderOpen className="h-3.5 w-3.5" /> Browse
            </button>
          </div>
        </div>
        <div>
          <div className="mb-1.5 flex flex-wrap items-center justify-between gap-2">
            <label className="text-xs font-medium text-zinc-400">
              Multi-cloud replication (3-2-1 automatic backup)
            </label>
            <span className="text-[11px] text-zinc-500">
              {clouds.length === 0
                ? "Local only"
                : `${clouds.length} provider${clouds.length > 1 ? "s" : ""} selected`}
            </span>
          </div>
          <div className="flex flex-wrap gap-2">
            {PROVIDERS.map((p) => {
              const active = clouds.includes(p.v);
              return (
                <button
                  key={p.v}
                  type="button"
                  onClick={() => toggleCloud(p.v)}
                  className={`inline-flex items-center gap-1.5 rounded-lg border px-2.5 py-1.5 text-xs font-medium transition ${
                    active
                      ? "border-cyan-500/50 bg-cyan-500/15 text-cyan-200"
                      : "border-zinc-800 bg-black/50 text-zinc-400 hover:border-zinc-700 hover:text-zinc-200"
                  }`}
                >
                  <Cloud className="h-3.5 w-3.5" />
                  {p.l}
                </button>
              );
            })}
          </div>
          {clouds.length > 0 && (
            <p className="mt-1.5 text-[11px] text-zinc-500">
              Select 2+ providers connected in Cloud Sync for 3-2-1 redundancy. Each copy is verified with BLAKE3.
            </p>
          )}
        </div>
        <div>
          <label className="mb-1 block text-xs font-medium text-zinc-400">
            Backup passphrase {st?.hasPassphrase && <span className="text-emerald-400">· saved</span>}
          </label>
          <input
            type="password"
            value={pass}
            onChange={(e) => setPass(e.target.value)}
            placeholder={st?.hasPassphrase ? "Leave empty to keep the saved one" : "At least 8 characters"}
            className="w-full rounded-xl border border-zinc-800/80 bg-black px-3.5 py-2 text-xs text-white focus:border-emerald-500 focus:outline-none"
          />
          <p className="mt-1 text-[11px] text-zinc-500">
            Kept in Windows Credential Manager, not in the vault folder. You need it to restore, so
            keep a copy somewhere safe.
          </p>
        </div>
      </div>

      <div className="flex flex-wrap items-center gap-2">
        <button
          type="button"
          disabled={busy !== null}
          onClick={() => void save()}
          className="inline-flex items-center gap-2 rounded-xl bg-linear-to-r from-emerald-400 to-cyan-400 px-4 py-2 text-xs font-semibold text-black hover:brightness-110 disabled:opacity-40"
        >
          {busy === "save" && <Loader2 className="h-3.5 w-3.5 animate-spin" />}
          Save schedule
        </button>
        <button
          type="button"
          disabled={
            busy !== null ||
            !st?.hasPassphrase ||
            !(cfg?.folder || cfg?.cloudProvider || (cfg?.cloudProviders && cfg.cloudProviders.length > 0))
          }
          onClick={() => void runNow()}
          className="inline-flex items-center gap-2 rounded-xl border border-zinc-700 bg-zinc-900 px-4 py-2 text-xs font-semibold text-zinc-100 hover:border-emerald-500/40 disabled:opacity-40"
        >
          {busy === "run" ? <Loader2 className="h-3.5 w-3.5 animate-spin" /> : <Play className="h-3.5 w-3.5" />}
          Back up now
        </button>
        <button
          type="button"
          disabled={busy !== null || !st?.hasPassphrase || !cfg?.folder}
          onClick={() => void restoreTest()}
          title="Restores the newest backup into a scratch vault and checks it, then deletes the scratch copy"
          className="inline-flex items-center gap-2 rounded-xl border border-zinc-700 bg-zinc-900 px-4 py-2 text-xs font-semibold text-zinc-100 hover:border-emerald-500/40 disabled:opacity-40"
        >
          {busy === "restore" ? <Loader2 className="h-3.5 w-3.5 animate-spin" /> : <RotateCcw className="h-3.5 w-3.5" />}
          Test restore now
        </button>
        {(cfg?.cloudProviders?.length ?? 0) > 0 || cfg?.cloudProvider ? (
          <button
            type="button"
            disabled={busy !== null || !cfg?.lastCloudName}
            onClick={() => void verifyCloud()}
            className="inline-flex items-center gap-2 rounded-xl border border-cyan-500/40 px-4 py-2 text-xs font-semibold text-cyan-200 hover:bg-cyan-500/10 disabled:opacity-40"
          >
            {busy === "verifyCloud" ? <Loader2 className="h-3.5 w-3.5 animate-spin" /> : <RefreshCw className="h-3.5 w-3.5" />}
            Verify Cloud Copies (BLAKE3)
          </button>
        ) : null}
      </div>

      <p className="text-[11px] text-zinc-500">
        Scheduled runs are incremental: when nothing in the vault changed since the last backup the
        run is skipped (no new file, no upload), so an idle vault never pushes older, different
        backups out of the keep limit. &quot;Back up now&quot; always makes a new file.
      </p>

      {cfg?.cloudReplication && cfg.cloudReplication.length > 0 && (
        <div className="space-y-1.5 rounded-xl border border-zinc-800/80 bg-black/40 p-3">
          <div className="flex flex-wrap items-center justify-between gap-2 text-xs">
            <span className="font-semibold text-zinc-200">3-2-1 Multi-Cloud Replication Status</span>
            {cfg.lastCloudBlake3 && (
              <span className="font-mono text-[11px] text-zinc-400">
                Expected BLAKE3: {cfg.lastCloudBlake3.slice(0, 16)}…
              </span>
            )}
          </div>
          <div className="grid gap-1.5 sm:grid-cols-2">
            {cfg.cloudReplication.map((rep) => {
              const label = PROVIDERS.find((p) => p.v === rep.provider)?.l ?? rep.provider;
              return (
                <div
                  key={rep.provider}
                  className={`flex items-center justify-between gap-2 rounded-lg border px-2.5 py-2 text-xs ${
                    rep.diverged
                      ? "border-amber-500/40 bg-amber-500/10 text-amber-200"
                      : rep.ok
                        ? "border-emerald-500/25 bg-emerald-500/5 text-emerald-100"
                        : "border-rose-500/30 bg-rose-500/10 text-rose-200"
                  }`}
                >
                  <div className="min-w-0">
                    <div className="flex items-center gap-1.5 font-medium">
                      {rep.diverged ? (
                        <AlertTriangle className="h-3.5 w-3.5 shrink-0 text-amber-400" />
                      ) : rep.ok ? (
                        <CheckCircle2 className="h-3.5 w-3.5 shrink-0 text-emerald-400" />
                      ) : (
                        <XCircle className="h-3.5 w-3.5 shrink-0 text-rose-400" />
                      )}
                      <span className="truncate">{label}</span>
                    </div>
                    <p className="truncate font-mono text-[10px] text-zinc-400">
                      {rep.error
                        ? rep.error
                        : rep.blake3
                          ? `BLAKE3 ${rep.blake3.slice(0, 14)}…`
                          : "Replicated"}
                    </p>
                  </div>
                  <span className="shrink-0 rounded border border-current/25 px-1.5 py-0.5 text-[10px] font-semibold">
                    {rep.diverged ? "DIVERGED" : rep.ok ? "SYNCED" : "FAILED"}
                  </span>
                </div>
              );
            })}
          </div>
        </div>
      )}

      {cfg?.restoreTestAt && (
        <p
          className={`flex items-start gap-2 rounded-xl border px-3.5 py-2.5 text-xs ${
            cfg.restoreTestOk
              ? "border-emerald-500/25 bg-emerald-500/5 text-emerald-100"
              : "border-rose-500/30 bg-rose-500/8 text-rose-200"
          }`}
        >
          {cfg.restoreTestOk ? (
            <CheckCircle2 className="mt-0.5 h-4 w-4 shrink-0 text-emerald-400" />
          ) : (
            <XCircle className="mt-0.5 h-4 w-4 shrink-0 text-rose-400" />
          )}
          <span>
            Restore test {new Date(cfg.restoreTestAt).toLocaleString()}: {cfg.restoreTestMessage}
            <span className="block text-zinc-400">
              Runs by itself every 30 days on the newest backup in the folder.
            </span>
          </span>
        </p>
      )}

      {cfg?.lastAttemptAt && (
        <p
          className={`flex items-start gap-2 rounded-xl border px-3.5 py-2.5 text-xs ${
            cfg.lastOk
              ? "border-emerald-500/25 bg-emerald-500/5 text-emerald-100"
              : "border-rose-500/30 bg-rose-500/8 text-rose-200"
          }`}
        >
          {cfg.lastOk ? (
            <CheckCircle2 className="mt-0.5 h-4 w-4 shrink-0 text-emerald-400" />
          ) : (
            <XCircle className="mt-0.5 h-4 w-4 shrink-0 text-rose-400" />
          )}
          <span>
            Last run {new Date(cfg.lastAttemptAt).toLocaleString()}: {cfg.lastMessage}
            {st?.nextRunAt && enabled && (
              <span className="block text-zinc-400">Next: {new Date(st.nextRunAt).toLocaleString()}</span>
            )}
          </span>
        </p>
      )}

      {st && st.backups.length > 0 && (
        <div className="space-y-1.5">
          <p className="text-xs font-semibold text-zinc-300">Backups in the folder</p>
          {st.backups.slice(0, 8).map((b) => (
            <div
              key={b.path}
              className="flex flex-wrap items-center justify-between gap-2 rounded-lg border border-zinc-800/70 bg-black/50 px-3 py-2 text-xs"
            >
              <span className="flex items-center gap-2 font-mono text-zinc-300">
                {b.name}
                {b.name.endsWith(".yec-snapshot") && (
                  <span className="rounded border border-amber-500/30 bg-amber-500/10 px-1.5 py-0.5 font-sans text-[10px] font-medium text-amber-300">
                    Locked snapshot
                  </span>
                )}
              </span>
              <span className="flex items-center gap-3 text-zinc-500">
                {formatBytes(b.size)}
                <button
                  type="button"
                  disabled={busy !== null || !st.hasPassphrase}
                  onClick={() => void verify(b.path)}
                  className="inline-flex items-center gap-1 rounded-md border border-zinc-700 px-2 py-1 text-[11px] text-zinc-200 hover:border-emerald-500/40 disabled:opacity-40"
                >
                  <ShieldCheck className="h-3 w-3" /> Test restore
                </button>
                <button
                  type="button"
                  disabled={busy !== null || !st.hasPassphrase}
                  onClick={() => void restore(b.path, b.name)}
                  className="inline-flex items-center gap-1 rounded-md border border-emerald-500/40 bg-emerald-500/10 px-2 py-1 text-[11px] font-semibold text-emerald-200 hover:bg-emerald-500/20 disabled:opacity-40"
                >
                  {busy === "restoreFile" ? <Loader2 className="h-3 w-3 animate-spin" /> : <Upload className="h-3 w-3" />} Restore
                </button>
              </span>
            </div>
          ))}
        </div>
      )}

      <p className="text-[11px] leading-relaxed text-zinc-500">
        Runs while the app is open (creating an encrypted <code className="text-zinc-400">.yec-snapshot</code> if the vault is locked). If the app was closed at the scheduled time, it runs on the next start.
      </p>

      {error && <p className="text-xs text-rose-300">{error}</p>}
      {notice && <p className="text-xs text-emerald-300">{notice}</p>}
    </section>
  );
}
