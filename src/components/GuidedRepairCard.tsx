import { useCallback, useEffect, useState } from "react";
import { open } from "@tauri-apps/plugin-dialog";
import {
  CheckCircle2,
  FolderOpen,
  Loader2,
  Undo2,
  Wrench,
} from "lucide-react";
import Select from "./Select";
import { api } from "../lib/tauri";
import { useMasterConfirm } from "./MasterConfirm";
import type {
  CloudFileItem,
  CloudProvider,
  CloudProviderStatus,
  IntegrityReport,
  RepairPreview,
  RollbackInfo,
} from "../types/crypto";

interface Props {
  report: IntegrityReport | null;
  /** Called after the vault changed, so the page can run the check again. */
  onChanged: () => void;
}

/** Detect → fix: restore only the damaged vault files from a backup, with a preview and an undo. */
export function GuidedRepairCard({ report, onChanged }: Props) {
  const confirmMaster = useMasterConfirm();
  const [path, setPath] = useState("");
  const [source, setSource] = useState<"file" | "cloud">("file");
  const [providers, setProviders] = useState<CloudProviderStatus[]>([]);
  const [provider, setProvider] = useState<CloudProvider | "">("");
  const [files, setFiles] = useState<CloudFileItem[]>([]);
  const [remoteId, setRemoteId] = useState("");
  const [listing, setListing] = useState(false);
  const [pass, setPass] = useState("");
  const [preview, setPreview] = useState<RepairPreview | null>(null);
  const [rollback, setRollback] = useState<RollbackInfo | null>(null);
  const [busy, setBusy] = useState<"preview" | "repair" | "undo" | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [notice, setNotice] = useState<string | null>(null);

  const damaged = report?.files.filter((f) => f.status === "corrupt" && f.restorableFromBackup) ?? [];
  const unrecoverable =
    report?.files.filter((f) => f.status === "corrupt" && !f.restorableFromBackup) ?? [];

  // Cloud source: which destinations are connected, and the backups at the chosen one.
  useEffect(() => {
    if (source !== "cloud") return;
    api
      .getCloudStatus()
      .then((all) => {
        const on = all.filter((p) => p.connected);
        setProviders(on);
        setProvider((cur) => cur || on[0]?.provider || "");
      })
      .catch(() => {});
  }, [source]);

  useEffect(() => {
    if (source !== "cloud" || !provider) {
      setFiles([]);
      return;
    }
    setListing(true);
    setRemoteId("");
    api
      .listCloudFiles(provider)
      .then((all) => {
        const backups = all
          .filter((f) => f.name.endsWith(".yec-backup"))
          .sort((a, b) => b.modifiedAt.localeCompare(a.modifiedAt));
        setFiles(backups);
        setRemoteId(backups[0]?.id ?? "");
      })
      .catch((err) => setError(String(err)))
      .finally(() => setListing(false));
  }, [source, provider]);

  const ready = pass && (source === "file" ? path : provider && remoteId);
  const cloudArgs = (): [CloudProvider | undefined, string | undefined] =>
    source === "cloud" && provider ? [provider, remoteId] : [undefined, undefined];

  const loadRollback = useCallback(() => {
    api.getIntegrityRollback().then(setRollback).catch(() => setRollback(null));
  }, []);
  useEffect(loadRollback, [loadRollback]);

  // A new check can change what is damaged, so an old preview no longer applies.
  useEffect(() => setPreview(null), [report?.checkedAt]);

  const pick = async () => {
    const sel = await open({
      multiple: false,
      filters: [{ name: "YeCrypt backup", extensions: ["yec-backup"] }],
    });
    if (typeof sel === "string") {
      setPath(sel);
      setPreview(null);
    }
  };

  const runPreview = async () => {
    setBusy("preview");
    setError(null);
    setNotice(null);
    try {
      setPreview(await api.previewIntegrityRepair(path, pass, ...cloudArgs()));
    } catch (err) {
      setError(String(err));
    } finally {
      setBusy(null);
    }
  };

  const repair = async () => {
    if (!preview) return;
    const total = preview.items.reduce((n, i) => n + i.willAdd, 0);
    const ok = await confirmMaster({
      title: "Repair the damaged files?",
      description: (
        <>
          {preview.items.length} damaged file{preview.items.length === 1 ? "" : "s"} will be rewritten
          {total > 0 ? `, bringing back ${total} item${total === 1 ? "" : "s"} from the backup` : ""}.
          Nothing already in the vault is overwritten, and you can undo this afterwards.
        </>
      ),
      confirmLabel: "Repair",
      danger: false,
    });
    if (!ok) return;
    setBusy("repair");
    setError(null);
    try {
      const out = await api.applyIntegrityRepair(path, pass, ...cloudArgs());
      const added = out.repaired.reduce((n, r) => n + r.added, 0);
      setNotice(
        `Repaired ${out.repaired.map((r) => r.category).join(", ")}${added ? `: ${added} item(s) restored` : ""}. All files check out. You can undo this below until you keep it.`
      );
      setPreview(null);
      loadRollback();
      onChanged();
    } catch (err) {
      setError(String(err));
    } finally {
      setBusy(null);
    }
  };

  const undo = async () => {
    const ok = await confirmMaster({
      title: "Undo the repair?",
      description:
        "The repaired categories go back to exactly how they were before the repair, including the damage.",
      confirmLabel: "Undo repair",
    });
    if (!ok) return;
    setBusy("undo");
    setError(null);
    try {
      const done = await api.restoreIntegrityRollback();
      setNotice(`Undone: ${done.join(", ")} restored to the state before the repair.`);
      loadRollback();
      onChanged();
    } catch (err) {
      setError(String(err));
    } finally {
      setBusy(null);
    }
  };

  const keep = async () => {
    await api.clearIntegrityRollback().catch(() => {});
    setNotice("Repair kept. The undo point was removed.");
    loadRollback();
  };

  if (damaged.length === 0 && unrecoverable.length === 0 && !rollback) return null;

  return (
    <section className="space-y-4 rounded-2xl border border-cyan-500/25 bg-[#09090d] p-5">
      <div className="flex items-start gap-3">
        <div className="flex h-10 w-10 shrink-0 items-center justify-center rounded-xl bg-cyan-500/10 text-cyan-300">
          <Wrench className="h-5 w-5" />
        </div>
        <div>
          <h2 className="text-sm font-semibold text-white">Guided repair</h2>
          <p className="mt-0.5 text-xs text-zinc-400">
            Restore only the damaged files from a backup. You see what comes back first, healthy
            files are not touched, and the repair can be undone.
          </p>
        </div>
      </div>

      {rollback && (
        <div className="flex flex-wrap items-center justify-between gap-3 rounded-xl border border-amber-500/30 bg-amber-500/8 px-4 py-3 text-xs text-amber-100">
          <span>
            A repair of <strong>{rollback.categories.join(", ")}</strong> was made on{" "}
            {new Date(rollback.createdAt).toLocaleString()} (from the backup of{" "}
            {new Date(rollback.backupExportedAt).toLocaleDateString()}). Check your data, then keep it
            or undo it.
          </span>
          <span className="flex gap-2">
            <button
              type="button"
              disabled={busy !== null}
              onClick={() => void undo()}
              className="inline-flex items-center gap-1.5 rounded-lg border border-amber-500/40 px-3 py-1.5 font-semibold hover:bg-amber-500/15 disabled:opacity-40"
            >
              {busy === "undo" ? <Loader2 className="h-3.5 w-3.5 animate-spin" /> : <Undo2 className="h-3.5 w-3.5" />}
              Undo repair
            </button>
            <button
              type="button"
              disabled={busy !== null}
              onClick={() => void keep()}
              className="rounded-lg border border-emerald-500/40 px-3 py-1.5 font-semibold text-emerald-200 hover:bg-emerald-500/15 disabled:opacity-40"
            >
              Keep it
            </button>
          </span>
        </div>
      )}

      {damaged.length > 0 && (
        <>
          <p className="text-xs text-zinc-300">
            Damaged and restorable:{" "}
            <span className="font-semibold text-rose-300">
              {damaged.map((f) => f.restorableFromBackup).join(", ")}
            </span>
            .
          </p>
          <div className="flex gap-2">
            {(["file", "cloud"] as const).map((s) => (
              <button
                key={s}
                type="button"
                onClick={() => {
                  setSource(s);
                  setPreview(null);
                }}
                className={`rounded-full border px-3 py-1.5 text-[11px] font-semibold transition ${
                  source === s
                    ? "border-cyan-500/50 bg-cyan-500/15 text-cyan-200"
                    : "border-zinc-800 bg-[#09090d] text-zinc-400 hover:text-zinc-200"
                }`}
              >
                {s === "file" ? "Backup file" : "From the cloud"}
              </button>
            ))}
          </div>
          {source === "cloud" && (
            <div className="grid gap-2 md:grid-cols-2">
              {providers.length === 0 ? (
                <p className="text-xs text-zinc-500 md:col-span-2">
                  No cloud destination is connected. Connect one in Cloud Sync first.
                </p>
              ) : (
                <>
                  <Select value={provider} onChange={(e) => setProvider(e.target.value as CloudProvider)}>
                    {providers.map((p) => (
                      <option key={p.provider} value={p.provider}>
                        {p.accountLabel ? `${p.provider} · ${p.accountLabel}` : p.provider}
                      </option>
                    ))}
                  </Select>
                  <Select
                    value={remoteId}
                    onChange={(e) => {
                      setRemoteId(e.target.value);
                      setPreview(null);
                    }}
                    placeholder={listing ? "Loading backups…" : "No .yec-backup file found"}
                  >
                    {files.map((f) => (
                      <option key={f.id} value={f.id}>
                        {f.name} · {new Date(f.modifiedAt).toLocaleDateString()}
                      </option>
                    ))}
                  </Select>
                </>
              )}
            </div>
          )}
          <div className={`grid gap-2 ${source === "file" ? "md:grid-cols-[1fr_220px_auto_auto]" : "md:grid-cols-[1fr_auto]"}`}>
            {source === "file" && (
              <input
                readOnly
                value={path}
                placeholder="Choose a backup file…"
                className="rounded-xl border border-zinc-800/80 bg-black px-3.5 py-2 text-xs text-zinc-200"
              />
            )}
            <input
              type="password"
              value={pass}
              onChange={(e) => {
                setPass(e.target.value);
                setPreview(null);
              }}
              placeholder="Backup passphrase"
              className="rounded-xl border border-zinc-800/80 bg-black px-3.5 py-2 text-xs text-white focus:border-cyan-500 focus:outline-none"
            />
            {source === "file" && (
              <button
                type="button"
                onClick={() => void pick()}
                className="inline-flex items-center justify-center gap-2 rounded-xl border border-zinc-700 bg-zinc-900 px-3.5 py-2 text-xs text-zinc-200 hover:border-cyan-500/40"
              >
                <FolderOpen className="h-3.5 w-3.5" /> Browse
              </button>
            )}
            <button
              type="button"
              disabled={busy !== null || !ready}
              onClick={() => void runPreview()}
              className="inline-flex items-center justify-center gap-2 rounded-xl bg-linear-to-r from-cyan-400 to-indigo-500 px-4 py-2 text-xs font-semibold text-black hover:brightness-110 disabled:opacity-40"
            >
              {busy === "preview" && <Loader2 className="h-3.5 w-3.5 animate-spin" />}
              Preview repair
            </button>
          </div>
        </>
      )}

      {preview && (
        <div className="space-y-3">
          <p className="text-xs text-zinc-400">
            Backup made {new Date(preview.backupExportedAt).toLocaleString()}. This is what the repair
            will do:
          </p>
          {preview.nothingToRepair ? (
            <p className="text-xs text-emerald-300">No damaged file is left to repair.</p>
          ) : (
            preview.items.map((it) => (
              <div key={it.file} className="rounded-xl border border-zinc-800/80 bg-black/50 p-3.5 text-xs">
                <div className="flex flex-wrap items-center justify-between gap-2">
                  <span className="font-semibold text-white">
                    {it.category} <span className="font-mono text-[11px] text-zinc-500">{it.file}</span>
                  </span>
                  <span className="text-zinc-400">
                    Backup {it.inBackup} · vault {it.inVault} ·{" "}
                    <span className={it.willAdd ? "font-semibold text-cyan-300" : ""}>
                      {it.willAdd} to restore
                    </span>
                  </span>
                </div>
                <p className="mt-1 text-[11px] text-rose-300/90">Damage: {it.damage}</p>
                {it.willAdd > 0 ? (
                  <ul className="mt-2 list-disc space-y-0.5 pl-5 text-zinc-300">
                    {it.names.map((n, i) => (
                      <li key={i}>{n}</li>
                    ))}
                    {it.more > 0 && <li className="text-zinc-500">…and {it.more} more</li>}
                  </ul>
                ) : (
                  <p className="mt-2 text-zinc-400">
                    The backup has nothing the vault lacks; the file will just be rewritten from what
                    the vault holds.
                  </p>
                )}
              </div>
            ))
          )}
          {!preview.nothingToRepair && (
            <div className="flex flex-wrap items-center gap-3">
              <button
                type="button"
                disabled={busy !== null}
                onClick={() => void repair()}
                className="inline-flex items-center gap-2 rounded-xl bg-cyan-600 px-4 py-2 text-xs font-semibold text-white hover:bg-cyan-500 disabled:opacity-40"
              >
                {busy === "repair" ? <Loader2 className="h-3.5 w-3.5 animate-spin" /> : <Wrench className="h-3.5 w-3.5" />}
                Restore only the damaged files
              </button>
              <span className="text-[11px] text-zinc-500">
                Merge only; if a file still fails its check afterwards, everything is undone
                automatically.
              </span>
            </div>
          )}
        </div>
      )}

      {unrecoverable.length > 0 && (
        <p className="text-[11px] text-amber-200/90">
          Damaged but not in a backup: {unrecoverable.map((f) => f.name).join(", ")}. These need a
          copy of the vault folder.
        </p>
      )}

      {error && <p className="text-xs text-rose-300">{error}</p>}
      {notice && (
        <p className="flex items-center gap-2 text-xs text-emerald-300">
          <CheckCircle2 className="h-4 w-4" /> {notice}
        </p>
      )}
    </section>
  );
}
