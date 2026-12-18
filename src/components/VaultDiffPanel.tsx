import { useMemo, useState } from "react";
import { open } from "@tauri-apps/plugin-dialog";
import {
  GitCompareArrows,
  GitMerge,
  Loader2,
  Minus,
  Pencil,
  Plus,
  ShieldAlert,
} from "lucide-react";
import Select from "./Select";
import { api } from "../lib/tauri";
import type {
  BackupSource,
  CloudFileItem,
  CloudProvider,
  FieldChange,
  SyncApplyResult,
  SyncItem,
  SyncPreview,
  VaultDiff,
} from "../types/crypto";

interface Props {
  provider: CloudProvider;
  files: CloudFileItem[];
  passphrase: string;
  /** Backup the user asked to review from the file list. */
  focusId: string | null;
  onApplied: (res: SyncApplyResult) => void;
  onError: (message: string) => void;
}

const select =
  "w-full rounded-xl border border-zinc-800/80 bg-black px-3 py-2 text-xs text-white focus:border-cyan-500 focus:outline-none";

function when(value: string | null | undefined) {
  if (!value) return "";
  const d = new Date(value);
  return Number.isNaN(d.getTime()) ? value : d.toLocaleString();
}

function SourcePicker({
  title,
  value,
  onChange,
  files,
  filePath,
  onPickFile,
  allowCurrent = true,
}: {
  title: string;
  value: string;
  onChange: (v: string) => void;
  files: CloudFileItem[];
  filePath: string;
  onPickFile: () => void;
  allowCurrent?: boolean;
}) {
  return (
    <div>
      <label className="mb-1 block text-xs font-medium text-zinc-400">{title}</label>
      <Select value={value} onChange={(e) => onChange(e.target.value)} className={select}>
        {allowCurrent && <option value="current">Current vault (this computer)</option>}
        {files
          .filter((f) => f.name.endsWith(".yec-backup"))
          .map((f) => (
            <option key={f.id} value={`cloud:${f.id}`}>
              {f.name} {f.modifiedAt ? `· ${when(f.modifiedAt)}` : ""}
            </option>
          ))}
        <option value="file">Backup file on disk…</option>
      </Select>
      {value === "file" && (
        <button
          type="button"
          onClick={onPickFile}
          className="mt-1.5 max-w-full truncate rounded-lg border border-zinc-800 bg-zinc-900 px-2.5 py-1 text-[11px] text-zinc-300 hover:border-cyan-400/50"
        >
          {filePath || "Choose .yec-backup file…"}
        </button>
      )}
    </div>
  );
}

function FieldList({ changes, side }: { changes: FieldChange[]; side?: "from" | "to" }) {
  if (changes.length === 0) return null;
  return (
    <ul className="space-y-0.5 text-[11px]">
      {changes.map((c, i) => (
        <li key={`${c.field}-${i}`} className="flex flex-wrap gap-1.5">
          <span className="text-zinc-500">{c.field}</span>
          {side ? (
            <span className="font-mono text-zinc-200">{(side === "from" ? c.from : c.to) ?? "—"}</span>
          ) : (
            <>
              <span className="font-mono text-rose-300 line-through decoration-rose-400/40">{c.from ?? "—"}</span>
              <span className="text-zinc-600">→</span>
              <span className="font-mono text-emerald-300">{c.to ?? "—"}</span>
            </>
          )}
        </li>
      ))}
    </ul>
  );
}

export function VaultDiffPanel({ provider, files, passphrase, focusId, onApplied, onError }: Props) {
  const [tab, setTab] = useState<"compare" | "merge">("compare");
  const [a, setA] = useState("current");
  const [b, setB] = useState("current");
  const [pathA, setPathA] = useState("");
  const [pathB, setPathB] = useState("");
  const [working, setWorking] = useState(false);
  const [diff, setDiff] = useState<VaultDiff | null>(null);

  const [remote, setRemote] = useState("");
  const [remotePath, setRemotePath] = useState("");
  const [preview, setPreview] = useState<SyncPreview | null>(null);
  const [choices, setChoices] = useState<Record<string, "local" | "remote">>({});

  // A backup picked from the file list becomes the "other side" of both views.
  const [lastFocus, setLastFocus] = useState<string | null>(null);
  if (focusId && focusId !== lastFocus) {
    setLastFocus(focusId);
    setB(`cloud:${focusId}`);
    setRemote(`cloud:${focusId}`);
    setDiff(null);
    setPreview(null);
  }

  const toSource = (v: string, path: string): BackupSource | null => {
    if (v === "current") return { kind: "current" };
    if (v === "file") return path ? { kind: "file", path } : null;
    if (v.startsWith("cloud:")) return { kind: "cloud", provider, remoteId: v.slice(6) };
    return null;
  };

  const pick = async (set: (p: string) => void) => {
    const p = await open({
      multiple: false,
      title: "Choose a .yec-backup file",
      filters: [{ name: "YeCrypt Backup", extensions: ["yec-backup"] }],
    });
    if (typeof p === "string") set(p);
  };

  const needPass = () => {
    if (passphrase.length < 8) {
      onError("Enter the backup passphrase (min. 8 chars) above to open the backups.");
      return true;
    }
    return false;
  };

  const runCompare = async () => {
    const sa = toSource(a, pathA);
    const sb = toSource(b, pathB);
    if (!sa || !sb) return onError("Choose both versions to compare.");
    if (needPass()) return;
    setWorking(true);
    try {
      setDiff(await api.compareVaultVersions(sa, passphrase, sb, passphrase));
    } catch (err) {
      onError(String(err));
    } finally {
      setWorking(false);
    }
  };

  const runPreview = async () => {
    const src = toSource(remote, remotePath);
    if (!src || src.kind === "current") return onError("Choose the backup to merge from.");
    if (needPass()) return;
    setWorking(true);
    try {
      const p = await api.previewSyncConflicts(src, passphrase);
      setPreview(p);
      const init: Record<string, "local" | "remote"> = {};
      for (const it of p.items) init[it.key] = (it.defaultChoice ?? it.newer ?? "local") as "local" | "remote";
      setChoices(init);
    } catch (err) {
      onError(String(err));
    } finally {
      setWorking(false);
    }
  };

  const apply = async () => {
    const src = toSource(remote, remotePath);
    if (!src || !preview) return;
    setWorking(true);
    try {
      const res = await api.applySyncResolution(src, passphrase, choices);
      setPreview(null);
      onApplied(res);
    } catch (err) {
      onError(String(err));
    } finally {
      setWorking(false);
    }
  };

  const grouped = useMemo(() => {
    const map = new Map<string, SyncItem[]>();
    for (const it of preview?.items ?? []) {
      const list = map.get(it.categoryLabel) ?? [];
      list.push(it);
      map.set(it.categoryLabel, list);
    }
    return [...map.entries()];
  }, [preview]);

  const tabBtn = (id: "compare" | "merge", icon: React.ReactNode, text: string) => (
    <button
      type="button"
      onClick={() => setTab(id)}
      className={`inline-flex items-center gap-1.5 rounded-lg px-3 py-1.5 text-xs font-semibold transition ${
        tab === id ? "bg-cyan-500/15 text-cyan-200" : "text-zinc-400 hover:text-zinc-200"
      }`}
    >
      {icon}
      {text}
    </button>
  );

  return (
    <section className="space-y-4 rounded-2xl border border-zinc-800/80 bg-[#09090d] p-5 shadow-xl">
      <div className="flex flex-wrap items-center justify-between gap-3">
        <div>
          <h3 className="text-sm font-semibold text-white">Version history &amp; conflicts</h3>
          <p className="text-xs text-zinc-400">
            See exactly what differs between two versions of the vault before restoring, or resolve
            edits made on two computers item by item. Passwords and keys are never shown, only which
            items changed.
          </p>
        </div>
        <div className="flex gap-1 rounded-xl border border-zinc-800 bg-black/50 p-1">
          {tabBtn("compare", <GitCompareArrows className="h-3.5 w-3.5" />, "Compare versions")}
          {tabBtn("merge", <GitMerge className="h-3.5 w-3.5" />, "Review & merge")}
        </div>
      </div>

      {tab === "compare" ? (
        <div className="space-y-4">
          <div className="grid gap-3 md:grid-cols-[1fr_1fr_auto] md:items-end">
            <SourcePicker title="Version A (before)" value={a} onChange={setA} files={files} filePath={pathA} onPickFile={() => void pick(setPathA)} />
            <SourcePicker title="Version B (after)" value={b} onChange={setB} files={files} filePath={pathB} onPickFile={() => void pick(setPathB)} />
            <button
              type="button"
              disabled={working}
              onClick={() => void runCompare()}
              className="inline-flex items-center justify-center gap-2 rounded-xl bg-linear-to-r from-cyan-400 to-indigo-500 px-4 py-2.5 text-xs font-semibold text-black hover:brightness-110 disabled:opacity-40"
            >
              {working ? <Loader2 className="h-3.5 w-3.5 animate-spin" /> : <GitCompareArrows className="h-3.5 w-3.5" />}
              Compare
            </button>
          </div>

          {diff && (
            <div className="space-y-3">
              <p className="text-xs text-zinc-400">
                <span className="font-semibold text-zinc-200">{diff.aLabel}</span> →{" "}
                <span className="font-semibold text-zinc-200">{diff.bLabel}</span>:{" "}
                <span className="text-emerald-300">{diff.totalAdded} added</span>,{" "}
                <span className="text-rose-300">{diff.totalRemoved} removed</span>,{" "}
                <span className="text-amber-300">{diff.totalChanged} changed</span>
              </p>
              {diff.totalAdded + diff.totalRemoved + diff.totalChanged === 0 && (
                <p className="rounded-xl border border-dashed border-zinc-800 p-4 text-center text-xs text-zinc-500">
                  These two versions are identical.
                </p>
              )}
              {diff.categories
                .filter((c) => c.added.length + c.removed.length + c.changed.length > 0)
                .map((c) => (
                  <div key={c.key} className="rounded-xl border border-zinc-800/80 bg-black/50">
                    <div className="flex items-center justify-between border-b border-zinc-800/70 px-4 py-2 text-xs">
                      <span className="font-semibold text-white">{c.label}</span>
                      <span className="text-zinc-500">{c.unchanged} unchanged</span>
                    </div>
                    <ul className="divide-y divide-zinc-800/60 text-xs">
                      {c.added.map((it) => (
                        <li key={`a-${it.id}`} className="flex items-center gap-2 px-4 py-2 text-emerald-300">
                          <Plus className="h-3.5 w-3.5 shrink-0" />
                          <span className="font-mono">{it.label}</span>
                          <span className="text-zinc-500">{when(it.updatedAt)}</span>
                        </li>
                      ))}
                      {c.removed.map((it) => (
                        <li key={`r-${it.id}`} className="flex items-center gap-2 px-4 py-2 text-rose-300">
                          <Minus className="h-3.5 w-3.5 shrink-0" />
                          <span className="font-mono">{it.label}</span>
                          <span className="text-zinc-500">{when(it.updatedAt)}</span>
                        </li>
                      ))}
                      {c.changed.map((it) => (
                        <li key={`c-${it.id}`} className="space-y-1 px-4 py-2">
                          <div className="flex items-center gap-2 text-amber-300">
                            <Pencil className="h-3.5 w-3.5 shrink-0" />
                            <span className="font-mono">{it.label}</span>
                          </div>
                          <div className="pl-5">
                            <FieldList changes={it.changes} />
                          </div>
                        </li>
                      ))}
                    </ul>
                  </div>
                ))}
            </div>
          )}
        </div>
      ) : (
        <div className="space-y-4">
          <div className="grid gap-3 md:grid-cols-[1fr_auto] md:items-end">
            <SourcePicker
              title="Backup from the other computer"
              value={remote || "file"}
              onChange={setRemote}
              files={files}
              filePath={remotePath}
              onPickFile={() => void pick(setRemotePath)}
              allowCurrent={false}
            />
            <button
              type="button"
              disabled={working}
              onClick={() => void runPreview()}
              className="inline-flex items-center justify-center gap-2 rounded-xl bg-linear-to-r from-cyan-400 to-indigo-500 px-4 py-2.5 text-xs font-semibold text-black hover:brightness-110 disabled:opacity-40"
            >
              {working ? <Loader2 className="h-3.5 w-3.5 animate-spin" /> : <GitMerge className="h-3.5 w-3.5" />}
              Find differences
            </button>
          </div>

          {preview && (
            <div className="space-y-3">
              <p className="text-xs text-zinc-400">
                <span className="text-rose-300">{preview.conflicts} conflict{preview.conflicts === 1 ? "" : "s"}</span>,{" "}
                {preview.remoteChanges} change{preview.remoteChanges === 1 ? "" : "s"} only in the backup,{" "}
                {preview.localChanges} only on this computer.
              </p>
              {!preview.hasBase && (
                <p className="flex items-start gap-2 rounded-xl border border-amber-500/30 bg-amber-500/10 p-3 text-xs text-amber-200">
                  <ShieldAlert className="mt-0.5 h-4 w-4 shrink-0" />
                  There is no record of a previous sync on this computer, so deletions can&apos;t be
                  told apart from items that were never copied. Only additions and real edits are
                  listed.
                </p>
              )}
              {preview.items.length === 0 && (
                <p className="rounded-xl border border-dashed border-zinc-800 p-4 text-center text-xs text-zinc-500">
                  Nothing to reconcile: this vault and the backup already match.
                </p>
              )}

              {grouped.map(([label, items]) => (
                <div key={label} className="rounded-xl border border-zinc-800/80 bg-black/50">
                  <div className="border-b border-zinc-800/70 px-4 py-2 text-xs font-semibold text-white">{label}</div>
                  <div className="divide-y divide-zinc-800/60">
                    {items.map((it) => {
                      const choice = choices[it.key];
                      const side = (which: "local" | "remote", info: SyncItem["local"]) => (
                        <label
                          className={`flex cursor-pointer flex-col gap-1 rounded-lg border p-2.5 text-xs transition ${
                            choice === which ? "border-cyan-500/60 bg-cyan-500/10" : "border-zinc-800 hover:border-zinc-700"
                          }`}
                        >
                          <span className="flex items-center gap-2">
                            <input
                              type="radio"
                              name={it.key}
                              checked={choice === which}
                              onChange={() => setChoices((c) => ({ ...c, [it.key]: which }))}
                              className="accent-cyan-500"
                            />
                            <span className="font-semibold text-zinc-200">
                              {which === "local" ? "This computer" : "Backup"}
                            </span>
                            {it.newer === which && (
                              <span className="rounded-full bg-emerald-500/15 px-1.5 text-[10px] text-emerald-300">newer</span>
                            )}
                          </span>
                          {info ? (
                            <>
                              {info.updatedAt && <span className="text-[10px] text-zinc-500">{when(info.updatedAt)}</span>}
                              <FieldList changes={it.differences} side={which === "local" ? "from" : "to"} />
                            </>
                          ) : (
                            <span className="text-[11px] italic text-zinc-500">
                              {which === "local" ? "Not on this computer (or deleted here)" : "Not in the backup (or deleted there)"}
                            </span>
                          )}
                        </label>
                      );
                      return (
                        <div key={it.key} className="space-y-2 px-4 py-3">
                          <div className="flex items-center gap-2 text-xs">
                            <span className="font-mono font-semibold text-zinc-100">{it.label}</span>
                            <span
                              className={`rounded-full px-2 py-0.5 text-[10px] font-semibold uppercase ${
                                it.kind === "conflict"
                                  ? "bg-rose-500/15 text-rose-300"
                                  : "bg-zinc-800 text-zinc-400"
                              }`}
                            >
                              {it.kind === "conflict" ? "edited on both" : it.kind === "remote" ? "changed in backup" : "changed here"}
                            </span>
                          </div>
                          <div className="grid gap-2 md:grid-cols-2">
                            {side("local", it.local)}
                            {side("remote", it.remote)}
                          </div>
                        </div>
                      );
                    })}
                  </div>
                </div>
              ))}

              {preview.items.length > 0 && (
                <div className="flex flex-wrap items-center justify-between gap-3 border-t border-zinc-800/60 pt-3">
                  <span className="text-[11px] text-zinc-500">
                    A safety backup of this vault is saved before anything changes.
                  </span>
                  <button
                    type="button"
                    disabled={working}
                    onClick={() => void apply()}
                    className="inline-flex items-center gap-2 rounded-xl border border-emerald-500/40 bg-emerald-500/10 px-4 py-2 text-xs font-semibold text-emerald-300 hover:bg-emerald-500/20 disabled:opacity-40"
                  >
                    <GitMerge className="h-3.5 w-3.5" />
                    Apply my choices
                  </button>
                </div>
              )}
            </div>
          )}
        </div>
      )}
    </section>
  );
}
