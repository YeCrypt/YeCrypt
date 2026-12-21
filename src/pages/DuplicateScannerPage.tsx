import { useEffect, useState } from "react";
import { open } from "@tauri-apps/plugin-dialog";
import Select from "../components/Select";
import {
  CheckCircle2,
  CopyCheck,
  Flame,
  FolderPlus,
  Loader2,
  Search,
  ShieldAlert,
  X,
} from "lucide-react";
import { api, formatBytes } from "../lib/tauri";
import { useMasterConfirm } from "../components/MasterConfirm";
import { useAutoDismiss } from "../lib/useAutoDismiss";

type ScanReport = Awaited<ReturnType<typeof api.scanSensitiveDuplicates>>;

export function DuplicateScannerPage() {
  const [folders, setFolders] = useState<string[]>([]);
  const [sensitiveOnly, setSensitiveOnly] = useState(true);
  const [passes, setPasses] = useState(3);
  const [report, setReport] = useState<ScanReport | null>(null);
  const [selectedPaths, setSelectedPaths] = useState<string[]>([]);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [notice, setNotice] = useState<string | null>(null);

  const confirmMaster = useMasterConfirm();
  useAutoDismiss(error, () => setError(null), 7000);
  useAutoDismiss(notice, () => setNotice(null), 6000);

  useEffect(() => {
    void api.getDefaultDuplicateFolders().then(setFolders).catch(() => {});
  }, []);

  const addFolder = async () => {
    const picked = await open({
      directory: true,
      multiple: true,
      title: "Select Folders to Scan for Sensitive Duplicates",
    });
    if (!picked) return;
    const list = Array.isArray(picked) ? picked : [picked];
    setFolders((prev) => Array.from(new Set([...prev, ...list])));
  };

  const runScan = async () => {
    if (folders.length === 0) {
      setError("Add at least one folder to scan.");
      return;
    }
    setBusy(true);
    setError(null);
    setSelectedPaths([]);
    try {
      const res = await api.scanSensitiveDuplicates(folders, sensitiveOnly);
      setReport(res);
      if (res.totalGroups === 0) {
        setNotice(`Scanned ${res.scannedFiles} files — no duplicates found.`);
      }
    } catch (e) {
      setError(String(e));
    } finally {
      setBusy(false);
    }
  };

  const selectAllExtraCopies = () => {
    if (!report) return;
    // Keep the newest copy (index 0, sorted desc by modifiedUnix) and select all older duplicates.
    const extras = report.groups.flatMap((g) => g.files.slice(1).map((f) => f.path));
    setSelectedPaths(extras);
  };

  const togglePath = (p: string) => {
    setSelectedPaths((prev) =>
      prev.includes(p) ? prev.filter((x) => x !== p) : [...prev, p]
    );
  };

  const shredSelected = async () => {
    if (selectedPaths.length === 0) return;
    const ok = await confirmMaster({
      title: `Irreversibly shred ${selectedPaths.length} duplicate file(s)?`,
      description: `Each selected file will be overwritten (${passes}-pass) and permanently deleted.`,
      confirmLabel: "Shred Selected",
      danger: true,
    });
    if (!ok) return;

    setBusy(true);
    setError(null);
    let shreddedCount = 0;
    try {
      for (const p of selectedPaths) {
        await api.shredTarget(p, passes);
        shreddedCount += 1;
      }
      setNotice(`Permanently shredded ${shreddedCount} duplicate file(s).`);
      setSelectedPaths([]);
      const refreshed = await api.scanSensitiveDuplicates(folders, sensitiveOnly);
      setReport(refreshed);
    } catch (e) {
      setError(String(e));
    } finally {
      setBusy(false);
    }
  };

  return (
    <div className="space-y-6">
      <header className="flex flex-wrap items-start justify-between gap-4">
        <div>
          <h1 className="flex items-center gap-2.5 text-2xl font-bold tracking-tight text-white">
            <CopyCheck className="h-6 w-6 text-cyan-400" />
            Sensitive Duplicate Shredder (BLAKE3)
          </h1>
          <p className="mt-1 text-sm text-zinc-400">
            Finds identical copies of private keys, <code>.env</code> secrets, documents, and archives scattered across your folders using BLAKE3 hashing, and shreds extra copies safely.
          </p>
        </div>
      </header>

      {error && (
        <div className="flex items-start gap-3 rounded-2xl border border-rose-500/40 bg-rose-500/10 p-4 text-sm text-rose-200">
          <ShieldAlert className="mt-0.5 h-5 w-5 shrink-0 text-rose-400" />
          <span>{error}</span>
        </div>
      )}

      {notice && (
        <div className="flex items-start gap-3 rounded-2xl border border-emerald-500/40 bg-emerald-500/10 p-4 text-sm text-emerald-200">
          <CheckCircle2 className="mt-0.5 h-5 w-5 shrink-0 text-emerald-400" />
          <span>{notice}</span>
        </div>
      )}

      <section className="space-y-4 rounded-2xl border border-zinc-800/80 bg-[#09090d] p-5">
        <div className="flex flex-wrap items-center justify-between gap-2">
          <h2 className="text-sm font-semibold text-white">Target Folders ({folders.length})</h2>
          <button
            type="button"
            disabled={busy}
            onClick={() => void addFolder()}
            className="inline-flex items-center gap-1.5 rounded-xl border border-zinc-800 bg-zinc-900 px-3 py-1.5 text-xs font-medium text-zinc-200 hover:border-cyan-500/40"
          >
            <FolderPlus className="h-3.5 w-3.5 text-cyan-400" /> Add Folder
          </button>
        </div>

        <div className="flex flex-wrap gap-2">
          {folders.map((f) => (
            <span
              key={f}
              className="inline-flex items-center gap-2 rounded-xl border border-zinc-800 bg-black/70 px-3 py-1.5 font-mono text-xs text-zinc-300"
            >
              {f}
              <button
                type="button"
                onClick={() => setFolders((prev) => prev.filter((x) => x !== f))}
                className="text-zinc-500 hover:text-rose-400"
              >
                <X className="h-3.5 w-3.5" />
              </button>
            </span>
          ))}
        </div>

        <div className="flex flex-wrap items-center justify-between gap-3 border-t border-zinc-800/60 pt-3">
          <div className="flex flex-wrap items-center gap-4 text-xs text-zinc-300">
            <label className="flex cursor-pointer items-center gap-2">
              <input
                type="checkbox"
                checked={sensitiveOnly}
                onChange={(e) => setSensitiveOnly(e.target.checked)}
                className="accent-cyan-400"
              />
              Sensitive files only (keys, .env, PDFs, Office, archives)
            </label>
            <label className="flex items-center gap-2">
              <span className="text-zinc-400">Shred passes:</span>
              <Select
                value={passes}
                onChange={(e) => setPasses(Number(e.target.value))}
                className="rounded-lg border border-zinc-800 bg-black px-2 py-1 text-xs text-zinc-200"
              >
                <option value={1}>1 pass</option>
                <option value={3}>3 passes</option>
                <option value={7}>7 passes</option>
              </Select>
            </label>
          </div>
          <button
            type="button"
            disabled={busy || folders.length === 0}
            onClick={() => void runScan()}
            className="inline-flex items-center gap-2 rounded-xl bg-linear-to-r from-cyan-400 to-indigo-500 px-5 py-2 text-xs font-semibold text-black hover:brightness-110 disabled:opacity-40"
          >
            {busy ? <Loader2 className="h-3.5 w-3.5 animate-spin" /> : <Search className="h-3.5 w-3.5" />}
            Scan with BLAKE3
          </button>
        </div>
      </section>

      {report && report.groups.length > 0 && (
        <section className="space-y-4">
          <div className="flex flex-wrap items-center justify-between gap-3 rounded-2xl border border-amber-500/30 bg-amber-500/5 px-4 py-3 text-xs">
            <span className="text-amber-200">
              Scanned <strong>{report.scannedFiles}</strong> files · Found{" "}
              <strong>{report.totalGroups}</strong> duplicate group(s) (
              <strong>{formatBytes(report.wastedBytes)}</strong> duplicated)
            </span>
            <div className="flex flex-wrap gap-2">
              <button
                type="button"
                onClick={selectAllExtraCopies}
                className="rounded-lg border border-zinc-700 bg-zinc-900 px-3 py-1.5 font-medium text-zinc-200 hover:border-cyan-500/40"
              >
                Select Extra Copies (Keep Newest)
              </button>
              <button
                type="button"
                disabled={busy || selectedPaths.length === 0}
                onClick={() => void shredSelected()}
                className="inline-flex items-center gap-1.5 rounded-lg bg-rose-500 px-3.5 py-1.5 font-semibold text-white hover:bg-rose-400 disabled:opacity-40"
              >
                <Flame className="h-3.5 w-3.5" />
                Shred Selected ({selectedPaths.length})
              </button>
            </div>
          </div>

          <div className="space-y-3">
            {report.groups.map((g) => (
              <div
                key={g.hashHex}
                className="space-y-2 rounded-2xl border border-zinc-800/80 bg-[#09090d] p-4 text-xs"
              >
                <div className="flex flex-wrap items-center justify-between gap-2">
                  <div className="flex items-center gap-2">
                    {g.sensitiveLabel && (
                      <span className="rounded border border-amber-500/35 bg-amber-500/10 px-2 py-0.5 text-[10px] font-semibold text-amber-300">
                        {g.sensitiveLabel}
                      </span>
                    )}
                    <span className="font-semibold text-white">{formatBytes(g.size)}</span>
                    <span className="text-zinc-500">· {g.files.length} copies</span>
                  </div>
                  <span className="font-mono text-[10px] text-zinc-500">
                    BLAKE3: {g.hashHex.slice(0, 16)}…
                  </span>
                </div>
                <div className="space-y-1.5">
                  {g.files.map((f, idx) => (
                    <label
                      key={f.path}
                      className="flex cursor-pointer items-center justify-between gap-2 rounded-xl border border-zinc-800/80 bg-black/60 px-3 py-2 hover:border-zinc-700"
                    >
                      <div className="flex min-w-0 items-center gap-2.5">
                        <input
                          type="checkbox"
                          checked={selectedPaths.includes(f.path)}
                          onChange={() => togglePath(f.path)}
                          className="accent-rose-500"
                        />
                        <span className="truncate font-mono text-[11px] text-zinc-200">{f.path}</span>
                      </div>
                      <span className="shrink-0 text-[10px] text-zinc-500">
                        {idx === 0 ? "Newest · " : ""}
                        {new Date(f.modifiedUnix * 1000).toLocaleDateString()}
                      </span>
                    </label>
                  ))}
                </div>
              </div>
            ))}
          </div>
        </section>
      )}
    </div>
  );
}
