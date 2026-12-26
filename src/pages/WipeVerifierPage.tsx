import { useState } from "react";
import { open } from "@tauri-apps/plugin-dialog";
import {
  AlertTriangle,
  CheckCircle2,
  FileSearch,
  Flame,
  FolderOpen,
  HardDrive,
  Trash2,
} from "lucide-react";
import Select from "../components/Select";
import { api, formatBytes } from "../lib/tauri";

type MediaInfo = Awaited<ReturnType<typeof api.detectStorageMedia>>;
type WipeReport = Awaited<ReturnType<typeof api.verifyWipeArtifact>>;

export function WipeVerifierPage() {
  const [targetPath, setTargetPath] = useState("");
  const [media, setMedia] = useState<MediaInfo | null>(null);
  const [wipeReport, setWipeReport] = useState<WipeReport | null>(null);
  const [passes, setPasses] = useState(1);

  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [notice, setNotice] = useState<string | null>(null);

  const inspectMedia = async (override?: string) => {
    const p = (override ?? targetPath).trim();
    if (!p) {
      setError("Select a file or folder path first.");
      return;
    }
    setBusy(true);
    setError(null);
    setNotice(null);
    try {
      const m = await api.detectStorageMedia(p);
      setMedia(m);
      setPasses(m.recommendedPasses);
    } catch (e) {
      setError(String(e));
    } finally {
      setBusy(false);
    }
  };

  const verifyFile = async () => {
    if (!targetPath.trim()) {
      setError("Select a file path to inspect.");
      return;
    }
    setBusy(true);
    setError(null);
    setNotice(null);
    try {
      const rep = await api.verifyWipeArtifact(targetPath.trim());
      setWipeReport(rep);
    } catch (e) {
      setError(String(e));
    } finally {
      setBusy(false);
    }
  };

  const overwriteForVerify = async () => {
    if (!targetPath.trim()) {
      setError("Select a file path first.");
      return;
    }
    setBusy(true);
    setError(null);
    setNotice(null);
    try {
      const rep = await api.overwriteFileForVerification(targetPath.trim(), passes);
      setWipeReport(rep);
      setNotice("File overwritten and re-read. Inspect the verification result before final unlink.");
    } catch (e) {
      setError(String(e));
    } finally {
      setBusy(false);
    }
  };

  const unlinkFile = async () => {
    if (!targetPath.trim()) return;
    setBusy(true);
    setError(null);
    try {
      await api.finalizeVerifiedUnlink(targetPath.trim());
      setNotice("Verified wipe finalized and file unlinked from filesystem.");
      setWipeReport(null);
      setTargetPath("");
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
          Storage &amp; Post-Shred Wipe Verifier
        </h1>
        <p className="mt-1 text-sm text-zinc-400">
          Detects whether a target path sits on an NVMe/SATA SSD (with TRIM), mechanical HDD, or
          removable USB flash drive, recommends the ideal wipe strategy, and lets you re-read
          overwritten bytes to prove no readable plaintext remains before final unlink.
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

      <section className="rounded-2xl border border-zinc-800/80 bg-[#09090d] p-4 space-y-3">
        <div className="flex flex-wrap gap-2">
          <input
            type="text"
            value={targetPath}
            onChange={(e) => setTargetPath(e.target.value)}
            placeholder="Select target file or folder path..."
            className="flex-1 min-w-240px rounded-xl border border-zinc-800 bg-zinc-950 px-3 py-2 font-mono text-xs text-zinc-100 focus:border-cyan-500/50 focus:outline-none"
          />
          <button
            type="button"
            onClick={async () => {
              const p = await open({ multiple: false });
              if (p && !Array.isArray(p)) {
                setTargetPath(p);
                setWipeReport(null);
                void inspectMedia(p);
              }
            }}
            className="inline-flex items-center gap-1.5 rounded-xl border border-zinc-800 bg-zinc-900 px-3 py-2 text-xs text-zinc-200 hover:bg-zinc-800 cursor-pointer"
          >
            <FolderOpen className="h-3.5 w-3.5 text-cyan-400" /> File
          </button>
          <button
            type="button"
            disabled={busy}
            onClick={() => void inspectMedia()}
            className="inline-flex items-center gap-1.5 rounded-xl border border-cyan-500/40 bg-cyan-500/10 px-3.5 py-2 text-xs font-semibold text-cyan-200 hover:bg-cyan-500/20 disabled:opacity-50 cursor-pointer"
          >
            <HardDrive className="h-3.5 w-3.5" /> Detect Media
          </button>
          <button
            type="button"
            disabled={busy}
            onClick={() => void verifyFile()}
            className="inline-flex items-center gap-1.5 rounded-xl border border-zinc-700 bg-zinc-900 px-3.5 py-2 text-xs font-semibold text-zinc-200 hover:border-cyan-500/40 disabled:opacity-50 cursor-pointer"
          >
            <FileSearch className="h-3.5 w-3.5 text-cyan-400" /> Re-Read &amp; Verify Bytes
          </button>
        </div>
      </section>

      {media && (
        <section className="rounded-2xl border border-zinc-800/80 bg-[#09090d] p-4 space-y-3">
          <div className="grid gap-3 sm:grid-cols-2 lg:grid-cols-4">
            <div className="rounded-xl border border-zinc-800/70 bg-zinc-950 p-3">
              <div className="text-[11px] text-zinc-500">Detected Media</div>
              <div className="mt-1 text-sm font-bold text-white">{media.mediaType}</div>
              <div className="text-[11px] text-zinc-400">{media.friendlyName}</div>
            </div>
            <div className="rounded-xl border border-zinc-800/70 bg-zinc-950 p-3">
              <div className="text-[11px] text-zinc-500">Drive &amp; Bus</div>
              <div className="mt-1 font-mono text-sm font-semibold text-cyan-300">
                {media.driveLetter ?? "—"} · {media.busType}
              </div>
              <div className="text-[11px] text-zinc-400">
                {media.isRemovable ? "Removable media" : "Fixed volume"}
              </div>
            </div>
            <div className="rounded-xl border border-zinc-800/70 bg-zinc-950 p-3">
              <div className="text-[11px] text-zinc-500">TRIM Status</div>
              <div className="mt-1 text-sm font-semibold text-zinc-100">
                {media.trimEnabled === true
                  ? "Enabled (Active)"
                  : media.trimEnabled === false
                    ? "Disabled"
                    : "N/A"}
              </div>
              <div className="text-[11px] text-zinc-400">
                {media.isSsd ? "Flash wear-leveling applies" : "Direct sector writes"}
              </div>
            </div>
            <div className="rounded-xl border border-cyan-500/30 bg-cyan-500/5 p-3">
              <div className="text-[11px] text-cyan-300">Recommended Wipe</div>
              <div className="mt-1 text-xs font-semibold text-white">{media.recommendedMethod}</div>
            </div>
          </div>

          <ul className="space-y-1 text-xs text-zinc-400">
            {media.notes.map((n, i) => (
              <li key={i}>• {n}</li>
            ))}
          </ul>

          <div className="flex flex-wrap items-center justify-between gap-3 border-t border-zinc-800/70 pt-3">
            <div className="flex items-center gap-2 text-xs text-zinc-300">
              <span>Audited overwrite passes (keeps file for byte verification):</span>
              <div className="w-52">
                <Select
                  value={String(passes)}
                  onChange={(e) => setPasses(Number(e.target.value))}
                >
                  <option value="1">1 pass (Random)</option>
                  <option value="3">3 passes (Random + Zeros)</option>
                  <option value="7">7 passes (DoD)</option>
                </Select>
              </div>
            </div>
            <button
              type="button"
              disabled={busy || !targetPath.trim()}
              onClick={() => void overwriteForVerify()}
              className="inline-flex items-center gap-1.5 rounded-xl bg-amber-500 px-4 py-2 text-xs font-semibold text-zinc-950 hover:bg-amber-400 disabled:opacity-50 cursor-pointer"
            >
              <Flame className="h-3.5 w-3.5" />
              Step 1: Overwrite Without Unlinking
            </button>
          </div>
        </section>
      )}

      {wipeReport && (
        <section
          className={`rounded-2xl border p-4 space-y-3 text-xs ${
            wipeReport.wipeVerified
              ? "border-emerald-500/40 bg-emerald-500/10 text-emerald-100"
              : "border-rose-500/40 bg-rose-500/10 text-rose-100"
          }`}
        >
          <div className="flex flex-wrap items-center justify-between gap-2">
            <div className="flex items-center gap-2 font-semibold">
              {wipeReport.wipeVerified ? (
                <CheckCircle2 className="h-4 w-4 text-emerald-400" />
              ) : (
                <AlertTriangle className="h-4 w-4 text-rose-400" />
              )}
              <span>{wipeReport.verdict}</span>
            </div>
            <span className="font-mono text-[11px]">
              {formatBytes(wipeReport.sizeBytes)} · Entropy {wipeReport.entropy.toFixed(3)} b/B
            </span>
          </div>

          <div className="grid gap-2 sm:grid-cols-4 font-mono text-[11px]">
            <div className="rounded-lg bg-black/40 p-2">
              Zeros: {(wipeReport.zeroRatio * 100).toFixed(1)}%
            </div>
            <div className="rounded-lg bg-black/40 p-2">
              0xFF: {(wipeReport.ffRatio * 100).toFixed(1)}%
            </div>
            <div className="rounded-lg bg-black/40 p-2">
              ASCII: {(wipeReport.asciiRatio * 100).toFixed(1)}%
            </div>
            <div className="rounded-lg bg-black/40 p-2">
              Longest ASCII run: {wipeReport.longestPrintableRun} chars
            </div>
          </div>

          {wipeReport.sampleStrings.length > 0 && (
            <div className="rounded-xl border border-rose-500/30 bg-black/50 p-3 space-y-1">
              <div className="font-semibold text-rose-200">
                Sample Readable Strings Found:
              </div>
              {wipeReport.sampleStrings.map((s, i) => (
                <div key={i} className="truncate font-mono text-[11px] text-rose-300">
                  {s}
                </div>
              ))}
            </div>
          )}

          {wipeReport.wipeVerified && (
            <div className="flex justify-end pt-1">
              <button
                type="button"
                disabled={busy}
                onClick={() => void unlinkFile()}
                className="inline-flex items-center gap-1.5 rounded-xl bg-rose-500 px-4 py-2 text-xs font-semibold text-white hover:bg-rose-400 disabled:opacity-50 cursor-pointer"
              >
                <Trash2 className="h-3.5 w-3.5" />
                Step 2: Finalize &amp; Unlink File
              </button>
            </div>
          )}
        </section>
      )}
    </div>
  );
}
