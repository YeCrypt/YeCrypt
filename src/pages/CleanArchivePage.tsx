import { useEffect, useState } from "react";
import { open, save } from "@tauri-apps/plugin-dialog";
import {
  CheckCircle2,
  Eye,
  FolderOpen,
  PackageCheck,
  ShieldAlert,
} from "lucide-react";
import { api, formatBytes } from "../lib/tauri";
import type { KeyPairSummary } from "../types/crypto";

type PreviewResult = Awaited<ReturnType<typeof api.previewCleanArchive>>;
type ArchiveResult = Awaited<ReturnType<typeof api.createCleanArchive>>;

export function CleanArchivePage() {
  const [sourceDir, setSourceDir] = useState("");
  const [outputPath, setOutputPath] = useState("");
  const [format, setFormat] = useState<"zip" | "tar.zst" | "yec">("zip");

  const [excludeSecrets, setExcludeSecrets] = useState(true);
  const [excludeVcs, setExcludeVcs] = useState(true);
  const [excludeOsJunk, setExcludeOsJunk] = useState(true);
  const [excludeDeps, setExcludeDeps] = useState(true);
  const [keepEnvExamples, setKeepEnvExamples] = useState(true);
  const [customInput, setCustomInput] = useState("*.log");

  const [keys, setKeys] = useState<KeyPairSummary[]>([]);
  const [selectedKeyIds, setSelectedKeyIds] = useState<string[]>([]);
  const [passphrase, setPassphrase] = useState("");

  const [preview, setPreview] = useState<PreviewResult | null>(null);
  const [result, setResult] = useState<ArchiveResult | null>(null);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);

  useEffect(() => {
    api.listKeys().then(setKeys).catch(() => {});
  }, []);

  const options = () => ({
    excludeSecrets,
    excludeVcs,
    excludeOsJunk,
    excludeDeps,
    keepEnvExamples,
    customPatterns: customInput
      .split(",")
      .map((s) => s.trim())
      .filter(Boolean),
  });

  const handlePreview = async (dirOverride?: string) => {
    const dir = (dirOverride ?? sourceDir).trim();
    if (!dir) {
      setError("Select a source folder first.");
      return;
    }
    setBusy(true);
    setError(null);
    setResult(null);
    try {
      const p = await api.previewCleanArchive({
        sourceDir: dir,
        options: options(),
      });
      setPreview(p);
    } catch (e) {
      setError(String(e));
    } finally {
      setBusy(false);
    }
  };

  const handleBuild = async () => {
    if (!sourceDir.trim()) {
      setError("Select a source folder first.");
      return;
    }
    let dest = outputPath.trim();
    if (!dest) {
      const picked = await save({
        defaultPath: `clean-project.${format}`,
        filters: [{ name: format.toUpperCase(), extensions: [format === "tar.zst" ? "zst" : format] }],
      });
      if (!picked) return;
      dest = picked;
      setOutputPath(picked);
    }
    setBusy(true);
    setError(null);
    setResult(null);
    try {
      const recipientPublicKeysB64 = keys
        .filter((k) => selectedKeyIds.includes(k.id))
        .map((k) => k.publicKeyB64);
      const res = await api.createCleanArchive({
        sourceDir: sourceDir.trim(),
        outputPath: dest,
        format,
        options: options(),
        passphrase: format === "yec" && recipientPublicKeysB64.length === 0 ? passphrase : undefined,
        recipientPublicKeysB64: format === "yec" ? recipientPublicKeysB64 : [],
      });
      setResult(res);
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
          Clean Archive &amp; Project Sanitizer
        </h1>
        <p className="mt-1 text-sm text-zinc-400">
          Strips accidental secrets (<code className="text-zinc-300">.env</code>,{" "}
          <code className="text-zinc-300">*.pem</code>, <code className="text-zinc-300">*.key</code>),
          VCS folders (<code className="text-zinc-300">.git/</code>), OS junk (
          <code className="text-zinc-300">Thumbs.db</code>,{" "}
          <code className="text-zinc-300">.DS_Store</code>), and heavy build folders before packing
          into <code className="text-zinc-300">.zip</code>,{" "}
          <code className="text-zinc-300">.tar.zst</code>, or encrypted{" "}
          <code className="text-zinc-300">.yec</code>.
        </p>
      </div>

      {error && (
        <div className="rounded-xl border border-rose-500/40 bg-rose-500/10 p-3 text-sm text-rose-300">
          {error}
        </div>
      )}

      <section className="rounded-2xl border border-zinc-800/80 bg-[#09090d] p-4 space-y-4">
        <div className="grid gap-3 md:grid-cols-2">
          <div>
            <label className="mb-1 block text-[11px] text-zinc-400">Source Project / Folder</label>
            <div className="flex gap-2">
              <input
                type="text"
                value={sourceDir}
                onChange={(e) => setSourceDir(e.target.value)}
                placeholder="Select folder to sanitize & pack..."
                className="flex-1 rounded-xl border border-zinc-800 bg-zinc-950 px-3 py-2 font-mono text-xs text-zinc-100 focus:border-cyan-500/50 focus:outline-none"
              />
              <button
                type="button"
                onClick={async () => {
                  const p = await open({ directory: true, multiple: false });
                  if (p && !Array.isArray(p)) {
                    setSourceDir(p);
                    void handlePreview(p);
                  }
                }}
                className="inline-flex items-center gap-1 rounded-xl border border-zinc-800 bg-zinc-900 px-3 py-2 text-xs text-zinc-200 hover:bg-zinc-800 cursor-pointer"
              >
                <FolderOpen className="h-3.5 w-3.5 text-cyan-400" /> Folder
              </button>
            </div>
          </div>

          <div>
            <label className="mb-1 block text-[11px] text-zinc-400">Output Archive Path</label>
            <div className="flex gap-2">
              <input
                type="text"
                value={outputPath}
                onChange={(e) => setOutputPath(e.target.value)}
                placeholder={`Optional — prompt on build (.${format})`}
                className="flex-1 rounded-xl border border-zinc-800 bg-zinc-950 px-3 py-2 font-mono text-xs text-zinc-100 focus:border-cyan-500/50 focus:outline-none"
              />
              <button
                type="button"
                onClick={async () => {
                  const p = await save({
                    defaultPath: `clean-project.${format}`,
                    filters: [{ name: format.toUpperCase(), extensions: [format === "tar.zst" ? "zst" : format] }],
                  });
                  if (p) setOutputPath(p);
                }}
                className="rounded-xl border border-zinc-800 bg-zinc-900 px-3 py-2 text-xs text-zinc-200 hover:bg-zinc-800 cursor-pointer"
              >
                Save As
              </button>
            </div>
          </div>
        </div>

        <div className="flex flex-wrap gap-4 text-xs text-zinc-300">
          <label className="inline-flex items-center gap-2 cursor-pointer">
            <input
              type="checkbox"
              checked={excludeSecrets}
              onChange={(e) => setExcludeSecrets(e.target.checked)}
              className="accent-rose-500"
            />
            Secrets (.env, *.pem, *.key, id_rsa, credentials.json)
          </label>
          <label className="inline-flex items-center gap-2 cursor-pointer">
            <input
              type="checkbox"
              checked={excludeVcs}
              onChange={(e) => setExcludeVcs(e.target.checked)}
              className="accent-cyan-500"
            />
            VCS (.git/, .svn/)
          </label>
          <label className="inline-flex items-center gap-2 cursor-pointer">
            <input
              type="checkbox"
              checked={excludeOsJunk}
              onChange={(e) => setExcludeOsJunk(e.target.checked)}
              className="accent-cyan-500"
            />
            OS Junk (Thumbs.db, .DS_Store)
          </label>
          <label className="inline-flex items-center gap-2 cursor-pointer">
            <input
              type="checkbox"
              checked={excludeDeps}
              onChange={(e) => setExcludeDeps(e.target.checked)}
              className="accent-cyan-500"
            />
            Dependencies (node_modules/, target/, dist/, .venv/)
          </label>
          <label className="inline-flex items-center gap-2 cursor-pointer">
            <input
              type="checkbox"
              checked={keepEnvExamples}
              onChange={(e) => setKeepEnvExamples(e.target.checked)}
              className="accent-emerald-500"
            />
            Keep .env.example
          </label>
        </div>

        <div className="grid gap-3 sm:grid-cols-2">
          <div>
            <label className="mb-1 block text-[11px] text-zinc-400">
              Custom Exclude Patterns (comma-separated)
            </label>
            <input
              type="text"
              value={customInput}
              onChange={(e) => setCustomInput(e.target.value)}
              placeholder="*.log, *.tmp, coverage/"
              className="w-full rounded-xl border border-zinc-800 bg-zinc-950 px-3 py-1.5 font-mono text-xs text-zinc-100 focus:border-cyan-500/50 focus:outline-none"
            />
          </div>
          <div>
            <label className="mb-1 block text-[11px] text-zinc-400">Archive Format</label>
            <div className="flex gap-2">
              {(["zip", "tar.zst", "yec"] as const).map((fmt) => (
                <button
                  key={fmt}
                  type="button"
                  onClick={() => setFormat(fmt)}
                  className={`flex-1 rounded-xl border py-1.5 text-xs font-semibold cursor-pointer ${
                    format === fmt
                      ? "border-cyan-500/50 bg-cyan-500/15 text-cyan-200"
                      : "border-zinc-800 bg-zinc-950 text-zinc-400 hover:text-zinc-200"
                  }`}
                >
                  .{fmt}
                </button>
              ))}
            </div>
          </div>
        </div>

        {format === "yec" && (
          <div className="grid gap-3 rounded-xl border border-cyan-500/20 bg-zinc-950/70 p-3 sm:grid-cols-2">
            <div>
              <label className="mb-1 block text-[11px] text-zinc-400">
                PQC Recipients (optional — leave unselected to use passphrase)
              </label>
              <div className="flex flex-wrap gap-1.5">
                {keys.map((k) => {
                  const active = selectedKeyIds.includes(k.id);
                  return (
                    <button
                      key={k.id}
                      type="button"
                      onClick={() =>
                        setSelectedKeyIds((prev) =>
                          prev.includes(k.id) ? prev.filter((x) => x !== k.id) : [...prev, k.id]
                        )
                      }
                      className={`rounded-lg border px-2.5 py-1 text-[11px] cursor-pointer ${
                        active
                          ? "border-cyan-500/50 bg-cyan-500/15 text-cyan-200"
                          : "border-zinc-800 text-zinc-400"
                      }`}
                    >
                      {k.label}
                    </button>
                  );
                })}
              </div>
            </div>
            {selectedKeyIds.length === 0 && (
              <div>
                <label className="mb-1 block text-[11px] text-zinc-400">
                  Argon2id Passphrase for .yec
                </label>
                <input
                  type="password"
                  value={passphrase}
                  onChange={(e) => setPassphrase(e.target.value)}
                  placeholder="Passphrase..."
                  className="w-full rounded-xl border border-zinc-800 bg-black px-3 py-1.5 text-xs text-zinc-100 focus:border-cyan-500/50 focus:outline-none"
                />
              </div>
            )}
          </div>
        )}

        <div className="flex flex-wrap justify-end gap-2">
          <button
            type="button"
            disabled={busy}
            onClick={() => void handlePreview()}
            className="inline-flex items-center gap-1.5 rounded-xl border border-zinc-700 bg-zinc-900 px-4 py-2 text-xs font-semibold text-zinc-200 hover:border-cyan-500/40 disabled:opacity-50 cursor-pointer"
          >
            <Eye className="h-3.5 w-3.5 text-cyan-400" />
            Preview Excluded Files
          </button>
          <button
            type="button"
            disabled={busy}
            onClick={() => void handleBuild()}
            className="inline-flex items-center gap-1.5 rounded-xl bg-cyan-500 px-4 py-2 text-xs font-semibold text-zinc-950 hover:bg-cyan-400 disabled:opacity-50 cursor-pointer"
          >
            <PackageCheck className="h-3.5 w-3.5" />
            {busy ? "Packing..." : `Create Clean .${format}`}
          </button>
        </div>
      </section>

      {result && (
        <div className="rounded-2xl border border-emerald-500/40 bg-emerald-500/10 p-4 text-xs space-y-1">
          <div className="flex items-center gap-2 font-semibold text-emerald-200">
            <CheckCircle2 className="h-4 w-4 text-emerald-400" />
            Clean archive created: <span className="font-mono">{result.outputPath}</span> (
            {formatBytes(result.outputSize)})
          </div>
          <div className="text-zinc-300">
            Packed {result.includedCount} clean file(s) · Stripped {result.excludedCount} sensitive/junk
            item(s) ({formatBytes(result.savedBytes)} excluded)
          </div>
          <div className="font-mono text-[11px] text-zinc-400">BLAKE3: {result.blake3}</div>
        </div>
      )}

      {preview && (
        <section className="rounded-2xl border border-zinc-800/80 bg-[#09090d] p-4 space-y-3">
          <div className="flex flex-wrap items-center justify-between gap-2 text-xs">
            <span className="inline-flex items-center gap-2 font-semibold text-zinc-200">
              <ShieldAlert className="h-4 w-4 text-amber-400" />
              Sanitization Preview — {preview.excludedCount} item(s) will be stripped (
              {formatBytes(preview.excludedBytes)})
            </span>
            <span className="text-zinc-400">
              {preview.includedCount} file(s) kept ({formatBytes(preview.includedBytes)})
            </span>
          </div>

          {preview.excludedItems.length === 0 ? (
            <p className="text-xs text-zinc-500">
              No sensitive files, VCS metadata, or junk artifacts matched your rules.
            </p>
          ) : (
            <div className="max-h-72 overflow-y-auto rounded-xl border border-zinc-800/80 bg-zinc-950 divide-y divide-zinc-800/60">
              {preview.excludedItems.map((it) => (
                <div
                  key={it.relativePath}
                  className="flex items-center justify-between gap-3 px-3 py-2 text-xs"
                >
                  <span className="font-mono text-zinc-200 truncate">
                    {it.relativePath}
                    {it.isDir ? "/" : ""}
                  </span>
                  <div className="flex items-center gap-3 shrink-0">
                    <span className="rounded bg-rose-500/15 px-2 py-0.5 text-[10px] font-medium text-rose-300">
                      {it.reason}
                    </span>
                    <span className="font-mono text-[11px] text-zinc-500">
                      {formatBytes(it.sizeBytes)}
                    </span>
                  </div>
                </div>
              ))}
            </div>
          )}
        </section>
      )}
    </div>
  );
}
