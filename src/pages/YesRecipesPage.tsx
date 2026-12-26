import { useEffect, useMemo, useState } from "react";
import { open, save } from "@tauri-apps/plugin-dialog";
import {
  CheckCircle2,
  Copy,
  Download,
  FileCode2,
  FolderOpen,
  Play,
  Plus,
  ShieldCheck,
  Trash2,
} from "lucide-react";
import Select from "../components/Select";
import { api, formatBytes } from "../lib/tauri";
import type { SigningKeySummary } from "../types/crypto";

type PqcKey = Awaited<ReturnType<typeof api.listKeys>>[number];
type JobOutcome = Awaited<ReturnType<typeof api.validateYesRecipe>>[number];

interface JobDraft {
  action: "encrypt" | "decrypt";
  input: string;
  output: string;
  allowExtremeRatio: boolean;
}

function serializeYesSpec(opts: {
  cipher: string;
  kdf: string;
  mode: string;
  recipients: string[];
  keyfile: string;
  smartCompress: boolean;
  compressAlgo: string;
  zstdLevel: string;
  anonymizeMetadata: boolean;
  shredOriginal: boolean;
  shredPasses: number;
  maxFailedAttempts: number;
  expiresInDays: number;
  signWith: string;
  jobs: JobDraft[];
}): string {
  const lines: string[] = ["version = 1", "", "[crypto]"];
  lines.push(`cipher = "${opts.cipher}"`);
  lines.push(`kdf = "${opts.kdf}"`);
  if (opts.mode !== "auto") {
    lines.push(`mode = "${opts.mode}"`);
  }
  const recs = opts.recipients.map((r) => `"${r.replace(/"/g, '\\"')}"`).join(", ");
  lines.push(`recipients = [${recs}]`);
  if (opts.keyfile.trim()) {
    lines.push(`keyfile = "${opts.keyfile.trim().replace(/"/g, '\\"')}"`);
  }

  lines.push("", "[compression]");
  lines.push(`smart = ${opts.smartCompress ? "true" : "false"}`);
  lines.push(`algo = "${opts.compressAlgo}"`);
  lines.push(`level = "${opts.zstdLevel}"`);

  lines.push("", "[security]");
  lines.push(`anonymize_metadata = ${opts.anonymizeMetadata ? "true" : "false"}`);
  lines.push(`shred_original = ${opts.shredOriginal ? "true" : "false"}`);
  lines.push(`shred_passes = ${opts.shredPasses}`);
  lines.push(`max_failed_attempts = ${opts.maxFailedAttempts}`);
  lines.push(`expires_in_days = ${opts.expiresInDays}`);
  if (opts.signWith.trim()) {
    lines.push(`sign_with = "${opts.signWith.trim().replace(/"/g, '\\"')}"`);
  }

  for (const job of opts.jobs) {
    lines.push("", "[[job]]");
    lines.push(`action = "${job.action}"`);
    lines.push(`input = "${job.input.replace(/"/g, '\\"')}"`);
    if (job.output.trim()) {
      lines.push(`output = "${job.output.trim().replace(/"/g, '\\"')}"`);
    }
    if (job.action === "decrypt" && job.allowExtremeRatio) {
      lines.push("allow_extreme_ratio = true");
    }
  }

  return `${lines.join("\n")}\n`;
}

export function YesRecipesPage() {
  const [pqcKeys, setPqcKeys] = useState<PqcKey[]>([]);
  const [sigKeys, setSigKeys] = useState<SigningKeySummary[]>([]);

  const [cipher, setCipher] = useState("xchacha20-poly1305");
  const [kdf, setKdf] = useState("high");
  const [mode, setMode] = useState("auto");
  const [recipients, setRecipients] = useState<string[]>([]);
  const [keyfile, setKeyfile] = useState("");
  const [smartCompress, setSmartCompress] = useState(true);
  const [compressAlgo, setCompressAlgo] = useState("zstd");
  const [zstdLevel, setZstdLevel] = useState("balanced");
  const [anonymizeMetadata, setAnonymizeMetadata] = useState(false);
  const [shredOriginal, setShredOriginal] = useState(false);
  const [shredPasses, setShredPasses] = useState(3);
  const [maxFailedAttempts, setMaxFailedAttempts] = useState(0);
  const [expiresInDays, setExpiresInDays] = useState(0);
  const [signWith, setSignWith] = useState("");
  const [jobs, setJobs] = useState<JobDraft[]>([
    { action: "encrypt", input: "./secrets-bundle", output: "./dist/secrets-{{date}}.yec", allowExtremeRatio: false },
  ]);

  const [passphrase, setPassphrase] = useState("");
  const [keyPassphrase, setKeyPassphrase] = useState("");
  const [rawOverride, setRawOverride] = useState<string | null>(null);
  const [outcomes, setOutcomes] = useState<JobOutcome[] | null>(null);
  const [busy, setBusy] = useState<"dry" | "run" | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [notice, setNotice] = useState<string | null>(null);
  const [copied, setCopied] = useState(false);

  useEffect(() => {
    Promise.all([
      api.listKeys().catch(() => []),
      api.listSigningKeys().catch(() => []),
    ]).then(([k, s]) => {
      setPqcKeys(k);
      setSigKeys(s);
    });
  }, []);

  const generatedToml = useMemo(
    () =>
      serializeYesSpec({
        cipher,
        kdf,
        mode,
        recipients,
        keyfile,
        smartCompress,
        compressAlgo,
        zstdLevel,
        anonymizeMetadata,
        shredOriginal,
        shredPasses,
        maxFailedAttempts,
        expiresInDays,
        signWith,
        jobs,
      }),
    [
      cipher,
      kdf,
      mode,
      recipients,
      keyfile,
      smartCompress,
      compressAlgo,
      zstdLevel,
      anonymizeMetadata,
      shredOriginal,
      shredPasses,
      maxFailedAttempts,
      expiresInDays,
      signWith,
      jobs,
    ]
  );

  const activeToml = rawOverride ?? generatedToml;

  const applyParsedSpec = (spec: Awaited<ReturnType<typeof api.parseYesRecipe>>) => {
    setCipher(spec.cipher);
    setKdf(spec.kdf);
    setMode(spec.mode ?? "auto");
    setRecipients(spec.recipients);
    setKeyfile(spec.keyfile ?? "");
    setSmartCompress(spec.smartCompress);
    setCompressAlgo(spec.compressAlgo);
    setZstdLevel(spec.zstdLevel);
    setAnonymizeMetadata(spec.anonymizeMetadata);
    setShredOriginal(spec.shredOriginal);
    setShredPasses(spec.shredPasses);
    setMaxFailedAttempts(spec.maxFailedAttempts);
    setExpiresInDays(spec.expiresInDays);
    setSignWith(spec.signWith ?? "");
    setJobs(
      spec.jobs.map((j) => ({
        action: j.action === "decrypt" ? "decrypt" : "encrypt",
        input: j.input,
        output: j.output ?? "",
        allowExtremeRatio: j.allowExtremeRatio,
      }))
    );
    setRawOverride(null);
  };

  const handleOpenFile = async () => {
    setError(null);
    setNotice(null);
    try {
      const picked = await open({
        title: "Open YeScript (.yes)",
        filters: [{ name: "YeScript", extensions: ["yes", "toml"] }],
        multiple: false,
      });
      if (!picked || Array.isArray(picked)) return;
      const [, spec] = await api.readYesRecipeFile(picked);
      applyParsedSpec(spec);
      setNotice(`Loaded YeScript from ${picked}`);
    } catch (e) {
      setError(String(e));
    }
  };

  const handleExportFile = async () => {
    setError(null);
    setNotice(null);
    try {
      const dest = await save({
        title: "Export YeScript (.yes)",
        defaultPath: "backup.yes",
        filters: [{ name: "YeScript", extensions: ["yes"] }],
      });
      if (!dest) return;
      await api.saveYesRecipeFile(dest, activeToml);
      setNotice(`Saved YeScript to ${dest}. Run with: yec run "${dest}"`);
    } catch (e) {
      setError(String(e));
    }
  };

  const handleValidate = async () => {
    setBusy("dry");
    setError(null);
    setNotice(null);
    try {
      const res = await api.validateYesRecipe(activeToml, passphrase || undefined, keyPassphrase || undefined);
      setOutcomes(res);
      setNotice(`Dry-run passed: ${res.length} job(s) validated and ready.`);
    } catch (e) {
      setError(String(e));
    } finally {
      setBusy(null);
    }
  };

  const handleRun = async () => {
    setBusy("run");
    setError(null);
    setNotice(null);
    try {
      const res = await api.runYesRecipe(activeToml, passphrase || undefined, keyPassphrase || undefined);
      setOutcomes(res);
      setNotice(`Executed ${res.length} job(s) successfully.`);
    } catch (e) {
      setError(String(e));
    } finally {
      setBusy(null);
    }
  };

  const toggleRecipient = (idOrLabel: string) => {
    setRawOverride(null);
    setRecipients((prev) =>
      prev.includes(idOrLabel) ? prev.filter((x) => x !== idOrLabel) : [...prev, idOrLabel]
    );
  };

  return (
    <div className="space-y-6">
      <div className="flex flex-wrap items-start justify-between gap-4">
        <div>
          <h1 className="text-2xl font-bold tracking-tight text-white">
            YeScript Recipes
          </h1>
          <p className="mt-1 text-sm text-zinc-400">
            Visually build, export, validate (<code className="font-mono text-xs text-zinc-300">--dry-run</code>),
            and run declarative <code className="font-mono text-xs text-zinc-300">.yes</code> encryption scripts compatible with{" "}
            <code className="rounded bg-zinc-900 px-1.5 py-0.5 font-mono text-xs text-zinc-300">
              yec run &lt;file.yes&gt;
            </code>
            .
          </p>
        </div>

        <div className="flex flex-wrap items-center gap-2">
          <button
            type="button"
            onClick={() => void handleOpenFile()}
            className="inline-flex items-center gap-1.5 rounded-xl border border-zinc-800 bg-zinc-900 px-3 py-2 text-xs font-medium text-zinc-200 hover:bg-zinc-800 cursor-pointer"
          >
            <FolderOpen className="h-3.5 w-3.5 text-cyan-400" />
            Open
          </button>
          <button
            type="button"
            onClick={() => void handleExportFile()}
            className="inline-flex items-center gap-1.5 rounded-xl border border-zinc-800 bg-zinc-900 px-3 py-2 text-xs font-medium text-zinc-200 hover:bg-zinc-800 cursor-pointer"
          >
            <Download className="h-3.5 w-3.5 text-cyan-400" />
            Export .yes
          </button>
          <button
            type="button"
            disabled={busy !== null}
            onClick={() => void handleValidate()}
            className="inline-flex items-center gap-1.5 rounded-xl border border-cyan-500/40 bg-cyan-500/10 px-3.5 py-2 text-xs font-semibold text-cyan-200 hover:bg-cyan-500/20 disabled:opacity-50 cursor-pointer"
          >
            <ShieldCheck className="h-4 w-4" />
            {busy === "dry" ? "Validating..." : "Validate (--dry-run)"}
          </button>
          <button
            type="button"
            disabled={busy !== null}
            onClick={() => void handleRun()}
            className="inline-flex items-center gap-2 rounded-xl bg-cyan-500 px-4 py-2 text-sm font-semibold text-zinc-950 hover:bg-cyan-400 disabled:opacity-50 cursor-pointer"
          >
            <Play className="h-4 w-4" />
            {busy === "run" ? "Running..." : "Run YeScript"}
          </button>
        </div>
      </div>

      {error && (
        <div className="rounded-xl border border-rose-500/40 bg-rose-500/10 p-3 text-sm text-rose-300">
          {error}
        </div>
      )}

      {notice && (
        <div className="flex items-center gap-2 rounded-xl border border-emerald-500/40 bg-emerald-500/10 p-3 text-sm text-emerald-200">
          <CheckCircle2 className="h-4 w-4 shrink-0 text-emerald-400" />
          <span>{notice}</span>
        </div>
      )}

      <div className="grid gap-4 lg:grid-cols-12">
        {/* Visual Configurator (7 cols) */}
        <div className="space-y-4 lg:col-span-7">
          {/* Crypto & KDF */}
          <section className="rounded-2xl border border-zinc-800/80 bg-[#09090d] p-4 space-y-3">
            <h2 className="text-xs font-semibold uppercase tracking-wider text-zinc-400">
              [crypto] Parameters
            </h2>
            <div className="grid gap-3 sm:grid-cols-3">
              <div>
                <label className="mb-1 block text-[11px] text-zinc-400">Cipher</label>
                <Select
                  value={cipher}
                  onChange={(e) => {
                    setRawOverride(null);
                    setCipher(e.target.value);
                  }}
                >
                  <option value="xchacha20-poly1305">XChaCha20-Poly1305</option>
                  <option value="aes-256-gcm">AES-256-GCM</option>
                </Select>
              </div>
              <div>
                <label className="mb-1 block text-[11px] text-zinc-400">Argon2id KDF</label>
                <Select
                  value={kdf}
                  onChange={(e) => {
                    setRawOverride(null);
                    setKdf(e.target.value);
                  }}
                >
                  <option value="standard">Standard (64 MiB)</option>
                  <option value="high">High (128 MiB)</option>
                  <option value="paranoid">Paranoid (256 MiB)</option>
                </Select>
              </div>
              <div>
                <label className="mb-1 block text-[11px] text-zinc-400">Key Mode</label>
                <Select
                  value={mode}
                  onChange={(e) => {
                    setRawOverride(null);
                    setMode(e.target.value);
                  }}
                >
                  <option value="auto">Auto (infer)</option>
                  <option value="pqc">PQC Hybrid</option>
                  <option value="passphrase">Passphrase</option>
                  <option value="dual">Dual-Factor</option>
                </Select>
              </div>
            </div>

            <div className="space-y-1.5">
              <label className="block text-[11px] text-zinc-400">
                PQC Recipients (ML-KEM-1024 + X25519)
              </label>
              {pqcKeys.length === 0 ? (
                <p className="text-xs text-zinc-500">No PQC keys found in vault.</p>
              ) : (
                <div className="flex flex-wrap gap-1.5">
                  {pqcKeys.map((k) => {
                    const selected = recipients.includes(k.label) || recipients.includes(k.id);
                    return (
                      <button
                        key={k.id}
                        type="button"
                        onClick={() => toggleRecipient(k.label)}
                        className={`rounded-lg border px-2.5 py-1 text-xs transition cursor-pointer ${
                          selected
                            ? "border-cyan-500/50 bg-cyan-500/15 text-cyan-200"
                            : "border-zinc-800 bg-zinc-950 text-zinc-400 hover:text-zinc-200"
                        }`}
                      >
                        {k.label}
                      </button>
                    );
                  })}
                </div>
              )}
            </div>
          </section>

          {/* Compression */}
          <section className="rounded-2xl border border-zinc-800/80 bg-[#09090d] p-4 space-y-3">
            <div className="flex items-center justify-between">
              <h2 className="text-xs font-semibold uppercase tracking-wider text-zinc-400">
                [compression] Smart Encrypt
              </h2>
              <label className="inline-flex items-center gap-2 text-xs text-zinc-200 cursor-pointer">
                <input
                  type="checkbox"
                  checked={smartCompress}
                  onChange={(e) => {
                    setRawOverride(null);
                    setSmartCompress(e.target.checked);
                  }}
                  className="rounded border-zinc-700 bg-zinc-900 accent-cyan-500"
                />
                Smart Encrypt (skip .mp4/.jpg/.zip)
              </label>
            </div>
            <div className="grid gap-3 sm:grid-cols-2">
              <div>
                <label className="mb-1 block text-[11px] text-zinc-400">Algorithm</label>
                <Select
                  value={compressAlgo}
                  onChange={(e) => {
                    setRawOverride(null);
                    setCompressAlgo(e.target.value);
                  }}
                >
                  <option value="zstd">Zstandard (Zstd)</option>
                  <option value="lz4">LZ4 (Ultra-fast)</option>
                  <option value="brotli">Brotli</option>
                  <option value="xz">XZ / LZMA</option>
                  <option value="deflate">Deflate</option>
                  <option value="none">None</option>
                </Select>
              </div>
              <div>
                <label className="mb-1 block text-[11px] text-zinc-400">Zstd Level</label>
                <Select
                  value={zstdLevel}
                  onChange={(e) => {
                    setRawOverride(null);
                    setZstdLevel(e.target.value);
                  }}
                >
                  <option value="fast">Fast</option>
                  <option value="balanced">Balanced</option>
                  <option value="max">Max</option>
                </Select>
              </div>
            </div>
          </section>

          {/* Security & Signing */}
          <section className="rounded-2xl border border-zinc-800/80 bg-[#09090d] p-4 space-y-3">
            <h2 className="text-xs font-semibold uppercase tracking-wider text-zinc-400">
              [security] Hardening &amp; ML-DSA-87 Signature
            </h2>
            <div className="grid gap-3 sm:grid-cols-3">
              <div>
                <label className="mb-1 block text-[11px] text-zinc-400">Expires (days, 0=off)</label>
                <input
                  type="number"
                  min={0}
                  value={expiresInDays}
                  onChange={(e) => {
                    setRawOverride(null);
                    setExpiresInDays(Number(e.target.value) || 0);
                  }}
                  className="w-full rounded-xl border border-zinc-800 bg-zinc-950 px-3 py-1.5 text-xs text-zinc-100 focus:border-cyan-500/50 focus:outline-none"
                />
              </div>
              <div>
                <label className="mb-1 block text-[11px] text-zinc-400">Max failed attempts</label>
                <input
                  type="number"
                  min={0}
                  value={maxFailedAttempts}
                  onChange={(e) => {
                    setRawOverride(null);
                    setMaxFailedAttempts(Number(e.target.value) || 0);
                  }}
                  className="w-full rounded-xl border border-zinc-800 bg-zinc-950 px-3 py-1.5 text-xs text-zinc-100 focus:border-cyan-500/50 focus:outline-none"
                />
              </div>
              <div>
                <label className="mb-1 block text-[11px] text-zinc-400">Sign with ML-DSA-87</label>
                <Select
                  value={signWith}
                  onChange={(e) => {
                    setRawOverride(null);
                    setSignWith(e.target.value);
                  }}
                >
                  <option value="">No signature</option>
                  {sigKeys.map((s) => (
                    <option key={s.id} value={s.label}>
                      {s.label}
                    </option>
                  ))}
                </Select>
              </div>
            </div>

            <div className="flex flex-wrap items-center gap-4 pt-1">
              <label className="inline-flex items-center gap-2 text-xs text-zinc-200 cursor-pointer">
                <input
                  type="checkbox"
                  checked={anonymizeMetadata}
                  onChange={(e) => {
                    setRawOverride(null);
                    setAnonymizeMetadata(e.target.checked);
                  }}
                  className="rounded border-zinc-700 bg-zinc-900 accent-cyan-500"
                />
                Anonymize metadata (blind)
              </label>
              <label className="inline-flex items-center gap-2 text-xs text-zinc-200 cursor-pointer">
                <input
                  type="checkbox"
                  checked={shredOriginal}
                  onChange={(e) => {
                    setRawOverride(null);
                    setShredOriginal(e.target.checked);
                  }}
                  className="rounded border-zinc-700 bg-zinc-900 accent-cyan-500"
                />
                Shred original ({shredPasses}-pass)
              </label>
            </div>
          </section>

          {/* Jobs */}
          <section className="rounded-2xl border border-zinc-800/80 bg-[#09090d] p-4 space-y-3">
            <div className="flex items-center justify-between">
              <h2 className="text-xs font-semibold uppercase tracking-wider text-zinc-400">
                [[job]] Targets ({jobs.length})
              </h2>
              <button
                type="button"
                onClick={() => {
                  setRawOverride(null);
                  setJobs((prev) => [
                    ...prev,
                    { action: "encrypt", input: "", output: "", allowExtremeRatio: false },
                  ]);
                }}
                className="inline-flex items-center gap-1 rounded-lg border border-cyan-500/30 bg-cyan-500/10 px-2.5 py-1 text-xs font-medium text-cyan-300 hover:bg-cyan-500/20 cursor-pointer"
              >
                <Plus className="h-3.5 w-3.5" /> Add Job
              </button>
            </div>

            <div className="space-y-2.5">
              {jobs.map((job, idx) => (
                <div
                  key={idx}
                  className="rounded-xl border border-zinc-800/80 bg-zinc-950/60 p-3 space-y-2"
                >
                  <div className="flex items-center justify-between gap-2">
                    <div className="w-32">
                      <Select
                        value={job.action}
                        onChange={(e) => {
                          setRawOverride(null);
                          const val = e.target.value === "decrypt" ? "decrypt" : "encrypt";
                          setJobs((prev) =>
                            prev.map((it, j) => (j === idx ? { ...it, action: val } : it))
                          );
                        }}
                      >
                        <option value="encrypt">encrypt</option>
                        <option value="decrypt">decrypt</option>
                      </Select>
                    </div>
                    {jobs.length > 1 && (
                      <button
                        type="button"
                        onClick={() => {
                          setRawOverride(null);
                          setJobs((prev) => prev.filter((_, j) => j !== idx));
                        }}
                        className="rounded p-1 text-zinc-500 hover:text-rose-400 cursor-pointer"
                      >
                        <Trash2 className="h-3.5 w-3.5" />
                      </button>
                    )}
                  </div>

                  <div className="flex gap-2">
                    <input
                      type="text"
                      value={job.input}
                      onChange={(e) => {
                        setRawOverride(null);
                        const v = e.target.value;
                        setJobs((prev) =>
                          prev.map((it, j) => (j === idx ? { ...it, input: v } : it))
                        );
                      }}
                      placeholder="Input file or folder path..."
                      className="flex-1 rounded-xl border border-zinc-800 bg-black px-3 py-1.5 font-mono text-xs text-zinc-100 focus:border-cyan-500/50 focus:outline-none"
                    />
                    <button
                      type="button"
                      onClick={async () => {
                        const p = await open({ multiple: false });
                        if (p && !Array.isArray(p)) {
                          setRawOverride(null);
                          setJobs((prev) =>
                            prev.map((it, j) => (j === idx ? { ...it, input: p } : it))
                          );
                        }
                      }}
                      className="rounded-xl border border-zinc-800 bg-zinc-900 px-2.5 text-xs text-zinc-300 hover:bg-zinc-800 cursor-pointer"
                    >
                      File
                    </button>
                    <button
                      type="button"
                      onClick={async () => {
                        const p = await open({ directory: true, multiple: false });
                        if (p && !Array.isArray(p)) {
                          setRawOverride(null);
                          setJobs((prev) =>
                            prev.map((it, j) => (j === idx ? { ...it, input: p } : it))
                          );
                        }
                      }}
                      className="rounded-xl border border-zinc-800 bg-zinc-900 px-2.5 text-xs text-zinc-300 hover:bg-zinc-800 cursor-pointer"
                    >
                      Folder
                    </button>
                  </div>

                  <input
                    type="text"
                    value={job.output}
                    onChange={(e) => {
                      setRawOverride(null);
                      const v = e.target.value;
                      setJobs((prev) =>
                        prev.map((it, j) => (j === idx ? { ...it, output: v } : it))
                      );
                    }}
                    placeholder="Output path (supports {{date}}, {{datetime}}, {{timestamp}})"
                    className="w-full rounded-xl border border-zinc-800 bg-black px-3 py-1.5 font-mono text-xs text-zinc-100 focus:border-cyan-500/50 focus:outline-none"
                  />
                </div>
              ))}
            </div>
          </section>
        </div>

        {/* Live .yes Preview & Runtime Passphrases (5 cols) */}
        <div className="space-y-4 lg:col-span-5">
          <section className="rounded-2xl border border-zinc-800/80 bg-[#09090d] p-4 space-y-3">
            <div className="flex items-center justify-between">
              <div className="flex items-center gap-2 text-xs font-semibold uppercase tracking-wider text-zinc-400">
                <FileCode2 className="h-4 w-4 text-cyan-400" />
                Live YeScript (<code className="font-mono text-cyan-300">.yes</code>)
              </div>
              <button
                type="button"
                onClick={async () => {
                  await navigator.clipboard.writeText(activeToml);
                  setCopied(true);
                  setTimeout(() => setCopied(false), 1500);
                }}
                className="inline-flex items-center gap-1 rounded-lg border border-zinc-800 bg-zinc-900 px-2.5 py-1 text-[11px] text-zinc-300 hover:bg-zinc-800 cursor-pointer"
              >
                <Copy className="h-3 w-3" />
                {copied ? "Copied" : "Copy"}
              </button>
            </div>

            <textarea
              value={activeToml}
              onChange={(e) => setRawOverride(e.target.value)}
              rows={18}
              spellCheck={false}
              className="w-full rounded-xl border border-zinc-800 bg-zinc-950 p-3 font-mono text-xs leading-relaxed text-cyan-100 focus:border-cyan-500/50 focus:outline-none"
            />
            {rawOverride !== null && (
              <div className="flex items-center justify-between text-[11px] text-amber-300">
                <span>Manual TOML edit active</span>
                <button
                  type="button"
                  onClick={async () => {
                    try {
                      const spec = await api.parseYesRecipe(rawOverride);
                      applyParsedSpec(spec);
                    } catch (e) {
                      setError(String(e));
                    }
                  }}
                  className="underline cursor-pointer"
                >
                  Sync to visual form
                </button>
              </div>
            )}
          </section>

          <section className="rounded-2xl border border-zinc-800/80 bg-[#09090d] p-4 space-y-2.5">
            <h2 className="text-xs font-semibold uppercase tracking-wider text-zinc-400">
              Runtime Secrets (never saved in .yes)
            </h2>
            <input
              type="password"
              value={passphrase}
              onChange={(e) => setPassphrase(e.target.value)}
              placeholder="Container passphrase (if Passphrase / Dual-Factor)"
              className="w-full rounded-xl border border-zinc-800 bg-zinc-950 px-3 py-1.5 text-xs text-zinc-100 focus:border-cyan-500/50 focus:outline-none"
            />
            <input
              type="password"
              value={keyPassphrase}
              onChange={(e) => setKeyPassphrase(e.target.value)}
              placeholder="Private / Signing key passphrase (optional)"
              className="w-full rounded-xl border border-zinc-800 bg-zinc-950 px-3 py-1.5 text-xs text-zinc-100 focus:border-cyan-500/50 focus:outline-none"
            />
          </section>

          {outcomes && (
            <section className="rounded-2xl border border-zinc-800/80 bg-[#09090d] p-4 space-y-2.5">
              <h2 className="text-xs font-semibold uppercase tracking-wider text-zinc-400">
                {outcomes[0]?.dryRun ? "Dry-Run Validation Plan" : "Execution Results"}
              </h2>
              <div className="space-y-2">
                {outcomes.map((o) => (
                  <div
                    key={o.index}
                    className="rounded-xl border border-zinc-800/80 bg-zinc-950/70 p-2.5 text-xs space-y-1"
                  >
                    <div className="flex items-center justify-between">
                      <span className="font-semibold text-white">
                        Job #{o.index} ({o.action})
                      </span>
                      <span className="rounded bg-cyan-500/15 px-1.5 py-0.5 font-mono text-[10px] text-cyan-300">
                        {o.compression}
                      </span>
                    </div>
                    <div className="truncate font-mono text-[11px] text-zinc-400">
                      {o.input} → {o.output}
                    </div>
                    {o.outputSize !== null && (
                      <div className="text-[11px] text-emerald-300">
                        {formatBytes(o.outputSize)} in {o.durationMs ?? 0} ms
                        {o.signedPath ? ` · Signed (${o.signedPath})` : ""}
                      </div>
                    )}
                  </div>
                ))}
              </div>
            </section>
          )}
        </div>
      </div>
    </div>
  );
}
