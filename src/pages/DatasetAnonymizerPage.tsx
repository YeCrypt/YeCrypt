import { useState } from "react";
import { open, save } from "@tauri-apps/plugin-dialog";
import {
  CheckCircle2,
  Copy,
  Database,
  FolderOpen,
  Search,
} from "lucide-react";
import { api } from "../lib/tauri";

type InspectResult = Awaited<ReturnType<typeof api.inspectDatasetFields>>;
type AnonymizeResult = Awaited<ReturnType<typeof api.anonymizeDataset>>;

export function DatasetAnonymizerPage() {
  const [sourceMode, setSourceMode] = useState<"file" | "text">("file");
  const [inputPath, setInputPath] = useState("");
  const [rawText, setRawText] = useState("");
  const [outputPath, setOutputPath] = useState("");
  const [salt, setSalt] = useState("yecrypt-anon-v1");

  const [inspect, setInspect] = useState<InspectResult | null>(null);
  const [selectedFields, setSelectedFields] = useState<string[]>([]);
  const [result, setResult] = useState<AnonymizeResult | null>(null);

  const [busy, setBusy] = useState(false);
  const [copied, setCopied] = useState(false);
  const [error, setError] = useState<string | null>(null);

  const handleInspect = async (overridePath?: string) => {
    setBusy(true);
    setError(null);
    setResult(null);
    try {
      const rep = await api.inspectDatasetFields({
        inputPath: sourceMode === "file" ? (overridePath ?? inputPath) : undefined,
        rawText: sourceMode === "text" ? rawText : undefined,
      });
      setInspect(rep);
      setSelectedFields(rep.suggestedSensitive);
    } catch (e) {
      setError(String(e));
    } finally {
      setBusy(false);
    }
  };

  const toggleField = (f: string) => {
    setSelectedFields((prev) =>
      prev.includes(f) ? prev.filter((x) => x !== f) : [...prev, f]
    );
  };

  const handleAnonymize = async (saveToFile: boolean) => {
    setBusy(true);
    setError(null);
    try {
      let dest: string | undefined;
      if (saveToFile) {
        dest = outputPath.trim();
        if (!dest) {
          const ext = inspect?.format ?? "csv";
          const picked = await save({
            defaultPath: `anonymized.${ext}`,
            filters: [{ name: ext.toUpperCase(), extensions: [ext] }],
          });
          if (!picked) {
            setBusy(false);
            return;
          }
          dest = picked;
          setOutputPath(picked);
        }
      }
      const res = await api.anonymizeDataset({
        inputPath: sourceMode === "file" ? inputPath : undefined,
        rawText: sourceMode === "text" ? rawText : undefined,
        outputPath: dest,
        selectedFields,
        salt: salt.trim() || undefined,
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
      <div className="flex flex-wrap items-start justify-between gap-4">
        <div>
          <h1 className="text-2xl font-bold tracking-tight text-white">
            Format-Preserving Dataset Anonymizer (CSV / JSON)
          </h1>
          <p className="mt-1 text-sm text-zinc-400">
            Detects sensitive columns and keys in <code className="text-zinc-300">.csv</code> and{" "}
            <code className="text-zinc-300">.json</code> datasets and replaces them deterministically
            while preserving format (emails, IPv4s, phones, IDs, names) for safe analytics or LLM
            prompts.
          </p>
        </div>

        <div className="flex items-center gap-1 rounded-xl border border-zinc-800 bg-zinc-900/70 p-1">
          <button
            type="button"
            onClick={() => setSourceMode("file")}
            className={`rounded-lg px-3 py-1.5 text-xs font-medium cursor-pointer ${
              sourceMode === "file" ? "bg-cyan-500/20 text-cyan-300" : "text-zinc-400 hover:text-zinc-200"
            }`}
          >
            CSV / JSON File
          </button>
          <button
            type="button"
            onClick={() => setSourceMode("text")}
            className={`rounded-lg px-3 py-1.5 text-xs font-medium cursor-pointer ${
              sourceMode === "text" ? "bg-cyan-500/20 text-cyan-300" : "text-zinc-400 hover:text-zinc-200"
            }`}
          >
            Paste Snippet
          </button>
        </div>
      </div>

      {error && (
        <div className="rounded-xl border border-rose-500/40 bg-rose-500/10 p-3 text-sm text-rose-300">
          {error}
        </div>
      )}

      <section className="rounded-2xl border border-zinc-800/80 bg-[#09090d] p-4 space-y-3">
        {sourceMode === "file" ? (
          <div className="flex flex-wrap gap-2">
            <input
              type="text"
              value={inputPath}
              onChange={(e) => setInputPath(e.target.value)}
              placeholder="Select a .csv or .json dataset..."
              className="flex-1 min-w-[240px] rounded-xl border border-zinc-800 bg-zinc-950 px-3 py-2 font-mono text-xs text-zinc-100 focus:border-cyan-500/50 focus:outline-none"
            />
            <button
              type="button"
              onClick={async () => {
                const p = await open({
                  multiple: false,
                  filters: [{ name: "Datasets", extensions: ["csv", "json"] }],
                });
                if (p && !Array.isArray(p)) {
                  setInputPath(p);
                  void handleInspect(p);
                }
              }}
              className="inline-flex items-center gap-1.5 rounded-xl border border-zinc-800 bg-zinc-900 px-3 py-2 text-xs text-zinc-200 hover:bg-zinc-800 cursor-pointer"
            >
              <FolderOpen className="h-3.5 w-3.5 text-cyan-400" /> Browse
            </button>
            <button
              type="button"
              disabled={busy}
              onClick={() => void handleInspect()}
              className="inline-flex items-center gap-1.5 rounded-xl bg-cyan-500 px-4 py-2 text-xs font-semibold text-zinc-950 hover:bg-cyan-400 disabled:opacity-50 cursor-pointer"
            >
              <Search className="h-3.5 w-3.5" /> Inspect Columns
            </button>
          </div>
        ) : (
          <div className="space-y-2">
            <textarea
              value={rawText}
              onChange={(e) => setRawText(e.target.value)}
              rows={7}
              placeholder="Paste CSV or JSON rows here..."
              className="w-full rounded-xl border border-zinc-800 bg-zinc-950 p-3 font-mono text-xs text-zinc-100 placeholder:text-zinc-600 focus:border-cyan-500/50 focus:outline-none"
            />
            <button
              type="button"
              disabled={busy}
              onClick={() => void handleInspect()}
              className="inline-flex items-center gap-1.5 rounded-xl bg-cyan-500 px-4 py-2 text-xs font-semibold text-zinc-950 hover:bg-cyan-400 disabled:opacity-50 cursor-pointer"
            >
              <Search className="h-3.5 w-3.5" /> Detect Columns / Keys
            </button>
          </div>
        )}
      </section>

      {inspect && (
        <section className="rounded-2xl border border-zinc-800/80 bg-[#09090d] p-4 space-y-4">
          <div className="flex flex-wrap items-center justify-between gap-2 text-xs">
            <span className="font-semibold text-white">
              Detected {inspect.format.toUpperCase()} ({inspect.rowCount} row(s),{" "}
              {inspect.fields.length} field(s))
            </span>
            <span className="text-zinc-400">
              Select fields to anonymize (pre-selected sensitive fields automatically):
            </span>
          </div>

          <div className="flex flex-wrap gap-2">
            {inspect.fields.map((f) => {
              const active = selectedFields.includes(f);
              return (
                <button
                  key={f}
                  type="button"
                  onClick={() => toggleField(f)}
                  className={`rounded-lg border px-2.5 py-1.5 font-mono text-xs cursor-pointer ${
                    active
                      ? "border-cyan-500/50 bg-cyan-500/15 text-cyan-200"
                      : "border-zinc-800 bg-zinc-950 text-zinc-400 hover:text-zinc-200"
                  }`}
                >
                  {f}
                </button>
              );
            })}
          </div>

          <div className="flex flex-wrap items-center justify-between gap-3 border-t border-zinc-800/70 pt-3">
            <div className="flex items-center gap-2">
              <label className="text-[11px] text-zinc-400">Deterministic Salt:</label>
              <input
                type="text"
                value={salt}
                onChange={(e) => setSalt(e.target.value)}
                className="rounded-lg border border-zinc-800 bg-zinc-950 px-2.5 py-1 font-mono text-xs text-zinc-200 focus:border-cyan-500/50 focus:outline-none"
              />
            </div>
            <div className="flex gap-2">
              <button
                type="button"
                disabled={busy || selectedFields.length === 0}
                onClick={() => void handleAnonymize(false)}
                className="inline-flex items-center gap-1.5 rounded-xl border border-zinc-700 bg-zinc-900 px-3.5 py-2 text-xs font-semibold text-zinc-200 hover:border-cyan-500/40 disabled:opacity-40 cursor-pointer"
              >
                <Database className="h-3.5 w-3.5 text-cyan-400" />
                Preview Anonymized
              </button>
              <button
                type="button"
                disabled={busy || selectedFields.length === 0}
                onClick={() => void handleAnonymize(true)}
                className="inline-flex items-center gap-1.5 rounded-xl bg-cyan-500 px-4 py-2 text-xs font-semibold text-zinc-950 hover:bg-cyan-400 disabled:opacity-40 cursor-pointer"
              >
                Anonymize &amp; Save File
              </button>
            </div>
          </div>
        </section>
      )}

      {result && (
        <section className="rounded-2xl border border-emerald-500/30 bg-[#09090d] p-4 space-y-3 text-xs">
          <div className="flex flex-wrap items-center justify-between gap-2">
            <span className="inline-flex items-center gap-2 font-semibold text-emerald-300">
              <CheckCircle2 className="h-4 w-4" />
              Anonymized {result.cellsAnonymized} cell(s) across {result.rowsProcessed} row(s)
              {result.outputPath ? ` → ${result.outputPath}` : ""}
            </span>
            <button
              type="button"
              onClick={async () => {
                await navigator.clipboard.writeText(result.previewText);
                setCopied(true);
                setTimeout(() => setCopied(false), 1400);
              }}
              className="inline-flex items-center gap-1 text-cyan-300 hover:underline cursor-pointer"
            >
              <Copy className="h-3.5 w-3.5" /> {copied ? "Copied" : "Copy Preview"}
            </button>
          </div>
          <pre className="max-h-72 overflow-auto rounded-xl border border-zinc-800 bg-zinc-950 p-3 font-mono text-[11px] text-cyan-100">
            {result.previewText}
          </pre>
        </section>
      )}
    </div>
  );
}
