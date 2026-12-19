import { AlertTriangle, Info, ShieldAlert, ShieldCheck } from "lucide-react";
import type { ArchiveReport } from "../types/crypto";

function bytes(n: number | null): string {
  if (n === null) return "n/a";
  const units = ["B", "KiB", "MiB", "GiB", "TiB", "PiB"];
  let v = n;
  let i = 0;
  while (v >= 1024 && i < units.length - 1) {
    v /= 1024;
    i++;
  }
  return i === 0 ? `${n} B` : `${v.toFixed(1)} ${units[i]}`;
}

const VERDICTS = {
  safe: {
    title: "Looks safe",
    text: "Expansion, sizes and paths look normal.",
    icon: ShieldCheck,
    box: "border-emerald-500/40 bg-emerald-500/10 text-emerald-200",
    icon_c: "text-emerald-400",
  },
  unchecked: {
    title: "Not inspected",
    text: "This format is recognised, but its contents are not opened.",
    icon: Info,
    box: "border-zinc-700/70 bg-zinc-900/60 text-zinc-200",
    icon_c: "text-zinc-400",
  },
  suspicious: {
    title: "Suspicious",
    text: "Something is unusual. Read the findings before extracting.",
    icon: AlertTriangle,
    box: "border-amber-500/40 bg-amber-500/10 text-amber-200",
    icon_c: "text-amber-400",
  },
  dangerous: {
    title: "Dangerous",
    text: "Do not extract this file: it looks like a decompression bomb or a path attack.",
    icon: ShieldAlert,
    box: "border-rose-500/40 bg-rose-500/10 text-rose-200",
    icon_c: "text-rose-400",
  },
} as const;

const SEVERITY_STYLE = {
  info: "border-zinc-800/70 text-zinc-300",
  warning: "border-amber-500/30 text-amber-200",
  danger: "border-rose-500/40 text-rose-200",
} as const;

function Tile({ label, value }: { label: string; value: string }) {
  return (
    <div className="rounded-xl border border-zinc-800/70 bg-black/60 px-3.5 py-2.5">
      <p className="text-[11px] uppercase tracking-wider text-zinc-500">{label}</p>
      <p className="mt-0.5 font-mono text-sm text-white">{value}</p>
    </div>
  );
}

/** Result of inspecting an ordinary archive (ZIP, TAR, gzip, zstd, XZ, bzip2, LZ4, Brotli, 7z, RAR). */
export function ArchiveReportView({ report }: { report: ArchiveReport }) {
  const v = VERDICTS[report.verdict];
  return (
    <div className="space-y-5">
          <div className={`flex items-start gap-3 rounded-2xl border p-4 ${v.box}`}>
            <v.icon className={`mt-0.5 h-6 w-6 shrink-0 ${v.icon_c}`} />
            <div className="min-w-0">
              <p className="text-base font-semibold">{v.title}</p>
              <p className="text-xs opacity-90">{v.text}</p>
              <p className="mt-1 truncate font-mono text-[11px] opacity-70">{report.path}</p>
            </div>
          </div>

          <section className="grid gap-3 sm:grid-cols-2 lg:grid-cols-4">
            <Tile label="Format" value={report.format} />
            <Tile label="File size" value={bytes(report.compressedSize)} />
            <Tile label="Declared size" value={bytes(report.declaredSize)} />
            <Tile label="Measured size" value={`${bytes(report.measuredSize)}${report.complete ? "" : "+"}`} />
            <Tile label="Expansion" value={report.ratio === null ? "n/a" : `${report.ratio.toLocaleString()} : 1`} />
            <Tile label="Entries" value={report.entries.toLocaleString()} />
            <Tile label="Nested archives" value={`${report.nestedArchives} (depth ${report.maxDepth})`} />
            <Tile label="Scan time" value={`${(report.elapsedMs / 1000).toFixed(1)} s`} />
          </section>

          {!report.complete && (
            <p className="flex items-start gap-2 text-xs text-amber-300">
              <Info className="mt-0.5 h-3.5 w-3.5 shrink-0" />
              The scan stopped at its size or time limit (4 GiB of output or 30 seconds), so the measured
              size is a lower bound.
            </p>
          )}

          <section className="space-y-2 rounded-2xl border border-zinc-800/80 bg-[#09090d] p-5 shadow-xl">
            <h3 className="text-sm font-semibold uppercase tracking-wider text-zinc-300">
              Findings ({report.findings.length})
            </h3>
            <ul className="space-y-2">
              {report.findings.map((f, i) => (
                <li key={i} className={`rounded-xl border bg-black/60 px-4 py-2.5 text-xs leading-relaxed ${SEVERITY_STYLE[f.severity]}`}>
                  {f.message}
                </li>
              ))}
            </ul>
            <p className="pt-1 text-[11px] leading-relaxed text-zinc-500">
              A verdict is a heuristic, not a guarantee. Password-protected entries cannot be measured, 7z
              sizes come from its header, and RAR is recognised but not opened. When YeCrypt decrypts a .yec container it applies the same check on
              its own and stops a runaway expansion.
            </p>
          </section>
    </div>
  );
}
