import { useState } from "react";
import { Cpu, Gauge, Loader2, Play, ShieldAlert, Sparkles } from "lucide-react";
import { api } from "../lib/tauri";

type BenchReport = Awaited<ReturnType<typeof api.runCryptoBenchmark>>;

export function BenchmarkPage() {
  const [report, setReport] = useState<BenchReport | null>(null);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);

  const run = async () => {
    setBusy(true);
    setError(null);
    try {
      setReport(await api.runCryptoBenchmark());
    } catch (e) {
      setError(String(e));
    } finally {
      setBusy(false);
    }
  };

  const maxCipherSpeed = report
    ? Math.max(...report.ciphers.map((c) => Math.max(c.encryptMibS, c.decryptMibS)), 1)
    : 1;
  const maxCompSpeed = report
    ? Math.max(...report.compressions.map((c) => c.compressMibS), 1)
    : 1;

  return (
    <div className="space-y-6">
      <header className="flex flex-wrap items-start justify-between gap-4">
        <div>
          <h1 className="flex items-center gap-2.5 text-2xl font-bold tracking-tight text-white">
            <Gauge className="h-6 w-6 text-cyan-400" />
            Local Crypto & Compression Benchmark
          </h1>
          <p className="mt-1 text-sm text-zinc-400">
            Measures real-world throughput on your CPU for AEAD ciphers, compression algorithms, and Argon2id presets, then recommends ideal profiles for large files and backups.
          </p>
        </div>
        <button
          type="button"
          disabled={busy}
          onClick={() => void run()}
          className="inline-flex items-center gap-2 rounded-xl bg-linear-to-r from-cyan-400 to-indigo-500 px-5 py-2.5 text-xs font-semibold text-black shadow-lg hover:brightness-110 disabled:opacity-50"
        >
          {busy ? <Loader2 className="h-4 w-4 animate-spin" /> : <Play className="h-4 w-4" />}
          {busy ? "Benchmarking..." : "Run Hardware Benchmark"}
        </button>
      </header>

      {error && (
        <div className="flex items-start gap-3 rounded-2xl border border-rose-500/40 bg-rose-500/10 p-4 text-sm text-rose-200">
          <ShieldAlert className="mt-0.5 h-5 w-5 shrink-0 text-rose-400" />
          <span>{error}</span>
        </div>
      )}

      {!report && !busy && (
        <section className="rounded-2xl border border-dashed border-zinc-800 bg-[#09090d] p-10 text-center text-xs text-zinc-400">
          Click <strong className="text-zinc-200">Run Hardware Benchmark</strong> to test{" "}
          <code>XChaCha20-Poly1305</code>, <code>AES-256-GCM</code>, <code>LZ4</code>,{" "}
          <code>Zstd</code>, <code>Brotli</code>, <code>XZ</code>, and <code>Argon2id</code> entirely in RAM (~2 seconds).
        </section>
      )}

      {report && (
        <>
          {/* Recommended Profiles */}
          <section className="grid gap-4 md:grid-cols-2">
            {report.recommendations.map((rec) => (
              <div
                key={rec.useCase}
                className="space-y-2 rounded-2xl border border-cyan-500/30 bg-cyan-500/5 p-5"
              >
                <div className="flex items-center gap-2 text-xs font-semibold text-cyan-300">
                  <Sparkles className="h-4 w-4" />
                  Recommended for {rec.useCase}
                </div>
                <div className="flex flex-wrap gap-2 text-xs">
                  <span className="rounded-lg border border-zinc-800 bg-black/70 px-2.5 py-1 font-medium text-white">
                    {rec.cipher}
                  </span>
                  <span className="rounded-lg border border-zinc-800 bg-black/70 px-2.5 py-1 font-medium text-indigo-300">
                    {rec.compression}
                  </span>
                  <span className="rounded-lg border border-zinc-800 bg-black/70 px-2.5 py-1 font-medium text-emerald-300">
                    Argon2id: {rec.kdf}
                  </span>
                </div>
                <p className="text-xs text-zinc-400">{rec.reason}</p>
              </div>
            ))}
          </section>

          {/* AEAD Ciphers */}
          <section className="space-y-3 rounded-2xl border border-zinc-800/80 bg-[#09090d] p-5">
            <div className="flex items-center justify-between text-xs text-zinc-400">
              <h2 className="text-sm font-semibold text-white">AEAD Ciphers ({report.payloadMib.toFixed(0)} MiB pass)</h2>
              <span className="inline-flex items-center gap-1.5">
                <Cpu className="h-3.5 w-3.5 text-cyan-400" /> {report.cpuThreads} logical threads
              </span>
            </div>
            <div className="space-y-3">
              {report.ciphers.map((c) => (
                <div key={c.id} className="space-y-1.5 rounded-xl border border-zinc-800/80 bg-black/60 p-3.5 text-xs">
                  <div className="flex items-center justify-between">
                    <span className="font-semibold text-white">{c.name}</span>
                    <span className="font-mono text-cyan-300">
                      Enc {c.encryptMibS.toFixed(1)} MiB/s · Dec {c.decryptMibS.toFixed(1)} MiB/s
                    </span>
                  </div>
                  <div className="h-2 overflow-hidden rounded-full bg-zinc-900">
                    <div
                      className="h-full rounded-full bg-linear-to-r from-cyan-400 to-indigo-500"
                      style={{ width: `${Math.min(100, (c.encryptMibS / maxCipherSpeed) * 100)}%` }}
                    />
                  </div>
                </div>
              ))}
            </div>
          </section>

          {/* Compression */}
          <section className="space-y-3 rounded-2xl border border-zinc-800/80 bg-[#09090d] p-5">
            <h2 className="text-sm font-semibold text-white">Compression Algorithms</h2>
            <div className="space-y-2.5">
              {report.compressions.map((c) => (
                <div key={c.id} className="space-y-1.5 rounded-xl border border-zinc-800/80 bg-black/60 p-3.5 text-xs">
                  <div className="flex flex-wrap items-center justify-between gap-2">
                    <span className="font-semibold text-white">{c.name}</span>
                    <span className="font-mono text-zinc-300">
                      Comp {c.compressMibS.toFixed(1)} MiB/s · Decomp {c.decompressMibS.toFixed(1)} MiB/s ·{" "}
                      <strong className="text-emerald-300">{c.ratioPercent.toFixed(1)}%</strong> size
                    </span>
                  </div>
                  <div className="h-2 overflow-hidden rounded-full bg-zinc-900">
                    <div
                      className="h-full rounded-full bg-indigo-400"
                      style={{ width: `${Math.min(100, (c.compressMibS / maxCompSpeed) * 100)}%` }}
                    />
                  </div>
                </div>
              ))}
            </div>
          </section>

          {/* Argon2id */}
          <section className="space-y-3 rounded-2xl border border-zinc-800/80 bg-[#09090d] p-5">
            <h2 className="text-sm font-semibold text-white">Argon2id Key Derivation Latency</h2>
            <div className="grid gap-3 sm:grid-cols-3">
              {report.kdfs.map((k) => (
                <div key={k.preset} className="rounded-xl border border-zinc-800/80 bg-black/60 p-3.5 text-xs">
                  <p className="font-semibold text-white">{k.preset}</p>
                  <p className="mt-0.5 text-[11px] text-zinc-400">
                    {k.memoryMib} MiB RAM · {k.iterations} passes
                  </p>
                  <p className="mt-2 font-mono text-lg font-bold text-cyan-300">{k.durationMs} ms</p>
                </div>
              ))}
            </div>
          </section>
        </>
      )}
    </div>
  );
}
