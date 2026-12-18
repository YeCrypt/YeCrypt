import { useEffect, useState } from "react";
import { Cpu } from "lucide-react";
import Select from "./Select";
import { api } from "../lib/tauri";
import type { PerformanceConfig } from "../types/crypto";

/** How many CPU cores heavy parallel work (the Vault Search index) may use. */
export function PerformanceCard() {
  const [cfg, setCfg] = useState<PerformanceConfig | null>(null);
  const [error, setError] = useState<string | null>(null);

  useEffect(() => {
    api.getPerformanceConfig().then(setCfg).catch((e) => setError(String(e)));
  }, []);

  const change = async (threads: number) => {
    setError(null);
    try {
      setCfg(await api.setPerformanceConfig(threads));
    } catch (err) {
      setError(String(err));
    }
  };

  const options = cfg ? Array.from({ length: cfg.available }, (_, i) => i + 1) : [];
  const using = cfg ? (cfg.threads === 0 ? cfg.auto : cfg.threads) : 0;

  return (
    <section className="space-y-4 rounded-2xl border border-zinc-800/80 bg-[#09090d] p-5 shadow-xl">
      <div className="flex items-center gap-3">
        <div className="flex h-10 w-10 items-center justify-center rounded-xl bg-indigo-500/10 text-indigo-300">
          <Cpu className="h-5 w-5" />
        </div>
        <div>
          <h3 className="text-sm font-semibold text-white">Performance</h3>
          <p className="text-xs text-zinc-400">
            How many CPU cores heavy work may use, such as building the Vault Search index. More cores
            is faster but uses more CPU and about 64 MiB of memory per core.
          </p>
        </div>
      </div>

      {cfg && (
        <div className="flex flex-wrap items-center gap-3">
          <div className="w-56">
            <Select value={String(cfg.threads)} onChange={(e) => void change(Number(e.target.value))}>
              <option value="0">Automatic ({cfg.auto} of {cfg.available})</option>
              {options.map((n) => (
                <option key={n} value={n}>
                  {n} core{n === 1 ? "" : "s"}
                  {n === cfg.available ? " (all)" : ""}
                </option>
              ))}
            </Select>
          </div>
          <span className="text-[11px] text-zinc-500">
            Using {using} of {cfg.available} logical cores. Applies to the next run.
          </span>
        </div>
      )}
      {error && <p className="text-xs text-rose-300">{error}</p>}
    </section>
  );
}
