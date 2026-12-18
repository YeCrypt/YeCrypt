import { useCallback, useEffect, useState } from "react";
import { CheckCircle2, Loader2, RefreshCw, ShieldAlert, Stethoscope } from "lucide-react";
import { api } from "../lib/tauri";
import type { DecoyHealth } from "../types/crypto";

/** Checks the decoy vault from the outside and rebuilds it when it starts to look abandoned. */
export function DecoyHealthCard({ reloadKey }: { reloadKey: string }) {
  const [health, setHealth] = useState<DecoyHealth | null>(null);
  const [pass, setPass] = useState("");
  const [busy, setBusy] = useState<"test" | "refresh" | null>(null);
  const [error, setError] = useState<string | null>(null);

  const load = useCallback(async () => {
    try {
      setHealth(await api.getDecoyHealth());
    } catch (e) {
      setError(String(e));
    }
  }, []);

  useEffect(() => {
    void load();
  }, [load, reloadKey]);

  const run = async (kind: "test" | "refresh") => {
    setBusy(kind);
    setError(null);
    try {
      setHealth(kind === "test" ? await api.testDecoyVault(pass) : await api.refreshDecoyVault(pass));
      setPass("");
    } catch (e) {
      setError(String(e));
    } finally {
      setBusy(null);
    }
  };

  if (!health) return null;
  const ok = health.issues.length === 0;

  return (
    <div className="space-y-3 rounded-xl border border-zinc-800 bg-black/40 p-3.5">
      <div className="flex items-center gap-2 text-xs font-semibold text-white">
        {ok ? <CheckCircle2 className="h-4 w-4 text-emerald-300" /> : <ShieldAlert className="h-4 w-4 text-amber-300" />}
        Decoy vault check
      </div>
      <p className="text-[11px] text-zinc-400">
        {health.exists
          ? `Built ${health.ageDays === null ? "at an unknown date" : health.ageDays === 0 ? "today" : `${health.ageDays} days ago`}${health.encrypted ? ", encrypted at rest" : ""}.`
          : "Not built yet."}
        {health.counts &&
          ` Holds ${health.counts.passwords} passwords, ${health.counts.notes} notes, ${health.counts.otp} 2FA accounts and ${health.counts.env} .env projects.`}
      </p>
      {health.issues.map((i) => (
        <p key={i} className="text-[11px] text-amber-200">
          {i}
        </p>
      ))}
      {health.tested && ok && <p className="text-[11px] text-emerald-300">It opens and looks lived in.</p>}
      {error && <p className="text-[11px] text-rose-300">{error}</p>}
      <div className="flex flex-wrap gap-2">
        <input
          type="password"
          value={pass}
          onChange={(e) => setPass(e.target.value)}
          placeholder="Decoy passphrase"
          className="min-w-48 flex-1 rounded-xl border border-zinc-800 bg-black px-3 py-2 text-xs text-white focus:border-indigo-400 focus:outline-none"
        />
        <button
          type="button"
          disabled={busy !== null || pass.length < 4}
          onClick={() => void run("test")}
          className="inline-flex items-center gap-1.5 rounded-xl border border-zinc-800 bg-zinc-900 px-3 py-2 text-xs text-zinc-300 hover:border-indigo-500/40 disabled:opacity-40"
        >
          {busy === "test" ? <Loader2 className="h-3.5 w-3.5 animate-spin" /> : <Stethoscope className="h-3.5 w-3.5" />}
          Test
        </button>
        <button
          type="button"
          disabled={busy !== null || pass.length < 4}
          onClick={() => void run("refresh")}
          className="inline-flex items-center gap-1.5 rounded-xl border border-zinc-800 bg-zinc-900 px-3 py-2 text-xs text-zinc-300 hover:border-indigo-500/40 disabled:opacity-40"
        >
          {busy === "refresh" ? <Loader2 className="h-3.5 w-3.5 animate-spin" /> : <RefreshCw className="h-3.5 w-3.5" />}
          Refresh data
        </button>
      </div>
    </div>
  );
}
