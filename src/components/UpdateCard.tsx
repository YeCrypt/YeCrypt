import { useState } from "react";
import { Download, Loader2, RefreshCw } from "lucide-react";
import { api } from "../lib/tauri";
import type { UpdateInfo } from "../types/crypto";

/** Settings card: manual update check against the project's releases. Nothing runs in the background. */
export function UpdateCard() {
  const [info, setInfo] = useState<UpdateInfo | null>(null);
  const [busy, setBusy] = useState<"check" | "install" | null>(null);
  const [error, setError] = useState<string | null>(null);

  const check = async () => {
    setBusy("check");
    setError(null);
    try {
      setInfo(await api.checkForUpdate());
    } catch (e) {
      setError(String(e));
    } finally {
      setBusy(null);
    }
  };

  const install = async () => {
    setBusy("install");
    setError(null);
    try {
      await api.installUpdate();
    } catch (e) {
      setError(String(e));
      setBusy(null);
    }
  };

  return (
    <section className="space-y-3 rounded-2xl border border-zinc-800/80 bg-[#09090d] p-5 shadow-xl">
      <div className="flex items-center gap-2.5">
        <RefreshCw className="h-5 w-5 shrink-0 text-cyan-400" />
        <div>
          <h3 className="text-sm font-semibold text-white">Updates</h3>
          <p className="text-xs text-zinc-400">
            Checks the project&apos;s releases only when you ask. A package is installed only if its signature
            matches the key built into this app.
          </p>
        </div>
      </div>
      <div className="flex flex-wrap items-center gap-3">
        <button
          type="button"
          disabled={busy !== null}
          onClick={() => void check()}
          className="inline-flex items-center gap-1.5 rounded-xl border border-zinc-800 bg-zinc-900 px-3 py-2 text-xs text-zinc-200 hover:border-cyan-500/40 disabled:opacity-40"
        >
          {busy === "check" && <Loader2 className="h-3.5 w-3.5 animate-spin" />}
          Check for updates
        </button>
        {info?.available && (
          <button
            type="button"
            disabled={busy !== null}
            onClick={() => void install()}
            className="inline-flex items-center gap-1.5 rounded-xl border border-cyan-500/40 bg-cyan-500/10 px-3 py-2 text-xs text-cyan-200 hover:bg-cyan-500/20 disabled:opacity-40"
          >
            {busy === "install" ? <Loader2 className="h-3.5 w-3.5 animate-spin" /> : <Download className="h-3.5 w-3.5" />}
            Install {info.version} and restart
          </button>
        )}
        {info && !info.available && <span className="text-xs text-emerald-300">You are on the latest version ({info.current}).</span>}
      </div>
      {info?.available && info.notes && (
        <p className="whitespace-pre-wrap rounded-xl bg-black/50 p-3 text-[11px] text-zinc-400">{info.notes}</p>
      )}
      {error && <p className="text-xs text-rose-300">{error}</p>}
    </section>
  );
}
