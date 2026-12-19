import { useCallback, useEffect, useState } from "react";
import { CheckCircle2, Globe, Loader2, XCircle } from "lucide-react";
import { api } from "../lib/tauri";
import type { BrowserBridgeStatus } from "../types/crypto";

/** Switch for the browser extension bridge, and registration of the native messaging host. */
export function BrowserExtensionCard() {
  const [st, setSt] = useState<BrowserBridgeStatus | null>(null);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [newId, setNewId] = useState("");

  const load = useCallback(() => api.getBrowserBridgeStatus().then(setSt).catch((e) => setError(String(e))), []);
  useEffect(() => {
    void load();
  }, [load]);

  const run = async (work: () => Promise<void>) => {
    setBusy(true);
    setError(null);
    try {
      await work();
      await load();
    } catch (e) {
      setError(String(e));
    } finally {
      setBusy(false);
    }
  };

  if (!st) return null;
  const anyRegistered = st.hosts.some((h) => h.registered);

  return (
    <section className="space-y-4 rounded-2xl border border-zinc-800/80 bg-[#09090d] p-5 shadow-xl">
      <div className="flex flex-wrap items-center justify-between gap-3">
        <div className="flex items-center gap-3">
          <div className="flex h-10 w-10 items-center justify-center rounded-xl bg-cyan-500/10 text-cyan-400">
            <Globe className="h-5 w-5" />
          </div>
          <div>
            <h3 className="text-sm font-semibold text-white">Browser Extension</h3>
            <p className="text-xs text-zinc-400">
              Fill logins and 2FA codes in Chrome, Edge, Brave and Firefox. Each fill is approved in YeCrypt, and the extension never reads the vault.
            </p>
          </div>
        </div>
        <label className="flex cursor-pointer items-center gap-2 text-xs text-zinc-300">
          <input
            type="checkbox"
            className="accent-cyan-500"
            checked={st.enabled}
            disabled={busy || !st.platformSupported}
            onChange={(e) => void run(() => api.setBrowserBridge(e.target.checked))}
          />
          Allow the browser extension
        </label>
      </div>

      <label className="flex cursor-pointer items-start gap-2.5 rounded-xl border border-zinc-800 bg-black/40 p-3.5 text-xs text-zinc-300">
        <input
          type="checkbox"
          className="mt-0.5 accent-cyan-500"
          checked={st.autoFill}
          disabled={busy || !st.enabled}
          onChange={(e) => void run(() => api.setBrowserAutoFill(e.target.checked))}
        />
        <span>
          Skip the passphrase, and allow automatic fill on page load
          <span className="mt-1 block text-[11px] text-zinc-500">
            The extension works on its own: YeCrypt does not need to be open, and locking this window does not lock the
            extension. The Master Lock passphrase is typed in the popup, which starts a session of its own that ends after the
            idle time you pick there, with "Lock now", or when the browser closes. Key passphrases are kept in memory for that
            session only. A vault encrypted at rest always asks for the passphrase. Turning this on skips the passphrase when
            the vault is not encrypted at rest, and allows the popup's "fill automatically when a page loads" switch, which
            only fills when exactly one login matches an HTTPS site. Every fill is logged in the Access Report.
          </span>
        </span>
      </label>

      {!st.platformSupported && <p className="text-xs text-amber-300">Registering the bridge is only available on Windows for now.</p>}

      <div className="space-y-2 rounded-xl border border-zinc-800 bg-black/40 p-3.5">
        <p className="text-xs text-zinc-400">
          Bridge program:{" "}
          {st.bridgeFound ? (
            <span className="break-all text-zinc-300">{st.bridgePath}</span>
          ) : (
            <span className="text-rose-300">yec-bridge.exe was not found next to YeCrypt.</span>
          )}
        </p>
        <div className="flex flex-wrap gap-2">
          {st.hosts.map((h) => (
            <span
              key={h.browser}
              className={`inline-flex items-center gap-1.5 rounded-full px-2.5 py-1 text-[11px] font-medium ${
                h.registered ? "bg-emerald-500/15 text-emerald-300" : "bg-zinc-900 text-zinc-500"
              }`}
            >
              {h.registered ? <CheckCircle2 className="h-3 w-3" /> : <XCircle className="h-3 w-3" />}
              {h.browser}
            </span>
          ))}
        </div>
        <div className="flex flex-wrap gap-2">
          <button
            type="button"
            disabled={busy || !st.platformSupported || !st.bridgeFound}
            onClick={() => void run(() => api.setBrowserHosts(true))}
            className="inline-flex items-center gap-1.5 rounded-xl border border-zinc-800 bg-zinc-900 px-3 py-2 text-xs text-zinc-200 hover:border-cyan-500/40 disabled:opacity-40"
          >
            {busy && <Loader2 className="h-3.5 w-3.5 animate-spin" />}
            {anyRegistered ? "Register again" : "Register with browsers"}
          </button>
          {anyRegistered && (
            <button
              type="button"
              disabled={busy}
              onClick={() => void run(() => api.setBrowserHosts(false))}
              className="rounded-xl border border-zinc-800 bg-zinc-900 px-3 py-2 text-xs text-zinc-300 hover:border-rose-500/40 hover:text-rose-300 disabled:opacity-40"
            >
              Remove registration
            </button>
          )}
        </div>
        <p className="text-[11px] text-zinc-500">
          Registration is for your Windows user only. Then load the <span className="text-zinc-300">browser-extension</span> folder in your browser (Chrome: Extensions → Developer mode → Load unpacked). It must have the ID <span className="font-mono text-zinc-300">{st.chromeId}</span>, which its manifest already sets.
        </p>
      </div>

      <div className="space-y-2 rounded-xl border border-zinc-800 bg-black/40 p-3.5">
        <p className="text-xs font-medium text-zinc-300">Other extension IDs</p>
        <p className="text-[11px] text-zinc-500">
          A build published in a store gets its own ID. Add it here so the app accepts it, then register again if needed.
        </p>
        {st.extraIds.map((id) => (
          <div key={id} className="flex items-center justify-between gap-2 rounded-lg bg-zinc-900 px-3 py-1.5">
            <span className="break-all font-mono text-[11px] text-zinc-300">{id}</span>
            <button
              type="button"
              disabled={busy}
              onClick={() => void run(() => api.setBrowserExtensionIds(st.extraIds.filter((x) => x !== id)))}
              className="text-[11px] text-zinc-500 hover:text-rose-300"
            >
              Remove
            </button>
          </div>
        ))}
        <div className="flex gap-2">
          <input
            value={newId}
            onChange={(e) => setNewId(e.target.value)}
            maxLength={32}
            placeholder="32-letter extension ID"
            className="w-full rounded-xl border border-zinc-800/80 bg-black px-3 py-2 font-mono text-xs text-white focus:border-cyan-500 focus:outline-none"
          />
          <button
            type="button"
            disabled={busy || newId.trim().length === 0}
            onClick={() =>
              void run(async () => {
                await api.setBrowserExtensionIds([...st.extraIds, newId]);
                setNewId("");
              })
            }
            className="rounded-xl border border-zinc-800 bg-zinc-900 px-3 text-xs text-zinc-200 hover:border-cyan-500/40 disabled:opacity-40"
          >
            Add
          </button>
        </div>
      </div>
      {error && <p className="text-xs text-rose-300">{error}</p>}
    </section>
  );
}
