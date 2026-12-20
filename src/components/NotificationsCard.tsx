import { useEffect, useState } from "react";
import { BellRing, Loader2 } from "lucide-react";
import { api } from "../lib/tauri";
import type { NotifyConfig } from "../types/crypto";

const ROWS: Array<{ key: keyof NotifyConfig; title: string; desc: string }> = [
  { key: "backupFailed", title: "Backup failed", desc: "A scheduled backup did not complete." },
  { key: "unusualAccess", title: "Unusual access", desc: "Many secrets opened in a short time." },
  { key: "rotationDue", title: "Rotation due", desc: "Passwords or keys past your rotation policy (once a day)." },
  { key: "failedUnlocks", title: "Failed unlock attempts", desc: "Three wrong attempts within 10 minutes." },
  { key: "vulnFound", title: "New vulnerabilities", desc: "A watched project has new critical or high advisories, or a malicious package." },
  { key: "jobsFinished", title: "Background tasks finished", desc: "Encrypt, shred or upload queue finished or failed while the window was hidden." },
];

/** Windows notifications: what is worth interrupting you for while the window is in the background. */
export function NotificationsCard() {
  const [cfg, setCfg] = useState<NotifyConfig | null>(null);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [sent, setSent] = useState(false);

  useEffect(() => {
    api.getNotifyConfig().then(setCfg).catch((e) => setError(String(e)));
  }, []);

  const toggle = async (key: keyof NotifyConfig, value: boolean) => {
    if (!cfg) return;
    setError(null);
    try {
      setCfg(await api.setNotifyConfig({ ...cfg, [key]: value }));
    } catch (err) {
      setError(String(err));
    }
  };

  return (
    <section className="space-y-4 rounded-2xl border border-zinc-800/80 bg-[#09090d] p-5 shadow-xl">
      <div className="flex flex-wrap items-center justify-between gap-3">
        <div className="flex items-center gap-3">
          <div className="flex h-10 w-10 items-center justify-center rounded-xl bg-amber-500/10 text-amber-300">
            <BellRing className="h-5 w-5" />
          </div>
          <div>
            <h3 className="text-sm font-semibold text-white">Notifications</h3>
            <p className="text-xs text-zinc-400">
              Windows notifications when something needs attention. They never show names, paths or
              error details, because a notification can be read on a locked screen.
            </p>
          </div>
        </div>
        <button
          type="button"
          disabled={busy}
          onClick={async () => {
            setBusy(true);
            setError(null);
            setSent(false);
            await api
              .sendTestNotification()
              .then(() => setSent(true))
              .catch((e) => setError(String(e)));
            setBusy(false);
          }}
          className="inline-flex items-center gap-2 rounded-xl border border-zinc-700 bg-zinc-900 px-3.5 py-2 text-xs font-semibold text-zinc-100 hover:border-amber-500/40 disabled:opacity-50"
        >
          {busy && <Loader2 className="h-3.5 w-3.5 animate-spin" />} Send a test
        </button>
      </div>

      <div className="grid gap-2 md:grid-cols-2">
        {ROWS.map((r) => (
          <label
            key={r.key}
            className="flex cursor-pointer items-start gap-3 rounded-xl border border-zinc-800/80 bg-black/40 p-3.5"
          >
            <input
              type="checkbox"
              checked={cfg ? cfg[r.key] : false}
              disabled={!cfg}
              onChange={(e) => void toggle(r.key, e.target.checked)}
              className="mt-0.5 h-4 w-4 accent-amber-400"
            />
            <span>
              <span className="block text-xs font-semibold text-zinc-100">{r.title}</span>
              <span className="block text-[11px] text-zinc-500">{r.desc}</span>
            </span>
          </label>
        ))}
      </div>
      <p className="text-[11px] text-zinc-500">
        Only shown while the app is in the background. Failed unlock attempts are shown even on the
        lock screen.
      </p>
      {sent && (
        <p className="text-[11px] text-zinc-400">
          Sent. If nothing appeared, Windows is hiding it: check Settings &gt; System &gt; Notifications
          (the app, and Do Not Disturb / Focus), then try again. In a dev build the notification can
          show up under another name.
        </p>
      )}
      {error && <p className="text-xs text-rose-300">{error}</p>}
    </section>
  );
}
