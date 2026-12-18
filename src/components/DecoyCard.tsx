import { useEffect, useState } from "react";
import { Radar } from "lucide-react";
import { api } from "../lib/tauri";
import { setDecoyControlsVisible, useDecoyControlsVisible } from "../lib/decoys";

const LABEL: Record<string, string> = {
  password: "login",
  note: "note",
  env: ".env project",
  ssh: "SSH key",
  attachment: "document",
};

/** Explains decoy items and switches their controls on for item pages. */
export function DecoyCard() {
  const visible = useDecoyControlsVisible();
  const [counts, setCounts] = useState<Record<string, number>>({});

  useEffect(() => {
    api
      .getDecoyItems()
      .then((m) =>
        setCounts(Object.fromEntries(Object.entries(m).map(([k, v]) => [k, v.length]).filter(([, n]) => n)))
      )
      .catch(() => {});
  }, [visible]);

  const total = Object.values(counts).reduce((a, b) => a + b, 0);
  const summary = Object.entries(counts)
    .map(([k, n]) => `${n} ${LABEL[k] ?? k}${n === 1 ? "" : "s"}`)
    .join(", ");

  return (
    <section className="space-y-3 rounded-2xl border border-zinc-800/80 bg-[#09090d] p-5">
      <div className="flex flex-wrap items-start justify-between gap-3">
        <div className="flex items-start gap-3">
          <Radar className="mt-0.5 h-4 w-4 shrink-0 text-rose-400" />
          <div>
            <h2 className="text-sm font-semibold text-white">Decoy items</h2>
            <p className="mt-0.5 max-w-2xl text-xs text-zinc-400">
              Store a believable login, note, .env or key that you never use. Anyone who opens it
              trips an alert and a notification straight away, and the item shows up here. &quot;Unlock
              all&quot; skips decoys, so only a deliberate open sets them off.{" "}
              {total > 0 ? `You have ${summary}.` : "You have none yet."}
            </p>
          </div>
        </div>
        <button
          type="button"
          onClick={() => setDecoyControlsVisible(!visible)}
          aria-pressed={visible}
          className={`shrink-0 rounded-xl border px-3.5 py-2 text-xs font-medium transition ${
            visible
              ? "border-rose-500/40 bg-rose-500/10 text-rose-300"
              : "border-zinc-800 bg-zinc-900 text-zinc-300 hover:border-rose-500/40"
          }`}
        >
          {visible ? "Hide decoy controls" : "Show decoy controls"}
        </button>
      </div>
      {visible && (
        <p className="rounded-xl border border-amber-500/30 bg-amber-500/10 px-3 py-2 text-[11px] text-amber-200">
          A &quot;Make decoy&quot; button now appears on each item in Passwords, Notes, Env Variables, Encrypted
          Files and SSH Keys. It stays visible only until you reload or lock the app; hide it again when you are
          done so the markers are not on screen.
        </p>
      )}
    </section>
  );
}
