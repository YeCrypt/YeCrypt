import { useCallback, useEffect, useState } from "react";
import { CreditCard, FileCode2, FileKey, Loader2, LockKeyhole, RotateCcw, ShieldCheck, StickyNote, Terminal, Trash2 } from "lucide-react";
import { api } from "../lib/tauri";
import { useMasterConfirm } from "../components/MasterConfirm";
import type { TrashItem } from "../types/crypto";

const KIND = {
  password: { label: "Login", icon: LockKeyhole },
  note: { label: "Note", icon: StickyNote },
  env: { label: ".env", icon: FileCode2 },
  otp: { label: "2FA", icon: ShieldCheck },
  file: { label: "Attachment", icon: FileKey },
  ssh: { label: "SSH key", icon: Terminal },
  vault_item: { label: "Structured item", icon: CreditCard },
} as const;

/** Deleted logins, notes, .env projects and 2FA accounts, kept for 30 days. */
export function TrashPage() {
  const confirmMaster = useMasterConfirm();
  const [items, setItems] = useState<TrashItem[]>([]);
  const [loading, setLoading] = useState(true);
  const [busy, setBusy] = useState<string | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [notice, setNotice] = useState<string | null>(null);

  const load = useCallback(async () => {
    try {
      setItems(await api.listTrash());
    } catch (err) {
      setError(String(err));
    } finally {
      setLoading(false);
    }
  }, []);

  useEffect(() => {
    void load();
  }, [load]);

  const restore = async (item: TrashItem) => {
    setBusy(item.id);
    setError(null);
    setNotice(null);
    try {
      await api.restoreTrashItem(item.id);
      setNotice("Restored. It is back in its vault.");
      await load();
    } catch (err) {
      setError(String(err));
    } finally {
      setBusy(null);
    }
  };

  const destroy = async (item: TrashItem) => {
    if (
      !(await confirmMaster({
        title: "Delete forever?",
        description: "This item will be destroyed now and cannot be recovered.",
        confirmLabel: "Delete forever",
      }))
    )
      return;
    setError(null);
    try {
      await api.deleteTrashItem(item.id);
      await load();
    } catch (err) {
      setError(String(err));
    }
  };

  const empty = async () => {
    if (
      !(await confirmMaster({
        title: "Empty the trash?",
        description: `All ${items.length} items will be destroyed now and cannot be recovered.`,
        confirmLabel: "Empty trash",
      }))
    )
      return;
    setError(null);
    try {
      await api.clearTrash();
      setNotice("Trash emptied.");
      await load();
    } catch (err) {
      setError(String(err));
    }
  };

  return (
    <div className="mx-auto max-w-4xl space-y-6">
      <header className="flex flex-wrap items-start justify-between gap-3">
        <div>
          <h1 className="text-xl font-semibold text-white">Trash</h1>
          <p className="mt-1 text-xs text-zinc-400">
            Deleted logins, notes, .env projects and 2FA accounts stay here for 30 days, still
            encrypted, and then disappear. Logins, notes and .env entries show only their dates
            because their names are encrypted.
          </p>
        </div>
        <button
          type="button"
          disabled={items.length === 0}
          onClick={() => void empty()}
          className="inline-flex items-center gap-2 rounded-xl border border-rose-500/40 bg-rose-500/10 px-3.5 py-2 text-xs font-semibold text-rose-200 transition hover:bg-rose-500/20 disabled:cursor-not-allowed disabled:opacity-40"
        >
          <Trash2 className="h-3.5 w-3.5" /> Empty trash
        </button>
      </header>

      {error && <p className="rounded-xl border border-rose-500/30 bg-rose-500/10 px-4 py-3 text-xs text-rose-200">{error}</p>}
      {notice && <p className="rounded-xl border border-emerald-500/30 bg-emerald-500/10 px-4 py-3 text-xs text-emerald-200">{notice}</p>}

      <div className="overflow-hidden rounded-2xl border border-zinc-800/80 bg-[#09090d]">
        {loading ? (
          <p className="flex items-center justify-center gap-2 px-4 py-8 text-xs text-zinc-500">
            <Loader2 className="h-3.5 w-3.5 animate-spin" /> Loading…
          </p>
        ) : items.length === 0 ? (
          <p className="px-4 py-10 text-center text-xs text-zinc-500">The trash is empty.</p>
        ) : (
          <ul className="divide-y divide-zinc-800/60">
            {items.map((item) => {
              const k = KIND[item.kind as keyof typeof KIND] ?? KIND.password;
              return (
                <li key={item.id} className="flex items-center gap-3 px-4 py-3">
                  <k.icon className="h-4 w-4 shrink-0 text-cyan-400" />
                  <div className="min-w-0 flex-1">
                    <p className="truncate text-sm font-medium text-white">{item.label}</p>
                    <p className="text-[11px] text-zinc-500">
                      Deleted {new Date(item.deletedAt).toLocaleString()} ·{" "}
                      {item.daysLeft <= 0 ? "removed soon" : `${item.daysLeft} day${item.daysLeft === 1 ? "" : "s"} left`}
                    </p>
                  </div>
                  <button
                    type="button"
                    disabled={busy === item.id}
                    onClick={() => void restore(item)}
                    className="inline-flex items-center gap-1.5 rounded-lg bg-cyan-500/15 px-3 py-1.5 text-[11px] font-semibold text-cyan-200 transition hover:bg-cyan-500/25 disabled:opacity-50"
                  >
                    {busy === item.id ? <Loader2 className="h-3 w-3 animate-spin" /> : <RotateCcw className="h-3 w-3" />}
                    Restore
                  </button>
                  <button
                    type="button"
                    onClick={() => void destroy(item)}
                    title="Delete forever"
                    aria-label="Delete forever"
                    className="rounded-lg p-1.5 text-zinc-500 transition hover:bg-rose-500/10 hover:text-rose-300"
                  >
                    <Trash2 className="h-3.5 w-3.5" />
                  </button>
                </li>
              );
            })}
          </ul>
        )}
      </div>
    </div>
  );
}
