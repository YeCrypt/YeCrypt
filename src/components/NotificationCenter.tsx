import { useEffect, useRef, useState } from "react";
import { createPortal } from "react-dom";
import { useNavigate } from "react-router";
import { Bell, CheckCheck, Trash2, X } from "lucide-react";
import { api } from "../lib/tauri";

type InAppNotification = Awaited<ReturnType<typeof api.listInAppNotifications>>[number];

/** Header notification center + live in-app toast banner for desktop notifications. */
export function NotificationCenter() {
  const navigate = useNavigate();
  const [items, setItems] = useState<InAppNotification[]>([]);
  const [open, setOpen] = useState(false);
  const [toast, setToast] = useState<InAppNotification | null>(null);
  const ref = useRef<HTMLDivElement>(null);

  useEffect(() => {
    api
      .listInAppNotifications()
      .then(setItems)
      .catch(() => {});

    let unlisten: (() => void) | undefined;
    let timer: number | undefined;
    api
      .onInAppNotification((n) => {
        setItems((prev) => [n, ...prev.filter((x) => x.id !== n.id)].slice(0, 100));
        setToast(n);
        if (timer) window.clearTimeout(timer);
        timer = window.setTimeout(() => setToast(null), 6500);
      })
      .then((fn) => {
        unlisten = fn;
      });

    return () => {
      unlisten?.();
      if (timer) window.clearTimeout(timer);
    };
  }, []);

  useEffect(() => {
    if (!open) return;
    const onDown = (e: MouseEvent) => {
      if (ref.current && !ref.current.contains(e.target as Node)) setOpen(false);
    };
    const onKey = (e: KeyboardEvent) => e.key === "Escape" && setOpen(false);
    document.addEventListener("mousedown", onDown);
    document.addEventListener("keydown", onKey);
    return () => {
      document.removeEventListener("mousedown", onDown);
      document.removeEventListener("keydown", onKey);
    };
  }, [open]);

  const unread = items.filter((n) => !n.read).length;

  const toggleOpen = () => {
    const next = !open;
    setOpen(next);
    if (next && unread > 0) {
      api
        .markNotificationsRead()
        .then(setItems)
        .catch(() => {});
    }
  };

  const clearAll = () => {
    api
      .clearInAppNotifications()
      .then(() => setItems([]))
      .catch(() => {});
  };

  const markAllRead = () => {
    api
      .markNotificationsRead()
      .then(setItems)
      .catch(() => {});
  };

  return (
    <>
      <div ref={ref} className="relative">
        <button
          type="button"
          onClick={toggleOpen}
          title="Notifications"
          aria-label="Notifications"
          aria-expanded={open}
          className={`relative flex items-center justify-center rounded-lg border p-1.5 transition cursor-pointer ${
            open
              ? "border-cyan-500/35 bg-cyan-500/10 text-cyan-300"
              : "border-zinc-800/80 bg-zinc-950/90 text-zinc-400 hover:border-zinc-700 hover:text-zinc-200"
          }`}
        >
          <Bell className="h-3.5 w-3.5" />
          {unread > 0 && (
            <span className="absolute -right-1 -top-1 flex h-4 min-w-4 items-center justify-center rounded-full bg-cyan-400 px-1 text-[9px] font-bold text-black">
              {unread > 99 ? "99+" : unread}
            </span>
          )}
        </button>

        {open && (
          <div className="absolute right-0 z-50 mt-2 w-96 max-w-[calc(100vw-2rem)] overflow-hidden rounded-2xl border border-zinc-800 bg-[#09090d] shadow-2xl shadow-black/70">
            <div className="flex items-center justify-between gap-2 border-b border-zinc-800/70 px-4 py-3">
              <h3 className="text-sm font-semibold text-white">Notifications</h3>
              <div className="flex items-center gap-1">
                {unread > 0 && (
                  <button
                    type="button"
                    onClick={markAllRead}
                    className="inline-flex items-center gap-1 rounded-lg px-2 py-1 text-[11px] font-medium text-cyan-300 hover:bg-cyan-500/10 cursor-pointer"
                  >
                    <CheckCheck className="h-3 w-3" />
                    Read all
                  </button>
                )}
                <button
                  type="button"
                  onClick={clearAll}
                  disabled={items.length === 0}
                  className="inline-flex items-center gap-1 rounded-lg bg-zinc-800/70 px-2.5 py-1 text-[11px] font-medium text-zinc-200 transition hover:bg-zinc-700 disabled:cursor-not-allowed disabled:opacity-40 cursor-pointer"
                >
                  <Trash2 className="h-3 w-3" />
                  Clear
                </button>
              </div>
            </div>

            {items.length === 0 ? (
              <p className="px-4 py-8 text-center text-xs text-zinc-400">
                No notifications yet
              </p>
            ) : (
              <ul className="max-h-96 space-y-2 overflow-y-auto p-3">
                {items.map((n) => (
                  <li key={n.id}>
                    <button
                      type="button"
                      onClick={() => {
                        setOpen(false);
                        navigate(n.route);
                      }}
                      className={`w-full text-left rounded-xl border px-3 py-2.5 transition cursor-pointer ${
                        n.read
                          ? "border-zinc-800/70 bg-black/60 hover:border-zinc-700"
                          : "border-cyan-500/35 bg-cyan-500/5 hover:border-cyan-500/50"
                      }`}
                    >
                      <div className="flex items-center justify-between gap-2">
                        <span className="rounded bg-zinc-800 px-1.5 py-0.5 text-[10px] font-medium text-cyan-300">
                          {n.category}
                        </span>
                        <span className="text-[10px] text-zinc-500">{n.createdAt}</span>
                      </div>
                      <div className="mt-1 text-xs font-semibold text-zinc-100">
                        {n.title}
                      </div>
                      <p className="mt-0.5 text-[11px] text-zinc-400">{n.body}</p>
                    </button>
                  </li>
                ))}
              </ul>
            )}
          </div>
        )}
      </div>

      {toast &&
        createPortal(
          <div className="fixed bottom-5 right-5 z-50 max-w-sm rounded-2xl border border-cyan-500/40 bg-[#0b0b12]/95 p-3.5 text-xs shadow-2xl backdrop-blur">
            <div className="flex items-start justify-between gap-2">
              <button
                type="button"
                onClick={() => {
                  const route = toast.route;
                  setToast(null);
                  navigate(route);
                }}
                className="text-left flex-1 cursor-pointer"
              >
                <div className="flex items-center gap-2">
                  <Bell className="h-3.5 w-3.5 text-cyan-400 shrink-0" />
                  <span className="font-semibold text-zinc-100">{toast.title}</span>
                </div>
                <p className="mt-1 text-[11px] text-zinc-400">{toast.body}</p>
              </button>
              <button
                type="button"
                onClick={() => setToast(null)}
                aria-label="Dismiss notification"
                className="rounded p-0.5 text-zinc-500 hover:text-zinc-200 cursor-pointer"
              >
                <X className="h-3.5 w-3.5" />
              </button>
            </div>
          </div>,
          document.body
        )}
    </>
  );
}
