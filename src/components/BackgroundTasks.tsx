import { CheckCircle2, Loader2, X, XCircle } from "lucide-react";
import { useNavigate } from "react-router";
import { dismissBgTask, useBgTasks } from "../lib/bgTasks";

/** Floating notices for operations that keep running while you move between pages. */
export function BackgroundTasks() {
  const tasks = useBgTasks();
  const navigate = useNavigate();
  if (tasks.length === 0) return null;
  return (
    <div className="pointer-events-none fixed bottom-4 right-4 z-150 flex w-80 flex-col gap-2">
      {tasks.map((t) => (
        <div
          key={t.id}
          className={`pointer-events-auto flex items-start gap-3 rounded-xl border px-3.5 py-3 text-xs shadow-2xl backdrop-blur ${
            t.status === "failed"
              ? "border-rose-500/40 bg-rose-950/80 text-rose-100"
              : t.status === "done"
                ? "border-emerald-500/35 bg-emerald-950/80 text-emerald-100"
                : "border-cyan-500/35 bg-[#0b0b11]/95 text-zinc-100"
          }`}
        >
          {t.status === "running" ? (
            <Loader2 className="mt-0.5 h-4 w-4 shrink-0 animate-spin text-cyan-400" />
          ) : t.status === "done" ? (
            <CheckCircle2 className="mt-0.5 h-4 w-4 shrink-0 text-emerald-400" />
          ) : (
            <XCircle className="mt-0.5 h-4 w-4 shrink-0 text-rose-400" />
          )}
          <button
            type="button"
            className="min-w-0 flex-1 text-left"
            onClick={() => t.route && navigate(t.route)}
          >
            <span className="block font-semibold">{t.label}</span>
            <span className="mt-0.5 block break-words opacity-80">
              {t.status === "running"
                ? "Running in the background. You can keep using the app."
                : t.message}
            </span>
          </button>
          {t.status !== "running" && (
            <button
              type="button"
              onClick={() => dismissBgTask(t.id)}
              aria-label="Dismiss"
              className="rounded p-0.5 opacity-60 hover:opacity-100"
            >
              <X className="h-3.5 w-3.5" />
            </button>
          )}
        </div>
      ))}
    </div>
  );
}
