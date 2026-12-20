import { useEffect, useRef, useState } from "react";
import { useNavigate } from "react-router";
import { ListChecks, CheckCircle2, Loader2, X, XCircle } from "lucide-react";
import { JobRow, isActive } from "./JobQueuePanel";
import { useJobs } from "../lib/jobs";
import { dismissBgTask, useBgTasks } from "../lib/bgTasks";

/** Header status center: everything running in the background, in one place. */
export function StatusCenter() {
  const { jobs, cancel, cancelAll, clearFinished } = useJobs();
  const bg = useBgTasks();
  const navigate = useNavigate();
  const [open, setOpen] = useState(false);
  const ref = useRef<HTMLDivElement>(null);

  const activeJobs = jobs.filter(isActive);
  const runningBg = bg.filter((t) => t.status === "running");
  const active = activeJobs.length + runningBg.length;
  const failed =
    jobs.filter((j) => j.status === "failed").length + bg.filter((t) => t.status === "failed").length;
  const finishedCount = jobs.length - activeJobs.length + bg.length - runningBg.length;

  // A new operation opens the center once, so starting it is visibly acknowledged.
  const seen = useRef(0);
  useEffect(() => {
    // Only queue jobs open it; quick tracked calls just show in the badge.
    if (jobs.length > seen.current && activeJobs.length > 0) setOpen(true);
    seen.current = jobs.length;
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [jobs.length]);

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

  const clear = () => {
    clearFinished();
    bg.filter((t) => t.status !== "running").forEach((t) => dismissBgTask(t.id));
  };

  const empty = jobs.length === 0 && bg.length === 0;

  return (
    <div ref={ref} className="relative">
      <button
        type="button"
        onClick={() => setOpen((v) => !v)}
        title="Status center"
        aria-label="Status center"
        aria-expanded={open}
        className={`relative flex items-center justify-center rounded-lg border p-1.5 transition ${
          open
            ? "border-cyan-500/35 bg-cyan-500/10 text-cyan-300"
            : "border-zinc-800/80 bg-zinc-950/90 text-zinc-400 hover:border-zinc-700 hover:text-zinc-200"
        }`}
      >
        {active > 0 ? (
          <Loader2 className="h-3.5 w-3.5 animate-spin text-cyan-400" />
        ) : (
          <ListChecks className="h-3.5 w-3.5" />
        )}
        {active > 0 && (
          <span className="absolute -right-1 -top-1 flex h-4 min-w-4 items-center justify-center rounded-full bg-cyan-400 px-1 text-[9px] font-bold text-black">
            {active}
          </span>
        )}
        {active === 0 && failed > 0 && (
          <span className="absolute -right-0.5 -top-0.5 h-2.5 w-2.5 rounded-full bg-rose-500 ring-2 ring-[#070709]" />
        )}
      </button>

      {open && (
        <div className="absolute right-0 z-50 mt-2 w-96 max-w-[calc(100vw-2rem)] overflow-hidden rounded-2xl border border-zinc-800 bg-[#09090d] shadow-2xl shadow-black/70">
          <div className="flex items-center justify-between gap-2 border-b border-zinc-800/70 px-4 py-3">
            <h3 className="text-sm font-semibold text-white">Status center</h3>
            <div className="flex items-center gap-1">
              {activeJobs.length > 1 && (
                <button
                  type="button"
                  onClick={cancelAll}
                  className="rounded-lg px-2 py-1 text-[11px] font-medium text-rose-300 hover:bg-rose-500/10"
                >
                  Cancel all
                </button>
              )}
              <button
                type="button"
                onClick={clear}
                disabled={finishedCount === 0}
                className="rounded-lg bg-zinc-800/70 px-2.5 py-1 text-[11px] font-medium text-zinc-200 transition hover:bg-zinc-700 disabled:cursor-not-allowed disabled:opacity-40"
              >
                Clear finished
              </button>
            </div>
          </div>

          {empty ? (
            <p className="px-4 py-8 text-center text-xs text-zinc-400">No operations in progress</p>
          ) : (
            <ul className="max-h-96 space-y-2 overflow-y-auto p-3">
              {bg.map((t) => (
                <li
                  key={t.id}
                  className="flex items-start gap-2.5 rounded-xl border border-zinc-800/70 bg-black/60 px-3 py-2.5"
                >
                  {t.status === "running" ? (
                    <Loader2 className="mt-0.5 h-3.5 w-3.5 shrink-0 animate-spin text-cyan-400" />
                  ) : t.status === "done" ? (
                    <CheckCircle2 className="mt-0.5 h-3.5 w-3.5 shrink-0 text-emerald-400" />
                  ) : (
                    <XCircle className="mt-0.5 h-3.5 w-3.5 shrink-0 text-rose-400" />
                  )}
                  <button
                    type="button"
                    className="min-w-0 flex-1 text-left"
                    onClick={() => {
                      if (t.route) {
                        navigate(t.route);
                        setOpen(false);
                      }
                    }}
                  >
                    <span className="block truncate text-xs font-medium text-zinc-100">{t.label}</span>
                    <span className="block wrap-break-word text-[10px] text-zinc-500">
                      {t.status === "running" ? "Running in the background" : t.message}
                    </span>
                  </button>
                  {t.status !== "running" && (
                    <button
                      type="button"
                      onClick={() => dismissBgTask(t.id)}
                      aria-label="Dismiss"
                      className="rounded p-0.5 text-zinc-500 hover:text-zinc-200"
                    >
                      <X className="h-3.5 w-3.5" />
                    </button>
                  )}
                </li>
              ))}
              {jobs.map((job) => (
                <JobRow key={job.id} job={job} onCancel={cancel} />
              ))}
            </ul>
          )}
        </div>
      )}
    </div>
  );
}
