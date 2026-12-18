import { useState } from "react";
import {
  AlertTriangle,
  Ban,
  CheckCircle2,
  ChevronDown,
  ChevronUp,
  Cloud,
  Flame,
  ListChecks,
  Loader2,
  Lock,
  X,
} from "lucide-react";
import { useJobs } from "../lib/jobs";
import { formatBytes } from "../lib/tauri";
import type { JobInfo, JobKind } from "../types/crypto";

const KIND_ICON: Record<JobKind, typeof Lock> = {
  encrypt: Lock,
  shred: Flame,
  cloudUpload: Cloud,
};

export const isActive = (j: JobInfo) => j.status === "queued" || j.status === "running";

function barColor(job: JobInfo): string {
  if (job.status === "failed") return "bg-rose-500";
  if (job.status === "cancelled") return "bg-zinc-600";
  if (job.status === "done") return "bg-emerald-500";
  return job.kind === "shred" ? "bg-rose-400" : "bg-cyan-400";
}

export function JobRow({ job, onCancel }: { job: JobInfo; onCancel: (id: number) => void }) {
  const Icon = KIND_ICON[job.kind] ?? Lock;
  const active = isActive(job);
  const sized = job.totalBytes > 0 && job.status === "running";

  return (
    <li className="space-y-1.5 rounded-xl border border-zinc-800/70 bg-black/60 px-3 py-2.5">
      <div className="flex items-center gap-2.5">
        <Icon
          className={`h-3.5 w-3.5 shrink-0 ${job.kind === "shred" ? "text-rose-400" : "text-cyan-400"}`}
        />
        <p className="min-w-0 flex-1 truncate text-xs font-medium text-zinc-100" title={job.label}>
          {job.label}
        </p>
        {job.status === "done" && <CheckCircle2 className="h-3.5 w-3.5 shrink-0 text-emerald-400" />}
        {job.status === "failed" && <AlertTriangle className="h-3.5 w-3.5 shrink-0 text-rose-400" />}
        {job.status === "cancelled" && <Ban className="h-3.5 w-3.5 shrink-0 text-zinc-500" />}
        {active && (
          <button
            type="button"
            onClick={() => onCancel(job.id)}
            disabled={job.cancelRequested}
            title={job.cancelRequested ? "Cancelling…" : "Cancel"}
            aria-label={`Cancel ${job.label}`}
            className="shrink-0 rounded-md p-1 text-zinc-500 transition hover:bg-zinc-800 hover:text-rose-300 disabled:opacity-40"
          >
            {job.cancelRequested ? (
              <Loader2 className="h-3.5 w-3.5 animate-spin" />
            ) : (
              <X className="h-3.5 w-3.5" />
            )}
          </button>
        )}
      </div>

      <div
        role="progressbar"
        aria-valuemin={0}
        aria-valuemax={100}
        aria-valuenow={job.status === "queued" ? 0 : job.percent}
        aria-label={job.label}
        className="h-1.5 overflow-hidden rounded-full bg-zinc-800/80"
      >
        <div
          className={`h-full rounded-full transition-[width] duration-150 ${barColor(job)} ${
            job.status === "queued" ? "w-0" : ""
          }`}
          style={job.status === "queued" ? undefined : { width: `${job.percent}%` }}
        />
      </div>

      <div className="flex items-center justify-between gap-2 text-[10px] text-zinc-500">
        <span className="truncate">{job.stage}</span>
        <span className="shrink-0 font-mono">
          {sized
            ? `${formatBytes(job.processedBytes)} / ${formatBytes(job.totalBytes)} · ${job.percent}%`
            : job.status === "running"
              ? `${job.percent}%`
              : ""}
        </span>
      </div>

      {job.error && (
        <p className="text-[10px] leading-snug text-rose-300/90 break-words">{job.error}</p>
      )}
    </li>
  );
}

export function JobQueuePanel() {
  const { jobs, cancel, cancelAll, clearFinished } = useJobs();
  const [collapsed, setCollapsed] = useState(false);

  if (jobs.length === 0) return null;

  const active = jobs.filter(isActive);
  const finishedCount = jobs.length - active.length;
  const running = jobs.find((j) => j.status === "running");
  const overall =
    jobs.length > 0
      ? Math.round(
          jobs.reduce((sum, j) => sum + (j.status === "queued" ? 0 : j.percent), 0) / jobs.length
        )
      : 0;

  return (
    <aside
      aria-label="Task queue"
      className="fixed bottom-5 right-5 z-130 w-80 max-w-[calc(100vw-2.5rem)] overflow-hidden rounded-2xl border border-zinc-800 bg-[#09090d]/95 shadow-2xl shadow-black/70 backdrop-blur-xl"
    >
      <div className="flex items-center gap-2 px-3.5 py-2.5">
        <ListChecks className="h-4 w-4 shrink-0 text-cyan-400" />
        <div className="min-w-0 flex-1">
          <p className="text-xs font-semibold text-white">
            Task queue
            <span className="ml-1.5 font-normal text-zinc-500">
              {active.length > 0
                ? `${active.length} active · ${finishedCount} finished`
                : `${finishedCount} finished`}
            </span>
          </p>
          {collapsed && running && (
            <p className="truncate text-[10px] text-zinc-500">
              {running.label} · {running.percent}%
            </p>
          )}
        </div>
        <button
          type="button"
          onClick={() => setCollapsed((v) => !v)}
          aria-label={collapsed ? "Expand task queue" : "Collapse task queue"}
          aria-expanded={!collapsed}
          className="rounded-md p-1 text-zinc-500 transition hover:bg-zinc-800 hover:text-zinc-200"
        >
          {collapsed ? <ChevronUp className="h-4 w-4" /> : <ChevronDown className="h-4 w-4" />}
        </button>
      </div>

      {collapsed && active.length > 0 && (
        <div className="h-1 bg-zinc-800/80">
          <div className="h-full bg-cyan-400 transition-[width] duration-150" style={{ width: `${overall}%` }} />
        </div>
      )}

      {!collapsed && (
        <>
          <ul className="max-h-72 space-y-2 overflow-y-auto border-t border-zinc-800/70 p-2.5">
            {jobs.map((job) => (
              <JobRow key={job.id} job={job} onCancel={cancel} />
            ))}
          </ul>
          <div className="flex items-center justify-between gap-2 border-t border-zinc-800/70 px-3 py-2">
            <button
              type="button"
              onClick={cancelAll}
              disabled={active.length === 0}
              className="rounded-lg px-2 py-1 text-[11px] font-medium text-rose-300 transition hover:bg-rose-500/10 disabled:cursor-not-allowed disabled:opacity-40"
            >
              Cancel all
            </button>
            <button
              type="button"
              onClick={clearFinished}
              disabled={finishedCount === 0}
              className="rounded-lg px-2 py-1 text-[11px] font-medium text-zinc-400 transition hover:bg-zinc-800 hover:text-zinc-100 disabled:cursor-not-allowed disabled:opacity-40"
            >
              Clear finished
            </button>
          </div>
        </>
      )}
    </aside>
  );
}
