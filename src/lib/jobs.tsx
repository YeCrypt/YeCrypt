import {
  createContext,
  useCallback,
  useContext,
  useEffect,
  useMemo,
  useRef,
  useState,
  type ReactNode,
} from "react";
import { api } from "./tauri";
import type { JobInfo, JobSpec } from "../types/crypto";

interface JobsContextValue {
  jobs: JobInfo[];
  /** Enqueue a job; resolves with its result, rejects if it fails or is cancelled. */
  run: <T>(spec: JobSpec) => Promise<T>;
  cancel: (id: number) => void;
  cancelAll: () => void;
  clearFinished: () => void;
}

const JobsContext = createContext<JobsContextValue | null>(null);

const isFinished = (j: JobInfo) =>
  j.status === "done" || j.status === "failed" || j.status === "cancelled";

interface Waiter {
  resolve: (value: unknown) => void;
  reject: (reason: Error) => void;
}

export function JobsProvider({ children }: { children: ReactNode }) {
  const [jobs, setJobs] = useState<JobInfo[]>([]);
  const latest = useRef(new Map<number, JobInfo>());
  const waiters = useRef(new Map<number, Waiter>());

  const settle = useCallback((job: JobInfo) => {
    const waiter = waiters.current.get(job.id);
    if (!waiter || !isFinished(job)) return;
    waiters.current.delete(job.id);
    if (job.status === "done") waiter.resolve(job.result);
    else if (job.status === "cancelled") waiter.reject(new Error("Operation cancelled"));
    else waiter.reject(new Error(job.error ?? "Task failed"));
  }, []);

  const apply = useCallback(
    (job: JobInfo) => {
      latest.current.set(job.id, job);
      setJobs((prev) => {
        const i = prev.findIndex((p) => p.id === job.id);
        if (i === -1) return [...prev, job].sort((a, b) => a.id - b.id);
        const next = prev.slice();
        next[i] = job;
        return next;
      });
      settle(job);
    },
    [settle]
  );

  useEffect(() => {
    let unlisten: (() => void) | undefined;
    let disposed = false;
    api
      .onJobUpdate(apply)
      .then((fn) => {
        if (disposed) fn();
        else unlisten = fn;
      })
      .catch(() => {});
    api
      .listJobs()
      .then((list) => list.forEach(apply))
      .catch(() => {});
    return () => {
      disposed = true;
      unlisten?.();
    };
  }, [apply]);

  const run = useCallback(
    async <T,>(spec: JobSpec): Promise<T> => {
      const info = await api.enqueueJob(spec);
      return new Promise<T>((resolve, reject) => {
        waiters.current.set(info.id, {
          resolve: resolve as (v: unknown) => void,
          reject,
        });
        // The job may already have finished before the waiter was registered.
        const known = latest.current.get(info.id);
        if (known) settle(known);
      });
    },
    [settle]
  );

  const cancel = useCallback((id: number) => {
    void api.cancelJob(id).catch(() => {});
  }, []);

  const cancelAll = useCallback(() => {
    void api.cancelAllJobs().catch(() => {});
  }, []);

  const clearFinished = useCallback(() => {
    void api
      .clearFinishedJobs()
      .then((remaining) => {
        const keep = new Set(remaining.map((j) => j.id));
        for (const id of [...latest.current.keys()]) {
          if (!keep.has(id) && !waiters.current.has(id)) latest.current.delete(id);
        }
        setJobs(remaining);
      })
      .catch(() => {});
  }, []);

  const value = useMemo(
    () => ({ jobs, run, cancel, cancelAll, clearFinished }),
    [jobs, run, cancel, cancelAll, clearFinished]
  );

  return <JobsContext.Provider value={value}>{children}</JobsContext.Provider>;
}

export function useJobs(): JobsContextValue {
  const ctx = useContext(JobsContext);
  if (!ctx) throw new Error("useJobs must be used within JobsProvider");
  return ctx;
}
