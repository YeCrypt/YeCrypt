import { useSyncExternalStore } from "react";

/**
 * Long operations that must survive a page change. The work lives here, outside any React
 * component, so leaving the page that started it neither cancels it nor loses its result.
 * (Encrypt, shred and cloud uploads already run in the Rust job queue; this is for the rest.)
 */
export interface BgTask {
  id: string;
  label: string;
  status: "running" | "done" | "failed";
  /** Result or error text, shown once it finishes. */
  message?: string;
  /** Where clicking the notice goes. */
  route?: string;
  startedAt: number;
}

let tasks: BgTask[] = [];
const promises = new Map<string, Promise<unknown>>();
const listeners = new Set<() => void>();

function publish(next: BgTask[]) {
  tasks = next;
  listeners.forEach((l) => l());
}

function patch(id: string, change: Partial<BgTask>) {
  publish(tasks.map((t) => (t.id === id ? { ...t, ...change } : t)));
}

export function dismissBgTask(id: string) {
  publish(tasks.filter((t) => t.id !== id || t.status === "running"));
}

interface StartOptions<T> {
  id: string;
  label: string;
  route?: string;
  /** Text for the finished notice. */
  doneMessage?: (result: T) => string;
}

/** Starts `fn` in the background. Starting the same `id` again while it runs returns the same promise. */
export function startBgTask<T>(opts: StartOptions<T>, fn: () => Promise<T>): Promise<T> {
  const running = promises.get(opts.id);
  if (running) return running as Promise<T>;

  publish([
    ...tasks.filter((t) => t.id !== opts.id),
    { id: opts.id, label: opts.label, status: "running", route: opts.route, startedAt: Date.now() },
  ]);
  const p = fn()
    .then((result) => {
      patch(opts.id, { status: "done", message: opts.doneMessage?.(result) ?? "Done" });
      window.setTimeout(() => dismissBgTask(opts.id), 10000);
      return result;
    })
    .catch((err) => {
      patch(opts.id, { status: "failed", message: String(err) });
      throw err;
    })
    .finally(() => {
      promises.delete(opts.id);
    });
  promises.set(opts.id, p);
  return p;
}

function subscribe(l: () => void) {
  listeners.add(l);
  return () => listeners.delete(l);
}

export function useBgTasks(): BgTask[] {
  return useSyncExternalStore(subscribe, () => tasks);
}

let seq = 0;

/** Runs `fn` as a task shown in the status center. Every call is its own task. */
export function trackTask<T>(label: string, route: string | undefined, fn: () => Promise<T>): Promise<T> {
  return startBgTask({ id: `task-${Date.now()}-${seq++}`, label, route, doneMessage: () => "Done" }, fn);
}
