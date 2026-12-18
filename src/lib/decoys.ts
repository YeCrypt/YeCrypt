import { useCallback, useEffect, useState, useSyncExternalStore } from "react";
import { api } from "./tauri";

export type DecoyKind = "password" | "note" | "env" | "ssh" | "attachment";

// Whether the "decoy" controls show up on item pages. Off by default and never saved: a decoy is
// only worth something while its marker is not sitting next to every item on screen.
let controlsVisible = false;
const listeners = new Set<() => void>();

export function setDecoyControlsVisible(value: boolean) {
  controlsVisible = value;
  listeners.forEach((l) => l());
}

function subscribe(l: () => void) {
  listeners.add(l);
  return () => {
    listeners.delete(l);
  };
}

export function useDecoyControlsVisible(): boolean {
  return useSyncExternalStore(subscribe, () => controlsVisible);
}

/**
 * Decoy items (honeytokens): items nobody should ever open. Opening one raises an alert, so the
 * "Unlock all" actions skip them, and the controls to mark them are hidden unless asked for.
 */
export function useDecoys(kind: DecoyKind) {
  const controls = useDecoyControlsVisible();
  const [ids, setIds] = useState<Set<string>>(new Set());

  useEffect(() => {
    api
      .getDecoyItems()
      .then((m) => setIds(new Set(m[kind] ?? [])))
      .catch(() => {});
  }, [kind, controls]);

  const isDecoy = useCallback((id: string) => ids.has(id), [ids]);

  const toggle = useCallback(
    async (id: string) => {
      const next = !ids.has(id);
      await api.setItemDecoy(kind, id, next);
      setIds((cur) => {
        const copy = new Set(cur);
        if (next) copy.add(id);
        else copy.delete(id);
        return copy;
      });
    },
    [ids, kind]
  );

  return { controls, isDecoy, toggle };
}
