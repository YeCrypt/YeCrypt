import { useCallback, useEffect, useState } from "react";
import { api } from "./tauri";
import { useMasterConfirm } from "../components/MasterConfirm";

export type ProtectedKind = "password" | "note" | "env" | "ssh" | "attachment";

/**
 * Items marked as sensitive ask for the master passphrase again before they are revealed, even
 * though the app is already unlocked. Only ids are stored.
 */
export function useProtectedItems(kind: ProtectedKind) {
  const confirmMaster = useMasterConfirm();
  const [ids, setIds] = useState<Set<string>>(new Set());

  useEffect(() => {
    api
      .getProtectedItems()
      .then((m) => setIds(new Set(m[kind] ?? [])))
      .catch(() => {});
  }, [kind]);

  const isProtected = useCallback((id: string) => ids.has(id), [ids]);

  const toggle = useCallback(
    async (id: string) => {
      const next = !ids.has(id);
      await api.setItemProtected(kind, id, next);
      setIds((cur) => {
        const copy = new Set(cur);
        if (next) copy.add(id);
        else copy.delete(id);
        return copy;
      });
    },
    [ids, kind]
  );

  /** Resolves true when the item may be revealed: not protected, or the passphrase was entered. */
  const guard = useCallback(
    async (id: string) =>
      !ids.has(id) ||
      confirmMaster({
        title: "Sensitive item",
        description: "This item is marked as sensitive. Enter your master passphrase to reveal it.",
        confirmLabel: "Reveal",
      }),
    [ids, confirmMaster]
  );

  return { isProtected, toggle, guard };
}
