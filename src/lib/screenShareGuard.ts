import { useEffect, useState } from "react";

const STORAGE_KEY = "yecrypt:screen-share-guard";
const EVENT_NAME = "yecrypt:screen-share-guard-changed";

let activeState = (() => {
  try {
    return typeof window !== "undefined" && window.sessionStorage.getItem(STORAGE_KEY) === "1";
  } catch {
    return false;
  }
})();

let blockedListenerAttached = false;

function syncDomAttribute(active: boolean) {
  if (typeof document === "undefined") return;
  if (active) {
    document.documentElement.setAttribute("data-screen-share-guard", "true");
  } else {
    document.documentElement.removeAttribute("data-screen-share-guard");
  }
}

function ensureClickBlocker() {
  if (blockedListenerAttached || typeof document === "undefined") return;
  blockedListenerAttached = true;

  document.addEventListener(
    "click",
    (e) => {
      if (!activeState) return;
      const target = e.target as HTMLElement | null;
      const btn = target?.closest("button");
      if (!btn) return;
      if (btn.hasAttribute("data-screen-share-toggle")) return;

      const label = [
        btn.textContent ?? "",
        btn.getAttribute("aria-label") ?? "",
        btn.getAttribute("title") ?? "",
      ]
        .join(" ")
        .toLowerCase();

      if (/\b(reveal|copy|show secret|show key|show password|decrypt)\b/.test(label)) {
        e.preventDefault();
        e.stopPropagation();
        window.dispatchEvent(
          new CustomEvent("yecrypt:screen-share-blocked", {
            detail: "Action blocked while Screen-Share Guard is active.",
          })
        );
      }
    },
    true
  );
}

syncDomAttribute(activeState);
ensureClickBlocker();

export function isScreenShareGuardActive(): boolean {
  return activeState;
}

export function setScreenShareGuardActive(next: boolean): void {
  activeState = next;
  try {
    if (next) {
      window.sessionStorage.setItem(STORAGE_KEY, "1");
    } else {
      window.sessionStorage.removeItem(STORAGE_KEY);
    }
  } catch {
    // ignore storage errors
  }
  syncDomAttribute(next);
  if (typeof window !== "undefined") {
    window.dispatchEvent(new Event(EVENT_NAME));
  }
}

export function toggleScreenShareGuard(): boolean {
  const next = !activeState;
  setScreenShareGuardActive(next);
  return next;
}

export function useScreenShareGuard(): boolean {
  const [active, setActive] = useState<boolean>(activeState);
  useEffect(() => {
    const onChange = () => setActive(activeState);
    window.addEventListener(EVENT_NAME, onChange);
    return () => window.removeEventListener(EVENT_NAME, onChange);
  }, []);
  return active;
}
