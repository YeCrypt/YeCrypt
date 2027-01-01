import { useCallback, useEffect, useRef, useState } from "react";
import { isScreenShareGuardActive } from "./screenShareGuard";

/** Kinds of copied data, each with its own auto-clear delay. */
export type ClipboardKind = "password" | "totp" | "note" | "env" | "key" | "other";

export const CLIPBOARD_KINDS: Array<{
  kind: ClipboardKind;
  label: string;
  hint: string;
  defaultSeconds: number;
}> = [
  { kind: "password", label: "Passwords & logins", hint: "Password Vault, generated passwords", defaultSeconds: 30 },
  { kind: "totp", label: "2FA codes", hint: "Authenticator codes (they expire on their own)", defaultSeconds: 20 },
  { kind: "note", label: "Notes & text", hint: "Secure Notes, decrypted text, file previews", defaultSeconds: 45 },
  { kind: "env", label: "Env variables", hint: "Values and full .env contents", defaultSeconds: 30 },
  { kind: "key", label: "Secrets & shares", hint: "Secret Sharing shares, recovered secrets, QR payloads", defaultSeconds: 30 },
  { kind: "other", label: "Public data", hint: "Public keys, hashes, history", defaultSeconds: 60 },
];

/** 0 means "never clear automatically". */
export const CLIPBOARD_MAX_SECONDS = 3600;
const STORAGE_KEY = "yecrypt:clipboard-clear-seconds";

type Settings = Partial<Record<ClipboardKind, number>>;

function readSettings(): Settings {
  try {
    const raw = window.localStorage.getItem(STORAGE_KEY);
    return raw ? (JSON.parse(raw) as Settings) : {};
  } catch {
    return {};
  }
}

function defaultFor(kind: ClipboardKind) {
  return CLIPBOARD_KINDS.find((k) => k.kind === kind)?.defaultSeconds ?? 30;
}

export function getClipboardSeconds(kind: ClipboardKind): number {
  const v = readSettings()[kind];
  return typeof v === "number" && Number.isFinite(v) && v >= 0
    ? Math.min(Math.round(v), CLIPBOARD_MAX_SECONDS)
    : defaultFor(kind);
}

export function setClipboardSeconds(kind: ClipboardKind, seconds: number) {
  const clean = Math.min(Math.max(0, Math.round(seconds)), CLIPBOARD_MAX_SECONDS);
  try {
    window.localStorage.setItem(STORAGE_KEY, JSON.stringify({ ...readSettings(), [kind]: clean }));
  } catch {
    // storage unavailable: the default stays in effect
  }
}

export function resetClipboardSettings() {
  try {
    window.localStorage.removeItem(STORAGE_KEY);
  } catch {
    // ignore
  }
}

let globalTimer: number | null = null;
let lastCopiedValue = "";

function cancelScheduledClear() {
  if (globalTimer !== null) {
    window.clearTimeout(globalTimer);
    globalTimer = null;
  }
}

export async function clearClipboardNow() {
  cancelScheduledClear();
  lastCopiedValue = "";
  await navigator.clipboard.writeText("").catch(() => {});
}

export function scheduleClipboardClear(copiedText: string, seconds = 30) {
  cancelScheduledClear();
  if (seconds <= 0) return;
  lastCopiedValue = copiedText;
  globalTimer = window.setTimeout(async () => {
    globalTimer = null;
    try {
      const current = await navigator.clipboard.readText();
      if (current === lastCopiedValue) {
        await navigator.clipboard.writeText("");
      }
    } catch {
      // If readText is restricted, clear unconditionally
      await navigator.clipboard.writeText("").catch(() => {});
    }
    lastCopiedValue = "";
  }, seconds * 1000);
}

/**
 * Copy helper that wipes the clipboard after the delay configured for `defaultKind`
 * (Settings → Security & Lock). A call can override the kind for a single item.
 */
export function useClipboardAutoClear(defaultKind: ClipboardKind = "password") {
  const [copiedId, setCopiedId] = useState<string | null>(null);
  const [remaining, setRemaining] = useState<number>(0);
  const intervalRef = useRef<number | null>(null);

  const stopCountdown = useCallback(() => {
    if (intervalRef.current !== null) {
      window.clearInterval(intervalRef.current);
      intervalRef.current = null;
    }
  }, []);

  useEffect(() => () => stopCountdown(), [stopCountdown]);

  const copy = useCallback(
    async (id: string, text: string, kind: ClipboardKind = defaultKind) => {
      if (isScreenShareGuardActive()) {
        window.dispatchEvent(
          new CustomEvent("yecrypt:screen-share-blocked", {
            detail: "Copy blocked while Screen-Share Guard is active.",
          })
        );
        return;
      }
      await navigator.clipboard.writeText(text);
      const seconds = getClipboardSeconds(kind);
      scheduleClipboardClear(text, seconds);

      stopCountdown();
      if (seconds <= 0) {
        // Auto-clear is off for this kind: show "copied" briefly, with no countdown.
        setCopiedId(id);
        setRemaining(0);
        intervalRef.current = window.setTimeout(() => setCopiedId(null), 2000);
        return;
      }
      setCopiedId(id);
      setRemaining(seconds);

      intervalRef.current = window.setInterval(() => {
        setRemaining((prev) => {
          if (prev <= 1) {
            stopCountdown();
            setCopiedId(null);
            return 0;
          }
          return prev - 1;
        });
      }, 1000);
    },
    [defaultKind, stopCountdown]
  );

  return { copiedId, remaining, copy };
}
