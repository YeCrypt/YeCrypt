import { useCallback, useEffect, useRef, useState } from "react";

let globalTimer: number | null = null;
let lastCopiedValue = "";

export async function clearClipboardNow() {
  if (globalTimer !== null) {
    window.clearTimeout(globalTimer);
    globalTimer = null;
  }
  lastCopiedValue = "";
  await navigator.clipboard.writeText("").catch(() => {});
}

export function scheduleClipboardClear(copiedText: string, seconds = 30) {
  if (globalTimer !== null) {
    window.clearTimeout(globalTimer);
  }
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

export function useClipboardAutoClear(seconds = 30) {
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
    async (id: string, text: string) => {
      await navigator.clipboard.writeText(text);
      scheduleClipboardClear(text, seconds);

      stopCountdown();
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
    [seconds, stopCountdown]
  );

  return { copiedId, remaining, copy };
}
