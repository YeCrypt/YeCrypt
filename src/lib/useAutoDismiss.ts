import { useEffect, useRef } from "react";

/**
 * Automatically clears a transient error, notice, or success banner after `delayMs`
 * without resetting the timer when the parent component re-renders.
 */
export function useAutoDismiss(
  value: unknown,
  clear: () => void,
  delayMs = 5000
) {
  const clearRef = useRef(clear);
  clearRef.current = clear;

  useEffect(() => {
    if (
      value === null ||
      value === undefined ||
      value === "" ||
      value === false ||
      value === 0
    ) {
      return;
    }
    if (Array.isArray(value) && value.length === 0) {
      return;
    }
    const timer = window.setTimeout(() => clearRef.current(), delayMs);
    return () => window.clearTimeout(timer);
  }, [value, delayMs]);
}
