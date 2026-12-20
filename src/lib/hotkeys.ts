import { useEffect, useState } from "react";

export type AppHotkeyId = "commandPalette" | "toggleSidebar" | "inAppPanic";

export type AppHotkeysConfig = Record<AppHotkeyId, string>;

export const DEFAULT_APP_HOTKEYS: AppHotkeysConfig = {
  commandPalette: "Ctrl+K",
  toggleSidebar: "Ctrl+B",
  inAppPanic: "Ctrl+Shift+L",
};

export const APP_HOTKEY_META: Array<{
  id: AppHotkeyId;
  label: string;
  description: string;
}> = [
  {
    id: "commandPalette",
    label: "Command Palette & Search",
    description: "Opens quick search for tools, locks, password generator, and notes.",
  },
  {
    id: "toggleSidebar",
    label: "Toggle Sidebar",
    description: "Collapses or expands the left navigation sidebar.",
  },
  {
    id: "inAppPanic",
    label: "In-App Panic Lock",
    description: "Clears clipboard, wipes session passphrases, and locks the app while focused.",
  },
];

const STORAGE_KEY = "yecrypt:app-hotkeys";
const CHANGE_EVENT = "yecrypt://app-hotkeys-changed";

export function loadAppHotkeys(): AppHotkeysConfig {
  try {
    const raw = window.localStorage.getItem(STORAGE_KEY);
    if (!raw) return { ...DEFAULT_APP_HOTKEYS };
    const parsed = JSON.parse(raw) as Partial<AppHotkeysConfig>;
    return {
      commandPalette: parsed.commandPalette || DEFAULT_APP_HOTKEYS.commandPalette,
      toggleSidebar: parsed.toggleSidebar || DEFAULT_APP_HOTKEYS.toggleSidebar,
      inAppPanic: parsed.inAppPanic || DEFAULT_APP_HOTKEYS.inAppPanic,
    };
  } catch {
    return { ...DEFAULT_APP_HOTKEYS };
  }
}

export function saveAppHotkeys(next: AppHotkeysConfig) {
  try {
    window.localStorage.setItem(STORAGE_KEY, JSON.stringify(next));
    window.dispatchEvent(new CustomEvent(CHANGE_EVENT));
  } catch {
    // ignore storage errors
  }
}

export function describeKeyEvent(e: {
  key: string;
  ctrlKey: boolean;
  altKey: boolean;
  shiftKey: boolean;
  metaKey: boolean;
}): string | null {
  const key = e.key;
  if (["Control", "Shift", "Alt", "Meta"].includes(key)) return null;
  const parts: string[] = [];
  if (e.ctrlKey) parts.push("Ctrl");
  if (e.altKey) parts.push("Alt");
  if (e.shiftKey) parts.push("Shift");
  if (e.metaKey) parts.push("Super");
  if (parts.length === 0) return null;
  const name = key.length === 1 ? key.toUpperCase() : key.replace("Arrow", "");
  return [...parts, name === " " ? "Space" : name].join("+");
}

export function matchesShortcut(
  e: KeyboardEvent,
  shortcut: string
): boolean {
  if (!shortcut) return false;
  const parts = shortcut.split("+").map((p) => p.trim().toLowerCase());
  const needCtrl = parts.includes("ctrl");
  const needAlt = parts.includes("alt");
  const needShift = parts.includes("shift");
  const needSuper = parts.includes("super") || parts.includes("meta");

  if (e.ctrlKey !== needCtrl) return false;
  if (e.altKey !== needAlt) return false;
  if (e.shiftKey !== needShift) return false;
  if (e.metaKey !== needSuper) return false;

  const keyPart = parts.find(
    (p) => !["ctrl", "alt", "shift", "super", "meta"].includes(p)
  );
  if (!keyPart) return false;
  const actual =
    e.key === " "
      ? "space"
      : e.key.replace("Arrow", "").toLowerCase();
  return actual === keyPart;
}

export function useAppHotkeys(): AppHotkeysConfig {
  const [cfg, setCfg] = useState<AppHotkeysConfig>(() => loadAppHotkeys());

  useEffect(() => {
    const sync = () => setCfg(loadAppHotkeys());
    window.addEventListener(CHANGE_EVENT, sync);
    window.addEventListener("storage", sync);
    return () => {
      window.removeEventListener(CHANGE_EVENT, sync);
      window.removeEventListener("storage", sync);
    };
  }, []);

  return cfg;
}
