import { useEffect, useRef, useState } from "react";
import { useLocation, useNavigate } from "react-router";
import { getCurrentWebview } from "@tauri-apps/api/webview";
import { FileLock2, FileLock } from "lucide-react";
import { dropDestination, queueDrop } from "../lib/pendingDrop";

/** Pages that already do something specific with a dropped file (or handle it themselves). */
const OWN_DROP_PAGES = new Set([
  "/encrypt",
  "/decrypt",
  "/hashes",
  "/inspect",
  "/keys",
  "/metadata",
  "/shredder",
  "/signatures",
  "/split",
  "/stego",
]);

/**
 * Drop a file anywhere in the window to open Encrypt (any file or folder) or Decrypt (.yec
 * containers). Pages with their own drop zone keep their behaviour.
 */
export function GlobalFileDrop({ disabled }: { disabled: boolean }) {
  const { pathname } = useLocation();
  const navigate = useNavigate();
  const [hover, setHover] = useState<"/encrypt" | "/decrypt" | null>(null);
  const live = useRef({ pathname, disabled, navigate });
  live.current = { pathname, disabled, navigate };

  useEffect(() => {
    let unlisten: (() => void) | undefined;
    let mounted = true;
    const active = () => !live.current.disabled && !OWN_DROP_PAGES.has(live.current.pathname);

    getCurrentWebview()
      .onDragDropEvent((event) => {
        if (!mounted) return;
        const p = event.payload;
        if (p.type === "enter") {
          setHover(active() && p.paths.length > 0 ? dropDestination(p.paths) : null);
        } else if (p.type === "leave") {
          setHover(null);
        } else if (p.type === "drop") {
          setHover(null);
          if (active() && p.paths.length > 0) {
            queueDrop(p.paths);
            live.current.navigate(dropDestination(p.paths));
          }
        }
      })
      .then((fn) => {
        if (mounted) unlisten = fn;
        else fn();
      })
      .catch(() => {});

    return () => {
      mounted = false;
      unlisten?.();
    };
  }, []);

  if (!hover) return null;
  const Icon = hover === "/decrypt" ? FileLock : FileLock2;
  return (
    <div className="pointer-events-none fixed inset-0 z-140 flex items-center justify-center bg-black/70 backdrop-blur-sm">
      <div className="flex flex-col items-center gap-3 rounded-3xl border-2 border-dashed border-cyan-400/60 bg-[#09090d]/90 px-14 py-10 text-center shadow-2xl">
        <Icon className="h-10 w-10 text-cyan-300" />
        <p className="text-lg font-bold text-white">
          {hover === "/decrypt" ? "Drop to decrypt" : "Drop to encrypt"}
        </p>
        <p className="text-xs text-zinc-400">
          {hover === "/decrypt"
            ? "YeCrypt containers open straight in Decrypt."
            : "Files and folders open straight in Encrypt."}
        </p>
      </div>
    </div>
  );
}
