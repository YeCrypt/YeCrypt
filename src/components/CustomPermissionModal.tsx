import { createContext, useCallback, useContext, useState, type ReactNode } from "react";
import { Bell, Camera, Clipboard, Mic, ShieldCheck } from "lucide-react";
import { Modal } from "./Modal";

export type PermissionKind = "microphone" | "camera" | "notifications" | "clipboard";

interface PendingRequest {
  kind: PermissionKind;
  reason?: string;
  resolve: (allowed: boolean) => void;
}

const PermissionContext = createContext<
  ((kind: PermissionKind, reason?: string) => Promise<boolean>) | null
>(null);

const META: Record<
  PermissionKind,
  { title: string; defaultReason: string; icon: typeof Mic }
> = {
  microphone: {
    title: "Microphone Access",
    defaultReason:
      "YeCrypt Voice Memo needs access to your microphone to record encrypted audio in memory without writing plaintext files to disk.",
    icon: Mic,
  },
  camera: {
    title: "Camera Access",
    defaultReason: "YeCrypt is requesting access to your camera to scan QR codes offline.",
    icon: Camera,
  },
  notifications: {
    title: "Notifications",
    defaultReason: "YeCrypt wants to send local Windows security notifications.",
    icon: Bell,
  },
  clipboard: {
    title: "Clipboard Access",
    defaultReason: "YeCrypt wants to read or clear sensitive data in your clipboard.",
    icon: Clipboard,
  },
};

export function PermissionProvider({ children }: { children: ReactNode }) {
  const [pending, setPending] = useState<PendingRequest | null>(null);
  const [remember, setRemember] = useState(true);

  const requestPermission = useCallback(
    (kind: PermissionKind, reason?: string): Promise<boolean> => {
      try {
        const saved = localStorage.getItem(`yec_perm_${kind}`);
        if (saved === "allow") return Promise.resolve(true);
        if (saved === "deny") return Promise.resolve(false);
      } catch {
        // ignore storage errors
      }
      return new Promise<boolean>((resolve) => {
        setRemember(true);
        setPending({ kind, reason, resolve });
      });
    },
    []
  );

  const finish = (allowed: boolean) => {
    if (!pending) return;
    if (remember) {
      try {
        localStorage.setItem(`yec_perm_${pending.kind}`, allowed ? "allow" : "deny");
      } catch {
        // ignore
      }
    }
    pending.resolve(allowed);
    setPending(null);
  };

  const info = pending ? META[pending.kind] : null;
  const Icon = info?.icon ?? ShieldCheck;

  return (
    <PermissionContext.Provider value={requestPermission}>
      {children}
      {pending && info && (
        <Modal title="Permission Request" onClose={() => finish(false)}>
          <div className="space-y-4 text-xs">
            <div className="flex items-start gap-3">
              <div className="flex h-10 w-10 shrink-0 items-center justify-center rounded-xl border border-cyan-500/30 bg-cyan-500/10 text-cyan-300">
                <Icon className="h-5 w-5" />
              </div>
              <div className="space-y-1">
                <p className="text-sm font-semibold text-white">{info.title}</p>
                <p className="leading-relaxed text-zinc-400">
                  {pending.reason || info.defaultReason}
                </p>
              </div>
            </div>

            <label className="flex cursor-pointer items-center gap-2 rounded-xl border border-zinc-800/80 bg-black/50 px-3 py-2.5 text-zinc-300">
              <input
                type="checkbox"
                checked={remember}
                onChange={(e) => setRemember(e.target.checked)}
                className="accent-cyan-400"
              />
              <span>Remember my decision for this permission</span>
            </label>

            <div className="flex justify-end gap-2 pt-1">
              <button
                type="button"
                onClick={() => finish(false)}
                className="rounded-xl border border-zinc-800 bg-zinc-900 px-4 py-2 font-medium text-zinc-300 hover:border-rose-500/40 hover:text-rose-300"
              >
                Deny
              </button>
              <button
                type="button"
                onClick={() => finish(true)}
                className="rounded-xl bg-linear-to-r from-cyan-400 to-indigo-500 px-4 py-2 font-semibold text-black hover:brightness-110"
              >
                Allow Access
              </button>
            </div>
          </div>
        </Modal>
      )}
    </PermissionContext.Provider>
  );
}

export function usePermissionPrompt() {
  const ctx = useContext(PermissionContext);
  if (!ctx) {
    return () => Promise.resolve(true);
  }
  return ctx;
}
