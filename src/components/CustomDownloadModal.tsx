import { createContext, useCallback, useContext, useEffect, useState, type ReactNode } from "react";
import { open } from "@tauri-apps/plugin-dialog";
import { Download, FolderOpen, Loader2 } from "lucide-react";
import { api } from "../lib/tauri";
import { Modal } from "./Modal";

export interface CustomDownloadRequest {
  fileName: string;
  dataB64: string;
  size?: number;
}

interface PendingDownload extends CustomDownloadRequest {
  resolve: (savedPath: string | null) => void;
}

const DownloadContext = createContext<
  ((req: CustomDownloadRequest) => Promise<string | null>) | null
>(null);

function formatBytes(n?: number): string {
  if (!n) return "";
  if (n < 1024) return `${n} B`;
  if (n < 1024 * 1024) return `${(n / 1024).toFixed(1)} KB`;
  return `${(n / (1024 * 1024)).toFixed(2)} MB`;
}

export function DownloadProvider({ children }: { children: ReactNode }) {
  const [pending, setPending] = useState<PendingDownload | null>(null);
  const [defaultFolders, setDefaultFolders] = useState<string[]>([]);
  const [destDir, setDestDir] = useState("");
  const [fileName, setFileName] = useState("");
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);

  useEffect(() => {
    void api
      .getDefaultDuplicateFolders()
      .then((list) => {
        setDefaultFolders(list);
        if (list[0]) setDestDir(list[0]);
      })
      .catch(() => {});
  }, []);

  const requestDownload = useCallback(
    (req: CustomDownloadRequest): Promise<string | null> => {
      return new Promise((resolve) => {
        setFileName(req.fileName);
        setError(null);
        setPending({ ...req, resolve });
      });
    },
    []
  );

  const close = (result: string | null) => {
    if (!pending) return;
    pending.resolve(result);
    setPending(null);
  };

  const browseFolder = async () => {
    const picked = await open({
      directory: true,
      multiple: false,
      title: "Choose Download Destination Folder",
    });
    if (picked && !Array.isArray(picked)) {
      setDestDir(picked);
    }
  };

  const handleSave = async () => {
    if (!pending) return;
    const cleanName = fileName.trim();
    if (!cleanName || !destDir.trim()) {
      setError("Choose a destination folder and filename.");
      return;
    }
    const sep = destDir.includes("\\") ? "\\" : "/";
    const fullPath = `${destDir.replace(/[\\/]+$/, "")}${sep}${cleanName}`;
    setBusy(true);
    setError(null);
    try {
      await api.saveItemAttachment(fullPath, pending.dataB64);
      close(fullPath);
    } catch (e) {
      setError(String(e));
    } finally {
      setBusy(false);
    }
  };

  return (
    <DownloadContext.Provider value={requestDownload}>
      {children}
      {pending && (
        <Modal title="Save File" onClose={() => !busy && close(null)}>
          <div className="space-y-4 text-xs">
            <div className="flex items-center gap-3">
              <div className="flex h-10 w-10 shrink-0 items-center justify-center rounded-xl border border-indigo-500/30 bg-indigo-500/10 text-indigo-300">
                <Download className="h-5 w-5" />
              </div>
              <div className="min-w-0">
                <p className="truncate text-sm font-semibold text-white">{pending.fileName}</p>
                {pending.size ? (
                  <p className="text-[11px] text-zinc-400">Size: {formatBytes(pending.size)}</p>
                ) : null}
              </div>
            </div>

            <div className="space-y-1.5">
              <label className="block text-[11px] font-medium text-zinc-400">File name</label>
              <input
                type="text"
                value={fileName}
                onChange={(e) => setFileName(e.target.value)}
                className="w-full rounded-xl border border-zinc-800 bg-black px-3 py-2 font-mono text-xs text-white focus:border-cyan-500 focus:outline-none"
              />
            </div>

            <div className="space-y-2">
              <label className="block text-[11px] font-medium text-zinc-400">
                Destination folder
              </label>
              {defaultFolders.length > 0 && (
                <div className="flex flex-wrap gap-1.5">
                  {defaultFolders.map((f) => {
                    const label = f.split(/[\\/]/).pop() || f;
                    const active = destDir === f;
                    return (
                      <button
                        key={f}
                        type="button"
                        onClick={() => setDestDir(f)}
                        className={`rounded-lg border px-2.5 py-1 text-[11px] font-medium transition ${
                          active
                            ? "border-cyan-500/40 bg-cyan-500/15 text-cyan-300"
                            : "border-zinc-800 bg-zinc-900 text-zinc-300 hover:border-zinc-700"
                        }`}
                      >
                        {label}
                      </button>
                    );
                  })}
                </div>
              )}
              <div className="flex gap-2">
                <input
                  type="text"
                  value={destDir}
                  onChange={(e) => setDestDir(e.target.value)}
                  placeholder="Select destination folder..."
                  className="min-w-0 flex-1 rounded-xl border border-zinc-800 bg-black px-3 py-2 font-mono text-[11px] text-zinc-200 focus:border-cyan-500 focus:outline-none"
                />
                <button
                  type="button"
                  onClick={() => void browseFolder()}
                  className="inline-flex items-center gap-1.5 rounded-xl border border-zinc-800 bg-zinc-900 px-3 py-2 text-xs text-zinc-200 hover:border-cyan-500/40"
                >
                  <FolderOpen className="h-3.5 w-3.5 text-cyan-400" />
                  Browse
                </button>
              </div>
            </div>

            {error && <p className="text-[11px] text-rose-400">{error}</p>}

            <div className="flex justify-end gap-2 pt-1">
              <button
                type="button"
                disabled={busy}
                onClick={() => close(null)}
                className="rounded-xl border border-zinc-800 bg-zinc-900 px-4 py-2 font-medium text-zinc-300 hover:text-white disabled:opacity-40"
              >
                Cancel
              </button>
              <button
                type="button"
                disabled={busy}
                onClick={() => void handleSave()}
                className="inline-flex items-center gap-1.5 rounded-xl bg-linear-to-r from-cyan-400 to-indigo-500 px-4 py-2 font-semibold text-black hover:brightness-110 disabled:opacity-40"
              >
                {busy ? <Loader2 className="h-3.5 w-3.5 animate-spin" /> : <Download className="h-3.5 w-3.5" />}
                Save File
              </button>
            </div>
          </div>
        </Modal>
      )}
    </DownloadContext.Provider>
  );
}

export function useCustomDownload() {
  return useContext(DownloadContext);
}
