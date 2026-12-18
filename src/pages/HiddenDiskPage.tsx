import Select from "../components/Select";
import { useEffect, useState } from "react";
import { open, save } from "@tauri-apps/plugin-dialog";
import {
  ArrowUp,
  CheckCircle2,
  Clock,
  Download,
  Eye,
  EyeOff,
  File as FileIcon,
  Folder,
  FolderPlus,
  HardDrive,
  Loader2,
  Lock,
  Pencil,
  Plus,
  RefreshCw,
  ShieldAlert,
  ShieldCheck,
  Trash2,
  Unlock,
  Upload,
} from "lucide-react";
import { api, formatBytes } from "../lib/tauri";
import { useAutoDismiss } from "../lib/useAutoDismiss";
import type { CipherSuite, DiskEntryInfo, MountedDiskInfo } from "../types/crypto";

const DRIVE_LETTERS = ["", "Z:", "Y:", "X:", "W:", "V:"];
const SIZE_PRESETS = [
  { label: "16 MB", mb: 16 },
  { label: "64 MB", mb: 64 },
  { label: "256 MB", mb: 256 },
  { label: "1 GB", mb: 1024 },
  { label: "4 GB", mb: 4096 },
];

export function HiddenDiskPage() {
  const [tab, setTab] = useState<"mount" | "create">("mount");

  // Create form
  const [createPath, setCreatePath] = useState("");
  const [sizeValue, setSizeValue] = useState(64);
  const [sizeUnit, setSizeUnit] = useState<"MB" | "GB">("MB");
  const sizeMb = Math.max(8, Math.min(16384, sizeUnit === "GB" ? sizeValue * 1024 : sizeValue));
  const [outerPass, setOuterPass] = useState("");
  const [outerLabel, setOuterLabel] = useState("");
  const [cipher, setCipher] = useState<CipherSuite>("XChaCha20Poly1305");
  const [enableHidden, setEnableHidden] = useState(true);
  const [hiddenPass, setHiddenPass] = useState("");
  const [hiddenLabel, setHiddenLabel] = useState("");
  const [hiddenPercent, setHiddenPercent] = useState(40);
  const [showCreatePasses, setShowCreatePasses] = useState(false);

  // Mount form
  const [mountPath, setMountPath] = useState("");
  const [mountPass, setMountPass] = useState("");
  const [protectHiddenPass, setProtectHiddenPass] = useState("");
  const [driveLetter, setDriveLetter] = useState("Z:");
  const [autoDismountMinutes, setAutoDismountMinutes] = useState<number>(15);
  const [showMountPasses, setShowMountPasses] = useState(false);

  // Mounted state & browser
  const [mounts, setMounts] = useState<MountedDiskInfo[]>([]);
  const [activeMountId, setActiveMountId] = useState<string | null>(null);
  const [currentDir, setCurrentDir] = useState("/");
  const [entries, setEntries] = useState<DiskEntryInfo[]>([]);
  const [newFolderName, setNewFolderName] = useState("");
  const [renamingPath, setRenamingPath] = useState<string | null>(null);
  const [renameValue, setRenameValue] = useState("");

  const [busy, setBusy] = useState(false);
  const [busyLabel, setBusyLabel] = useState<string | null>(null);
  const [notice, setNotice] = useState<string | null>(null);
  const [error, setError] = useState<string | null>(null);

  useAutoDismiss(notice, () => setNotice(null), 6000);
  useAutoDismiss(error, () => setError(null), 7000);

  const refreshMounts = async (preferMountId?: string) => {
    try {
      const list = await api.listMountedDisks();
      setMounts(list);
      const targetId =
        preferMountId && list.some((m) => m.mountId === preferMountId)
          ? preferMountId
          : activeMountId && list.some((m) => m.mountId === activeMountId)
            ? activeMountId
            : list[0]?.mountId ?? null;
      setActiveMountId(targetId);
      if (targetId) {
        const dirEntries = await api.diskListEntries(targetId, currentDir);
        setEntries(dirEntries);
      } else {
        setEntries([]);
      }
    } catch {
      // ignore initial load errors
    }
  };

  useEffect(() => {
    void refreshMounts();
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, []);

  useEffect(() => {
    if (!mounts.some((m) => m.autoDismountMinutes != null)) return;
    const id = window.setInterval(() => {
      void refreshMounts();
    }, 5000);
    return () => window.clearInterval(id);
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [mounts]);

  const loadDir = async (mountId: string, dirPath: string) => {
    try {
      const list = await api.diskListEntries(mountId, dirPath);
      setCurrentDir(dirPath);
      setEntries(list);
    } catch (err) {
      setError(String(err));
    }
  };

  const handleChooseCreatePath = async () => {
    const dest = await save({
      title: "Save Deniable Virtual Disk Container",
      defaultPath: "archive_data.dat",
    });
    if (dest) setCreatePath(dest);
  };

  const handleChooseMountPath = async () => {
    const src = await open({
      multiple: false,
      title: "Select Deniable Virtual Disk Container",
    });
    if (src && !Array.isArray(src)) {
      setMountPath(src);
    }
  };

  const handleCreate = async (e: React.FormEvent) => {
    e.preventDefault();
    setError(null);
    setNotice(null);
    if (!createPath.trim()) {
      setError("Choose a destination file path for the container.");
      return;
    }
    if (outerPass.length < 4) {
      setError("Outer passphrase must be at least 4 characters.");
      return;
    }
    if (enableHidden && hiddenPass.length < 4) {
      setError("Hidden passphrase must be at least 4 characters.");
      return;
    }
    setBusy(true);
    setBusyLabel(`Initializing ${sizeMb} MB CSPRNG deniable container...`);
    try {
      const res = await api.createHiddenDisk({
        containerPath: createPath.trim(),
        sizeMb,
        outerPassphrase: outerPass,
        hiddenPassphrase: enableHidden ? hiddenPass : null,
        hiddenPercent,
        outerLabel: outerLabel.trim() || null,
        hiddenLabel: enableHidden ? hiddenLabel.trim() || null : null,
        cipher,
      });
      setNotice(
        `Created ${formatBytes(res.totalBytes)} deniable container${
          res.hiddenCapacityBytes
            ? ` (Outer + ${formatBytes(res.hiddenCapacityBytes)} Invisible Hidden Volume)`
            : " (Outer Volume)"
        }.`
      );
      setMountPath(res.containerPath);
      setOuterPass("");
      setOuterLabel("");
      setHiddenPass("");
      setHiddenLabel("");
      setTab("mount");
    } catch (err) {
      setError(String(err));
    } finally {
      setBusy(false);
      setBusyLabel(null);
    }
  };

  const handleMount = async (e: React.FormEvent) => {
    e.preventDefault();
    setError(null);
    setNotice(null);
    if (!mountPath.trim() || !mountPass) {
      setError("Select a container file and enter its passphrase.");
      return;
    }
    setBusy(true);
    setBusyLabel("Deriving Argon2id key & mounting virtual disk...");
    try {
      const info = await api.mountHiddenDisk({
        containerPath: mountPath.trim(),
        passphrase: mountPass,
        protectHiddenPassphrase: protectHiddenPass.trim() || null,
        driveLetter: driveLetter || null,
        autoDismountMinutes: autoDismountMinutes > 0 ? autoDismountMinutes : null,
      });
      setMountPass("");
      setProtectHiddenPass("");
      setCurrentDir("/");
      await refreshMounts(info.mountId);
      setNotice(
        `Mounted ${info.kind === "hidden" ? "Invisible Hidden Volume" : "Outer Volume"}${
          info.explorerMounted && info.driveLetter ? ` at ${info.driveLetter}` : " in-app"
        }.`
      );
    } catch (err) {
      setError(String(err));
    } finally {
      setBusy(false);
      setBusyLabel(null);
    }
  };

  const handleDismount = async (mountId: string) => {
    setBusy(true);
    setBusyLabel("Zeroing keys & dismounting virtual disk...");
    try {
      await api.dismountHiddenDisk(mountId);
      setCurrentDir("/");
      await refreshMounts();
      setNotice("Virtual disk dismounted and keys zeroed from memory.");
    } catch (err) {
      setError(String(err));
    } finally {
      setBusy(false);
      setBusyLabel(null);
    }
  };

  const handleDismountAll = async () => {
    setBusy(true);
    setBusyLabel("Dismounting all virtual disks...");
    try {
      const count = await api.dismountAllHiddenDisks();
      setCurrentDir("/");
      await refreshMounts();
      setNotice(`Dismounted ${count} virtual disk(s).`);
    } catch (err) {
      setError(String(err));
    } finally {
      setBusy(false);
      setBusyLabel(null);
    }
  };

  const handleCreateFolder = async () => {
    if (!activeMountId || !newFolderName.trim()) return;
    const clean = newFolderName.trim().replace(/[/\\]/g, "");
    if (!clean) return;
    const target = currentDir === "/" ? `/${clean}` : `${currentDir}/${clean}`;
    setBusy(true);
    setBusyLabel(`Creating folder ${clean}...`);
    try {
      await api.diskCreateDir(activeMountId, target);
      setNewFolderName("");
      await loadDir(activeMountId, currentDir);
    } catch (err) {
      setError(String(err));
    } finally {
      setBusy(false);
      setBusyLabel(null);
    }
  };

  const handleUploadFiles = async () => {
    if (!activeMountId) return;
    const chosen = await open({
      multiple: true,
      title: "Import File(s) into Encrypted Virtual Disk",
    });
    if (!chosen) return;
    const paths = Array.isArray(chosen) ? chosen : [chosen];
    if (paths.length === 0) return;

    setBusy(true);
    setBusyLabel(`Encrypting ${paths.length} file(s) into virtual disk...`);
    try {
      for (const p of paths) {
        await api.diskImportFile(activeMountId, p, currentDir);
      }
      await refreshMounts(activeMountId);
      setNotice(`Encrypted and stored ${paths.length} file(s) inside the virtual volume.`);
    } catch (err) {
      setError(String(err));
    } finally {
      setBusy(false);
      setBusyLabel(null);
    }
  };

  const handleExtractFile = async (entry: DiskEntryInfo) => {
    if (!activeMountId || entry.isDir) return;
    const dest = await save({
      title: "Extract File from Virtual Disk",
      defaultPath: entry.name,
    });
    if (!dest) return;
    setBusy(true);
    setBusyLabel(`Decrypting & extracting ${entry.name}...`);
    try {
      await api.diskExtractFile(activeMountId, entry.path, dest);
      setNotice(`Extracted "${entry.name}".`);
    } catch (err) {
      setError(String(err));
    } finally {
      setBusy(false);
      setBusyLabel(null);
    }
  };

  const handleDeleteEntry = async (entry: DiskEntryInfo) => {
    if (!activeMountId) return;
    setBusy(true);
    setBusyLabel(`Removing ${entry.name}...`);
    try {
      await api.diskDeleteEntry(activeMountId, entry.path);
      await refreshMounts(activeMountId);
    } catch (err) {
      setError(String(err));
    } finally {
      setBusy(false);
      setBusyLabel(null);
    }
  };

  const handleUploadFolder = async () => {
    if (!activeMountId) return;
    const chosen = await open({
      directory: true,
      multiple: false,
      title: "Import Entire Folder into Encrypted Virtual Disk",
    });
    if (!chosen || Array.isArray(chosen)) return;
    setBusy(true);
    setBusyLabel("Encrypting folder contents into virtual disk...");
    try {
      const count = await api.diskImportFolder(activeMountId, chosen, currentDir);
      await refreshMounts(activeMountId);
      setNotice(`Encrypted and imported folder (${count} file(s)) into virtual volume.`);
    } catch (err) {
      setError(String(err));
    } finally {
      setBusy(false);
      setBusyLabel(null);
    }
  };

  const handleConfirmRename = async (entry: DiskEntryInfo) => {
    if (!activeMountId) return;
    const clean = renameValue.trim().replace(/[/\\]/g, "");
    if (!clean || clean === entry.name) {
      setRenamingPath(null);
      return;
    }
    const parent = entry.path.slice(0, entry.path.lastIndexOf("/"));
    const toPath = parent ? `${parent}/${clean}` : `/${clean}`;
    setBusy(true);
    setBusyLabel(`Renaming ${entry.name} to ${clean}...`);
    try {
      await api.diskRenameEntry(activeMountId, entry.path, toPath);
      setRenamingPath(null);
      await refreshMounts(activeMountId);
    } catch (err) {
      setError(String(err));
    } finally {
      setBusy(false);
      setBusyLabel(null);
    }
  };

  const activeMount = mounts.find((m) => m.mountId === activeMountId) ?? null;

  const goUpDir = () => {
    if (!activeMountId || currentDir === "/") return;
    const idx = currentDir.lastIndexOf("/");
    const parent = idx <= 0 ? "/" : currentDir.slice(0, idx);
    void loadDir(activeMountId, parent);
  };

  return (
    <div className="space-y-6">
      <header className="space-y-4">
        <div className="flex flex-wrap items-start justify-between gap-4">
          <div className="min-w-0 flex-1">
            <h2 className="flex items-center gap-2.5 text-2xl font-bold tracking-tight text-white">
              <HardDrive className="h-6 w-6 text-cyan-400" />
              <span>Hidden Virtual Disks</span>
            </h2>
            <p className="mt-1 text-sm text-zinc-400">
              VeraCrypt-style deniable containers filled with CSPRNG noise, zero magic bytes, and invisible Hidden Volumes.
            </p>
          </div>
          {mounts.length > 0 && (
            <button
              type="button"
              disabled={busy}
              onClick={() => void handleDismountAll()}
              className="ml-auto inline-flex items-center gap-2 rounded-xl border border-rose-500/35 bg-rose-500/10 px-3.5 py-2 text-xs font-semibold text-rose-300 transition hover:bg-rose-500/20 disabled:opacity-40"
            >
              <Lock className="h-3.5 w-3.5" />
              Dismount All ({mounts.length})
            </button>
          )}
        </div>

        <nav className="flex gap-2 border-b border-zinc-800/80 pb-3">
          <button
            type="button"
            onClick={() => setTab("mount")}
            className={`inline-flex items-center gap-2 rounded-xl border px-3.5 py-2 text-xs font-semibold transition ${
              tab === "mount"
                ? "border-cyan-500/50 bg-cyan-500/15 text-cyan-200"
                : "border-zinc-800/80 bg-[#09090d] text-zinc-400 hover:text-zinc-200"
            }`}
          >
            <Unlock className="h-3.5 w-3.5" />
            Mount &amp; Browse
          </button>
          <button
            type="button"
            onClick={() => setTab("create")}
            className={`inline-flex items-center gap-2 rounded-xl border px-3.5 py-2 text-xs font-semibold transition ${
              tab === "create"
                ? "border-cyan-500/50 bg-cyan-500/15 text-cyan-200"
                : "border-zinc-800/80 bg-[#09090d] text-zinc-400 hover:text-zinc-200"
            }`}
          >
            <Plus className="h-3.5 w-3.5" />
            Create Deniable Container
          </button>
        </nav>
      </header>

      {busy && (
        <div className="flex items-center gap-3 rounded-2xl border border-cyan-500/35 bg-cyan-500/10 px-4 py-3 text-xs font-medium text-cyan-200">
          <Loader2 className="h-4 w-4 shrink-0 animate-spin text-cyan-400" />
          <span>{busyLabel || "Processing virtual disk operation..."}</span>
        </div>
      )}

      {error && (
        <div className="flex items-start gap-3 rounded-2xl border border-rose-500/40 bg-rose-500/10 p-4 text-sm text-rose-200">
          <ShieldAlert className="mt-0.5 h-5 w-5 shrink-0 text-rose-400" />
          <span>{error}</span>
        </div>
      )}

      {notice && (
        <div className="flex items-center gap-2.5 rounded-2xl border border-emerald-500/40 bg-emerald-500/10 p-4 text-sm text-emerald-300">
          <CheckCircle2 className="h-5 w-5 shrink-0" />
          <span>{notice}</span>
        </div>
      )}

      {tab === "create" && (
        <form
          onSubmit={handleCreate}
          className="space-y-4 rounded-2xl border border-zinc-800/80 bg-[#09090d] p-5 shadow-xl"
        >
          <div className="flex items-center justify-between">
            <h3 className="text-sm font-semibold text-white">
              Create Deniable Virtual Disk Container
            </h3>
            <button
              type="button"
              onClick={() => setShowCreatePasses((v) => !v)}
              className="inline-flex items-center gap-1.5 text-xs text-zinc-400 hover:text-zinc-200"
            >
              {showCreatePasses ? <EyeOff className="h-3.5 w-3.5" /> : <Eye className="h-3.5 w-3.5" />}
              {showCreatePasses ? "Hide passphrases" : "Show passphrases"}
            </button>
          </div>

          <div className="grid gap-3 md:grid-cols-3">
            <div className="md:col-span-2">
              <label className="mb-1.5 block text-xs font-medium text-zinc-400">
                Container File (any filename/extension)
              </label>
              <div className="flex gap-2">
                <input
                  type="text"
                  value={createPath}
                  onChange={(e) => setCreatePath(e.target.value)}
                  placeholder="D:\Vaults\archive_data.dat"
                  className="w-full rounded-xl border border-zinc-800/80 bg-black px-3.5 py-2.5 text-sm text-white focus:border-cyan-500 focus:outline-none"
                />
                <button
                  type="button"
                  onClick={() => void handleChooseCreatePath()}
                  className="shrink-0 rounded-xl border border-zinc-800 bg-zinc-900 px-3.5 py-2 text-xs font-medium text-zinc-200 hover:border-cyan-400/50"
                >
                  Browse...
                </button>
              </div>
            </div>

            <div>
              <label className="mb-1.5 block text-xs font-medium text-zinc-400">
                Custom Size (8 MB – 16 GB)
              </label>
              <div className="flex gap-2">
                <input
                  type="number"
                  min={sizeUnit === "GB" ? 1 : 8}
                  max={sizeUnit === "GB" ? 16 : 16384}
                  value={sizeValue}
                  onChange={(e) => setSizeValue(Math.max(1, Number(e.target.value) || 1))}
                  className="w-full rounded-xl border border-zinc-800/80 bg-black px-3.5 py-2.5 text-sm text-white focus:border-cyan-500 focus:outline-none"
                />
                <Select
                  value={sizeUnit}
                  onChange={(e) => {
                    const nextUnit = e.target.value as "MB" | "GB";
                    if (nextUnit === "GB" && sizeUnit === "MB") {
                      setSizeValue(Math.max(1, Math.round(sizeValue / 1024)));
                    } else if (nextUnit === "MB" && sizeUnit === "GB") {
                      setSizeValue(sizeValue * 1024);
                    }
                    setSizeUnit(nextUnit);
                  }}
                  className="rounded-xl border border-zinc-800/80 bg-black px-3 py-2.5 text-xs font-semibold text-zinc-200 focus:border-cyan-500 focus:outline-none"
                >
                  <option value="MB">MB</option>
                  <option value="GB">GB</option>
                </Select>
              </div>
              <div className="mt-1.5 flex flex-wrap gap-1">
                {SIZE_PRESETS.map((p) => (
                  <button
                    key={p.label}
                    type="button"
                    onClick={() => {
                      if (p.mb >= 1024) {
                        setSizeUnit("GB");
                        setSizeValue(p.mb / 1024);
                      } else {
                        setSizeUnit("MB");
                        setSizeValue(p.mb);
                      }
                    }}
                    className={`rounded-md border px-2 py-0.5 text-[10px] font-medium transition ${
                      sizeMb === p.mb
                        ? "border-cyan-500/50 bg-cyan-500/15 text-cyan-300"
                        : "border-zinc-800 bg-black text-zinc-400 hover:text-zinc-200"
                    }`}
                  >
                    {p.label}
                  </button>
                ))}
              </div>
            </div>
          </div>

          <div>
            <label className="mb-1.5 block text-xs font-medium text-zinc-400">
              Encryption Algorithm (AEAD)
            </label>
            <div className="grid gap-2.5 sm:grid-cols-2">
              {(
                [
                  {
                    id: "XChaCha20Poly1305",
                    title: "XChaCha20-Poly1305",
                    desc: "256-bit AEAD · 192-bit nonce · Fast in software",
                  },
                  {
                    id: "Aes256Gcm",
                    title: "AES-256-GCM",
                    desc: "256-bit AEAD · FIPS-aligned · Hardware AES-NI",
                  },
                ] as const
              ).map((alg) => (
                <button
                  key={alg.id}
                  type="button"
                  onClick={() => setCipher(alg.id)}
                  className={`rounded-xl border p-3 text-left transition ${
                    cipher === alg.id
                      ? "border-cyan-500/60 bg-cyan-500/10 text-white"
                      : "border-zinc-800/80 bg-black/60 text-zinc-400 hover:border-zinc-700"
                  }`}
                >
                  <p className="text-xs font-semibold">{alg.title}</p>
                  <p className="mt-0.5 text-[11px] text-zinc-500">{alg.desc}</p>
                </button>
              ))}
            </div>
          </div>

          <div className="grid gap-3 md:grid-cols-2">
            <div>
              <label className="mb-1.5 block text-xs font-medium text-zinc-400">
                Outer Disk Name (optional, encrypted)
              </label>
              <input
                type="text"
                value={outerLabel}
                onChange={(e) => setOuterLabel(e.target.value)}
                placeholder="e.g. Personal Archive"
                className="w-full rounded-xl border border-zinc-800/80 bg-black px-3.5 py-2.5 text-sm text-white focus:border-cyan-500 focus:outline-none"
              />
            </div>
            <div>
              <label className="mb-1.5 block text-xs font-medium text-zinc-400">
                Outer Volume Passphrase (Decoy / Normal)
              </label>
              <input
                type={showCreatePasses ? "text" : "password"}
                value={outerPass}
                onChange={(e) => setOuterPass(e.target.value)}
                placeholder="Passphrase for the outer decoy volume..."
                className="w-full rounded-xl border border-zinc-800/80 bg-black px-3.5 py-2.5 text-sm text-white focus:border-cyan-500 focus:outline-none"
              />
            </div>
          </div>

          <div className="space-y-3 rounded-xl border border-indigo-500/25 bg-indigo-500/5 p-4">
            <label className="flex cursor-pointer items-center justify-between gap-3">
              <div>
                <p className="text-xs font-semibold text-indigo-200">
                  Include Invisible Hidden Volume (Plausible Deniability)
                </p>
                <p className="text-[11px] text-zinc-400">
                  Embeds a second encrypted volume in the upper sector with zero cleartext markers.
                </p>
              </div>
              <input
                type="checkbox"
                checked={enableHidden}
                onChange={(e) => setEnableHidden(e.target.checked)}
                className="h-4 w-4 accent-indigo-500"
              />
            </label>

            {enableHidden && (
              <div className="grid gap-3 border-t border-indigo-500/20 pt-3 md:grid-cols-3">
                <div>
                  <label className="mb-1.5 block text-xs font-medium text-zinc-400">
                    Hidden Disk Name (optional, encrypted)
                  </label>
                  <input
                    type="text"
                    value={hiddenLabel}
                    onChange={(e) => setHiddenLabel(e.target.value)}
                    placeholder="e.g. Cold Storage"
                    className="w-full rounded-xl border border-zinc-800/80 bg-black px-3.5 py-2.5 text-sm text-white focus:border-indigo-400 focus:outline-none"
                  />
                </div>
                <div>
                  <label className="mb-1.5 block text-xs font-medium text-zinc-400">
                    Hidden Volume Passphrase (must differ)
                  </label>
                  <input
                    type={showCreatePasses ? "text" : "password"}
                    value={hiddenPass}
                    onChange={(e) => setHiddenPass(e.target.value)}
                    placeholder="Passphrase for the invisible volume..."
                    className="w-full rounded-xl border border-zinc-800/80 bg-black px-3.5 py-2.5 text-sm text-white focus:border-indigo-400 focus:outline-none"
                  />
                </div>
                <div>
                  <label className="mb-1.5 block text-xs font-medium text-zinc-400">
                    Hidden Sector Allocation ({hiddenPercent}% · ~{Math.round((sizeMb * hiddenPercent) / 100)} MB)
                  </label>
                  <input
                    type="range"
                    min={15}
                    max={65}
                    value={hiddenPercent}
                    onChange={(e) => setHiddenPercent(Number(e.target.value))}
                    className="mt-2 w-full accent-indigo-400"
                  />
                </div>
              </div>
            )}
          </div>

          <div className="flex justify-end">
            <button
              type="submit"
              disabled={busy}
              className="inline-flex items-center gap-2 rounded-xl bg-linear-to-r from-cyan-400 to-indigo-500 px-5 py-2.5 text-xs font-semibold text-black hover:brightness-110 disabled:opacity-40"
            >
              {busy ? <Loader2 className="h-4 w-4 animate-spin" /> : <HardDrive className="h-4 w-4" />}
              Create Deniable Container
            </button>
          </div>
        </form>
      )}

      {tab === "mount" && (
        <>
          <form
            onSubmit={handleMount}
            className="space-y-4 rounded-2xl border border-zinc-800/80 bg-[#09090d] p-5 shadow-xl"
          >
            <div className="flex items-center justify-between">
              <h3 className="text-sm font-semibold text-white">
                Mount Encrypted Volume (Outer or Hidden)
              </h3>
              <button
                type="button"
                onClick={() => setShowMountPasses((v) => !v)}
                className="inline-flex items-center gap-1.5 text-xs text-zinc-400 hover:text-zinc-200"
              >
                {showMountPasses ? <EyeOff className="h-3.5 w-3.5" /> : <Eye className="h-3.5 w-3.5" />}
                {showMountPasses ? "Hide passphrases" : "Show passphrases"}
              </button>
            </div>

            <div className="grid gap-3 md:grid-cols-3">
              <div className="md:col-span-2">
                <label className="mb-1.5 block text-xs font-medium text-zinc-400">
                  Container File
                </label>
                <div className="flex gap-2">
                  <input
                    type="text"
                    value={mountPath}
                    onChange={(e) => setMountPath(e.target.value)}
                    placeholder="Select deniable container file..."
                    className="w-full rounded-xl border border-zinc-800/80 bg-black px-3.5 py-2.5 text-sm text-white focus:border-cyan-500 focus:outline-none"
                  />
                  <button
                    type="button"
                    onClick={() => void handleChooseMountPath()}
                    className="shrink-0 rounded-xl border border-zinc-800 bg-zinc-900 px-3.5 py-2 text-xs font-medium text-zinc-200 hover:border-cyan-400/50"
                  >
                    Browse...
                  </button>
                </div>
              </div>

              <div>
                <label className="mb-1.5 block text-xs font-medium text-zinc-400">
                  Windows Drive Letter (Optional)
                </label>
                <Select
                  value={driveLetter}
                  onChange={(e) => setDriveLetter(e.target.value)}
                  className="w-full rounded-xl border border-zinc-800/80 bg-black px-3.5 py-2.5 text-sm text-white focus:border-cyan-500 focus:outline-none"
                >
                  {DRIVE_LETTERS.map((drv) => (
                    <option key={drv || "none"} value={drv}>
                      {drv ? `${drv} (Explorer WebDAV)` : "In-App Browser Only"}
                    </option>
                  ))}
                </Select>
              </div>
            </div>

            <div className="grid gap-3 md:grid-cols-3">
              <div>
                <label className="mb-1.5 block text-xs font-medium text-zinc-400">
                  Volume Passphrase
                </label>
                <input
                  type={showMountPasses ? "text" : "password"}
                  value={mountPass}
                  onChange={(e) => setMountPass(e.target.value)}
                  placeholder="Enter Outer or Hidden passphrase..."
                  className="w-full rounded-xl border border-zinc-800/80 bg-black px-3.5 py-2.5 text-sm text-white focus:border-cyan-500 focus:outline-none"
                />
              </div>

              <div>
                <label className="mb-1.5 block text-xs font-medium text-zinc-400">
                  Protect-Hidden Passphrase (optional)
                </label>
                <input
                  type={showMountPasses ? "text" : "password"}
                  value={protectHiddenPass}
                  onChange={(e) => setProtectHiddenPass(e.target.value)}
                  placeholder="Protects Hidden when mounting Outer..."
                  className="w-full rounded-xl border border-zinc-800/80 bg-black px-3.5 py-2.5 text-sm text-white focus:border-indigo-400 focus:outline-none"
                />
              </div>

              <div>
                <label className="mb-1.5 block text-xs font-medium text-zinc-400">
                  Auto-Dismount on Inactivity
                </label>
                <Select
                  value={autoDismountMinutes}
                  onChange={(e) => setAutoDismountMinutes(Number(e.target.value))}
                  className="w-full rounded-xl border border-zinc-800/80 bg-black px-3.5 py-2.5 text-sm text-white focus:border-cyan-500 focus:outline-none"
                >
                  <option value={0}>Manual only (Never)</option>
                  <option value={5}>After 5 minutes idle</option>
                  <option value={15}>After 15 minutes idle</option>
                  <option value={30}>After 30 minutes idle</option>
                  <option value={60}>After 60 minutes idle</option>
                </Select>
              </div>
            </div>

            <div className="flex justify-end">
              <button
                type="submit"
                disabled={busy}
                className="inline-flex items-center gap-2 rounded-xl bg-linear-to-r from-cyan-400 to-indigo-500 px-5 py-2.5 text-xs font-semibold text-black hover:brightness-110 disabled:opacity-40"
              >
                {busy ? <Loader2 className="h-4 w-4 animate-spin" /> : <Unlock className="h-4 w-4" />}
                Mount Virtual Disk
              </button>
            </div>
          </form>

          {/* Mounted Volumes */}
          {mounts.length > 0 && (
            <section className="space-y-3">
              <h3 className="text-xs font-semibold uppercase tracking-wider text-zinc-400">
                Active Mounted Volumes ({mounts.length})
              </h3>
              <div className="grid gap-3 md:grid-cols-2">
                {mounts.map((m) => {
                  const isActive = m.mountId === activeMountId;
                  const pct = m.writableBytes > 0 ? Math.min(100, Math.round((m.usedBytes / m.writableBytes) * 100)) : 0;
                  return (
                    <div
                      key={m.mountId}
                      onClick={() => {
                        setActiveMountId(m.mountId);
                        void loadDir(m.mountId, "/");
                      }}
                      className={`cursor-pointer space-y-2.5 rounded-2xl border p-4 transition ${
                        isActive
                          ? "border-cyan-500/50 bg-[#0b1018]"
                          : "border-zinc-800/80 bg-[#09090d] hover:border-zinc-700"
                      }`}
                    >
                      <div className="flex items-start justify-between gap-2">
                        <div className="min-w-0">
                          <div className="flex flex-wrap items-center gap-1.5">
                            <span
                              className={`rounded-full px-2 py-0.5 text-[10px] font-semibold uppercase ${
                                m.kind === "hidden"
                                  ? "border border-indigo-500/40 bg-indigo-500/15 text-indigo-300"
                                  : "border border-cyan-500/40 bg-cyan-500/15 text-cyan-300"
                              }`}
                            >
                              {m.kind === "hidden" ? "Hidden Volume" : "Outer Volume"}
                            </span>
                            <span className="rounded-full border border-zinc-700 bg-zinc-900 px-2 py-0.5 text-[10px] font-medium text-zinc-300">
                              {m.cipher === "Aes256Gcm" ? "AES-256-GCM" : "XChaCha20-Poly1305"}
                            </span>
                            {m.protectHidden && (
                              <span className="inline-flex items-center gap-1 rounded-full border border-emerald-500/35 bg-emerald-500/10 px-2 py-0.5 text-[10px] font-semibold text-emerald-300">
                                <ShieldCheck className="h-3 w-3" />
                                Hidden Protected
                              </span>
                            )}
                            {m.explorerMounted && m.driveLetter && (
                              <span className="rounded-full border border-zinc-700 bg-zinc-900 px-2 py-0.5 font-mono text-[10px] text-zinc-200">
                                Drive {m.driveLetter}
                              </span>
                            )}
                            {m.autoDismountMinutes && (
                              <span className="inline-flex items-center gap-1 rounded-full border border-amber-500/35 bg-amber-500/10 px-2 py-0.5 text-[10px] font-semibold text-amber-300">
                                <Clock className="h-3 w-3" />
                                Auto {m.autoDismountMinutes}m
                              </span>
                            )}
                          </div>
                          {m.label && (
                            <p className="mt-1.5 text-sm font-semibold text-white">
                              {m.label}
                            </p>
                          )}
                          <p className="mt-0.5 truncate font-mono text-xs text-zinc-400">
                            {m.containerPath}
                          </p>
                        </div>
                        <button
                          type="button"
                          onClick={(e) => {
                            e.stopPropagation();
                            void handleDismount(m.mountId);
                          }}
                          className="shrink-0 rounded-lg border border-rose-500/30 bg-rose-500/10 px-2.5 py-1 text-[11px] font-semibold text-rose-300 hover:bg-rose-500/20"
                        >
                          Dismount
                        </button>
                      </div>

                      <div className="space-y-1">
                        <div className="flex justify-between text-[11px] text-zinc-400">
                          <span>Used: {formatBytes(m.usedBytes)}</span>
                          <span>Limit: {formatBytes(m.writableBytes)} ({pct}%)</span>
                        </div>
                        <div className="h-1.5 overflow-hidden rounded-full bg-zinc-800">
                          <div
                            className="h-full bg-linear-to-r from-cyan-400 to-indigo-500"
                            style={{ width: `${pct}%` }}
                          />
                        </div>
                      </div>

                      {m.mountNote && (
                        <p className="text-[11px] text-amber-300/90">{m.mountNote}</p>
                      )}
                    </div>
                  );
                })}
              </div>
            </section>
          )}

          {/* In-App Virtual Disk Browser */}
          {activeMount && (
            <section className="space-y-4 rounded-2xl border border-zinc-800/80 bg-[#09090d] p-5 shadow-xl">
              <div className="flex flex-wrap items-center justify-between gap-3">
                <div className="flex items-center gap-2">
                  <button
                    type="button"
                    disabled={currentDir === "/"}
                    onClick={goUpDir}
                    className="rounded-lg border border-zinc-800 bg-zinc-900 p-1.5 text-zinc-300 hover:border-cyan-400/50 disabled:opacity-40"
                    title="Parent folder"
                  >
                    <ArrowUp className="h-4 w-4" />
                  </button>
                  <span className="font-mono text-xs text-cyan-300">
                    {activeMount.kind === "hidden" ? "hidden:" : "outer:"}
                    {currentDir}
                  </span>
                </div>

                <div className="flex flex-wrap items-center gap-2">
                  <div className="flex items-center gap-1.5">
                    <input
                      type="text"
                      value={newFolderName}
                      onChange={(e) => setNewFolderName(e.target.value)}
                      placeholder="New folder..."
                      className="w-36 rounded-lg border border-zinc-800 bg-black px-2.5 py-1.5 text-xs text-white focus:border-cyan-500 focus:outline-none"
                    />
                    <button
                      type="button"
                      disabled={busy || !newFolderName.trim()}
                      onClick={() => void handleCreateFolder()}
                      className="inline-flex items-center gap-1 rounded-lg border border-zinc-800 bg-zinc-900 px-2.5 py-1.5 text-xs text-zinc-200 hover:border-cyan-400/50 disabled:opacity-40"
                    >
                      <FolderPlus className="h-3.5 w-3.5" />
                      Create
                    </button>
                  </div>
                  <button
                    type="button"
                    disabled={busy}
                    onClick={() => void handleUploadFiles()}
                    className="inline-flex items-center gap-1.5 rounded-lg border border-cyan-500/40 bg-cyan-500/10 px-3 py-1.5 text-xs font-semibold text-cyan-300 hover:bg-cyan-500/20 disabled:opacity-40"
                  >
                    <Upload className="h-3.5 w-3.5" />
                    Add File(s)
                  </button>
                  <button
                    type="button"
                    disabled={busy}
                    onClick={() => void handleUploadFolder()}
                    className="inline-flex items-center gap-1.5 rounded-lg border border-indigo-500/40 bg-indigo-500/10 px-3 py-1.5 text-xs font-semibold text-indigo-300 hover:bg-indigo-500/20 disabled:opacity-40"
                  >
                    <FolderPlus className="h-3.5 w-3.5" />
                    Add Folder
                  </button>
                  <button
                    type="button"
                    disabled={busy}
                    onClick={() => void loadDir(activeMount.mountId, currentDir)}
                    className="rounded-lg border border-zinc-800 bg-zinc-900 p-1.5 text-zinc-300 hover:border-cyan-400/50"
                    title="Refresh"
                  >
                    <RefreshCw className="h-3.5 w-3.5" />
                  </button>
                </div>
              </div>

              {entries.length === 0 ? (
                <div className="rounded-xl border border-dashed border-zinc-800 p-8 text-center text-xs text-zinc-500">
                  This folder is empty. Add files or create folders above, or open{" "}
                  {activeMount.explorerMounted && activeMount.driveLetter
                    ? activeMount.driveLetter
                    : "via WebDAV"}{" "}
                  in Windows Explorer.
                </div>
              ) : (
                <div className="divide-y divide-zinc-800/70 rounded-xl border border-zinc-800/80 bg-black/50">
                  {entries.map((entry) => (
                    <div
                      key={entry.path}
                      className="flex items-center justify-between gap-3 px-4 py-2.5 text-xs"
                    >
                      {renamingPath === entry.path ? (
                        <form
                          onSubmit={(e) => {
                            e.preventDefault();
                            void handleConfirmRename(entry);
                          }}
                          className="flex min-w-0 flex-1 items-center gap-2"
                        >
                          <input
                            type="text"
                            autoFocus
                            value={renameValue}
                            onChange={(e) => setRenameValue(e.target.value)}
                            onKeyDown={(e) => {
                              if (e.key === "Escape") setRenamingPath(null);
                            }}
                            className="w-full max-w-xs rounded-lg border border-cyan-500/50 bg-black px-2.5 py-1 text-xs text-white focus:outline-none"
                          />
                          <button
                            type="submit"
                            className="rounded-lg bg-cyan-500/20 px-2.5 py-1 text-[11px] font-semibold text-cyan-300 hover:bg-cyan-500/30"
                          >
                            Save
                          </button>
                          <button
                            type="button"
                            onClick={() => setRenamingPath(null)}
                            className="rounded-lg bg-zinc-800 px-2 py-1 text-[11px] text-zinc-300 hover:bg-zinc-700"
                          >
                            Cancel
                          </button>
                        </form>
                      ) : (
                        <button
                          type="button"
                          onClick={() => {
                            if (entry.isDir) {
                              void loadDir(activeMount.mountId, entry.path);
                            }
                          }}
                          className={`flex min-w-0 flex-1 items-center gap-2.5 text-left ${
                            entry.isDir
                              ? "cursor-pointer font-semibold text-cyan-300 hover:underline"
                              : "cursor-default text-zinc-200"
                          }`}
                        >
                          {entry.isDir ? (
                            <Folder className="h-4 w-4 shrink-0 text-cyan-400" />
                          ) : (
                            <FileIcon className="h-4 w-4 shrink-0 text-zinc-400" />
                          )}
                          <span className="truncate">{entry.name}</span>
                        </button>
                      )}

                      <span className="shrink-0 font-mono text-[11px] text-zinc-500">
                        {entry.isDir ? "Folder" : formatBytes(entry.size)}
                      </span>

                      <div className="flex shrink-0 items-center gap-1.5">
                        {!entry.isDir && (
                          <button
                            type="button"
                            onClick={() => void handleExtractFile(entry)}
                            className="inline-flex items-center gap-1 rounded-lg border border-zinc-800 bg-zinc-900 px-2.5 py-1 text-[11px] text-zinc-200 hover:border-cyan-400/50"
                          >
                            <Download className="h-3 w-3" />
                            Extract
                          </button>
                        )}
                        <button
                          type="button"
                          onClick={() => {
                            setRenamingPath(entry.path);
                            setRenameValue(entry.name);
                          }}
                          className="inline-flex items-center rounded-lg border border-zinc-800 bg-zinc-900 p-1.5 text-zinc-300 hover:border-cyan-400/50"
                          title="Rename"
                        >
                          <Pencil className="h-3.5 w-3.5" />
                        </button>
                        <button
                          type="button"
                          onClick={() => void handleDeleteEntry(entry)}
                          className="inline-flex items-center rounded-lg border border-rose-500/30 bg-rose-500/10 p-1.5 text-rose-300 hover:bg-rose-500/20"
                          title="Delete"
                        >
                          <Trash2 className="h-3.5 w-3.5" />
                        </button>
                      </div>
                    </div>
                  ))}
                </div>
              )}
            </section>
          )}
        </>
      )}
    </div>
  );
}
