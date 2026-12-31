import { useState } from "react";
import { invoke } from "@tauri-apps/api/core";
import { FolderOpen, Image, Lock, Palette, RefreshCw } from "lucide-react";
import {
  applyInstalledThemePayload,
  useBrand,
  type BrandColors,
} from "../lib/brand";

const COLOR_SWATCHES: { key: keyof BrandColors; label: string }[] = [
  { key: "bgPrimary", label: "Main Background" },
  { key: "bgSurface", label: "Card Surface" },
  { key: "bgSidebar", label: "Sidebar" },
  { key: "bgInput", label: "Input" },
  { key: "borderColor", label: "Border" },
  { key: "textPrimary", label: "Primary Text" },
  { key: "textMuted", label: "Muted Text" },
  { key: "accentHex", label: "Primary Accent" },
  { key: "secondaryHex", label: "Secondary Accent" },
  { key: "successHex", label: "Success" },
  { key: "warningHex", label: "Warning" },
  { key: "dangerHex", label: "Danger" },
];

export function AppearanceCard() {
  const brand = useBrand();
  const [syncing, setSyncing] = useState(false);
  const [portalUrl, setPortalUrl] = useState("");
  const [msg, setMsg] = useState<string | null>(null);
  const [err, setErr] = useState<string | null>(null);

  const handleSync = async () => {
    setSyncing(true);
    setMsg(null);
    setErr(null);
    try {
      const res = await invoke<{
        themeDir: string | null;
        colors: Partial<BrandColors>;
        logoPath: string;
        iconPath: string;
        logoDataUrl: string | null;
        iconDataUrl: string | null;
      } | null>("sync_corporate_theme", {
        portalUrl: portalUrl.trim() || null,
      });
      if (res) {
        applyInstalledThemePayload(res);
        setMsg(`Synced corporate theme from Admin Dashboard into ${res.themeDir}.`);
      } else {
        setMsg("No corporate theme URL configured on this license.");
      }
    } catch (e) {
      setErr(String(e));
    } finally {
      setSyncing(false);
    }
  };

  return (
    <div className="space-y-6">
      <div className="flex flex-wrap items-start justify-between gap-3 rounded-2xl border border-amber-500/30 bg-amber-500/5 p-4">
        <div className="flex items-start gap-3">
          <Lock className="mt-0.5 h-4 w-4 shrink-0 text-amber-400" />
          <div>
            <h3 className="text-sm font-semibold text-white">
              Corporate Managed Appearance (Read-Only)
            </h3>
            <p className="mt-0.5 text-xs text-zinc-400">
              Logo, sidebar icon, and theme colors are controlled exclusively by your{" "}
              <strong className="text-zinc-200">Corporate Admin Dashboard</strong> and downloaded
              automatically when activating your corporate license. The Windows taskbar icon
              remains unchanged.
            </p>
          </div>
        </div>
      </div>

      {err && (
        <div className="rounded-xl border border-rose-500/40 bg-rose-500/10 px-4 py-3 text-xs text-rose-200">
          {err}
        </div>
      )}
      {msg && (
        <div className="rounded-xl border border-emerald-500/40 bg-emerald-500/10 px-4 py-3 text-xs text-emerald-200">
          {msg}
        </div>
      )}

      {brand.themeDir && (
        <div className="flex items-center gap-2 rounded-xl border border-zinc-800/80 bg-[#09090d] px-4 py-2.5 text-xs text-zinc-300">
          <FolderOpen className="h-4 w-4 shrink-0 text-cyan-400" />
          <span className="truncate font-mono text-[11px]">
            Installed corporate theme folder: {brand.themeDir}
          </span>
        </div>
      )}

      {/* Sync from Corporate Dashboard */}
      <section className="space-y-3 rounded-2xl border border-zinc-800/80 bg-[#09090d] p-5">
        <p className="text-xs font-semibold text-zinc-200">
          Sync Latest Branding from Corporate Admin Dashboard
        </p>
        <div className="flex flex-wrap gap-2">
          <input
            type="url"
            value={portalUrl}
            onChange={(e) => setPortalUrl(e.target.value)}
            placeholder="Optional Corporate Dashboard URL (uses license URL if empty)..."
            className="min-w-64 flex-1 rounded-xl border border-zinc-800 bg-black px-3 py-2 text-xs text-white focus:border-cyan-500 focus:outline-none"
          />
          <button
            type="button"
            disabled={syncing}
            onClick={() => void handleSync()}
            className="inline-flex items-center gap-1.5 rounded-xl border border-cyan-500/40 bg-cyan-500/15 px-4 py-2 text-xs font-semibold text-cyan-200 hover:bg-cyan-500/25 disabled:opacity-40"
          >
            <RefreshCw className={`h-3.5 w-3.5 ${syncing ? "animate-spin" : ""}`} />
            {syncing ? "Syncing..." : "Sync Corporate Theme"}
          </button>
        </div>
      </section>

      {/* Active Logos Preview */}
      <section className="space-y-4 rounded-2xl border border-zinc-800/80 bg-[#09090d] p-5">
        <div className="flex items-center gap-2">
          <Image className="h-4 w-4 text-cyan-400" />
          <h3 className="text-sm font-semibold text-white">Active Logos</h3>
        </div>
        <div className="grid gap-4 md:grid-cols-2">
          <div className="space-y-2 rounded-xl border border-zinc-800/70 bg-black/50 p-4">
            <span className="text-xs font-semibold text-zinc-300">Main Logo</span>
            <div className="flex h-16 items-center justify-center rounded-lg border border-zinc-800/60 bg-[#070709] p-2">
              <img src={brand.logoSrc} alt="Main Logo" className="max-h-12 object-contain" />
            </div>
          </div>
          <div className="space-y-2 rounded-xl border border-zinc-800/70 bg-black/50 p-4">
            <span className="text-xs font-semibold text-zinc-300">Sidebar Icon</span>
            <div className="flex h-16 items-center justify-center rounded-lg border border-zinc-800/60 bg-[#070709] p-2">
              <img src={brand.iconSrc} alt="Sidebar Icon" className="h-10 w-10 object-contain" />
            </div>
          </div>
        </div>
      </section>

      {/* Active Theme Colors Preview */}
      <section className="space-y-4 rounded-2xl border border-zinc-800/80 bg-[#09090d] p-5">
        <div className="flex items-center gap-2">
          <Palette className="h-4 w-4 text-cyan-400" />
          <h3 className="text-sm font-semibold text-white">Active Theme Palette</h3>
        </div>
        <div className="grid gap-3 sm:grid-cols-2 lg:grid-cols-3">
          {COLOR_SWATCHES.map((s) => (
            <div
              key={s.key}
              className="flex items-center justify-between gap-3 rounded-xl border border-zinc-800/70 bg-black/50 px-3 py-2"
            >
              <span className="text-xs text-zinc-300">{s.label}</span>
              <div className="flex items-center gap-2">
                <span
                  className="h-4 w-4 rounded border border-zinc-700"
                  style={{ backgroundColor: brand.colors[s.key] }}
                />
                <span className="font-mono text-[11px] text-zinc-400">
                  {brand.colors[s.key]}
                </span>
              </div>
            </div>
          ))}
        </div>
      </section>
    </div>
  );
}
