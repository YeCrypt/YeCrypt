import { useState } from "react";
import { invoke } from "@tauri-apps/api/core";
import { open, save } from "@tauri-apps/plugin-dialog";
import { CheckCircle2, Download, FolderOpen, Image, Palette, RotateCcw, Upload } from "lucide-react";
import {
  applyInstalledThemePayload,
  DEFAULT_BRAND,
  getActiveBrand,
  resetToDefaultBrand,
  type BrandColors,
} from "../lib/brand";

const COLOR_FIELDS: { key: keyof BrandColors; label: string; group: string }[] = [
  { key: "bgPrimary", label: "Main Background", group: "Surfaces" },
  { key: "bgSurface", label: "Card Surface", group: "Surfaces" },
  { key: "bgSidebar", label: "Sidebar Background", group: "Surfaces" },
  { key: "bgInput", label: "Input Background", group: "Surfaces" },
  { key: "borderColor", label: "Border Color", group: "Surfaces" },
  { key: "textPrimary", label: "Primary Text", group: "Typography" },
  { key: "textMuted", label: "Muted Text", group: "Typography" },
  { key: "accentHex", label: "Primary Accent", group: "Accents & Status" },
  { key: "secondaryHex", label: "Secondary Accent", group: "Accents & Status" },
  { key: "successHex", label: "Success", group: "Accents & Status" },
  { key: "warningHex", label: "Warning", group: "Accents & Status" },
  { key: "dangerHex", label: "Danger / Alert", group: "Accents & Status" },
];

const PRESETS: { name: string; colors: Partial<BrandColors> }[] = [
  { name: "YeCrypt Cyan (Default)", colors: DEFAULT_BRAND.colors },
  {
    name: "Emerald Matrix",
    colors: {
      accentHex: "#10b981",
      secondaryHex: "#06b6d4",
      bgPrimary: "#020503",
      bgSurface: "#07100b",
      bgSidebar: "#040a07",
    },
  },
  {
    name: "Amber Gold",
    colors: {
      accentHex: "#f59e0b",
      secondaryHex: "#eab308",
      bgPrimary: "#060502",
      bgSurface: "#100d07",
      bgSidebar: "#0a0804",
    },
  },
  {
    name: "Crimson Ops",
    colors: {
      accentHex: "#f43f5e",
      secondaryHex: "#a855f7",
      bgPrimary: "#060203",
      bgSurface: "#11070a",
      bgSidebar: "#0b0406",
    },
  },
];

export function AppearanceCard() {
  const active = getActiveBrand();
  const [themeDir, setThemeDir] = useState<string | null>(active.themeDir ?? null);
  const [colors, setColors] = useState<BrandColors>(active.colors);
  const [logoPreview, setLogoPreview] = useState(active.logoSrc);
  const [iconPreview, setIconPreview] = useState(active.iconSrc);
  const [logoUploadData, setLogoUploadData] = useState<string | null>(null);
  const [iconUploadData, setIconUploadData] = useState<string | null>(null);
  const [savedMsg, setSavedMsg] = useState<string | null>(null);

  const toDataUrl = async (src: string): Promise<string | null> => {
    if (!src) return null;
    if (src.startsWith("data:")) return src;
    try {
      const resp = await fetch(src);
      const blob = await resp.blob();
      return await new Promise<string>((resolve, reject) => {
        const reader = new FileReader();
        reader.onload = () => resolve(String(reader.result ?? ""));
        reader.onerror = () => reject(new Error("Failed to read asset"));
        reader.readAsDataURL(blob);
      });
    } catch {
      return null;
    }
  };

  const handleApply = async () => {
    const installed = await invoke<{
      themeDir: string | null;
      colors: Partial<BrandColors>;
      logoPath: string;
      iconPath: string;
      logoDataUrl: string | null;
      iconDataUrl: string | null;
    }>("save_installed_theme", {
      colorsJson: JSON.stringify(colors),
      logoDataUrl: logoUploadData,
      iconDataUrl: iconUploadData,
    });
    const next = applyInstalledThemePayload(installed);
    setThemeDir(next.themeDir ?? null);
    setLogoPreview(next.logoSrc);
    setIconPreview(next.iconSrc);
    setLogoUploadData(null);
    setIconUploadData(null);
    setSavedMsg(`Theme saved to ${installed.themeDir} & applied.`);
    setTimeout(() => setSavedMsg(null), 4000);
  };

  const handleReset = async () => {
    await invoke("reset_installed_theme");
    const def = resetToDefaultBrand();
    setThemeDir(null);
    setColors(def.colors);
    setLogoPreview(def.logoSrc);
    setIconPreview(def.iconSrc);
    setLogoUploadData(null);
    setIconUploadData(null);
    setSavedMsg("Removed installed theme folder and restored default brand.json.");
    setTimeout(() => setSavedMsg(null), 4000);
  };

  const handleImageUpload = (file: File | undefined, target: "logo" | "icon") => {
    if (!file) return;
    const reader = new FileReader();
    reader.onload = () => {
      const dataUrl = String(reader.result ?? "");
      if (!dataUrl) return;
      if (target === "logo") {
        setLogoUploadData(dataUrl);
        setLogoPreview(dataUrl);
      } else {
        setIconUploadData(dataUrl);
        setIconPreview(dataUrl);
      }
    };
    reader.readAsDataURL(file);
  };

  const handleExportThemeBundle = async () => {
    const dest = await save({
      defaultPath: "yecrypt-theme-bundle.zip",
      filters: [{ name: "YeCrypt Theme Bundle (.zip)", extensions: ["zip"] }],
    });
    if (!dest) return;
    const [logoDataUrl, iconDataUrl] = await Promise.all([
      toDataUrl(logoPreview),
      toDataUrl(iconPreview),
    ]);
    await invoke<string>("export_theme_bundle", {
      destPath: dest,
      colorsJson: JSON.stringify(colors),
      logoDataUrl,
      iconDataUrl,
    });
    setSavedMsg(`Exported theme bundle (${dest}) with brand.json + images.`);
    setTimeout(() => setSavedMsg(null), 4000);
  };

  const handleImportThemeBundle = async () => {
    const sel = await open({
      directory: false,
      multiple: false,
      filters: [{ name: "Theme Bundle (.zip / brand.json)", extensions: ["zip", "json"] }],
    });
    if (!sel || Array.isArray(sel)) return;
    try {
      const res = await invoke<{
        themeDir: string | null;
        colors: Partial<BrandColors>;
        logoPath: string;
        iconPath: string;
        logoDataUrl: string | null;
        iconDataUrl: string | null;
      }>("import_theme_bundle", { bundlePath: sel });

      const applied = applyInstalledThemePayload(res);
      setThemeDir(applied.themeDir ?? null);
      setColors(applied.colors);
      setLogoPreview(applied.logoSrc);
      setIconPreview(applied.iconSrc);
      setLogoUploadData(null);
      setIconUploadData(null);
      setSavedMsg(`Installed theme into ${res.themeDir} & loaded from folder.`);
      setTimeout(() => setSavedMsg(null), 5000);
    } catch (err) {
      setSavedMsg(`Failed to import theme bundle: ${String(err)}`);
      setTimeout(() => setSavedMsg(null), 5000);
    }
  };

  return (
    <div className="space-y-6">
      {savedMsg && (
        <div className="flex items-center gap-2 rounded-xl border border-emerald-500/40 bg-emerald-500/10 px-4 py-3 text-xs text-emerald-200">
          <CheckCircle2 className="h-4 w-4 shrink-0 text-emerald-400" />
          <span>{savedMsg}</span>
        </div>
      )}

      {themeDir && (
        <div className="flex items-center gap-2 rounded-xl border border-zinc-800/80 bg-[#09090d] px-4 py-2.5 text-xs text-zinc-300">
          <FolderOpen className="h-4 w-4 shrink-0 text-cyan-400" />
          <span className="truncate font-mono text-[11px]">
            Active theme folder: {themeDir}
          </span>
        </div>
      )}

      {/* Logos */}
      <section className="space-y-4 rounded-2xl border border-zinc-800/80 bg-[#09090d] p-5">
        <div className="flex items-center gap-2">
          <Image className="h-4 w-4 text-cyan-400" />
          <h3 className="text-sm font-semibold text-white">Logos (UI &amp; Sidebar)</h3>
        </div>
        <p className="text-xs text-zinc-400">
          Customize the main logo and collapsed sidebar icon. The Windows taskbar icon remains
          unchanged.
        </p>

        <div className="grid gap-4 md:grid-cols-2">
          <div className="space-y-2.5 rounded-xl border border-zinc-800/70 bg-black/50 p-4">
            <div className="flex items-center justify-between">
              <span className="text-xs font-semibold text-zinc-200">Main Logo</span>
              <label className="inline-flex cursor-pointer items-center gap-1.5 rounded-lg border border-zinc-800 bg-zinc-900 px-2.5 py-1 text-[11px] text-zinc-200 hover:border-cyan-500/40">
                <Upload className="h-3 w-3 text-cyan-400" />
                Upload Image
                <input
                  type="file"
                  accept="image/*"
                  className="hidden"
                  onChange={(e) => handleImageUpload(e.target.files?.[0], "logo")}
                />
              </label>
            </div>
            <div className="flex h-16 items-center justify-center rounded-lg border border-zinc-800/60 bg-[#070709] p-2">
              <img src={logoPreview} alt="Logo Preview" className="max-h-12 object-contain" />
            </div>
          </div>

          <div className="space-y-2.5 rounded-xl border border-zinc-800/70 bg-black/50 p-4">
            <div className="flex items-center justify-between">
              <span className="text-xs font-semibold text-zinc-200">Collapsed Sidebar Icon</span>
              <label className="inline-flex cursor-pointer items-center gap-1.5 rounded-lg border border-zinc-800 bg-zinc-900 px-2.5 py-1 text-[11px] text-zinc-200 hover:border-cyan-500/40">
                <Upload className="h-3 w-3 text-cyan-400" />
                Upload Icon
                <input
                  type="file"
                  accept="image/*"
                  className="hidden"
                  onChange={(e) => handleImageUpload(e.target.files?.[0], "icon")}
                />
              </label>
            </div>
            <div className="flex h-16 items-center justify-center rounded-lg border border-zinc-800/60 bg-[#070709] p-2">
              <img src={iconPreview} alt="Icon Preview" className="h-10 w-10 object-contain" />
            </div>
          </div>
        </div>
      </section>

      {/* Theme Colors */}
      <section className="space-y-4 rounded-2xl border border-zinc-800/80 bg-[#09090d] p-5">
        <div className="flex flex-wrap items-center justify-between gap-2">
          <div className="flex items-center gap-2">
            <Palette className="h-4 w-4 text-cyan-400" />
            <h3 className="text-sm font-semibold text-white">Theme Colors (brand.json)</h3>
          </div>
          <div className="flex flex-wrap gap-1.5">
            {PRESETS.map((p) => (
              <button
                key={p.name}
                type="button"
                onClick={() => setColors((prev) => ({ ...prev, ...p.colors }))}
                className="rounded-lg border border-zinc-800 bg-zinc-900 px-2.5 py-1 text-[11px] text-zinc-300 hover:border-cyan-500/40 hover:text-white"
              >
                {p.name}
              </button>
            ))}
          </div>
        </div>

        <div className="grid gap-3 sm:grid-cols-2 lg:grid-cols-3">
          {COLOR_FIELDS.map((field) => (
            <div
              key={field.key}
              className="flex items-center justify-between gap-3 rounded-xl border border-zinc-800/70 bg-black/50 px-3 py-2.5"
            >
              <div className="min-w-0">
                <p className="truncate text-xs font-medium text-zinc-200">{field.label}</p>
                <p className="text-[10px] text-zinc-500">{field.group}</p>
              </div>
              <div className="flex shrink-0 items-center gap-2">
                <input
                  type="color"
                  value={colors[field.key]}
                  onChange={(e) =>
                    setColors((prev) => ({ ...prev, [field.key]: e.target.value }))
                  }
                  className="h-7 w-7 cursor-pointer rounded border border-zinc-700 bg-transparent p-0"
                />
                <input
                  type="text"
                  value={colors[field.key]}
                  onChange={(e) =>
                    setColors((prev) => ({ ...prev, [field.key]: e.target.value }))
                  }
                  className="w-20 rounded-lg border border-zinc-800 bg-black px-2 py-1 font-mono text-[11px] text-zinc-200 focus:border-cyan-500 focus:outline-none"
                />
              </div>
            </div>
          ))}
        </div>

        <div className="flex flex-wrap items-center justify-end gap-2 border-t border-zinc-800/60 pt-4">
          <button
            type="button"
            onClick={() => void handleReset()}
            className="inline-flex items-center gap-1.5 rounded-xl border border-zinc-800 bg-zinc-900 px-3.5 py-2 text-xs font-medium text-zinc-300 hover:border-rose-500/40 hover:text-rose-300"
          >
            <RotateCcw className="h-3.5 w-3.5" />
            Reset to Default
          </button>
          <button
            type="button"
            onClick={() => void handleImportThemeBundle()}
            className="inline-flex items-center gap-1.5 rounded-xl border border-zinc-800 bg-zinc-900 px-3.5 py-2 text-xs font-medium text-zinc-200 hover:border-cyan-500/40"
          >
            <Upload className="h-3.5 w-3.5 text-cyan-400" />
            Install Theme Bundle (.zip)
          </button>
          <button
            type="button"
            onClick={() => void handleExportThemeBundle()}
            className="inline-flex items-center gap-1.5 rounded-xl border border-zinc-800 bg-zinc-900 px-3.5 py-2 text-xs font-medium text-zinc-200 hover:border-cyan-500/40"
          >
            <Download className="h-3.5 w-3.5 text-cyan-400" />
            Export Theme Bundle (.zip)
          </button>
          <button
            type="button"
            onClick={() => void handleApply()}
            className="inline-flex items-center gap-1.5 rounded-xl bg-linear-to-r from-cyan-400 to-indigo-500 px-4 py-2 text-xs font-semibold text-black hover:brightness-110"
          >
            <CheckCircle2 className="h-3.5 w-3.5" />
            Save &amp; Apply Theme
          </button>
        </div>
      </section>
    </div>
  );
}
