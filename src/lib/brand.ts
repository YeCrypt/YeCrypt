import { useEffect, useState } from "react";
import { invoke } from "@tauri-apps/api/core";
import brandConfig from "../../brand.json";

export interface BrandColors {
  bgPrimary: string;
  bgSurface: string;
  bgSidebar: string;
  bgInput: string;
  borderColor: string;
  textPrimary: string;
  textMuted: string;
  accentHex: string;
  secondaryHex: string;
  successHex: string;
  warningHex: string;
  dangerHex: string;
}

export interface BrandConfig {
  themeDir?: string | null;
  colors: BrandColors;
  logoPath: string;
  iconPath: string;
  logoSrc: string;
  iconSrc: string;
}

const BRAND_EVENT = "yecrypt:brand-changed";

const bundledAssets = import.meta.glob<string>("../assets/*", {
  eager: true,
  import: "default",
});

function resolveBrandAsset(configuredPath: string, fallbackFile: string): string {
  if (/^(https?:|data:|\/)/i.test(configuredPath)) {
    return configuredPath;
  }
  const normalized = configuredPath.replace(/\\/g, "/");
  const fileName = normalized.split("/").pop() ?? fallbackFile;
  const directKey = `../assets/${fileName}`;
  if (bundledAssets[directKey]) {
    return bundledAssets[directKey];
  }
  return bundledAssets[`../assets/${fallbackFile}`] ?? configuredPath;
}

export const DEFAULT_BRAND: BrandConfig = {
  themeDir: null,
  ...brandConfig,
  logoSrc: resolveBrandAsset(brandConfig.logoPath, "yecrypt-logo.png"),
  iconSrc: resolveBrandAsset(brandConfig.iconPath, "yecrypt-icon.png"),
};

let currentBrand: BrandConfig = DEFAULT_BRAND;

export function getActiveBrand(): BrandConfig {
  return currentBrand;
}

export const BRAND: BrandConfig = DEFAULT_BRAND;

export function applyBrandTheme(override?: BrandConfig): void {
  const active = override ?? currentBrand;
  currentBrand = active;
  if (typeof document === "undefined") return;
  const root = document.documentElement;
  const c = active.colors;

  root.style.setProperty("--brand-bg-primary", c.bgPrimary);
  root.style.setProperty("--brand-bg-surface", c.bgSurface);
  root.style.setProperty("--brand-bg-sidebar", c.bgSidebar);
  root.style.setProperty("--brand-bg-input", c.bgInput);
  root.style.setProperty("--brand-border", c.borderColor);
  root.style.setProperty("--brand-text-primary", c.textPrimary);
  root.style.setProperty("--brand-text-muted", c.textMuted);
  root.style.setProperty("--brand-accent", c.accentHex);
  root.style.setProperty("--brand-secondary", c.secondaryHex);
  root.style.setProperty("--brand-success", c.successHex);
  root.style.setProperty("--brand-warning", c.warningHex);
  root.style.setProperty("--brand-danger", c.dangerHex);

  root.style.setProperty("--color-cyan-400", c.accentHex);
  root.style.setProperty("--color-cyan-500", c.accentHex);
  root.style.setProperty("--color-indigo-500", c.secondaryHex);
  root.style.setProperty("--color-emerald-400", c.successHex);
  root.style.setProperty("--color-emerald-500", c.successHex);
  root.style.setProperty("--color-amber-400", c.warningHex);
  root.style.setProperty("--color-amber-500", c.warningHex);
  root.style.setProperty("--color-rose-400", c.dangerHex);
  root.style.setProperty("--color-rose-500", c.dangerHex);
  root.style.setProperty("--color-zinc-800", c.borderColor);
  root.style.setProperty("--color-zinc-400", c.textMuted);
}

export function applyInstalledThemePayload(payload: {
  themeDir?: string | null;
  colors?: Partial<BrandColors>;
  logoPath?: string;
  iconPath?: string;
  logoDataUrl?: string | null;
  iconDataUrl?: string | null;
}): BrandConfig {
  const colors: BrandColors = {
    ...DEFAULT_BRAND.colors,
    ...(payload.colors ?? {}),
  };
  const logoPath = payload.logoPath ?? DEFAULT_BRAND.logoPath;
  const iconPath = payload.iconPath ?? DEFAULT_BRAND.iconPath;
  const next: BrandConfig = {
    themeDir: payload.themeDir ?? null,
    colors,
    logoPath,
    iconPath,
    logoSrc: payload.logoDataUrl ?? resolveBrandAsset(logoPath, "yecrypt-logo.png"),
    iconSrc: payload.iconDataUrl ?? resolveBrandAsset(iconPath, "yecrypt-icon.png"),
  };
  applyBrandTheme(next);
  if (typeof window !== "undefined") {
    window.dispatchEvent(new Event(BRAND_EVENT));
  }
  return next;
}

export async function initBrandThemeFromDisk(): Promise<void> {
  applyBrandTheme(DEFAULT_BRAND);
  try {
    const installed = await invoke<{
      themeDir: string | null;
      colors: Partial<BrandColors>;
      logoPath: string;
      iconPath: string;
      logoDataUrl: string | null;
      iconDataUrl: string | null;
    } | null>("get_installed_theme");
    if (installed) {
      applyInstalledThemePayload(installed);
    }
  } catch {
    // Fallback silently to default brand.json when running outside Tauri
  }
}

export function resetToDefaultBrand(): BrandConfig {
  applyBrandTheme(DEFAULT_BRAND);
  if (typeof window !== "undefined") {
    window.dispatchEvent(new Event(BRAND_EVENT));
  }
  return DEFAULT_BRAND;
}

export function useBrand(): BrandConfig {
  const [brand, setBrand] = useState<BrandConfig>(() => getActiveBrand());
  useEffect(() => {
    const onChange = () => setBrand(getActiveBrand());
    window.addEventListener(BRAND_EVENT, onChange);
    return () => window.removeEventListener(BRAND_EVENT, onChange);
  }, []);
  return brand;
}
