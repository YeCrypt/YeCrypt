import { useEffect, useState } from "react";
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
  colors: BrandColors;
  logoPath: string;
  iconPath: string;
  logoSrc: string;
  iconSrc: string;
}

const OVERRIDE_KEY = "yecrypt_appearance_override";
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
  ...brandConfig,
  logoSrc: resolveBrandAsset(brandConfig.logoPath, "yecrypt-logo.png"),
  iconSrc: resolveBrandAsset(brandConfig.iconPath, "yecrypt-icon.png"),
};

export function getActiveBrand(): BrandConfig {
  if (typeof localStorage === "undefined") return DEFAULT_BRAND;
  try {
    const raw = localStorage.getItem(OVERRIDE_KEY);
    if (!raw) return DEFAULT_BRAND;
    const parsed = JSON.parse(raw) as Partial<BrandConfig>;
    const colors: BrandColors = {
      ...DEFAULT_BRAND.colors,
      ...(parsed.colors ?? {}),
    };
    const logoPath = parsed.logoPath ?? DEFAULT_BRAND.logoPath;
    const iconPath = parsed.iconPath ?? DEFAULT_BRAND.iconPath;
    return {
      colors,
      logoPath,
      iconPath,
      logoSrc: resolveBrandAsset(logoPath, "yecrypt-logo.png"),
      iconSrc: resolveBrandAsset(iconPath, "yecrypt-icon.png"),
    };
  } catch {
    return DEFAULT_BRAND;
  }
}

export const BRAND: BrandConfig = getActiveBrand();

export function applyBrandTheme(override?: BrandConfig): void {
  if (typeof document === "undefined") return;
  const active = override ?? getActiveBrand();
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

export function saveBrandOverride(colors: BrandColors, logoPath: string, iconPath: string): BrandConfig {
  const payload = { colors, logoPath, iconPath };
  localStorage.setItem(OVERRIDE_KEY, JSON.stringify(payload));
  const next = getActiveBrand();
  applyBrandTheme(next);
  window.dispatchEvent(new Event(BRAND_EVENT));
  return next;
}

export function resetBrandOverride(): BrandConfig {
  localStorage.removeItem(OVERRIDE_KEY);
  applyBrandTheme(DEFAULT_BRAND);
  window.dispatchEvent(new Event(BRAND_EVENT));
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
