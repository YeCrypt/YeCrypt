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
}

export const BRAND: BrandConfig = brandConfig;

export function applyBrandTheme(): void {
  if (typeof document === "undefined") return;
  const root = document.documentElement;
  const c = BRAND.colors;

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
}
