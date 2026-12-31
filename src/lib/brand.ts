import brandConfig from "../../brand.json";

export interface BrandConfig {
  accentHex: string;
  secondaryHex: string;
}

export const BRAND: BrandConfig = brandConfig;

export function applyBrandTheme(): void {
  if (typeof document === "undefined") return;
  const root = document.documentElement;
  root.style.setProperty("--brand-accent", BRAND.accentHex);
  root.style.setProperty("--brand-secondary", BRAND.secondaryHex);
}
