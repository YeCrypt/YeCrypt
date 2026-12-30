import brandConfig from "../../brand.json";

export interface BrandConfig {
  productName: string;
  version: string;
  identifier: string;
  publisher: string;
  copyright: string;
  tagline: string;
  accentHex: string;
  secondaryHex: string;
  supportUrl: string;
  docsUrl: string;
  supportEmail: string;
}

export const BRAND: BrandConfig = brandConfig;

export function applyBrandTheme(): void {
  if (typeof document === "undefined") return;
  const root = document.documentElement;
  root.style.setProperty("--brand-accent", BRAND.accentHex);
  root.style.setProperty("--brand-secondary", BRAND.secondaryHex);
  if (BRAND.productName) {
    document.title = BRAND.productName;
  }
}
