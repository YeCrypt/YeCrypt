import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const rootDir = path.resolve(__dirname, "..");

const argPath = process.argv[2];
const sourceBrandPath = argPath
  ? path.resolve(process.cwd(), argPath)
  : path.join(rootDir, "brand.json");

if (!fs.existsSync(sourceBrandPath)) {
  console.error(`Brand config not found: ${sourceBrandPath}`);
  process.exit(1);
}

const raw = JSON.parse(fs.readFileSync(sourceBrandPath, "utf8"));
const brand = {
  accentHex: raw.accentHex || "#06b6d4",
  secondaryHex: raw.secondaryHex || "#6366f1",
  logoPath: raw.logoPath || "src/assets/yecrypt-logo.png",
  iconPath: raw.iconPath || "src/assets/yecrypt-icon.png",
};

const rootBrandPath = path.join(rootDir, "brand.json");
if (path.resolve(sourceBrandPath) !== path.resolve(rootBrandPath)) {
  fs.writeFileSync(rootBrandPath, JSON.stringify(brand, null, 2) + "\n", "utf8");
}

const copyIfDifferent = (srcRel, destRel) => {
  if (!srcRel) return;
  const src = path.resolve(rootDir, srcRel);
  const dest = path.resolve(rootDir, destRel);
  if (fs.existsSync(src) && path.resolve(src) !== path.resolve(dest)) {
    fs.copyFileSync(src, dest);
  }
};

copyIfDifferent(brand.logoPath, "src/assets/yecrypt-logo.png");
copyIfDifferent(brand.iconPath, "src/assets/yecrypt-icon.png");

console.log(
  `Applied White-Label theme colors (${brand.accentHex} / ${brand.secondaryHex}) and UI logos (taskbar icon preserved).`
);
