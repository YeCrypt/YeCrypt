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

const brand = JSON.parse(fs.readFileSync(sourceBrandPath, "utf8"));
const rootBrandPath = path.join(rootDir, "brand.json");
if (path.resolve(sourceBrandPath) !== path.resolve(rootBrandPath)) {
  fs.writeFileSync(rootBrandPath, JSON.stringify(brand, null, 2) + "\n", "utf8");
}

// 1. Update src-tauri/tauri.conf.json
const tauriConfPath = path.join(rootDir, "src-tauri", "tauri.conf.json");
const tauriConf = JSON.parse(fs.readFileSync(tauriConfPath, "utf8"));
if (brand.productName) tauriConf.productName = brand.productName;
if (brand.version) tauriConf.version = brand.version;
if (brand.identifier) tauriConf.identifier = brand.identifier;
if (tauriConf.app?.windows?.[0] && brand.productName) {
  tauriConf.app.windows[0].title = brand.productName;
}
if (tauriConf.bundle) {
  if (brand.publisher) tauriConf.bundle.publisher = brand.publisher;
  if (brand.copyright) tauriConf.bundle.copyright = brand.copyright;
}
fs.writeFileSync(tauriConfPath, JSON.stringify(tauriConf, null, 2) + "\n", "utf8");

// 2. Update index.html <title>
const indexPath = path.join(rootDir, "index.html");
let indexHtml = fs.readFileSync(indexPath, "utf8");
if (brand.productName) {
  indexHtml = indexHtml.replace(
    /<title>.*?<\/title>/i,
    `<title>${brand.productName}</title>`
  );
  fs.writeFileSync(indexPath, indexHtml, "utf8");
}

// 3. Copy custom assets if provided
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
copyIfDifferent(brand.tauriIconPng, "src-tauri/icons/icon.png");
copyIfDifferent(brand.tauriIconIco, "src-tauri/icons/icon.ico");

console.log(
  `Applied White-Label brand "${brand.productName}" (${brand.identifier}) to tauri.conf.json, index.html, and brand.json.`
);
