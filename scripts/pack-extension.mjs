// Packs browser-extension/ into yecrypt-extension.zip for the Chrome Web Store / Edge Add-ons.
// The manifest's `key` is removed: the stores reject it and assign their own extension ID, which
// you then add in YeCrypt (Settings → Browser Extension → Other extension IDs).
import { cpSync, mkdirSync, readdirSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { execFileSync } from "node:child_process";
import { dirname, join, resolve } from "node:path";
import { fileURLToPath } from "node:url";

const root = resolve(dirname(fileURLToPath(import.meta.url)), "..");
const src = join(root, "browser-extension");
const stage = join(root, "dist-ext");
let zip = join(root, "yecrypt-extension.zip");

rmSync(stage, { recursive: true, force: true });
// The old zip can be held open by the store's upload page or Explorer (EPERM on Windows). Then pack
// next to it under a new name instead of failing.
try {
  rmSync(zip, { force: true });
} catch {
  zip = join(root, `yecrypt-extension-${new Date().toISOString().replace(/\D/g, "").slice(0, 14)}.zip`);
  console.warn(`yecrypt-extension.zip is in use; packing to ${zip} instead.`);
}
mkdirSync(stage, { recursive: true });
// Only what the extension runs. Anything else in the folder (a .pem private key, a .crx, a "Chrome"
// folder from "Pack extension", scripts, the Firefox manifest, the README) must never reach a store.
const FILES = ["manifest.json", "background.js", "popup.html", "popup.js", "content.js", "auto.js", "inline.js", "passkey-page.js"];
for (const f of FILES) cpSync(join(src, f), join(stage, f));
cpSync(join(src, "icons"), join(stage, "icons"), { recursive: true });

const manifestPath = join(stage, "manifest.json");
const manifest = JSON.parse(readFileSync(manifestPath, "utf8"));
delete manifest.key;
// Chrome only: the Firefox-only settings and the `scripts` background are not part of this package.
delete manifest.browser_specific_settings;
if (manifest.background?.scripts) throw new Error("manifest.json must use a service_worker only (see manifest.firefox.json).");
writeFileSync(manifestPath, JSON.stringify(manifest, null, 2) + "\n");

// bsdtar ships with Windows 10+ and macOS and writes zip with -a. On Windows use the system one:
// a GNU tar earlier on PATH (Git Bash) would read "D:\\..." as a remote host.
const tar = process.platform === "win32" ? join(process.env.SystemRoot ?? "C:\\Windows", "System32", "tar.exe") : "tar";
execFileSync(tar, ["-a", "-c", "-f", zip, "-C", stage, ...readdirSync(stage)], { stdio: "inherit" });
console.log(`Packed ${zip} (version ${manifest.version}, no key).`);
