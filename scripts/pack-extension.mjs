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
const zip = join(root, "yecrypt-extension.zip");

rmSync(stage, { recursive: true, force: true });
rmSync(zip, { force: true });
mkdirSync(stage, { recursive: true });
cpSync(src, stage, { recursive: true, filter: (p) => !p.endsWith("README.md") });

const manifestPath = join(stage, "manifest.json");
const manifest = JSON.parse(readFileSync(manifestPath, "utf8"));
delete manifest.key;
writeFileSync(manifestPath, JSON.stringify(manifest, null, 2) + "\n");

// bsdtar ships with Windows 10+ and macOS and writes zip with -a. On Windows use the system one:
// a GNU tar earlier on PATH (Git Bash) would read "D:\\..." as a remote host.
const tar = process.platform === "win32" ? join(process.env.SystemRoot ?? "C:\\Windows", "System32", "tar.exe") : "tar";
execFileSync(tar, ["-a", "-c", "-f", zip, "-C", stage, ...readdirSync(stage)], { stdio: "inherit" });
console.log(`Packed ${zip} (version ${manifest.version}, no key).`);
