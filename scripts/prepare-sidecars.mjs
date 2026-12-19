// Builds the `yec` CLI and the `yec-bridge` native messaging host, and copies them to
// src-tauri/binaries/<name>-<target triple>[.exe], where Tauri's `externalBin` expects them.
// Usage: node scripts/prepare-sidecars.mjs [debug|release]
import { execFileSync } from "node:child_process";
import { copyFileSync, existsSync, mkdirSync, writeFileSync } from "node:fs";
import { dirname, join, resolve } from "node:path";
import { fileURLToPath } from "node:url";

const root = resolve(dirname(fileURLToPath(import.meta.url)), "..");
const tauriDir = join(root, "src-tauri");
const profile = process.argv[2] === "release" ? "release" : "debug";
const bins = ["yec", "yec-bridge"];

const host = execFileSync("rustc", ["-vV"], { encoding: "utf8" }).match(/^host: (.+)$/m)?.[1];
if (!host) throw new Error("Could not read the Rust target triple from `rustc -vV`.");
const ext = host.includes("windows") ? ".exe" : "";

const outDir = join(tauriDir, "binaries");
mkdirSync(outDir, { recursive: true });
const dest = (name) => join(outDir, `${name}-${host}${ext}`);

// tauri-build refuses to compile the app while an externalBin is missing, and these programs are
// built from the same package, so start with empty placeholders.
for (const name of bins) if (!existsSync(dest(name))) writeFileSync(dest(name), "");

const args = ["build", ...(profile === "release" ? ["--release"] : []), ...bins.flatMap((b) => ["--bin", b])];
execFileSync("cargo", args, { cwd: tauriDir, stdio: "inherit" });

// Honour a custom target dir (this repo uses `target-dev`).
const meta = JSON.parse(execFileSync("cargo", ["metadata", "--format-version", "1", "--no-deps"], { cwd: tauriDir, encoding: "utf8", maxBuffer: 64 * 1024 * 1024 }));
const targetDir = meta.target_directory;
for (const name of bins) {
  const built = join(targetDir, profile, `${name}${ext}`);
  if (!existsSync(built)) throw new Error(`Expected ${built} after the build.`);
  copyFileSync(built, dest(name));
  console.log(`sidecar: ${name}${ext} -> binaries/${name}-${host}${ext}`);
}
