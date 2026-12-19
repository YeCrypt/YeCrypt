// Builds the `yec` CLI and the `yec-bridge` native messaging host so they exist before the app runs
// (`tauri dev`) or is bundled. Tauri installs every extra binary of the package next to the app on its
// own, so they must NOT also be listed in `externalBin`: the MSI would then install each one twice
// (ICE30). Usage: node scripts/prepare-sidecars.mjs [debug|release]
import { execFileSync } from "node:child_process";
import { dirname, join, resolve } from "node:path";
import { fileURLToPath } from "node:url";

const root = resolve(dirname(fileURLToPath(import.meta.url)), "..");
const tauriDir = join(root, "src-tauri");
const profile = process.argv[2] === "release" ? "release" : "debug";
const bins = ["yec", "yec-bridge"];

const args = ["build", ...(profile === "release" ? ["--release"] : []), ...bins.flatMap((b) => ["--bin", b])];
execFileSync("cargo", args, { cwd: tauriDir, stdio: "inherit" });
console.log(`built: ${bins.join(", ")} (${profile})`);
