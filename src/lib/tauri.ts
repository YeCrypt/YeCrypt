import { invoke } from "@tauri-apps/api/core";
import { listen, type UnlistenFn } from "@tauri-apps/api/event";
import type {
  CryptoProgress,
  DecryptRequest,
  DecryptResult,
  EncryptRequest,
  EncryptResult,
  FileHashesReport,
  GenerateSecretRequest,
  GeneratedSecret,
  InspectReport,
  KeyPairSummary,
  PathInfo,
} from "../types/crypto";

export const api = {
  getPathInfo: (path: string) => invoke<PathInfo>("get_path_info", { path }),
  encryptTarget: (req: EncryptRequest) => invoke<EncryptResult>("encrypt_target", { req }),
  decryptTarget: (req: DecryptRequest) => invoke<DecryptResult>("decrypt_target", { req }),
  inspectTarget: (filePath: string) => invoke<InspectReport>("inspect_target", { filePath }),
  hashFile: (filePath: string) => invoke<FileHashesReport>("hash_file", { filePath }),
  exportChecksums: (destPath: string, content: string) =>
    invoke<void>("export_checksums", { destPath, content }),
  shredTarget: (path: string, passes: number) =>
    invoke<number>("shred_target", { path, passes }),
  generateSecret: (req: GenerateSecretRequest) =>
    invoke<GeneratedSecret>("generate_secret", { req }),
  listKeys: () => invoke<KeyPairSummary[]>("list_keys"),
  generateKey: (label: string, passphrase: string | null) =>
    invoke<KeyPairSummary>("generate_key", { label, passphrase }),
  deleteKey: (keyId: string) => invoke<void>("delete_key", { keyId }),
  exportKey: (keyId: string, destPath: string) =>
    invoke<void>("export_key", { keyId, destPath }),
  importKey: (srcPath: string) => invoke<KeyPairSummary>("import_key", { srcPath }),
  onProgress: (cb: (progress: CryptoProgress) => void): Promise<UnlistenFn> =>
    listen<CryptoProgress>("crypto://progress", (event) => cb(event.payload)),
};

export function formatBytes(bytes: number): string {
  if (bytes === 0) return "0 B";
  const units = ["B", "KiB", "MiB", "GiB", "TiB"];
  const i = Math.min(Math.floor(Math.log(bytes) / Math.log(1024)), units.length - 1);
  const val = bytes / Math.pow(1024, i);
  return `${val.toFixed(i === 0 ? 0 : 2)} ${units[i]}`;
}
