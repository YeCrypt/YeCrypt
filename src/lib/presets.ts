import type {
  CipherSuite,
  CompressionAlgo,
  KdfPreset,
  KeyMode,
  ZstdLevel,
} from "../types/crypto";

export interface EncryptionPreset {
  id: string;
  name: string;
  extension: ".yec" | ".bin";
  cipher: CipherSuite;
  keyMode: KeyMode;
  kdfPreset: KdfPreset;
  compress: boolean;
  compressionAlgo?: CompressionAlgo;
  zstdLevel?: ZstdLevel;
  selectedKeyIds: string[];
  externalKeys: string[];
  keyfilePath: string;
  shredOriginal: boolean;
  shredPasses: number;
  selfDestroy: boolean;
  maxFailedAttempts: number;
  anonymizeMetadata?: boolean;
}

const STORAGE_KEY = "yecrypt.encryptionPresets.v1";

export function loadEncryptionPresets(): EncryptionPreset[] {
  try {
    const raw = localStorage.getItem(STORAGE_KEY);
    if (!raw) return [];
    const parsed = JSON.parse(raw);
    return Array.isArray(parsed) ? parsed : [];
  } catch {
    return [];
  }
}

export function saveEncryptionPresets(presets: EncryptionPreset[]): void {
  try {
    localStorage.setItem(STORAGE_KEY, JSON.stringify(presets));
  } catch {
    // Ignore storage quota errors
  }
}
