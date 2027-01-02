export type CipherSuite = "XChaCha20Poly1305" | "Aes256Gcm";
export type KeyMode = "Passphrase" | "PqcHybrid" | "DualFactor";
export type KdfPreset = "Standard" | "High" | "Paranoid";
export type CompressionAlgo = "None" | "Deflate" | "Zstd" | "Xz" | "Bzip2" | "Brotli" | "Lz4";
export type ZstdLevel = "Fast" | "Balanced" | "Max";
export type SourceKind = "SingleFile" | "FolderArchive";

export interface PathInfo {
  path: string;
  name: string;
  isFile: boolean;
  isDir: boolean;
  size: number;
  itemCount: number;
}

export interface EncryptRequest {
  inputPath: string;
  outputPath: string;
  cipher: CipherSuite;
  keyMode: KeyMode;
  kdfPreset: KdfPreset;
  compress: boolean;
  compressionAlgo?: CompressionAlgo;
  zstdLevel?: ZstdLevel;
  passphrase: string | null;
  recipientPublicKeysB64: string[];
  keyfilePath: string | null;
  shredOriginal: boolean;
  shredPasses: number;
  maxFailedAttempts: number;
  expiresAtUnix?: number;
  shredOnExpiry?: boolean;
  anonymizeMetadata?: boolean;
  profileName?: string | null;
  ignoreExtensions?: string[];
}

export interface WatchRuleStatus {
  id: string;
  profileName: string | null;
  active: boolean;
  watchDir: string;
  outputDir: string | null;
  keyMode: KeyMode;
  cipher: CipherSuite;
  recipientCount: number;
  ignoreExtensions: string[];
  shredOriginal: boolean;
  cloudProvider?: CloudProvider | null;
  cloudFolder?: string | null;
  skippedUnchangedCount?: number;
  processedCount: number;
  lastError: string | null;
  recentEvents: WatchEvent[];
}

export interface DecryptRequest {
  inputPath: string;
  outputDir: string;
  passphrase: string | null;
  keyId: string | null;
  keyPassphrase: string | null;
  keyfilePath: string | null;
  selectedPaths?: string[];
  /** Skips the decompression-bomb check. Only for trusted files. */
  allowExtremeRatio?: boolean;
}

export interface ArchiveEntryInfo {
  path: string;
  size: number;
  isDir: boolean;
  modifiedUnix: number;
}

export interface ArchiveListingResult {
  originalName: string;
  originalSize: number;
  itemCount: number;
  entries: ArchiveEntryInfo[];
  durationMs: number;
}

export interface EncryptResult {
  outputPath: string;
  inputSize: number;
  outputSize: number;
  sourceKind: SourceKind;
  itemCount: number;
  durationMs: number;
  headerHashHex: string;
  shredded: boolean;
}

export interface DecryptResult {
  restoredPath: string;
  originalName: string;
  originalSize: number;
  itemCount: number;
  sourceKind: SourceKind;
  durationMs: number;
}

export interface InspectReport {
  filePath: string;
  fileSize: number;
  magic: string;
  version: number;
  cipher: string;
  keyMode: string;
  sourceKind: string;
  compressed: boolean;
  compressionLabel: string;
  chunkSize: number;
  headerSize: number;
  payloadSize: number;
  estimatedChunks: number;
  kdfInfo: string | null;
  pqcInfo: string | null;
  hasKeyfile: boolean;
  maxFailedAttempts: number;
  expiresAtUnix: number;
  shredOnExpiry: boolean;
  isExpired: boolean;
  recipientCount: number;
  recipientFingerprintsHex: string[];
  headerHashHex: string;
  hexPreview: string[];
}

export interface KeyPairSummary {
  id: string;
  label: string;
  algorithm: string;
  fingerprintHex: string;
  publicKeyB64: string;
  createdAt: string;
  hasPassphrase: boolean;
}

export interface CryptoProgress {
  stage: string;
  percent: number;
  processedBytes: number;
  totalBytes: number;
}

export interface HashEntry {
  algorithm: string;
  bits: number;
  category: string;
  digest: string;
}

export interface FileHashesReport {
  filePath: string;
  fileName: string;
  fileSize: number;
  durationMs: number;
  hashes: HashEntry[];
}

export type GeneratorMode = "diceware" | "password";

export interface GenerateSecretRequest {
  mode: GeneratorMode;
  wordCount?: number;
  separator?: string;
  capitalize?: boolean;
  appendNumber?: boolean;
  length?: number;
  uppercase?: boolean;
  lowercase?: boolean;
  digits?: boolean;
  symbols?: boolean;
}

export interface GeneratedSecret {
  secret: string;
  entropyBits: number;
  strength: string;
}

export interface LaunchAction {
  action: "encrypt" | "decrypt" | "backup" | "share" | "manifest" | "keyvault" | "signatures" | "yescript" | "yecpolicy" | "sign" | "metadata" | "shred";
  path: string;
}

export interface LockConfigPublic {
  enabled: boolean;
  timeoutMinutes: number;
  selfDestroyEnabled: boolean;
  maxAttempts: number;
  failedAttempts: number;
  hasDecoy: boolean;
  hasRecovery: boolean;
  recoveryCreatedAt: string | null;
  hasBiometric: boolean;
  duressWebhookUrl?: string | null;
  duressWipeOnUnlock?: boolean;
}

export interface AtRestStatus {
  enabled: boolean;
  ready: boolean;
  hasHello: boolean;
  hasRecovery: boolean;
  fidoKeyIds: string[];
  keyLoaded: boolean;
  memoryLockMinutes: number;
  fileCount: number;
}

export interface ReadOnlyStatus {
  enabled: boolean;
}

export interface PasswordVersionView {
  index: number;
  isCurrent: boolean;
  savedAt: string;
  replacedAt: string | null;
  service: string;
  username: string;
  password: string;
  url: string;
  category: string;
  notes: string;
  changedFields: string[];
}

export interface AccessEvent {
  at: string;
  kind: "password" | "note" | "env" | "otp" | "ssh" | "attachment";
  itemId: string;
  label: string;
  action: "reveal" | "copy";
  decoy?: boolean;
}

export interface ItemAccessStat {
  kind: string;
  itemId: string;
  label: string;
  reveals: number;
  copies: number;
  lastAt: string;
  lastAction: string;
  decoy: boolean;
}

export interface AccessAlert {
  severity: "warn" | "info";
  title: string;
  detail: string;
}

export interface AccessReport {
  windowDays: number;
  totalEvents: number;
  reveals: number;
  copies: number;
  items: ItemAccessStat[];
  alerts: AccessAlert[];
  recent: AccessEvent[];
  loggedSince: string | null;
  failedUnlockCount: number;
  failedUnlocks: AccessEvent[];
}

export interface TrashItem {
  id: string;
  kind: "password" | "note" | "env" | "otp" | "file" | "ssh" | "vault_item";
  label: string;
  deletedAt: string;
  daysLeft: number;
}

export type ProtectedItemsMap = Record<string, string[]>;

export interface NotifyConfig {
  backupFailed: boolean;
  unusualAccess: boolean;
  rotationDue: boolean;
  failedUnlocks: boolean;
  jobsFinished: boolean;
  vulnFound: boolean;
}

export interface IntegrityFile {
  name: string;
  size: number;
  encrypted: boolean;
  status: "ok" | "corrupt" | "locked" | "plaintext" | "warning";
  detail: string;
  restorableFromBackup: string | null;
}

export interface IntegrityReport {
  checkedAt: string;
  atRestEnabled: boolean;
  keyLoaded: boolean;
  files: IntegrityFile[];
  leftovers: string[];
  ok: number;
  problems: number;
  locked: number;
}

export interface RepairItem {
  file: string;
  category: string;
  damage: string;
  inBackup: number;
  inVault: number;
  willAdd: number;
  names: string[];
  more: number;
}

export interface RepairPreview {
  backupExportedAt: string;
  items: RepairItem[];
  nothingToRepair: boolean;
}

export interface RepairOutcome {
  repaired: { file: string; category: string; added: number }[];
  report: IntegrityReport;
}

export interface RollbackInfo {
  createdAt: string;
  backupExportedAt: string;
  categories: string[];
}

export interface BackupCategoryDiff {
  category: string;
  inBackup: number;
  inVault: number;
  missingInVault: number;
  onlyInVault: number;
  changed: number;
}

export interface BackupComparison {
  exportedAt: string;
  categories: BackupCategoryDiff[];
  restorable: number;
  identical: boolean;
}

export interface CloudReplicationStatus {
  provider: CloudProvider;
  ok: boolean;
  blake3: string | null;
  diverged: boolean;
  size: number | null;
  uploadedAt: string | null;
  error: string | null;
}

export interface BackupScheduleConfig {
  enabled: boolean;
  intervalHours: number;
  keep: number;
  folder: string | null;
  cloudProvider: CloudProvider | null;
  cloudProviders?: CloudProvider[];
  lastCloudBlake3?: string | null;
  lastCloudName?: string | null;
  cloudReplication?: CloudReplicationStatus[];
  lastAttemptAt: string | null;
  lastSuccessAt: string | null;
  lastOk: boolean | null;
  lastMessage: string | null;
  lastFile: string | null;
  restoreTestAt: string | null;
  restoreTestOk: boolean | null;
  restoreTestMessage: string | null;
}

export interface BackupFileInfo {
  name: string;
  path: string;
  size: number;
  modifiedAt: string;
}

export interface BackupScheduleStatus {
  config: BackupScheduleConfig;
  hasPassphrase: boolean;
  nextRunAt: string | null;
  running: boolean;
  backups: BackupFileInfo[];
}

export interface BackupVerification {
  exportedAt: string;
  items: number;
}

export interface EnableAtRestResult {
  status: AtRestStatus;
  recoveryReset: boolean;
}

export interface ProximityStatus {
  enabled: boolean;
  deviceId: string;
  deviceName: string;
  awaySeconds: number;
  supported: boolean;
  /** Whether the chosen device is connected right now; null when unknown. */
  connected: boolean | null;
}

export interface BluetoothDeviceInfo {
  id: string;
  name: string;
  connected: boolean;
}

export interface ContextLockStatus {
  onSleep: boolean;
  onSessionLock: boolean;
  onNetworkLoss: boolean;
  supported: boolean;
}

export interface HelloAvailability {
  available: boolean;
  reason: string | null;
  platform: string;
}

export interface VerifyLockResult {
  unlocked: boolean;
  failedAttempts: number;
  maxAttempts: number;
  selfDestroyed: boolean;
  isDecoy: boolean;
  restart: boolean;
}

export interface WindowsIntegrationStatus {
  supported: boolean;
  yecAssociated: boolean;
  contextMenuInstalled: boolean;
  exePath: string;
}

export interface ChecksumVerifyEntry {
  fileName: string;
  algorithm: string;
  expectedDigest: string;
  actualDigest: string | null;
  status: "match" | "mismatch" | "missing";
}

export interface ChecksumVerifyReport {
  manifestPath: string;
  baseDir: string;
  totalEntries: number;
  passedCount: number;
  failedCount: number;
  missingCount: number;
  durationMs: number;
  results: ChecksumVerifyEntry[];
}

export interface SigningKeySummary {
  id: string;
  label: string;
  algorithm: string;
  fingerprintHex: string;
  publicKeyB64: string;
  createdAt: string;
  hasPassphrase: boolean;
}

export interface SignResult {
  signaturePath: string;
  fileName: string;
  fileSize: number;
  signerLabel: string;
  signerFingerprintHex: string;
}

export interface VerifySignatureReport {
  valid: boolean;
  fileMatches: boolean;
  mlDsaValid: boolean;
  ed25519Valid: boolean;
  fileName: string;
  signerLabel: string;
  signerFingerprintHex: string;
  signedAt: string;
  algorithm: string;
}

export interface NoteMetadata {
  id: string;
  keyId: string;
  createdAt: string;
  updatedAt: string;
}

export interface ItemAttachment {
  id: string;
  name: string;
  mimeType: string;
  size: number;
  dataB64: string;
}

export interface DecryptedNote {
  id: string;
  keyId: string;
  title: string;
  category: string;
  content: string;
  attachments?: ItemAttachment[];
  createdAt: string;
  updatedAt: string;
}

export interface PasswordEntryMetadata {
  id: string;
  keyId: string;
  createdAt: string;
  updatedAt: string;
}

export interface DecryptedPasswordEntry {
  id: string;
  keyId: string;
  service: string;
  username: string;
  password: string;
  url: string;
  category: string;
  notes: string;
  attachments?: ItemAttachment[];
  createdAt: string;
  updatedAt: string;
}

export interface PasswordCsvImportResult {
  importedCount: number;
  skippedCount: number;
  shredded: boolean;
  detectedFormat: string;
}

export interface EnvEntryMetadata {
  id: string;
  keyId: string;
  createdAt: string;
  updatedAt: string;
}

export interface DecryptedEnvEntry {
  id: string;
  keyId: string;
  projectName: string;
  environment: string;
  sourcePath: string;
  content: string;
  createdAt: string;
  updatedAt: string;
}

export interface EnvScanItem {
  path: string;
  projectName: string;
  environment: string;
  fileName: string;
  fileSize: number;
  varCount: number;
  sensitiveKeys: string[];
  isTemplate: boolean;
}

export interface HardcodedSecretFinding {
  filePath: string;
  relativePath: string;
  lineNumber: number;
  lineContent: string;
  rule: string;
  severity: string;
  variableHint: string;
  maskedPreview: string;
  extractedValue: string;
}

export interface HardwareKeySummary {
  id: string;
  label: string;
  createdAt: string;
  unlockMasterLock: boolean;
  prfSupported: boolean;
}

export interface InMemoryPreviewResult {
  originalName: string;
  mimeType: string;
  previewKind: "image" | "pdf" | "text";
  byteSize: number;
  dataB64: string | null;
  textContent: string | null;
}

export type LicenseTier = "Personal" | "Pro" | "Business";

export interface LicenseStatus {
  activated: boolean;
  valid: boolean;
  expired: boolean;
  licenseId: string | null;
  tier: LicenseTier | null;
  holderName: string | null;
  holderEmail: string | null;
  seats: number;
  issuedAtUnix: number;
  expiresAtUnix: number;
  issuer: string;
  error: string | null;
}

export interface SplitResult {
  sourcePath: string;
  partPaths: string[];
  partCount: number;
  partSizeBytes: number;
  totalSize: number;
}

export interface MergeResult {
  outputPath: string;
  partCount: number;
  totalSize: number;
}

export interface BackupExportResult {
  outputPath: string;
  pqcKeyCount: number;
  signingKeyCount: number;
  noteCount: number;
  otpCount: number;
  passwordCount: number;
  envCount: number;
  fileCount: number;
  fileSize: number;
}

export interface BackupImportResult {
  usedSavedSchedulePassphrase?: boolean;
  pqcKeyCount: number;
  signingKeyCount: number;
  noteCount: number;
  otpCount: number;
  passwordCount: number;
  envCount: number;
  fileCount: number;
}

export type OtpType = "totp" | "hotp";
export type OtpAlgorithm = "SHA1" | "SHA256" | "SHA512";

export interface OtpCodeView {
  id: string;
  issuer: string;
  account: string;
  category: string;
  otpType: OtpType;
  algorithm: OtpAlgorithm;
  digits: number;
  period: number;
  counter: number;
  code: string;
  remainingSeconds: number;
  otpauthUri: string;
  createdAt: string;
}

export interface AddOtpRequest {
  issuer: string;
  account: string;
  category: string;
  secretB32: string;
  otpType?: OtpType;
  algorithm?: OtpAlgorithm;
  digits?: number;
  period?: number;
  counter?: number;
}

export interface OtpBatchImportResult {
  importedCount: number;
  skippedCount: number;
  entries: OtpCodeView[];
}

export interface StegoCapacityReport {
  carrierKind: string;
  capacityBytes: number;
  carrierSize: number;
}

export interface StegoEmbedResult {
  outputPath: string;
  carrierKind: string;
  payloadSize: number;
  capacityBytes: number;
  outputSize: number;
}

export interface StegoExtractResult {
  outputPath: string;
  carrierKind: string;
  payloadSize: number;
  sha3256Hex: string;
}

export interface MetadataReport {
  format: string;
  fileSize: number;
  foundTags: string[];
  hasMetadata: boolean;
}

export interface MetadataStripResult {
  outputPath: string;
  format: string;
  originalSize: number;
  cleanedSize: number;
  bytesRemoved: number;
  removedTags: string[];
}

export interface HistoryEntry {
  id: string;
  timestamp: string;
  operation: string;
  targetName: string;
  outputPath: string | null;
  sha3256: string | null;
  details: string;
}

export interface HistorySnapshot {
  enabled: boolean;
  entries: HistoryEntry[];
}

export interface HistoryVerifyResult {
  exists: boolean;
  matches: boolean;
  currentSha3256: string | null;
  currentSize: number | null;
}

export interface PortableStatus {
  mode: "exe-adjacent" | "custom-folder" | "appdata";
  activeDir: string;
  defaultDir: string;
  customDir: string | null;
  restartRequired: boolean;
}

export interface StartWatchRequest {
  watchDir: string;
  outputDir: string | null;
  extension: ".yec" | ".bin";
  cipher: CipherSuite;
  keyMode: KeyMode;
  kdfPreset: KdfPreset;
  passphrase: string | null;
  recipientPublicKeys: string[];
  compress: boolean;
  shredOriginal: boolean;
  shredPasses: number;
  maxFailedAttempts: number;
  expiresAtUnix?: number;
  shredOnExpiry?: boolean;
  anonymizeMetadata?: boolean;
  profileName?: string | null;
  ignoreExtensions?: string[];
  cloudProvider?: CloudProvider | null;
  cloudFolder?: string | null;
}

export interface WatchRuleStatus {
  id: string;
  profileName: string | null;
  active: boolean;
  watchDir: string;
  outputDir: string | null;
  keyMode: KeyMode;
  cipher: CipherSuite;
  recipientCount: number;
  ignoreExtensions: string[];
  shredOriginal: boolean;
  cloudProvider?: CloudProvider | null;
  cloudFolder?: string | null;
  skippedUnchangedCount?: number;
  processedCount: number;
  lastError: string | null;
  recentEvents: WatchEvent[];
}

export interface WatchEvent {
  timestamp: string;
  sourceName: string;
  outputPath: string;
  encryptedSize: number;
  shredded: boolean;
  cloudProvider?: CloudProvider | null;
  cloudRemoteName?: string | null;
  blake3?: string;
}

export interface WatchStatus {
  active: boolean;
  watchDir: string | null;
  outputDir: string | null;
  processedCount: number;
  lastError: string | null;
  recentEvents: WatchEvent[];
}

export interface AuditCheck {
  id: string;
  title: string;
  status: "pass" | "warn" | "fail";
  pointsEarned: number;
  maxPoints: number;
  summary: string;
  recommendation: string;
  actionRoute: string;
}

export interface SecurityAuditReport {
  score: number;
  grade: string;
  pqcTotal: number;
  pqcUnprotected: number;
  sigTotal: number;
  sigUnprotected: number;
  otpTotal: number;
  otpSha1Count: number;
  masterLockEnabled: boolean;
  selfDestroyEnabled: boolean;
  lastBackupAt: string | null;
  daysSinceBackup: number | null;
  checks: AuditCheck[];
}

export interface ManifestCreateResult {
  manifestPath: string;
  fileCount: number;
  totalSize: number;
  signerLabel: string;
}

export interface ManifestModifiedEntry {
  relativePath: string;
  expectedSize: number;
  actualSize: number;
  expectedSha3: string;
  actualSha3: string;
}

export interface ManifestVerifyReport {
  signatureValid: boolean;
  mlDsaValid: boolean;
  ed25519Valid: boolean;
  isClean: boolean;
  signerLabel: string;
  signerFingerprintHex: string;
  createdAt: string;
  totalExpected: number;
  matchedCount: number;
  modified: ManifestModifiedEntry[];
  added: string[];
  removed: string[];
}

export interface TextEncryptRequest {
  plaintext: string;
  cipher: CipherSuite;
  keyMode: KeyMode;
  kdfPreset: KdfPreset;
  passphrase: string | null;
  recipientPublicKeysB64: string[];
}

export interface TextDecryptRequest {
  armoredMessage: string;
  passphrase: string | null;
  keyId: string | null;
  keyPassphrase: string | null;
}

export interface TextDecryptResult {
  plaintext: string;
  cipher: string;
  keyMode: string;
  recipientCount: number;
}

export interface TextInspectReport {
  cipher: string;
  keyMode: string;
  requiresPassphrase: boolean;
  requiresPqcKey: boolean;
  recipientCount: number;
  recipientFingerprintsHex: string[];
}

export interface PasswordCheckReport {
  score: number;
  verdict: string;
  isCommonBreach: boolean;
  warnings: string[];
}

export interface VaultProfileInfo {
  id: string;
  name: string;
  path: string;
  isActive: boolean;
  isDecoy: boolean;
}

export interface EphemeralOpenResult {
  restoredPath: string;
  originalName: string;
  sessionCount: number;
}

export interface AuditExportResult {
  reportPath: string;
  signaturePath: string | null;
  format: string;
  signed: boolean;
  signerLabel: string | null;
  entryCount: number;
  score: number;
}

export interface TraceCategoryStats {
  id: string;
  label: string;
  description: string;
  fileCount: number;
  totalBytes: number;
  paths: string[];
}

export interface TraceScanReport {
  categories: TraceCategoryStats[];
  totalFiles: number;
  totalBytes: number;
}

export interface TraceCleanRequest {
  recentFiles: boolean;
  thumbnailCache: boolean;
  tempFiles: boolean;
  clipboard: boolean;
  shredPasses?: number;
}

export interface TraceCleanResult {
  filesRemoved: number;
  bytesFreed: number;
  skippedLocked: number;
  clipboardCleared: boolean;
  durationMs: number;
}

export type DiskVolumeKind = "outer" | "hidden";

export interface DiskEntryInfo {
  name: string;
  path: string;
  isDir: boolean;
  size: number;
  modifiedUnix: number;
}

export interface HiddenDiskCreateResult {
  containerPath: string;
  totalBytes: number;
  outerCapacityBytes: number;
  hiddenCapacityBytes: number | null;
}

export interface MountedDiskInfo {
  mountId: string;
  containerPath: string;
  kind: DiskVolumeKind;
  cipher: CipherSuite;
  label: string | null;
  protectHidden: boolean;
  driveLetter: string | null;
  webdavUrl: string;
  explorerMounted: boolean;
  mountNote: string | null;
  usedBytes: number;
  writableBytes: number;
  autoDismountMinutes: number | null;
  expiresAtUnix: number | null;
}

export type CloudProvider = "googleDrive" | "dropbox" | "oneDrive" | "s3" | "r2" | "sftp";

export interface CloudProviderStatus {
  provider: CloudProvider;
  configured: boolean;
  clientId: string;
  hasClientSecret: boolean;
  connected: boolean;
  accountLabel: string | null;
  lastSyncUnix: number | null;
  settings: Record<string, string>;
}

export interface CloudFileItem {
  id: string;
  name: string;
  size: number;
  modifiedAt: string;
  provider: CloudProvider;
  webUrl: string | null;
}

export interface AutoSyncStatus {
  enabled: boolean;
  provider: CloudProvider;
  maxVersions: number;
  syncWatchFolder: boolean;
  sessionArmed: boolean;
  lastAutoSyncUnix: number | null;
  lastError: string | null;
}

export type JobStatus = "queued" | "running" | "done" | "failed" | "cancelled";
export type JobKind = "encrypt" | "shred" | "cloudUpload";

export interface JobInfo {
  id: number;
  kind: JobKind;
  label: string;
  status: JobStatus;
  percent: number;
  stage: string;
  processedBytes: number;
  totalBytes: number;
  cancelRequested: boolean;
  error: string | null;
  result: unknown;
}

export type JobSpec =
  | { kind: "encrypt"; req: EncryptRequest }
  | { kind: "shred"; path: string; passes: number }
  | { kind: "cloudUpload"; provider: CloudProvider; localPath: string };

export interface HealthEntryRef {
  id: string;
  service: string;
  username: string;
}

export interface WeakEntry extends HealthEntryRef {
  score: number;
  verdict: string;
  warnings: string[];
}

export interface ReuseGroup {
  entries: HealthEntryRef[];
}

export interface PasskeyReady extends HealthEntryRef {
  site: string;
}

export interface OldEntry extends HealthEntryRef {
  ageDays: number;
  updatedAt: string;
}

export interface TotpRef {
  id: string;
  issuer: string;
  account: string;
}

export interface TotpBackupStatus {
  total: number;
  unbacked: TotpRef[];
  lastBackupAt: string | null;
}

export interface BreachedEntry extends HealthEntryRef {
  timesSeen: number;
}

export interface BreachCheck {
  performed: boolean;
  checked: number;
  failed: number;
  error: string | null;
}

export interface PasswordHealthReport {
  totalEntries: number;
  analyzed: number;
  skipped: number;
  score: number;
  verdict: string;
  maxAgeDays: number;
  weak: WeakEntry[];
  reused: ReuseGroup[];
  old: OldEntry[];
  passkeyReady: PasskeyReady[];
  totp: TotpBackupStatus;
  breached: BreachedEntry[];
  breachCheck: BreachCheck;
}

export type PasswordExportFormat = "bitwarden" | "onepassword" | "keepass" | "generic";

export interface PasswordExportResult {
  exported: number;
  skipped: number;
  path: string;
  format: string;
}

export interface MigrationBatch {
  uri: string;
  accounts: string[];
}

export interface MigrationExport {
  batches: MigrationBatch[];
  warnings: string[];
}

export type RotationState = "ok" | "soon" | "overdue" | "snoozed";

export interface RotationPolicy {
  enabled: boolean;
  passwordMaxAgeDays: number;
  keyMaxAgeDays: number;
  warnBeforeDays: number;
  snoozedUntil: Record<string, string>;
}

export interface KeyRotationItem {
  id: string;
  kind: "pqc" | "signing";
  label: string;
  algorithm: string;
  createdAt: string;
  ageDays: number;
  dueInDays: number;
  state: RotationState;
  snoozedUntil: string | null;
  passwordsUsing: number;
}

export interface RotationStatus {
  policy: RotationPolicy;
  keys: KeyRotationItem[];
  passwords: {
    total: number;
    overdue: number;
    soon: number;
    oldestAgeDays: number;
    state: RotationState;
    snoozedUntil: string | null;
  };
  attention: number;
  overdue: number;
}

export interface RecoveryBundle {
  key: string;
  qrPayload: string;
  shares: string[];
  threshold: number;
  createdAt: string;
  lock: LockConfigPublic;
}

export type BackupSource =
  | { kind: "current" }
  | { kind: "file"; path: string }
  | { kind: "cloud"; provider: CloudProvider; remoteId: string };

export interface FieldChange {
  field: string;
  from: string | null;
  to: string | null;
}

export interface DiffItemRef {
  id: string;
  label: string;
  updatedAt: string | null;
}

export interface DiffChangedItem {
  id: string;
  label: string;
  changes: FieldChange[];
  aUpdatedAt: string | null;
  bUpdatedAt: string | null;
}

export interface CategoryDiff {
  key: string;
  label: string;
  added: DiffItemRef[];
  removed: DiffItemRef[];
  changed: DiffChangedItem[];
  unchanged: number;
}

export interface VaultDiff {
  categories: CategoryDiff[];
  totalAdded: number;
  totalRemoved: number;
  totalChanged: number;
  aLabel: string;
  bLabel: string;
  aExportedAt: string;
  bExportedAt: string;
}

export interface SyncSide {
  label: string;
  updatedAt: string | null;
  fields: FieldChange[];
}

export interface SyncItem {
  key: string;
  category: string;
  categoryLabel: string;
  id: string;
  label: string;
  kind: "conflict" | "remote" | "local";
  local: SyncSide | null;
  remote: SyncSide | null;
  differences: FieldChange[];
  defaultChoice: "local" | "remote" | null;
  newer: "local" | "remote" | null;
}

export interface SyncPreview {
  items: SyncItem[];
  conflicts: number;
  remoteChanges: number;
  localChanges: number;
  hasBase: boolean;
  remoteExportedAt: string;
}

export interface SyncApplyResult {
  keptLocal: number;
  tookRemote: number;
  safetyBackup: string;
}

export interface FileEntryMetadata {
  id: string;
  kind: "file" | "ssh";
  label: string;
  expiresAt: string | null;
  size: number;
  publicKey: string | null;
  fingerprint: string | null;
  algorithm: string | null;
  keyId: string;
  createdAt: string;
  updatedAt: string;
}

export interface DecryptedFileEntry extends FileEntryMetadata {
  name: string;
  /** Raw bytes, base64. For an SSH key: the OpenSSH private key text. */
  dataB64: string;
}

export interface ExpiringFile {
  id: string;
  kind: "file" | "ssh";
  label: string;
  expiresAt: string;
  /** Negative when it has already expired. */
  daysLeft: number;
}

export interface Contact {
  id: string;
  name: string;
  fingerprintHex: string;
  publicKeyB64: string;
  signingPublicKeyB64: string | null;
  signingFingerprintHex: string | null;
  addedAt: string;
  verified: boolean;
  verifiedAt: string | null;
  /** The fingerprint as ten words, for comparing over the phone. */
  sas: string;
}

export interface ContactGroup {
  id: string;
  name: string;
  memberIds: string[];
}

export interface ShareLogEntry {
  id: string;
  at: string;
  contactId: string;
  contactName: string;
  fingerprintHex: string;
  kind: string;
  label: string;
  itemId: string | null;
  signed: boolean;
  rotatedAt: string | null;
}

export interface SignatureInfo {
  valid: boolean;
  signerFingerprintHex: string;
  signerSas: string;
  signerPublicKeyB64: string;
  contactId: string | null;
  contactName: string | null;
  contactVerified: boolean;
}

export interface ShareInspection {
  key: KeyPairSummary | null;
  signature: SignatureInfo | null;
}

export interface ContactCard {
  card: string;
  qrCard: string;
  fingerprintHex: string;
  sas: string;
}

export interface DecoyHealth {
  exists: boolean;
  seededAt: string | null;
  ageDays: number | null;
  encrypted: boolean;
  stale: boolean;
  tested: boolean;
  counts: { keys: number; passwords: number; notes: number; otp: number; env: number } | null;
  issues: string[];
}

export interface TrustedPeer {
  id: string;
  name: string;
  addedAt: string;
  lastSync: string | null;
  online: boolean;
  address: string | null;
}

export interface TrustStatus {
  listening: boolean;
  peers: TrustedPeer[];
}

export type ShareKind = "password" | "note" | "env";

export interface SharedItem {
  kind: ShareKind;
  label: string;
  data: Record<string, string>;
  fromName: string;
  sharedAt: string;
  openedWithKey: string;
  signature: SignatureInfo | null;
}

export interface HeirPlan {
  contactId: string;
  contactName: string;
  packageId: string;
  days: number;
  createdAt: string;
  lastCheckin: string;
  heartbeatPath: string | null;
  packagePath: string | null;
}

export interface HeirPlanCreated {
  plan: HeirPlan;
  key: string;
}

export interface HeirStatus {
  state: "waiting" | "released";
  lastCheckin: string;
  opensAt: string;
  days: number;
  daysLeft: number;
  key: string | null;
  signature: SignatureInfo | null;
}

export interface LanHostStatus {
  phase: "idle" | "waiting" | "done" | "expired" | "stopped" | "locked";
  failedAttempts: number;
  secondsLeft: number;
  pairing: string | null;
  address: string | null;
}

export interface LanFetchResult {
  path: string;
  passphrase: string;
  bytes: number;
}

export interface BrowserBridgeStatus {
  enabled: boolean;
  running: boolean;
  bridgePath: string | null;
  bridgeFound: boolean;
  hosts: { browser: string; registered: boolean }[];
  extraIds: string[];
  autoFill: boolean;
  firefoxId: string;
  platformSupported: boolean;
}

export interface PanicHotkeyStatus {
  enabled: boolean;
  shortcut: string;
  defaultShortcut: string;
  error: string | null;
}

export interface MiniVaultHotkeyStatus {
  enabled: boolean;
  shortcut: string;
  defaultShortcut: string;
  error: string | null;
}

export interface MiniVaultLockState {
  atRestReady: boolean;
  screenLocked: boolean;
  masterLockEnabled: boolean;
}

export type VaultItemKind =
  | "card"
  | "document"
  | "api_key"
  | "identity"
  | "crypto_address"
  | "seed_phrase"
  | "hardware_key";

export type VaultItemFields =
  | {
      kind: "card";
      holderName: string;
      cardNumber: string;
      expMonth: string;
      expYear: string;
      cvv: string;
      brand: string;
      billingZip: string;
    }
  | {
      kind: "document";
      docType: string;
      fullName: string;
      docNumber: string;
      issuingCountry: string;
      issueDate: string;
      expiryDate: string;
    }
  | {
      kind: "api_key";
      service: string;
      keyValue: string;
      secretValue: string;
      licenseKey: string;
      endpoint: string;
      environment: string;
      expiresAt: string;
    }
  | {
      kind: "identity";
      firstName: string;
      lastName: string;
      email: string;
      phone: string;
      company: string;
      address1: string;
      address2: string;
      city: string;
      state: string;
      postalCode: string;
      country: string;
    }
    | {
        kind: "crypto_address";
        network: string;
        symbol: string;
        address: string;
        memoTag: string;
        walletLabel: string;
        explorerUrl: string;
      }
    | {
        kind: "seed_phrase";
        walletName: string;
        chain: string;
        wordCount: number;
        phrase: string;
        passphrase25: string;
        derivationPath: string;
      }
    | {
        kind: "hardware_key";
        deviceName: string;
        serialNumber: string;
        pin: string;
        puk: string;
        managementKey: string;
        recoveryCodes: string;
      };

export interface VaultItemMetadata {
  id: string;
  kind: VaultItemKind;
  keyId: string;
  createdAt: string;
  updatedAt: string;
}

export interface DecryptedVaultItem {
  id: string;
  kind: VaultItemKind;
  keyId: string;
  title: string;
  category: string;
  notes: string;
  fields: VaultItemFields;
  createdAt: string;
  updatedAt: string;
}

export interface PortAlert {
  id: string;
  timestamp: string;
  kind: "unsigned_listening" | "unusual_connection";
  process: string;
  pid: number;
  path: string | null;
  address: string;
  port: number;
  detail: string;
}

export interface PortMonitorStatus {
  enabled: boolean;
  intervalSecs: number;
  alertUnsignedListening: boolean;
  alertUnusualConnections: boolean;
  alerts: PortAlert[];
}

export interface UpdateInfo {
  current: string;
  available: boolean;
  version: string | null;
  notes: string | null;
}

export interface ArchiveFinding {
  severity: "info" | "warning" | "danger";
  message: string;
}

export interface ArchiveReport {
  path: string;
  format: string;
  verdict: "safe" | "suspicious" | "dangerous" | "unchecked";
  compressedSize: number;
  declaredSize: number | null;
  measuredSize: number;
  complete: boolean;
  ratio: number | null;
  entries: number;
  nestedArchives: number;
  maxDepth: number;
  elapsedMs: number;
  findings: ArchiveFinding[];
}

export type AnyInspection =
  | { kind: "yec"; report: InspectReport }
  | { kind: "archive"; report: ArchiveReport };

export interface PortEntry {
  protocol: "TCP" | "UDP";
  address: string;
  port: number;
  exposure: "local" | "all" | "network";
  pid: number;
  process: string;
  path: string | null;
  isYecrypt: boolean;
  risk: string | null;
  isNew: boolean;
}

export interface PortReport {
  entries: PortEntry[];
  scannedAt: string;
  baselineAt: string | null;
  exposedCount: number;
  riskyCount: number;
  newCount: number;
  hiddenPaths: number;
}

export interface ConnEntry {
  localAddress: string;
  localPort: number;
  remoteAddress: string;
  remotePort: number;
  state: string;
  remoteKind: "loopback" | "private" | "public";
  pid: number;
  process: string;
  path: string | null;
  isYecrypt: boolean;
}

export interface ConnReport {
  entries: ConnEntry[];
  scannedAt: string;
  publicCount: number;
  programCount: number;
}

export interface SignatureInfo {
  path: string;
  status: "signed" | "unsigned" | "invalid" | "unknown";
  signer: string | null;
}

// ───── Dependency scanner ─────

export type VulnSeverity = "critical" | "high" | "moderate" | "low" | "unknown";

export interface VulnFinding {
  ecosystem: string;
  package: string;
  version: string;
  /** true: development-only, false: used at runtime, null: the file does not say. */
  dev: boolean | null;
  files: string[];
  id: string;
  cves: string[];
  aliases: string[];
  summary: string;
  severity: VulnSeverity;
  cvss: number | null;
  malware: boolean;
  fixedIn: string[];
  published: string;
  cwes: string[];
  /** CVSS vector string, empty when the advisory has none. */
  vector: string;
  references: Array<{ kind: string; url: string }>;
  /** Not in the previous scan of this folder. */
  isNew: boolean;
}

export interface VulnLockfileInfo {
  path: string;
  kind: string;
  packages: number;
  devPackages: number;
  skipped: number;
}

export interface VulnEcosystemSummary {
  id: string;
  label: string;
  packages: number;
  dbReady: boolean;
  dbUpdated: string | null;
  advisories: number;
}

export interface VulnReport {
  root: string;
  scannedAt: string;
  files: VulnLockfileInfo[];
  ecosystems: VulnEcosystemSummary[];
  packagesTotal: number;
  vulnerablePackages: number;
  skipped: number;
  counts: { critical: number; high: number; moderate: number; low: number; unknown: number; malware: number };
  findings: VulnFinding[];
  notes: string[];
  previousScan: string | null;
  newCount: number;
  /** Findings of the previous scan that are gone now. */
  resolved: number;
  /** The advisories came from osv.dev instead of the local databases. */
  online: boolean;
}

export interface VulnAdvisoryDetail {
  id: string;
  summary: string;
  details: string;
  published: string;
  modified: string;
  withdrawn: string;
  aliases: string[];
  related: string[];
  cwes: string[];
  severities: Array<[string, string]>;
  references: Array<[string, string]>;
  credits: string[];
  packages: Array<[string, string]>;
}

export interface ContainerImage {
  reference: string;
  repository: string;
  tag: string;
  digest: string | null;
  sources: string[];
  hygiene: string[];
}

export interface ContainerTool {
  name: string;
  path: string | null;
}

export interface ImageScanResult {
  reference: string;
  ok: boolean;
  error: string | null;
  findings: number;
  /** What was scanned, e.g. "Debian GNU/Linux 12 · 142 packages". */
  detail: string | null;
}

export interface ImageScan {
  engine: string;
  results: ImageScanResult[];
  findings: VulnFinding[];
}

export interface VulnWatchEntry {
  root: string;
  addedAt: string;
  lastChecked: string | null;
  vulnerablePackages: number;
  newFindings: number;
  lastError: string | null;
}

export interface VulnWatchResult {
  root: string;
  ok: boolean;
  error: string | null;
  vulnerablePackages: number;
  newFindings: number;
  newSerious: number;
}

export interface VulnDbStatus {
  id: string;
  label: string;
  ready: boolean;
  updated: string | null;
  advisories: number;
  packages: number;
  bytes: number;
}

export interface VulnDbProgress {
  ecosystem: string;
  stage: "downloading" | "indexing" | "done" | "error";
  percent: number;
  detail: string;
}

export interface LanguageCoverage {
  language: string;
  status: "scanned" | "partial" | "none";
  managers: string;
  note: string;
}

export interface BreachSourceInfo {
  id: string;
  name: string;
  kind: string;
  entryCount: number;
  importedAt: string;
}

export interface BreachRadarDbStatus {
  passwordHashCount: number;
  emailCount: number;
  domainCount: number;
  sources: BreachSourceInfo[];
  lastScanAt: string | null;
}

export interface BreachImportResult {
  source: BreachSourceInfo;
  addedHashes: number;
  addedEmails: number;
  addedDomains: number;
  skippedLines: number;
  status: BreachRadarDbStatus;
}

export interface BreachRadarFinding {
  id: string;
  service: string;
  username: string;
  url: string;
  updatedAt: string;
  ageDays: number;
  hibpCount: number;
  offlinePasswordSource: string | null;
  offlineEmailSource: string | null;
  offlineDomainSource: string | null;
  isCommonPattern: boolean;
  reuseCount: number;
  passwordScore: number;
  priority: "critical" | "high" | "medium" | "low";
  priorityScore: number;
  reasons: string[];
  recommendedAction: string;
}

export interface BreachRadarReport {
  totalEntries: number;
  analyzed: number;
  skipped: number;
  hibpEnabled: boolean;
  hibpChecked: number;
  hibpFailed: number;
  hibpError: string | null;
  criticalCount: number;
  highCount: number;
  mediumCount: number;
  breachedPasswordsCount: number;
  breachedEmailsCount: number;
  reusedCompromisedCount: number;
  scannedAt: string;
  queue: BreachRadarFinding[];
}

export interface SingleBreachCheckResult {
  kind: "password" | "email";
  hibpCount: number;
  hibpChecked: boolean;
  hibpError: string | null;
  offlineSource: string | null;
  isCommonPattern: boolean;
  passwordScore: number | null;
}
