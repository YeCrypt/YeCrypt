import { invoke } from "@tauri-apps/api/core";
import { listen, type UnlistenFn } from "@tauri-apps/api/event";
import { trackTask } from "./bgTasks";

/** `invoke`, but listed in the status center while it runs. */
function tracked<T>(label: string, route: string, cmd: string, args?: Record<string, unknown>): Promise<T> {
  return trackTask(label, route, () => invoke<T>(cmd, args));
}
import type {
  AddOtpRequest,
  ArchiveListingResult,
  AutoSyncStatus,
  CipherSuite,
  CloudFileItem,
  CloudProvider,
  BackupSource,
  CloudProviderStatus,
  SyncApplyResult,
  SyncPreview,
  VaultDiff,
  DiskEntryInfo,
  HiddenDiskCreateResult,
  MountedDiskInfo,
  AuditExportResult,
  BackupExportResult,
  BackupImportResult,
  ChecksumVerifyReport,
  CryptoProgress,
  DecryptedEnvEntry,
  DecryptedNote,
  DecryptedPasswordEntry,
  DecryptRequest,
  DecryptResult,
  EncryptRequest,
  EncryptResult,
  EnvEntryMetadata,
  EnvScanItem,
  EphemeralOpenResult,
  FileHashesReport,
  GenerateSecretRequest,
  GeneratedSecret,
  HardcodedSecretFinding,
  HardwareKeySummary,
  AccessReport,
  AtRestStatus,
  BackupComparison,
  BackupScheduleStatus,
  BackupVerification,
  IntegrityReport,
  PasswordVersionView,
  ReadOnlyStatus,
  ContextLockStatus,
  ProximityStatus,
  ArchiveReport,
  PortReport,
  LanguageCoverage,
  VulnDbProgress,
  VulnDbStatus,
  ContainerImage,
  ContainerTool,
  ImageScan,
  VulnAdvisoryDetail,
  VulnReport,
  VulnWatchEntry,
  VulnWatchResult,
  ConnReport,
  SignatureInfo,
  AnyInspection,
  BluetoothDeviceInfo,
  PanicHotkeyStatus,
  MiniVaultHotkeyStatus,
  MiniVaultLockState,
  VaultItemFields,
  VaultItemMetadata,
  DecryptedVaultItem,
  PortMonitorStatus,
  UpdateInfo,
  EnableAtRestResult,
  HelloAvailability,
  HistorySnapshot,
  ItemAttachment,
  HistoryVerifyResult,
  InMemoryPreviewResult,
  InspectReport,
  JobInfo,
  JobSpec,
  KeyPairSummary,
  BrowserBridgeStatus,
  Contact,
  ContactCard,
  ContactGroup,
  DecoyHealth,
  ShareInspection,
  ShareLogEntry,
  TrustStatus,
  LanFetchResult,
  LanHostStatus,
  HeirPlan,
  HeirPlanCreated,
  HeirStatus,
  SharedItem,
  ShareKind,
  LaunchAction,
  LicenseStatus,
  LockConfigPublic,
  ManifestCreateResult,
  ManifestVerifyReport,
  MergeResult,
  MetadataReport,
  MetadataStripResult,
  NoteMetadata,
  OtpBatchImportResult,
  OtpCodeView,
  PasswordCheckReport,
  PasswordCsvImportResult,
  MigrationExport,
  PasswordEntryMetadata,
  PasswordExportFormat,
  PasswordExportResult,
  RecoveryBundle,
  RotationStatus,
  NotifyConfig,
  ProtectedItemsMap,
  FileEntryMetadata,
  DecryptedFileEntry,
  ExpiringFile,
  TrashItem,
  PasswordHealthReport,
  RepairOutcome,
  RepairPreview,
  RollbackInfo,
  PathInfo,
  PortableStatus,
  SecurityAuditReport,
  SignResult,
  SigningKeySummary,
  SplitResult,
  StartWatchRequest,
  StegoCapacityReport,
  StegoEmbedResult,
  StegoExtractResult,
  TextDecryptRequest,
  TextDecryptResult,
  TextEncryptRequest,
  TextInspectReport,
  TraceCleanRequest,
  TraceCleanResult,
  TraceScanReport,
  VaultProfileInfo,
  VerifyLockResult,
  VerifySignatureReport,
  WatchRuleStatus,
  WatchStatus,
  WindowsIntegrationStatus,
  BreachImportResult,
  BreachRadarDbStatus,
  BreachRadarReport,
  SingleBreachCheckResult,
} from "../types/crypto";

export const api = {
  getPathInfo: (path: string) => invoke<PathInfo>("get_path_info", { path }),
  encryptTarget: (req: EncryptRequest) => invoke<EncryptResult>("encrypt_target", { req }),
  decryptTarget: (req: DecryptRequest) => tracked<DecryptResult>("Decrypting", "/decrypt", "decrypt_target", { req }),
  listYecArchive: (req: DecryptRequest) => invoke<ArchiveListingResult>("list_yec_archive", { req }),
  previewYecInMemory: (req: DecryptRequest) =>
    invoke<InMemoryPreviewResult>("preview_yec_in_memory", { req }),
  mountYecContainer: (
    req: DecryptRequest,
    capacityMib: number | null,
    driveLetter: string | null,
    autoDismountMinutes: number | null
  ) =>
    tracked<MountedDiskInfo>("Mounting .yec in memory", "/decrypt", "mount_yec_container", {
      req,
      capacityMib,
      driveLetter,
      autoDismountMinutes,
    }),
  inspectTarget: (filePath: string) => invoke<InspectReport>("inspect_target", { filePath }),
  hashFile: (filePath: string) => tracked<FileHashesReport>("Hashing a file", "/hashes", "hash_file", { filePath }),
  exportChecksums: (destPath: string, content: string) =>
    invoke<void>("export_checksums", { destPath, content }),
  verifyChecksums: (manifestPath: string) =>
    invoke<ChecksumVerifyReport>("verify_checksums", { manifestPath }),
  shredTarget: (path: string, passes: number) =>
    tracked<number>("Shredding files", "/shredder", "shred_target", { path, passes }),
  generateSecret: (req: GenerateSecretRequest) =>
    invoke<GeneratedSecret>("generate_secret", { req }),
  takeLaunchAction: () => invoke<LaunchAction | null>("take_launch_action"),
  confirmMasterPassphrase: (passphrase: string) =>
    invoke<void>("confirm_master_passphrase", { passphrase }),
  getLockStatus: () => invoke<LockConfigPublic>("get_lock_status"),
  setMasterLock: (
    passphrase: string,
    timeoutMinutes: number,
    selfDestroyEnabled: boolean,
    maxAttempts: number
  ) =>
    invoke<LockConfigPublic>("set_master_lock", {
      passphrase,
      timeoutMinutes,
      selfDestroyEnabled,
      maxAttempts,
    }),
  updateLockPolicy: (
    timeoutMinutes: number,
    selfDestroyEnabled: boolean,
    maxAttempts: number
  ) =>
    invoke<LockConfigPublic>("update_lock_policy", {
      timeoutMinutes,
      selfDestroyEnabled,
      maxAttempts,
    }),
  disableMasterLock: (passphrase: string) =>
    invoke<LockConfigPublic>("disable_master_lock", { passphrase }),
  verifyMasterLock: (passphrase: string) =>
    invoke<VerifyLockResult>("verify_master_lock", { passphrase }),
  getWindowsIntegrationStatus: () =>
    invoke<WindowsIntegrationStatus>("get_windows_integration_status"),
  setWindowsIntegration: (enable: boolean) =>
    invoke<WindowsIntegrationStatus>("set_windows_integration", { enable }),
  listKeys: () => invoke<KeyPairSummary[]>("list_keys"),
  startLanHost: () => invoke<LanHostStatus>("start_lan_host"),
  getLanHostStatus: () => invoke<LanHostStatus>("get_lan_host_status"),
  stopLanHost: () => invoke<LanHostStatus>("stop_lan_host"),
  fetchLanVault: (pairing: string) => invoke<LanFetchResult>("fetch_lan_vault", { pairing }),
  clearLanIncoming: () => invoke<void>("clear_lan_incoming"),
  getHeirPlan: () => invoke<HeirPlan | null>("get_heir_plan"),
  createHeirPlan: (params: {
    contactId: string;
    passphrase: string;
    days: number;
    packagePath: string;
    heartbeatPath: string;
    signingKeyId: string | null;
    signingPassphrase: string | null;
  }) => invoke<HeirPlanCreated>("create_heir_plan", params),
  updateHeirDays: (days: number) => invoke<HeirPlan>("update_heir_days", { days }),
  syncHeirHeartbeat: () => invoke<HeirPlan>("sync_heir_heartbeat"),
  deleteHeirPlan: () => invoke<void>("delete_heir_plan"),
  inspectHeirPackage: (packagePath: string) =>
    invoke<KeyPairSummary | null>("inspect_heir_package", { packagePath }),
  decryptHeirPackage: (packagePath: string, heartbeatPath: string, keyPassphrase: string | null) =>
    invoke<HeirStatus>("decrypt_heir_package", { packagePath, heartbeatPath, keyPassphrase }),
  listContacts: () => invoke<Contact[]>("list_contacts"),
  getContactCard: (keyId: string, name: string, signingKeyId: string | null) =>
    invoke<ContactCard>("get_contact_card", { keyId, name, signingKeyId }),
  addContact: (card: string, name: string | null) =>
    invoke<Contact>("add_contact", { card, name }),
  setContactVerified: (id: string, verified: boolean) =>
    invoke<Contact>("set_contact_verified", { id, verified }),
  setContactSigningKey: (id: string, signingPublicKeyB64: string) =>
    invoke<Contact>("set_contact_signing_key", { id, signingPublicKeyB64 }),
  deleteContact: (id: string) => invoke<void>("delete_contact", { id }),
  listContactGroups: () => invoke<ContactGroup[]>("list_contact_groups"),
  saveContactGroup: (id: string | null, name: string, memberIds: string[]) =>
    invoke<ContactGroup>("save_contact_group", { id, name, memberIds }),
  deleteContactGroup: (id: string) => invoke<void>("delete_contact_group", { id }),
  listShareLog: () => invoke<ShareLogEntry[]>("list_share_log"),
  setShareRotated: (id: string, rotated: boolean) =>
    invoke<void>("set_share_rotated", { id, rotated }),
  exportSharedItem: (params: {
    contactIds: string[];
    fromName: string;
    kind: ShareKind;
    label: string;
    itemId: string | null;
    data: Record<string, string>;
    destPath: string;
    signingKeyId: string | null;
    signingPassphrase: string | null;
  }) => invoke<void>("export_shared_item", params),
  inspectShareFile: (srcPath: string) =>
    invoke<ShareInspection>("inspect_share_file", { srcPath }),
  decryptSharedItem: (srcPath: string, keyPassphrase: string | null) =>
    invoke<SharedItem>("decrypt_shared_item", { srcPath, keyPassphrase }),
  getBrowserBridgeStatus: () => invoke<BrowserBridgeStatus>("get_browser_bridge_status"),
  setBrowserBridge: (enabled: boolean) => invoke<void>("set_browser_bridge", { enabled }),
  setBrowserExtensionIds: (ids: string[]) => invoke<void>("set_browser_extension_ids", { ids }),
  setBrowserAutoFill: (enabled: boolean) => invoke<void>("set_browser_auto_fill", { enabled }),
  setBrowserHosts: (install: boolean) => invoke<void>("set_browser_hosts", { install }),
  getDecoyHealth: () => invoke<DecoyHealth | null>("get_decoy_health"),
  testDecoyVault: (passphrase: string) => invoke<DecoyHealth>("test_decoy_vault", { passphrase }),
  refreshDecoyVault: (passphrase: string) => invoke<DecoyHealth>("refresh_decoy_vault", { passphrase }),
  getLanTrustStatus: () => invoke<TrustStatus>("get_lan_trust_status"),
  trustLanPeer: (name: string, pairingSecret: string) =>
    invoke<TrustStatus>("trust_lan_peer", { name, pairingSecret }),
  trustLanHostPeer: (name: string) => invoke<TrustStatus>("trust_lan_host_peer", { name }),
  forgetLanPeer: (id: string) => invoke<TrustStatus>("forget_lan_peer", { id }),
  setLanTrustListening: (enabled: boolean) =>
    invoke<TrustStatus>("set_lan_trust_listening", { enabled }),
  syncWithLanPeer: (id: string) => invoke<LanFetchResult>("sync_with_lan_peer", { id }),
  generateKey: (label: string, passphrase: string | null) =>
    tracked<KeyPairSummary>("Generating a PQC key", "/keys", "generate_key", { label, passphrase }),
  deleteKey: (keyId: string) => invoke<void>("delete_key", { keyId }),
  clearKeyVault: () => invoke<number>("clear_key_vault"),
  exportKey: (keyId: string, destPath: string) =>
    invoke<void>("export_key", { keyId, destPath }),
  importKey: (srcPath: string) => tracked<KeyPairSummary>("Importing a PQC key", "/keys", "import_key", { srcPath }),
  listSigningKeys: () => invoke<SigningKeySummary[]>("list_signing_keys"),
  generateSigningKey: (label: string, passphrase: string | null) =>
    invoke<SigningKeySummary>("generate_signing_key", { label, passphrase }),
  deleteSigningKey: (keyId: string) =>
    invoke<void>("delete_signing_key", { keyId }),
  signFile: (
    filePath: string,
    signaturePath: string,
    keyId: string,
    keyPassphrase: string | null
  ) =>
    invoke<SignResult>("sign_file", {
      filePath,
      signaturePath,
      keyId,
      keyPassphrase,
    }),
  verifySignature: (filePath: string, signaturePath: string) =>
    invoke<VerifySignatureReport>("verify_signature", {
      filePath,
      signaturePath,
    }),
  listNotesMetadata: () => invoke<NoteMetadata[]>("list_notes_metadata"),
  saveSecureNote: (
    keyId: string,
    notePassphrase: string,
    noteId: string | null,
    title: string,
    category: string,
    content: string,
    attachments?: ItemAttachment[]
  ) =>
    tracked<DecryptedNote>("Saving a secure note", "/notes", "save_secure_note", {
      keyId,
      notePassphrase,
      noteId,
      title,
      category,
      content,
      attachments,
    }),
  saveItemAttachment: (destPath: string, dataB64: string) =>
    invoke<number>("save_item_attachment", { destPath, dataB64 }),
  decryptSecureNote: (
    noteId: string,
    keyId: string,
    keyPassphrase: string | null,
    notePassphrase: string
  ) =>
    invoke<DecryptedNote>("decrypt_secure_note", {
      noteId,
      keyId,
      keyPassphrase,
      notePassphrase,
    }),
  deleteSecureNote: (noteId: string) =>
    invoke<void>("delete_secure_note", { noteId }),
  clearSecureNotes: () => invoke<number>("clear_secure_notes"),
  listPasswordMetadata: () =>
    invoke<PasswordEntryMetadata[]>("list_password_metadata"),
  savePasswordEntry: (params: {
    keyId: string;
    entryPassphrase: string;
    entryId: string | null;
    service: string;
    username: string;
    password: string;
    url: string;
    category: string;
    notes: string;
    attachments?: ItemAttachment[];
  }) => tracked<PasswordEntryMetadata>("Saving a password", "/passwords", "save_password_entry", params),
  decryptPasswordEntry: (
    entryId: string,
    keyId: string,
    keyPassphrase: string | null,
    entryPassphrase: string,
    quiet?: boolean
  ) =>
    invoke<DecryptedPasswordEntry>("decrypt_password_entry", {
      entryId,
      keyId,
      keyPassphrase,
      entryPassphrase,
      quiet,
    }),
  deletePasswordEntry: (entryId: string) =>
    invoke<void>("delete_password_entry", { entryId }),
  clearPasswordVault: () => invoke<number>("clear_password_vault"),
  openExternalUrl: (url: string) => invoke<void>("open_external_url", { url }),
  importPasswordsCsv: (
    keyId: string,
    entryPassphrase: string,
    csvPath: string,
    shredSource: boolean
  ) =>
    tracked<PasswordCsvImportResult>("Importing passwords", "/passwords", "import_passwords_csv", {
      keyId,
      entryPassphrase,
      csvPath,
      shredSource,
    }),
  shamirSplit: (secret: string, threshold: number, total: number) =>
    invoke<string[]>("shamir_split", { secret, threshold, total }),
  shamirCombine: (shares: string[]) =>
    invoke<string>("shamir_combine", { shares }),
  splitBinary: (filePath: string, partSizeMib: number) =>
    invoke<SplitResult>("split_binary", { filePath, partSizeMib }),
  mergeBinary: (partPath: string, destPath: string | null) =>
    invoke<MergeResult>("merge_binary", { partPath, destPath }),
  exportVaultBackup: (destPath: string, passphrase: string) =>
    tracked<BackupExportResult>("Exporting the vault backup", "/settings?tab=vault", "export_vault_backup", { destPath, passphrase }),
  importVaultBackup: (srcPath: string, passphrase: string, merge: boolean) =>
    tracked<BackupImportResult>("Importing a vault backup", "/settings?tab=vault", "import_vault_backup", {
      srcPath,
      passphrase,
      merge,
    }),
  listOtpCodes: () => invoke<OtpCodeView[]>("list_otp_codes"),
  addOtpEntry: (req: AddOtpRequest) =>
    tracked<OtpCodeView>("Adding a 2FA account", "/authenticator", "add_otp_entry", { req }),
  addOtpUri: (uri: string, category: string | null) =>
    tracked<OtpCodeView>("Adding a 2FA account", "/authenticator", "add_otp_uri", { uri, category }),
  importOtpUri: (uri: string, category: string | null) =>
    tracked<OtpBatchImportResult>("Importing 2FA accounts", "/authenticator", "import_otp_uri", { uri, category }),
  importOtpFile: (content: string, category: string | null) =>
    tracked<OtpBatchImportResult>("Importing 2FA accounts", "/authenticator", "import_otp_file", { content, category }),
  incrementHotp: (id: string) => invoke<OtpCodeView>("increment_hotp", { id }),
  deleteOtpEntry: (id: string) => invoke<void>("delete_otp_entry", { id }),
  clearOtpEntries: () => invoke<number>("clear_otp_entries"),
  stegoCapacity: (carrierPath: string) =>
    invoke<StegoCapacityReport>("stego_capacity", { carrierPath }),
  stegoEmbed: (carrierPath: string, payloadPath: string, outputPath: string) =>
    tracked<StegoEmbedResult>("Hiding data in an image", "/stego", "stego_embed", {
      carrierPath,
      payloadPath,
      outputPath,
    }),
  stegoExtract: (carrierPath: string, outputPath: string) =>
    tracked<StegoExtractResult>("Extracting hidden data", "/stego", "stego_extract", { carrierPath, outputPath }),
  scanMetadataPaths: (paths: string[]) =>
    invoke<string[]>("scan_metadata_paths", { paths }),
  inspectMetadata: (path: string) =>
    invoke<MetadataReport>("inspect_metadata", { path }),
  stripMetadata: (srcPath: string, destPath: string) =>
    tracked<MetadataStripResult>("Stripping metadata", "/metadata", "strip_metadata", { srcPath, destPath }),
  getHistoryStatus: () => invoke<HistorySnapshot>("get_history_status"),
  setHistoryEnabled: (enabled: boolean) =>
    invoke<HistorySnapshot>("set_history_enabled", { enabled }),
  clearHistory: () => invoke<HistorySnapshot>("clear_history"),
  verifyHistoryItem: (outputPath: string, expectedSha3256: string) =>
    invoke<HistoryVerifyResult>("verify_history_item", {
      outputPath,
      expectedSha3256,
    }),
  getPortableStatus: () => invoke<PortableStatus>("get_portable_status"),
  setPortableVaultDir: (customDir: string | null, migrateExisting: boolean) =>
    invoke<PortableStatus>("set_portable_vault_dir", {
      customDir,
      migrateExisting,
    }),
  relaunchApp: () => invoke<void>("relaunch_app"),
  getWatchStatus: () => invoke<WatchStatus>("get_watch_status"),
  startWatchFolder: (req: StartWatchRequest) =>
    invoke<WatchStatus>("start_watch_folder", { req }),
  stopWatchFolder: () => invoke<WatchStatus>("stop_watch_folder"),
  listWatchRules: () => invoke<WatchRuleStatus[]>("list_watch_rules"),
  startWatchRule: (req: StartWatchRequest, id?: string) =>
    invoke<WatchRuleStatus[]>("start_watch_rule", { id: id ?? null, req }),
  stopWatchRule: (id: string) => invoke<WatchRuleStatus[]>("stop_watch_rule", { id }),
  removeWatchRule: (id: string) => invoke<WatchRuleStatus[]>("remove_watch_rule", { id }),
  getSecurityAudit: () => invoke<SecurityAuditReport>("get_security_audit"),
  createFolderManifest: (
    folderPath: string,
    manifestPath: string,
    keyId: string,
    keyPassphrase: string | null
  ) =>
    tracked<ManifestCreateResult>("Creating a folder manifest", "/manifest", "create_folder_manifest_cmd", {
      folderPath,
      manifestPath,
      keyId,
      keyPassphrase,
    }),
  verifyFolderManifest: (folderPath: string, manifestPath: string) =>
    tracked<ManifestVerifyReport>("Verifying a folder manifest", "/manifest", "verify_folder_manifest_cmd", {
      folderPath,
      manifestPath,
    }),
  encryptTextMessage: (req: TextEncryptRequest) =>
    invoke<string>("encrypt_text_message", { req }),
  inspectTextMessage: (armored: string) =>
    invoke<TextInspectReport>("inspect_text_message", { armored }),
  decryptTextMessage: (req: TextDecryptRequest) =>
    invoke<TextDecryptResult>("decrypt_text_message", { req }),
  checkPasswordStrength: (password: string) =>
    invoke<PasswordCheckReport>("check_password_strength", { password }),
  listVaultProfiles: () => invoke<VaultProfileInfo[]>("list_vault_profiles"),
  switchVaultProfile: (profileId: string) =>
    invoke<PortableStatus>("switch_vault_profile", { profileId }),
  setDecoyLock: (decoyPassphrase: string | null) =>
    invoke<LockConfigPublic>("set_decoy_lock", { decoyPassphrase }),
  ephemeralOpenYec: (req: DecryptRequest) =>
    invoke<EphemeralOpenResult>("ephemeral_open_yec", { req }),
  shredEphemeralSessions: () => invoke<number>("shred_ephemeral_sessions"),
  listEphemeralSessions: () => invoke<string[]>("list_ephemeral_sessions"),
  saveBase64Png: (destPath: string, dataUrl: string) =>
    invoke<void>("save_base64_png", { destPath, dataUrl }),
  exportAuditReport: (
    outputPath: string,
    format: "md" | "json",
    signingKeyId: string | null,
    keyPassphrase: string | null
  ) =>
    invoke<AuditExportResult>("export_audit_report_cmd", {
      outputPath,
      format,
      signingKeyId,
      keyPassphrase,
    }),
  scanOsTraces: () => tracked<TraceScanReport>("Scanning OS traces", "/traces", "scan_os_traces_cmd"),
  cleanOsTraces: (req: TraceCleanRequest) =>
    tracked<TraceCleanResult>("Cleaning OS traces", "/traces", "clean_os_traces_cmd", { req }),
  scanEnvFiles: (rootDir: string) =>
    invoke<EnvScanItem[]>("scan_env_files_cmd", { rootDir }),
  scanHardcodedSecrets: (rootDir: string) =>
    invoke<HardcodedSecretFinding[]>("scan_hardcoded_secrets_cmd", { rootDir }),
  listEnvMetadata: () => invoke<EnvEntryMetadata[]>("list_env_metadata"),
  saveEnvEntry: (params: {
    keyId: string;
    entryPassphrase: string;
    entryId: string | null;
    projectName: string;
    environment: string;
    sourcePath: string;
    content: string;
  }) => tracked<EnvEntryMetadata>("Saving a .env project", "/env", "save_env_entry", params),
  importEnvFile: (params: {
    keyId: string;
    entryPassphrase: string;
    filePath: string;
    projectName: string;
    environment: string;
    shredSource: boolean;
  }) => tracked<EnvEntryMetadata>("Importing a .env file", "/env", "import_env_file_cmd", params),
  decryptEnvEntry: (
    entryId: string,
    keyId: string,
    keyPassphrase: string | null,
    entryPassphrase: string,
    quiet?: boolean
  ) =>
    invoke<DecryptedEnvEntry>("decrypt_env_entry", {
      entryId,
      keyId,
      keyPassphrase,
      entryPassphrase,
      quiet,
    }),
  deleteEnvEntry: (entryId: string) =>
    invoke<void>("delete_env_entry", { entryId }),
  clearEnvVault: () => invoke<number>("clear_env_vault"),
  listHardwareKeys: () => invoke<HardwareKeySummary[]>("list_hardware_keys"),
  enrollHardwareKey: (label: string) =>
    invoke<HardwareKeySummary>("enroll_hardware_key", { label }),
  setHardwareKeyUnlock: (keyId: string, enabled: boolean) =>
    invoke<void>("set_hardware_key_unlock", { keyId, enabled }),
  deleteHardwareKey: (keyId: string) =>
    invoke<void>("delete_hardware_key", { keyId }),
  enableHardwareKeyVaultUnlock: (keyId: string, passphrase: string) =>
    invoke<AtRestStatus>("enable_hardware_key_vault_unlock", { keyId, passphrase }),
  disableHardwareKeyVaultUnlock: (keyId: string) =>
    invoke<AtRestStatus>("disable_hardware_key_vault_unlock", { keyId }),
  setScreenLocked: (locked: boolean) => invoke<void>("set_screen_locked", { locked }),
  setMemoryLockMinutes: (minutes: number) =>
    invoke<AtRestStatus>("set_memory_lock_minutes_cmd", { minutes }),
  getReadOnly: () => invoke<ReadOnlyStatus>("get_read_only"),
  setReadOnly: (enabled: boolean, passphrase?: string) =>
    invoke<ReadOnlyStatus>("set_read_only", { enabled, passphrase }),
  getPasswordHistory: (entryId: string, keyPassphrase: string | null, entryPassphrase: string) =>
    invoke<PasswordVersionView[]>("get_password_history", { entryId, keyPassphrase, entryPassphrase }),
  restorePasswordVersion: (p: {
    entryId: string;
    versionIndex: number;
    keyId: string;
    keyPassphrase: string | null;
    entryPassphrase: string;
  }) => invoke<PasswordEntryMetadata>("restore_password_version", p),
  clearPasswordHistory: (entryId: string) =>
    invoke<number>("clear_password_history", { entryId }),
  getAccessReport: (days?: number) => invoke<AccessReport>("get_access_report", { days }),
  logSecretCopy: (kind: string, itemId: string, label: string) =>
    invoke<void>("log_secret_copy", { kind, itemId, label }).catch(() => {}),
  logBulkReveal: (kind: string, count: number) =>
    invoke<void>("log_bulk_reveal", { kind, count }).catch(() => {}),
  listTrash: () => invoke<TrashItem[]>("list_trash"),
  restoreTrashItem: (id: string) => invoke<string>("restore_trash_item", { id }),
  deleteTrashItem: (id: string) => invoke<void>("delete_trash_item", { id }),
  clearTrash: () => invoke<number>("clear_trash"),
  getProtectedItems: () => invoke<ProtectedItemsMap>("get_protected_items"),
  setItemProtected: (kind: string, id: string, protected_: boolean) =>
    invoke<void>("set_item_protected", { kind, id, protected: protected_ }),
  getDecoyItems: () => invoke<ProtectedItemsMap>("get_decoy_items"),
  setItemDecoy: (kind: string, id: string, decoy: boolean) =>
    invoke<void>("set_item_decoy", { kind, id, decoy }),
  listFileEntries: () => invoke<FileEntryMetadata[]>("list_file_entries"),
  listExpiringFiles: (withinDays?: number) =>
    invoke<ExpiringFile[]>("list_expiring_files", { withinDays }),
  saveFileEntry: (params: {
    keyId: string;
    entryPassphrase: string;
    label: string;
    expiresAt: string | null;
    filePath: string;
  }) => tracked<FileEntryMetadata>("Encrypting an attachment", "/files", "save_file_entry", params),
  saveFileBytesEntry: (params: {
    keyId: string;
    entryPassphrase: string;
    label: string;
    expiresAt: string | null;
    fileName: string;
    dataB64: string;
  }) => invoke<FileEntryMetadata>("save_file_bytes_entry", params),
  generateSshKey: (params: {
    keyId: string;
    entryPassphrase: string;
    label: string;
    comment: string;
    expiresAt: string | null;
  }) => tracked<FileEntryMetadata>("Generating an SSH key", "/files", "generate_ssh_key", params),
  importSshKey: (params: {
    keyId: string;
    entryPassphrase: string;
    label: string;
    expiresAt: string | null;
    filePath: string;
  }) => tracked<FileEntryMetadata>("Importing an SSH key", "/files", "import_ssh_key", params),
  decryptFileEntry: (entryId: string, keyId: string, keyPassphrase: string | null, entryPassphrase: string) =>
    invoke<DecryptedFileEntry>("decrypt_file_entry", { entryId, keyId, keyPassphrase, entryPassphrase }),
  exportFileEntry: (
    entryId: string,
    keyId: string,
    keyPassphrase: string | null,
    entryPassphrase: string,
    destPath: string
  ) =>
    invoke<number>("export_file_entry", { entryId, keyId, keyPassphrase, entryPassphrase, destPath }),
  updateFileEntry: (id: string, label: string, expiresAt: string | null) =>
    invoke<FileEntryMetadata>("update_file_entry", { id, label, expiresAt }),
  deleteFileEntry: (id: string) => invoke<void>("delete_file_entry", { id }),
  runSshAgentAdd: (params: {
    entryId: string;
    keyId: string;
    keyPassphrase: string | null;
    entryPassphrase: string;
    lifetimeMinutes: number | null;
    confirmEachUse: boolean;
  }) => invoke<string>("run_ssh_agent_add", params),
  sshAgentStatus: () =>
    invoke<{
      running: boolean;
      pipeName: string;
      keys: {
        entryId: string;
        label: string;
        fingerprint: string;
        comment: string;
        confirmEachUse: boolean;
        loadedAt: string;
        signCount: number;
      }[];
    }>("ssh_agent_status"),
  sshAgentStart: (pipeName?: string) =>
    invoke<{
      running: boolean;
      pipeName: string;
      keys: {
        entryId: string;
        label: string;
        fingerprint: string;
        comment: string;
        confirmEachUse: boolean;
        loadedAt: string;
        signCount: number;
      }[];
    }>("ssh_agent_start", { pipeName: pipeName ?? null }),
  sshAgentStop: () =>
    invoke<{
      running: boolean;
      pipeName: string;
      keys: {
        entryId: string;
        label: string;
        fingerprint: string;
        comment: string;
        confirmEachUse: boolean;
        loadedAt: string;
        signCount: number;
      }[];
    }>("ssh_agent_stop"),
  sshAgentLoadKey: (params: {
    entryId: string;
    keyId: string;
    keyPassphrase: string | null;
    entryPassphrase: string;
    confirmEachUse: boolean;
  }) =>
    invoke<{
      running: boolean;
      pipeName: string;
      keys: {
        entryId: string;
        label: string;
        fingerprint: string;
        comment: string;
        confirmEachUse: boolean;
        loadedAt: string;
        signCount: number;
      }[];
    }>("ssh_agent_load_key", params),
  sshAgentUnloadKey: (entryId: string) =>
    invoke<{
      running: boolean;
      pipeName: string;
      keys: {
        entryId: string;
        label: string;
        fingerprint: string;
        comment: string;
        confirmEachUse: boolean;
        loadedAt: string;
        signCount: number;
      }[];
    }>("ssh_agent_unload_key", { entryId }),
  sshAgentUnloadAll: () =>
    invoke<{
      running: boolean;
      pipeName: string;
      keys: {
        entryId: string;
        label: string;
        fingerprint: string;
        comment: string;
        confirmEachUse: boolean;
        loadedAt: string;
        signCount: number;
      }[];
    }>("ssh_agent_unload_all"),
  getGitIntegrationStatus: () =>
    invoke<{
      gitAvailable: boolean;
      gpgFormat: string | null;
      signingKey: string | null;
      commitGpgsign: string | null;
      credentialHelper: string | null;
    }>("get_git_integration_status"),
  configureGitSshSigning: (publicKey: string) =>
    invoke<{
      gitAvailable: boolean;
      gpgFormat: string | null;
      signingKey: string | null;
      commitGpgsign: string | null;
      credentialHelper: string | null;
    }>("configure_git_ssh_signing", { publicKey }),
  configureGitCredentialHelper: () =>
    invoke<{
      gitAvailable: boolean;
      gpgFormat: string | null;
      signingKey: string | null;
      commitGpgsign: string | null;
      credentialHelper: string | null;
    }>("configure_git_credential_helper"),
  clipboardGuardStatus: () =>
    invoke<{
      enabled: boolean;
      autoClearSeconds: number;
      notify: boolean;
      clearWinHistory: boolean;
      alertsCount: number;
      winHistoryClears: number;
      pendingAlert: {
        id: string;
        kind: string;
        preview: string;
        detectedAt: string;
        autoClearSeconds: number;
        cleared: boolean;
      } | null;
    }>("clipboard_guard_status"),
  clipboardGuardConfigure: (
    enabled: boolean,
    autoClearSeconds: number,
    notify: boolean,
    clearWinHistory?: boolean
  ) =>
    invoke<{
      enabled: boolean;
      autoClearSeconds: number;
      notify: boolean;
      clearWinHistory: boolean;
      alertsCount: number;
      winHistoryClears: number;
      pendingAlert: {
        id: string;
        kind: string;
        preview: string;
        detectedAt: string;
        autoClearSeconds: number;
        cleared: boolean;
      } | null;
    }>("clipboard_guard_configure", {
      enabled,
      autoClearSeconds,
      notify,
      clearWinHistory: clearWinHistory ?? null,
    }),
  clipboardGuardDismiss: (clearClipboard: boolean) =>
    invoke<{
      enabled: boolean;
      autoClearSeconds: number;
      notify: boolean;
      clearWinHistory: boolean;
      alertsCount: number;
      winHistoryClears: number;
      pendingAlert: null;
    }>("clipboard_guard_dismiss", { clearClipboard }),
  clipboardGuardClearNow: () =>
    invoke<{
      enabled: boolean;
      autoClearSeconds: number;
      notify: boolean;
      clearWinHistory: boolean;
      alertsCount: number;
      winHistoryClears: number;
      pendingAlert: null;
    }>("clipboard_guard_clear_now"),
  clipboardGuardTakePendingSecret: () =>
    invoke<[string, string] | null>("clipboard_guard_take_pending_secret"),
  getDeadMansSwitchStatus: () =>
    invoke<{
      enabled: boolean;
      checkInDays: number;
      lastCheckinUnix: number;
      lastCheckinAt: string;
      daysElapsed: number;
      daysRemaining: number;
      overdue: boolean;
      uploadHeirPackageToCloud: boolean;
      exportFolder: string | null;
      dismountVirtualDisks: boolean;
      invalidateExtensionSessions: boolean;
      lockVault: boolean;
      triggered: boolean;
      triggeredAt: string | null;
      lastActionSummary: string | null;
    }>("get_dead_mans_switch_status"),
  configureDeadMansSwitch: (params: {
    enabled: boolean;
    checkInDays: number;
    uploadHeirPackageToCloud: boolean;
    exportFolder: string | null;
    dismountVirtualDisks: boolean;
    invalidateExtensionSessions: boolean;
    lockVault: boolean;
  }) =>
    invoke<Awaited<ReturnType<typeof api.getDeadMansSwitchStatus>>>(
      "configure_dead_mans_switch",
      params
    ),
  checkinDeadMansSwitch: () =>
    invoke<Awaited<ReturnType<typeof api.getDeadMansSwitchStatus>>>(
      "checkin_dead_mans_switch"
    ),
  triggerLostDeviceLockdown: () =>
    invoke<Awaited<ReturnType<typeof api.getDeadMansSwitchStatus>>>(
      "trigger_lost_device_lockdown"
    ),
  getNotifyConfig: () => invoke<NotifyConfig>("get_notify_config"),
  setNotifyConfig: (config: NotifyConfig) => invoke<NotifyConfig>("set_notify_config", { config }),
  sendTestNotification: () => invoke<void>("send_test_notification"),
  exportAccessLog: (dest: string, days?: number) =>
    invoke<number>("export_access_log", { dest, days }),
  resolveAccessAlerts: () => invoke<void>("resolve_access_alerts"),
  clearAccessLog: (passphrase?: string) => invoke<number>("clear_access_log", { passphrase }),
  previewIntegrityRepair: (srcPath: string, passphrase: string, provider?: CloudProvider, remoteId?: string) =>
    invoke<RepairPreview>("preview_integrity_repair", { srcPath, provider, remoteId, passphrase }),
  applyIntegrityRepair: (srcPath: string, passphrase: string, provider?: CloudProvider, remoteId?: string) =>
    tracked<RepairOutcome>("Repairing damaged vault files", "/integrity", "apply_integrity_repair", {
      srcPath,
      provider,
      remoteId,
      passphrase,
    }),
  getIntegrityRollback: () => invoke<RollbackInfo | null>("get_integrity_rollback"),
  restoreIntegrityRollback: () => invoke<string[]>("restore_integrity_rollback"),
  clearIntegrityRollback: () => invoke<void>("clear_integrity_rollback"),
  verifyVaultIntegrity: () => invoke<IntegrityReport>("verify_vault_integrity"),
  compareBackupWithVault: (srcPath: string, passphrase: string) =>
    invoke<BackupComparison>("compare_backup_with_vault", { srcPath, passphrase }),
  getBackupSchedule: () => invoke<BackupScheduleStatus>("get_backup_schedule"),
  setBackupSchedule: (p: {
    enabled: boolean;
    intervalHours: number;
    keep: number;
    folder: string | null;
    cloudProvider: string | null;
    cloudProviders?: string[] | null;
    passphrase?: string;
  }) => invoke<BackupScheduleStatus>("set_backup_schedule", p),
  verifyCloudReplication: () =>
    tracked<BackupScheduleStatus>(
      "Verifying multi-cloud BLAKE3 hashes",
      "/settings?tab=vault",
      "verify_cloud_replication"
    ),
  runRestoreTestNow: () =>
    tracked<string>("Testing a backup restore", "/settings?tab=vault", "run_restore_test_now"),
  runBackupNow: () => invoke<string>("run_backup_now"),
  verifyBackupFile: (path: string) => invoke<BackupVerification>("verify_backup_file", { path }),
  restoreBackupFile: (path: string, merge: boolean) =>
    tracked<BackupImportResult>("Restoring a scheduled backup", "/settings?tab=vault", "restore_backup_file", { path, merge }),
  clearBackupSchedule: () => invoke<BackupScheduleStatus>("clear_backup_schedule"),
  getAtRestStatus: () => invoke<AtRestStatus>("get_at_rest_status"),
  enableAtRest: (passphrase: string) =>
    invoke<EnableAtRestResult>("enable_at_rest", { passphrase }),
  disableAtRest: (passphrase: string) =>
    invoke<AtRestStatus>("disable_at_rest", { passphrase }),
  checkForUpdate: () => invoke<UpdateInfo>("check_for_update"),
  installUpdate: () => invoke<void>("install_update"),
  getPanicHotkey: () => invoke<PanicHotkeyStatus>("get_panic_hotkey"),
  setPanicHotkey: (enabled: boolean, shortcut: string) =>
    invoke<PanicHotkeyStatus>("set_panic_hotkey", { enabled, shortcut }),
  getMiniVaultHotkey: () => invoke<MiniVaultHotkeyStatus>("get_mini_vault_hotkey"),
  setMiniVaultHotkey: (enabled: boolean, shortcut: string) =>
    invoke<MiniVaultHotkeyStatus>("set_mini_vault_hotkey", { enabled, shortcut }),
  toggleMiniVault: () => invoke<void>("toggle_mini_vault"),
  hideMiniVault: () => invoke<void>("hide_mini_vault"),
  getMiniVaultLockState: () => invoke<MiniVaultLockState>("get_mini_vault_lock_state"),
  listVaultItemMetadata: () =>
    invoke<VaultItemMetadata[]>("list_vault_item_metadata"),
  saveVaultItem: (params: {
    keyId: string;
    itemPassphrase: string;
    itemId: string | null;
    title: string;
    category: string;
    notes: string;
    fields: VaultItemFields;
  }) => tracked<DecryptedVaultItem>("Saving vault item", "/vault-items", "save_vault_item", params),
  decryptVaultItem: (
    itemId: string,
    keyId: string,
    keyPassphrase: string | null,
    itemPassphrase: string,
    quiet?: boolean
  ) =>
    invoke<DecryptedVaultItem>("decrypt_vault_item", {
      itemId,
      keyId,
      keyPassphrase,
      itemPassphrase,
      quiet,
    }),
  deleteVaultItem: (itemId: string) =>
    invoke<void>("delete_vault_item", { itemId }),
  clearVaultItems: () => invoke<number>("clear_vault_items"),
  getPortMonitorStatus: () => invoke<PortMonitorStatus>("get_port_monitor_status"),
  setPortMonitorConfig: (
    enabled: boolean,
    intervalSecs: number,
    alertUnsignedListening: boolean,
    alertUnusualConnections: boolean
  ) =>
    invoke<PortMonitorStatus>("set_port_monitor_config", {
      enabled,
      intervalSecs,
      alertUnsignedListening,
      alertUnusualConnections,
    }),
  dismissPortAlert: (id: string) =>
    invoke<PortMonitorStatus>("dismiss_port_alert", { id }),
  clearPortAlerts: () => invoke<PortMonitorStatus>("clear_port_alerts"),
  vulnScanProject: (rootDir: string, online = false) =>
    tracked<VulnReport>("Scanning dependencies", "/vuln-scan", "vuln_scan_project", { rootDir, online }),
  vulnScanRemoteRepo: (repoUrl: string, branch?: string, online = false, token?: string) =>
    tracked<{
      report: VulnReport;
      images: ContainerImage[];
      imageNotes: string[];
      provider: string;
      repoUrl: string;
    }>("Scanning remote repository", "/vuln-scan", "vuln_scan_remote_repo", {
      repoUrl,
      branch: branch ?? null,
      online,
      token: token ?? null,
    }),
  vulnAdvisoryDetail: (id: string) => invoke<VulnAdvisoryDetail>("vuln_advisory_detail", { id }),
  vulnImageTools: () => invoke<ContainerTool[]>("vuln_image_tools"),
  vulnFindImages: (rootDir: string) => invoke<[ContainerImage[], string[]]>("vuln_find_images", { rootDir }),
  scanContainerImages: (rootDir: string, engine: string, references: string[]) =>
    tracked<ImageScan>("Scanning container images", "/vuln-scan", "download_and_scan_images", { rootDir, engine, references }),
  vulnWatchList: () => invoke<VulnWatchEntry[]>("vuln_watch_list"),
  saveVulnWatch: (rootDir: string) => invoke<VulnWatchEntry[]>("save_vuln_watch", { rootDir }),
  deleteVulnWatch: (rootDir: string) => invoke<VulnWatchEntry[]>("delete_vuln_watch", { rootDir }),
  vulnCheckWatched: () => invoke<VulnWatchResult[]>("vuln_check_watched"),
  vulnDbStatus: () => invoke<VulnDbStatus[]>("vuln_db_status"),
  vulnCoverage: () => invoke<LanguageCoverage[]>("vuln_coverage"),
  downloadVulnDb: (ecosystems: string[]) =>
    tracked<VulnDbStatus[]>("Downloading vulnerability database", "/vuln-scan", "download_vuln_db", { ecosystems }),
  removeVulnDb: (ecosystemId: string) => invoke<VulnDbStatus[]>("remove_vuln_db", { ecosystemId }),
  exportVulnReport: (report: VulnReport, destPath: string, imageScan?: ImageScan | null) =>
    invoke<void>("export_vuln_report", { report, imageScan: imageScan ?? null, destPath }),
  onVulnDbProgress: (cb: (p: VulnDbProgress) => void): Promise<UnlistenFn> =>
    listen<VulnDbProgress>("vuln://db-progress", (event) => cb(event.payload)),
  scanPorts: () => invoke<PortReport>("scan_ports"),
  savePortBaseline: () => invoke<PortReport>("save_port_baseline"),
  scanConnections: () => invoke<ConnReport>("scan_connections"),
  checkSignatures: (paths: string[]) => invoke<SignatureInfo[]>("check_signatures", { paths }),
  exportPortReport: (destPath: string) => invoke<void>("export_port_report", { destPath }),
  endPortProcess: (pid: number, expectedName: string) => invoke<void>("end_port_process", { pid, expectedName }),
  listFirewallBlocks: () =>
    invoke<{ name: string; program: string; direction: string }[]>("list_firewall_blocks"),
  blockProcessFirewall: (programPath: string, processName: string) =>
    invoke<{ name: string; program: string; direction: string }[]>("block_process_firewall", {
      programPath,
      processName,
    }),
  unblockProcessFirewall: (programPath: string) =>
    invoke<{ name: string; program: string; direction: string }[]>("unblock_process_firewall", {
      programPath,
    }),
  listKubeMetadata: () =>
    invoke<{ id: string; keyId: string; createdAt: string; updatedAt: string }[]>("list_kube_metadata"),
  saveKubeEntry: (params: {
    keyId: string;
    entryPassphrase: string;
    id?: string | null;
    name: string;
    kind: string;
    target: string;
    sourcePath: string;
    content: string;
    shredSource?: boolean;
  }) =>
    invoke<{ id: string; keyId: string; createdAt: string; updatedAt: string }>("save_kube_entry", {
      ...params,
      id: params.id ?? null,
      shredSource: params.shredSource ?? false,
    }),
  decryptKubeEntry: (params: {
    id: string;
    keyId: string;
    keyPassphrase: string | null;
    entryPassphrase: string;
  }) =>
    invoke<{
      id: string;
      keyId: string;
      name: string;
      kind: string;
      target: string;
      sourcePath: string;
      content: string;
      createdAt: string;
      updatedAt: string;
    }>("decrypt_kube_entry", params),
  deleteKubeEntry: (id: string) => invoke<void>("delete_kube_entry", { id }),
  readDefaultKubeOrDocker: (kind: string) =>
    invoke<[string, string]>("read_default_kube_or_docker", { kind }),
  suggestSmartCompression: (path: string, preferred?: import("../types/crypto").CompressionAlgo) =>
    invoke<[import("../types/crypto").CompressionAlgo, string]>("suggest_smart_compression", {
      path,
      preferred: preferred ?? null,
    }),
  runCryptoBenchmark: () =>
    tracked<{
      cpuThreads: number;
      payloadMib: number;
      ciphers: { id: string; name: string; encryptMibS: number; decryptMibS: number }[];
      compressions: {
        id: string;
        name: string;
        compressMibS: number;
        decompressMibS: number;
        ratioPercent: number;
      }[];
      kdfs: { preset: string; memoryMib: number; iterations: number; durationMs: number }[];
      recommendations: {
        useCase: string;
        cipher: string;
        compression: string;
        kdf: string;
        reason: string;
      }[];
    }>("Running crypto benchmark", "/benchmark", "run_crypto_benchmark"),
  getDefaultDuplicateFolders: () => invoke<string[]>("get_default_duplicate_folders"),
  scanSensitiveDuplicates: (folders: string[], sensitiveOnly: boolean) =>
    tracked<{
      scannedFiles: number;
      totalGroups: number;
      wastedBytes: number;
      groups: {
        hashHex: string;
        size: number;
        sensitiveLabel: string | null;
        files: { path: string; name: string; modifiedUnix: number }[];
      }[];
    }>("Scanning for duplicate files", "/duplicates", "scan_sensitive_duplicates", { folders, sensitiveOnly }),
  inspectJwt: (token: string, verifyKey?: string) =>
    invoke<{
      algorithm: string;
      typ: string | null;
      kid: string | null;
      headerJson: string;
      payloadJson: string;
      signatureB64: string;
      issuer: string | null;
      subject: string | null;
      audience: string | null;
      issuedAt: number | null;
      notBefore: number | null;
      expiresAt: number | null;
      expired: boolean;
      notYetValid: boolean;
      expiresInSeconds: number | null;
      signatureValid: boolean | null;
      verificationDetail: string | null;
    }>("inspect_jwt", { token, verifyKey: verifyKey ?? null }),
  signJwt: (params: {
    algorithm: string;
    payloadJson: string;
    signingKey: string;
    expiresInSeconds?: number | null;
  }) =>
    invoke<{
      token: string;
      algorithm: string;
      headerJson: string;
      payloadJson: string;
      publicKeyHint: string | null;
    }>("sign_jwt", {
      algorithm: params.algorithm,
      payloadJson: params.payloadJson,
      signingKey: params.signingKey,
      expiresInSeconds: params.expiresInSeconds ?? null,
    }),
  inspectArchive: (path: string) => invoke<ArchiveReport>("inspect_archive", { path }),
  inspectFile: (path: string) => invoke<AnyInspection>("inspect_file", { path }),
  getProximityLock: () => invoke<ProximityStatus>("get_proximity_lock"),
  setProximityLock: (cfg: { enabled: boolean; deviceId: string; deviceName: string; awaySeconds: number }) =>
    invoke<ProximityStatus>("set_proximity_lock", cfg),
  listBluetoothDevices: () => invoke<BluetoothDeviceInfo[]>("list_bluetooth_devices"),
  getContextLock: () => invoke<ContextLockStatus>("get_context_lock"),
  setContextLock: (cfg: { onSleep: boolean; onSessionLock: boolean; onNetworkLoss: boolean }) =>
    invoke<ContextLockStatus>("set_context_lock", cfg),
  biometricAvailability: () => invoke<HelloAvailability>("biometric_availability"),
  enableBiometricUnlock: (passphrase: string) =>
    invoke<LockConfigPublic>("enable_biometric_unlock", { passphrase }),
  disableBiometricUnlock: () => invoke<LockConfigPublic>("disable_biometric_unlock"),
  unlockWithBiometric: () => invoke<VerifyLockResult>("unlock_with_biometric"),
  unlockWithHardwareKey: () =>
    invoke<VerifyLockResult>("unlock_with_hardware_key"),
  getLicenseStatus: () => invoke<LicenseStatus>("get_license_status"),
  activateLicense: (token: string) =>
    invoke<LicenseStatus>("activate_license", { token }),
  clearLicense: () => invoke<void>("clear_license"),
  createHiddenDisk: (params: {
    containerPath: string;
    sizeMb: number;
    outerPassphrase: string;
    hiddenPassphrase: string | null;
    hiddenPercent: number;
    outerLabel: string | null;
    hiddenLabel: string | null;
    cipher: CipherSuite;
  }) => tracked<HiddenDiskCreateResult>("Creating a hidden disk", "/disks", "create_hidden_disk_cmd", params),
  mountHiddenDisk: (params: {
    containerPath: string;
    passphrase: string;
    protectHiddenPassphrase: string | null;
    driveLetter: string | null;
    autoDismountMinutes: number | null;
  }) => invoke<MountedDiskInfo>("mount_hidden_disk", params),
  dismountHiddenDisk: (mountId: string) =>
    invoke<void>("dismount_hidden_disk", { mountId }),
  dismountAllHiddenDisks: () =>
    invoke<number>("dismount_all_hidden_disks"),
  listMountedDisks: () => invoke<MountedDiskInfo[]>("list_mounted_disks"),
  diskListEntries: (mountId: string, dirPath: string) =>
    invoke<DiskEntryInfo[]>("disk_list_entries", { mountId, dirPath }),
  diskCreateDir: (mountId: string, dirPath: string) =>
    invoke<void>("disk_create_dir", { mountId, dirPath }),
  diskImportFile: (mountId: string, hostPath: string, diskDir: string) =>
    tracked<DiskEntryInfo>("Copying a file into the disk", "/disks", "disk_import_file", { mountId, hostPath, diskDir }),
  diskExtractFile: (mountId: string, diskPath: string, hostDest: string) =>
    invoke<void>("disk_extract_file", { mountId, diskPath, hostDest }),
  diskDeleteEntry: (mountId: string, diskPath: string) =>
    invoke<void>("disk_delete_entry", { mountId, diskPath }),
  diskRenameEntry: (mountId: string, fromPath: string, toPath: string) =>
    invoke<void>("disk_rename_entry", { mountId, fromPath, toPath }),
  diskImportFolder: (mountId: string, hostDir: string, diskDir: string) =>
    tracked<number>("Copying a folder into the disk", "/disks", "disk_import_folder", { mountId, hostDir, diskDir }),
  getCloudStatus: () => invoke<CloudProviderStatus[]>("get_cloud_status"),
  setCloudClientConfig: (params: {
    provider: CloudProvider;
    clientId: string;
    clientSecret: string | null;
  }) => invoke<CloudProviderStatus[]>("set_cloud_client_config", params),
  saveCloudProviderSettings: (params: {
    provider: CloudProvider;
    clientId: string;
    clientSecret: string | null;
    settings: Record<string, string>;
  }) => invoke<CloudProviderStatus[]>("save_cloud_provider_settings", params),
  compareVaultVersions: (
    a: BackupSource,
    passphraseA: string,
    b: BackupSource,
    passphraseB: string
  ) => invoke<VaultDiff>("compare_vault_versions", { a, passphraseA, b, passphraseB }),
  previewSyncConflicts: (remote: BackupSource, passphrase: string) =>
    invoke<SyncPreview>("preview_sync_conflicts", { remote, passphrase }),
  applySyncResolution: (
    remote: BackupSource,
    passphrase: string,
    choices: Record<string, "local" | "remote">
  ) => invoke<SyncApplyResult>("apply_sync_resolution", { remote, passphrase, choices }),
  connectCloudProvider: (provider: CloudProvider) =>
    invoke<CloudProviderStatus[]>("connect_cloud_provider", { provider }),
  disconnectCloudProvider: (provider: CloudProvider) =>
    invoke<CloudProviderStatus[]>("disconnect_cloud_provider", { provider }),
  listCloudFiles: (provider: CloudProvider) =>
    invoke<CloudFileItem[]>("list_cloud_files", { provider }),
  syncBackupToCloud: (provider: CloudProvider, passphrase: string) =>
    tracked<CloudFileItem>("Uploading the backup to the cloud", "/cloud", "sync_backup_to_cloud", { provider, passphrase }),
  restoreBackupFromCloud: (params: {
    provider: CloudProvider;
    remoteId: string;
    passphrase: string;
    merge: boolean;
  }) => tracked<BackupImportResult>("Restoring the backup from the cloud", "/cloud", "restore_backup_from_cloud", params),
  uploadFileToCloud: (provider: CloudProvider, localPath: string) =>
    invoke<CloudFileItem>("upload_file_to_cloud", { provider, localPath }),
  downloadFileFromCloud: (provider: CloudProvider, remoteId: string, destPath: string) =>
    invoke<void>("download_file_from_cloud", { provider, remoteId, destPath }),
  deleteCloudFile: (provider: CloudProvider, remoteId: string) =>
    invoke<void>("delete_cloud_file", { provider, remoteId }),
  getAutoSyncStatus: () => invoke<AutoSyncStatus>("get_auto_sync_status"),
  configureAutoSync: (params: {
    enabled: boolean;
    provider: CloudProvider;
    maxVersions: number;
    syncWatchFolder: boolean;
    passphrase: string | null;
  }) => invoke<AutoSyncStatus>("configure_auto_sync", params),
  clearAutoSyncSession: () => invoke<void>("clear_auto_sync_session"),
  analyzePasswordHealth: (
    keyPassphrases: Record<string, string>,
    entryPassphrase: string,
    maxAgeDays: number,
    checkBreaches = false
  ) =>
    tracked<PasswordHealthReport>("Analysing password health", "/health", "analyze_password_health", {
      keyPassphrases,
      entryPassphrase,
      maxAgeDays,
      checkBreaches,
    }),
  onHealthProgress: (cb: (p: { done: number; total: number }) => void): Promise<UnlistenFn> =>
    listen<{ done: number; total: number }>("health://progress", (event) => cb(event.payload)),
  exportPasswords: (
    keyPassphrases: Record<string, string>,
    entryPassphrase: string,
    format: PasswordExportFormat,
    destPath: string
  ) =>
    invoke<PasswordExportResult>("export_passwords", {
      keyPassphrases,
      entryPassphrase,
      format,
      destPath,
    }),
  generateRecoveryKey: (
    passphrase: string,
    shareThreshold: number | null,
    shareTotal: number | null
  ) =>
    invoke<RecoveryBundle>("generate_recovery_key", { passphrase, shareThreshold, shareTotal }),
  recoverMasterLock: (entries: string[], newPassphrase: string) =>
    invoke<LockConfigPublic>("recover_master_lock", { entries, newPassphrase }),
  revokeRecoveryKey: (passphrase: string) =>
    invoke<LockConfigPublic>("revoke_recovery_key", { passphrase }),
  getRotationStatus: () => invoke<RotationStatus>("get_rotation_status"),
  setRotationPolicy: (
    enabled: boolean,
    passwordMaxAgeDays: number,
    keyMaxAgeDays: number,
    warnBeforeDays: number
  ) =>
    invoke<RotationStatus>("set_rotation_policy", {
      enabled,
      passwordMaxAgeDays,
      keyMaxAgeDays,
      warnBeforeDays,
    }),
  snoozeRotation: (id: string, days: number) =>
    invoke<RotationStatus>("snooze_rotation", { id, days }),
  exportOtpUris: (destPath: string) => invoke<number>("export_otp_uris", { destPath }),
  exportOtpMigration: (accountsPerQr: number) =>
    invoke<MigrationExport>("export_otp_migration", { accountsPerQr }),
  onTransferProgress: (cb: (p: { done: number; total: number }) => void): Promise<UnlistenFn> =>
    listen<{ done: number; total: number }>("transfer://progress", (event) => cb(event.payload)),
  enqueueJob: (spec: JobSpec) => invoke<JobInfo>("enqueue_job", { spec }),
  listJobs: () => invoke<JobInfo[]>("list_jobs"),
  cancelJob: (id: number) => invoke<void>("cancel_job", { id }),
  cancelAllJobs: () => invoke<number>("cancel_all_jobs"),
  clearFinishedJobs: () => invoke<JobInfo[]>("clear_finished_jobs"),
  onJobUpdate: (cb: (job: JobInfo) => void): Promise<UnlistenFn> =>
    listen<JobInfo>("jobs://update", (event) => cb(event.payload)),
  onProgress: (cb: (progress: CryptoProgress) => void): Promise<UnlistenFn> =>
    listen<CryptoProgress>("crypto://progress", (event) => cb(event.payload)),
  scanBrowserHistoryThreats: (
    limitPerProfile?: number,
    customDomains?: string[],
    includeHeuristics?: boolean
  ) =>
    tracked<{
      scannedAt: string;
      profiles: {
        browser: string;
        profile: string;
        dbPath: string;
        urlsScanned: number;
      }[];
      totalUrlsScanned: number;
      datasetsUsed: string[];
      datasetEntriesLoaded: number;
      counts: {
        high: number;
        medium: number;
        low: number;
      };
      findings: {
        browser: string;
        profile: string;
        url: string;
        domain: string;
        title: string;
        visitCount: number;
        lastVisitUnix: number | null;
        severity: "high" | "medium" | "low";
        threatType:
          | "phishing"
          | "malware"
          | "ransomware"
          | "spam"
          | "spyware"
          | "adware";
        category: string;
        reason: string;
        targetBrand: string | null;
      }[];
    }>("Scanning browser history", "/browser-scan", "scan_browser_history_threats", {
      limitPerProfile: limitPerProfile ?? null,
      customDomains: customDomains ?? null,
      includeHeuristics: includeHeuristics ?? null,
    }),
  listThreatDatasets: () =>
    invoke<
      {
        id: string;
        name: string;
        description: string;
        kind: "urls" | "domains";
        threatType:
          | "phishing"
          | "malware"
          | "ransomware"
          | "spam"
          | "spyware"
          | "adware";
        sourceUrl: string;
        builtin: boolean;
        downloaded: boolean;
        enabled: boolean;
        entryCount: number;
        lineCount?: number | null;
        sourceRepo?: string | null;
        sizeBytes: number;
        updatedAt: string | null;
      }[]
    >("list_threat_datasets"),
  updateThreatDataset: (id: string) =>
    tracked<{
      id: string;
      name: string;
      description: string;
      kind: "urls" | "domains";
      threatType:
        | "phishing"
        | "malware"
        | "ransomware"
        | "spam"
        | "spyware"
        | "adware";
      sourceUrl: string;
      builtin: boolean;
      downloaded: boolean;
      enabled: boolean;
      entryCount: number;
      lineCount?: number | null;
      sourceRepo?: string | null;
      sizeBytes: number;
      updatedAt: string | null;
    }>(`Updating dataset: ${id}`, "/browser-scan", "update_threat_dataset", { id }),
  toggleThreatDataset: (id: string, enabled: boolean) =>
    invoke<
      {
        id: string;
        name: string;
        description: string;
        kind: "urls" | "domains";
        threatType:
          | "phishing"
          | "malware"
          | "ransomware"
          | "spam"
          | "spyware"
          | "adware";
        sourceUrl: string;
        builtin: boolean;
        downloaded: boolean;
        enabled: boolean;
        entryCount: number;
        lineCount?: number | null;
        sourceRepo?: string | null;
        sizeBytes: number;
        updatedAt: string | null;
      }[]
    >("toggle_threat_dataset", { id, enabled }),
  deleteThreatDataset: (id: string) =>
    invoke<
      {
        id: string;
        name: string;
        description: string;
        kind: "urls" | "domains";
        threatType:
          | "phishing"
          | "malware"
          | "ransomware"
          | "spam"
          | "spyware"
          | "adware";
        sourceUrl: string;
        builtin: boolean;
        downloaded: boolean;
        enabled: boolean;
        entryCount: number;
        lineCount?: number | null;
        sourceRepo?: string | null;
        sizeBytes: number;
        updatedAt: string | null;
      }[]
    >("delete_threat_dataset", { id }),
  importCustomThreatDataset: (
    filePath: string,
    name?: string,
    threatType?: string
  ) =>
    tracked<{
      id: string;
      name: string;
      description: string;
      kind: "urls" | "domains";
      threatType:
        | "phishing"
        | "malware"
        | "ransomware"
        | "spam"
        | "spyware"
        | "adware";
      sourceUrl: string;
      builtin: boolean;
      downloaded: boolean;
      enabled: boolean;
      entryCount: number;
      lineCount?: number | null;
      sourceRepo?: string | null;
      sizeBytes: number;
      updatedAt: string | null;
    }>("Importing threat dataset", "/browser-scan", "import_custom_threat_dataset", {
      filePath,
      name: name ?? null,
      threatType: threatType ?? null,
    }),
  addCustomOnlineDataset: (
    url: string,
    name?: string,
    kind?: "auto" | "urls" | "domains",
    threatType?: string
  ) =>
    tracked<{
      id: string;
      name: string;
      description: string;
      kind: "urls" | "domains";
      threatType:
        | "phishing"
        | "malware"
        | "ransomware"
        | "spam"
        | "spyware"
        | "adware";
      sourceUrl: string;
      builtin: boolean;
      downloaded: boolean;
      enabled: boolean;
      entryCount: number;
      lineCount?: number | null;
      sourceRepo?: string | null;
      sizeBytes: number;
      updatedAt: string | null;
    }>("Downloading custom threat dataset", "/browser-scan", "add_custom_online_dataset", {
      url,
      name: name ?? null,
      kind: kind ?? null,
      threatType: threatType ?? null,
    }),
  saveBrowserScanReport: (path: string, content: string) =>
    invoke<void>("save_browser_scan_report", { path, content }),
  listInAppNotifications: () =>
    invoke<
      {
        id: string;
        category: string;
        title: string;
        body: string;
        route: string;
        createdAt: string;
        read: boolean;
      }[]
    >("list_in_app_notifications"),
  markNotificationsRead: () =>
    invoke<
      {
        id: string;
        category: string;
        title: string;
        body: string;
        route: string;
        createdAt: string;
        read: boolean;
      }[]
    >("mark_notifications_read"),
  clearInAppNotifications: () => invoke<void>("clear_in_app_notifications"),
  onInAppNotification: (
    cb: (n: {
      id: string;
      category: string;
      title: string;
      body: string;
      route: string;
      createdAt: string;
      read: boolean;
    }) => void
  ): Promise<UnlistenFn> =>
    listen("app://notification", (event) => cb(event.payload as Parameters<typeof cb>[0])),
  scanBrowserExtensions: (checkStoreStatus?: boolean) =>
    tracked<{
      scannedAt: string;
      checkedStores: boolean;
      counts: {
        total: number;
        high: number;
        medium: number;
        low: number;
        clean: number;
        removedFromStore: number;
        sideloaded: number;
      };
      extensions: {
        browser: string;
        profile: string;
        id: string;
        name: string;
        version: string;
        manifestVersion: number;
        description: string;
        risk: "high" | "medium" | "low" | "clean";
        storeStatus: "verified" | "removed" | "sideloaded" | "unchecked";
        storeSource: string;
        flaggedPermissions: string[];
        allPermissions: string[];
        hostPermissions: string[];
        reasons: string[];
      }[];
    }>("Auditing browser extensions", "/browser-scan", "scan_browser_extensions", {
      checkStoreStatus: checkStoreStatus ?? false,
    }),
  runNetworkSecurityAudit: () =>
    tracked<{
      scannedAt: string;
      wifi: {
        connected: boolean;
        interfaceName: string;
        ssid: string;
        bssid: string;
        authentication: string;
        cipher: string;
        radioType: string;
        signalPercent: number | null;
        securityLevel: "secure" | "weak" | "open" | "disconnected";
        summary: string;
      };
      dns: {
        servers: string[];
        dohConfiguredServers: string[];
        autoDohEnabled: boolean;
        knownEncryptedProvider: string | null;
        status: "encrypted" | "capable" | "plaintext" | "unknown";
        summary: string;
      };
      gatewayIp: string | null;
      gatewayMac: string | null;
      pinnedGatewayIp: string | null;
      pinnedGatewayMac: string | null;
      arpMonitorEnabled: boolean;
      duplicateMacDetected: boolean;
      arpEntries: {
        ip: string;
        mac: string;
        entryType: string;
        isGateway: boolean;
        duplicateMac: boolean;
      }[];
      alerts: {
        id: string;
        detectedAt: string;
        gatewayIp: string;
        expectedMac: string;
        observedMac: string;
        message: string;
      }[];
    }>("Auditing Wi-Fi & network security", "/network-audit", "run_network_security_audit"),
  setArpMonitor: (enabled: boolean) =>
    invoke<boolean>("set_arp_monitor", { enabled }),
  resetGatewayPin: () => invoke<void>("reset_gateway_pin"),
  getFimStatus: () =>
    invoke<{
      enabled: boolean;
      intervalSeconds: number;
      folders: string[];
      baselineCount: number;
      lastScanAt: string | null;
      alerts: {
        id: string;
        detectedAt: string;
        kind: "created" | "modified" | "deleted";
        path: string;
        folder: string;
        oldHash: string | null;
        newHash: string | null;
      }[];
    }>("get_fim_status"),
  getDefaultFimFolders: () => invoke<string[]>("get_default_fim_folders"),
  setFimConfig: (enabled: boolean, intervalSeconds: number, folders: string[]) =>
    invoke<{
      enabled: boolean;
      intervalSeconds: number;
      folders: string[];
      baselineCount: number;
      lastScanAt: string | null;
      alerts: {
        id: string;
        detectedAt: string;
        kind: "created" | "modified" | "deleted";
        path: string;
        folder: string;
        oldHash: string | null;
        newHash: string | null;
      }[];
    }>("set_fim_config", { enabled, intervalSeconds, folders }),
  rebuildFimBaseline: () =>
    tracked<{
      enabled: boolean;
      intervalSeconds: number;
      folders: string[];
      baselineCount: number;
      lastScanAt: string | null;
      alerts: {
        id: string;
        detectedAt: string;
        kind: "created" | "modified" | "deleted";
        path: string;
        folder: string;
        oldHash: string | null;
        newHash: string | null;
      }[];
    }>("Rebuilding FIM BLAKE3 baseline", "/fim", "rebuild_fim_baseline"),
  scanFimNow: () =>
    tracked<{
      enabled: boolean;
      intervalSeconds: number;
      folders: string[];
      baselineCount: number;
      lastScanAt: string | null;
      alerts: {
        id: string;
        detectedAt: string;
        kind: "created" | "modified" | "deleted";
        path: string;
        folder: string;
        oldHash: string | null;
        newHash: string | null;
      }[];
    }>("Checking file integrity (BLAKE3)", "/fim", "scan_fim_now"),
  clearFimAlerts: () =>
    invoke<{
      enabled: boolean;
      intervalSeconds: number;
      folders: string[];
      baselineCount: number;
      lastScanAt: string | null;
      alerts: {
        id: string;
        detectedAt: string;
        kind: "created" | "modified" | "deleted";
        path: string;
        folder: string;
        oldHash: string | null;
        newHash: string | null;
      }[];
    }>("clear_fim_alerts"),
  getBrowserScanSchedule: () =>
    invoke<{
      enabled: boolean;
      intervalHours: number;
      autoUpdateDatasets: boolean;
      checkExtensionsStores: boolean;
      includeHeuristics: boolean;
      lastRunAt: string | null;
      history: {
        id: string;
        ranAt: string;
        trigger: "manual" | "scheduled";
        urlsScanned: number;
        threatsFound: number;
        newThreats: number;
        extensionsScanned: number;
        removedExtensions: number;
        datasetsUpdated: number;
      }[];
    }>("get_browser_scan_schedule"),
  setBrowserScanSchedule: (params: {
    enabled: boolean;
    intervalHours: number;
    autoUpdateDatasets: boolean;
    checkExtensionsStores: boolean;
    includeHeuristics: boolean;
  }) =>
    invoke<{
      enabled: boolean;
      intervalHours: number;
      autoUpdateDatasets: boolean;
      checkExtensionsStores: boolean;
      includeHeuristics: boolean;
      lastRunAt: string | null;
      history: {
        id: string;
        ranAt: string;
        trigger: "manual" | "scheduled";
        urlsScanned: number;
        threatsFound: number;
        newThreats: number;
        extensionsScanned: number;
        removedExtensions: number;
        datasetsUpdated: number;
      }[];
    }>("set_browser_scan_schedule", params),
  runScheduledBrowserScanNow: () =>
    tracked<{
      enabled: boolean;
      intervalHours: number;
      autoUpdateDatasets: boolean;
      checkExtensionsStores: boolean;
      includeHeuristics: boolean;
      lastRunAt: string | null;
      history: {
        id: string;
        ranAt: string;
        trigger: "manual" | "scheduled";
        urlsScanned: number;
        threatsFound: number;
        newThreats: number;
        extensionsScanned: number;
        removedExtensions: number;
        datasetsUpdated: number;
      }[];
    }>("Running scheduled browser audit", "/browser-scan", "run_scheduled_browser_scan_now"),
  clearBrowserScanHistory: () =>
    invoke<{
      enabled: boolean;
      intervalHours: number;
      autoUpdateDatasets: boolean;
      checkExtensionsStores: boolean;
      includeHeuristics: boolean;
      lastRunAt: string | null;
      history: {
        id: string;
        ranAt: string;
        trigger: "manual" | "scheduled";
        urlsScanned: number;
        threatsFound: number;
        newThreats: number;
        extensionsScanned: number;
        removedExtensions: number;
        datasetsUpdated: number;
      }[];
    }>("clear_browser_scan_history"),
  scanStartupPersistence: () =>
    tracked<{
      scannedAt: string;
      total: number;
      signedValid: number;
      unsignedOrInvalid: number;
      entries: {
        id: string;
        source: string;
        location: string;
        name: string;
        command: string;
        executablePath: string | null;
        exists: boolean;
        blake3: string | null;
        signatureStatus: "Valid" | "NotSigned" | "Invalid" | "Unknown";
        signer: string | null;
      }[];
      status: {
        enabled: boolean;
        intervalSeconds: number;
        baselineCount: number;
        lastScanAt: string | null;
        alerts: {
          id: string;
          detectedAt: string;
          source: string;
          name: string;
          location: string;
          command: string;
          signatureStatus: string;
        }[];
      };
    }>("Auditing Windows startup & persistence", "/startup-audit", "scan_startup_persistence"),
  rebuildStartupBaseline: () =>
    tracked<{
      scannedAt: string;
      total: number;
      signedValid: number;
      unsignedOrInvalid: number;
      entries: {
        id: string;
        source: string;
        location: string;
        name: string;
        command: string;
        executablePath: string | null;
        exists: boolean;
        blake3: string | null;
        signatureStatus: "Valid" | "NotSigned" | "Invalid" | "Unknown";
        signer: string | null;
      }[];
      status: {
        enabled: boolean;
        intervalSeconds: number;
        baselineCount: number;
        lastScanAt: string | null;
        alerts: {
          id: string;
          detectedAt: string;
          source: string;
          name: string;
          location: string;
          command: string;
          signatureStatus: string;
        }[];
      };
    }>("Rebuilding startup baseline", "/startup-audit", "rebuild_startup_baseline"),
  getStartupAuditStatus: () =>
    invoke<{
      enabled: boolean;
      intervalSeconds: number;
      baselineCount: number;
      lastScanAt: string | null;
      alerts: {
        id: string;
        detectedAt: string;
        source: string;
        name: string;
        location: string;
        command: string;
        signatureStatus: string;
      }[];
    }>("get_startup_audit_status"),
  setStartupAuditConfig: (enabled: boolean, intervalSeconds: number) =>
    invoke<{
      enabled: boolean;
      intervalSeconds: number;
      baselineCount: number;
      lastScanAt: string | null;
      alerts: {
        id: string;
        detectedAt: string;
        source: string;
        name: string;
        location: string;
        command: string;
        signatureStatus: string;
      }[];
    }>("set_startup_audit_config", { enabled, intervalSeconds }),
  clearStartupAlerts: () =>
    invoke<{
      enabled: boolean;
      intervalSeconds: number;
      baselineCount: number;
      lastScanAt: string | null;
      alerts: {
        id: string;
        detectedAt: string;
        source: string;
        name: string;
        location: string;
        command: string;
        signatureStatus: string;
      }[];
    }>("clear_startup_alerts"),

  scanProcessGuard: (resolveDns?: boolean) =>
    tracked<{
      scannedAt: string;
      totalProcesses: number;
      totalConnections: number;
      unsignedWithNetwork: number;
      unusualPathCount: number;
      threatMatches: number;
      datasetEntries: number;
      entries: {
        pid: number;
        processName: string;
        executablePath: string | null;
        blake3: string | null;
        signatureStatus: "Valid" | "NotSigned" | "Invalid" | "Unknown";
        signer: string | null;
        unusualPath: boolean;
        unusualPathReason: string | null;
        isYecrypt: boolean;
        connectionCount: number;
        publicConnectionCount: number;
        threatMatchCount: number;
        riskLevel: "Critical" | "High" | "Medium" | "Low";
        connections: {
          localAddress: string;
          localPort: number;
          remoteAddress: string;
          remotePort: number;
          remoteHost: string | null;
          state: string;
          remoteKind: string;
          threatMatch: {
            feedName: string;
            threatType: string;
            matchedOn: string;
          } | null;
        }[];
      }[];
      status: {
        enabled: boolean;
        intervalSeconds: number;
        lastScanAt: string | null;
        datasetEntries: number;
        alerts: {
          id: string;
          detectedAt: string;
          pid: number;
          processName: string;
          executablePath: string | null;
          signatureStatus: string;
          unusualPath: boolean;
          remoteAddress: string;
          remotePort: number;
          reason: string;
        }[];
      };
    }>("Inspecting processes & sockets", "/process-guard", "scan_process_guard", { resolveDns }),
  getProcessGuardStatus: () =>
    invoke<{
      enabled: boolean;
      intervalSeconds: number;
      lastScanAt: string | null;
      datasetEntries: number;
      alerts: {
        id: string;
        detectedAt: string;
        pid: number;
        processName: string;
        executablePath: string | null;
        signatureStatus: string;
        unusualPath: boolean;
        remoteAddress: string;
        remotePort: number;
        reason: string;
      }[];
    }>("get_process_guard_status"),
  setProcessGuardConfig: (enabled: boolean, intervalSeconds: number) =>
    invoke<{
      enabled: boolean;
      intervalSeconds: number;
      lastScanAt: string | null;
      datasetEntries: number;
      alerts: {
        id: string;
        detectedAt: string;
        pid: number;
        processName: string;
        executablePath: string | null;
        signatureStatus: string;
        unusualPath: boolean;
        remoteAddress: string;
        remotePort: number;
        reason: string;
      }[];
    }>("set_process_guard_config", { enabled, intervalSeconds }),
  clearProcessGuardAlerts: () =>
    invoke<{
      enabled: boolean;
      intervalSeconds: number;
      lastScanAt: string | null;
      datasetEntries: number;
      alerts: {
        id: string;
        detectedAt: string;
        pid: number;
        processName: string;
        executablePath: string | null;
        signatureStatus: string;
        unusualPath: boolean;
        remoteAddress: string;
        remotePort: number;
        reason: string;
      }[];
    }>("clear_process_guard_alerts"),

  getSinkholeStatus: () =>
    invoke<{
      enabled: boolean;
      autoSyncWithDatasets: boolean;
      firewallBlockIps: boolean;
      selectedDatasetIds: string[];
      allowlist: string[];
      blockedDomainsCount: number;
      blockedIpsCount: number;
      hostsActiveCount: number;
      hasBackup: boolean;
      backupCreatedAt: string | null;
      lastAppliedAt: string | null;
      lastError: string | null;
      pendingElevation: boolean;
      availableDatasets: {
        id: string;
        name: string;
        kind: string;
        threatType: string;
        entryCount: number;
        downloaded: boolean;
        enabledInScanner: boolean;
        selected: boolean;
        updatedAt: string | null;
      }[];
    }>("get_sinkhole_status"),
  updateSinkholeConfig: (
    autoSyncWithDatasets: boolean,
    firewallBlockIps: boolean,
    selectedDatasetIds: string[],
    allowlist: string[]
  ) =>
    invoke<Awaited<ReturnType<typeof api.getSinkholeStatus>>>("update_sinkhole_config", {
      autoSyncWithDatasets,
      firewallBlockIps,
      selectedDatasetIds,
      allowlist,
    }),
  applySinkhole: (
    selectedDatasetIds: string[],
    allowlist: string[],
    autoSyncWithDatasets: boolean,
    firewallBlockIps: boolean
  ) =>
    tracked<Awaited<ReturnType<typeof api.getSinkholeStatus>>>(
      "Applying hosts & firewall sinkhole",
      "/sinkhole",
      "apply_sinkhole",
      {
        selectedDatasetIds,
        allowlist,
        autoSyncWithDatasets,
        firewallBlockIps,
      }
    ),
  rollbackSinkhole: () =>
    tracked<Awaited<ReturnType<typeof api.getSinkholeStatus>>>(
      "Rolling back hosts & firewall sinkhole",
      "/sinkhole",
      "rollback_sinkhole"
    ),

  listQuarantine: () =>
    invoke<
      {
        id: string;
        quarantinedAt: string;
        originalPath: string;
        fileName: string;
        fileSize: number;
        blake3: string | null;
        source: string;
        reason: string;
        yecExists: boolean;
      }[]
    >("list_quarantine"),
  quarantineFile: (filePath: string, source: string, reason: string, pid?: number) =>
    tracked<Awaited<ReturnType<typeof api.listQuarantine>>[number]>(
      "Isolating file in .yec quarantine",
      "/quarantine",
      "quarantine_file",
      { filePath, source, reason, pid }
    ),
  restoreQuarantinedFile: (id: string, targetDir?: string) =>
    tracked<Awaited<ReturnType<typeof api.listQuarantine>>>(
      "Restoring file from quarantine",
      "/quarantine",
      "restore_quarantined_file",
      { id, targetDir }
    ),
  deleteQuarantinedFile: (id: string) =>
    tracked<Awaited<ReturnType<typeof api.listQuarantine>>>(
      "Shredding quarantined file",
      "/quarantine",
      "delete_quarantined_file",
      { id }
    ),

  parseYesRecipe: (raw: string) =>
    invoke<{
      version: number;
      cipher: string;
      kdf: string;
      mode: string | null;
      recipients: string[];
      keyfile: string | null;
      smartCompress: boolean;
      compressAlgo: string;
      zstdLevel: string;
      anonymizeMetadata: boolean;
      shredOriginal: boolean;
      shredPasses: number;
      maxFailedAttempts: number;
      expiresInDays: number;
      expiresInHours: number;
      shredOnExpiry: boolean;
      signWith: string | null;
      jobs: {
        action: string;
        input: string;
        output: string | null;
        allowExtremeRatio: boolean;
      }[];
    }>("parse_yes_recipe", { raw }),
  readYesRecipeFile: (path: string) =>
    invoke<[string, Awaited<ReturnType<typeof api.parseYesRecipe>>]>("read_yes_recipe_file", {
      path,
    }),
  saveYesRecipeFile: (path: string, raw: string) =>
    invoke<void>("save_yes_recipe_file", { path, raw }),
  validateYesRecipe: (raw: string, passphrase?: string, keyPassphrase?: string) =>
    invoke<
      {
        index: number;
        action: string;
        input: string;
        output: string;
        compression: string;
        signedPath: string | null;
        dryRun: boolean;
        outputSize: number | null;
        durationMs: number | null;
      }[]
    >("validate_yes_recipe", { raw, passphrase, keyPassphrase }),
  runYesRecipe: (raw: string, passphrase?: string, keyPassphrase?: string) =>
    tracked<Awaited<ReturnType<typeof api.validateYesRecipe>>>(
      "Running .yes encryption recipe",
      "/recipes",
      "run_yes_recipe",
      { raw, passphrase, keyPassphrase }
    ),

  getPreExecDefaultFolders: () => invoke<string[]>("get_pre_exec_default_folders"),
  scanPreExec: (paths?: string[], daysBack?: number) =>
    tracked<{
      scannedAt: string;
      scannedFolders: string[];
      totalFiles: number;
      criticalCount: number;
      highCount: number;
      threatHitFiles: number;
      doubleExtCount: number;
      datasetEntries: number;
      findings: {
        path: string;
        fileName: string;
        extension: string;
        sizeBytes: number;
        modifiedAt: string;
        blake3: string | null;
        signatureStatus: "Valid" | "NotSigned" | "Invalid" | "Unknown";
        signer: string | null;
        doubleExtension: string | null;
        rloSpoof: boolean;
        extractedUrls: string[];
        extractedIps: string[];
        threatHits: {
          indicator: string;
          feedName: string;
          threatType: string;
          matchedOn: string;
        }[];
        riskLevel: "Critical" | "High" | "Medium" | "Low";
        reasons: string[];
      }[];
    }>("Inspecting binaries & scripts", "/pre-exec", "scan_pre_exec", { paths, daysBack }),

  scanUsbDrives: () =>
    tracked<{
      scannedAt: string;
      drives: {
        driveLetter: string;
        label: string;
        fileSystem: string;
        totalBytes: number;
        freeBytes: number;
        findingCount: number;
      }[];
      findings: {
        driveLetter: string;
        path: string;
        fileName: string;
        category: string;
        sizeBytes: number;
        signatureStatus: string;
        signer: string | null;
        blake3: string | null;
        riskLevel: "Critical" | "High" | "Medium" | "Low";
        reason: string;
      }[];
      criticalOrHigh: number;
      status: {
        enabled: boolean;
        intervalSeconds: number;
        lastScanAt: string | null;
        alerts: {
          id: string;
          detectedAt: string;
          driveLetter: string;
          label: string;
          message: string;
        }[];
      };
    }>("Scanning USB & removable drives", "/usb-guard", "scan_usb_drives"),
  getUsbGuardStatus: () =>
    invoke<Awaited<ReturnType<typeof api.scanUsbDrives>>["status"]>("get_usb_guard_status"),
  setUsbGuardConfig: (enabled: boolean, intervalSeconds: number) =>
    invoke<Awaited<ReturnType<typeof api.scanUsbDrives>>["status"]>("set_usb_guard_config", {
      enabled,
      intervalSeconds,
    }),
  clearUsbAlerts: () =>
    invoke<Awaited<ReturnType<typeof api.scanUsbDrives>>["status"]>("clear_usb_alerts"),

  startSecretRunner: (params: {
    workingDir: string;
    command: string;
    envEntryIds: string[];
    apiKeyIds: string[];
    entryPassphrase: string;
    keyPassphrase?: string;
    cleanEnv: boolean;
  }) =>
    invoke<{
      runId: string;
      pid: number;
      injectedCount: number;
      injectedKeys: string[];
    }>("start_secret_runner", params),
  stopSecretRunner: (runId: string) => invoke<void>("stop_secret_runner", { runId }),

  inspectCertEndpoint: (endpoint: string) =>
    invoke<{
      target: string;
      kind: string;
      subject: string;
      issuer: string;
      serialNumber: string;
      sha256Fingerprint: string;
      thumbprintSha1: string;
      signatureAlgorithm: string;
      publicKeyAlgo: string;
      keyBits: number;
      notBefore: string;
      notAfter: string;
      daysRemaining: number;
      chainTrusted: boolean;
      chainStatus: string;
      sans: string[];
      chain: {
        subject: string;
        issuer: string;
        sha256: string;
        notAfter: string;
      }[];
    }>("inspect_cert_endpoint", { endpoint }),
  inspectCertFile: (path: string, password?: string) =>
    invoke<Awaited<ReturnType<typeof api.inspectCertEndpoint>>>("inspect_cert_file", {
      path,
      password,
    }),
  getCertMonitorStatus: () =>
    invoke<{
      enabled: boolean;
      warnDays: number;
      lastCheckAt: string | null;
      certs: {
        id: string;
        label: string;
        target: string;
        kind: string;
        lastCheckedAt: string;
        info: Awaited<ReturnType<typeof api.inspectCertEndpoint>>;
      }[];
    }>("get_cert_monitor_status"),
  addMonitoredCert: (
    target: string,
    kind: string,
    label?: string,
    password?: string
  ) =>
    invoke<Awaited<ReturnType<typeof api.getCertMonitorStatus>>>("add_monitored_cert", {
      target,
      kind,
      label,
      password,
    }),
  removeMonitoredCert: (id: string) =>
    invoke<Awaited<ReturnType<typeof api.getCertMonitorStatus>>>("remove_monitored_cert", { id }),
  checkMonitoredCerts: (warnDays?: number) =>
    tracked<Awaited<ReturnType<typeof api.getCertMonitorStatus>>>(
      "Checking monitored TLS certificates",
      "/certs",
      "check_monitored_certs",
      { warnDays }
    ),

  auditVpnGuard: () =>
    tracked<{
      auditedAt: string;
      vpnConnected: boolean;
      activeVpnNames: string[];
      dnsLeakDetected: boolean;
      dnsLeakReasons: string[];
      interfaces: {
        name: string;
        description: string;
        status: string;
        isVpn: boolean;
        dnsServers: string[];
        hasDefaultRoute: boolean;
      }[];
      status: {
        killSwitchArmed: boolean;
        killSwitchRuleActive: boolean;
        monitorEnabled: boolean;
        intervalSeconds: number;
        lastAuditAt: string | null;
        alerts: {
          id: string;
          detectedAt: string;
          kind: string;
          message: string;
        }[];
      };
    }>("Auditing VPN tunnels & DNS leaks", "/vpn-guard", "audit_vpn_guard"),
  getVpnGuardStatus: () =>
    invoke<Awaited<ReturnType<typeof api.auditVpnGuard>>["status"]>("get_vpn_guard_status"),
  setVpnGuardConfig: (
    killSwitchArmed: boolean,
    monitorEnabled: boolean,
    intervalSeconds: number
  ) =>
    invoke<Awaited<ReturnType<typeof api.auditVpnGuard>>["status"]>("set_vpn_guard_config", {
      killSwitchArmed,
      monitorEnabled,
      intervalSeconds,
    }),
  toggleVpnKillswitchRule: (enable: boolean) =>
    invoke<Awaited<ReturnType<typeof api.auditVpnGuard>>["status"]>("toggle_vpn_killswitch_rule", {
      enable,
    }),
  clearVpnAlerts: () =>
    invoke<Awaited<ReturnType<typeof api.auditVpnGuard>>["status"]>("clear_vpn_alerts"),

  createBurnText: (params: {
    secretText: string;
    ttlMinutes: number;
    maxFailedAttempts: number;
    recipientPublicKeyB64?: string;
    recipientLabel?: string;
  }) =>
    invoke<{
      armoredMessage: string;
      disposablePassphrase: string | null;
      expiresAtUnix: number;
      expiresAtHuman: string;
      maxFailedAttempts: number;
      watermarkCode: string | null;
    }>("create_burn_text", params),
  createBurnFile: (params: {
    inputPath: string;
    outputPath?: string;
    ttlMinutes: number;
    maxFailedAttempts: number;
    shredOriginal: boolean;
    recipientPublicKeyB64?: string;
  }) =>
    tracked<{
      outputPath: string;
      outputSize: number;
      disposablePassphrase: string | null;
      expiresAtUnix: number;
      expiresAtHuman: string;
      maxFailedAttempts: number;
    }>("Creating Burn-After-Reading .yec", "/burn-share", "create_burn_file", params),
  createCloudDrop: (params: {
    provider: CloudProvider;
    mode: "text" | "file";
    secretText?: string;
    inputPath?: string;
    ttlMinutes: number;
    maxFailedAttempts: number;
    shredOriginal: boolean;
    recipientPublicKeyB64?: string;
    recipientLabel?: string;
  }) =>
    tracked<{
      provider: CloudProvider;
      shareUrl: string;
      linkKind: string;
      remotePath: string;
      fileName: string;
      outputSize: number;
      blake3: string;
      disposablePassphrase: string | null;
      expiresAtUnix: number;
      expiresAtHuman: string;
      maxFailedAttempts: number;
      watermarkCode: string | null;
    }>("Uploading Cloud Drop .burn.yec", "/burn-share", "create_cloud_drop", params),

  generateReleaseChecksums: (params: {
    folderPath: string;
    signingKeyId: string;
    keyPassphrase?: string;
    recursive: boolean;
  }) =>
    tracked<{
      manifestPath: string;
      signaturePath: string;
      signerLabel: string;
      fileCount: number;
      totalBytes: number;
      files: {
        relativePath: string;
        sizeBytes: number;
        sha256: string;
        blake3: string;
      }[];
    }>(
      "Generating signed release checksums",
      "/release-checksums",
      "generate_release_checksums",
      params
    ),
  verifyReleaseChecksums: (params: {
    folderPath: string;
    manifestPath?: string;
    signaturePath?: string;
  }) =>
    tracked<{
      verifiedAt: string;
      manifestPath: string;
      signaturePath: string;
      signatureValid: boolean;
      signatureError: string | null;
      signerLabel: string | null;
      signerFingerprint: string | null;
      algorithm: string | null;
      totalFiles: number;
      okCount: number;
      modifiedCount: number;
      missingCount: number;
      extraFiles: string[];
      allPassed: boolean;
      files: {
        relativePath: string;
        status: "ok" | "modified" | "missing";
        expectedSha256: string;
        actualSha256: string | null;
        expectedBlake3: string;
        actualBlake3: string | null;
        sizeBytes: number;
      }[];
    }>(
      "Verifying signed release checksums",
      "/release-checksums",
      "verify_release_checksums",
      params
    ),

  validateBip39Phrase: (phrase: string) =>
    invoke<{
      valid: boolean;
      wordCount: number;
      validWordCount: boolean;
      invalidWords: string[];
      checksumValid: boolean;
      entropyBits: number;
      message: string;
    }>("validate_bip39_phrase", { phrase }),
  generateBip39Phrase: (wordCount: number) =>
    invoke<string>("generate_bip39_phrase", { wordCount }),

  analyzeFileEntropy: (path: string, blockCount?: number) =>
    tracked<{
      path: string;
      fileName: string;
      sizeBytes: number;
      blake3: string;
      magicHint: string;
      globalEntropy: number;
      minBlockEntropy: number;
      maxBlockEntropy: number;
      headEntropy: number;
      tailEntropy: number;
      uniqueBytes: number;
      zeroRatio: number;
      asciiRatio: number;
      classification:
        | "zeroed"
        | "plaintext"
        | "structured"
        | "compressed_or_encrypted"
        | "mixed_anomalous";
      verdict: string;
      hasAnomaly: boolean;
      anomalies: string[];
      blocks: {
        index: number;
        offsetStart: number;
        offsetEnd: number;
        size: number;
        entropy: number;
        zeroRatio: number;
        asciiRatio: number;
        anomalous: boolean;
      }[];
    }>("Analyzing file Shannon entropy", "/entropy", "analyze_file_entropy", {
      path,
      blockCount,
    }),

  analyzeFolderEntropy: (folderPath: string, recursive?: boolean) =>
    tracked<{
      folderPath: string;
      totalFiles: number;
      truncated: boolean;
      encryptedOrRandomCount: number;
      anomalousCount: number;
      zeroedCount: number;
      plaintextCount: number;
      items: {
        path: string;
        fileName: string;
        sizeBytes: number;
        magicHint: string;
        globalEntropy: number;
        headEntropy: number;
        tailEntropy: number;
        zeroRatio: number;
        classification:
          | "zeroed"
          | "plaintext"
          | "structured"
          | "compressed_or_encrypted"
          | "mixed_anomalous";
        hasAnomaly: boolean;
      }[];
    }>("Scanning folder entropy", "/entropy", "analyze_folder_entropy", {
      folderPath,
      recursive,
    }),

  compareFoldersBlake3: (leftDir: string, rightDir: string, recursive?: boolean) =>
    tracked<{
      leftDir: string;
      rightDir: string;
      generatedAt: string;
      totalEntries: number;
      identicalCount: number;
      modifiedCount: number;
      bitRotCount: number;
      onlyLeftCount: number;
      onlyRightCount: number;
      totalBytesHashed: number;
      entries: {
        relativePath: string;
        status: "identical" | "modified" | "bit_rot_suspect" | "only_left" | "only_right";
        leftSize: number | null;
        rightSize: number | null;
        leftBlake3: string | null;
        rightBlake3: string | null;
        leftModified: string | null;
        rightModified: string | null;
        sameSizeAndMtime: boolean;
      }[];
    }>("Comparing folders with BLAKE3", "/folder-diff", "compare_folders_blake3", {
      leftDir,
      rightDir,
      recursive,
    }),

  exportFolderDiffReport: (
    report: {
      leftDir: string;
      rightDir: string;
      generatedAt: string;
      totalEntries: number;
      identicalCount: number;
      modifiedCount: number;
      bitRotCount: number;
      onlyLeftCount: number;
      onlyRightCount: number;
      totalBytesHashed: number;
      entries: {
        relativePath: string;
        status: "identical" | "modified" | "bit_rot_suspect" | "only_left" | "only_right";
        leftSize: number | null;
        rightSize: number | null;
        leftBlake3: string | null;
        rightBlake3: string | null;
        leftModified: string | null;
        rightModified: string | null;
        sameSizeAndMtime: boolean;
      }[];
    },
    outputPath: string,
    format: "md" | "json" | "csv"
  ) => invoke<string>("export_folder_diff_report", { report, outputPath, format }),

  previewCleanArchive: (params: {
    sourceDir: string;
    options: {
      excludeSecrets: boolean;
      excludeVcs: boolean;
      excludeOsJunk: boolean;
      excludeDeps: boolean;
      keepEnvExamples: boolean;
      customPatterns: string[];
    };
  }) =>
    invoke<{
      sourceDir: string;
      includedCount: number;
      includedBytes: number;
      excludedCount: number;
      excludedBytes: number;
      excludedItems: {
        relativePath: string;
        reason: string;
        sizeBytes: number;
        isDir: boolean;
      }[];
      includedSample: string[];
    }>("preview_clean_archive", params),

  createCleanArchive: (params: {
    sourceDir: string;
    outputPath: string;
    format: "zip" | "tar.zst" | "yec";
    options: {
      excludeSecrets: boolean;
      excludeVcs: boolean;
      excludeOsJunk: boolean;
      excludeDeps: boolean;
      keepEnvExamples: boolean;
      customPatterns: string[];
    };
    passphrase?: string;
    recipientPublicKeysB64: string[];
  }) =>
    tracked<{
      outputPath: string;
      format: string;
      outputSize: number;
      blake3: string;
      includedCount: number;
      excludedCount: number;
      savedBytes: number;
    }>("Creating sanitized clean archive", "/clean-archive", "create_clean_archive", params),

  redactTextPayload: (params: {
    text: string;
    options: {
      redactApiKeys: boolean;
      redactJwt: boolean;
      redactPrivateIps: boolean;
      redactAllIps: boolean;
      redactEmails: boolean;
      redactCards: boolean;
      deterministicTokens: boolean;
    };
  }) =>
    invoke<{
      redactedText: string;
      totalRedactions: number;
      counts: {
        apiKeys: number;
        jwts: number;
        ips: number;
        emails: number;
        cards: number;
      };
      findings: { category: string; replacement: string }[];
    }>("redact_text_payload", params),

  redactFilePayload: (params: {
    inputPath: string;
    outputPath?: string;
    options: {
      redactApiKeys: boolean;
      redactJwt: boolean;
      redactPrivateIps: boolean;
      redactAllIps: boolean;
      redactEmails: boolean;
      redactCards: boolean;
      deterministicTokens: boolean;
    };
  }) =>
    tracked<{
      outputPath: string;
      outputSize: number;
      blake3: string;
      totalRedactions: number;
      counts: {
        apiKeys: number;
        jwts: number;
        ips: number;
        emails: number;
        cards: number;
      };
    }>("Redacting PII & secrets from file", "/pii-redactor", "redact_file_payload", params),

  inspectEncodingPayload: (params: {
    input: string;
    inputFormat?: string;
    bech32Hrp?: string;
  }) =>
    invoke<{
      detectedFormat: string;
      byteLength: number;
      bitLength: number;
      utf8Valid: boolean;
      utf8Text: string;
      hex: string;
      hexUpper: string;
      base64: string;
      base64Url: string;
      bech32: string;
      bech32Hrp: string;
      blake3: string;
      sha256: string;
      sha3256: string;
      hexDump: string;
    }>("inspect_encoding_payload", params),

  detectStorageMedia: (targetPath: string) =>
    invoke<{
      targetPath: string;
      driveLetter: string | null;
      mediaType: string;
      busType: string;
      friendlyName: string;
      isSsd: boolean;
      isRemovable: boolean;
      trimEnabled: boolean | null;
      recommendedPasses: number;
      recommendedMethod: string;
      notes: string[];
    }>("detect_storage_media", { targetPath }),

  verifyWipeArtifact: (path: string) =>
    tracked<{
      path: string;
      sizeBytes: number;
      zeroRatio: number;
      ffRatio: number;
      asciiRatio: number;
      entropy: number;
      longestPrintableRun: number;
      sampleStrings: string[];
      wipeVerified: boolean;
      status: string;
      verdict: string;
    }>("Verifying file bytes for residual plaintext", "/wipe-verifier", "verify_wipe_artifact", {
      path,
    }),

  overwriteFileForVerification: (path: string, passes: number) =>
    tracked<{
      path: string;
      sizeBytes: number;
      zeroRatio: number;
      ffRatio: number;
      asciiRatio: number;
      entropy: number;
      longestPrintableRun: number;
      sampleStrings: string[];
      wipeVerified: boolean;
      status: string;
      verdict: string;
    }>(
      "Overwriting file for wipe verification",
      "/wipe-verifier",
      "overwrite_file_for_verification",
      { path, passes }
    ),

  finalizeVerifiedUnlink: (path: string) =>
    invoke<string>("finalize_verified_unlink", { path }),

  sanitizePromptWithMap: (params: {
    prompt: string;
    sessionId?: string;
    options: {
      maskSecrets: boolean;
      maskEmails: boolean;
      maskIps: boolean;
      maskPaths: boolean;
    };
  }) =>
    invoke<{
      sessionId: string;
      sanitizedPrompt: string;
      replacementCount: number;
      mappings: {
        placeholder: string;
        category: string;
        maskedPreview: string;
      }[];
    }>("sanitize_prompt_with_map", params),

  rehydrateAiResponse: (sessionId: string, responseText: string) =>
    invoke<{
      rehydratedText: string;
      restoredCount: number;
    }>("rehydrate_ai_response", { sessionId, responseText }),

  clearPromptSession: (sessionId: string) =>
    invoke<void>("clear_prompt_session", { sessionId }),

  inspectDatasetFields: (params: { inputPath?: string; rawText?: string }) =>
    invoke<{
      format: "csv" | "json";
      fields: string[];
      suggestedSensitive: string[];
      rowCount: number;
    }>("inspect_dataset_fields", params),

  anonymizeDataset: (params: {
    inputPath?: string;
    rawText?: string;
    outputPath?: string;
    selectedFields: string[];
    salt?: string;
  }) =>
    tracked<{
      outputPath: string | null;
      previewText: string;
      format: "csv" | "json";
      rowsProcessed: number;
      cellsAnonymized: number;
    }>("Anonymizing dataset (format-preserving)", "/dataset-anonymizer", "anonymize_dataset", params),

  // Forensics & Incident Response
  extractIocsFromPath: (path: string) =>
    tracked<{
      path: string;
      sizeBytes: number;
      blake3: string;
      sha256: string;
      ips: { kind: string; value: string; matchedThreat: string | null }[];
      urls: { kind: string; value: string; matchedThreat: string | null }[];
      domains: { kind: string; value: string; matchedThreat: string | null }[];
      hashes: { kind: string; value: string; matchedThreat: string | null }[];
      threatMatches: number;
    }>("Extracting IoCs & matching threat feeds", "/forensics", "extract_iocs_from_path", { path }),

  getIncidentTimeline: () =>
    invoke<
      {
        timestamp: string;
        source: string;
        title: string;
        detail: string;
        severity: string;
      }[]
    >("get_incident_timeline"),

  exportSignedEvidenceBundle: (params: {
    signingKeyId: string;
    keyPassphrase?: string;
    outputPath: string;
    iocReport?: unknown;
  }) =>
    invoke<{
      bundlePath: string;
      signaturePath: string;
      blake3: string;
      itemCount: number;
    }>("export_signed_evidence_bundle", params),

  // Automation & Workflows
  getAutomationOverview: () =>
    invoke<{
      schedules: {
        id: string;
        name: string;
        yesPath: string;
        cadence: string;
        enabled: boolean;
        lastRunAt: string | null;
        lastStatus: string | null;
      }[];
      rules: {
        id: string;
        name: string;
        trigger: string;
        action: string;
        targetParam: string;
        enabled: boolean;
        triggerCount: number;
      }[];
    }>("get_automation_overview"),

  addYesSchedule: (params: { name: string; yesPath: string; cadence: string }) =>
    invoke<Awaited<ReturnType<typeof api.getAutomationOverview>>>("add_yes_schedule", params),
  toggleYesSchedule: (id: string) =>
    invoke<Awaited<ReturnType<typeof api.getAutomationOverview>>>("toggle_yes_schedule", { id }),
  removeYesSchedule: (id: string) =>
    invoke<Awaited<ReturnType<typeof api.getAutomationOverview>>>("remove_yes_schedule", { id }),
  runYesScheduleNow: (params: { id: string; passphrase?: string }) =>
    tracked<Awaited<ReturnType<typeof api.getAutomationOverview>>>(
      "Running scheduled YeScript",
      "/automation",
      "run_yes_schedule_now",
      params
    ),
  addAutomationRule: (params: {
    name: string;
    trigger: string;
    action: string;
    targetParam: string;
  }) => invoke<Awaited<ReturnType<typeof api.getAutomationOverview>>>("add_automation_rule", params),
  toggleAutomationRule: (id: string) =>
    invoke<Awaited<ReturnType<typeof api.getAutomationOverview>>>("toggle_automation_rule", { id }),
  removeAutomationRule: (id: string) =>
    invoke<Awaited<ReturnType<typeof api.getAutomationOverview>>>("remove_automation_rule", { id }),

  // Hardware & Cold Storage
  signAirgapQrPayload: (params: {
    signingKeyId: string;
    keyPassphrase?: string;
    payloadText: string;
  }) =>
    invoke<{
      qrJson: string;
      signerLabel: string;
      signerFingerprint: string;
      algorithm: string;
      payloadBlake3: string;
    }>("sign_airgap_qr_payload", params),

  verifyAirgapQrPayload: (qrJson: string) =>
    invoke<{
      valid: boolean;
      signerFingerprint: string;
      algorithm: string;
      payloadText: string;
      payloadBlake3: string;
      reason: string | null;
    }>("verify_airgap_qr_payload", { qrJson }),

  inspectFidoDevices: () =>
    invoke<{
      inspectedAt: string;
      totalFound: number;
      devices: {
        name: string;
        manufacturer: string;
        deviceClass: string;
        instanceId: string;
        status: string;
        fidoOrSmartcard: string;
      }[];
      notes: string[];
    }>("inspect_fido_devices"),

  // Compliance & Governance
  evaluateComplianceScorecards: () =>
    invoke<{
      generatedAt: string;
      policy: {
        maxAutolockMinutes: number;
        requireVaultAtRest: boolean;
        requireScheduledBackup: boolean;
        requireMultiCloud321: boolean;
        requireFimArmed: boolean;
        requireSinkholeOrDns: boolean;
      };
      policyCompliant: boolean;
      policyChecks: {
        id: string;
        label: string;
        passed: boolean;
        required: boolean;
        detail: string;
      }[];
      frameworks: {
        id: string;
        name: string;
        scorePercent: number;
        passedControls: number;
        totalControls: number;
        controls: {
          id: string;
          label: string;
          passed: boolean;
          required: boolean;
          detail: string;
        }[];
      }[];
    }>("evaluate_compliance_scorecards"),

  setGovernancePolicy: (policy: {
    maxAutolockMinutes: number;
    requireVaultAtRest: boolean;
    requireScheduledBackup: boolean;
    requireMultiCloud321: boolean;
    requireFimArmed: boolean;
    requireSinkholeOrDns: boolean;
  }) =>
    invoke<Awaited<ReturnType<typeof api.evaluateComplianceScorecards>>>(
      "set_governance_policy",
      { policy }
    ),

  // Canary Tokens & Leak Attribution
  getCanaryOverview: () =>
    invoke<{
      canaries: {
        id: string;
        label: string;
        filePath: string;
        kind: string;
        canarySecret: string;
        blake3: string;
        fimMonitored: boolean;
        createdAt: string;
      }[];
      watermarks: {
        code: string;
        recipientLabel: string;
        channel: string;
        createdAt: string;
      }[];
    }>("get_canary_overview"),

  createCanaryFile: (params: {
    folderDir: string;
    fileName?: string;
    kind: "env" | "json" | "csv" | "txt";
    label: string;
    watchWithFim: boolean;
  }) =>
    invoke<{
      id: string;
      label: string;
      filePath: string;
      kind: string;
      canarySecret: string;
      blake3: string;
      fimMonitored: boolean;
      createdAt: string;
    }>("create_canary_file", params),

  removeCanaryEntry: (id: string) =>
    invoke<Awaited<ReturnType<typeof api.getCanaryOverview>>>("remove_canary_entry", { id }),

  detectLeakWatermark: (leakedText: string) =>
    invoke<{
      found: boolean;
      watermarkCode: string | null;
      recipientLabel: string | null;
      channel: string | null;
      createdAt: string | null;
    }>("detect_leak_watermark", { leakedText }),

  // Git History Secret Auditor
  scanGitHistorySecrets: (repoDir: string, maxCommits?: number) =>
    tracked<{
      repoDir: string;
      commitsScanned: number;
      totalFindings: number;
      affectedFiles: string[];
      findings: {
        commitHash: string;
        shortHash: string;
        author: string;
        date: string;
        filePath: string;
        category: string;
        maskedPreview: string;
      }[];
      filterRepoCommands: string[];
      rotationChecklist: string[];
    }>("Scanning Git commit history for secrets", "/git-audit", "scan_git_history_secrets", {
      repoDir,
      maxCommits,
    }),

  // Travel Mode
  getTravelModeStatus: () =>
    invoke<{
      active: boolean;
      activatedAt: string | null;
      backupPath: string | null;
      cleanProfileLabel: string;
      shreddedVaults: string[];
    }>("get_travel_mode_status"),

  activateTravelMode: (params: {
    backupPath: string;
    passphrase: string;
    shredPasses?: number;
    cleanProfileLabel?: string;
  }) =>
    tracked<{
      active: boolean;
      activatedAt: string | null;
      backupPath: string | null;
      cleanProfileLabel: string;
      shreddedVaults: string[];
    }>("Activating Travel Mode (backup & shred)", "/travel-mode", "activate_travel_mode", params),

  restoreFromTravelMode: (params: { backupPath: string; passphrase: string }) =>
    tracked<{
      active: boolean;
      activatedAt: string | null;
      backupPath: string | null;
      cleanProfileLabel: string;
      shreddedVaults: string[];
    }>("Restoring vaults from Travel Mode", "/travel-mode", "restore_from_travel_mode", params),

  // Multi-Member PQC Team Vault
  listTeamVaults: () =>
    invoke<
      {
        id: string;
        name: string;
        cloudProvider: CloudProvider | null;
        remoteName: string;
        epoch: number;
        members: { id: string; name: string; publicKeyB64: string; addedAt: string }[];
        secrets: {
          id: string;
          title: string;
          username: string;
          category: string;
          armoredPayload: string;
          epoch: number;
          updatedAt: string;
          blake3: string;
        }[];
        lastSyncedAt: string | null;
      }[]
    >("list_team_vaults"),

  createTeamVault: (params: {
    name: string;
    cloudProvider?: CloudProvider | null;
    initialMembers: [string, string][];
  }) =>
    invoke<Awaited<ReturnType<typeof api.listTeamVaults>>[number]>("create_team_vault", params),

  addTeamMember: (params: { vaultId: string; memberName: string; publicKeyB64: string }) =>
    invoke<Awaited<ReturnType<typeof api.listTeamVaults>>[number]>("add_team_member", params),

  addTeamSecret: (params: {
    vaultId: string;
    title: string;
    username: string;
    category: string;
    secretValue: string;
  }) => invoke<Awaited<ReturnType<typeof api.listTeamVaults>>[number]>("add_team_secret", params),

  decryptTeamSecret: (params: {
    vaultId: string;
    secretId: string;
    myKeyId: string;
    myKeyPassphrase?: string;
  }) => invoke<string>("decrypt_team_secret", params),

  revokeTeamMemberAndRotate: (params: {
    vaultId: string;
    memberId: string;
    myKeyId: string;
    myKeyPassphrase?: string;
  }) =>
    tracked<{
      vault: Awaited<ReturnType<typeof api.listTeamVaults>>[number];
      rotatedSecrets: number;
      cloudSynced: boolean;
    }>("Revoking member & rotating PQC secrets", "/team-vault", "revoke_team_member_and_rotate", params),

  syncTeamVaultToCloud: (vaultId: string) =>
    tracked<Awaited<ReturnType<typeof api.listTeamVaults>>[number]>(
      "Syncing Team Vault to Cloud",
      "/team-vault",
      "sync_team_vault_to_cloud",
      { vaultId }
    ),

  pullTeamVaultFromCloud: (provider: CloudProvider, remoteName: string) =>
    tracked<Awaited<ReturnType<typeof api.listTeamVaults>>[number]>(
      "Pulling Team Vault from Cloud",
      "/team-vault",
      "pull_team_vault_from_cloud",
      { provider, remoteName }
    ),

  // QR Code & Suspicious Link Verifier
  inspectUrlAndRedirects: (rawInput: string, expandRedirects: boolean) =>
    tracked<{
      input: string;
      scheme: string;
      finalUrl: string;
      finalHost: string;
      hopCount: number;
      hops: {
        step: number;
        statusCode: number | null;
        url: string;
        host: string;
        threatMatch: string | null;
      }[];
      threatMatches: string[];
      warnings: string[];
      riskLevel: "safe" | "suspicious" | "malicious";
      datasetEntries: number;
    }>("Inspecting QR / URL & redirects", "/link-guard", "inspect_url_and_redirects", {
      rawInput,
      expandRedirects,
    }),

  // Direct CI/CD Secret Sync
  listCicdTargets: () =>
    invoke<
      {
        id: string;
        name: string;
        provider: "github" | "gitlab" | "cloudflare";
        targetRef: string;
        baseUrl: string | null;
        lastSyncedAt: string | null;
      }[]
    >("list_cicd_targets"),

  addCicdTarget: (params: {
    name: string;
    provider: "github" | "gitlab" | "cloudflare";
    targetRef: string;
    baseUrl?: string;
  }) => invoke<Awaited<ReturnType<typeof api.listCicdTargets>>>("add_cicd_target", params),

  removeCicdTarget: (id: string) =>
    invoke<Awaited<ReturnType<typeof api.listCicdTargets>>>("remove_cicd_target", { id }),

  syncEnvEntryToCicd: (params: {
    targetId: string;
    apiToken: string;
    envEntryId: string;
    keyId: string;
    keyPassphrase?: string;
    entryPassphrase: string;
  }) =>
    tracked<{
      provider: string;
      targetRef: string;
      pushedCount: number;
      failedCount: number;
      results: { key: string; ok: boolean; message: string }[];
    }>("Syncing Env Vault to CI/CD", "/cicd-sync", "sync_env_entry_to_cicd", params),

  syncApiKeyToCicd: (params: {
    targetId: string;
    apiToken: string;
    itemId: string;
    secretName: string;
    keyId: string;
    keyPassphrase?: string;
    itemPassphrase: string;
  }) =>
    tracked<{
      provider: string;
      targetRef: string;
      pushedCount: number;
      failedCount: number;
      results: { key: string; ok: boolean; message: string }[];
    }>("Syncing API Key to CI/CD", "/cicd-sync", "sync_api_key_to_cicd", params),

  // Shell History Inspector
  scanShellHistories: () =>
    tracked<{
      scannedFiles: {
        source: string;
        path: string;
        exists: boolean;
        totalLines: number;
        findingsCount: number;
      }[];
      findings: {
        id: string;
        source: string;
        filePath: string;
        lineNumber: number;
        severity: string;
        category: string;
        preview: string;
        matchedPattern: string;
      }[];
    }>("Scanning shell histories", "/shell-history", "scan_shell_histories"),

  redactShellHistoryLines: (
    filePath: string,
    lineNumbers: number[],
    mode: "redact" | "remove"
  ) =>
    tracked<{
      filePath: string;
      modifiedLines: number;
      mode: string;
    }>("Redacting shell history", "/shell-history", "redact_shell_history_lines", {
      filePath,
      lineNumbers,
      mode,
    }),

  // RFC 3161 Timestamping
  timestampYecsigFile: (sigPath: string, tsaUrl?: string | null) =>
    tracked<{
      tsaUrl: string;
      digestSha256: string;
      tsrBase64: string;
      stampedAt: string;
      responseSizeBytes: number;
      status: string;
    }>("Requesting RFC 3161 timestamp", "/signatures", "timestamp_yecsig_file", {
      sigPath,
      tsaUrl: tsaUrl || null,
    }),

  verifyRfc3161Token: (sigPath: string) =>
    tracked<{
      validFormat: boolean;
      tsaUrl: string;
      digestSha256: string;
      stampedAt: string;
      digestPresentInTsr: boolean;
      tsrSizeBytes: number;
      pkiStatus: number | null;
      message: string;
    }>("Verifying RFC 3161 timestamp", "/signatures", "verify_rfc3161_token", { sigPath }),

  // Duress Unlock Config
  setDuressConfig: (webhookUrl: string | null, wipeOnUnlock: boolean) =>
    invoke<LockConfigPublic>("set_duress_config", { webhookUrl, wipeOnUnlock }),

  // Real-Time Download Shield
  getDownloadShieldStatus: () =>
    invoke<{
      enabled: boolean;
      watchedFolders: string[];
      lastEventAt: string | null;
      events: {
        id: string;
        fileName: string;
        path: string;
        extension: string;
        sizeBytes: number;
        detectedAt: string;
        sha256: string;
        blake3: string;
        signatureStatus: string;
        signer: string | null;
        doubleExtension: string | null;
        rloSpoof: boolean;
        riskLevel: string;
        expectedChecksum: string | null;
        checksumMatch: boolean | null;
      }[];
    }>("get_download_shield_status"),

  setDownloadShieldConfig: (enabled: boolean, watchedFolders?: string[] | null) =>
    invoke<{
      enabled: boolean;
      watchedFolders: string[];
      lastEventAt: string | null;
      events: {
        id: string;
        fileName: string;
        path: string;
        extension: string;
        sizeBytes: number;
        detectedAt: string;
        sha256: string;
        blake3: string;
        signatureStatus: string;
        signer: string | null;
        doubleExtension: string | null;
        rloSpoof: boolean;
        riskLevel: string;
        expectedChecksum: string | null;
        checksumMatch: boolean | null;
      }[];
    }>("set_download_shield_config", { enabled, watchedFolders: watchedFolders ?? null }),

  scanDownloadsNow: () =>
    tracked<
      {
        id: string;
        fileName: string;
        path: string;
        extension: string;
        sizeBytes: number;
        detectedAt: string;
        sha256: string;
        blake3: string;
        signatureStatus: string;
        signer: string | null;
        doubleExtension: string | null;
        rloSpoof: boolean;
        riskLevel: string;
        expectedChecksum: string | null;
        checksumMatch: boolean | null;
      }[]
    >("Scanning Downloads folder", "/download-shield", "scan_downloads_now"),

  verifyDownloadChecksum: (eventId: string, expectedChecksum: string) =>
    invoke<{
      id: string;
      fileName: string;
      path: string;
      extension: string;
      sizeBytes: number;
      detectedAt: string;
      sha256: string;
      blake3: string;
      signatureStatus: string;
      signer: string | null;
      doubleExtension: string | null;
      rloSpoof: boolean;
      riskLevel: string;
      expectedChecksum: string | null;
      checksumMatch: boolean | null;
    }>("verify_download_checksum", { eventId, expectedChecksum }),

  clearDownloadShieldEvents: () => invoke<void>("clear_download_shield_events"),

  // LAN Device & Port Scanner
  getLanScannerStatus: () => invoke<unknown>("get_lan_scanner_status"),
  scanLanDevices: () =>
    tracked<unknown>("Sweeping LAN devices", "/lan-scanner", "scan_lan_devices"),
  setLanMonitor: (enabled: boolean) => invoke<boolean>("set_lan_monitor", { enabled }),
  trustLanDevice: (mac: string, trusted: boolean, label?: string | null) =>
    invoke<unknown>("trust_lan_device", { mac, trusted, label: label ?? null }),
  trustAllLanDevices: () => invoke<unknown>("trust_all_lan_devices"),
  scanLanDevicePorts: (ip: string, mac?: string | null) =>
    tracked<unknown[]>("Scanning LAN device ports", "/lan-scanner", "scan_lan_device_ports", {
      ip,
      mac: mac ?? null,
    }),
  clearLanAlerts: () => invoke<void>("clear_lan_alerts"),

  // Executive Compliance Report (HTML/PDF + ML-DSA-87 + RFC 3161)
  exportExecutiveComplianceReport: (params: {
    outputPath: string;
    organization?: string | null;
    signingKeyId?: string | null;
    keyPassphrase?: string | null;
    attachRfc3161: boolean;
    tsaUrl?: string | null;
  }) =>
    tracked<{
      htmlPath: string;
      signaturePath: string | null;
      sha256: string;
      blake3: string;
      overallScore: number;
      rfc3161StampedAt: string | null;
      rfc3161TsaUrl: string | null;
      timestampWarning: string | null;
    }>(
      "Generating signed executive compliance report",
      "/compliance",
      "export_executive_compliance_report",
      params
    ),

  // Domain & DNS Security Guard
  inspectDomainDns: (domain: string) =>
    tracked<unknown>("Inspecting DNS", "/dns-guard", "inspect_domain_dns", { domain }),
  getDnsGuardStatus: () => invoke<unknown>("get_dns_guard_status"),
  addMonitoredDomain: (domain: string) =>
    tracked<unknown>("Pinning DNS baseline", "/dns-guard", "add_monitored_domain", { domain }),
  removeMonitoredDomain: (domain: string) =>
    invoke<unknown>("remove_monitored_domain", { domain }),
  acceptDnsBaseline: (domain: string) =>
    invoke<unknown>("accept_dns_baseline", { domain }),
  checkMonitoredDomains: () =>
    tracked<unknown>("Checking monitored DNS", "/dns-guard", "check_monitored_domains"),
  setDnsMonitorEnabled: (enabled: boolean) =>
    invoke<boolean>("set_dns_monitor_enabled", { enabled }),
  clearDnsAlerts: () => invoke<void>("clear_dns_alerts"),

  // ~/.ssh & Key Permissions Auditor
  auditSshDirectory: (customDir?: string | null) =>
    tracked<unknown>("Auditing ~/.ssh directory", "/ssh-audit", "audit_ssh_directory", {
      customDir: customDir ?? null,
    }),
  hardenSshKeyPermissions: (filePath: string) =>
    invoke<string>("harden_ssh_key_permissions", { filePath }),

  // Admin Policy Lock & Signed Policy Bundle
  getAdminPolicyLock: () => invoke<unknown>("get_admin_policy_lock"),
  lockAdminPolicy: (params: {
    adminPin: string;
    lockedBy?: string | null;
    lockFim: boolean;
    lockDownloadShield: boolean;
    lockMasterLock: boolean;
    lockSinkhole: boolean;
  }) => invoke<unknown>("lock_admin_policy", params),
  unlockAdminPolicy: (adminPin: string) =>
    invoke<unknown>("unlock_admin_policy", { adminPin }),
  exportSignedPolicyBundle: (params: {
    outputPath: string;
    signingKeyId: string;
    keyPassphrase?: string | null;
  }) =>
    tracked<string>(
      "Exporting signed admin policy bundle",
      "/compliance",
      "export_signed_policy_bundle",
      params
    ),
  importSignedPolicyBundle: (bundlePath: string, sigPath?: string | null) =>
    tracked<unknown>(
      "Verifying & applying signed admin policy",
      "/compliance",
      "import_signed_policy_bundle",
      { bundlePath, sigPath: sigPath ?? null }
    ),
  getBreachRadarStatus: () =>
    invoke<BreachRadarDbStatus>("get_breach_radar_status"),
  importBreachList: (params: {
    sourceName: string;
    mode: string;
    filePath?: string | null;
    rawText?: string | null;
  }) =>
    tracked<BreachImportResult>(
      "Importing offline breach list",
      "/breach-radar",
      "import_breach_list",
      {
        sourceName: params.sourceName,
        mode: params.mode,
        filePath: params.filePath ?? null,
        rawText: params.rawText ?? null,
      }
    ),
  clearBreachRadarDb: () =>
    invoke<BreachRadarDbStatus>("clear_breach_radar_db"),
  scanBreachRadar: (
    keyPassphrases: Record<string, string>,
    entryPassphrase: string,
    useHibpOnline: boolean
  ) =>
    tracked<BreachRadarReport>(
      "Scanning vault with Breach Radar",
      "/breach-radar",
      "scan_breach_radar",
      {
        keyPassphrases,
        entryPassphrase,
        useHibpOnline,
      }
    ),
  onBreachRadarProgress: (
    cb: (p: { done: number; total: number; phase: string }) => void
  ): Promise<UnlistenFn> =>
    listen<{ done: number; total: number; phase: string }>(
      "breach-radar://progress",
      (event) => cb(event.payload)
    ),
  checkBreachSingle: (value: string, kind: "password" | "email", useHibpOnline: boolean) =>
    invoke<SingleBreachCheckResult>("check_breach_single", {
      value,
      kind,
      useHibpOnline,
    }),
};

export function formatBytes(bytes: number): string {
  if (bytes === 0) return "0 B";
  const units = ["B", "KiB", "MiB", "GiB", "TiB"];
  const i = Math.min(Math.floor(Math.log(bytes) / Math.log(1024)), units.length - 1);
  const val = bytes / Math.pow(1024, i);
  return `${val.toFixed(i === 0 ? 0 : 2)} ${units[i]}`;
}
