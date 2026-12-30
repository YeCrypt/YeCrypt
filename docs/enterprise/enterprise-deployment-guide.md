# YeCrypt — Enterprise Deployment Guide (GPO / Intune & 3-2-1 Backup)

This guide covers silent enterprise deployment of YeCrypt on Windows endpoints via **Microsoft Intune** or **Active Directory Group Policy (GPO)**, vault storage layout, and automated **3-2-1 Multi-Cloud Backup** configuration.

---

## 1. Prerequisites & Packaging

- **OS:** Windows 10 (1909+) or Windows 11 (x64 / ARM64).
- **Artifacts:** Signed `.msi` (recommended for GPO/Intune) or `.exe` NSIS installer built via `pnpm tauri build`.
- **Code Signing:** Sign the `.msi` / `.exe` and bundled sidecar binaries (`yec.exe`, `yec-bridge.exe`) with your organization's EV/OV Authenticode certificate to prevent Windows SmartScreen prompts.

---

## 2. Silent Installation (Intune & GPO)

### Option A: Microsoft Intune (Win32 App / Line-of-Business)
1. Package `YeCrypt_<version>_x64_en-US.msi` (or wrap with `IntuneWinAppUtil.exe`).
2. Configure install/uninstall commands:
   - **Install command:**
     ```powershell
     msiexec /i "YeCrypt_0.1.0_x64_en-US.msi" /qn /norestart ALLUSERS=1
     ```
   - **Uninstall command:**
     ```powershell
     msiexec /x "{PRODUCT-GUID}" /qn /norestart
     ```
   - **Detection rule:** MSI Product Code or file existence at `C:\Program Files\YeCrypt\YeCrypt.exe`.

### Option B: Active Directory GPO (Software Installation)
1. Place the signed `.msi` in a read-only DFS/SYSVOL network share accessible by `Domain Computers` (e.g., `\\corp.local\NetDeploy\YeCrypt\YeCrypt.msi`).
2. Open **Group Policy Management** -> create/edit a GPO linked to the target Workstation OU.
3. Navigate to **Computer Configuration -> Policies -> Software Settings -> Software Installation -> New -> Package**.
4. Select the UNC path to the `.msi` and choose **Assigned**.
5. Run `gpupdate /force` on test endpoints and reboot to apply.

---

## 3. Data Paths & CLI Availability

- **Per-User Vault & Watchdog State:** `%APPDATA%\com.yecrypt.app\` (or portable directory configured in **Settings -> Portable Mode**).
- **CLI Sidecar (`yec.exe`):** Installed alongside the application for automation and **YeScript (`.yes`)** pipelines (`yec run backup-policy.yes`).
- **Pre-Execution & Watchdog Logs:** Stored locally in JSON manifests (`fim.json`, `download-shield.json`, `lan-scanner.json`, `dns-guard.json`, `audit_history.json`).

---

## 4. Configuring Automated 3-2-1 Multi-Cloud Backups

YeCrypt implements the **3-2-1 backup rule** (3 copies, 2 different media/providers, 1 offsite) with client-side encryption prior to upload:

1. **Navigate to Settings -> Cloud Sync** (or **Cloud & Continuity**).
2. Configure **two or more independent providers**:
   - **Primary Offsite:** Cloudflare R2 or AWS S3 (Bucket, Region, Endpoint, Access Key, Secret Key).
   - **Secondary Offsite:** Google Drive (OAuth) or SFTP (on-prem / secondary datacenter NAS).
3. **Enable Scheduled Backups & 3-2-1 Replication:**
   - Open **Automation & Scheduler** (or **Settings -> Vault**).
   - Set backup cadence (e.g., **Every 24h** or **Every 6h**).
   - Enable **Multi-Cloud 3-2-1 Replication** and select both configured providers.
   - YeCrypt creates a `.yec-backup` / `.yec-snapshot` encrypted archive, replicates it to all selected targets, and tracks **BLAKE3 hash parity** across providers to detect divergence.
4. **Enable Restore Verification:**
   - Run **Test Backup Restore** periodically to confirm archive integrity without overwriting the live vault.

---

## 5. Baseline Security Policy Checklist

After deployment, configure these baseline controls on managed endpoints (and verify via **Compliance & Governance**):

| Control | Recommended Enterprise Setting |
| :--- | :--- |
| **Master Lock** | Enabled, **Auto-lock <= 5 minutes**, Self-Destroy armed (5–10 failed attempts) |
| **Vault At-Rest** | Enabled (XChaCha20-Poly1305 + Windows Hello / FIDO2) |
| **FIM Watchdog** | Armed on `~/.ssh`, `~/.kube`, `~/.aws`, and sensitive project folders |
| **Download Shield** | Armed on `%USERPROFILE%\Downloads` |
| **Host & Firewall Sinkhole** | Synced daily with URLhaus / OpenPhish / YecBot Catalog |
| **Governance Policy** | Enforce `maxAutolockMinutes = 5`, `requireVaultAtRest = true`, `requireMultiCloud321 = true`, `requireFimArmed = true` |

---

## 6. Exporting Signed Audit Evidence

For quarterly SOC 2 / ISO 27001 / LGPD reviews:
1. Open **Compliance & Governance** in YeCrypt.
2. Enter the **Organization / Client Name** and select the endpoint's **ML-DSA-87 Signing Key**.
3. Keep **Attach RFC 3161 Timestamp (.yesig)** enabled.
4. Click **Export Signed Executive Report (.html)** to produce the print-ready HTML/PDF report and detached `.yesig` cryptographic proof.
