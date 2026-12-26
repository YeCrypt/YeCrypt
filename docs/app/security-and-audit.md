# Security, Access Control & Audit

## Access Control & Locking

- **Master Lock:** Argon2id passphrase (minimum 12 characters) with an immediate lock screen on startup when enabled.
- **Biometrics & Hardware Keys:** Unlock with **Windows Hello** or **FIDO2 / YubiKey** (`hmac-secret`).
- **Encryption at Rest:** Encrypts vault store files on disk with `XChaCha20-Poly1305` wrapped by your passphrase, recovery key, Windows Hello, or FIDO2 key.
- **Recovery Key:** Single-use printable code + QR (optionally Shamir-split into Printable Paper Backup Kits).
- **Auto-Lock & Proximity Lock:** Lock on inactivity, sleep, Windows session lock, network loss, memory timeout, or when a paired Bluetooth device disconnects.
- **Clipboard Guard:** Background monitor (`GetClipboardSequenceNumber`) that detects accidentally copied API tokens, private keys, JWTs, or seed phrases, displays an alert with 1-click **Save to Vault**, and auto-clears the clipboard.
- **Dead Man's Switch & Lost-Device Lockdown:** Periodic check-in timer (1–365 days). On prolonged absence or manual lockdown, dismounts all virtual drives, invalidates browser extension sessions (`panic.stamp`), locks the vault, and uploads the sealed Heir emergency package to Cloud Sync.
- **Panic Lock & Duress:** `Ctrl+Shift+L` (in-app) and `Ctrl+Alt+Shift+L` (global) clear the clipboard, wipe ephemeral sessions, cancel jobs, and end extension sessions. Supports a **Duress Passphrase** (decoy vault), **Self-Destroy** after repeated failed unlocks, **Read-only Guest Mode**, and a 30-day **Trash**.

## Audit & Integrity

- **Security Audit:** Overall posture score with signed `.md` / `.json` reports (`.yecsig`).
- **Password Health:** Offline detection of weak, reused, and stale passwords, 2FA coverage, passkey-capable site suggestions, and optional k-anonymity breach check.
- **Rotation Reminders:** Age tracking for passwords, PQC keys, and signing keys.
- **Access Report:** Logs unlocks, reveals, SSH Agent signatures, and anomalous bursts/night-time activity.
- **Vault Integrity & Scheduled Backups:** Verifies every vault file, repairs damaged items from backups, and runs automated `.yec-backup` and locked-vault `.yec-snapshot` verification tests with UI restore.

## Firewall, Endpoint Watchdogs & Quarantine

- **Port Monitor:** Inspects listening ports and active TCP connections, verifies Authenticode signatures, alerts on unusual/new listeners, and blocks processes via Windows Firewall.
- **Process & Socket Guard:** Correlates running processes with active sockets, Authenticode signatures, BLAKE3 hashes, unusual execution paths (`%TEMP%`, `%APPDATA%`, `Downloads`), and local Threat Intelligence datasets.
- **Hosts & Firewall Sinkhole:** Blocks phishing, malware, and ransomware domains system-wide via the Windows `hosts` file and optional Windows Firewall IP rules using downloaded datasets (YecBot Catalog, URLhaus, OpenPhish, etc.), with automatic backup, 1-click rollback, and automatic sync on scheduled dataset updates.
- **Wi-Fi & Network Security Audit:** Audits Wi-Fi encryption (`WPA3/WPA2` vs `WEP/Open`), DNS privacy (`DoH/DoT`), and monitors the local ARP table for gateway MAC spoofing.
- **Browser Threat Scanner:** Scans Chrome, Edge, Brave, Vivaldi, Opera, and Firefox history against local datasets and heuristics, audits installed extension permissions/store status, and supports scheduled background scans.
- **File Integrity Monitor (FIM):** BLAKE3 background watchdog for critical folders (`.ssh`, `.kube`, `.aws`, `.gnupg`, etc.) with Notification Center and Windows alerts.
- **Startup & Persistence Audit:** Audits Windows `Run`/`RunOnce` Registry keys, Startup folders, and Scheduled Tasks with Authenticode and BLAKE3 verification.
- **Encrypted Quarantine Vault:** Isolates suspicious binaries or files from Process & Socket Guard, Startup & Persistence, FIM, or manual selection into sealed `.yec` containers (`XChaCha20-Poly1305` + `Zstd`), shredding the original on disk and preserving BLAKE3 hash and metadata for 1-click restoration or permanent deletion.
