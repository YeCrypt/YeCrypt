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
- **Vault Integrity & Scheduled Backups:** Verifies every vault file, repairs damaged items from backups, and runs automated `.yec-backup` verification tests.
