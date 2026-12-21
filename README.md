<p align="center">
<img src="https://i.imgur.com/osRrGre.png" width="160" alt="YeCrypt Logo" />
<br>
<img src="https://i.imgur.com/aGxWJq2.png" alt="YeCrypt Screenshot" />
</p>

YeDawa File Encrypt: post-quantum file encryption, digital signatures and an offline secrets vault. It is a desktop app built with Tauri 2 (Rust backend, React + TypeScript frontend). All cryptography runs locally and is compiled natively in Rust.

## Platform support

YeCrypt supports **Windows 10 and 11** only. Linux and macOS are not supported for now, and some features
(Windows Hello, the browser extension's native host registration, session and network lock triggers)
are written for Windows.

## Contents

- [Cryptographic stack](#cryptographic-stack)
- [Core Crypto](#core-crypto)
- [Vault & Secrets](#vault--secrets)
- [Sync & Sharing](#sync--sharing)
- [Developer Tools](#developer-tools)
- [Privacy & Stealth](#privacy--stealth)
- [Utilities](#utilities)
- [Audit](#audit)
- [Security & access control](#security--access-control)
- [Backups, vaults & portability](#backups-vaults--portability)
- [Automation](#automation)
- [Browser extension](#browser-extension)
- [Interface](#interface)
- [Keyboard shortcuts](#keyboard-shortcuts)

## Cryptographic stack

| Area | Algorithms |
| --- | --- |
| Post-quantum KEM | ML-KEM-1024 (NIST FIPS 203) + X25519 hybrid |
| Digital signatures | ML-DSA-87 (NIST FIPS 204) + Ed25519 |
| Authenticated encryption | XChaCha20-Poly1305 and AES-256-GCM (AEAD) |
| Key derivation | Argon2id (up to 256 MiB) + HKDF-SHA3-512 |
| Container | `.yec` v4 with Zstandard (Fast / Balanced / Max), XZ, Brotli, Bzip2, LZ4 or Deflate compression |
| Secret sharing | Shamir over GF(2^8) |
| Hashing | 20 hash algorithms |

Key material lives in zeroizing buffers.

## Core Crypto

- **Encrypt / Decrypt**: files and folders, password or PQC-key based, with a selectable cipher suite, compression level, and **Smart Encrypt** (automatically skips compression on already-compressed media/archives like `.mp4`, `.jpg`, `.zip`, `.pdf` and applies Zstd to compressible files). Drop a file anywhere in the window to open Encrypt or Decrypt, depending on its extension.
- **Selective TAR browser**: look inside an encrypted archive and extract only what you need.
- **Time-lock**: expiry deadline and self-destroy on encrypted files.
- **Blind `.yec`**: container without readable metadata.
- **Text Messages**: encrypt and decrypt text as PGP-style armored messages.
- **Watch Folder**: monitor multiple folders simultaneously, each with its own Contact PQC recipient profile, custom ignore-extension filters, and optional auto-shredding of original files after encryption.
- **Signatures**: sign and verify files with ML-DSA-87 + Ed25519 (`.yecsig`).
- **Folder Snapshots**: signed `.yec-manifest` of a folder, to prove it has not changed.

## Vault & Secrets

- **PQC Key Vault**: generate and store post-quantum key pairs, with import and export.
- **Password Vault**: encrypted logins with per-login version history (25 encrypted versions each), a built-in password & passphrase generator with quantum strength meter, and direct file attachments.
- **Cards, IDs & Keys**: structured post-quantum encrypted vault for Credit Cards, Documents (Passport / Driver's License / ID), API Keys / Licenses, and Identities, with direct file attachments.
- **Quick Mini-Vault**: floating Spotlight-style overlay (`Ctrl+Shift+Space`, configurable) to search logins, copy 2FA codes, or generate passwords/passphrases without opening the main window.
- **Authenticator (2FA)**: TOTP and HOTP codes, Google Authenticator import and export.
- **Secure Notes**: encrypted notes with direct file attachments.
- **Encrypted Files**: files kept inside the vault.
- **Import & Export**: Bitwarden, 1Password, KeePass (CSV / XML), Chrome, Proton and generic CSV.
- **Per-item clipboard timer**: configurable auto-clear time for copied secrets.
- **Sensitive item protection**: extra confirmation (Master Lock passphrase) before revealing protected items.

## Sync & Sharing

- **Secret Sharing**: split a secret into Shamir shares, with air-gap QR codes and printable offline **Paper Backup & QR Kits** (per-holder A4 sheets with PQC key fingerprints and restoration instructions).
- **Contacts & Sharing**: contact book with public keys, signed shares (`.yec-share`) sealed to one or more recipients.
- **Heir / emergency access**: a sealed recovery package that the heir's YeCrypt opens only after N days without an owner unlock.
- **Cloud Sync**: zero-knowledge sync (only sealed ciphertext is uploaded) to Google Drive, Dropbox, OneDrive, S3, Cloudflare R2 and SFTP. Includes version history with diff and conflict resolution that shows what changed on each side.
- **Direct Sync**: PC-to-PC sync over the local network, with peer pairing confirmed by short words.

## Developer Tools

- **Env Variables**: encrypted `.env` vault, with `yec env run` supporting `.yec-env.toml` project profiles (`--profile`), automatic secret masking on `stdout`/`stderr` (`--mask`), and in-memory `.env` delivery via Windows Named Pipe (`--env-pipe` / `YEC_ENV_FILE`).
- **Kube & Docker**: post-quantum encrypted vault for `kubeconfig` and Docker registry `config.json` contexts, injected on demand via `KUBECONFIG` Named Pipe or ephemeral `DOCKER_CONFIG` inside `yec shell` and `yec env run`.
- **Code Scanner**: finds hardcoded secrets in source code, 200+ languages.
- **Port Monitor**: lists the TCP/UDP ports open on this PC with the program that owns each one, separates what only this PC can reach from what the network can, explains risky exposed ports (RDP, SMB, VNC, databases…), marks YeCrypt's own ports, flags ports that opened after you marked the current ones as expected, lists active connections (internet, local network or this PC), checks each program's Authenticode signature, optionally runs in the background with real-time Windows notifications when an unsigned process opens a listening port or makes an unusual connection, can block/unblock a process in **Windows Firewall** with 1 click or end a non-Windows process after confirmation, and exports everything as an HTML, CSV or JSON report. No administrator rights needed.
- **File Inspector**: opens `.yec` containers (headers, PQC parameters, hex dump) and also checks ZIP, TAR, gzip, zstd, XZ, bzip2, LZ4 and Brotli files for decompression bombs without extracting them (7z is read from its header only; RAR is recognised but not opened): measured expansion against declared sizes, overlapping entries, nested archives, `../` paths and links. `yec inspect-archive <file>` does the same from the command line. Decrypting a `.yec` applies the same ratio check on its own; `--allow-extreme-ratio` (or the checkbox on the Decrypt page) turns it off for files you trust.
- **SSH Keys & Git Integration**: manage SSH key pairs in the vault, serve unlocked Ed25519 keys through the **built-in Windows OpenSSH Agent** (`\\.\pipe\openssh-ssh-agent`) with optional per-signature confirmation, configure Git SSH commit/tag signing (`gpg.format = ssh`), and use `yec git-credential` as a Git credential helper.
- **JWT Studio**: 100% offline JWT decoder, claim inspector, verifier, and generator supporting `HS256`, `EdDSA` (Ed25519), and `ES256` (P-256).

## Privacy & Stealth

- **Steganography**: hide data in PNG (RGB-LSB) and WAV (16-bit PCM LSB), verified with SHA3-256.
- **Hidden Disks & Virtual Drive Mount**: virtual disks with an outer volume and an invisible inner one, plus in-memory mounting of `.yec` containers and Hidden Disks as a Windows drive (`Z:\`) with Explorer integration and automatic partition cleanup on dismount.
- **Metadata Stripper**: batch-strips metadata from folders of PDF, Office files, audio, and images (EXIF/GPS/XMP), with a **Before / After** verification report and 1-click **Encrypt Clean Batch (.yec)**.
- **OS Trace Cleaner**: clears traces the system leaves behind.
- **Shredder**: secure file deletion.
- **Privacy Blur**: hides sensitive fields on screen.
- **Windows Explorer Context Menu**: cascading right-click actions on files and folders ("Encrypt with YeCrypt", "Sign (.yecsig)", "Strip Metadata", "Shred with Shredder").

## Utilities

- **File Hashes**: 20 algorithms.
- **Split / Merge**: split a file into parts and put it back together.
- **File Inspector**: look at a `.yec` file's structure without decrypting it.
- **Crypto Benchmark**: measures local CPU throughput for `XChaCha20-Poly1305` vs `AES-256-GCM`, compression algorithms (`LZ4`, `Zstd`, `Brotli`, `XZ`), and `Argon2id` latency, recommending optimal profiles for large files and backups.
- **Duplicate Shredder**: scans folders with BLAKE3 to locate duplicate copies of sensitive documents, keys, and `.env` files and sends selected extra copies straight to the Shredder.

## Audit

- **Security Audit**: security score with signed `.md` / `.json` reports (`.yecsig`).
- **Password Health**: weak, reused and stale passwords, 2FA backup coverage and an optional breach check (k-anonymity, so no password leaves the device). It also lists logins on sites that offer passkeys, from a built-in list, as a suggestion that does not affect the score.
- **Rotation Reminders**: age policy for passwords and PQC / signing keys, with snooze and a sidebar badge. Needs no decryption.
- **Password Checker**: offline strength and entropy check.
- **Access Report**: detects bursts, high volume, night-time use and failed unlocks, with a way to mark alerts as resolved. Export it, or the whole audit bundle, signed.
- **Vault Integrity**: verifies every vault file and shows what a backup can restore, with guided repair of damaged items.
- **Audit History**: past audits and results.
- **Windows notifications** for security events.

## Security & access control

- **Master Lock**: Argon2id passphrase on the app, with a lock screen. One rule for every master passphrase (Master Lock, decoy, a new one set with the recovery key, encryption at rest): at least 12 characters, no repeated or consecutive runs, not a common password. It applies when a passphrase is set or changed; an older one keeps unlocking.
- **Windows Hello** and **FIDO2 / YubiKey** (`hmac-secret`) unlock.
- **Encryption at rest**: each vault file is encrypted with XChaCha20-Poly1305. The vault key is wrapped by the passphrase, the recovery key, Windows Hello or a FIDO2 key.
- **Recovery key**: printable code and QR to reset the Master Lock, optionally split with Shamir. Single use, and only an Argon2id hash is stored.
- **Auto-lock**: on inactivity, on sleep, on Windows session lock and on network loss, plus memory auto-lock.
- **Proximity lock**: locks when a paired Bluetooth device (your phone) that was connected disconnects for a time you choose. Windows only; it knows connected or not, not distance.
- **Clipboard Guard**: monitors the Windows clipboard in the background for accidentally copied API tokens, private keys, JWTs, or seed phrases, alerts with 1-click **Save to Vault**, and auto-clears the clipboard.
- **Dead Man's Switch & Lost-Device Lockdown**: periodic check-in timer; on prolonged absence or manual lockdown, dismounts virtual drives, invalidates browser extension sessions, locks the vault, and uploads the sealed Heir emergency package to Cloud Sync.
- **Panic lock** (`Ctrl+Shift+L`): clears the clipboard, wipes sessions and temp files, and cancels running tasks.
- **Global panic shortcut** (default `Ctrl+Alt+Shift+L`, configurable): the same, from any program, and it also ends the browser extension's session.
- **Updates**: manual check against GitHub releases; packages are installed only if their signature matches the key in the app. See [`RELEASING.md`](RELEASING.md).
- **Self-destroy** after repeated failed unlocks.
- **Duress passphrase**: opens a decoy vault instead of the real one.
- **Read-only guest mode**.
- **Trash**: deleted logins, notes, `.env` projects, 2FA accounts and Cards/IDs/Keys items are kept for 30 days.

## Backups, vaults & portability

- **Scheduled backups**: `.yec-backup` (Argon2id 128 MiB) to a folder and to the cloud, with retention. Each run is reopened to prove it restores.
- **Backup comparison** against the current vault.
- **Multi-vault**: several vaults with their own passphrases.
- **Portable USB mode** (`YeCrypt-Vault`): runs self-contained from a drive.
- **File associations**: `.yec`, `.yec-share` and other YeCrypt formats open in the app.

## Automation

- **`yec` CLI**: hash, notes, passwords, `env run` (with `.yec-env.toml` profiles, output masking and named-pipe `.env` injection), `shell` (isolated terminal with `.yec-env.toml`, `SSH_AUTH_SOCK`, `KUBECONFIG`/`DOCKER_CONFIG` and disabled command history), `kube`, `git-credential`, `vuln` and TOTP from scripts and CI. See [`docs/cli/README.md`](docs/cli/README.md).
- **Task queue**: long-running work (encrypt, shred, upload) runs in the background with progress and cancellation. It keeps going when you change page.
- **Status Center** in the header shows every running task and vault operation.

## Browser extension

Chrome / Chromium and Firefox extension (`browser-extension/`) that fills logins and 2FA codes from the vault.

- Talks to a native messaging host (`yec-bridge`) that opens the vault by itself, so it works with the app closed or locked. It has its own session and timeout.
- Master Lock and key passphrases are asked in the extension popup, never in the page.
- Optional in-page button on password, number and digit-filtered text fields.
- Saves new logins typed on a site (username, email and password) into the Password Vault, and updates changed passwords.
- Auto-fills Credit Cards and Identities from Cards, IDs & Keys.
- Email Alias Generator: optional integration with SimpleLogin, Addy.io and DuckDuckGo Email Protection to generate a masked email and strong password during sign-up.
- Passkeys (ES256): saves and signs in with passkeys stored in the vault, on HTTPS pages.
- Warns when a page looks like a site you have saved (`paypa1.com`) instead of staying silent.
- Detects the extension's ID in Chrome, Edge and Brave by itself when you register the host.
- Optional auto-fill on page load.
- Every fill is recorded in the Access Report.

See [`docs/browser-extension.md`](docs/browser-extension.md) and the [`browser-extensions`](https://github.com/YeCrypt/browser-extensions) repository.

## Interface

- Collapsible sidebar grouped by area, compact header icon controls (Privacy Blur, Lock, Status Center), and a command palette.
- Dashboard with a shortcut to every tool.
- Settings organized into horizontal sliding tabs with arrow navigation and customizable in-app & global hotkeys.
- Customizable selects, modals and tooltips.

## Keyboard shortcuts

All in-app and global shortcuts can be customized in **Settings → Hotkeys**.

| Keys | Action |
| --- | --- |
| `Ctrl + K` | Search every tool and run actions: lock, generate password, new note, guest mode, Privacy Blur |
| `Ctrl + B` | Collapse or expand the sidebar |
| `Ctrl + Shift + Space` | Open Quick Mini-Vault (global) |
| `Ctrl + Shift + L` | Panic lock |
| `Ctrl + Alt + Shift + L` | Global panic lock |

## Development

```powershell
pnpm install
pnpm tauri dev
```

## License

See [LICENSE](LICENSE).
