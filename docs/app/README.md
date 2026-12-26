# YeCrypt Desktop Application

YeCrypt is a post-quantum file encryptor, digital signature tool, and offline secrets vault built with **Tauri 2** (Rust backend + React/TypeScript frontend). All cryptographic operations run locally in native Rust.

## Platform Support

- **Windows 10 and Windows 11** only (64-bit).
- Windows-specific integrations include Windows Hello, FIDO2 (`hmac-secret`), Bluetooth Proximity Lock, Built-in Windows OpenSSH Named Pipe Agent (`\\.\pipe\openssh-ssh-agent`), Windows Firewall rules, Windows Explorer Context Menu, Virtual Drive mounting, and browser extension native host registration (`yec-bridge`).

## Cryptographic Stack

| Area | Algorithms |
| --- | --- |
| Post-quantum KEM | `ML-KEM-1024` (NIST FIPS 203) + `X25519` hybrid |
| Digital signatures | `ML-DSA-87` (NIST FIPS 204) + `Ed25519` |
| Authenticated encryption | `XChaCha20-Poly1305` and `AES-256-GCM` (AEAD) |
| Key derivation | `Argon2id` (up to 256 MiB) + `HKDF-SHA3-512` |
| Container format | `.yec` v4 with `Zstd` (Fast / Balanced / Max), `XZ`, `Brotli`, `Bzip2`, `LZ4`, or `Deflate` |
| Secret sharing | Shamir over `GF(2^8)` |
| Hashing | 20 algorithms (`SHA3-256`, `BLAKE3`, `SHA-256`, `SHA-512`, etc.) |

Key material lives in `Zeroizing` memory buffers.

## Interface & Shortcuts

- **Sidebar & Header:** Collapsible grouped sidebar, pinned top icons (`Dashboard`, `Settings`, `Trash`, `About`), and compact header controls for **Privacy Blur**, **Lock**, and the **Status Center** (background task queue).
- **Settings:** Organized into horizontal sliding tabs with arrow navigation and customizable in-app & global hotkeys (**Settings → Hotkeys**).

| Default Shortcut | Scope | Action |
| --- | --- | --- |
| `Ctrl + K` | In-app | Command Palette (search tools & quick actions) |
| `Ctrl + B` | In-app | Collapse or expand the sidebar |
| `Ctrl + Shift + L` | In-app | Panic lock |
| `Ctrl + Shift + Space` | Global | Open Quick Mini-Vault |
| `Ctrl + Alt + Shift + L` | Global | Global panic lock (clears clipboard, ends extension session) |

## Feature Guides

- [Core Crypto](core-crypto.md) — Encrypt, Decrypt, Smart Encrypt, Watch Folder, Signatures, Folder Snapshots
- [Vault & Secrets](vault-and-secrets.md) — PQC Keys, Passwords, Cards/IDs/Keys, Mini-Vault, 2FA, Notes, Voice Memos
- [Sync & Sharing](sync-and-sharing.md) — Shamir & Paper QR Kits, Contacts, Heir, Cloud Sync, LAN Direct Sync
- [Developer Tools](developer-tools.md) — Env Vault, Kube/Docker, Code & Dependency Scanners, Port Monitor, SSH Agent, JWT Studio
- [Privacy & Utilities](privacy-and-utilities.md) — Steganography, Virtual Drives, Metadata Stripper, Shredder, Benchmark, Duplicate Shredder
- [Security & Audit](security-and-audit.md) — Master Lock, Biometrics, Firewall & Sinkhole, Watchdogs (FIM, Startup, Process Guard), Quarantine Vault, Browser Threat Scan & Integrity
