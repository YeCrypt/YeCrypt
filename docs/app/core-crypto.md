# Core Crypto

## Encrypt & Decrypt

- **Single files or entire folders:** Folders are packed into a TAR stream and encrypted into `.yec` v4 containers.
- **Key modes:** Passphrase (`Argon2id`), Post-Quantum Key (`ML-KEM-1024 + X25519`), or Dual-Factor (both), plus optional 3FA physical keyfile.
- **Cipher suites:** `XChaCha20-Poly1305` or `AES-256-GCM`.
- **Smart Encrypt:** Enabled by default on the Encrypt page. Automatically skips compression for already-compressed media and archives (`.mp4`, `.mkv`, `.jpg`, `.png`, `.zip`, `.7z`, `.pdf`, etc.) and applies `Zstd` to compressible formats (`.sql`, `.json`, `.log`, `.txt`, source code).
- **Time-lock & Self-destroy:** Optionally set an expiration deadline or maximum failed decryption attempts before container self-destruction.
- **Blind `.yec`:** Anonymizes internal file/folder names and zeroes timestamps.
- **Selective TAR browser & Ephemeral preview:** Inspect `.yec` archive contents and extract individual files, or preview/open decrypted files in an ephemeral RAM/temp sandbox.
- **Decompression bomb protection:** Automatically checks expansion ratios during decryption (`Allow extreme compression ratios` overrides this for trusted disk images).

## Text Messages

- Encrypt and decrypt short text messages as PGP-style armored PQC blocks for messaging apps or email.

## Watch Folder (Multi-Folder Auto-Encrypt)

- Monitor **multiple folders simultaneously**, each with its own rule profile:
  - Target folder and optional separate output folder.
  - Recipient keys from **your own PQC keys** or **saved Contacts** (ideal for synced folders such as OneDrive or Google Drive).
  - Custom comma-separated **ignore extensions** (on top of `.tmp`, `.part`, `.crdownload`, `.yec`).
  - Per-rule **Auto-Shred** (1, 3, or 7 passes) to securely wipe the original plaintext file after encryption.

## Digital Signatures & Folder Snapshots

- **Signatures:** Sign and verify any file using `ML-DSA-87 + Ed25519` (`.yecsig`).
- **Folder Snapshots:** Create and verify signed `.yec-manifest` snapshots of a directory to detect added, modified, or deleted files.
