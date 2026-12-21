# Vault & Secrets

All vault stores are encrypted with `ML-KEM-1024 + X25519 + Argon2id + XChaCha20-Poly1305` (and optionally wrapped with Encryption at Rest).

## PQC Key Vault
- Generate, import, export, and manage `ML-KEM-1024 + X25519` encryption keypairs and `ML-DSA-87 + Ed25519` signing keypairs.

## Password Vault
- Encrypted login storage with **per-login version history** (up to 25 encrypted versions per entry), password & passphrase generator with quantum strength meter, configurable per-item clipboard auto-clear timer, and **direct file attachments**.

## Cards, IDs & Keys
- Dedicated structured post-quantum templates for:
  - **Credit Cards** (holder, number, expiry, CVV, PIN)
  - **Documents** (Passport, Driver's License, National ID, issuing country, expiry)
  - **API Keys / Licenses** (service, token/key, environment, expiry)
  - **Identities** (name, email, phone, address, postal code, country)
- Supports direct file attachments and browser extension autofill for Cards and Identities.

## Quick Mini-Vault (`Ctrl + Shift + Space`)
- Global Spotlight-style floating overlay accessible from any Windows application.
- Search logins, copy 2FA TOTP codes, or generate strong passwords/passphrases (with quantum strength meter) without opening the main window.

## Authenticator (2FA)
- Store TOTP and HOTP accounts, scan or paste `otpauth://` URIs, and import/export Google Authenticator migration QR codes.

## Secure Notes & Offline Voice Memos
- Encrypted Markdown/text notes with direct file attachments (up to 5 attachments, 2 MiB each).
- **Offline Voice Memo Recorder:** Record audio directly from your microphone **100% in RAM** using a live 16-bar VU meter, microphone selector, Pause/Resume, and custom dark audio player preview before attaching — plaintext audio never touches disk.
- Saved audio attachments play back inline via the custom in-memory dark player.

## Encrypted Files & Import / Export
- **Encrypted Files:** Store sensitive files (passports, contracts, `.pem` keys) inside the vault with expiry reminders.
- **Import & Export:** Import/export Bitwarden, 1Password, KeePass (CSV/XML), Chrome, Proton, and generic CSV.
