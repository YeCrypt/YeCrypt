# `yec` CLI Reference

`yec` is YeCrypt's headless, scriptable, and CI-friendly command-line interface. It shares the same post-quantum cryptography engine (`ML-KEM-1024 + X25519`, `ML-DSA-87 + Ed25519`, `XChaCha20-Poly1305`, `AES-256-GCM`, `Argon2id`) and encrypted vaults as the YeCrypt desktop app.

## Global Syntax & Options

```text
yec [--vault-dir <dir>] <COMMAND> [OPTIONS]
```

| Option / Env Var | Description |
| --- | --- |
| `--vault-dir <dir>` | Override the active vault directory (defaults to the active profile/portable directory resolved from YeCrypt app data). |
| `YEC_KEY` | PQC keypair ID, label, or fingerprint prefix (optional when the vault has one key). |
| `YEC_KEY_PASS` | Passphrase used to unlock the PQC private key. |
| `YEC_ENTRY_PASS` | Per-entry Argon2id passphrase for `notes`, `passwords`, `env`, `kube`, and `totp`. |

> **Security note:** Prefer `YEC_KEY_PASS` and `YEC_ENTRY_PASS` environment variables over CLI flags in scripts, because command-line flags are visible in OS process listings.

## Exit Codes

| Code | Meaning |
| --- | --- |
| `0` | Success. |
| `1` | General error (invalid arguments, wrong passphrase, missing file, or hash mismatch). |
| `2` | `yec vuln` found vulnerabilities at or above `--fail-on`. |
| `3` | `yec inspect-archive` detected a dangerous archive / decompression bomb. |

## Commands

| Command | Category | Description |
| --- | --- | --- |
| [`encrypt`](encrypt.md) | Core Crypto | Encrypt a file or folder into a `.yec` container |
| [`decrypt`](decrypt.md) | Core Crypto | Decrypt and authenticate a `.yec` container |
| [`run`](run.md) | Core Crypto | Execute declarative YeScript (`.yes`) encryption/decryption pipelines |
| [`inspect`](inspect.md) | Core Crypto | Inspect unencrypted `YECR` header metadata |
| [`inspect-archive`](inspect-archive.md) | Security | Scan archives for decompression bombs |
| [`sign`](sign.md) | Signatures | Sign a file with `ML-DSA-87 + Ed25519` |
| [`verify`](verify.md) | Signatures | Verify a detached `.yecsig` signature |
| [`hash`](hash.md) | Utilities | Compute or verify file hashes (20 algorithms) |
| [`shred`](shred.md) | Privacy | Irreversibly overwrite and delete a file or folder |
| [`vuln`](vuln.md) | Security | Scan lockfiles & Docker images against OSV |
| [`keys`](keys.md) | Vault | List PQC & Signing keys in the active vault |
| [`notes`](notes.md) | Vault | Manage encrypted Secure Notes |
| [`passwords`](passwords.md) | Vault | Manage encrypted Password Vault entries |
| [`totp`](totp.md) | Vault | List 2FA accounts and generate TOTP codes |
| [`env`](env.md) | Developer | Manage `.env` vault & run commands with profiles/masking/pipes |
| [`kube`](kube.md) | Developer | Manage encrypted `kubeconfig` & Docker registry contexts |
| [`shell`](shell.md) | Developer | Launch an isolated terminal with `.yec-env.toml`, SSH Agent & no history |
| [`git-credential`](git-credential.md) | Developer | Git `credential.helper` backed by Password Vault |
| [`backup`](backup.md) | Backup | Export a full encrypted `.yec-backup` archive |
| [`vault-clear`](vault-clear.md) | Vault | Permanently clear all records from a vault store |
| [`disk`](disk.md) | Privacy | Manage VeraCrypt-style deniable hidden virtual disks |
| [`license`](license.md) | Licensing | `license-keygen` and `license-issue` vendor tools |
