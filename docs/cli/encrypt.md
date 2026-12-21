# `yec encrypt`

Encrypt a file or folder into a `.yec` v4 post-quantum container.

## Usage

```text
yec encrypt <input> [OPTIONS]
```

## Options

| Flag | Description |
| --- | --- |
| `-o, --output <path>` | Output `.yec` file path (default: `<input>.yec`). |
| `-p, --pass <passphrase>` | Container Argon2id passphrase (Passphrase or Dual-Factor mode). |
| `-k, --key <id\|label>` | Recipient PQC keypair ID, label, or fingerprint prefix (`ML-KEM-1024 + X25519`). |
| `--keyfile <path>` | Optional 3FA physical keyfile. |
| `--cipher <xchacha\|aes>` | AEAD cipher suite: `xchacha` (`XChaCha20-Poly1305`, default) or `aes` (`AES-256-GCM`). |
| `--zstd <preset>` | Compression: `fast`, `balanced` (default), `max`, `deflate`, `xz`, `bzip2`, `brotli`, `lz4`, or `none`. |
| `--compress <name>` | Alias for `--zstd`. |
| `--blind` | Anonymize internal original filename/folder name and zero timestamps. |
| `--shred` | Securely shred the original source after encryption (3-pass overwrite). |
| `--expire-hours <hours>` | Time-locked expiration deadline in hours from encryption time. |

## Examples

```powershell
# Encrypt a folder with a PQC key and fast Zstd compression
yec encrypt .\project-backup -o .\project.yec -k "Main PQC Key" --zstd fast

# Dual-factor encryption with anonymized metadata and expiration
yec encrypt .\secrets.txt -k "Main PQC Key" -p "StrongPassphrase!" --blind --expire-hours 48 --shred
```
