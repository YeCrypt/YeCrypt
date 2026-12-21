# `yec decrypt`

Decrypt and authenticate a `.yec` container.

## Usage

```text
yec decrypt <input.yec> [OPTIONS]
```

## Options

| Flag | Description |
| --- | --- |
| `-o, --output <dir>` | Destination folder (default: current working directory). |
| `-p, --pass <passphrase>` | Container Argon2id passphrase. |
| `-k, --key <id\|label>` | PQC private key ID, label, or fingerprint prefix. |
| `--key-pass <pass>` | Passphrase used to unlock the PQC private key. |
| `--keyfile <path>` | Optional 3FA physical keyfile. |
| `--allow-extreme-ratio` | Bypass the decompression-bomb expansion ratio check (trusted containers only). |

## Examples

```powershell
yec decrypt .\project.yec -o .\restored -k "Main PQC Key" --key-pass "KeyUnlockPass"
```
