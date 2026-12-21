# `yec sign`

Sign a file with `ML-DSA-87 + Ed25519` into a detached `.yecsig` signature.

## Usage

```text
yec sign <file> -k <id|label> [OPTIONS]
```

## Options

| Flag | Description |
| --- | --- |
| `-k, --key <id\|label>` | Signing key ID, label, or fingerprint prefix (required). |
| `-o, --output <sig>` | Output `.yecsig` path (default: `<file>.yecsig`). |
| `--key-pass <pass>` | Signing key unlock passphrase. |

## Example

```powershell
yec sign .\release-v1.0.zip -k "Release Signing Key" -o .\release-v1.0.zip.yecsig
```
