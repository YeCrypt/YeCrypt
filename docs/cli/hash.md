# `yec hash`

Compute cryptographic file hashes or verify a checksum manifest (`sha256sum`-compatible output).

## Usage

```text
yec hash <file...> [OPTIONS]
```

## Options

| Flag | Description |
| --- | --- |
| `--algo <a,b\|all>` | Comma-separated algorithms (default: `sha256`; supports `sha3-256`, `blake3`, `md5`, `crc32`, etc.) or `all` for all 20 supported algorithms. |
| `--json` | Emit machine-readable JSON output. |
| `--check <manifest>` | Verify hashes against an existing checksum manifest; exits with `1` on mismatch or missing files. |

## Examples

```powershell
yec hash .\app.exe --algo sha256,blake3,sha3-256
yec hash --check .\SHA256SUMS.txt
```
