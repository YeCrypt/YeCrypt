# `yec verify`

Verify a detached `.yecsig` (`ML-DSA-87 + Ed25519`) signature against a file.

## Usage

```text
yec verify <file> <sig>
```

Exits with `0` if both post-quantum and classical signatures verify, or `1` on mismatch/tampering.

## Example

```powershell
yec verify .\release-v1.0.zip .\release-v1.0.zip.yecsig
```
