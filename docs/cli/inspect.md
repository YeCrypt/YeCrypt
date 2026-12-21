# `yec inspect`

Inspect the unencrypted `YECR` header of a `.yec` container without decrypting its payload.

## Usage

```text
yec inspect <input.yec>
```

## Output

Prints container version, AEAD cipher suite, key mode, source kind (`SingleFile` or `FolderArchive`), compression algorithm, recipient count, 3FA keyfile status, and header SHA3-256 hash.

## Example

```powershell
yec inspect .\project.yec
```
