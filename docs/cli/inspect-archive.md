# `yec inspect-archive`

Analyze a `ZIP`, `TAR`, `gzip`, `zstd`, `XZ`, `bzip2`, `LZ4`, or `Brotli` archive for decompression bombs without extracting it.

## Usage

```text
yec inspect-archive <file>
```

## Checks Performed

- Measured decompressed size vs. declared header size and expansion ratio
- Overlapping archive entries
- Nested archives
- Path traversal (`../`) and symbolic links

## Exit Codes

- `0`: Archive looks safe (`safe` or `suspicious`).
- `3`: Archive flagged as `dangerous` (decompression bomb).

## Example

```powershell
yec inspect-archive .\downloaded-bundle.zip
```
