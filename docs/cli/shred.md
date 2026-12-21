# `yec shred`

Irreversibly overwrite and delete a file or folder.

## Usage

```text
yec shred <path> [--passes <1|3|7>]
```

## Options

| Flag | Description |
| --- | --- |
| `--passes <1\|3\|7>` | Number of overwrite passes before deletion (default: `3`). |

## Example

```powershell
yec shred .\plaintext-secrets.txt --passes 7
```
