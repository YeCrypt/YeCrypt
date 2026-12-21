# `yec backup`

Export a full encrypted `.yec-backup` archive of the active vault (`Argon2id` 128 MiB).

## Usage

```text
yec backup <dest.yec-backup> -p <passphrase>
```

## Example

```powershell
yec backup D:\Backups\yecrypt-2026-12-21.yec-backup -p "BackupMasterPassphrase!"
```
