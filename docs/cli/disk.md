# `yec disk`

Manage VeraCrypt-style deniable dual-volume `.yec-disk` containers (outer volume + optional hidden inner volume).

## Subcommands

```text
yec disk create <container> --size <MB> --outer-pass <p> [--hidden-pass <p>] [--hidden-pct <15..70>] [--outer-label <name>] [--hidden-label <name>] [--cipher <xchacha|aes>]
yec disk ls <container> -p <pass> [--dir </path>]
yec disk add <container> <file> -p <pass> [--protect-hidden <p>] [--dir </path>]
yec disk add-folder <container> <dir> -p <pass> [--protect-hidden <p>] [--dir </path>]
yec disk extract <container> <disk_path> <dest> -p <pass>
yec disk mkdir <container> <disk_dir> -p <pass> [--protect-hidden <p>]
yec disk mv <container> <from> <to> -p <pass> [--protect-hidden <p>]
yec disk rm <container> <disk_path> -p <pass> [--protect-hidden <p>]
```

## Example

```powershell
yec disk create .\vault.yec-disk --size 256 --outer-pass "OuterPass123!" --hidden-pass "HiddenPass456!" --hidden-pct 30
yec disk add .\vault.yec-disk .\secret.pdf -p "OuterPass123!" --protect-hidden "HiddenPass456!"
```
