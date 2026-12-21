# `yec passwords`

Manage encrypted Password Vault entries from the command line.

## Usage

```text
yec passwords list [--services] [--json]
yec passwords get <id> [--field password|username|url] [--json]
yec passwords add --service <name> --username <user> [--url <url>] [--category <cat>] (--stdin | --file <path> | --password <pw>)
yec passwords rm <id>
```

## Vault Unlock Flags / Env Vars

- `-k, --key <id|label>` or `YEC_KEY`
- `--key-pass <pass>` or `YEC_KEY_PASS`
- `-p, --entry-pass <pass>` or `YEC_ENTRY_PASS`

## Examples

```powershell
yec passwords list --services
yec passwords get <id> --field password
```
