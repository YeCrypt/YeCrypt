# `yec notes`

Manage encrypted Secure Notes in the active vault.

## Usage

```text
yec notes list [--titles] [--json]
yec notes get <id> [--json]
yec notes add --title <title> [--category <cat>] (--stdin | --file <path> | --content <text>)
yec notes rm <id>
```

## Vault Unlock Flags / Env Vars

- `-k, --key <id|label>` or `YEC_KEY`
- `--key-pass <pass>` or `YEC_KEY_PASS`
- `-p, --entry-pass <pass>` or `YEC_ENTRY_PASS`

## Examples

```powershell
$env:YEC_KEY_PASS = "your-key-pass"
$env:YEC_ENTRY_PASS = "your-entry-pass"

yec notes list --titles
yec notes add --title "Recovery Seed" --category "Crypto" --content "secret words..."
yec notes get <id>
```
