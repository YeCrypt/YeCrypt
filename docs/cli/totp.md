# `yec totp`

List 2FA accounts and generate current TOTP codes from the Authenticator vault.

## Usage

```text
yec totp list [--accounts] [--json]
yec totp code <id|issuer|account> [--json]
```

## Vault Unlock Flags / Env Vars

- `-k, --key <id|label>` or `YEC_KEY`
- `--key-pass <pass>` or `YEC_KEY_PASS`
- `-p, --entry-pass <pass>` or `YEC_ENTRY_PASS`

## Example

```powershell
yec totp code GitHub
```
