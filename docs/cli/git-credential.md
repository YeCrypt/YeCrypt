# `yec git-credential`

Git `credential.helper` backed by YeCrypt's encrypted Password Vault.

## Usage

```text
yec git-credential <get|store|erase>
```

Reads Git's `stdin` key-value attributes (`host`, `username`, etc.) on `get`, matches against Password Vault entries (`url` or `service`), and outputs `username=` and `password=` without storing plaintext credentials in `.git-credentials`.

## Git Configuration

```powershell
git config --global credential.helper "yec git-credential"
```
