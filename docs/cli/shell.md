# `yec shell`

Launch an isolated temporary terminal pre-configured with `.yec-env.toml` variables, YeCrypt's SSH Agent socket, optional `KUBECONFIG` / `DOCKER_CONFIG`, and disabled command history.

## Usage

```text
yec shell [<id|project[/env]>] [OPTIONS]
```

## Options

| Flag | Description |
| --- | --- |
| `--profile <name>` | Load `[profiles.<name>]` from `.yec-env.toml`. |
| `--config <path>` | Explicit `.yec-env.toml` path. |
| `--environment <env>` | Override environment name. |
| `--only <A,B,...>` | Inject only selected `.env` variables. |
| `--kube <id\|name>` | Expose `KUBECONFIG` via Windows Named Pipe (in-memory). |
| `--docker <id\|name>` | Expose `DOCKER_CONFIG` in a temporary directory cleaned up on exit. |
| `--env-pipe` | Expose `YEC_ENV_FILE` via Windows Named Pipe. |
| `--shell <exe>` | Shell executable (`pwsh`, `powershell`, `cmd`, or POSIX shell). |
| `--ssh-pipe <pipe>` | Override `SSH_AUTH_SOCK` (default: `\\.\pipe\openssh-ssh-agent`). |
| `--no-ssh` | Do not set `SSH_AUTH_SOCK`. |
| `--clean-env` | Strip inherited host environment variables. |

## Isolation Behavior

- In PowerShell, runs `Set-PSReadLineOption -HistorySaveStyle SaveNothing` so commands typed in the session are not written to `ConsoleHost_history.txt`.
- Sets `[yec-isolated]` in the prompt and `YEC_ISOLATED_SHELL=1`.
- Removes `YEC_KEY_PASS`, `YEC_ENTRY_PASS`, and `YEC_VAULT_PASSPHRASE` from the child shell environment.
- Deletes temporary session directories (including any temporary `DOCKER_CONFIG`) when the shell exits.

## Example

```powershell
yec shell --profile prod --kube prod-eks --docker ghcr-prod
```
