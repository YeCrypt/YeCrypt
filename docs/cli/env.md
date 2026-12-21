# `yec env`

Manage encrypted `.env` entries and inject secrets into child processes with project profiles, real-time output masking, and in-memory Named Pipes.

## Usage

```text
yec env list [--projects] [--json]
yec env get <id|project[/env]> [--environment <env>] [--output <path>] [--json]
yec env add --project <name> [--environment <env>] (--file <path> | --stdin)
yec env rm <id>
yec env run [<id|project[/env]>] [OPTIONS] -- <command> [args...]
```

## `yec env run` Options

| Flag | Description |
| --- | --- |
| `--profile <name>` | Load `[profiles.<name>]` from `.yec-env.toml` (discovered upward from CWD). |
| `--config <path>` | Explicit path to `.yec-env.toml`. |
| `--environment <env>` | Disambiguate when a project has multiple environments. |
| `--only <A,B,...>` | Inject only the specified variable names. |
| `--mask` / `--no-mask` | Redact secret values (length >= 4) in child `stdout` and `stderr` as `***REDACTED***`. |
| `--env-pipe` | Serve formatted `.env` content in RAM over a Windows Named Pipe (`YEC_ENV_FILE=\\.\pipe\yec-env-...`) and substitute `{env_file}` in child arguments. |
| `--kube <id\|name>` | Inject a `kubeconfig` from `KubeVault` via `KUBECONFIG` Windows Named Pipe. |
| `--docker <id\|name>` | Inject a Docker `config.json` via temporary `DOCKER_CONFIG` (removed on exit). |
| `--clean-env` | Clear inherited host environment variables except essential OS paths. |
| `--dry-run` | Print variable names only (never values) and exit. |

## `.yec-env.toml` Format

```toml
project = "my-api"
mask = true

[profiles.prod]
environment = "production"
key = "prod-pqc-key"
only = ["DATABASE_URL", "STRIPE_KEY"]
kube = "prod-eks"
docker = "ghcr-prod"
```

## Examples

```powershell
# Run using a profile from .yec-env.toml with stdout/stderr masking and named-pipe .env
yec env run --profile prod --mask --env-pipe -- node server.js --env {env_file}
```
