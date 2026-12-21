# `yec vuln`

Scan a project's lockfiles and optional Docker / Compose images against offline OSV vulnerability databases (or `api.osv.dev`).

## Usage

```text
yec vuln [<folder>] [OPTIONS]
yec vuln db <status|update|remove> [ecosystem...|all] [--db-dir <dir>]
```

## Scan Options

| Flag | Description |
| --- | --- |
| `--fail-on <level>` | Exit with code `2` when findings meet or exceed `critical`, `high` (default), `moderate`, `low`, `any`, or `never`. |
| `--runtime-only` | Ignore dev-only dependencies. |
| `--online` | Query `api.osv.dev` instead of local offline databases (sends package names and versions). |
| `--containers`, `--docker` | Also scan Docker / Compose images declared in `Dockerfile` and `docker-compose*.yml`. |
| `--engine <builtin\|trivy\|grype>` | Container scanner engine (default: `builtin`). |
| `--report <file.md\|.json>` | Write a Markdown (timestamps formatted as `YYYY-mm-dd HH:mm:ss`) or JSON report (includes `imageScan` when `--containers` is used). |
| `--json` | Print machine-readable JSON to `stdout`. |
| `--db-dir <dir>` | Custom offline OSV database directory. |

## Database Subcommands (`yec vuln db`)

- `yec vuln db status`: Show downloaded ecosystems, advisory counts, and last update timestamps.
- `yec vuln db update [ecosystems...|all]`: Download or refresh offline OSV databases from `osv.dev`.
- `yec vuln db remove <ecosystems...>`: Remove local OSV database files.

## Examples

```powershell
# Update offline databases
yec vuln db update npm crates.io

# Scan project + Docker images and export Markdown report
yec vuln . --containers --engine builtin --report vuln-report.md
```
