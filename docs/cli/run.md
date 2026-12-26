# `yec run` (Declarative `.yes` Recipes)

Execute a declarative encryption or decryption pipeline from a `.yes` recipe file. Designed for reproducible backups, automation, and CI/CD without embedding secrets inside the recipe file.

## Usage

```text
yec run <file.yes> [OPTIONS]
```

## Options

| Flag | Description |
| --- | --- |
| `--dry-run` | Validate `.yes` syntax, resolve keys/paths and Smart Compression choices, and print the execution plan without writing or shredding files. |
| `-p, --pass <passphrase>` | Container passphrase (or set `YEC_PASSPHRASE` in the environment). |
| `--key-pass <pass>` | Unlock passphrase for PQC/Signing private keys (or set `YEC_KEY_PASSPHRASE`). |
| `--json` | Emit machine-readable JSON output for each job. |

> **Security note:** Never store passphrases inside `.yes` files. Supply passphrases via `YEC_PASSPHRASE` / `YEC_KEY_PASSPHRASE`, or encrypt strictly to public PQC keys via `[crypto].recipients`.

---

## `.yes` File Syntax Reference

A `.yes` file uses a clean TOML-style syntax with `#` comments, `[section]` headers, and one or more `[[job]]` blocks.

### Top-Level

| Key | Type | Default | Description |
| --- | --- | --- | --- |
| `version` | integer | `1` | Spec format version. |

### `[crypto]`

| Key | Type | Default | Values / Description |
| --- | --- | --- | --- |
| `cipher` | string | `"xchacha20-poly1305"` | `"xchacha20-poly1305"` or `"aes-256-gcm"` (`"aes"` / `"aes256"`). |
| `kdf` | string | `"standard"` | `"standard"` (64 MiB), `"high"` (128 MiB), or `"paranoid"` (256 MiB). |
| `mode` | string | auto | `"passphrase"`, `"pqc"`, or `"dual"`. Auto-inferred from `recipients` and passphrase if omitted. |
| `recipients` | string[] | `[]` | List of PQC key IDs, labels, or fingerprint prefixes resolved from `KeyVault`. |
| `keyfile` | string | none | Optional 3FA keyfile path. |

### `[compression]`

| Key | Type | Default | Values / Description |
| --- | --- | --- | --- |
| `smart` | boolean | `true` | Enable **Smart Encrypt** (automatically skips compression for `.mp4`, `.jpg`, `.zip`, `.pdf`, etc.). |
| `algo` | string | `"zstd"` | `"zstd"`, `"lz4"`, `"brotli"`, `"xz"`, `"deflate"`, or `"none"`. |
| `level` | string | `"balanced"` | Zstd preset: `"fast"`, `"balanced"`, or `"max"`. |

### `[security]`

| Key | Type | Default | Description |
| --- | --- | --- | --- |
| `anonymize_metadata` | boolean | `false` | Alias: `blind`. Anonymizes internal filenames and zeroes container timestamps. |
| `shred_original` | boolean | `false` | Alias: `shred`. Securely overwrites and deletes the source file/folder after encryption. |
| `shred_passes` | integer | `3` | Number of shred overwrite passes (`1` to `7`). |
| `max_failed_attempts` | integer | `0` | Container self-destroy threshold (`0` = disabled). |
| `expires_in_days` | integer | `0` | Time-lock expiration offset in days. |
| `expires_in_hours` | integer | `0` | Additional time-lock expiration offset in hours. |
| `shred_on_expiry` | boolean | `false` | Shred payload automatically after expiration. |
| `sign_with` | string | none | Signing key ID or label (`ML-DSA-87 + Ed25519`); produces `<output>.yecsig`. |

### `[[job]]` (or single `[job]`)

| Key | Type | Default | Description |
| --- | --- | --- | --- |
| `action` | string | `"encrypt"` | `"encrypt"` or `"decrypt"`. |
| `input` | string | **required** | Source file or directory path (supports placeholders). |
| `output` | string | `<input>.yec` / `.` | Destination `.yec` path (for `encrypt`) or extraction directory (for `decrypt`). |
| `allow_extreme_ratio` | boolean | `false` | Bypass decompression-bomb ratio guard during `decrypt` (trusted files only). |

### Template Placeholders

Supported in `input` and `output`:

- `{{date}}` → `YYYY-MM-DD`
- `{{datetime}}` → `YYYY-MM-DD_HHMMSS`
- `{{timestamp}}` → Unix epoch seconds

---

## Complete Example (`backup.yes`)

```toml
version = 1

[crypto]
cipher = "xchacha20-poly1305"
kdf = "high"
mode = "pqc"
recipients = ["Main PQC Key"]

[compression]
smart = true
algo = "zstd"
level = "balanced"

[security]
anonymize_metadata = true
shred_original = false
max_failed_attempts = 5
expires_in_days = 30
sign_with = "Release Signing Key"

[[job]]
action = "encrypt"
input = "./secrets-bundle"
output = "./dist/secrets-{{date}}.yec"

[[job]]
action = "encrypt"
input = "./configs/prod.env"
output = "./dist/prod-env-{{datetime}}.yec"
```

### Running the Recipe

```powershell
# Validate the recipe and inspect Smart Compression decisions without writing files
yec run .\backup.yes --dry-run

# Execute the recipe (supplying key passphrase via environment variable)
$env:YEC_KEY_PASSPHRASE = "your-signing-key-passphrase"
yec run .\backup.yes
```
