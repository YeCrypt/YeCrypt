# `yec license-keygen` & `yec license-issue`

Generate vendor Ed25519 signing keypairs and issue signed offline `YEDW1...` YeDawa license keys.

## `yec license-keygen`

```text
yec license-keygen <out_json>
```

Generates a new Ed25519 vendor signing keypair JSON file.

## `yec license-issue`

```text
yec license-issue --vendor-key <path> --holder <name> [OPTIONS]
```

| Flag | Description |
| --- | --- |
| `--vendor-key <path>` | Path to the vendor signing key JSON (required). |
| `--holder <name>` | License holder name (required). |
| `--tier <Personal\|Pro\|Business>` | License tier (default: `Pro`). |
| `--email <email>` | Optional license holder email. |
| `--seats <n>` | Number of seats (default: `1`). |
| `--days <n>` | Validity in days (`0` = lifetime, default: `0`). |
