# Developer Tools

## Env Variables
- Store encrypted `.env` projects and environments in the vault.
- Inject variables on demand via `yec env run` (with `.yec-env.toml` profiles, real-time `stdout`/`stderr` secret masking, and Windows Named Pipe `.env` delivery) or `yec shell`.

## Kube & Docker Vault
- Encrypt Kubernetes `kubeconfig` and Docker registry `config.json` files with post-quantum cryptography (optionally shredding the plaintext source file in `%USERPROFILE%\.kube` or `.docker`).
- Inject contexts in memory via `yec shell --kube` / `--docker` or `yec env run --kube` / `--docker`.

## Code Scanner
- Scans source repositories across 200+ languages for hardcoded API tokens, private keys, and secrets.

## Dependency Scanner
- Checks project lockfiles (`Cargo.lock`, `package-lock.json`, `pnpm-lock.yaml`, `yarn.lock`, `pip`/`Poetry`, `go.mod`, `Maven`, `Gradle`, `NuGet`, `Composer`, `Bundler`, `pub`, `Mix`) against offline OSV databases (or `api.osv.dev`).
- **Docker / Container Scanning:** Scans `Dockerfile` and `docker-compose` images via the built-in OSV image scanner, Trivy, or Grype.
- **Export Report:** Exports Markdown (timestamps in `YYYY-mm-dd HH:mm:ss`) or JSON reports including both project lockfile findings and scanned Docker image vulnerabilities.

## Port Monitor
- Lists open TCP/UDP listening ports and active connections with owning process, PID, and Authenticode signature verification.
- **Background Real-Time Monitor:** Optionally watches in the background and fires Windows notifications when an unsigned process opens a listening port or makes an unusual outbound connection.
- **1-Click Windows Firewall Block:** Block or unblock inbound and outbound network access for any non-system executable directly in Windows Firewall (`YeCrypt-Block-*` rules), or terminate processes after confirmation.
- Exports HTML, CSV, and JSON reports.

## File Inspector
- Inspect `.yec` headers (PQC parameters, cipher, hex dump) and scan ZIP/TAR/gzip/zstd/XZ/bzip2/LZ4/Brotli archives for decompression bombs.

## SSH Keys & Git Integration
- Store Ed25519 / OpenSSH keys in the vault without leaving plaintext keys in `%USERPROFILE%\.ssh`.
- **Built-in Windows OpenSSH Agent:** Serves unlocked Ed25519 keys over `\\.\pipe\openssh-ssh-agent` with optional per-signature Windows confirmation prompt and Access Report logging.
- **Git Integration:** 1-click setup for SSH commit/tag signing (`gpg.format = ssh`, `user.signingkey = key::...`) and `yec git-credential` helper.

## JWT Studio (100% Offline)
- Decode, inspect claims (`exp`, `nbf`, `iat`, `iss`, `sub`, `aud`), verify signatures, and generate/sign test tokens using `HS256`, `EdDSA` (Ed25519), and `ES256` (P-256) completely offline.
