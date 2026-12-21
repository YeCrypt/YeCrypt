# `yec kube`

Manage encrypted Kubernetes (`kubeconfig`) and Docker registry (`config.json`) contexts in `KubeVault`.

## Usage

```text
yec kube list [--json]
yec kube add --name <name> [--kind kubeconfig|docker] [--target <url>] (--file <path> | --stdin) [--shred]
yec kube get <id> [--json]
yec kube rm <id>
```

## Options (`add`)

| Flag | Description |
| --- | --- |
| `--name <name>` | Context name (required), e.g. `prod-eks` or `ghcr-prod`. |
| `--kind <kubeconfig\|docker>` | Context type (default: `kubeconfig`). |
| `--target <url>` | Optional cluster endpoint or registry URL. |
| `--file <path>` / `--stdin` | Read context payload from file or `stdin`. |
| `--shred` | Securely shred the plaintext source file (3-pass) after encrypting it into the vault. |

## Examples

```powershell
yec kube add --name prod-eks --kind kubeconfig --file "$env:USERPROFILE\.kube\config" --shred
yec kube list
```
