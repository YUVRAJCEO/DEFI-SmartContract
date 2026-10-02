# Sandbox engine images

Each image wraps ONE scanner, pinned by version, and must work **fully offline** (the sandbox runs
with `--network none`): bake rules and vulnerability databases in at build time.

| Image | Bakes in | Build |
|---|---|---|
| `defisentinel/semgrep` | pinned Semgrep + rules at `/opt/rules` | `make image ENGINE=semgrep VERSION=<x.y.z>` |
| `defisentinel/bandit` | pinned Bandit | `make image ENGINE=bandit VERSION=<x.y.z>` |
| `defisentinel/checkov` | pinned Checkov | `make image ENGINE=checkov VERSION=<x.y.z>` |
| `defisentinel/gitleaks` | official Gitleaks image | `make image ENGINE=gitleaks VERSION=<x.y.z>` |
| `defisentinel/slither` | Slither + pre-installed solc (UNVERIFIED template) | `make image ENGINE=slither VERSION=<x.y.z>` |
| `defisentinel/foundry` | Foundry + pre-installed solc (UNVERIFIED template) | `make image ENGINE=foundry VERSION=<tag>` |
| `defisentinel/trivy` | official Trivy + offline DB | `make image ENGINE=trivy VERSION=<x.y.z>` |

Versions are deliberately **required build args** (no defaults): pick the current release, record it,
and pin the base image digest for reproducibility. The scan's metadata should record the versions used.
Images run as user 65534 with a read-only root FS; never add secrets or credentials to them.
