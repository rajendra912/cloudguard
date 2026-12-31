# CloudGuard CLI

[![CI](https://github.com/rajendra912/cloudguard/actions/workflows/ci.yml/badge.svg)](https://github.com/rajendra912/cloudguard/actions/workflows/ci.yml)
[![Go Version](https://img.shields.io/badge/Go-1.26+-00ADD8?logo=go&logoColor=white)](https://go.dev/)
[![Latest Release](https://img.shields.io/github/v/release/rajendra912/cloudguard?display_name=tag)](https://github.com/rajendra912/cloudguard/releases)
[![License: MIT](https://img.shields.io/badge/License-MIT-green.svg)](./LICENSE)

**CloudGuard** is a production-grade, open-source Go CLI tool for auditing Infrastructure as Code (**Dockerfile**, **Docker Compose**, and **Terraform**) against security vulnerabilities and cloud cost waste.

It combines a fast, offline **Layer 1 AST Static Engine** (18 built-in rules) with an optional, privacy-first **Layer 2 BYOK Multi-LLM Orchestrator** (Gemini, OpenAI-compatible APIs such as OpenRouter/Groq/DeepSeek, or 100% offline local Ollama) to deliver contextual risk explanations, monthly USD cost-saving estimates, and **AST-verified auto-fix patches**.

---

## Key Capabilities

- **Hybrid 2-Layer Architecture:**
  - **Layer 1 (Deterministic AST Engine):** Instant, 100% offline parallel auditing powered by official AST parsers (`moby/buildkit`, `yaml.Node`, `hashicorp/hcl/v2/hclsyntax`) — never fragile regexes on file structure.
  - **Layer 2 (BYOK Multi-LLM Orchestrator):** Bring Your Own Key / Model across **Gemini**, **OpenAI-compatible** providers (OpenRouter, OpenAI, Groq, DeepSeek), and **local Ollama / LM Studio** with automatic fallback chains, rate-limited concurrency (max 3 simultaneous AI calls), exponential backoff retry, and graceful fallback to Layer 1 when offline or unconfigured.
- **Double Secret Redaction:** Masks hardcoded credentials, private keys, and tokens to `[REDACTED_SECRET]` on **both** the raw file content and Layer 1 `CodeSnippet` fields before anything leaves your machine, and strictly blocks any AI patch containing `[REDACTED_SECRET]`.
- **AST-Verified Atomic Auto-Fix (`--fix` / `--fix-yes`):** Renders colored unified diffs, resolves overlapping patches, applies multi-patch edits bottom-up, re-parses the patched file in memory using the AST parser before touching disk, and writes atomically (Windows & Linux safe).
- **4 Production Reporters:** TTY/NO_COLOR-aware **Table** with Health Score (0–100), **JSON**, PR-ready **Markdown** with collapsible `<details>` blocks, and **SARIF v2.1.0** for GitHub Code Scanning.
- **Distroless Cloud-Native Container:** Multi-stage non-root distroless image (**`< 25 MB` / ~23 MB**) with a reusable GitHub Action (`action.yml`) featuring Smart PR Comments and SARIF upload.

---

## Architecture

For a deep dive into package boundaries, concurrency guarantees, secret redaction, AST-verified patching, and Architectural Decision Records (ADRs), see [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md).

```mermaid
flowchart LR
    IaC["IaC Targets (Dockerfile, Compose, Terraform)"] --> Discover["File Discovery & ignore_paths (** glob, 5MB cap)"]
    Discover --> L1["Layer 1: Parallel AST Engine (errgroup + 18 Static Rules)"]
    L1 --> Redact["Double Secret Redactor (Raw File + CodeSnippet)"]
    Redact --> L2["Layer 2: BYOK Multi-LLM Orchestrator (max 3 concurrent)"]
    L2 -->|"Fallback Chain"| Providers["Gemini -> OpenAI-Compat / OpenRouter -> Local Ollama"]
    Providers -->|"Timeout / No Key -> Graceful Fallback"| Merge["Patch Validator & Deterministic Merger"]
    L1 --> Merge
    Merge --> Reporters["Reporters (Table, JSON, Markdown, SARIF v2.1.0)"]
    Merge --> Fixer["Auto-Fixer (Bottom-Up Patch + In-Memory AST Re-Parse + Atomic Write)"]
```

---

## Live Terminal Demo

Actual output from running `./bin/cloudguard.exe scan ./testdata/vulnerable --no-ai`:

```text
File: testdata/vulnerable/Dockerfile (6 findings)
-------------------------------------------------
  [MEDIUM] CG-DKR-001 [static] (security) L1 — Unpinned Base Image Tag
    Message:     Base image "ubuntu:latest" uses ':latest' or omits an explicit version tag.
    Snippet:     FROM ubuntu:latest
    Remediation: Pin the base image to a specific immutable version tag or SHA256 digest (e.g., alpine:3.20).
  [HIGH] CG-DKR-002 [static] (security) L1 — Missing Non-Root USER
    Message:     Final stage ("ubuntu:latest") does not specify a non-root USER instruction; container will run as root.
    Snippet:     FROM ubuntu:latest
    Remediation: Create a dedicated unprivileged user and switch to it with 'USER <non-root-user>' before CMD/ENTRYPOINT.
  [LOW] CG-DKR-006 [static] (security) L1 — Missing HEALTHCHECK Instruction
    Message:     Final stage ("ubuntu:latest") does not define a HEALTHCHECK instruction.
    Snippet:     FROM ubuntu:latest
    Remediation: Add a HEALTHCHECK instruction (e.g., HEALTHCHECK --interval=30s --timeout=3s CMD curl -f http://localhost:8080/health || exit 1).
  [CRITICAL] CG-DKR-003 [static] (security) L3 — Hardcoded Secret in ENV/ARG
    Message:     Hardcoded secret value assigned to sensitive ENV key "API_SECRET".
    Snippet:     ENV API_SECRET=sk_live_hardcoded_secret_12345
    Remediation: Remove the hardcoded value from the Dockerfile; inject secrets at runtime or via BuildKit '--mount=type=secret'.
  [LOW] CG-DKR-004 [static] (security) L5 — ADD Used for Local Files
    Message:     ADD instruction used for local file copy; ADD performs implicit archive extraction and URL fetching.
    Snippet:     ADD app.conf /etc/app/app.conf
    Remediation: Replace 'ADD' with 'COPY' when copying local files into the image.
  [MEDIUM] CG-DKR-005 [static] (cost) L7 — Uncleaned apt-get Cache
    Message:     'apt-get install' executed without clearing '/var/lib/apt/lists/*' in the same RUN layer, inflating image size and registry/transfer cost.
    Snippet:     RUN apt-get update && apt-get install -y curl
    Remediation: Append '&& rm -rf /var/lib/apt/lists/*' (and prefer '--no-install-recommends') in the same RUN instruction.

File: testdata/vulnerable/docker-compose.yml (6 findings)
---------------------------------------------------------
  [MEDIUM] CG-CMP-004 [static] (cost) L2 — Missing Memory Limit
    Message:     Service "app" has no memory limit configured, risking unbounded host RAM consumption and noisy-neighbor outages.
    Snippet:     app:
    Remediation: Configure 'deploy.resources.limits.memory' (e.g., 512M) or 'mem_limit' for this service.
  [MEDIUM] CG-CMP-006 [static] (security) L3 — Unpinned Service Image Tag
    Message:     Service "app" uses unpinned image "postgres:latest" (':latest' or no explicit tag).
    Snippet:     image: postgres:latest
    Remediation: Pin the service image to an explicit version tag or SHA256 digest (e.g., postgres:16.4-alpine).
  [CRITICAL] CG-CMP-001 [static] (security) L4 — Privileged Container Enabled
    Message:     Service "app" runs with 'privileged: true', granting near-root access to the host.
    Snippet:     privileged: true
    Remediation: Remove 'privileged: true' and grant only the minimal Linux capabilities required via 'cap_add'.
  [CRITICAL] CG-CMP-002 [static] (security) L6 — Database Port Exposed Publicly
    Message:     Service "app" exposes PostgreSQL port 5432 publicly ("5432:5432") without binding to 127.0.0.1.
    Snippet:     - "5432:5432"
    Remediation: Bind the database port explicitly to localhost (e.g., "127.0.0.1:5432:5432") or use internal Docker networks without publishing the port.
  [HIGH] CG-CMP-003 [static] (security) L8 — Hardcoded Environment Secret
    Message:     Service "app" hardcodes sensitive environment variable "POSTGRES_PASSWORD" instead of referencing an external secret or ${VAR}.
    Snippet:     POSTGRES_PASSWORD: "hardcoded_super_secret"
    Remediation: Reference an environment variable (e.g., POSTGRES_PASSWORD: "${POSTGRES_PASSWORD}") or mount Docker secrets.
  [CRITICAL] CG-CMP-005 [static] (security) L10 — Docker Socket Mounted
    Message:     Service "app" mounts the host Docker socket ("/var/run/docker.sock:/var/run/docker.sock"), allowing trivial container escape to host root.
    Snippet:     - /var/run/docker.sock:/var/run/docker.sock
    Remediation: Remove the '/var/run/docker.sock' volume mount or isolate required API calls behind a least-privilege socket proxy.

File: testdata/vulnerable/main.tf (6 findings)
----------------------------------------------
  [CRITICAL] CG-TF-006 [static] (security) L3 — Hardcoded Cloud Credentials
    Message:     Hardcoded credential literal assigned to attribute "secret_key" in provider aws.
    Snippet:     secret_key = "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY"
    Remediation: Replace hardcoded credentials with a sensitive Terraform variable (var.*), environment variables, IAM roles, or a secrets manager data source.
  [CRITICAL] CG-TF-001 [static] (security) L9-14 — Open Sensitive Firewall Port
    Message:     Security group "public_ssh" exposes sensitive port 22 to the public internet (0.0.0.0/0 or ::/0).
    Snippet:     ingress {
                     from_port   = 22
                     to_port     = 22
                     protocol    = "tcp"
                     cidr_blocks = ["0.0.0.0/0"]
    Remediation: Restrict ingress cidr_blocks to trusted VPN/VPC CIDR ranges instead of 0.0.0.0/0.
  [CRITICAL] CG-TF-002 [static] (security) L19 — Public Storage Bucket
    Message:     S3 bucket resource "public_assets" sets public ACL "public-read".
    Snippet:     acl    = "public-read"
    Remediation: Set acl = "private" and attach an aws_s3_bucket_public_access_block with all public access blocked.
  [LOW] CG-TF-005 [static] (cost) L25 — Legacy or Oversized EBS Volume
    Message:     Volume in "legacy_data" uses legacy 'gp2' storage type, which is ~20% more expensive per GB than 'gp3' with lower baseline IOPS.
    Snippet:     type              = "gp2"
    Remediation: Migrate type from "gp2" to "gp3" for immediate cost savings and better baseline performance.
  [HIGH] CG-TF-003 [static] (security) L26 — Unencrypted Database or Storage
    Message:     EBS volume "legacy_data" explicitly disables encryption (encrypted = false).
    Snippet:     encrypted         = false
    Remediation: Set 'encrypted = true' (and optionally specify a KMS key via kms_key_id).
  [MEDIUM] CG-TF-004 [static] (cost) L31 — Oversized Non-Production Instance
    Message:     Non-production resource "dev_worker" (aws_instance) uses oversized instance type "m5.2xlarge".
    Snippet:     instance_type = "m5.2xlarge"
    Remediation: Right-size dev/staging compute instances to smaller burstable tiers (e.g., t3.medium, e2-medium, or db.t3.medium).

+--------------------------------------------------------------+
| CloudGuard Audit Summary                                     |
+--------------------------------------------------------------+
| Health Score  : 0/100
| Files Scanned : 3
| Findings      : 18 (CRITICAL=7, HIGH=3, MEDIUM=5, LOW=3)
| AI Layer 2    : disabled
| Est. Savings  : $0.00/month
| Duration      : 15ms
+--------------------------------------------------------------+
```

---

## Installation & Quick Start

### 1. Install with Go

```bash
go install github.com/rajendra912/cloudguard/cmd/cloudguard@latest
```

### 2. Pre-Built Binaries (Linux, macOS, Windows)

Download the pre-compiled archive and verify `checksums.txt` from [GitHub Releases](https://github.com/rajendra912/cloudguard/releases).

### 3. Run via Docker (`< 25 MB` / ~23 MB Distroless Image)

```bash
# Build locally
docker build -t cloudguard:local .

# Offline static audit of your current repository
docker run --rm -v "$(pwd):/work:ro" cloudguard:local scan /work --no-ai

# With Gemini AI enrichment
docker run --rm -e GEMINI_API_KEY="$GEMINI_API_KEY" -v "$(pwd):/work:ro" cloudguard:local scan /work
```

### 4. GitHub Actions (5-Line Integration)

Add CloudGuard to any pull request workflow with automatic Smart PR Comments (updates a single comment without spamming) and SARIF v2.1.0 upload to GitHub Code Scanning:

```yaml
- uses: rajendra912/cloudguard@v1
  with:
    path: "."
    fail-on: "HIGH"
    gemini-api-key: ${{ secrets.GEMINI_API_KEY }}
    comment-pr: "true"
    upload-sarif: "true"
```

> Ensure your workflow grants minimal permissions: `contents: read`, `pull-requests: write` (for `comment-pr`), and `security-events: write` (for `upload-sarif`).

---

## CLI Usage

```bash
# Generate starter .cloudguard.yaml with BYOK provider examples
cloudguard init

# List all 18 built-in rules (supports --target, --category, --severity)
cloudguard rules
cloudguard rules --target terraform --category cost

# Fast offline Layer 1 AST scan
cloudguard scan . --no-ai

# Hybrid Layer 1 + Layer 2 AI scan (falls back gracefully to Layer 1 if no API key is set)
export GEMINI_API_KEY="your-key"
cloudguard scan .

# Force a specific BYOK provider from .cloudguard.yaml (e.g., local Ollama)
cloudguard scan . --ai-provider ollama

# Interactive AST-verified auto-fix (or --fix-yes for non-interactive apply)
cloudguard scan ./infra --fix

# Export SARIF v2.1.0, Markdown, or JSON to file
cloudguard scan . --no-ai --format sarif --output cloudguard.sarif
cloudguard scan . --no-ai --format markdown --output audit.md
cloudguard scan . --no-ai --format json --output audit.json

# Advisory mode (always exit 0 regardless of findings)
cloudguard scan . --no-ai --fail-on NONE

# Version & build metadata
cloudguard version
```

### Exit Codes

| Exit Code | Meaning |
| :---: | :--- |
| `0` | Scan succeeded with no findings at or above `--fail-on` (or `--fail-on NONE`). |
| `1` | One or more findings met or exceeded the `--fail-on` severity threshold. |
| `2` | Invalid CLI flag combination, broken configuration, or runtime error. |

---

## Configuration & BYOK Multi-LLM (`.cloudguard.yaml`)

Run `cloudguard init` to generate a starter `.cloudguard.yaml`. CloudGuard supports strict schema validation (`KnownFields(true)` catches typos immediately) and automatic multi-provider fallback chains:

```yaml
disabled_rules: []

ignore_paths:
  - ".git"
  - "node_modules"
  - ".terraform"
  - "vendor"
  - "examples/**/*.tf"

# Valid values: CRITICAL, HIGH, MEDIUM, LOW, NONE
fail_on: "HIGH"

ai:
  model: "gemini-2.5-flash"
  timeout_seconds: 30 # Tip: raise to 90 when running local Ollama models on CPU
  fallback_order:
    - "gemini"
    - "openrouter"
    - "ollama"
  providers:
    gemini:
      type: "gemini"
      model: "gemini-2.5-flash"
      api_key_env: "GEMINI_API_KEY"
    openrouter:
      type: "openai_compat"
      base_url: "https://openrouter.ai/api/v1"
      model: "deepseek/deepseek-chat"
      api_key_env: "OPENROUTER_API_KEY"
    ollama:
      type: "openai_compat"
      base_url: "http://localhost:11434/v1"
      model: "qwen2.5-coder:7b"
      api_key_env: "" # Empty = unauthenticated 100% offline local endpoint
```

> **Tip for Local Ollama on CPU:** Local 7B–14B models running without a GPU may take 45–90 seconds per large Terraform file. Set `ai.timeout_seconds: 90` in `.cloudguard.yaml` to avoid premature timeouts.

---

## Suppressing Findings (`# cloudguard:ignore`)

You can suppress individual rules, comma-separated lists of rules, or `ALL` rules via comments:

- **Dockerfile (IMPORTANT):** BuildKit's Dockerfile syntax does **not** allow inline `#` comments at the end of instructions (e.g., `ENV FOO=bar # ...` is a syntax error). Always place `# cloudguard:ignore` **directly 1 line above** the Dockerfile instruction:
  ```dockerfile
  # cloudguard:ignore CG-DKR-006 -- one-shot CLI binary container
  FROM gcr.io/distroless/static-debian12:nonroot
  ```
- **Docker Compose (`#`) & Terraform (`#` or `//`):** Both **inline** (same line) and **previous-line** (1 line above) directives are supported:
  ```hcl
  # cloudguard:ignore CG-TF-005, CG-TF-003 -- ephemeral scratch disk
  resource "aws_ebs_volume" "scratch" {
    type = "gp2"
    size = 600
  }

  resource "aws_s3_bucket" "docs" {
    acl = "public-read" // cloudguard:ignore CG-TF-002
  }
  ```

---

## Built-In Static Rules Reference (18 Rules)

### Dockerfile (`CG-DKR`)

| Rule ID | Severity | Category | Detection Condition |
| :--- | :---: | :---: | :--- |
| `CG-DKR-001` | `MEDIUM` | `security` | Base image uses `:latest` or omits an explicit tag (excludes `scratch` and prior multi-stage aliases). |
| `CG-DKR-002` | `HIGH` | `security` | Final build stage lacks a non-root `USER` instruction (or switches back to `root` / `0`). |
| `CG-DKR-003` | `CRITICAL` | `security` | Hardcoded secret, password, or token literal in `ENV` or `ARG`. |
| `CG-DKR-004` | `LOW` | `security` | `ADD` used for local files instead of `COPY` (allows remote URLs and `.tar*` archives). |
| `CG-DKR-005` | `MEDIUM` | `cost` | `apt-get install` executed without cleaning `/var/lib/apt/lists/*` in the same `RUN` layer. |
| `CG-DKR-006` | `LOW` | `security` | Final build stage does not define a `HEALTHCHECK` instruction. |

### Docker Compose (`CG-CMP`)

| Rule ID | Severity | Category | Detection Condition |
| :--- | :---: | :---: | :--- |
| `CG-CMP-001` | `CRITICAL` | `security` | Service runs container with `privileged: true`. |
| `CG-CMP-002` | `CRITICAL` | `security` | Database port (`5432`, `3306`, `27017`, `6379`) exposed publicly without explicit `127.0.0.1` / `localhost` bind. |
| `CG-CMP-003` | `HIGH` | `security` | Raw password or secret hardcoded in `environment` instead of `${VAR}` reference. |
| `CG-CMP-004` | `MEDIUM` | `cost` | Service does not define a memory limit (`mem_limit` or `deploy.resources.limits.memory`). |
| `CG-CMP-005` | `CRITICAL` | `security` | Service volume mounts host `/var/run/docker.sock`. |
| `CG-CMP-006` | `MEDIUM` | `security` | Service `image` uses `:latest` or omits an explicit tag. |

### Terraform (`CG-TF`)

| Rule ID | Severity | Category | Detection Condition |
| :--- | :---: | :---: | :--- |
| `CG-TF-001` | `CRITICAL` | `security` | Security Group or GCP Firewall opens `0.0.0.0/0` (or `::/0`) on sensitive ports (`22`, `3389`, `5432`, `3306`). |
| `CG-TF-002` | `CRITICAL` | `security` | S3 or GCS bucket configured for public access (`public-read`, `public-read-write`, `allUsers`, `allAuthenticatedUsers`). |
| `CG-TF-003` | `HIGH` | `security` | Storage or database volume disables or omits encryption (`encrypted = false` / `storage_encrypted = false`). |
| `CG-TF-004` | `MEDIUM` | `cost` | Oversized instance type (`xlarge`, `2xlarge`, `n2-standard-16`, etc.) on resource named or tagged `dev` / `staging`. |
| `CG-TF-005` | `LOW` | `cost` | EBS volume uses legacy `gp2` type (prefer `gp3`) or exceeds `500 GB`. |
| `CG-TF-006` | `CRITICAL` | `security` | Hardcoded credential literal (`access_key`, `secret_key`, `password`, `token`) inside `resource` or `provider` block. |

---

## Roadmap (v1.1+)

- **Single-Pass Multi-Output (`--sarif-out`, `--markdown-out`):** Emit terminal output, PR Markdown, and SARIF v2.1.0 from a single scan pass in `action.yml` to avoid repeated Layer 2 AI API calls when both `comment-pr` and `upload-sarif` are enabled.
- **Kubernetes & Helm Chart Support:** Add AST-backed static rules for Kubernetes manifests (`Deployment`, `Pod`, `Ingress`, `RBAC`) and Helm templates.
- **Custom Rule Packs:** Load organization-specific YAML/OPA rules alongside the 18 built-in rules.
- **Package Managers:** Publish Homebrew tap (`brew install rajendra912/tap/cloudguard`) and Scoop bucket manifests automatically via GoReleaser.

---

## Contributing & License

Contributions are welcome! Please read [CONTRIBUTING.md](./CONTRIBUTING.md) before opening a pull request.

Distributed under the **MIT License**. See [LICENSE](./LICENSE) for details.
