# CloudGuard CLI Architecture

This document describes the production architecture, package boundaries, concurrency model, security invariants, and key engineering decisions behind **CloudGuard CLI** (`github.com/rajendra912/cloudguard`).

---

## 1. System Overview & End-to-End Pipeline

CloudGuard is built on a **Hybrid 2-Layer Architecture** that separates fast, deterministic offline static analysis (**Layer 1**) from optional, privacy-hardened contextual AI analysis and auto-fix generation (**Layer 2**).

- **Layer 1** guarantees zero-latency, reproducible findings with exact line numbers using official AST parsers—even in completely air-gapped CI environments.
- **Layer 2** enriches Layer 1 findings with business-risk context, monthly USD cost-saving estimates, contextual cross-block findings (`CG-AI-*`), and line-scoped remediation patches via a **BYOK (Bring Your Own Key / Model) Multi-LLM Orchestrator**.
- If no AI provider credentials are available or all providers fail, CloudGuard degrades gracefully to Layer 1 with clear warnings on `stderr` rather than crashing pipelines.

```mermaid
flowchart TD
    CLI["CLI Entrypoint (cmd/cloudguard)<br/>Flags, Config Precedence, Exit Codes"] --> Discover["File Discovery (internal/engine)<br/>WalkDir, Symlink Guard, ignore_paths (**), 5 MiB Cap"]
    Discover --> L1["Layer 1 Worker Pool (errgroup, limit = --concurrency)<br/>AST Parsers + 18 Static Rules + Comment Pre-Scanner"]

    L1 -->|"--no-ai or No Runnable Provider"| Merge["Aggregation & Deterministic Sort<br/>(FilePath, StartLine, RuleID) + Health Score"]
    L1 -->|"AI Enabled"| Redact["Double Secret Redactor (internal/ai)<br/>Raw File Content + Finding.CodeSnippet -> [REDACTED_SECRET]"]

    Redact --> L2["Layer 2 AI Pool (errgroup, limit = 3)<br/>BYOK Multi-LLM Orchestrator"]
    L2 --> Chain["Fallback Chain: Gemini -> OpenAI-Compat / OpenRouter -> Local Ollama<br/>Per-File Timeout + Exponential Backoff (429/5xx)"]
    Chain -->|"Success"| Val["Patch & ExtraFinding Validator<br/>Line Bounds, Original Match, Reject [REDACTED_SECRET]"]
    Chain -->|"Failure / Timeout"| Fallback["Graceful Layer 1 Fallback + Sanitized ScanWarning"]

    Val --> Merge
    Fallback --> Merge

    Merge --> Report["Multi-Format Reporters (internal/reporter)<br/>Table (TTY/NO_COLOR), JSON, PR Markdown, SARIF v2.1.0"]
    Merge -->|"--fix / --fix-yes"| Fix["AST-Verified Auto-Fixer (internal/fixer)<br/>Overlap Resolution -> Unified Diff -> Bottom-Up Patch -> AST Re-Parse -> Atomic Write"]
```

---

## 2. Package Structure & Dependency Boundaries

CloudGuard follows strict acyclic package layering under `internal/` so domain contracts remain decoupled from transport, parsing, and presentation logic:

```text
cmd/cloudguard/        -> CLI commands, flag validation, stream routing, exit code dispatch
internal/
├── models/            -> Core immutable data contracts (Finding, Patch, ScanResult, Severity, ExitCodes)
├── rules/             -> Built-in 18-rule catalog, AST rule evaluators, and Registry
├── parser/            -> Line-ending normalization, # cloudguard:ignore pre-scanner, and 3 AST parsers
├── config/            -> Strict YAML loader (.cloudguard.yaml), BYOK provider validation, defaults
├── ai/                -> Analyzer contract, Redactor, Gemini/OpenAI-Compat adapters, Orchestrator, Validator
├── engine/            -> Recursive file discovery, ignore matcher, Layer 1 + Layer 2 concurrent orchestration
├── reporter/          -> Table, JSON, Markdown, and SARIF v2.1.0 formatters + TTY/NO_COLOR detection
└── fixer/             -> Unified diff viewer, interactive prompter, AST-verified bottom-up atomic patcher
```

### Dependency Direction Rules

| Package | Depends On (`internal/*`) | Responsibilities |
| :--- | :--- | :--- |
| `internal/models` | *(none)* | Shared structs (`Finding`, `Patch`, `ScanSummary`, `ScanResult`), severity ranking, `ParseSeverity` vs `ParseFailOn` (`NONE`), exit code constants. |
| `internal/parser` | *(none)* | CRLF normalization, comment-line ignore pre-scanner, and official AST parsing for Dockerfile, Docker Compose, and Terraform. |
| `internal/rules` | `models`, `parser` | Metadata catalog (`AllRules` via `slices.Clone`), 18 static rule evaluators, and `Registry` enforcing `disabled_rules` and inline ignores. |
| `internal/config` | `models`, `rules` | Strict YAML decoding (`KnownFields(true)`), precedence resolution, rule-ID validation, BYOK provider schema validation, and starter template generation. |
| `internal/ai` | `models`, `parser`, `config` | `Analyzer` interface, `MockAnalyzer`, Double Secret Redactor, `GeminiAnalyzer`, `OpenAICompatAnalyzer`, `Orchestrator`, and patch validation. |
| `internal/engine` | `models`, `parser`, `rules`, `config`, `ai` | Target discovery, `IgnoreMatcher`, Layer 1 & Layer 2 worker pools, enrichment merging, health score calculation, and deterministic sorting. |
| `internal/reporter` | `models`, `rules` | Output rendering (`table`, `json`, `markdown`, `sarif`) using `errWriter` error propagation and TTY/`NO_COLOR` detection. |
| `internal/fixer` | `models`, `parser` | Conflict resolution, interactive/auto confirmation, bottom-up patching, in-memory AST re-parsing, and atomic disk writes. |
| `cmd/cloudguard` | `models`, `config`, `rules`, `engine`, `reporter`, `fixer` | Cobra subcommands (`scan`, `init`, `rules`, `version`), strict flag conflict checks, output routing, and process exit codes. |

---

## 3. Layer 1: Deterministic AST Analysis & Concurrency

### 3.1. Official AST Parsers (Zero Structural Regex)

Every supported IaC target is parsed into a structured AST with exact 1-based line coordinates:

1. **Dockerfile (`internal/parser/dockerfile.go`)** — Powered by `github.com/moby/buildkit/frontend/dockerfile/parser`.
   - Tracks single- and multi-stage builds (`FROM ... AS <alias>`).
   - Evaluates stage-scoped rules (`CG-DKR-002` non-root `USER`, `CG-DKR-006` `HEALTHCHECK`) **only on the final runtime stage**, preventing false positives on builder stages.
   - Excludes `scratch` and prior stage aliases from `CG-DKR-001` and recognizes distroless `:nonroot` images in `CG-DKR-002`.
2. **Docker Compose (`internal/parser/compose.go`)** — Powered by `gopkg.in/yaml.v3` using `yaml.Node` (not plain `map[string]any`) to preserve exact `node.Line` coordinates on every service, port, environment entry, and volume.
   - Supports short and long `ports` syntax (`"5432:5432"`, `"0.0.0.0:5432:5432"`, `"[::1]:5432:5432"`, `{target, published, host_ip}`), list and mapping `environment`, short and long `volumes`, and both `mem_limit` and `deploy.resources.limits.memory`.
3. **Terraform (`internal/parser/terraform.go`)** — Powered by `github.com/hashicorp/hcl/v2/hclsyntax` and `github.com/zclconf/go-cty/cty`.
   - Extracts `resource` and `provider` blocks with `DefRange().Start.Line` and `Range().End.Line`.
   - Static expression helpers (`StaticString`, `StaticBool`, `StaticInt`, `StaticStringSlice`, `StaticStringMap`) strictly distinguish hardcoded string literals from variable traversals (`var.*`) and interpolations (`"${...}"`), eliminating false positives on `CG-TF-006`.

### 3.2. Line Normalization & Comment Pre-Scanner (`internal/parser/ignore.go`)

Because BuildKit and HCL v2 separate comments from instruction/block AST nodes, suppression directives are pre-scanned from normalized raw lines before rule evaluation:

- **Line-Ending Normalization:** `NormalizeContent` converts `\r\n` and standalone `\r` to `\n` before AST parsing and snippet extraction so line numbers are identical on Windows and Linux.
- **Directive Syntax:** Recognizes `# cloudguard:ignore <RULE_ID>`, comma-separated multi-rule lists (`CG-DKR-001, CG-DKR-002`), wildcard `ALL`, optional `-- reason` suffixes, and `// cloudguard:ignore` in Terraform `.tf` files.
- **Strict Scope Separation:** Standalone comment lines (`standalone[L-1]`) suppress line `L`, while inline comments (`inline[L]`) suppress only line `L` and never bleed into `L+1`. Quoted `# cloudguard:ignore` strings inside literals are ignored.
  - *Note:* Per BuildKit's Dockerfile syntax, `#` at the end of a Dockerfile instruction is parsed as an argument rather than a comment; Dockerfile suppressions must therefore be placed on the standalone line immediately above the instruction (`L-1`).

### 3.3. File Discovery, Cross-Platform Path Normalization, & Worker Pool (`internal/engine/`)

- **Target Classification:** Identifies `Dockerfile`, `*.Dockerfile`, `docker-compose.yml`, `docker-compose.yaml`, `compose.yml`, `compose.yaml`, and `*.tf`.
- **Cross-Platform Path Normalization:** Both `IgnoreMatcher` (`normalizeSlashPath`) and file classifiers (`ClassifyFile`, `codeFenceLang`, `validatePatchedAST`, `normalizeSARIFURI`) explicitly normalize Windows backslashes (`strings.ReplaceAll(p, "\\", "/")`) alongside `filepath.ToSlash` and `path.Base` so behavior is identical on Linux and Windows runners.
- **Ignore Matching:** Supports directory/file segment names (`.git`, `node_modules`, `.terraform`, `vendor`) and recursive `**` glob patterns (`examples/**/*.tf`) via a zero-dependency dynamic-programming segment matcher (`matchSegments`). Directories matching segments or `dir/**` prefixes are pruned early with `filepath.SkipDir`.
- **Symlink & Size Protections:**
  - `filepath.WalkDir` skips symlink entries cleanly (`return nil`, avoiding the `filepath.SkipDir` parent-directory abort pitfall) to prevent symlink loops.
  - Individual files exceeding `DefaultMaxFileSizeBytes` (**5 MiB**) are skipped with a `ScanWarning` before loading into memory.
- **Parallel Execution & Determinism:**
  - Layer 1 runs via `golang.org/x/sync/errgroup` bounded by `g.SetLimit(concurrency)` (defaults to `runtime.NumCPU()`).
  - Syntax errors or read failures on a single file record a per-file `ScanWarning` rather than aborting sibling files.
  - Findings and warnings are aggregated under a `sync.Mutex` and sorted deterministically with `slices.SortFunc` by `(FilePath, StartLine, RuleID)`.
  - `HealthScore` is computed as `clamp(100 - (CRITICAL*25 + HIGH*15 + MEDIUM*8 + LOW*3), 0, 100)`.

---

## 4. Layer 2: BYOK Multi-LLM Orchestrator

### 4.1. Provider-Agnostic `Analyzer` Contract (`internal/ai/analyzer.go`)

All Layer 2 backends implement a single interface:

```go
type Analyzer interface {
    Analyze(ctx context.Context, req AnalysisRequest) (*AnalysisResponse, error)
}
```

`internal/engine` depends only on `Analyzer`, allowing deterministic offline testing via `MockAnalyzer` (which also instruments peak concurrency via `MaxConcurrent()`).

### 4.2. Provider Implementations

| Adapter | Implementation | Structured Output Mechanism | Auth Mode |
| :--- | :--- | :--- | :--- |
| `GeminiAnalyzer` (`gemini.go`) | Official `google.golang.org/genai` SDK | Strict `ResponseMIMEType: "application/json"` + `*genai.Schema` (`temperature: 0.1`) | Required (`GEMINI_API_KEY` or custom `api_key_env`) |
| `OpenAICompatAnalyzer` (`openai_compat.go`) | Pure stdlib `net/http` (`POST {base_url}/chat/completions`, zero extra SDK deps) | `response_format: {"type": "json_object"}` + 1x automatic fallback omitting `response_format` on HTTP `400` + fence-tolerant `ParseAnalysisResponse` | Optional `Authorization: Bearer <key>`; omitted when `api_key_env == ""` (Ollama / LM Studio / vLLM) |

### 4.3. Fallback Chain, Rate-Limited Concurrency, & Retry Resilience

- **Orchestrator (`internal/ai/orchestrator.go`):** Implements `Analyzer` over an ordered `fallback_order` slice (or a single forced provider via `--ai-provider <name>`).
  - Providers whose required `api_key_env` is unset are skipped cleanly.
  - If no provider is runnable (`!orch.HasRunnableProvider()`), the engine immediately emits a single top-level `ScanWarning` and falls back to Layer 1 with `Summary.AIEnabled = false`.
  - When a runnable provider fails after its internal retries are exhausted, the orchestrator automatically advances to the next provider in `fallback_order` and tags `AnalysisResponse.Provider` with the provider that succeeded.
- **Separate AI Concurrency Limit:** While Layer 1 utilizes full CPU parallelism (`--concurrency`), Layer 2 runs in a dedicated `errgroup` bounded by `DefaultAIConcurrency = 3` to prevent bursting rate limits (`HTTP 429`) across large repositories.
- **Timeout & Exponential Backoff (`retryWithBackoff`):**
  - Each file call enforces `context.WithTimeout` using `config.AI.TimeoutSeconds` (default `30s`).
  - Transient errors (`HTTP 429`, `500`, `502`, `503`, `504`, `io.EOF`, `io.ErrUnexpectedEOF`, `net.Error`) retry up to `DefaultMaxRetries = 3` with exponential backoff (`1s -> 2s -> 4s`) plus up to 25% random jitter.
  - Fatal errors (`HTTP 400`, `401`, `403`, `404`, `context.Canceled`, `context.DeadlineExceeded`) fail fast with **zero retries**.
- **Enrichment & Patch Validation (`internal/ai/validator.go`):**
  - Validated enrichments augment Layer 1 `Message`, `Remediation`, `EstimatedMonthlySavingUSD`, and `Patch`.
  - `ExtraFindings` (`Source: models.SourceAI`) are bounds-checked, validated against `Severity.IsValid()` (rejecting `NONE`), and filtered through both `disabled_rules` and `# cloudguard:ignore`.
  - Invalid patches (out-of-bounds lines, mismatched `Original`, no-op, or containing `[REDACTED_SECRET]`) are stripped (`Patch = nil`) with a `ScanWarning` while preserving the textual remediation.

---

## 5. Security & Privacy Design

1. **Double Secret Redaction (`internal/ai/redactor.go`):**
   - Before constructing any AI prompt, `Redactor` masks credentials to `[REDACTED_SECRET]` on **both** the raw file content (`RedactedContent`) **and** a defensive copy of Layer 1 `Finding.CodeSnippet` / `Message` (`RedactFindings`).
   - Detects multi-line PEM private key blocks, AWS (`AKIA`/`ASIA`), GitHub (`ghp_`/`github_pat_`), Google (`AIza`), Stripe/API (`sk_live_`/`sk-`), Slack (`xox*`), JWT, Bearer tokens, and sensitive IaC key-value assignments (`ENV`/`ARG`, YAML mappings/lists, HCL attributes), while preserving safe references (`${VAR}`, `$VAR`, `var.*`, `local.*`, `data.*`, `*_FILE`/`*_PATH`).
   - Both system instructions and `ValidatePatch` forbid `[REDACTED_SECRET]` from ever appearing in `Patch.Replacement`.
2. **Global Secret Scrubbing in Errors (`SanitizeError`):**
   - `config.AIConfig.ActiveAPIKeySecrets()` aggregates every active API key across all configured providers. Every error returned by adapters, the orchestrator, or the engine is scrubbed of explicit key values, `?key=` query parameters, and token patterns before reaching logs or `stderr`.
3. **Strict Configuration Parsing (`internal/config/config.go`):**
   - Uses `yaml.NewDecoder` with `KnownFields(true)` so typos (e.g., `fail_onn`, `disable_rules`) fail fast with `ExitCodeError (2)` rather than silently reverting to weaker defaults.
   - Validates `disabled_rules` against the built-in catalog, validates `ai.timeout_seconds > 0`, and verifies `http://`/`https://` schemes + non-empty hosts on `openai_compat` `base_url` entries.
   - `cloudguard init` writes `.cloudguard.yaml` with `os.O_CREATE | os.O_WRONLY | os.O_EXCL` unless `--force` is explicitly provided, preventing accidental overwrite of team policy files.
4. **Hardened CI/CD & Runtime Container:**
   - `action.yml` passes all untrusted workflow inputs exclusively via `env:` bindings (never direct `${{ inputs.* }}` interpolation in shell scripts) to prevent command injection.
   - `Dockerfile` compiles a static `CGO_ENABLED=0` binary (`-trimpath -ldflags="-s -w"`) into `gcr.io/distroless/static-debian12:nonroot` running as `USER nonroot:nonroot` (~23 MB total image, zero shell, passes CloudGuard's own self-audit with 0 findings).

---

## 6. AST-Verified Auto-Fix Engine (`internal/fixer`)

When `--fix` or `--fix-yes` is active (rejected with exit code `2` if combined with `--no-ai`), `Fixer.Apply` executes a strict 5-stage safety pipeline per file:

1. **Overlap Resolution (`resolveOverlaps`):** Groups patchable findings by file, sorts candidates by `Severity.Rank()` descending, and greedily keeps non-overlapping line ranges (`StartLine..EndLine`). Conflicting lower-severity patches are skipped with a warning, then accepted candidates are re-sorted ascending by `StartLine` for intuitive top-to-bottom review.
2. **Unified Diff Preview & Safe Prompting (`diff.go`, `promptPatchChoice`):** Renders unified diffs respecting TTY/`NO_COLOR`. Interactive `--fix` supports `[y]` apply, `[n]` skip, `[a]` apply all remaining across files, and `[q]` quit. Receiving `io.EOF` on non-interactive `stdin` safely aborts as `[q]` without hanging.
3. **Bottom-Up Multi-Patch Application (`applyPatchesBottomUp`):** Sorts approved patches for each file in **descending `StartLine` order** before splicing lines so insertions or deletions never shift earlier patch coordinates. Preserves the original file's line ending style (`\r\n` vs `\n`) and trailing newline.
4. **Mandatory In-Memory AST Re-Parse (`validatePatchedAST`):** Before any write touches disk, the patched byte slice is re-parsed in memory through `parser.ParseDockerfile`, `parser.ParseCompose`, or `parser.ParseTerraform`. If re-parsing fails, the entire write for that file is aborted and the original file on disk remains untouched.
5. **Windows-Safe Atomic File Write (`atomicWriteFile`):** Writes validated bytes to `os.CreateTemp(dir, ".cloudguard-fix-*")`, calls `Sync()` and **`Close()` before `os.Rename`** (required on Windows, where open handles block renames), restores original file permissions via `os.Chmod`, and cleans up temporary files via `defer` on any failure path.

---

## 7. Reporting, SARIF v2.1.0, & CI Exit Code Contract

### 7.1. Multi-Format Reporters (`internal/reporter/`)

All four reporters implement `Reporter.Write(w io.Writer, result *models.ScanResult) error`:

- **`table` (`table.go`):** File-grouped terminal report with ANSI severity/score colors, code snippets, remediation guidance, monthly saving estimates, auto-fix availability indicators, and a boxed Health Score summary showing `AIProviders` and `DurationMs`. `ShouldUseColor` disables ANSI codes automatically when writing to `--output`, non-TTY pipes (`os.ModeCharDevice == 0`), `NO_COLOR`, or `TERM=dumb`.
- **`json` (`json.go`):** 2-space indented JSON using `enc.SetEscapeHTML(false)` so shell operators (`&&`, `>`) remain readable.
- **`markdown` (`markdown.go`):** Pull-Request-ready summary table + collapsible `<details>` sections per file with syntax-highlighted code fences (`dockerfile`, `yaml`, `hcl`) and escaped Markdown table cells.
- **`sarif` (`sarif.go`):** Compliant with SARIF v2.1.0 (`https://json.schemastore.org/sarif-2.1.0.json`) for GitHub Code Scanning:
  - Dynamically registers **every unique `RuleID`** present in `result.Findings` (including Layer 2 `CG-AI-*` rules) in `runs[0].tool.driver.rules` with matching `ruleIndex`.
  - Maps `CRITICAL`/`HIGH` → `"error"`, `MEDIUM` → `"warning"`, `LOW` → `"note"`.
  - Normalizes `artifactLocation.uri` to relative forward-slash paths with no leading `./` or `\`.
- **Error Propagation & Stream Purity:** `table` and `markdown` use an `errWriter` helper to propagate the first `io.Writer` failure cleanly. When `--fix` runs with machine-readable formats (`json`, `markdown`, `sarif`) and no `--output`, `resolveFixerOutput` routes interactive prompts/diffs to `stderr` so `stdout` remains valid for downstream parsers (e.g., `jq`).

### 7.2. Exit Code Contract

| Constant | Code | Trigger Condition |
| :--- | :---: | :--- |
| `models.ExitCodeOK` | `0` | Scan succeeded with no findings ≥ `fail_on`, or `fail_on: NONE` (advisory mode). |
| `models.ExitCodeViolation` | `1` | One or more findings met or exceeded the effective `fail_on` severity threshold. |
| `models.ExitCodeError` | `2` | Invalid CLI flag combination (e.g., `--no-ai --fix`, `--no-ai --ai-provider`, unknown `--ai-provider`, `--concurrency < 1`), malformed config, missing path, or fatal runtime error. |

In `action.yml`, `cloudguard scan` runs under `set +e` to capture `SCAN_EXIT_CODE=$?`, allowing the Smart PR Commenter (`<!-- cloudguard-pr-comment -->` upsert) and `github/codeql-action/upload-sarif@v3` to execute before enforcing `exit $SCAN_EXIT_CODE` at the end.

---

## 8. Key Architectural Decision Records (ADRs)

| ADR | Decision | Rationale | Trade-Off / Mitigation |
| :--- | :--- | :--- | :--- |
| **ADR-01** | **AST Parsers over Regex** (`buildkit`, `yaml.Node`, `hclsyntax`) | Eliminates false positives on multi-stage Dockerfiles, HCL variable references (`var.*`), and multi-line YAML structures while yielding exact line numbers. | Larger binary footprint (~20.6 MB static Linux binary; ~23 MB distroless image) vs pure regex. Accepted for production accuracy. |
| **ADR-02** | **Line-Based Comment Pre-Scanner** (`internal/parser/ignore.go`) | BuildKit and HCL v2 strip or detach comments from AST instruction nodes; a unified pre-scanner keeps `# cloudguard:ignore` consistent across all 3 formats. | Dockerfile syntax forbids inline `#` comments on instructions; documented explicitly as previous-line (`L-1`) only. |
| **ADR-03** | **Stdlib `net/http` for OpenAI-Compatible / Ollama** | Supports OpenAI, OpenRouter, Groq, DeepSeek, Ollama, LM Studio, and vLLM in ~270 lines with zero third-party SDK bloat. | No automatic SDK schema bindings; mitigated with strict JSON instructions, 1x `response_format` 400 fallback, and `ParseAnalysisResponse`. |
| **ADR-04** | **Decoupled AI Concurrency (`DefaultAIConcurrency = 3`)** | Layer 1 scales to `runtime.NumCPU()` locally, whereas firing 16+ simultaneous LLM requests immediately triggers `HTTP 429`. | Longer total scan time on huge repos with AI enabled; mitigated via per-file timeouts, fallback chains, and instant `--no-ai` mode. |
| **ADR-05** | **Separate `ParseSeverity` vs `ParseFailOn`** | Enables advisory CI mode (`fail_on: NONE`) while guaranteeing `Finding.Severity` can never carry `NONE`. | Minor API surface split in `internal/models`; prevents invalid findings from corrupting SARIF/score logic. |
| **ADR-06** | **In-Memory AST Re-Parse Before Atomic Write** | LLMs occasionally emit broken indentation or unbalanced braces; re-parsing before `os.Rename` guarantees auto-fix never corrupts deployable IaC. | A single syntax-breaking patch aborts writes for that file; safe-by-default design prioritizes repo integrity over partial mutation. |
| **ADR-07** | **Strict `KnownFields(true)` + Catalog Validation for Config** | Catches silent security policy typos (`fail_onn`, `CG-DKR-999`) immediately with exit code `2`. | Downgrading CloudGuard against configs disabling newer future rules would fail; manageable via future `--lenient-config` or plugin catalog if needed. |
| **ADR-08** | **SemVer-Only Release Trigger (`v*.*.*`)** | Allows maintaining a floating major tag (`v1`) for GitHub Actions consumers (`uses: rajendra912/cloudguard@v1`) without triggering duplicate GoReleaser runs. | Major tag `v1` must be updated explicitly after each `v1.x.y` release (`git tag -f v1 v1.x.y && git push --force origin v1`). |
