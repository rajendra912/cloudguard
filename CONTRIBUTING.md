# Contributing to CloudGuard CLI

Thank you for your interest in contributing to **CloudGuard**! This guide explains how to set up your local development environment, add new static audit rules, and submit clean pull requests.

## Prerequisites

- **Go** matching `go.mod` (`1.26.8+`)
- **Git** (note: `.gitattributes` enforces LF line endings across all OSes)
- **C compiler (`gcc`)** optional on Windows (e.g., MinGW-w64 / WinLibs) or standard on Linux/macOS to run `go test -race ./...` locally
- **Docker** (optional) for local distroless container verification

## Local Development & Verification

```bash
# Clone and enter the repository
git clone https://github.com/rajendra912/cloudguard.git
cd cloudguard

# Format and static-check code
gofmt -w .
go vet ./...

# Run unit tests
go test -v ./...

# Run with Go race detector (Linux/macOS or Windows with gcc + CGO_ENABLED=1)
CGO_ENABLED=1 go test -race -v ./...

# Build the CLI binary
go build -o bin/cloudguard ./cmd/cloudguard

# Dogfood CloudGuard against its own Dockerfile (must report 0 findings)
./bin/cloudguard scan ./Dockerfile --no-ai --fail-on LOW
```

## Architecture Guidelines

- **AST First, Never Raw Regex for Structure:** All Layer 1 static rules MUST evaluate structured ASTs from `internal/parser/` (`moby/buildkit` for Dockerfile, `yaml.Node` for Docker Compose, `hcl/v2/hclsyntax` for Terraform).
- **Zero Data Race:** All parallel code in `internal/engine/` and shared state in `internal/ai/` / `internal/rules/` must pass `go test -race ./...`.
- **Strict Secret Privacy:** Never pass raw unredacted content or `Finding.CodeSnippet` to any external AI provider. Always scrub API keys from errors via `ai.SanitizeError`.
- **No Fake Placeholders:** Never return exit code `0` silently when a subsystem fails or is unconfigured.

## Adding a New Static Rule

1. **Register Rule Metadata:** Add the rule's `RuleMetadata` entry (unique `ID`, `Target`, `Severity`, `Category`, `Title`, `Description`) to `builtinCatalog` in `internal/rules/catalog.go`.
2. **Implement Evaluator:** Implement the rule using the corresponding AST type in:
   - `internal/rules/dockerfile_rules.go` (`CG-DKR-XXX`)
   - `internal/rules/compose_rules.go` (`CG-CMP-XXX`)
   - `internal/rules/terraform_rules.go` (`CG-TF-XXX`)
3. **Register in Registry:** Append the rule struct to `NewRegistry` in `internal/rules/registry.go`.
4. **Add Fixtures & Tests:**
   - Add positive and negative test cases in `internal/rules/rules_test.go` (and update `testdata/vulnerable/` and `testdata/secure/` as appropriate).
   - Update `TestAllRulesCatalogIntegrity` in `internal/rules/catalog_test.go`.
5. **Update Documentation:** Add the new rule to the built-in rules reference table in `README.md`.

## Conventional Commits

Every commit MUST follow [Conventional Commits](https://www.conventionalcommits.org/) so GoReleaser can generate accurate release changelogs:

- `feat(scope): add new capability`
- `fix(scope): resolve bug or edge case`
- `ci(scope): update workflows, Docker, or release automation`
- `docs(scope): update README, specs, or contributing guides`
- `refactor(scope): restructure code without behavioral change`
- `test(scope): add or improve tests`

## Pull Request Checklist

- [ ] `gofmt -l .` produces no output and `go vet ./...` reports zero warnings.
- [ ] All unit tests pass (`go test -race -v ./...`).
- [ ] No binaries (`bin/`), `.env`, or local override configs are committed.
- [ ] Commit messages follow Conventional Commits.
