package main

import (
	"bytes"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/rajendra912/cloudguard/internal/config"
	"github.com/rajendra912/cloudguard/internal/models"
	"github.com/rajendra912/cloudguard/internal/rules"
	"gopkg.in/yaml.v3"
)

func executeCLI(t *testing.T, args ...string) (string, error) {
	t.Helper()
	cmd := newRootCmd()
	var buf bytes.Buffer
	cmd.SetOut(&buf)
	cmd.SetErr(&buf)
	cmd.SetArgs(args)
	err := cmd.Execute()
	return buf.String(), err
}

func TestScanHelpFlags(t *testing.T) {
	out, err := executeCLI(t, "scan", "--help")
	if err != nil {
		t.Fatalf("scan --help failed: %v", err)
	}

	requiredFlags := []string{
		"--format",
		"--fail-on",
		"--no-ai",
		"--ai-provider",
		"--fix",
		"--fix-yes",
		"--config",
		"--output",
		"--concurrency",
	}
	for _, flag := range requiredFlags {
		if !strings.Contains(out, flag) {
			t.Errorf("scan --help missing required flag %s\noutput:\n%s", flag, out)
		}
	}
}

func TestResolveScanConfig(t *testing.T) {
	targetDir := t.TempDir()
	cfgPath := filepath.Join(targetDir, "custom.yaml")
	if err := os.WriteFile(cfgPath, []byte("fail_on: MEDIUM\n"), 0o644); err != nil {
		t.Fatalf("write config: %v", err)
	}

	t.Run("inherits fail_on from config and fix-yes implies fix", func(t *testing.T) {
		res, err := resolveScanConfig(targetDir, &scanOptions{
			format:      "SARIF",
			configPath:  cfgPath,
			fixYes:      true,
			concurrency: 4,
		})
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		if res.Format != "sarif" {
			t.Errorf("Format = %q, want sarif", res.Format)
		}
		if res.FailOn != models.SeverityMedium {
			t.Errorf("FailOn = %q, want MEDIUM", res.FailOn)
		}
		if !res.Fix || !res.FixYes {
			t.Errorf("expected Fix and FixYes to be true, got Fix=%v FixYes=%v", res.Fix, res.FixYes)
		}
	})

	t.Run("CLI --fail-on overrides config fail_on with trimming and casing", func(t *testing.T) {
		res, err := resolveScanConfig(targetDir, &scanOptions{
			format:      "json",
			failOn:      " high ",
			configPath:  cfgPath,
			concurrency: 2,
		})
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		if res.FailOn != models.SeverityHigh {
			t.Errorf("FailOn = %q, want HIGH", res.FailOn)
		}
	})

	t.Run("CLI --fail-on NONE is accepted", func(t *testing.T) {
		res, err := resolveScanConfig(targetDir, &scanOptions{
			format:      "table",
			failOn:      " none ",
			configPath:  cfgPath,
			concurrency: 1,
		})
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		if res.FailOn != models.SeverityNone {
			t.Errorf("FailOn = %q, want NONE", res.FailOn)
		}
	})

	t.Run("rejects --no-ai combined with --fix, --fix-yes, or --ai-provider", func(t *testing.T) {
		if _, err := resolveScanConfig(targetDir, &scanOptions{format: "table", noAI: true, fix: true, concurrency: 1}); err == nil {
			t.Fatal("expected error for --no-ai --fix")
		}
		if _, err := resolveScanConfig(targetDir, &scanOptions{format: "table", noAI: true, fixYes: true, concurrency: 1}); err == nil {
			t.Fatal("expected error for --no-ai --fix-yes")
		}
		if _, err := resolveScanConfig(targetDir, &scanOptions{format: "table", noAI: true, aiProvider: "gemini", concurrency: 1}); err == nil {
			t.Fatal("expected error for --no-ai --ai-provider")
		}
	})

	t.Run("accepts valid --ai-provider and rejects unknown --ai-provider", func(t *testing.T) {
		byokPath := filepath.Join(targetDir, "byok.yaml")
		byokContent := `
ai:
  fallback_order: ["gemini", "ollama"]
  providers:
    gemini:
      type: "gemini"
      model: "gemini-2.5-flash"
      api_key_env: "GEMINI_API_KEY"
    ollama:
      type: "openai_compat"
      base_url: "http://localhost:11434/v1"
      model: "qwen2.5-coder:7b"
      api_key_env: ""
`
		if err := os.WriteFile(byokPath, []byte(byokContent), 0o644); err != nil {
			t.Fatalf("write byok config: %v", err)
		}

		res, err := resolveScanConfig(targetDir, &scanOptions{
			format:      "table",
			configPath:  byokPath,
			aiProvider:  "ollama",
			concurrency: 1,
		})
		if err != nil {
			t.Fatalf("expected valid --ai-provider ollama to pass, got: %v", err)
		}
		if res.AIProvider != "ollama" {
			t.Errorf("AIProvider = %q, want ollama", res.AIProvider)
		}

		_, err = resolveScanConfig(targetDir, &scanOptions{
			format:      "table",
			configPath:  byokPath,
			aiProvider:  "does-not-exist",
			concurrency: 1,
		})
		if err == nil || !strings.Contains(err.Error(), "available providers") {
			t.Fatalf("expected error listing available providers, got: %v", err)
		}
	})

	t.Run("rejects invalid format", func(t *testing.T) {
		_, err := resolveScanConfig(targetDir, &scanOptions{format: "xml", concurrency: 1})
		if err == nil {
			t.Fatal("expected error for invalid format")
		}
	})

	t.Run("rejects zero concurrency", func(t *testing.T) {
		_, err := resolveScanConfig(targetDir, &scanOptions{format: "table", concurrency: 0})
		if err == nil {
			t.Fatal("expected error for concurrency 0")
		}
	})

	t.Run("rejects negative concurrency", func(t *testing.T) {
		_, err := resolveScanConfig(targetDir, &scanOptions{format: "table", concurrency: -2})
		if err == nil {
			t.Fatal("expected error for negative concurrency")
		}
	})

	t.Run("rejects invalid fail-on flag", func(t *testing.T) {
		_, err := resolveScanConfig(targetDir, &scanOptions{format: "table", failOn: "BOGUS", concurrency: 1})
		if err == nil {
			t.Fatal("expected error for invalid --fail-on")
		}
	})

	t.Run("rejects missing explicit config", func(t *testing.T) {
		_, err := resolveScanConfig(targetDir, &scanOptions{
			format:      "table",
			configPath:  filepath.Join(targetDir, "missing.yaml"),
			concurrency: 1,
		})
		if err == nil {
			t.Fatal("expected error for missing explicit --config")
		}
	})

	t.Run("rejects nonexistent path", func(t *testing.T) {
		_, err := resolveScanConfig(filepath.Join(targetDir, "nope"), &scanOptions{format: "table", concurrency: 1})
		if err == nil {
			t.Fatal("expected error for nonexistent target path")
		}
	})
}

func TestScanCommandLayer1EndToEndAndExitCodes(t *testing.T) {
	vulnDir := filepath.Join("..", "..", "testdata", "vulnerable")
	secureDir := filepath.Join("..", "..", "testdata", "secure")

	t.Run("vulnerable fixtures with --no-ai detect 18 rules and exit code 1", func(t *testing.T) {
		out, err := executeCLI(t, "scan", vulnDir, "--no-ai")
		var exitErr *ExitError
		if !errors.As(err, &exitErr) || exitErr.Code != models.ExitCodeViolation {
			t.Fatalf("expected ExitCodeViolation (1), got err=%v", err)
		}
		for _, r := range rules.AllRules() {
			if !strings.Contains(out, r.ID) {
				t.Errorf("scan output missing rule %s\noutput:\n%s", r.ID, out)
			}
		}
		if !strings.Contains(out, "Findings      : 18") {
			t.Errorf("expected 18 findings in summary box, got:\n%s", out)
		}
		if strings.Contains(out, "\x1b[") {
			t.Error("expected zero ANSI escape sequences on non-TTY bytes.Buffer")
		}
	})

	t.Run("vulnerable fixtures with --no-ai --fail-on NONE exit code 0", func(t *testing.T) {
		out, err := executeCLI(t, "scan", vulnDir, "--no-ai", "--fail-on", "NONE")
		if err != nil {
			t.Fatalf("expected nil error (exit code 0) with --fail-on NONE, got: %v", err)
		}
		if !strings.Contains(out, "Findings      : 18") {
			t.Errorf("expected 18 findings in output, got:\n%s", out)
		}
	})

	t.Run("vulnerable fixtures without GEMINI_API_KEY gracefully fallback to Layer 1", func(t *testing.T) {
		t.Setenv("GEMINI_API_KEY", "")
		out, err := executeCLI(t, "scan", vulnDir)
		var exitErr *ExitError
		if !errors.As(err, &exitErr) || exitErr.Code != models.ExitCodeViolation {
			t.Fatalf("expected ExitCodeViolation (1) on graceful fallback, got err=%v", err)
		}
		if !strings.Contains(out, "GEMINI_API_KEY not set") {
			t.Errorf("expected fallback warning in output:\n%s", out)
		}
		if !strings.Contains(out, "Findings      : 18") || !strings.Contains(out, "AI Layer 2    : disabled") {
			t.Errorf("expected 18 Layer 1 findings and AI Layer 2 disabled in output:\n%s", out)
		}
	})

	t.Run("all four formats and --output file export work cleanly", func(t *testing.T) {
		tmpDir := t.TempDir()

		// JSON to file
		jsonFile := filepath.Join(tmpDir, "reports", "audit.json")
		if _, err := executeCLI(t, "scan", vulnDir, "--no-ai", "--fail-on", "NONE", "--format", "json", "--output", jsonFile); err != nil {
			t.Fatalf("json --output failed: %v", err)
		}
		jsonBytes, err := os.ReadFile(jsonFile)
		if err != nil {
			t.Fatalf("read json output: %v", err)
		}
		var parsed models.ScanResult
		if err := json.Unmarshal(jsonBytes, &parsed); err != nil || parsed.Summary.TotalFindings != 18 {
			t.Fatalf("invalid JSON output file: err=%v total=%d", err, parsed.Summary.TotalFindings)
		}

		// Markdown to stdout
		mdOut, err := executeCLI(t, "scan", vulnDir, "--no-ai", "--fail-on", "NONE", "--format", "markdown")
		if err != nil {
			t.Fatalf("markdown format failed: %v", err)
		}
		if !strings.Contains(mdOut, "## CloudGuard IaC Audit Report") || !strings.Contains(mdOut, "<details>") {
			t.Errorf("unexpected markdown output:\n%s", mdOut)
		}

		// SARIF to file
		sarifFile := filepath.Join(tmpDir, "cloudguard.sarif")
		if _, err := executeCLI(t, "scan", vulnDir, "--no-ai", "--fail-on", "NONE", "--format", "sarif", "--output", sarifFile); err != nil {
			t.Fatalf("sarif --output failed: %v", err)
		}
		sarifBytes, err := os.ReadFile(sarifFile)
		if err != nil {
			t.Fatalf("read sarif output: %v", err)
		}
		var sarifMap map[string]any
		if err := json.Unmarshal(sarifBytes, &sarifMap); err != nil || sarifMap["version"] != "2.1.0" {
			t.Fatalf("invalid SARIF output file: err=%v version=%v", err, sarifMap["version"])
		}
	})

	t.Run("secure fixtures with --no-ai produce 0 findings and exit code 0", func(t *testing.T) {
		out, err := executeCLI(t, "scan", secureDir, "--no-ai")
		if err != nil {
			t.Fatalf("expected nil error (exit code 0) on secure fixtures, got: %v", err)
		}
		if !strings.Contains(out, "Findings      : 0") {
			t.Errorf("expected 0 findings in output, got:\n%s", out)
		}
	})

	t.Run("invalid combinations return exit code 2", func(t *testing.T) {
		cases := [][]string{
			{"scan", vulnDir, "--no-ai", "--fix"},
			{"scan", vulnDir, "--no-ai", "--fix-yes"},
			{"scan", vulnDir, "--no-ai", "--ai-provider", "gemini"},
			{"scan", vulnDir, "--ai-provider", "unknown-provider"},
			{"scan", vulnDir, "--concurrency", "-2"},
			{"scan", vulnDir, "--format", "csv"},
			{"scan", filepath.Join(vulnDir, "does-not-exist"), "--no-ai"},
		}
		for _, args := range cases {
			_, err := executeCLI(t, args...)
			var exitErr *ExitError
			if !errors.As(err, &exitErr) || exitErr.Code != models.ExitCodeError {
				t.Errorf("args %v: expected ExitCodeError (2), got err=%v", args, err)
			}
		}
	})
}

func TestRulesCommand(t *testing.T) {
	out, err := executeCLI(t, "rules")
	if err != nil {
		t.Fatalf("rules command failed: %v", err)
	}

	for _, r := range rules.AllRules() {
		if !strings.Contains(out, r.ID) {
			t.Errorf("rules output missing %s", r.ID)
		}
	}
	if !strings.Contains(out, "Total: 18 rules") {
		t.Errorf("expected total 18 rules summary, got:\n%s", out)
	}

	filtered, err := executeCLI(t, "rules", "--target", "terraform", "--category", "cost")
	if err != nil {
		t.Fatalf("filtered rules command failed: %v", err)
	}
	if !strings.Contains(filtered, "CG-TF-004") || !strings.Contains(filtered, "CG-TF-005") {
		t.Errorf("expected CG-TF-004 and CG-TF-005 in filtered output:\n%s", filtered)
	}
	if strings.Contains(filtered, "CG-DKR-001") {
		t.Errorf("unexpected Dockerfile rule in terraform filter:\n%s", filtered)
	}

	if _, err := executeCLI(t, "rules", "--severity", "NONE"); err == nil {
		t.Fatal("expected rules --severity NONE to fail")
	}
}

func TestInitCommand(t *testing.T) {
	tmpDir := t.TempDir()
	origWD, err := os.Getwd()
	if err != nil {
		t.Fatalf("getwd: %v", err)
	}
	t.Cleanup(func() {
		_ = os.Chdir(origWD)
	})
	if err := os.Chdir(tmpDir); err != nil {
		t.Fatalf("chdir: %v", err)
	}

	out, err := executeCLI(t, "init")
	if err != nil {
		t.Fatalf("init failed: %v", err)
	}
	if !strings.Contains(out, config.DefaultConfigFileName) {
		t.Errorf("expected output to mention %s, got %q", config.DefaultConfigFileName, out)
	}

	loaded, err := config.LoadExplicit(filepath.Join(tmpDir, config.DefaultConfigFileName))
	if err != nil {
		t.Fatalf("generated config failed validation: %v", err)
	}
	if loaded.FailOn != config.DefaultFailOn {
		t.Errorf("loaded FailOn = %q, want %q", loaded.FailOn, config.DefaultFailOn)
	}

	// Second init without --force must fail.
	if _, err := executeCLI(t, "init"); err == nil {
		t.Fatal("expected init to fail when .cloudguard.yaml already exists")
	}

	// Second init with --force must succeed.
	if _, err := executeCLI(t, "init", "--force"); err != nil {
		t.Fatalf("init --force failed: %v", err)
	}
}

func TestResolveFixerOutputKeepsMachineStdoutPure(t *testing.T) {
	var stdoutBuf, stderrBuf bytes.Buffer

	if got := resolveFixerOutput(&stdoutBuf, &stderrBuf, "table", ""); got != &stdoutBuf {
		t.Error("expected table format without --output to route fixer to stdout")
	}
	for _, fmtName := range []string{"json", "markdown", "sarif"} {
		if got := resolveFixerOutput(&stdoutBuf, &stderrBuf, fmtName, ""); got != &stderrBuf {
			t.Errorf("expected %s format without --output to route fixer to stderr", fmtName)
		}
		if got := resolveFixerOutput(&stdoutBuf, &stderrBuf, fmtName, "report.out"); got != &stdoutBuf {
			t.Errorf("expected %s format WITH --output to route fixer to stdout", fmtName)
		}
	}
}

func TestDogfoodDockerfileAndWorkflowYAMLValidity(t *testing.T) {
	t.Run("root Dockerfile passes self-audit with 0 findings and score 100", func(t *testing.T) {
		dfPath := filepath.Join("..", "..", "Dockerfile")
		out, err := executeCLI(t, "scan", dfPath, "--no-ai", "--fail-on", "LOW")
		if err != nil {
			t.Fatalf("dogfooding Dockerfile failed: %v\noutput:\n%s", err, out)
		}
		if !strings.Contains(out, "Findings      : 0") || !strings.Contains(out, "100/100") {
			t.Fatalf("expected 0 findings and 100/100 score on Dockerfile, got:\n%s", out)
		}
	})

	t.Run("action.yml, GoReleaser v2, and GitHub Actions workflow YAMLs are syntactically valid", func(t *testing.T) {
		yamlFiles := []string{
			filepath.Join("..", "..", "action.yml"),
			filepath.Join("..", "..", ".goreleaser.yaml"),
			filepath.Join("..", "..", ".github", "workflows", "ci.yml"),
			filepath.Join("..", "..", ".github", "workflows", "pr-audit-demo.yml"),
			filepath.Join("..", "..", ".github", "workflows", "release.yml"),
		}
		for _, p := range yamlFiles {
			data, err := os.ReadFile(p)
			if err != nil {
				t.Fatalf("read %s: %v", p, err)
			}
			var doc map[string]any
			if err := yaml.Unmarshal(data, &doc); err != nil {
				t.Errorf("invalid YAML syntax in %s: %v", p, err)
			}
			if len(doc) == 0 {
				t.Errorf("parsed empty YAML document for %s", p)
			}
			if filepath.Base(p) == ".goreleaser.yaml" {
				if v, ok := doc["version"]; !ok || v != 2 {
					t.Errorf(".goreleaser.yaml must specify version: 2, got %v", v)
				}
			}
		}
	})
}

func TestVersionCommand(t *testing.T) {
	origVer, origCommit, origDate := version, commit, buildDate
	t.Cleanup(func() {
		version, commit, buildDate = origVer, origCommit, origDate
	})

	version = "v0.1.0-test"
	commit = "abc1234"
	buildDate = "2026-12-14T16:30:00Z"

	out, err := executeCLI(t, "version")
	if err != nil {
		t.Fatalf("version command failed: %v", err)
	}
	for _, want := range []string{"v0.1.0-test", "abc1234", "2026-12-14T16:30:00Z"} {
		if !strings.Contains(out, want) {
			t.Errorf("version output missing %q:\n%s", want, out)
		}
	}
}
