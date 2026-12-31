package engine

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/rajendra912/cloudguard/internal/ai"
	"github.com/rajendra912/cloudguard/internal/config"
	"github.com/rajendra912/cloudguard/internal/models"
)

func TestIgnoreMatcherSegmentsAndDoubleStar(t *testing.T) {
	matcher := NewIgnoreMatcher([]string{
		".git",
		"node_modules",
		"examples/**/*.tf",
		"vendor/**",
	})

	tests := []struct {
		rel   string
		isDir bool
		want  bool
	}{
		{rel: ".git", isDir: true, want: true},
		{rel: "sub/.git/config", isDir: false, want: true},
		{rel: "web/node_modules", isDir: true, want: true},
		{rel: `examples\main.tf`, isDir: false, want: true},
		{rel: `examples\nested\deep\main.tf`, isDir: false, want: true},
		{rel: "examples", isDir: true, want: false}, // Must not prune directory before matching nested *.tf!
		{rel: "examples/nested/Dockerfile", isDir: false, want: false},
		{rel: "vendor", isDir: true, want: true},
		{rel: "vendor/pkg/main.tf", isDir: false, want: true},
		{rel: "infra/main.tf", isDir: false, want: false},
	}

	for _, tc := range tests {
		got := matcher.Match(tc.rel, tc.isDir)
		if got != tc.want {
			t.Errorf("Match(%q, isDir=%v) = %v, want %v", tc.rel, tc.isDir, got, tc.want)
		}
	}

	winMatcher := NewIgnoreMatcher([]string{`examples\**\*.tf`})
	if !winMatcher.Match("examples/nested/main.tf", false) {
		t.Error("expected Windows-style ignore pattern to match slash-separated path")
	}
}

func TestEngineScanVulnerableAndSecureFixtures(t *testing.T) {
	eng := New(config.Default())

	vulnPath := filepath.Join("..", "..", "testdata", "vulnerable")
	vulnRes, vulnWarnings, err := eng.Scan(context.Background(), vulnPath, Options{Concurrency: 4})
	if err != nil {
		t.Fatalf("Scan(vulnerable) failed: %v", err)
	}
	if len(vulnWarnings) != 0 {
		t.Errorf("unexpected warnings on vulnerable fixtures: %+v", vulnWarnings)
	}
	if vulnRes.Summary.TotalFilesScanned != 3 {
		t.Errorf("TotalFilesScanned = %d, want 3", vulnRes.Summary.TotalFilesScanned)
	}
	if vulnRes.Summary.TotalFindings != 18 {
		t.Errorf("TotalFindings = %d, want 18", vulnRes.Summary.TotalFindings)
	}

	seenRules := make(map[string]bool)
	for _, f := range vulnRes.Findings {
		seenRules[f.RuleID] = true
	}
	if len(seenRules) != 18 {
		t.Errorf("expected 18 distinct rule IDs, got %d (%v)", len(seenRules), seenRules)
	}

	securePath := filepath.Join("..", "..", "testdata", "secure")
	secRes, secWarnings, err := eng.Scan(context.Background(), securePath, Options{Concurrency: 4})
	if err != nil {
		t.Fatalf("Scan(secure) failed: %v", err)
	}
	if len(secWarnings) != 0 {
		t.Errorf("unexpected warnings on secure fixtures: %+v", secWarnings)
	}
	if secRes.Summary.TotalFilesScanned != 3 {
		t.Errorf("TotalFilesScanned = %d, want 3", secRes.Summary.TotalFilesScanned)
	}
	if secRes.Summary.TotalFindings != 0 {
		t.Errorf("TotalFindings = %d, want 0 (findings=%+v)", secRes.Summary.TotalFindings, secRes.Findings)
	}
	if secRes.Summary.HealthScore != 100 {
		t.Errorf("HealthScore = %d, want 100", secRes.Summary.HealthScore)
	}
}

func TestEngineWorstCaseMalformedOversizedAndIgnorePaths(t *testing.T) {
	root := t.TempDir()

	// Valid vulnerable Dockerfile
	if err := os.WriteFile(filepath.Join(root, "Dockerfile"), []byte("FROM ubuntu:latest\n"), 0o644); err != nil {
		t.Fatalf("write Dockerfile: %v", err)
	}
	// Syntax-broken Terraform file (must warn, NOT crash scan of Dockerfile)
	if err := os.WriteFile(filepath.Join(root, "broken.tf"), []byte(`resource "aws_s3_bucket" "x" { acl = "public-read"`), 0o644); err != nil {
		t.Fatalf("write broken.tf: %v", err)
	}
	// Oversized file exceeding custom 128-byte limit
	bigContent := strings.Repeat("# padding\n", 30) + "FROM ubuntu:latest\n"
	if err := os.WriteFile(filepath.Join(root, "huge.Dockerfile"), []byte(bigContent), 0o644); err != nil {
		t.Fatalf("write huge.Dockerfile: %v", err)
	}
	// Ignored directory via glob "**"
	ignoredDir := filepath.Join(root, "examples", "demo")
	if err := os.MkdirAll(ignoredDir, 0o755); err != nil {
		t.Fatalf("mkdir ignored: %v", err)
	}
	if err := os.WriteFile(filepath.Join(ignoredDir, "ignored.tf"), []byte(`resource "aws_s3_bucket" "x" { acl = "public-read" }`), 0o644); err != nil {
		t.Fatalf("write ignored.tf: %v", err)
	}

	cfg := config.Default()
	cfg.IgnorePaths = append(cfg.IgnorePaths, "examples/**/*.tf")

	eng := New(cfg)
	res, warnings, err := eng.Scan(context.Background(), root, Options{
		Concurrency:      4,
		MaxFileSizeBytes: 128,
	})
	if err != nil {
		t.Fatalf("Scan returned fatal error despite recoverable per-file issues: %v", err)
	}

	if res.Summary.TotalFilesScanned != 1 {
		t.Errorf("TotalFilesScanned = %d, want 1 (only valid Dockerfile)", res.Summary.TotalFilesScanned)
	}
	if res.Summary.TotalFindings == 0 {
		t.Error("expected findings from valid Dockerfile")
	}
	if len(warnings) != 2 {
		t.Fatalf("expected 2 warnings (broken.tf + huge.Dockerfile), got %d: %+v", len(warnings), warnings)
	}
}

func TestEngineDeterministicOrderingAcrossParallelRuns(t *testing.T) {
	root := t.TempDir()
	for _, sub := range []string{"a", "b", "c", "d", "e"} {
		dir := filepath.Join(root, sub)
		if err := os.MkdirAll(dir, 0o755); err != nil {
			t.Fatalf("mkdir %s: %v", sub, err)
		}
		if err := os.WriteFile(filepath.Join(dir, "Dockerfile"), []byte("FROM ubuntu:latest\nADD x /y\n"), 0o644); err != nil {
			t.Fatalf("write Dockerfile: %v", err)
		}
		if err := os.WriteFile(filepath.Join(dir, "main.tf"), []byte("resource \"aws_s3_bucket\" \"b\" {\n  acl = \"public-read\"\n}\n"), 0o644); err != nil {
			t.Fatalf("write main.tf: %v", err)
		}
	}

	eng := New(config.Default())
	baseline, _, err := eng.Scan(context.Background(), root, Options{Concurrency: 8})
	if err != nil {
		t.Fatalf("baseline scan failed: %v", err)
	}
	if len(baseline.Findings) == 0 {
		t.Fatal("expected findings in determinism test")
	}

	for run := 0; run < 10; run++ {
		next, _, err := eng.Scan(context.Background(), root, Options{Concurrency: 8})
		if err != nil {
			t.Fatalf("run %d failed: %v", run, err)
		}
		if !reflect.DeepEqual(baseline.Findings, next.Findings) {
			t.Fatalf("run %d produced non-deterministic finding order", run)
		}
	}
}

func TestEngineLayer2EnrichmentDoubleRedactionAndPatchValidation(t *testing.T) {
	root := t.TempDir()
	dfPath := filepath.Join(root, "Dockerfile")
	dfContent := strings.Join([]string{
		"FROM ubuntu:latest",
		"ENV API_SECRET=sk_live_must_never_reach_gemini_999",
		"# cloudguard:ignore CG-AI-002",
		"RUN apt-get update && apt-get install -y curl",
	}, "\n") + "\n"
	if err := os.WriteFile(dfPath, []byte(dfContent), 0o644); err != nil {
		t.Fatalf("write Dockerfile: %v", err)
	}

	mock := &ai.MockAnalyzer{
		Response: &ai.AnalysisResponse{
			Provider: "ollama",
			Enrichments: []ai.FindingEnrichment{
				{
					RuleID:                    "CG-DKR-001",
					StartLine:                 1,
					Message:                   "Enriched: unpinned ubuntu:latest breaks reproducible builds.",
					Remediation:               "Pin to ubuntu:24.04.",
					EstimatedMonthlySavingUSD: 0,
					Patch: &models.Patch{
						StartLine:   1,
						EndLine:     1,
						Original:    "FROM ubuntu:latest",
						Replacement: "FROM ubuntu:24.04",
					},
				},
				{
					RuleID:      "CG-DKR-003",
					StartLine:   2,
					Message:     "Enriched: hardcoded API secret is baked into image layers.",
					Remediation: "Remove ENV API_SECRET and inject at runtime.",
					// Invalid patch containing [REDACTED_SECRET] must be discarded while keeping enriched text.
					Patch: &models.Patch{
						StartLine:   2,
						EndLine:     2,
						Original:    "ENV API_SECRET=[REDACTED_SECRET]",
						Replacement: "ENV API_SECRET=[REDACTED_SECRET]",
					},
				},
				{
					RuleID:                    "CG-DKR-005",
					StartLine:                 4,
					Message:                   "Enriched: uncleaned apt lists bloat image layers.",
					Remediation:               "Clean /var/lib/apt/lists/* in the same RUN.",
					EstimatedMonthlySavingUSD: 18.75,
				},
			},
			ExtraFindings: []models.Finding{
				{
					RuleID:                    "CG-AI-001",
					Title:                     "Missing --no-install-recommends flag",
					Severity:                  models.SeverityLow,
					Category:                  models.CategoryCost,
					StartLine:                 4,
					EndLine:                   4,
					Message:                   "apt-get install without --no-install-recommends pulls unnecessary packages.",
					Remediation:               "Pass --no-install-recommends.",
					EstimatedMonthlySavingUSD: 6.25,
				},
				{
					// Must be suppressed by '# cloudguard:ignore CG-AI-002' on line 3.
					RuleID:    "CG-AI-002",
					Title:     "Ignored AI finding",
					Severity:  models.SeverityMedium,
					Category:  models.CategorySecurity,
					StartLine: 4,
					EndLine:   4,
					Message:   "Should be suppressed by inline ignore.",
				},
			},
		},
	}

	eng := New(config.Default())
	res, warnings, err := eng.Scan(context.Background(), root, Options{
		Concurrency: 4,
		AIEnabled:   true,
		Analyzer:    mock,
	})
	if err != nil {
		t.Fatalf("Scan with MockAnalyzer failed: %v", err)
	}

	// Verify DOUBLE REDACTION: neither RedactedContent nor StaticFindings[*].CodeSnippet may leak the secret.
	calls := mock.Calls()
	if len(calls) != 1 {
		t.Fatalf("expected 1 AI call, got %d", len(calls))
	}
	if strings.Contains(calls[0].RedactedContent, "sk_live_must_never_reach_gemini_999") {
		t.Fatalf("RedactedContent leaked raw secret:\n%s", calls[0].RedactedContent)
	}
	for _, sf := range calls[0].StaticFindings {
		if strings.Contains(sf.CodeSnippet, "sk_live_must_never_reach_gemini_999") {
			t.Fatalf("StaticFindings.CodeSnippet leaked raw secret: %q", sf.CodeSnippet)
		}
	}

	if !res.Summary.AIEnabled {
		t.Error("expected Summary.AIEnabled == true")
	}
	if !reflect.DeepEqual(res.Summary.AIProviders, []string{"ollama"}) {
		t.Errorf("Summary.AIProviders = %v, want [ollama]", res.Summary.AIProviders)
	}
	if res.Summary.TotalEstimatedSavingUSD != 25.0 {
		t.Errorf("TotalEstimatedSavingUSD = %v, want 25.0", res.Summary.TotalEstimatedSavingUSD)
	}

	byRule := map[string]models.Finding{}
	for _, f := range res.Findings {
		byRule[f.RuleID] = f
	}
	if f := byRule["CG-DKR-001"]; f.Patch == nil || f.Patch.Replacement != "FROM ubuntu:24.04" {
		t.Errorf("expected valid patch on CG-DKR-001, got: %+v", f.Patch)
	}
	if f := byRule["CG-DKR-003"]; f.Patch != nil || !strings.Contains(f.Message, "Enriched:") {
		t.Errorf("expected invalid patch discarded while preserving enrichment text on CG-DKR-003: %+v", f)
	}
	if f, ok := byRule["CG-AI-001"]; !ok || f.Source != models.SourceAI {
		t.Errorf("expected CG-AI-001 with SourceAI, got ok=%v f=%+v", ok, f)
	}
	if _, exists := byRule["CG-AI-002"]; exists {
		t.Error("CG-AI-002 should have been suppressed by # cloudguard:ignore")
	}
	if len(warnings) != 1 || !strings.Contains(warnings[0].Message, "discarded invalid AI patch") {
		t.Errorf("expected 1 invalid-patch warning, got: %+v", warnings)
	}
}

func TestEngineGracefulFallbackMissingAPIKeyAndAnalyzerError(t *testing.T) {
	vulnPath := filepath.Join("..", "..", "testdata", "vulnerable")

	t.Run("missing GEMINI_API_KEY falls back gracefully to Layer 1", func(t *testing.T) {
		t.Setenv("GEMINI_API_KEY", "")
		eng := New(config.Default())

		res, warnings, err := eng.Scan(context.Background(), vulnPath, Options{
			Concurrency: 4,
			AIEnabled:   true,
		})
		if err != nil {
			t.Fatalf("expected graceful fallback without error, got: %v", err)
		}
		if res.Summary.AIEnabled {
			t.Error("expected AIEnabled == false after fallback")
		}
		if res.Summary.TotalFindings != 18 {
			t.Errorf("TotalFindings = %d, want 18", res.Summary.TotalFindings)
		}
		if len(warnings) == 0 || !strings.Contains(warnings[0].Message, "GEMINI_API_KEY") {
			t.Errorf("expected GEMINI_API_KEY fallback warning, got: %+v", warnings)
		}
	})

	t.Run("Analyzer failure falls back cleanly to Layer 1 findings", func(t *testing.T) {
		eng := New(config.Default())
		failingMock := &ai.MockAnalyzer{
			Err: errors.New("api status 503: service unavailable"),
		}

		res, warnings, err := eng.Scan(context.Background(), vulnPath, Options{
			Concurrency: 4,
			AIEnabled:   true,
			Analyzer:    failingMock,
		})
		if err != nil {
			t.Fatalf("expected fallback without fatal error, got: %v", err)
		}
		if res.Summary.AIEnabled {
			t.Error("expected AIEnabled == false when all AI calls fail")
		}
		if res.Summary.TotalFindings != 18 {
			t.Errorf("TotalFindings = %d, want 18 Layer 1 findings preserved", res.Summary.TotalFindings)
		}
		if len(warnings) != 3 {
			t.Errorf("expected 3 per-file AI fallback warnings, got %d: %+v", len(warnings), warnings)
		}
	})
}

func TestEngineLimitsAIConcurrencyIndependentlyFromLayer1(t *testing.T) {
	root := t.TempDir()
	for i := 0; i < 9; i++ {
		sub := filepath.Join(root, fmt.Sprintf("svc-%d", i))
		if err := os.MkdirAll(sub, 0o755); err != nil {
			t.Fatalf("mkdir: %v", err)
		}
		if err := os.WriteFile(filepath.Join(sub, "Dockerfile"), []byte("FROM ubuntu:latest\n"), 0o644); err != nil {
			t.Fatalf("write Dockerfile: %v", err)
		}
	}

	mock := &ai.MockAnalyzer{
		Delay: 25 * time.Millisecond,
	}

	eng := New(config.Default())
	res, _, err := eng.Scan(context.Background(), root, Options{
		Concurrency: 9, // Layer 1 allows 9 workers
		// AIConcurrency omitted -> must enforce DefaultAIConcurrency (3)
		AIEnabled: true,
		Analyzer:  mock,
	})
	if err != nil {
		t.Fatalf("Scan failed: %v", err)
	}
	if res.Summary.TotalFilesScanned != 9 {
		t.Fatalf("TotalFilesScanned = %d, want 9", res.Summary.TotalFilesScanned)
	}
	if mock.CallCount() != 9 {
		t.Fatalf("AI CallCount = %d, want 9", mock.CallCount())
	}
	if peak := mock.MaxConcurrent(); peak > DefaultAIConcurrency {
		t.Fatalf("AI peak concurrency = %d, exceeded DefaultAIConcurrency (%d)", peak, DefaultAIConcurrency)
	}
}
