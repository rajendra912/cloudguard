package engine

import (
	"context"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"

	"github.com/rajendra912/cloudguard/internal/config"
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
