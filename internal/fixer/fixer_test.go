package fixer

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/rajendra912/cloudguard/internal/models"
)

func TestFixerMultiPatchBottomUpAndAutoApprove(t *testing.T) {
	dir := t.TempDir()
	dfPath := filepath.Join(dir, "Dockerfile")
	orig := strings.Join([]string{
		"FROM ubuntu:latest",
		"ENV API_SECRET=hardcoded123",
		"ADD app.conf /etc/app/app.conf",
		"CMD [\"app\"]",
	}, "\n") + "\n"
	if err := os.WriteFile(dfPath, []byte(orig), 0o644); err != nil {
		t.Fatalf("write Dockerfile: %v", err)
	}

	// Patch 1 expands line 1 into 2 lines; Patch 2 deletes line 2; Patch 3 edits line 3.
	// Only bottom-up application preserves line numbers accurately!
	res := &models.ScanResult{
		Findings: []models.Finding{
			{
				RuleID:    "CG-DKR-001",
				Title:     "Pin Base Image",
				Severity:  models.SeverityMedium,
				FilePath:  dfPath,
				StartLine: 1,
				Patch: &models.Patch{
					StartLine:   1,
					EndLine:     1,
					Original:    "FROM ubuntu:latest",
					Replacement: "# pinned base\nFROM ubuntu:24.04",
				},
			},
			{
				RuleID:    "CG-DKR-003",
				Title:     "Remove Hardcoded Secret",
				Severity:  models.SeverityCritical,
				FilePath:  dfPath,
				StartLine: 2,
				Patch: &models.Patch{
					StartLine:   2,
					EndLine:     2,
					Original:    "ENV API_SECRET=hardcoded123",
					Replacement: "",
				},
			},
			{
				RuleID:    "CG-DKR-004",
				Title:     "Use COPY instead of ADD",
				Severity:  models.SeverityLow,
				FilePath:  dfPath,
				StartLine: 3,
				Patch: &models.Patch{
					StartLine:   3,
					EndLine:     3,
					Original:    "ADD app.conf /etc/app/app.conf",
					Replacement: "COPY app.conf /etc/app/app.conf",
				},
			},
		},
	}

	var out, errOut bytes.Buffer
	fx := New(Options{
		AutoApprove: true,
		Color:       false,
		Out:         &out,
		ErrOut:      &errOut,
	})
	summary, err := fx.Apply(res)
	if err != nil {
		t.Fatalf("Apply failed: %v", err)
	}
	if summary.FilesModified != 1 || summary.PatchesApplied != 3 || summary.PatchesFailedAST != 0 {
		t.Fatalf("unexpected fix summary: %+v (stderr=%s)", summary, errOut.String())
	}
	if strings.Contains(out.String(), "\x1b[") {
		t.Error("expected zero ANSI escapes when Color=false")
	}

	gotBytes, err := os.ReadFile(dfPath)
	if err != nil {
		t.Fatalf("read patched Dockerfile: %v", err)
	}
	want := "# pinned base\nFROM ubuntu:24.04\nCOPY app.conf /etc/app/app.conf\nCMD [\"app\"]\n"
	if string(gotBytes) != want {
		t.Fatalf("patched content mismatch:\ngot:\n%s\nwant:\n%s", string(gotBytes), want)
	}
}

func TestFixerSkipsOverlappingPatchesPrioritizingSeverity(t *testing.T) {
	dir := t.TempDir()
	tfPath := filepath.Join(dir, "main.tf")
	orig := "resource \"aws_s3_bucket\" \"b\" {\n  acl = \"public-read\"\n}\n"
	if err := os.WriteFile(tfPath, []byte(orig), 0o644); err != nil {
		t.Fatalf("write main.tf: %v", err)
	}

	res := &models.ScanResult{
		Findings: []models.Finding{
			{
				RuleID:    "CG-AI-001",
				Title:     "Lower severity overlapping patch",
				Severity:  models.SeverityLow,
				FilePath:  tfPath,
				StartLine: 2,
				Patch: &models.Patch{
					StartLine:   1,
					EndLine:     3,
					Original:    strings.TrimSuffix(orig, "\n"),
					Replacement: "resource \"aws_s3_bucket\" \"b\" {\n  acl = \"authenticated-read\"\n}",
				},
			},
			{
				RuleID:    "CG-TF-002",
				Title:     "Critical public bucket fix",
				Severity:  models.SeverityCritical,
				FilePath:  tfPath,
				StartLine: 2,
				Patch: &models.Patch{
					StartLine:   2,
					EndLine:     2,
					Original:    "  acl = \"public-read\"",
					Replacement: "  acl = \"private\"",
				},
			},
		},
	}

	var out, errOut bytes.Buffer
	fx := New(Options{AutoApprove: true, Out: &out, ErrOut: &errOut})
	summary, err := fx.Apply(res)
	if err != nil {
		t.Fatalf("Apply failed: %v", err)
	}
	if summary.OverlapsSkipped != 1 || summary.PatchesApplied != 1 {
		t.Fatalf("expected 1 overlap skipped and 1 applied, got %+v", summary)
	}

	gotBytes, _ := os.ReadFile(tfPath)
	if !strings.Contains(string(gotBytes), `acl = "private"`) {
		t.Fatalf("expected CRITICAL patch to win overlap, got:\n%s", string(gotBytes))
	}
}

func TestFixerInMemoryASTReParseRejectsSyntaxBreakingPatches(t *testing.T) {
	cases := []struct {
		name     string
		filename string
		original string
		badPatch *models.Patch
	}{
		{
			name:     "Dockerfile missing FROM after bad patch",
			filename: "Dockerfile",
			original: "FROM ubuntu:latest\nRUN echo hi\n",
			badPatch: &models.Patch{StartLine: 1, EndLine: 1, Original: "FROM ubuntu:latest", Replacement: ""},
		},
		{
			name:     "Docker Compose invalid YAML syntax after bad patch",
			filename: "docker-compose.yml",
			original: "services:\n  app:\n    image: nginx:latest\n",
			badPatch: &models.Patch{StartLine: 3, EndLine: 3, Original: "    image: nginx:latest", Replacement: "\t  image: [unclosed"},
		},
		{
			name:     "Terraform invalid HCL syntax after bad patch",
			filename: "main.tf",
			original: "resource \"aws_s3_bucket\" \"b\" {\n  acl = \"public-read\"\n}\n",
			badPatch: &models.Patch{StartLine: 3, EndLine: 3, Original: "}", Replacement: "# accidentally deleted closing brace"},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			dir := t.TempDir()
			fp := filepath.Join(dir, tc.filename)
			if err := os.WriteFile(fp, []byte(tc.original), 0o644); err != nil {
				t.Fatalf("write fixture: %v", err)
			}

			res := &models.ScanResult{
				Findings: []models.Finding{
					{
						RuleID:    "CG-AI-BAD",
						Title:     "Broken AI patch",
						Severity:  models.SeverityHigh,
						FilePath:  fp,
						StartLine: tc.badPatch.StartLine,
						Patch:     tc.badPatch,
					},
				},
			}

			var out, errOut bytes.Buffer
			fx := New(Options{AutoApprove: true, Out: &out, ErrOut: &errOut})
			summary, err := fx.Apply(res)
			if err != nil {
				t.Fatalf("Apply returned fatal error instead of safe abort: %v", err)
			}
			if summary.FilesModified != 0 || summary.PatchesFailedAST != 1 {
				t.Fatalf("expected 0 files modified and 1 AST failure, got %+v", summary)
			}

			after, _ := os.ReadFile(fp)
			if string(after) != tc.original {
				t.Fatalf("original file was corrupted despite AST validation failure!\ngot:\n%s", string(after))
			}
		})
	}
}

func TestFixerInteractivePromptsAndEOF(t *testing.T) {
	setupTwoFiles := func(t *testing.T) (string, string, *models.ScanResult) {
		t.Helper()
		dir := t.TempDir()
		f1 := filepath.Join(dir, "a.Dockerfile")
		f2 := filepath.Join(dir, "b.Dockerfile")
		orig := "FROM ubuntu:latest\nADD x /y\n"
		if err := os.WriteFile(f1, []byte(orig), 0o644); err != nil {
			t.Fatalf("write f1: %v", err)
		}
		if err := os.WriteFile(f2, []byte(orig), 0o644); err != nil {
			t.Fatalf("write f2: %v", err)
		}
		res := &models.ScanResult{
			Findings: []models.Finding{
				{
					RuleID: "CG-DKR-001", Severity: models.SeverityMedium, FilePath: f1, StartLine: 1,
					Patch: &models.Patch{StartLine: 1, EndLine: 1, Original: "FROM ubuntu:latest", Replacement: "FROM ubuntu:24.04"},
				},
				{
					RuleID: "CG-DKR-004", Severity: models.SeverityLow, FilePath: f1, StartLine: 2,
					Patch: &models.Patch{StartLine: 2, EndLine: 2, Original: "ADD x /y", Replacement: "COPY x /y"},
				},
				{
					RuleID: "CG-DKR-001", Severity: models.SeverityMedium, FilePath: f2, StartLine: 1,
					Patch: &models.Patch{StartLine: 1, EndLine: 1, Original: "FROM ubuntu:latest", Replacement: "FROM ubuntu:24.04"},
				},
			},
		}
		return f1, f2, res
	}

	t.Run("y then n then q", func(t *testing.T) {
		f1, f2, res := setupTwoFiles(t)
		var out, errOut bytes.Buffer
		fx := New(Options{In: strings.NewReader("y\nn\nq\n"), Out: &out, ErrOut: &errOut})
		s, err := fx.Apply(res)
		if err != nil {
			t.Fatalf("Apply failed: %v", err)
		}
		if s.FilesModified != 1 || s.PatchesApplied != 1 || s.PatchesSkipped != 1 || !s.Aborted {
			t.Fatalf("unexpected summary: %+v", s)
		}
		b1, _ := os.ReadFile(f1)
		if !strings.Contains(string(b1), "FROM ubuntu:24.04") || !strings.Contains(string(b1), "ADD x /y") {
			t.Errorf("f1 mismatch:\n%s", string(b1))
		}
		b2, _ := os.ReadFile(f2)
		if !strings.Contains(string(b2), "FROM ubuntu:latest") {
			t.Errorf("f2 should remain untouched after quit:\n%s", string(b2))
		}
	})

	t.Run("a applies all remaining patches across files", func(t *testing.T) {
		f1, f2, res := setupTwoFiles(t)
		var out, errOut bytes.Buffer
		fx := New(Options{In: strings.NewReader("a\n"), Out: &out, ErrOut: &errOut})
		s, err := fx.Apply(res)
		if err != nil {
			t.Fatalf("Apply failed: %v", err)
		}
		if s.FilesModified != 2 || s.PatchesApplied != 3 {
			t.Fatalf("expected 2 files modified and 3 patches applied, got %+v", s)
		}
		b1, _ := os.ReadFile(f1)
		b2, _ := os.ReadFile(f2)
		if !strings.Contains(string(b1), "COPY x /y") || !strings.Contains(string(b2), "FROM ubuntu:24.04") {
			t.Errorf("unexpected contents:\nf1:\n%s\nf2:\n%s", string(b1), string(b2))
		}
	})

	t.Run("non-interactive EOF aborts safely without hanging", func(t *testing.T) {
		f1, _, res := setupTwoFiles(t)
		var out, errOut bytes.Buffer
		fx := New(Options{In: strings.NewReader(""), Out: &out, ErrOut: &errOut})
		s, err := fx.Apply(res)
		if err != nil {
			t.Fatalf("Apply failed on EOF: %v", err)
		}
		if !s.Aborted || s.FilesModified != 0 || s.PatchesApplied != 0 {
			t.Fatalf("expected clean abort on EOF, got %+v", s)
		}
		b1, _ := os.ReadFile(f1)
		if !strings.Contains(string(b1), "FROM ubuntu:latest") {
			t.Errorf("f1 should remain untouched on EOF")
		}
	})
}

func TestRenderUnifiedDiffColorToggle(t *testing.T) {
	p := &models.Patch{StartLine: 1, EndLine: 1, Original: "FROM ubuntu:latest", Replacement: "FROM ubuntu:24.04"}
	plain := RenderUnifiedDiff("Dockerfile", p, false)
	if strings.Contains(plain, "\x1b[") || !strings.Contains(plain, "-FROM ubuntu:latest") || !strings.Contains(plain, "+FROM ubuntu:24.04") {
		t.Errorf("unexpected plain diff:\n%s", plain)
	}
	colored := RenderUnifiedDiff("Dockerfile", p, true)
	if !strings.Contains(colored, "\x1b[") {
		t.Error("expected ANSI color codes in colored diff")
	}
}
