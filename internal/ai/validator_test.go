package ai

import (
	"strings"
	"testing"

	"github.com/rajendra912/cloudguard/internal/models"
)

func TestValidatePatch(t *testing.T) {
	rawLines := []string{
		"FROM ubuntu:latest",
		"ENV API_SECRET=real_secret_value_123",
		"ADD app.conf /etc/app/app.conf",
	}
	redactedLines := []string{
		"FROM ubuntu:latest",
		"ENV API_SECRET=[REDACTED_SECRET]",
		"ADD app.conf /etc/app/app.conf",
	}

	t.Run("accepts valid patch matching raw line", func(t *testing.T) {
		p, err := ValidatePatch(&models.Patch{
			StartLine:   1,
			EndLine:     1,
			Original:    "FROM ubuntu:latest",
			Replacement: "FROM ubuntu:24.04",
		}, rawLines, redactedLines)
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		if p.Replacement != "FROM ubuntu:24.04" || p.Original != "FROM ubuntu:latest" {
			t.Errorf("unexpected normalized patch: %+v", p)
		}
	})

	t.Run("accepts valid patch matching redacted line and normalizes Original to raw", func(t *testing.T) {
		p, err := ValidatePatch(&models.Patch{
			StartLine:   2,
			EndLine:     2,
			Original:    "ENV API_SECRET=[REDACTED_SECRET]",
			Replacement: "",
		}, rawLines, redactedLines)
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		if p.Original != rawLines[1] {
			t.Errorf("Original = %q, want raw line %q", p.Original, rawLines[1])
		}
	})

	t.Run("rejects patch containing [REDACTED_SECRET] in Replacement", func(t *testing.T) {
		_, err := ValidatePatch(&models.Patch{
			StartLine:   2,
			EndLine:     2,
			Original:    "ENV API_SECRET=[REDACTED_SECRET]",
			Replacement: "ENV API_SECRET=[REDACTED_SECRET]",
		}, rawLines, redactedLines)
		if err == nil || !strings.Contains(err.Error(), RedactedPlaceholder) {
			t.Fatalf("expected rejection for [REDACTED_SECRET] replacement, got: %v", err)
		}
	})

	t.Run("rejects out-of-bounds line ranges", func(t *testing.T) {
		cases := []*models.Patch{
			{StartLine: 0, EndLine: 1, Replacement: "x"},
			{StartLine: 2, EndLine: 1, Replacement: "x"},
			{StartLine: 1, EndLine: 99, Replacement: "x"},
		}
		for _, tc := range cases {
			if _, err := ValidatePatch(tc, rawLines, redactedLines); err == nil {
				t.Errorf("expected out-of-bounds error for %+v", tc)
			}
		}
	})

	t.Run("rejects mismatched original snippet", func(t *testing.T) {
		_, err := ValidatePatch(&models.Patch{
			StartLine:   3,
			EndLine:     3,
			Original:    "FROM ubuntu:latest",
			Replacement: "COPY app.conf /etc/app/app.conf",
		}, rawLines, redactedLines)
		if err == nil {
			t.Fatal("expected error for mismatched original line")
		}
	})

	t.Run("rejects no-op patch", func(t *testing.T) {
		_, err := ValidatePatch(&models.Patch{
			StartLine:   1,
			EndLine:     1,
			Original:    "FROM ubuntu:latest",
			Replacement: "FROM ubuntu:latest",
		}, rawLines, redactedLines)
		if err == nil {
			t.Fatal("expected error for no-op patch")
		}
	})
}

func TestValidateExtraFindingStripsInvalidPatchButKeepsFinding(t *testing.T) {
	rawLines := []string{
		`resource "aws_instance" "web" {`,
		`  instance_type = "m5.2xlarge"`,
		`}`,
	}

	got, warn, ok := ValidateExtraFinding(models.Finding{
		RuleID:                    "cg-ai-001",
		Title:                     "Missing IMDSv2 enforcement",
		Severity:                  models.SeverityHigh,
		Category:                  models.CategorySecurity,
		StartLine:                 1,
		EndLine:                   3,
		Message:                   "EC2 instance allows IMDSv1, increasing SSRF credential theft risk.",
		Remediation:               "Configure metadata_options with http_tokens = \"required\".",
		EstimatedMonthlySavingUSD: -10, // should be clamped to 0
		Patch: &models.Patch{
			StartLine:   1,
			EndLine:     99, // invalid out-of-bounds patch
			Replacement: "bad",
		},
	}, "main.tf", rawLines, rawLines)

	if !ok {
		t.Fatal("expected valid extra finding to be accepted")
	}
	if got.Source != models.SourceAI || got.RuleID != "CG-AI-001" {
		t.Errorf("unexpected finding metadata: %+v", got)
	}
	if got.EstimatedMonthlySavingUSD != 0 {
		t.Errorf("expected negative saving clamped to 0, got %v", got.EstimatedMonthlySavingUSD)
	}
	if got.Patch != nil {
		t.Errorf("expected invalid patch to be stripped, got %+v", got.Patch)
	}
	if warn == "" {
		t.Error("expected patch warning when stripping invalid patch")
	}

	// Reject out-of-bounds finding and NONE severity.
	if _, _, ok := ValidateExtraFinding(models.Finding{
		RuleID:    "CG-AI-002",
		Title:     "Bad line",
		Severity:  models.SeverityMedium,
		Category:  models.CategorySecurity,
		StartLine: 50,
		Message:   "Out of range",
	}, "main.tf", rawLines, rawLines); ok {
		t.Error("expected out-of-bounds extra finding to be rejected")
	}
	if _, _, ok := ValidateExtraFinding(models.Finding{
		RuleID:    "CG-AI-003",
		Title:     "Invalid severity",
		Severity:  models.SeverityNone,
		Category:  models.CategorySecurity,
		StartLine: 1,
		Message:   "NONE is invalid for Finding.Severity",
	}, "main.tf", rawLines, rawLines); ok {
		t.Error("expected extra finding with SeverityNone to be rejected")
	}
}
