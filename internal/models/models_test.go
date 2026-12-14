package models

import (
	"encoding/json"
	"strings"
	"testing"
)

func TestExitCodesContract(t *testing.T) {
	if ExitCodeOK != 0 || ExitCodeViolation != 1 || ExitCodeError != 2 {
		t.Fatalf("unexpected exit codes: OK=%d Violation=%d Error=%d", ExitCodeOK, ExitCodeViolation, ExitCodeError)
	}
}

func TestSeverityOrderingAndComparison(t *testing.T) {
	ordered := AllSeverities()
	if len(ordered) != 4 {
		t.Fatalf("expected 4 severities, got %d", len(ordered))
	}

	// Verify strict descending order: CRITICAL > HIGH > MEDIUM > LOW.
	for i := 0; i < len(ordered); i++ {
		if !ordered[i].IsValid() {
			t.Errorf("expected %q to be valid", ordered[i])
		}
		if !ordered[i].IsValidFailOn() {
			t.Errorf("expected %q to be a valid fail_on policy", ordered[i])
		}
		if ordered[i].Compare(ordered[i]) != 0 {
			t.Errorf("expected %s.Compare(%s) == 0", ordered[i], ordered[i])
		}
		if !ordered[i].AtLeast(ordered[i]) {
			t.Errorf("expected %s.AtLeast(%s) == true", ordered[i], ordered[i])
		}
		for j := i + 1; j < len(ordered); j++ {
			high, low := ordered[i], ordered[j]
			if !high.GreaterThan(low) {
				t.Errorf("expected %s > %s", high, low)
			}
			if !low.LessThan(high) {
				t.Errorf("expected %s < %s", low, high)
			}
			if CompareSeverity(high, low) != 1 {
				t.Errorf("expected CompareSeverity(%s, %s) == 1, got %d", high, low, CompareSeverity(high, low))
			}
			if CompareSeverity(low, high) != -1 {
				t.Errorf("expected CompareSeverity(%s, %s) == -1, got %d", low, high, CompareSeverity(low, high))
			}
			if !high.AtLeast(low) {
				t.Errorf("expected %s.AtLeast(%s) == true", high, low)
			}
			if low.AtLeast(high) {
				t.Errorf("expected %s.AtLeast(%s) == false", low, high)
			}
		}
	}
}

func TestSeverityNoneAndInvalidCases(t *testing.T) {
	// NONE is valid ONLY for fail_on, never for Finding.Severity.
	if SeverityNone.IsValid() {
		t.Error("SeverityNone must NOT be valid as a Finding.Severity")
	}
	if !SeverityNone.IsValidFailOn() {
		t.Error("SeverityNone MUST be valid as a fail_on policy")
	}
	if SeverityNone.Rank() != 0 {
		t.Errorf("expected SeverityNone rank 0, got %d", SeverityNone.Rank())
	}
	if SeverityCritical.AtLeast(SeverityNone) {
		t.Error("CRITICAL finding must NOT trigger threshold NONE")
	}
	if SeverityNone.AtLeast(SeverityLow) || SeverityNone.AtLeast(SeverityNone) {
		t.Error("SeverityNone must never satisfy AtLeast")
	}

	invalid := Severity("UNKNOWN")
	if invalid.IsValid() || invalid.IsValidFailOn() {
		t.Errorf("expected %q to be invalid", invalid)
	}
	if invalid.Rank() != 0 {
		t.Errorf("expected invalid severity rank 0, got %d", invalid.Rank())
	}
	if invalid.AtLeast(SeverityLow) || SeverityCritical.AtLeast(invalid) || invalid.AtLeast(invalid) {
		t.Error("invalid severity must never satisfy AtLeast")
	}
	if !SeverityLow.GreaterThan(invalid) {
		t.Error("LOW should rank higher than invalid severity")
	}
}

func TestParseSeverity(t *testing.T) {
	tests := []struct {
		name    string
		input   string
		want    Severity
		wantErr bool
	}{
		{name: "exact uppercase", input: "CRITICAL", want: SeverityCritical},
		{name: "lowercase", input: "high", want: SeverityHigh},
		{name: "mixed with spaces", input: "  MeDiUm \t", want: SeverityMedium},
		{name: "low", input: "low", want: SeverityLow},
		{name: "rejects NONE for finding severity", input: "NONE", wantErr: true},
		{name: "empty", input: "", wantErr: true},
		{name: "unknown", input: "INFO", wantErr: true},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			got, err := ParseSeverity(tc.input)
			if tc.wantErr {
				if err == nil {
					t.Fatalf("expected error for %q, got %q", tc.input, got)
				}
				return
			}
			if err != nil {
				t.Fatalf("unexpected error for %q: %v", tc.input, err)
			}
			if got != tc.want {
				t.Fatalf("ParseSeverity(%q) = %q, want %q", tc.input, got, tc.want)
			}
		})
	}
}

func TestParseFailOn(t *testing.T) {
	tests := []struct {
		name    string
		input   string
		want    Severity
		wantErr bool
	}{
		{name: "critical", input: "CRITICAL", want: SeverityCritical},
		{name: "high with spaces", input: " high ", want: SeverityHigh},
		{name: "medium", input: "medium", want: SeverityMedium},
		{name: "low", input: "LOW", want: SeverityLow},
		{name: "none uppercase", input: "NONE", want: SeverityNone},
		{name: "none lowercase with spaces", input: "  none\t", want: SeverityNone},
		{name: "empty", input: "", wantErr: true},
		{name: "unknown", input: "WARN", wantErr: true},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			got, err := ParseFailOn(tc.input)
			if tc.wantErr {
				if err == nil {
					t.Fatalf("expected error for %q, got %q", tc.input, got)
				}
				return
			}
			if err != nil {
				t.Fatalf("unexpected error for %q: %v", tc.input, err)
			}
			if got != tc.want {
				t.Fatalf("ParseFailOn(%q) = %q, want %q", tc.input, got, tc.want)
			}
		})
	}
}

func TestCategoryAndSourceValidation(t *testing.T) {
	if !CategorySecurity.IsValid() || !CategoryCost.IsValid() {
		t.Error("expected security and cost categories to be valid")
	}
	if Category("performance").IsValid() {
		t.Error("expected unknown category to be invalid")
	}
	if !SourceStatic.IsValid() || !SourceAI.IsValid() {
		t.Error("expected static and ai sources to be valid")
	}
	if Source("manual").IsValid() {
		t.Error("expected unknown source to be invalid")
	}
}

func TestScanResultHasFindingsAtLeast(t *testing.T) {
	res := ScanResult{
		Findings: []Finding{
			{RuleID: "CG-DKR-004", Severity: SeverityLow},
			{RuleID: "CG-DKR-002", Severity: SeverityHigh},
			{RuleID: "CG-DKR-003", Severity: SeverityCritical},
		},
	}

	if !res.HasFindingsAtLeast(SeverityLow) {
		t.Error("expected HasFindingsAtLeast(LOW) == true")
	}
	if !res.HasFindingsAtLeast(SeverityMedium) {
		t.Error("expected HasFindingsAtLeast(MEDIUM) == true")
	}
	if !res.HasFindingsAtLeast(SeverityHigh) {
		t.Error("expected HasFindingsAtLeast(HIGH) == true")
	}
	if !res.HasFindingsAtLeast(SeverityCritical) {
		t.Error("expected HasFindingsAtLeast(CRITICAL) == true")
	}
	if res.HasFindingsAtLeast(SeverityNone) {
		t.Error("expected HasFindingsAtLeast(NONE) == false even with CRITICAL findings")
	}
	if res.HasFindingsAtLeast(Severity("INVALID")) {
		t.Error("expected HasFindingsAtLeast(INVALID) == false")
	}

	empty := ScanResult{}
	if empty.HasFindingsAtLeast(SeverityLow) {
		t.Error("expected empty ScanResult to return false")
	}
}

func TestScanResultJSONContractAndDurationMs(t *testing.T) {
	input := ScanResult{
		Findings: []Finding{
			{
				RuleID:                    "CG-TF-004",
				Title:                     "Oversized Non-Production Instance",
				Severity:                  SeverityMedium,
				Category:                  CategoryCost,
				FilePath:                  "main.tf",
				StartLine:                 10,
				EndLine:                   15,
				CodeSnippet:               `instance_type = "m5.2xlarge"`,
				Message:                   "Instance is oversized for dev environment.",
				Remediation:               "Downsize to t3.medium.",
				EstimatedMonthlySavingUSD: 240.5,
				Source:                    SourceAI,
				Patch: &Patch{
					StartLine:   12,
					EndLine:     12,
					Original:    `instance_type = "m5.2xlarge"`,
					Replacement: `instance_type = "t3.medium"`,
				},
			},
			{
				RuleID:      "CG-DKR-001",
				Title:       "Unpinned Base Image Tag",
				Severity:    SeverityMedium,
				Category:    CategorySecurity,
				FilePath:    "Dockerfile",
				StartLine:   1,
				EndLine:     1,
				CodeSnippet: "FROM ubuntu:latest",
				Message:     "Base image uses :latest.",
				Remediation: "Pin a specific digest or version tag.",
				Source:      SourceStatic,
			},
		},
		Summary: ScanSummary{
			TotalFilesScanned:       2,
			TotalFindings:           2,
			BySeverity:              map[string]int{"MEDIUM": 2},
			HealthScore:             75,
			TotalEstimatedSavingUSD: 240.5,
			DurationMs:              150,
			AIEnabled:               true,
		},
	}

	raw, err := json.Marshal(input)
	if err != nil {
		t.Fatalf("json.Marshal failed: %v", err)
	}

	// Verify DurationMs serializes cleanly as integer milliseconds under "duration_ms".
	if !strings.Contains(string(raw), `"duration_ms":150`) {
		t.Fatalf("expected JSON to contain \"duration_ms\":150, got: %s", string(raw))
	}

	var decodedMap map[string]any
	if err := json.Unmarshal(raw, &decodedMap); err != nil {
		t.Fatalf("json.Unmarshal to map failed: %v", err)
	}

	findingsSlice, ok := decodedMap["findings"].([]any)
	if !ok || len(findingsSlice) != 2 {
		t.Fatalf("expected 2 findings in JSON, got %#v", decodedMap["findings"])
	}
	second, _ := findingsSlice[1].(map[string]any)
	if _, exists := second["patch"]; exists {
		t.Error("expected nil patch to be omitted from JSON")
	}
	if _, exists := second["estimated_monthly_saving_usd"]; exists {
		t.Error("expected zero estimated_monthly_saving_usd to be omitted from JSON")
	}

	for _, key := range []string{
		`"rule_id"`,
		`"title"`,
		`"severity"`,
		`"category"`,
		`"file_path"`,
		`"start_line"`,
		`"end_line"`,
		`"code_snippet"`,
		`"message"`,
		`"remediation"`,
		`"estimated_monthly_saving_usd"`,
		`"source"`,
		`"patch"`,
		`"total_files_scanned"`,
		`"total_findings"`,
		`"by_severity"`,
		`"health_score"`,
		`"total_estimated_saving_usd"`,
		`"duration_ms"`,
		`"ai_enabled"`,
	} {
		if !strings.Contains(string(raw), key) {
			t.Errorf("expected JSON output to contain key %s", key)
		}
	}

	var roundTrip ScanResult
	if err := json.Unmarshal(raw, &roundTrip); err != nil {
		t.Fatalf("json.Unmarshal round-trip failed: %v", err)
	}
	if roundTrip.Summary.DurationMs != 150 {
		t.Fatalf("round-trip DurationMs = %d, want 150", roundTrip.Summary.DurationMs)
	}
	if roundTrip.Summary.HealthScore != input.Summary.HealthScore || len(roundTrip.Findings) != 2 {
		t.Fatalf("round-trip mismatch: got %+v", roundTrip)
	}
	if roundTrip.Findings[0].Patch == nil || roundTrip.Findings[0].Patch.Replacement != `instance_type = "t3.medium"` {
		t.Fatalf("round-trip patch mismatch: %+v", roundTrip.Findings[0].Patch)
	}
}
