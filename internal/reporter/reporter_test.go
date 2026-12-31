package reporter

import (
	"bytes"
	"encoding/json"
	"strings"
	"testing"

	"github.com/rajendra912/cloudguard/internal/models"
)

func sampleScanResult() *models.ScanResult {
	return &models.ScanResult{
		Findings: []models.Finding{
			{
				RuleID:      "CG-DKR-003",
				Title:       "Hardcoded Secret in ENV/ARG",
				Severity:    models.SeverityCritical,
				Category:    models.CategorySecurity,
				FilePath:    `.\testdata\vulnerable\Dockerfile`,
				StartLine:   3,
				EndLine:     3,
				CodeSnippet: `RUN apt-get update && apt-get install -y curl > /dev/null`,
				Message:     "Hardcoded credential detected.",
				Remediation: "Inject secret at runtime.",
				Source:      models.SourceStatic,
				Patch:       &models.Patch{StartLine: 3, EndLine: 3, Original: "ENV A=1", Replacement: ""},
			},
			{
				RuleID:      "CG-TF-003",
				Title:       "Unencrypted Database or Storage",
				Severity:    models.SeverityHigh,
				Category:    models.CategorySecurity,
				FilePath:    "./testdata/vulnerable/main.tf",
				StartLine:   26,
				EndLine:     26,
				CodeSnippet: `encrypted = false`,
				Message:     "EBS volume is unencrypted.",
				Remediation: "Set encrypted = true.",
				Source:      models.SourceStatic,
			},
			{
				RuleID:                    "CG-TF-004",
				Title:                     "Oversized Non-Production Instance",
				Severity:                  models.SeverityMedium,
				Category:                  models.CategoryCost,
				FilePath:                  "./testdata/vulnerable/main.tf",
				StartLine:                 31,
				EndLine:                   31,
				CodeSnippet:               `instance_type = "m5.2xlarge"`,
				Message:                   "Oversized dev EC2 instance.",
				Remediation:               "Downsize to t3.medium.",
				EstimatedMonthlySavingUSD: 240.50,
				Source:                    models.SourceStatic,
			},
			{
				RuleID:                    "CG-AI-001",
				Title:                     "Missing IMDSv2 Enforcement",
				Severity:                  models.SeverityLow,
				Category:                  models.CategorySecurity,
				FilePath:                  "./testdata/vulnerable/main.tf",
				StartLine:                 29,
				EndLine:                   35,
				CodeSnippet:               `resource "aws_instance" "dev_worker" {`,
				Message:                   "Instance allows IMDSv1 requests.",
				Remediation:               "Require IMDSv2 via metadata_options.",
				EstimatedMonthlySavingUSD: 0,
				Source:                    models.SourceAI,
			},
		},
		Summary: models.ScanSummary{
			TotalFilesScanned: 2,
			TotalFindings:     4,
			BySeverity: map[string]int{
				"CRITICAL": 1,
				"HIGH":     1,
				"MEDIUM":   1,
				"LOW":      1,
			},
			HealthScore:             49,
			TotalEstimatedSavingUSD: 240.50,
			DurationMs:              42,
			AIEnabled:               true,
			AIProviders:             []string{"gemini", "ollama"},
		},
	}
}

func TestTableReporterColorAndNoColor(t *testing.T) {
	res := sampleScanResult()

	t.Run("non-TTY / Color=false emits zero ANSI escape codes", func(t *testing.T) {
		rep, err := New("table", Options{Color: false})
		if err != nil {
			t.Fatalf("New(table) failed: %v", err)
		}
		var buf bytes.Buffer
		if err := rep.Write(&buf, res); err != nil {
			t.Fatalf("Write failed: %v", err)
		}
		out := buf.String()
		if strings.Contains(out, "\x1b[") {
			t.Fatalf("expected zero ANSI escape sequences, got:\n%q", out)
		}
		for _, want := range []string{
			"CG-DKR-003",
			"CG-AI-001",
			"49/100",
			"enabled (gemini, ollama)",
			"$240.50/month",
			"42ms",
			"patch available",
		} {
			if !strings.Contains(out, want) {
				t.Errorf("table output missing %q:\n%s", want, out)
			}
		}
	})

	t.Run("Color=true emits ANSI styling", func(t *testing.T) {
		rep, err := New("table", Options{Color: true})
		if err != nil {
			t.Fatalf("New(table) failed: %v", err)
		}
		var buf bytes.Buffer
		if err := rep.Write(&buf, res); err != nil {
			t.Fatalf("Write failed: %v", err)
		}
		if !strings.Contains(buf.String(), "\x1b[") {
			t.Error("expected ANSI escape sequences when Color=true")
		}
	})

	t.Run("ShouldUseColor respects non-TTY, file output, and NO_COLOR", func(t *testing.T) {
		var buf bytes.Buffer
		if ShouldUseColor(&buf, false) {
			t.Error("expected ShouldUseColor == false for bytes.Buffer")
		}
		if ShouldUseColor(&buf, true) {
			t.Error("expected ShouldUseColor == false for file output")
		}
		t.Setenv("NO_COLOR", "1")
		if ShouldUseColor(&buf, false) {
			t.Error("expected ShouldUseColor == false when NO_COLOR=1")
		}
	})
}

func TestJSONReporterUnescapedHTMLAndStructure(t *testing.T) {
	rep, err := New("json", Options{})
	if err != nil {
		t.Fatalf("New(json) failed: %v", err)
	}
	var buf bytes.Buffer
	if err := rep.Write(&buf, sampleScanResult()); err != nil {
		t.Fatalf("Write failed: %v", err)
	}

	raw := buf.String()
	// SetEscapeHTML(false) must preserve && and > instead of \u0026 / \u003e.
	if strings.Contains(raw, `\u0026`) || strings.Contains(raw, `\u003e`) {
		t.Fatalf("JSON output unexpectedly HTML-escaped operators:\n%s", raw)
	}
	if !strings.Contains(raw, `&& apt-get install -y curl > /dev/null`) {
		t.Errorf("expected unescaped snippet in JSON output:\n%s", raw)
	}

	var decoded models.ScanResult
	if err := json.Unmarshal([]byte(raw), &decoded); err != nil {
		t.Fatalf("invalid JSON output: %v", err)
	}
	if len(decoded.Summary.AIProviders) != 2 || decoded.Summary.AIProviders[0] != "gemini" {
		t.Errorf("unexpected AIProviders round-trip: %v", decoded.Summary.AIProviders)
	}
	if decoded.Summary.DurationMs != 42 {
		t.Errorf("DurationMs = %d, want 42", decoded.Summary.DurationMs)
	}
}

func TestMarkdownReporterPRFormat(t *testing.T) {
	rep, err := New("markdown", Options{})
	if err != nil {
		t.Fatalf("New(markdown) failed: %v", err)
	}
	var buf bytes.Buffer
	if err := rep.Write(&buf, sampleScanResult()); err != nil {
		t.Fatalf("Write failed: %v", err)
	}
	out := buf.String()

	for _, want := range []string{
		"## CloudGuard IaC Audit Report",
		"**Health Score**",
		"49/100",
		"enabled (gemini, ollama)",
		"$240.50/month",
		"<details>",
		"<summary>",
		"</details>",
		"```hcl",
		"```dockerfile",
		"CG-AI-001",
	} {
		if !strings.Contains(out, want) {
			t.Errorf("markdown output missing %q:\n%s", want, out)
		}
	}
}

func TestSARIFReporterV210Compliance(t *testing.T) {
	rep, err := New("sarif", Options{Version: "v0.4.0"})
	if err != nil {
		t.Fatalf("New(sarif) failed: %v", err)
	}
	var buf bytes.Buffer
	if err := rep.Write(&buf, sampleScanResult()); err != nil {
		t.Fatalf("Write failed: %v", err)
	}

	var doc sarifLog
	if err := json.Unmarshal(buf.Bytes(), &doc); err != nil {
		t.Fatalf("SARIF output is not valid JSON: %v", err)
	}
	if doc.Version != "2.1.0" {
		t.Errorf("SARIF version = %q, want 2.1.0", doc.Version)
	}
	if doc.Schema != sarifSchemaURI {
		t.Errorf("SARIF $schema = %q, want %q", doc.Schema, sarifSchemaURI)
	}
	if len(doc.Runs) != 1 {
		t.Fatalf("expected 1 SARIF run, got %d", len(doc.Runs))
	}

	run := doc.Runs[0]
	if run.Tool.Driver.Name != "CloudGuard" || run.Tool.Driver.Version != "v0.4.0" {
		t.Errorf("unexpected SARIF driver metadata: %+v", run.Tool.Driver)
	}

	// All 4 unique rule IDs (including dynamic Layer 2 CG-AI-001) must be registered in driver.rules.
	ruleIDs := make(map[string]int)
	for i, r := range run.Tool.Driver.Rules {
		ruleIDs[r.ID] = i
	}
	for _, wantID := range []string{"CG-AI-001", "CG-DKR-003", "CG-TF-003", "CG-TF-004"} {
		if _, ok := ruleIDs[wantID]; !ok {
			t.Errorf("SARIF driver.rules missing required rule %q (got=%v)", wantID, ruleIDs)
		}
	}

	if len(run.Results) != 4 {
		t.Fatalf("expected 4 SARIF results, got %d", len(run.Results))
	}

	wantLevels := map[string]string{
		"CG-DKR-003": "error",   // CRITICAL
		"CG-TF-003":  "error",   // HIGH
		"CG-TF-004":  "warning", // MEDIUM
		"CG-AI-001":  "note",    // LOW
	}
	for _, res := range run.Results {
		if wantLvl := wantLevels[res.RuleID]; res.Level != wantLvl {
			t.Errorf("SARIF level for %s = %q, want %q", res.RuleID, res.Level, wantLvl)
		}
		if res.RuleIndex != ruleIDs[res.RuleID] {
			t.Errorf("SARIF ruleIndex mismatch for %s: got %d, want %d", res.RuleID, res.RuleIndex, ruleIDs[res.RuleID])
		}
		loc := res.Locations[0].PhysicalLocation
		uri := loc.ArtifactLocation.URI
		if strings.Contains(uri, `\`) || strings.HasPrefix(uri, "./") || strings.HasPrefix(uri, "/") {
			t.Errorf("SARIF URI not normalized: %q", uri)
		}
		if loc.Region.StartLine < 1 || loc.Region.EndLine < loc.Region.StartLine {
			t.Errorf("invalid SARIF region: %+v", loc.Region)
		}
	}
}

func TestNewReporterInvalidFormat(t *testing.T) {
	if _, err := New("xml", Options{}); err == nil {
		t.Fatal("expected error for unsupported format xml")
	}
}

func TestCodeFenceLangCrossPlatformPaths(t *testing.T) {
	tests := []struct {
		path string
		want string
	}{
		{path: `.\testdata\vulnerable\Dockerfile`, want: "dockerfile"},
		{path: `services\api\prod.Dockerfile`, want: "dockerfile"},
		{path: `.\deploy\docker-compose.yml`, want: "yaml"},
		{path: `infra\aws\main.tf`, want: "hcl"},
		{path: "testdata/secure/Dockerfile", want: "dockerfile"},
	}
	for _, tc := range tests {
		if got := codeFenceLang(tc.path); got != tc.want {
			t.Errorf("codeFenceLang(%q) = %q, want %q", tc.path, got, tc.want)
		}
	}
}
