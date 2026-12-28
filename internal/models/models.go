package models

// Exit codes defined by the CloudGuard CLI contract.
const (
	ExitCodeOK        = 0 // Scan succeeded with no findings at or above the fail-on threshold (or fail_on: NONE).
	ExitCodeViolation = 1 // Scan found one or more violations at or above the fail-on threshold.
	ExitCodeError     = 2 // Runtime, CLI flag, or configuration error.
)

// Severity represents the impact level of an audit finding or a fail-on policy threshold.
type Severity string

const (
	SeverityCritical Severity = "CRITICAL"
	SeverityHigh     Severity = "HIGH"
	SeverityMedium   Severity = "MEDIUM"
	SeverityLow      Severity = "LOW"
	// SeverityNone disables non-zero exit codes on findings.
	// It is valid ONLY for fail_on policies and MUST NOT be used on Finding.Severity.
	SeverityNone Severity = "NONE"
)

// Category classifies whether a finding is a security issue or a cost optimization opportunity.
type Category string

const (
	CategorySecurity Category = "security"
	CategoryCost     Category = "cost"
)

// IsValid reports whether c is a recognized finding category.
func (c Category) IsValid() bool {
	return c == CategorySecurity || c == CategoryCost
}

// Source indicates which analysis layer produced a finding.
type Source string

const (
	SourceStatic Source = "static"
	SourceAI     Source = "ai"
)

// IsValid reports whether s is a recognized finding source.
func (s Source) IsValid() bool {
	return s == SourceStatic || s == SourceAI
}

// Patch describes a line-scoped code replacement suggested to remediate a finding.
type Patch struct {
	StartLine   int    `json:"start_line"`
	EndLine     int    `json:"end_line"`
	Original    string `json:"original"`
	Replacement string `json:"replacement"`
}

// Finding represents a single security or cost issue detected in an IaC file.
type Finding struct {
	RuleID                    string   `json:"rule_id"`
	Title                     string   `json:"title"`
	Severity                  Severity `json:"severity"`
	Category                  Category `json:"category"`
	FilePath                  string   `json:"file_path"`
	StartLine                 int      `json:"start_line"`
	EndLine                   int      `json:"end_line"`
	CodeSnippet               string   `json:"code_snippet"`
	Message                   string   `json:"message"`
	Remediation               string   `json:"remediation"`
	EstimatedMonthlySavingUSD float64  `json:"estimated_monthly_saving_usd,omitempty"`
	Source                    Source   `json:"source"`
	Patch                     *Patch   `json:"patch,omitempty"`
}

// ScanSummary aggregates key statistics for a completed CloudGuard scan.
type ScanSummary struct {
	TotalFilesScanned       int            `json:"total_files_scanned"`
	TotalFindings           int            `json:"total_findings"`
	BySeverity              map[string]int `json:"by_severity"`
	HealthScore             int            `json:"health_score"` // 0 - 100
	TotalEstimatedSavingUSD float64        `json:"total_estimated_saving_usd"`
	DurationMs              int64          `json:"duration_ms"`
	AIEnabled               bool           `json:"ai_enabled"`
	AIProviders             []string       `json:"ai_providers,omitempty"`
}

// ScanResult is the top-level output contract produced by the CloudGuard engine.
type ScanResult struct {
	Findings []Finding   `json:"findings"`
	Summary  ScanSummary `json:"summary"`
}

// HasFindingsAtLeast reports whether any finding meets or exceeds the given severity threshold.
// If threshold is SeverityNone or invalid, it returns false.
func (r ScanResult) HasFindingsAtLeast(threshold Severity) bool {
	if threshold == SeverityNone || !threshold.IsValid() {
		return false
	}
	for _, f := range r.Findings {
		if f.Severity.AtLeast(threshold) {
			return true
		}
	}
	return false
}
