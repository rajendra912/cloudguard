package ai

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"

	"github.com/rajendra912/cloudguard/internal/models"
)

// RedactedPlaceholder is the canonical marker replacing sensitive literals before sending code to AI.
const RedactedPlaceholder = "[REDACTED_SECRET]"

// AnalysisRequest contains the secret-redacted IaC file content and Layer 1 static findings
// sent to a Layer 2 Analyzer.
type AnalysisRequest struct {
	FilePath        string           `json:"file_path"`
	TargetType      string           `json:"target_type"` // "dockerfile" | "compose" | "terraform"
	RedactedContent string           `json:"redacted_content"`
	StaticFindings  []models.Finding `json:"static_findings"` // CodeSnippet already redacted
}

// FindingEnrichment enhances an existing Layer 1 finding with contextual risk explanation,
// estimated monthly cloud cost savings (USD), and an optional code patch.
type FindingEnrichment struct {
	RuleID                    string        `json:"rule_id"`
	StartLine                 int           `json:"start_line"`
	Message                   string        `json:"message,omitempty"`
	Remediation               string        `json:"remediation,omitempty"`
	EstimatedMonthlySavingUSD float64       `json:"estimated_monthly_saving_usd,omitempty"`
	Patch                     *models.Patch `json:"patch,omitempty"`
}

// AnalysisResponse is the structured output returned by a Layer 2 Analyzer.
type AnalysisResponse struct {
	Enrichments   []FindingEnrichment `json:"enrichments"`
	ExtraFindings []models.Finding    `json:"extra_findings"`
	// Provider records which logical provider produced this response (metadata only; not serialized).
	Provider string `json:"-"`
}

// Analyzer defines the Layer 2 contextual analysis and auto-fix patch generation contract.
type Analyzer interface {
	Analyze(ctx context.Context, req AnalysisRequest) (*AnalysisResponse, error)
}

// StatusError represents an HTTP/API error with a status code so retry logic can classify
// transient failures (429/503) versus fatal client errors (401/403).
type StatusError struct {
	StatusCode int
	Message    string
}

func (e *StatusError) Error() string {
	return fmt.Sprintf("api status %d: %s", e.StatusCode, e.Message)
}

// ParseAnalysisResponse parses and validates a JSON response string into an AnalysisResponse.
func ParseAnalysisResponse(rawJSON string) (*AnalysisResponse, error) {
	trimmed := strings.TrimSpace(rawJSON)
	if trimmed == "" {
		return nil, errors.New("empty AI response payload")
	}

	// Defensive cleanup in case a model ever wraps JSON in markdown fences despite response_mime_type.
	if strings.HasPrefix(trimmed, "```") {
		trimmed = stripCodeFence(trimmed)
	}

	var resp AnalysisResponse
	if err := json.Unmarshal([]byte(trimmed), &resp); err != nil {
		return nil, fmt.Errorf("unmarshal AI analysis JSON: %w", err)
	}
	if resp.Enrichments == nil {
		resp.Enrichments = []FindingEnrichment{}
	}
	if resp.ExtraFindings == nil {
		resp.ExtraFindings = []models.Finding{}
	}
	return &resp, nil
}

func stripCodeFence(s string) string {
	lines := strings.Split(s, "\n")
	if len(lines) < 2 {
		return s
	}
	if strings.HasPrefix(strings.TrimSpace(lines[0]), "```") {
		lines = lines[1:]
	}
	if len(lines) > 0 && strings.TrimSpace(lines[len(lines)-1]) == "```" {
		lines = lines[:len(lines)-1]
	}
	return strings.TrimSpace(strings.Join(lines, "\n"))
}
