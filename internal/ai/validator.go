package ai

import (
	"errors"
	"fmt"
	"strings"

	"github.com/rajendra912/cloudguard/internal/models"
	"github.com/rajendra912/cloudguard/internal/parser"
)

// ValidatePatch checks that an AI-generated code patch has valid line bounds,
// never injects [REDACTED_SECRET] into Replacement, makes an actual change, and
// aligns with either the raw or secret-redacted lines of the target file.
// It returns a normalized defensive copy of the patch when valid.
func ValidatePatch(patch *models.Patch, rawLines []string, redactedLines []string) (*models.Patch, error) {
	if patch == nil {
		return nil, errors.New("patch is nil")
	}
	if len(rawLines) == 0 {
		return nil, errors.New("cannot validate patch against empty file")
	}
	if patch.StartLine < 1 || patch.EndLine < patch.StartLine || patch.EndLine > len(rawLines) {
		return nil, fmt.Errorf(
			"patch line range %d-%d out of bounds (file has %d lines)",
			patch.StartLine,
			patch.EndLine,
			len(rawLines),
		)
	}

	replacement := normalizeNewlines(patch.Replacement)
	if strings.Contains(replacement, RedactedPlaceholder) {
		return nil, fmt.Errorf("patch replacement must not contain %s placeholder", RedactedPlaceholder)
	}

	actualRaw := strings.Join(rawLines[patch.StartLine-1:patch.EndLine], "\n")
	actualRedacted := actualRaw
	if patch.EndLine <= len(redactedLines) {
		actualRedacted = strings.Join(redactedLines[patch.StartLine-1:patch.EndLine], "\n")
	}

	origNorm := normalizeForComparison(patch.Original)
	if origNorm != "" {
		rawNorm := normalizeForComparison(actualRaw)
		redactedNorm := normalizeForComparison(actualRedacted)
		if origNorm != rawNorm && origNorm != redactedNorm {
			return nil, fmt.Errorf(
				"patch original text does not match file lines %d-%d",
				patch.StartLine,
				patch.EndLine,
			)
		}
	}

	if normalizeForComparison(actualRaw) == normalizeForComparison(replacement) {
		return nil, errors.New("patch replacement is identical to original lines")
	}

	return &models.Patch{
		StartLine:   patch.StartLine,
		EndLine:     patch.EndLine,
		Original:    actualRaw,
		Replacement: replacement,
	}, nil
}

// ValidateExtraFinding sanitizes and bounds-checks a contextual finding produced by Layer 2 AI.
// If the finding's Patch is invalid, the Patch is stripped (with a warning reason) while keeping
// the valid finding intact.
func ValidateExtraFinding(f models.Finding, filePath string, rawLines []string, redactedLines []string) (models.Finding, string, bool) {
	if len(rawLines) == 0 {
		return models.Finding{}, "", false
	}

	sev, err := models.ParseSeverity(string(f.Severity))
	if err != nil {
		return models.Finding{}, "", false
	}
	cat := models.Category(strings.ToLower(strings.TrimSpace(string(f.Category))))
	if !cat.IsValid() {
		return models.Finding{}, "", false
	}

	if f.StartLine < 1 || f.StartLine > len(rawLines) {
		return models.Finding{}, "", false
	}
	endLine := f.EndLine
	if endLine < f.StartLine {
		endLine = f.StartLine
	}
	if endLine > len(rawLines) {
		endLine = len(rawLines)
	}

	title := strings.TrimSpace(f.Title)
	message := strings.TrimSpace(f.Message)
	if title == "" || message == "" {
		return models.Finding{}, "", false
	}

	ruleID := strings.ToUpper(strings.TrimSpace(f.RuleID))
	if ruleID == "" {
		ruleID = "CG-AI-001"
	}

	saving := f.EstimatedMonthlySavingUSD
	if saving < 0 {
		saving = 0
	}

	snippet := strings.TrimSpace(f.CodeSnippet)
	if snippet == "" || strings.Contains(snippet, RedactedPlaceholder) {
		snippet = parser.Snippet(rawLines, f.StartLine, endLine)
	}

	var patchWarning string
	var validPatch *models.Patch
	if f.Patch != nil {
		vp, pErr := ValidatePatch(f.Patch, rawLines, redactedLines)
		if pErr != nil {
			patchWarning = fmt.Sprintf("discarded invalid AI patch for %s (line %d): %v", ruleID, f.StartLine, pErr)
		} else {
			validPatch = vp
		}
	}

	return models.Finding{
		RuleID:                    ruleID,
		Title:                     title,
		Severity:                  sev,
		Category:                  cat,
		FilePath:                  filePath,
		StartLine:                 f.StartLine,
		EndLine:                   endLine,
		CodeSnippet:               snippet,
		Message:                   message,
		Remediation:               strings.TrimSpace(f.Remediation),
		EstimatedMonthlySavingUSD: saving,
		Source:                    models.SourceAI,
		Patch:                     validPatch,
	}, patchWarning, true
}

func normalizeNewlines(s string) string {
	s = strings.ReplaceAll(s, "\r\n", "\n")
	return strings.ReplaceAll(s, "\r", "\n")
}

func normalizeForComparison(s string) string {
	norm := normalizeNewlines(s)
	lines := strings.Split(norm, "\n")
	for i, l := range lines {
		lines[i] = strings.TrimSpace(l)
	}
	return strings.TrimSpace(strings.Join(lines, "\n"))
}
