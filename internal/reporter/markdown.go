package reporter

import (
	"fmt"
	"io"
	"path"
	"strings"

	"github.com/rajendra912/cloudguard/internal/models"
)

// MarkdownReporter renders a GitHub Pull Request-ready Markdown audit report.
type MarkdownReporter struct{}

// Write formats result into a summary table and collapsible <details> blocks per file.
func (r *MarkdownReporter) Write(w io.Writer, result *models.ScanResult) error {
	res := safeResult(result)
	s := res.Summary
	ew := &errWriter{w: w}

	crit := s.BySeverity[string(models.SeverityCritical)]
	high := s.BySeverity[string(models.SeverityHigh)]
	med := s.BySeverity[string(models.SeverityMedium)]
	low := s.BySeverity[string(models.SeverityLow)]

	ew.println("## CloudGuard IaC Audit Report")
	ew.println()
	ew.println("| Metric | Value |")
	ew.println("| :--- | :--- |")
	ew.printf("| **Health Score** | %s **%d/100** |\n", scoreEmoji(s.HealthScore), s.HealthScore)
	ew.printf("| **Files Scanned** | %d |\n", s.TotalFilesScanned)
	ew.printf("| **Total Findings** | %d (CRITICAL: %d, HIGH: %d, MEDIUM: %d, LOW: %d) |\n", s.TotalFindings, crit, high, med, low)
	ew.printf("| **AI Analysis** | %s |\n", escapeMDTableCell(formatAIStatus(s)))
	ew.printf("| **Est. Monthly Savings** | $%.2f/month |\n", s.TotalEstimatedSavingUSD)
	ew.printf("| **Duration** | %dms |\n", s.DurationMs)
	ew.println()

	if len(res.Findings) == 0 {
		ew.println("No security or cost violations detected.")
		return ew.err
	}

	groups := groupFindingsByFile(res.Findings)
	for _, grp := range groups {
		ew.printf("<details>\n<summary><code>%s</code> — <strong>%d findings</strong></summary>\n\n", grp.FilePath, len(grp.Findings))

		ew.println("| Severity | Rule | Line | Source | Category | Issue |")
		ew.println("| :--- | :--- | :--- | :--- | :--- | :--- |")
		for _, f := range grp.Findings {
			line := fmt.Sprintf("%d", f.StartLine)
			if f.EndLine > f.StartLine {
				line = fmt.Sprintf("%d-%d", f.StartLine, f.EndLine)
			}
			ew.printf(
				"| `%s` | `%s` | %s | `%s` | `%s` | %s |\n",
				f.Severity,
				f.RuleID,
				line,
				f.Source,
				f.Category,
				escapeMDTableCell(f.Title),
			)
		}
		ew.println()

		lang := codeFenceLang(grp.FilePath)
		for _, f := range grp.Findings {
			ew.printf("#### `%s` (%s) — Line %d: %s\n\n", f.RuleID, f.Severity, f.StartLine, f.Title)
			if msg := strings.TrimSpace(f.Message); msg != "" {
				ew.printf("- **Risk:** %s\n", msg)
			}
			if rem := strings.TrimSpace(f.Remediation); rem != "" {
				ew.printf("- **Remediation:** %s\n", rem)
			}
			if f.EstimatedMonthlySavingUSD > 0 {
				ew.printf("- **Estimated Monthly Saving:** $%.2f/month\n", f.EstimatedMonthlySavingUSD)
			}
			if snip := strings.TrimSpace(f.CodeSnippet); snip != "" {
				fence := "```"
				if strings.Contains(snip, "```") {
					fence = "~~~~"
				}
				ew.printf("\n%s%s\n%s\n%s\n", fence, lang, snip, fence)
			}
			ew.println()
		}

		ew.println("</details>")
		ew.println()
	}

	return ew.err
}

func scoreEmoji(score int) string {
	switch {
	case score >= 80:
		return "[PASS]"
	case score >= 50:
		return "[WARN]"
	default:
		return "[FAIL]"
	}
}

func escapeMDTableCell(s string) string {
	s = strings.ReplaceAll(s, "\r\n", " ")
	s = strings.ReplaceAll(s, "\n", " ")
	return strings.ReplaceAll(s, "|", `\|`)
}

func codeFenceLang(filePath string) string {
	normalized := strings.ReplaceAll(strings.TrimSpace(filePath), `\`, "/")
	base := strings.ToLower(path.Base(normalized))
	switch {
	case base == "dockerfile" || strings.HasSuffix(base, ".dockerfile"):
		return "dockerfile"
	case strings.HasSuffix(base, ".yml") || strings.HasSuffix(base, ".yaml"):
		return "yaml"
	case strings.HasSuffix(base, ".tf"):
		return "hcl"
	default:
		return ""
	}
}
