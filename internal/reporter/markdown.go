package reporter

import (
	"fmt"
	"io"
	"path/filepath"
	"strings"

	"github.com/rajendra912/cloudguard/internal/models"
)

// MarkdownReporter renders a GitHub Pull Request-ready Markdown audit report.
type MarkdownReporter struct{}

// Write formats result into a summary table and collapsible <details> blocks per file.
func (r *MarkdownReporter) Write(w io.Writer, result *models.ScanResult) error {
	res := safeResult(result)
	s := res.Summary

	crit := s.BySeverity[string(models.SeverityCritical)]
	high := s.BySeverity[string(models.SeverityHigh)]
	med := s.BySeverity[string(models.SeverityMedium)]
	low := s.BySeverity[string(models.SeverityLow)]

	fmt.Fprintln(w, "## CloudGuard IaC Audit Report")
	fmt.Fprintln(w)
	fmt.Fprintln(w, "| Metric | Value |")
	fmt.Fprintln(w, "| :--- | :--- |")
	fmt.Fprintf(w, "| **Health Score** | %s **%d/100** |\n", scoreEmoji(s.HealthScore), s.HealthScore)
	fmt.Fprintf(w, "| **Files Scanned** | %d |\n", s.TotalFilesScanned)
	fmt.Fprintf(w, "| **Total Findings** | %d (CRITICAL: %d, HIGH: %d, MEDIUM: %d, LOW: %d) |\n", s.TotalFindings, crit, high, med, low)
	fmt.Fprintf(w, "| **AI Analysis** | %s |\n", escapeMDTableCell(formatAIStatus(s)))
	fmt.Fprintf(w, "| **Est. Monthly Savings** | $%.2f/month |\n", s.TotalEstimatedSavingUSD)
	fmt.Fprintf(w, "| **Duration** | %dms |\n", s.DurationMs)
	fmt.Fprintln(w)

	if len(res.Findings) == 0 {
		fmt.Fprintln(w, "No security or cost violations detected.")
		return nil
	}

	groups := groupFindingsByFile(res.Findings)
	for _, grp := range groups {
		fmt.Fprintf(w, "<details>\n<summary><code>%s</code> — <strong>%d findings</strong></summary>\n\n", grp.FilePath, len(grp.Findings))

		fmt.Fprintln(w, "| Severity | Rule | Line | Source | Category | Issue |")
		fmt.Fprintln(w, "| :--- | :--- | :--- | :--- | :--- | :--- |")
		for _, f := range grp.Findings {
			line := fmt.Sprintf("%d", f.StartLine)
			if f.EndLine > f.StartLine {
				line = fmt.Sprintf("%d-%d", f.StartLine, f.EndLine)
			}
			fmt.Fprintf(
				w,
				"| `%s` | `%s` | %s | `%s` | `%s` | %s |\n",
				f.Severity,
				f.RuleID,
				line,
				f.Source,
				f.Category,
				escapeMDTableCell(f.Title),
			)
		}
		fmt.Fprintln(w)

		lang := codeFenceLang(grp.FilePath)
		for _, f := range grp.Findings {
			fmt.Fprintf(w, "#### `%s` (%s) — Line %d: %s\n\n", f.RuleID, f.Severity, f.StartLine, f.Title)
			if msg := strings.TrimSpace(f.Message); msg != "" {
				fmt.Fprintf(w, "- **Risk:** %s\n", msg)
			}
			if rem := strings.TrimSpace(f.Remediation); rem != "" {
				fmt.Fprintf(w, "- **Remediation:** %s\n", rem)
			}
			if f.EstimatedMonthlySavingUSD > 0 {
				fmt.Fprintf(w, "- **Estimated Monthly Saving:** $%.2f/month\n", f.EstimatedMonthlySavingUSD)
			}
			if snip := strings.TrimSpace(f.CodeSnippet); snip != "" {
				fence := "```"
				if strings.Contains(snip, "```") {
					fence = "~~~~"
				}
				fmt.Fprintf(w, "\n%s%s\n%s\n%s\n", fence, lang, snip, fence)
			}
			fmt.Fprintln(w)
		}

		fmt.Fprintln(w, "</details>")
		fmt.Fprintln(w)
	}

	return nil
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
	base := strings.ToLower(filepath.Base(filePath))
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
