package reporter

import (
	"fmt"
	"io"
	"strings"

	"github.com/rajendra912/cloudguard/internal/models"
)

const (
	ansiReset      = "\x1b[0m"
	ansiBold       = "\x1b[1m"
	ansiDim        = "\x1b[2m"
	ansiBoldRed    = "\x1b[1;31m"
	ansiRed        = "\x1b[31m"
	ansiYellow     = "\x1b[33m"
	ansiBoldYellow = "\x1b[1;33m"
	ansiBlue       = "\x1b[34m"
	ansiBoldGreen  = "\x1b[1;32m"
	ansiCyan       = "\x1b[36m"
)

// TableReporter renders a human-friendly terminal audit report with optional ANSI colors.
type TableReporter struct {
	color bool
}

// Write renders grouped findings and a boxed Health Score summary to w.
func (r *TableReporter) Write(w io.Writer, result *models.ScanResult) error {
	res := safeResult(result)

	if len(res.Findings) == 0 {
		if _, err := fmt.Fprintln(w, r.paint(ansiBoldGreen, "No security or cost violations detected.")); err != nil {
			return err
		}
	} else {
		groups := groupFindingsByFile(res.Findings)
		for gIdx, grp := range groups {
			if gIdx > 0 {
				fmt.Fprintln(w)
			}
			header := fmt.Sprintf("File: %s (%d findings)", grp.FilePath, len(grp.Findings))
			fmt.Fprintln(w, r.paint(ansiBold, header))
			fmt.Fprintln(w, r.paint(ansiDim, strings.Repeat("-", len(header))))

			for _, f := range grp.Findings {
				sevLabel := r.paintSeverity(f.Severity)
				lineLabel := fmt.Sprintf("L%d", f.StartLine)
				if f.EndLine > f.StartLine {
					lineLabel = fmt.Sprintf("L%d-%d", f.StartLine, f.EndLine)
				}
				fmt.Fprintf(
					w,
					"  [%s] %s [%s] (%s) %s — %s\n",
					sevLabel,
					r.paint(ansiCyan, f.RuleID),
					f.Source,
					f.Category,
					lineLabel,
					r.paint(ansiBold, f.Title),
				)
				if msg := strings.TrimSpace(f.Message); msg != "" {
					fmt.Fprintf(w, "    Message:     %s\n", msg)
				}
				if snip := strings.TrimSpace(f.CodeSnippet); snip != "" {
					fmt.Fprintf(w, "    Snippet:     %s\n", formatInlineSnippet(snip))
				}
				if rem := strings.TrimSpace(f.Remediation); rem != "" {
					fmt.Fprintf(w, "    Remediation: %s\n", rem)
				}
				if f.EstimatedMonthlySavingUSD > 0 {
					fmt.Fprintf(w, "    Est. Saving: %s\n", r.paint(ansiBoldGreen, fmt.Sprintf("$%.2f/month", f.EstimatedMonthlySavingUSD)))
				}
				if f.Patch != nil {
					fmt.Fprintf(w, "    Auto-Fix:    %s\n", r.paint(ansiCyan, "patch available (use --fix to review)"))
				}
			}
		}
	}

	fmt.Fprintln(w)
	r.writeSummaryBox(w, res.Summary)
	return nil
}

func (r *TableReporter) writeSummaryBox(w io.Writer, s models.ScanSummary) {
	crit := s.BySeverity[string(models.SeverityCritical)]
	high := s.BySeverity[string(models.SeverityHigh)]
	med := s.BySeverity[string(models.SeverityMedium)]
	low := s.BySeverity[string(models.SeverityLow)]

	scoreText := fmt.Sprintf("%d/100", s.HealthScore)
	scoreStyled := r.paintScore(s.HealthScore, scoreText)

	border := "+--------------------------------------------------------------+"
	fmt.Fprintln(w, r.paint(ansiDim, border))
	fmt.Fprintf(w, "| %-60s |\n", "CloudGuard Audit Summary")
	fmt.Fprintln(w, r.paint(ansiDim, border))
	fmt.Fprintf(w, "| Health Score  : %s\n", scoreStyled)
	fmt.Fprintf(w, "| Files Scanned : %d\n", s.TotalFilesScanned)
	fmt.Fprintf(w, "| Findings      : %d (CRITICAL=%d, HIGH=%d, MEDIUM=%d, LOW=%d)\n", s.TotalFindings, crit, high, med, low)
	fmt.Fprintf(w, "| AI Layer 2    : %s\n", formatAIStatus(s))
	fmt.Fprintf(w, "| Est. Savings  : $%.2f/month\n", s.TotalEstimatedSavingUSD)
	fmt.Fprintf(w, "| Duration      : %dms\n", s.DurationMs)
	fmt.Fprintln(w, r.paint(ansiDim, border))
}

func (r *TableReporter) paint(code, text string) string {
	if !r.color {
		return text
	}
	return code + text + ansiReset
}

func (r *TableReporter) paintSeverity(sev models.Severity) string {
	switch sev {
	case models.SeverityCritical:
		return r.paint(ansiBoldRed, string(sev))
	case models.SeverityHigh:
		return r.paint(ansiRed, string(sev))
	case models.SeverityMedium:
		return r.paint(ansiYellow, string(sev))
	case models.SeverityLow:
		return r.paint(ansiBlue, string(sev))
	default:
		return string(sev)
	}
}

func (r *TableReporter) paintScore(score int, text string) string {
	switch {
	case score >= 80:
		return r.paint(ansiBoldGreen, text)
	case score >= 50:
		return r.paint(ansiBoldYellow, text)
	default:
		return r.paint(ansiBoldRed, text)
	}
}

func formatInlineSnippet(snippet string) string {
	lines := strings.Split(snippet, "\n")
	if len(lines) == 1 {
		return strings.TrimSpace(lines[0])
	}
	var b strings.Builder
	b.WriteString(strings.TrimSpace(lines[0]))
	for _, l := range lines[1:] {
		b.WriteString("\n                 ")
		b.WriteString(strings.TrimRight(l, " \t"))
	}
	return b.String()
}
