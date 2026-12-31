package reporter

import (
	"fmt"
	"io"
	"os"
	"strings"

	"github.com/rajendra912/cloudguard/internal/models"
)

// Reporter serializes a ScanResult into a specific human- or machine-readable format.
type Reporter interface {
	Write(w io.Writer, result *models.ScanResult) error
}

// Options configures output styling and metadata across reporters.
type Options struct {
	Color   bool
	Version string
}

// New constructs a Reporter for the requested output format (table|json|markdown|sarif).
func New(format string, opts Options) (Reporter, error) {
	if strings.TrimSpace(opts.Version) == "" {
		opts.Version = "dev"
	}

	switch strings.ToLower(strings.TrimSpace(format)) {
	case "", "table":
		return &TableReporter{color: opts.Color}, nil
	case "json":
		return &JSONReporter{}, nil
	case "markdown", "md":
		return &MarkdownReporter{}, nil
	case "sarif":
		return &SARIFReporter{version: opts.Version}, nil
	default:
		return nil, fmt.Errorf("unsupported report format %q: must be one of table, json, markdown, sarif", format)
	}
}

// ShouldUseColor reports whether ANSI colors may be written to w.
// Colors are disabled whenever writing to a file, when NO_COLOR is set, when TERM=dumb,
// or when w is not an interactive character-device terminal (TTY).
func ShouldUseColor(w io.Writer, isFileOutput bool) bool {
	if isFileOutput || w == nil {
		return false
	}
	if strings.TrimSpace(os.Getenv("NO_COLOR")) != "" {
		return false
	}
	if strings.EqualFold(strings.TrimSpace(os.Getenv("TERM")), "dumb") {
		return false
	}
	f, ok := w.(*os.File)
	if !ok {
		return false
	}
	info, err := f.Stat()
	if err != nil {
		return false
	}
	return (info.Mode() & os.ModeCharDevice) != 0
}

func safeResult(result *models.ScanResult) *models.ScanResult {
	if result != nil {
		return result
	}
	return &models.ScanResult{
		Findings: []models.Finding{},
		Summary: models.ScanSummary{
			BySeverity: map[string]int{},
		},
	}
}

type fileGroup struct {
	FilePath string
	Findings []models.Finding
}

func groupFindingsByFile(findings []models.Finding) []fileGroup {
	if len(findings) == 0 {
		return nil
	}
	var groups []fileGroup
	indexByFile := make(map[string]int)
	for _, f := range findings {
		idx, exists := indexByFile[f.FilePath]
		if !exists {
			idx = len(groups)
			indexByFile[f.FilePath] = idx
			groups = append(groups, fileGroup{FilePath: f.FilePath})
		}
		groups[idx].Findings = append(groups[idx].Findings, f)
	}
	return groups
}

func formatAIStatus(summary models.ScanSummary) string {
	if !summary.AIEnabled {
		return "disabled"
	}
	if len(summary.AIProviders) > 0 {
		return fmt.Sprintf("enabled (%s)", strings.Join(summary.AIProviders, ", "))
	}
	return "enabled"
}

// errWriter captures the first write error across sequential fmt.Fprint* calls.
type errWriter struct {
	w   io.Writer
	err error
}

func (ew *errWriter) printf(format string, args ...any) {
	if ew.err != nil {
		return
	}
	_, ew.err = fmt.Fprintf(ew.w, format, args...)
}

func (ew *errWriter) println(args ...any) {
	if ew.err != nil {
		return
	}
	_, ew.err = fmt.Fprintln(ew.w, args...)
}
