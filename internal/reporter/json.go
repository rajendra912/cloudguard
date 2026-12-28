package reporter

import (
	"encoding/json"
	"io"

	"github.com/rajendra912/cloudguard/internal/models"
)

// JSONReporter serializes ScanResult as pretty-printed, HTML-unescaped JSON.
type JSONReporter struct{}

// Write encodes result to w with 2-space indentation and SetEscapeHTML(false).
func (r *JSONReporter) Write(w io.Writer, result *models.ScanResult) error {
	res := safeResult(result)
	enc := json.NewEncoder(w)
	enc.SetIndent("", "  ")
	enc.SetEscapeHTML(false)
	return enc.Encode(res)
}
