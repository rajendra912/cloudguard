package fixer

import (
	"fmt"
	"strings"

	"github.com/rajendra912/cloudguard/internal/models"
)

const (
	ansiReset = "\x1b[0m"
	ansiRed   = "\x1b[31m"
	ansiGreen = "\x1b[32m"
	ansiCyan  = "\x1b[36m"
	ansiBold  = "\x1b[1m"
)

// RenderUnifiedDiff formats a line-scoped Patch as a human-readable unified diff.
// ANSI color codes are emitted only when color is true.
func RenderUnifiedDiff(filePath string, patch *models.Patch, color bool) string {
	if patch == nil {
		return ""
	}

	origLines := splitDiffLines(patch.Original)
	var replLines []string
	if patch.Replacement != "" {
		replLines = splitDiffLines(patch.Replacement)
	}

	var b strings.Builder
	writeLine := func(code, text string) {
		if color && code != "" {
			b.WriteString(code)
			b.WriteString(text)
			b.WriteString(ansiReset)
		} else {
			b.WriteString(text)
		}
		b.WriteByte('\n')
	}

	writeLine(ansiBold, fmt.Sprintf("--- a/%s", filePath))
	writeLine(ansiBold, fmt.Sprintf("+++ b/%s", filePath))
	writeLine(ansiCyan, fmt.Sprintf("@@ -%d,%d +%d,%d @@", patch.StartLine, len(origLines), patch.StartLine, len(replLines)))

	for _, l := range origLines {
		writeLine(ansiRed, "-"+l)
	}
	for _, l := range replLines {
		writeLine(ansiGreen, "+"+l)
	}

	return b.String()
}

func splitDiffLines(s string) []string {
	if s == "" {
		return nil
	}
	norm := strings.ReplaceAll(s, "\r\n", "\n")
	norm = strings.ReplaceAll(norm, "\r", "\n")
	return strings.Split(norm, "\n")
}
