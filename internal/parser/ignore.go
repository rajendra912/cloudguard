package parser

import (
	"strings"
)

const ignoreDirectivePrefix = "cloudguard:ignore"

// NormalizeContent normalizes CRLF and standalone CR line endings to LF
// and returns both the normalized text and 0-indexed lines slice.
func NormalizeContent(raw []byte) (string, []string) {
	s := strings.ReplaceAll(string(raw), "\r\n", "\n")
	s = strings.ReplaceAll(s, "\r", "\n")
	return s, strings.Split(s, "\n")
}

// Snippet extracts lines [startLine..endLine] (1-indexed, inclusive) from lines.
// Multi-line snippets are capped to at most 5 lines for readable output.
func Snippet(lines []string, startLine, endLine int) string {
	if len(lines) == 0 {
		return ""
	}
	if startLine < 1 {
		startLine = 1
	}
	if endLine < startLine {
		endLine = startLine
	}
	if startLine > len(lines) {
		return ""
	}
	if endLine > len(lines) {
		endLine = len(lines)
	}
	if endLine-startLine >= 5 {
		endLine = startLine + 4
	}

	slice := lines[startLine-1 : endLine]
	if len(slice) == 1 {
		return strings.TrimSpace(slice[0])
	}
	return strings.TrimRight(strings.Join(slice, "\n"), "\n")
}

type ignoreEntry struct {
	all   bool
	rules map[string]struct{}
}

func (e ignoreEntry) matches(ruleID string) bool {
	if e.all {
		return true
	}
	_, ok := e.rules[strings.ToUpper(strings.TrimSpace(ruleID))]
	return ok
}

// IgnoreMap tracks inline and previous-line '# cloudguard:ignore ...' directives.
type IgnoreMap struct {
	inline     map[int]ignoreEntry
	standalone map[int]ignoreEntry
}

// ScanIgnores scans normalized source lines for cloudguard:ignore comment directives.
// When allowSlashComment is true (e.g., Terraform .tf files), '//' comments are also recognized.
func ScanIgnores(lines []string, allowSlashComment bool) *IgnoreMap {
	im := &IgnoreMap{
		inline:     make(map[int]ignoreEntry),
		standalone: make(map[int]ignoreEntry),
	}

	for idx, line := range lines {
		lineNum := idx + 1
		commentText, isStandalone, ok := extractComment(line, allowSlashComment)
		if !ok {
			continue
		}

		entry, found := parseIgnoreDirective(commentText)
		if !found {
			continue
		}

		im.inline[lineNum] = entry
		if isStandalone {
			im.standalone[lineNum] = entry
		}
	}

	return im
}

// IsIgnored reports whether ruleID on the given 1-based line is suppressed either by
// an inline directive on line L or a standalone comment directive on line L-1.
func (im *IgnoreMap) IsIgnored(line int, ruleID string) bool {
	if im == nil {
		return false
	}
	if entry, ok := im.inline[line]; ok && entry.matches(ruleID) {
		return true
	}
	if entry, ok := im.standalone[line-1]; ok && entry.matches(ruleID) {
		return true
	}
	return false
}

func extractComment(line string, allowSlashComment bool) (commentText string, isStandalone bool, ok bool) {
	inSingle := false
	inDouble := false
	escaped := false

	for i := 0; i < len(line); i++ {
		ch := line[i]

		if escaped {
			escaped = false
			continue
		}
		if (inSingle || inDouble) && ch == '\\' {
			escaped = true
			continue
		}
		if !inDouble && ch == '\'' {
			inSingle = !inSingle
			continue
		}
		if !inSingle && ch == '"' {
			inDouble = !inDouble
			continue
		}
		if inSingle || inDouble {
			continue
		}

		if ch == '#' {
			prefix := strings.TrimSpace(line[:i])
			return strings.TrimSpace(line[i+1:]), prefix == "", true
		}
		if allowSlashComment && ch == '/' && i+1 < len(line) && line[i+1] == '/' {
			prefix := strings.TrimSpace(line[:i])
			return strings.TrimSpace(line[i+2:]), prefix == "", true
		}
	}

	return "", false, false
}

func parseIgnoreDirective(commentText string) (ignoreEntry, bool) {
	lower := strings.ToLower(commentText)
	pos := strings.Index(lower, ignoreDirectivePrefix)
	if pos == -1 {
		return ignoreEntry{}, false
	}

	rest := strings.TrimSpace(commentText[pos+len(ignoreDirectivePrefix):])
	if rest == "" {
		return ignoreEntry{}, false
	}

	// Optional colon or '=' right after directive keyword (e.g. cloudguard:ignore: CG-DKR-001).
	rest = strings.TrimLeft(rest, ":=")
	rest = strings.TrimSpace(rest)

	// Normalize commas into spaces so both "CG-DKR-001, CG-DKR-002" and "CG-DKR-001,CG-DKR-002" work.
	replaced := strings.ReplaceAll(rest, ",", " ")
	fields := strings.Fields(replaced)

	entry := ignoreEntry{rules: make(map[string]struct{})}
	for _, tok := range fields {
		if tok == "--" || strings.HasPrefix(tok, "#") {
			break
		}
		clean := strings.ToUpper(strings.TrimRight(tok, ".;:"))
		if clean == "" {
			continue
		}
		if clean == "ALL" {
			entry.all = true
			return entry, true
		}
		if strings.HasPrefix(clean, "CG-") {
			entry.rules[clean] = struct{}{}
		}
	}

	if !entry.all && len(entry.rules) == 0 {
		return ignoreEntry{}, false
	}
	return entry, true
}
