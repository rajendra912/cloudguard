package engine

import (
	"path"
	"path/filepath"
	"strings"
)

type ignoreRule struct {
	pattern   string
	isSegment bool
	dirPrefix string // set for patterns ending with "/**" so directories can be pruned early
	segments  []string
}

// IgnoreMatcher evaluates relative slash-normalized paths against CloudGuard ignore_paths rules.
// It supports both plain directory/file segment names (e.g. ".git", "node_modules") and
// glob patterns including recursive "**" (e.g. "examples/**/*.tf", "vendor/**").
type IgnoreMatcher struct {
	rules []ignoreRule
}

// NewIgnoreMatcher compiles a slice of ignore_paths patterns into an IgnoreMatcher.
func NewIgnoreMatcher(patterns []string) *IgnoreMatcher {
	rules := make([]ignoreRule, 0, len(patterns))
	for _, raw := range patterns {
		p := normalizeSlashPath(raw)
		if p == "" {
			continue
		}

		r := ignoreRule{
			pattern:  p,
			segments: strings.Split(p, "/"),
		}
		if !strings.Contains(p, "/") && !strings.ContainsAny(p, "*?[") {
			r.isSegment = true
		}
		if strings.HasSuffix(p, "/**") {
			r.dirPrefix = strings.TrimSuffix(p, "/**")
		}
		rules = append(rules, r)
	}
	return &IgnoreMatcher{rules: rules}
}

// Match reports whether relPath (relative to scan root; either OS or slash-separated) should be ignored.
func (m *IgnoreMatcher) Match(relPath string, isDir bool) bool {
	if m == nil || len(m.rules) == 0 {
		return false
	}

	norm := normalizeSlashPath(relPath)
	if norm == "" || norm == "." {
		return false
	}

	pathSegs := strings.Split(norm, "/")

	for _, r := range m.rules {
		if r.isSegment {
			for _, seg := range pathSegs {
				if seg == r.pattern {
					return true
				}
			}
			continue
		}

		if isDir && r.dirPrefix != "" {
			if matchSegments(strings.Split(r.dirPrefix, "/"), pathSegs) {
				return true
			}
		}

		if matchSegments(r.segments, pathSegs) {
			return true
		}
	}

	return false
}

// normalizeSlashPath converts both OS-native separators and Windows backslashes into forward slashes,
// ensuring identical glob matching across Windows, Linux, and macOS.
func normalizeSlashPath(raw string) string {
	p := strings.TrimSpace(raw)
	p = strings.ReplaceAll(p, `\`, "/")
	p = filepath.ToSlash(p)
	for strings.HasPrefix(p, "./") {
		p = strings.TrimPrefix(p, "./")
	}
	p = strings.TrimSuffix(p, "/")
	return p
}

// matchSegments matches glob segments (supporting "**") against path segments using memoized DP.
func matchSegments(pat, text []string) bool {
	m, n := len(pat), len(text)
	dp := make([][]bool, m+1)
	for i := range dp {
		dp[i] = make([]bool, n+1)
	}
	dp[0][0] = true

	for i := 1; i <= m; i++ {
		if pat[i-1] == "**" {
			dp[i][0] = dp[i-1][0]
		}
	}

	for i := 1; i <= m; i++ {
		for j := 1; j <= n; j++ {
			if pat[i-1] == "**" {
				// "**" matches zero segments (dp[i-1][j]) or consumes one segment (dp[i][j-1]).
				dp[i][j] = dp[i-1][j] || dp[i][j-1]
			} else if ok, err := path.Match(pat[i-1], text[j-1]); err == nil && ok {
				dp[i][j] = dp[i-1][j-1]
			}
		}
	}

	return dp[m][n]
}
