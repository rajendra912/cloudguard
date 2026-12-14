package models

import (
	"fmt"
	"strings"
)

// AllSeverities returns all valid Finding severity levels ordered from highest to lowest.
func AllSeverities() []Severity {
	return []Severity{
		SeverityCritical,
		SeverityHigh,
		SeverityMedium,
		SeverityLow,
	}
}

// Rank returns the numeric precedence of a Finding severity level (CRITICAL=4 > HIGH=3 > MEDIUM=2 > LOW=1).
// SeverityNone and unknown values return 0.
func (s Severity) Rank() int {
	switch s {
	case SeverityCritical:
		return 4
	case SeverityHigh:
		return 3
	case SeverityMedium:
		return 2
	case SeverityLow:
		return 1
	default:
		return 0
	}
}

// IsValid reports whether s is a valid Finding severity (CRITICAL, HIGH, MEDIUM, or LOW).
// SeverityNone intentionally returns false so findings cannot carry a NONE severity.
func (s Severity) IsValid() bool {
	return s.Rank() > 0
}

// IsValidFailOn reports whether s is a valid fail_on policy threshold
// (CRITICAL, HIGH, MEDIUM, LOW, or NONE).
func (s Severity) IsValidFailOn() bool {
	return s.IsValid() || s == SeverityNone
}

// String returns the canonical string representation of s.
func (s Severity) String() string {
	return string(s)
}

// ParseSeverity parses a case-insensitive Finding severity string into a canonical Severity value.
// Only CRITICAL, HIGH, MEDIUM, and LOW are accepted.
func ParseSeverity(raw string) (Severity, error) {
	normalized := Severity(strings.ToUpper(strings.TrimSpace(raw)))
	if !normalized.IsValid() {
		return "", fmt.Errorf("invalid severity %q: must be one of CRITICAL, HIGH, MEDIUM, LOW", raw)
	}
	return normalized, nil
}

// ParseFailOn parses a case-insensitive fail_on policy string into a canonical Severity value.
// Accepts CRITICAL, HIGH, MEDIUM, LOW, or NONE.
func ParseFailOn(raw string) (Severity, error) {
	normalized := Severity(strings.ToUpper(strings.TrimSpace(raw)))
	if !normalized.IsValidFailOn() {
		return "", fmt.Errorf("invalid fail_on policy %q: must be one of CRITICAL, HIGH, MEDIUM, LOW, NONE", raw)
	}
	return normalized, nil
}

// CompareSeverity compares two severities according to CRITICAL > HIGH > MEDIUM > LOW.
// It returns 1 if a > b, 0 if a == b, and -1 if a < b.
func CompareSeverity(a, b Severity) int {
	ra, rb := a.Rank(), b.Rank()
	switch {
	case ra > rb:
		return 1
	case ra < rb:
		return -1
	default:
		return 0
	}
}

// Compare compares s against other (1 if s > other, 0 if equal, -1 if s < other).
func (s Severity) Compare(other Severity) int {
	return CompareSeverity(s, other)
}

// GreaterThan reports whether s is strictly more severe than other.
func (s Severity) GreaterThan(other Severity) bool {
	return s.Rank() > other.Rank()
}

// LessThan reports whether s is strictly less severe than other.
func (s Severity) LessThan(other Severity) bool {
	return s.Rank() < other.Rank()
}

// AtLeast reports whether s is a valid Finding severity and meets or exceeds the threshold severity.
// If threshold is SeverityNone or invalid, AtLeast returns false.
func (s Severity) AtLeast(threshold Severity) bool {
	if !s.IsValid() || !threshold.IsValid() {
		return false
	}
	return s.Rank() >= threshold.Rank()
}
