package ai

import (
	"fmt"
	"regexp"
	"strings"

	"github.com/rajendra912/cloudguard/internal/models"
)

var (
	privateKeyBlockRe = regexp.MustCompile(`(?s)-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----.*?-----END [A-Z0-9 ]*PRIVATE KEY-----`)
	awsKeyRe          = regexp.MustCompile(`\b(?:AKIA|ASIA)[0-9A-Z]{16}\b`)
	githubTokenRe     = regexp.MustCompile(`\b(?:gh[pousr]_[A-Za-z0-9_]{20,}|github_pat_[A-Za-z0-9_]{20,})\b`)
	googleAPIKeyRe    = regexp.MustCompile(`\bAIza[0-9A-Za-z\-_]{30,}\b`)
	skPrefixedKeyRe   = regexp.MustCompile(`\b(?:sk_live_|sk_test_|rk_live_|sk-)[A-Za-z0-9_\-]{12,}\b`)
	slackTokenRe      = regexp.MustCompile(`\bxox[baprs]-[0-9A-Za-z-]{10,}\b`)
	jwtTokenRe        = regexp.MustCompile(`\beyJ[A-Za-z0-9_-]{10,}\.eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\b`)
	bearerTokenRe     = regexp.MustCompile(`(?i)\b(Bearer\s+)[A-Za-z0-9\-._~+/]+=*`)
	queryKeyParamRe   = regexp.MustCompile(`(?i)([?&](?:api_?)?key=)[^&\s"']+`)

	// Matches KEY=val, KEY="val", KEY: "val", KEY: val, key = "val", - KEY=val across Dockerfile/Compose/Terraform.
	kvAssignmentRe = regexp.MustCompile(`(^|[\s\-,{])([A-Za-z_][A-Za-z0-9_-]*)(\s*[:=]\s*)("[^"]*"|'[^']*'|[^\s#,}\]]+)`)
	// Matches legacy space-separated Dockerfile ENV instruction: ENV KEY value
	dockerfileEnvSpaceRe = regexp.MustCompile(`(?i)^(\s*ENV\s+)([A-Za-z_][A-Za-z0-9_]*)(\s+)(.+)$`)
)

// Redactor masks hardcoded secrets, tokens, passwords, and private keys with [REDACTED_SECRET]
// before any content or finding snippet leaves the local machine.
type Redactor struct{}

// NewRedactor constructs a stateless Redactor.
func NewRedactor() *Redactor {
	return &Redactor{}
}

// Redact replaces sensitive literals in raw text (IaC files or code snippets) with [REDACTED_SECRET].
func (r *Redactor) Redact(input string) string {
	if input == "" {
		return ""
	}

	normalized := strings.ReplaceAll(input, "\r\n", "\n")
	normalized = strings.ReplaceAll(normalized, "\r", "\n")

	// 1. Multi-line private key blocks first.
	out := privateKeyBlockRe.ReplaceAllString(normalized, RedactedPlaceholder)

	// 2. High-confidence token prefixes anywhere in the text.
	out = awsKeyRe.ReplaceAllString(out, RedactedPlaceholder)
	out = githubTokenRe.ReplaceAllString(out, RedactedPlaceholder)
	out = googleAPIKeyRe.ReplaceAllString(out, RedactedPlaceholder)
	out = skPrefixedKeyRe.ReplaceAllString(out, RedactedPlaceholder)
	out = slackTokenRe.ReplaceAllString(out, RedactedPlaceholder)
	out = jwtTokenRe.ReplaceAllString(out, RedactedPlaceholder)
	out = bearerTokenRe.ReplaceAllString(out, "${1}"+RedactedPlaceholder)

	// 3. Line-by-line sensitive key=value / key: value / ENV KEY value assignments.
	lines := strings.Split(out, "\n")
	for i, line := range lines {
		lines[i] = redactLineAssignments(line)
	}
	return strings.Join(lines, "\n")
}

// RedactFindings returns a defensive copy of findings with CodeSnippet (and Message) redacted
// so Layer 1 secret snippets are never sent raw to the AI provider.
func (r *Redactor) RedactFindings(findings []models.Finding) []models.Finding {
	if len(findings) == 0 {
		return []models.Finding{}
	}
	out := make([]models.Finding, len(findings))
	for i, f := range findings {
		cp := f
		cp.CodeSnippet = r.Redact(f.CodeSnippet)
		cp.Message = r.Redact(f.Message)
		if f.Patch != nil {
			p := *f.Patch
			p.Original = r.Redact(p.Original)
			cp.Patch = &p
		}
		out[i] = cp
	}
	return out
}

// NumberedLines prepends 1-based line numbers ("1: ...", "2: ...") so the AI model can
// emit accurate Patch.StartLine and Patch.EndLine coordinates.
func NumberedLines(content string) string {
	if content == "" {
		return ""
	}
	normalized := strings.ReplaceAll(content, "\r\n", "\n")
	normalized = strings.ReplaceAll(normalized, "\r", "\n")
	lines := strings.Split(normalized, "\n")
	var b strings.Builder
	for i, line := range lines {
		fmt.Fprintf(&b, "%d: %s\n", i+1, line)
	}
	return strings.TrimSuffix(b.String(), "\n")
}

// SanitizeError removes any API keys, query key parameters, or secret patterns from an error string
// before logging or surfacing warnings to users/CI.
func SanitizeError(err error, secrets ...string) string {
	if err == nil {
		return ""
	}
	msg := err.Error()
	for _, s := range secrets {
		s = strings.TrimSpace(s)
		if s != "" {
			msg = strings.ReplaceAll(msg, s, RedactedPlaceholder)
		}
	}
	msg = queryKeyParamRe.ReplaceAllString(msg, "${1}"+RedactedPlaceholder)
	msg = NewRedactor().Redact(msg)
	return msg
}

func redactLineAssignments(line string) string {
	trimmed := strings.TrimSpace(line)
	if trimmed == "" || strings.HasPrefix(trimmed, "#") || strings.HasPrefix(trimmed, "//") {
		return line
	}

	// First check key=value / key: value matches (supports multiple pairs on one line, e.g. ENV A=1 SECRET=xyz).
	updated := kvAssignmentRe.ReplaceAllStringFunc(line, func(match string) string {
		sub := kvAssignmentRe.FindStringSubmatch(match)
		if len(sub) < 5 {
			return match
		}
		prefix, key, sep, rawVal := sub[1], sub[2], sub[3], sub[4]
		if !isSensitiveKeyName(key) {
			return match
		}
		quote, inner := splitQuotes(rawVal)
		if isSafeReferenceValue(inner) {
			return match
		}
		return prefix + key + sep + quote + RedactedPlaceholder + quote
	})

	// Also handle legacy Dockerfile space-separated syntax: ENV PASSWORD mysecretvalue
	if sub := dockerfileEnvSpaceRe.FindStringSubmatch(updated); len(sub) == 5 {
		envPrefix, key, ws, rawVal := sub[1], sub[2], sub[3], strings.TrimSpace(sub[4])
		if !strings.Contains(rawVal, "=") && isSensitiveKeyName(key) {
			quote, inner := splitQuotes(rawVal)
			if !isSafeReferenceValue(inner) {
				updated = envPrefix + key + ws + quote + RedactedPlaceholder + quote
			}
		}
	}

	return updated
}

func splitQuotes(raw string) (quote string, inner string) {
	trimmed := strings.TrimSpace(raw)
	if len(trimmed) >= 2 {
		if trimmed[0] == '"' && trimmed[len(trimmed)-1] == '"' {
			return `"`, trimmed[1 : len(trimmed)-1]
		}
		if trimmed[0] == '\'' && trimmed[len(trimmed)-1] == '\'' {
			return `'`, trimmed[1 : len(trimmed)-1]
		}
	}
	return "", trimmed
}

func isSensitiveKeyName(key string) bool {
	upper := strings.ToUpper(strings.TrimSpace(key))
	if upper == "" {
		return false
	}
	for _, benignSuffix := range []string{"_FILE", "_PATH", "_NAME", "_URL", "_URI", "_HOST", "_PORT", "_EXPIRY", "_TTL", "_HEADER", "_ENABLED", "_LENGTH"} {
		if strings.HasSuffix(upper, benignSuffix) {
			return false
		}
	}
	for _, kw := range []string{
		"PASSWORD",
		"PASSWD",
		"SECRET",
		"TOKEN",
		"API_KEY",
		"APIKEY",
		"ACCESS_KEY",
		"SECRET_KEY",
		"PRIVATE_KEY",
		"CLIENT_SECRET",
		"AUTH_KEY",
		"CREDENTIAL",
	} {
		if strings.Contains(upper, kw) {
			return true
		}
	}
	return false
}

func isSafeReferenceValue(val string) bool {
	trimmed := strings.TrimSpace(val)
	if trimmed == "" || trimmed == RedactedPlaceholder {
		return true
	}
	lower := strings.ToLower(trimmed)
	if lower == "null" || lower == "true" || lower == "false" || lower == "none" {
		return true
	}
	// Environment variable interpolation ($VAR or ${VAR})
	if strings.HasPrefix(trimmed, "${") && strings.HasSuffix(trimmed, "}") {
		return true
	}
	if strings.HasPrefix(trimmed, "$") && !strings.ContainsAny(trimmed, " \t") {
		return true
	}
	// Terraform variable / resource / data references (e.g., var.db_password, local.secret)
	for _, tfPrefix := range []string{"var.", "local.", "data.", "module.", "random_password.", "aws_ssm_parameter.", "aws_secretsmanager_"} {
		if strings.HasPrefix(lower, tfPrefix) {
			return true
		}
	}
	return false
}
