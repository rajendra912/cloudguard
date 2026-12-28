package rules

import (
	"strings"

	"github.com/rajendra912/cloudguard/internal/models"
	"github.com/rajendra912/cloudguard/internal/parser"
)

// DockerfileRule evaluates a single Layer 1 rule against a parsed Dockerfile AST.
type DockerfileRule interface {
	Meta() RuleMetadata
	Evaluate(ast *parser.DockerfileAST) []models.Finding
}

// ComposeRule evaluates a single Layer 1 rule against a parsed Docker Compose AST.
type ComposeRule interface {
	Meta() RuleMetadata
	Evaluate(ast *parser.ComposeAST) []models.Finding
}

// TerraformRule evaluates a single Layer 1 rule against a parsed Terraform HCL AST.
type TerraformRule interface {
	Meta() RuleMetadata
	Evaluate(ast *parser.TerraformAST) []models.Finding
}

// Registry orchestrates all 18 built-in static rules while enforcing disabled_rules and inline ignores.
type Registry struct {
	disabled        map[string]struct{}
	dockerfileRules []DockerfileRule
	composeRules    []ComposeRule
	terraformRules  []TerraformRule
}

// NewRegistry creates a Registry with all 18 built-in rules, skipping any IDs in disabledRules.
func NewRegistry(disabledRules []string) *Registry {
	disabled := make(map[string]struct{}, len(disabledRules))
	for _, id := range disabledRules {
		clean := strings.ToUpper(strings.TrimSpace(id))
		if clean != "" {
			disabled[clean] = struct{}{}
		}
	}

	return &Registry{
		disabled: disabled,
		dockerfileRules: []DockerfileRule{
			dkr001Rule{},
			dkr002Rule{},
			dkr003Rule{},
			dkr004Rule{},
			dkr005Rule{},
			dkr006Rule{},
		},
		composeRules: []ComposeRule{
			cmp001Rule{},
			cmp002Rule{},
			cmp003Rule{},
			cmp004Rule{},
			cmp005Rule{},
			cmp006Rule{},
		},
		terraformRules: []TerraformRule{
			tf001Rule{},
			tf002Rule{},
			tf003Rule{},
			tf004Rule{},
			tf005Rule{},
			tf006Rule{},
		},
	}
}

func (r *Registry) isDisabled(ruleID string) bool {
	_, ok := r.disabled[strings.ToUpper(strings.TrimSpace(ruleID))]
	return ok
}

// EvaluateDockerfile runs all enabled Dockerfile rules and filters inline/prev-line ignores.
func (r *Registry) EvaluateDockerfile(ast *parser.DockerfileAST) []models.Finding {
	if ast == nil {
		return nil
	}
	var out []models.Finding
	for _, rule := range r.dockerfileRules {
		meta := rule.Meta()
		if r.isDisabled(meta.ID) {
			continue
		}
		for _, f := range rule.Evaluate(ast) {
			if ast.Ignores.IsIgnored(f.StartLine, f.RuleID) {
				continue
			}
			out = append(out, f)
		}
	}
	return out
}

// EvaluateCompose runs all enabled Docker Compose rules and filters inline/prev-line ignores.
func (r *Registry) EvaluateCompose(ast *parser.ComposeAST) []models.Finding {
	if ast == nil {
		return nil
	}
	var out []models.Finding
	for _, rule := range r.composeRules {
		meta := rule.Meta()
		if r.isDisabled(meta.ID) {
			continue
		}
		for _, f := range rule.Evaluate(ast) {
			if ast.Ignores.IsIgnored(f.StartLine, f.RuleID) {
				continue
			}
			out = append(out, f)
		}
	}
	return out
}

// EvaluateTerraform runs all enabled Terraform rules and filters inline/prev-line ignores.
func (r *Registry) EvaluateTerraform(ast *parser.TerraformAST) []models.Finding {
	if ast == nil {
		return nil
	}
	var out []models.Finding
	for _, rule := range r.terraformRules {
		meta := rule.Meta()
		if r.isDisabled(meta.ID) {
			continue
		}
		for _, f := range rule.Evaluate(ast) {
			if ast.Ignores.IsIgnored(f.StartLine, f.RuleID) {
				continue
			}
			out = append(out, f)
		}
	}
	return out
}

func mustMeta(id string) RuleMetadata {
	meta, ok := FindRule(id)
	if !ok {
		panic("cloudguard internal error: missing catalog metadata for " + id)
	}
	return meta
}

func newFinding(meta RuleMetadata, filePath string, lines []string, startLine, endLine int, message, remediation string) models.Finding {
	if startLine < 1 {
		startLine = 1
	}
	if endLine < startLine {
		endLine = startLine
	}
	return models.Finding{
		RuleID:      meta.ID,
		Title:       meta.Title,
		Severity:    meta.Severity,
		Category:    meta.Category,
		FilePath:    filePath,
		StartLine:   startLine,
		EndLine:     endLine,
		CodeSnippet: parser.Snippet(lines, startLine, endLine),
		Message:     message,
		Remediation: remediation,
		Source:      models.SourceStatic,
	}
}

// hasUnpinnedTag reports whether a container image reference uses :latest or lacks an explicit tag/digest.
func hasUnpinnedTag(image string) bool {
	img := strings.TrimSpace(image)
	if img == "" {
		return false
	}
	// Image pinned by immutable digest (@sha256:...).
	if strings.Contains(img, "@") {
		return false
	}
	// Pure variable reference like ${BASE_IMAGE} or $IMAGE.
	if isEnvVarRef(img) && !strings.HasSuffix(strings.ToLower(img), ":latest") {
		return false
	}

	// Only check for ':' in the final path component so registry ports (e.g. localhost:5000/app) are not mistaken for tags.
	lastSegment := img
	if idx := strings.LastIndex(img, "/"); idx != -1 {
		lastSegment = img[idx+1:]
	}

	colonIdx := strings.LastIndex(lastSegment, ":")
	if colonIdx == -1 {
		return true
	}
	tag := strings.TrimSpace(lastSegment[colonIdx+1:])
	return tag == "" || strings.EqualFold(tag, "latest")
}

// isSensitiveKey reports whether a variable/attribute name likely stores a secret or credential.
func isSensitiveKey(key string) bool {
	upper := strings.ToUpper(strings.TrimSpace(key))
	if upper == "" {
		return false
	}

	// Exclude common non-secret metadata/path suffixes.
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
		"PRIVATE_KEY",
		"AWS_SECRET",
		"ACCESS_KEY",
		"CLIENT_SECRET",
	} {
		if strings.Contains(upper, kw) {
			return true
		}
	}
	return false
}

// isEnvVarRef reports whether value references an environment/build variable like $VAR or ${VAR}.
func isEnvVarRef(val string) bool {
	trimmed := strings.TrimSpace(val)
	if trimmed == "" {
		return false
	}
	if strings.HasPrefix(trimmed, "${") && strings.HasSuffix(trimmed, "}") {
		return true
	}
	if strings.HasPrefix(trimmed, "$") && !strings.ContainsAny(trimmed, " \t") {
		return true
	}
	return false
}
