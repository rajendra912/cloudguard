package rules

import (
	"fmt"
	"strings"

	"github.com/rajendra912/cloudguard/internal/models"
	"github.com/rajendra912/cloudguard/internal/parser"
)

// CG-DKR-001: Base image uses :latest or omits an explicit tag.
type dkr001Rule struct{}

func (dkr001Rule) Meta() RuleMetadata { return mustMeta("CG-DKR-001") }

func (r dkr001Rule) Evaluate(ast *parser.DockerfileAST) []models.Finding {
	meta := r.Meta()
	priorAliases := make(map[string]struct{}, len(ast.Stages))
	var findings []models.Finding

	for _, stage := range ast.Stages {
		base := strings.TrimSpace(stage.BaseImage)
		baseLower := strings.ToLower(base)

		if baseLower != "scratch" {
			if _, isStageRef := priorAliases[baseLower]; !isStageRef && hasUnpinnedTag(base) {
				findings = append(findings, newFinding(
					meta,
					ast.FilePath,
					ast.Lines,
					stage.FromLine,
					stage.FromEndLine,
					fmt.Sprintf("Base image %q uses ':latest' or omits an explicit version tag.", base),
					"Pin the base image to a specific immutable version tag or SHA256 digest (e.g., alpine:3.20).",
				))
			}
		}

		if stage.Alias != "" {
			priorAliases[stage.Alias] = struct{}{}
		}
	}
	return findings
}

// CG-DKR-002: Final build stage does not specify a non-root USER instruction.
type dkr002Rule struct{}

func (dkr002Rule) Meta() RuleMetadata { return mustMeta("CG-DKR-002") }

func (r dkr002Rule) Evaluate(ast *parser.DockerfileAST) []models.Finding {
	if len(ast.Stages) == 0 {
		return nil
	}
	meta := r.Meta()
	finalStage := ast.Stages[len(ast.Stages)-1]

	var lastUser *parser.DockerfileInstruction
	for i := range finalStage.Instructions {
		inst := &finalStage.Instructions[i]
		if inst.Command == "USER" {
			lastUser = inst
		}
	}

	if lastUser == nil {
		// Recognize distroless/chainguard :nonroot base images as running non-root by default.
		if strings.HasSuffix(strings.ToLower(strings.TrimSpace(finalStage.BaseImage)), ":nonroot") {
			return nil
		}
		return []models.Finding{newFinding(
			meta,
			ast.FilePath,
			ast.Lines,
			finalStage.FromLine,
			finalStage.FromEndLine,
			fmt.Sprintf("Final stage (%q) does not specify a non-root USER instruction; container will run as root.", finalStage.BaseImage),
			"Create a dedicated unprivileged user and switch to it with 'USER <non-root-user>' before CMD/ENTRYPOINT.",
		)}
	}

	userSpec := ""
	if len(lastUser.Args) > 0 {
		userSpec = strings.TrimSpace(lastUser.Args[0])
	}
	if isRootUser(userSpec) {
		return []models.Finding{newFinding(
			meta,
			ast.FilePath,
			ast.Lines,
			lastUser.StartLine,
			lastUser.EndLine,
			fmt.Sprintf("Final stage switches to root user (%q).", userSpec),
			"Switch to a non-root user (e.g., 'USER appuser' or a non-zero UID such as 'USER 10001').",
		)}
	}
	return nil
}

func isRootUser(userSpec string) bool {
	if userSpec == "" {
		return true
	}
	// Format can be "user" or "user:group".
	userPart := userSpec
	if idx := strings.Index(userPart, ":"); idx != -1 {
		userPart = userPart[:idx]
	}
	userPart = strings.ToLower(strings.TrimSpace(userPart))
	return userPart == "" || userPart == "root" || userPart == "0"
}

// CG-DKR-003: Hardcoded secret/password/token in ENV or ARG instruction.
type dkr003Rule struct{}

func (dkr003Rule) Meta() RuleMetadata { return mustMeta("CG-DKR-003") }

func (r dkr003Rule) Evaluate(ast *parser.DockerfileAST) []models.Finding {
	meta := r.Meta()
	var findings []models.Finding

	checkInstructions := func(insts []parser.DockerfileInstruction) {
		for _, inst := range insts {
			if inst.Command != "ENV" && inst.Command != "ARG" {
				continue
			}
			for _, kv := range inst.KeyValues {
				if isSensitiveKey(kv.Key) && kv.HasValue && !isEnvVarRef(kv.Value) {
					findings = append(findings, newFinding(
						meta,
						ast.FilePath,
						ast.Lines,
						inst.StartLine,
						inst.EndLine,
						fmt.Sprintf("Hardcoded secret value assigned to sensitive %s key %q.", inst.Command, kv.Key),
						"Remove the hardcoded value from the Dockerfile; inject secrets at runtime or via BuildKit '--mount=type=secret'.",
					))
					break // One finding per offending ENV/ARG instruction line.
				}
			}
		}
	}

	checkInstructions(ast.Preamble)
	for _, stage := range ast.Stages {
		checkInstructions(stage.Instructions)
	}
	return findings
}

// CG-DKR-004: Using ADD for local files instead of COPY.
type dkr004Rule struct{}

func (dkr004Rule) Meta() RuleMetadata { return mustMeta("CG-DKR-004") }

func (r dkr004Rule) Evaluate(ast *parser.DockerfileAST) []models.Finding {
	meta := r.Meta()
	var findings []models.Finding

	for _, stage := range ast.Stages {
		for _, inst := range stage.Instructions {
			if inst.Command != "ADD" || len(inst.Args) < 2 {
				continue
			}
			sources := inst.Args[:len(inst.Args)-1]
			hasLocalNonArchive := false
			for _, src := range sources {
				if !isRemoteOrArchiveAddSource(src) {
					hasLocalNonArchive = true
					break
				}
			}
			if hasLocalNonArchive {
				findings = append(findings, newFinding(
					meta,
					ast.FilePath,
					ast.Lines,
					inst.StartLine,
					inst.EndLine,
					"ADD instruction used for local file copy; ADD performs implicit archive extraction and URL fetching.",
					"Replace 'ADD' with 'COPY' when copying local files into the image.",
				))
			}
		}
	}
	return findings
}

func isRemoteOrArchiveAddSource(src string) bool {
	lower := strings.ToLower(strings.TrimSpace(src))
	if strings.HasPrefix(lower, "http://") || strings.HasPrefix(lower, "https://") || strings.HasPrefix(lower, "git@") {
		return true
	}
	for _, ext := range []string{".tar", ".tar.gz", ".tgz", ".tar.bz2", ".tbz2", ".tar.xz", ".txz", ".tar.zst"} {
		if strings.HasSuffix(lower, ext) {
			return true
		}
	}
	return false
}

// CG-DKR-005: apt-get install without cleaning cache (rm -rf /var/lib/apt/lists/*).
type dkr005Rule struct{}

func (dkr005Rule) Meta() RuleMetadata { return mustMeta("CG-DKR-005") }

func (r dkr005Rule) Evaluate(ast *parser.DockerfileAST) []models.Finding {
	meta := r.Meta()
	var findings []models.Finding

	for _, stage := range ast.Stages {
		for _, inst := range stage.Instructions {
			if inst.Command != "RUN" {
				continue
			}
			cmdText := strings.ToLower(strings.Join(inst.Args, " "))
			if !strings.Contains(cmdText, "apt-get") || !strings.Contains(cmdText, "install") {
				continue
			}
			if !hasAptCacheCleanup(cmdText) {
				findings = append(findings, newFinding(
					meta,
					ast.FilePath,
					ast.Lines,
					inst.StartLine,
					inst.EndLine,
					"'apt-get install' executed without clearing '/var/lib/apt/lists/*' in the same RUN layer, inflating image size and registry/transfer cost.",
					"Append '&& rm -rf /var/lib/apt/lists/*' (and prefer '--no-install-recommends') in the same RUN instruction.",
				))
			}
		}
	}
	return findings
}

func hasAptCacheCleanup(cmdLower string) bool {
	return strings.Contains(cmdLower, "rm ") && strings.Contains(cmdLower, "/var/lib/apt/lists")
}

// CG-DKR-006: Missing HEALTHCHECK instruction in final stage.
type dkr006Rule struct{}

func (dkr006Rule) Meta() RuleMetadata { return mustMeta("CG-DKR-006") }

func (r dkr006Rule) Evaluate(ast *parser.DockerfileAST) []models.Finding {
	if len(ast.Stages) == 0 {
		return nil
	}
	meta := r.Meta()
	finalStage := ast.Stages[len(ast.Stages)-1]

	hasHealthcheck := false
	for _, inst := range finalStage.Instructions {
		if inst.Command != "HEALTHCHECK" {
			continue
		}
		if len(inst.Args) > 0 && strings.EqualFold(strings.TrimSpace(inst.Args[0]), "NONE") {
			hasHealthcheck = false
			continue
		}
		hasHealthcheck = true
	}

	if !hasHealthcheck {
		return []models.Finding{newFinding(
			meta,
			ast.FilePath,
			ast.Lines,
			finalStage.FromLine,
			finalStage.FromEndLine,
			fmt.Sprintf("Final stage (%q) does not define a HEALTHCHECK instruction.", finalStage.BaseImage),
			"Add a HEALTHCHECK instruction (e.g., HEALTHCHECK --interval=30s --timeout=3s CMD curl -f http://localhost:8080/health || exit 1).",
		)}
	}
	return nil
}
