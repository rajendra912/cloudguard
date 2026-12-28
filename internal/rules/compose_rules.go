package rules

import (
	"fmt"
	"strconv"
	"strings"

	"github.com/rajendra912/cloudguard/internal/models"
	"github.com/rajendra912/cloudguard/internal/parser"
)

var sensitiveDBPorts = map[int]string{
	5432:  "PostgreSQL",
	3306:  "MySQL/MariaDB",
	27017: "MongoDB",
	6379:  "Redis",
}

// CG-CMP-001: Service runs container with privileged: true.
type cmp001Rule struct{}

func (cmp001Rule) Meta() RuleMetadata { return mustMeta("CG-CMP-001") }

func (r cmp001Rule) Evaluate(ast *parser.ComposeAST) []models.Finding {
	meta := r.Meta()
	var findings []models.Finding

	for _, svc := range ast.Services {
		if svc.Privileged {
			findings = append(findings, newFinding(
				meta,
				ast.FilePath,
				ast.Lines,
				svc.PrivilegedLine,
				svc.PrivilegedLine,
				fmt.Sprintf("Service %q runs with 'privileged: true', granting near-root access to the host.", svc.Name),
				"Remove 'privileged: true' and grant only the minimal Linux capabilities required via 'cap_add'.",
			))
		}
	}
	return findings
}

// CG-CMP-002: Database port exposed publicly without 127.0.0.1/localhost bind.
type cmp002Rule struct{}

func (cmp002Rule) Meta() RuleMetadata { return mustMeta("CG-CMP-002") }

func (r cmp002Rule) Evaluate(ast *parser.ComposeAST) []models.Finding {
	meta := r.Meta()
	var findings []models.Finding

	for _, svc := range ast.Services {
		for _, p := range svc.Ports {
			if isLoopbackHostIP(p.HostIP) {
				continue
			}
			dbPort, dbName, exposed := matchSensitiveDBPort(p.Target, p.Published)
			if exposed {
				findings = append(findings, newFinding(
					meta,
					ast.FilePath,
					ast.Lines,
					p.Line,
					p.Line,
					fmt.Sprintf("Service %q exposes %s port %d publicly (%q) without binding to 127.0.0.1.", svc.Name, dbName, dbPort, p.Raw),
					fmt.Sprintf("Bind the database port explicitly to localhost (e.g., \"127.0.0.1:%d:%d\") or use internal Docker networks without publishing the port.", dbPort, dbPort),
				))
			}
		}
	}
	return findings
}

func isLoopbackHostIP(ip string) bool {
	clean := strings.ToLower(strings.TrimSpace(ip))
	return clean == "127.0.0.1" || clean == "localhost" || clean == "::1"
}

func matchSensitiveDBPort(target, published string) (int, string, bool) {
	for _, spec := range []string{target, published} {
		spec = strings.TrimSpace(spec)
		if spec == "" {
			continue
		}
		if start, end, ok := parsePortRange(spec); ok {
			for port, name := range sensitiveDBPorts {
				if port >= start && port <= end {
					return port, name, true
				}
			}
		}
	}
	return 0, "", false
}

func parsePortRange(spec string) (int, int, bool) {
	if a, b, ok := strings.Cut(spec, "-"); ok {
		start, err1 := strconv.Atoi(strings.TrimSpace(a))
		end, err2 := strconv.Atoi(strings.TrimSpace(b))
		if err1 == nil && err2 == nil {
			return start, end, true
		}
		return 0, 0, false
	}
	n, err := strconv.Atoi(spec)
	if err != nil {
		return 0, 0, false
	}
	return n, n, true
}

// CG-CMP-003: Hardcoded password/secret in service environment.
type cmp003Rule struct{}

func (cmp003Rule) Meta() RuleMetadata { return mustMeta("CG-CMP-003") }

func (r cmp003Rule) Evaluate(ast *parser.ComposeAST) []models.Finding {
	meta := r.Meta()
	var findings []models.Finding

	for _, svc := range ast.Services {
		for _, env := range svc.Environment {
			if isSensitiveKey(env.Key) && env.HasValue && !isEnvVarRef(env.Value) {
				findings = append(findings, newFinding(
					meta,
					ast.FilePath,
					ast.Lines,
					env.Line,
					env.Line,
					fmt.Sprintf("Service %q hardcodes sensitive environment variable %q instead of referencing an external secret or ${VAR}.", svc.Name, env.Key),
					fmt.Sprintf("Reference an environment variable (e.g., %s: \"${%s}\") or mount Docker secrets.", env.Key, env.Key),
				))
			}
		}
	}
	return findings
}

// CG-CMP-004: Missing memory limit on service.
type cmp004Rule struct{}

func (cmp004Rule) Meta() RuleMetadata { return mustMeta("CG-CMP-004") }

func (r cmp004Rule) Evaluate(ast *parser.ComposeAST) []models.Finding {
	meta := r.Meta()
	var findings []models.Finding

	for _, svc := range ast.Services {
		if !svc.HasMemLimit {
			findings = append(findings, newFinding(
				meta,
				ast.FilePath,
				ast.Lines,
				svc.Line,
				svc.Line,
				fmt.Sprintf("Service %q has no memory limit configured, risking unbounded host RAM consumption and noisy-neighbor outages.", svc.Name),
				"Configure 'deploy.resources.limits.memory' (e.g., 512M) or 'mem_limit' for this service.",
			))
		}
	}
	return findings
}

// CG-CMP-005: Mounting /var/run/docker.sock into a container.
type cmp005Rule struct{}

func (cmp005Rule) Meta() RuleMetadata { return mustMeta("CG-CMP-005") }

func (r cmp005Rule) Evaluate(ast *parser.ComposeAST) []models.Finding {
	meta := r.Meta()
	var findings []models.Finding

	for _, svc := range ast.Services {
		for _, vol := range svc.Volumes {
			if mountsDockerSocket(vol) {
				findings = append(findings, newFinding(
					meta,
					ast.FilePath,
					ast.Lines,
					vol.Line,
					vol.Line,
					fmt.Sprintf("Service %q mounts the host Docker socket (%q), allowing trivial container escape to host root.", svc.Name, vol.Raw),
					"Remove the '/var/run/docker.sock' volume mount or isolate required API calls behind a least-privilege socket proxy.",
				))
			}
		}
	}
	return findings
}

func mountsDockerSocket(vol parser.ComposeVolume) bool {
	for _, s := range []string{vol.Source, vol.Target, vol.Raw} {
		lower := strings.ToLower(strings.TrimSpace(s))
		if strings.Contains(lower, "/var/run/docker.sock") || strings.Contains(lower, "docker.sock") {
			return true
		}
	}
	return false
}

// CG-CMP-006: Service image uses :latest or omits an explicit tag.
type cmp006Rule struct{}

func (cmp006Rule) Meta() RuleMetadata { return mustMeta("CG-CMP-006") }

func (r cmp006Rule) Evaluate(ast *parser.ComposeAST) []models.Finding {
	meta := r.Meta()
	var findings []models.Finding

	for _, svc := range ast.Services {
		if svc.Image == "" {
			continue
		}
		if hasUnpinnedTag(svc.Image) {
			findings = append(findings, newFinding(
				meta,
				ast.FilePath,
				ast.Lines,
				svc.ImageLine,
				svc.ImageLine,
				fmt.Sprintf("Service %q uses unpinned image %q (':latest' or no explicit tag).", svc.Name, svc.Image),
				"Pin the service image to an explicit version tag or SHA256 digest (e.g., postgres:16.4-alpine).",
			))
		}
	}
	return findings
}
