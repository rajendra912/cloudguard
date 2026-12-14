package rules

import (
	"slices"
	"strings"

	"github.com/rajendra912/cloudguard/internal/models"
)

// TargetType identifies which IaC artifact type a rule inspects.
type TargetType string

const (
	TargetDockerfile TargetType = "dockerfile"
	TargetCompose    TargetType = "compose"
	TargetTerraform  TargetType = "terraform"
)

// RuleMetadata describes a built-in Layer 1 static audit rule.
type RuleMetadata struct {
	ID          string
	Target      TargetType
	Severity    models.Severity
	Category    models.Category
	Title       string
	Description string
}

var builtinCatalog = []RuleMetadata{
	// Dockerfile rules (CG-DKR)
	{
		ID:          "CG-DKR-001",
		Target:      TargetDockerfile,
		Severity:    models.SeverityMedium,
		Category:    models.CategorySecurity,
		Title:       "Unpinned Base Image Tag",
		Description: "Base image uses the :latest tag or omits an explicit image tag.",
	},
	{
		ID:          "CG-DKR-002",
		Target:      TargetDockerfile,
		Severity:    models.SeverityHigh,
		Category:    models.CategorySecurity,
		Title:       "Missing Non-Root USER",
		Description: "Final build stage does not specify a non-root USER instruction.",
	},
	{
		ID:          "CG-DKR-003",
		Target:      TargetDockerfile,
		Severity:    models.SeverityCritical,
		Category:    models.CategorySecurity,
		Title:       "Hardcoded Secret in ENV/ARG",
		Description: "Hardcoded secret, password, or token detected in ENV or ARG instruction.",
	},
	{
		ID:          "CG-DKR-004",
		Target:      TargetDockerfile,
		Severity:    models.SeverityLow,
		Category:    models.CategorySecurity,
		Title:       "ADD Used for Local Files",
		Description: "ADD instruction used for local files instead of COPY.",
	},
	{
		ID:          "CG-DKR-005",
		Target:      TargetDockerfile,
		Severity:    models.SeverityMedium,
		Category:    models.CategoryCost,
		Title:       "Uncleaned apt-get Cache",
		Description: "apt-get install executed without cleaning cache (rm -rf /var/lib/apt/lists/*).",
	},
	{
		ID:          "CG-DKR-006",
		Target:      TargetDockerfile,
		Severity:    models.SeverityLow,
		Category:    models.CategorySecurity,
		Title:       "Missing HEALTHCHECK Instruction",
		Description: "Final build stage does not define a HEALTHCHECK instruction.",
	},

	// Docker Compose rules (CG-CMP)
	{
		ID:          "CG-CMP-001",
		Target:      TargetCompose,
		Severity:    models.SeverityCritical,
		Category:    models.CategorySecurity,
		Title:       "Privileged Container Enabled",
		Description: "Service runs container with privileged: true.",
	},
	{
		ID:          "CG-CMP-002",
		Target:      TargetCompose,
		Severity:    models.SeverityCritical,
		Category:    models.CategorySecurity,
		Title:       "Database Port Exposed Publicly",
		Description: "Database port (5432, 3306, 27017, 6379) exposed on 0.0.0.0 or without 127.0.0.1 bind.",
	},
	{
		ID:          "CG-CMP-003",
		Target:      TargetCompose,
		Severity:    models.SeverityHigh,
		Category:    models.CategorySecurity,
		Title:       "Hardcoded Environment Secret",
		Description: "Raw password or secret hardcoded in environment instead of ${VAR} reference.",
	},
	{
		ID:          "CG-CMP-004",
		Target:      TargetCompose,
		Severity:    models.SeverityMedium,
		Category:    models.CategoryCost,
		Title:       "Missing Memory Limit",
		Description: "Service does not define a memory limit (mem_limit or deploy.resources.limits.memory).",
	},
	{
		ID:          "CG-CMP-005",
		Target:      TargetCompose,
		Severity:    models.SeverityCritical,
		Category:    models.CategorySecurity,
		Title:       "Docker Socket Mounted",
		Description: "Service volume mounts host /var/run/docker.sock.",
	},
	{
		ID:          "CG-CMP-006",
		Target:      TargetCompose,
		Severity:    models.SeverityMedium,
		Category:    models.CategorySecurity,
		Title:       "Unpinned Service Image Tag",
		Description: "Service image uses the :latest tag or omits an explicit image tag.",
	},

	// Terraform rules (CG-TF)
	{
		ID:          "CG-TF-001",
		Target:      TargetTerraform,
		Severity:    models.SeverityCritical,
		Category:    models.CategorySecurity,
		Title:       "Open Sensitive Firewall Port",
		Description: "Security Group or Firewall opens 0.0.0.0/0 on sensitive port (22, 3389, 5432, 3306).",
	},
	{
		ID:          "CG-TF-002",
		Target:      TargetTerraform,
		Severity:    models.SeverityCritical,
		Category:    models.CategorySecurity,
		Title:       "Public Storage Bucket",
		Description: "S3 or GCS bucket configured with public access (public-read or allUsers).",
	},
	{
		ID:          "CG-TF-003",
		Target:      TargetTerraform,
		Severity:    models.SeverityHigh,
		Category:    models.CategorySecurity,
		Title:       "Unencrypted Database or Storage",
		Description: "Database or storage volume disables encryption (encrypted = false or storage_encrypted = false).",
	},
	{
		ID:          "CG-TF-004",
		Target:      TargetTerraform,
		Severity:    models.SeverityMedium,
		Category:    models.CategoryCost,
		Title:       "Oversized Non-Production Instance",
		Description: "Oversized instance type (xlarge, 2xlarge, 16, 32) on resource named or tagged dev/staging.",
	},
	{
		ID:          "CG-TF-005",
		Target:      TargetTerraform,
		Severity:    models.SeverityLow,
		Category:    models.CategoryCost,
		Title:       "Legacy or Oversized EBS Volume",
		Description: "EBS volume uses legacy gp2 type (prefer gp3) or exceeds 500GB without justification.",
	},
	{
		ID:          "CG-TF-006",
		Target:      TargetTerraform,
		Severity:    models.SeverityCritical,
		Category:    models.CategorySecurity,
		Title:       "Hardcoded Cloud Credentials",
		Description: "Hardcoded credentials (access_key, secret_key, password) inside resource or provider block.",
	},
}

// AllRules returns a defensive copy of all 18 built-in static rule definitions.
func AllRules() []RuleMetadata {
	return slices.Clone(builtinCatalog)
}

// FindRule looks up a built-in rule by ID (case-insensitive).
func FindRule(id string) (RuleMetadata, bool) {
	needle := strings.ToUpper(strings.TrimSpace(id))
	for _, r := range builtinCatalog {
		if r.ID == needle {
			return r, true
		}
	}
	return RuleMetadata{}, false
}
