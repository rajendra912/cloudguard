package rules

import (
	"fmt"
	"slices"
	"strings"

	"github.com/hashicorp/hcl/v2/hclsyntax"
	"github.com/rajendra912/cloudguard/internal/models"
	"github.com/rajendra912/cloudguard/internal/parser"
)

var sensitiveFirewallPorts = []int64{22, 3389, 5432, 3306}

// CG-TF-001: Security Group / Firewall opens 0.0.0.0/0 (or ::/0) on sensitive ports (22, 3389, 5432, 3306).
type tf001Rule struct{}

func (tf001Rule) Meta() RuleMetadata { return mustMeta("CG-TF-001") }

func (r tf001Rule) Evaluate(ast *parser.TerraformAST) []models.Finding {
	meta := r.Meta()
	var findings []models.Finding

	for _, block := range ast.Body.Blocks {
		if block.Type != "resource" || len(block.Labels) < 2 {
			continue
		}
		resType, resName := block.Labels[0], block.Labels[1]

		switch resType {
		case "aws_security_group":
			for _, nested := range block.Body.Blocks {
				if nested.Type != "ingress" {
					continue
				}
				if hasOpenCIDR(nested.Body) {
					if port, exposed := awsBodyExposesSensitivePort(nested.Body); exposed {
						findings = append(findings, newFinding(
							meta,
							ast.FilePath,
							ast.Lines,
							nested.DefRange().Start.Line,
							nested.Range().End.Line,
							fmt.Sprintf("Security group %q exposes sensitive port %d to the public internet (0.0.0.0/0 or ::/0).", resName, port),
							"Restrict ingress cidr_blocks to trusted VPN/VPC CIDR ranges instead of 0.0.0.0/0.",
						))
					}
				}
			}

		case "aws_security_group_rule":
			if attr, ok := block.Body.Attributes["type"]; ok {
				if ruleType, ok := parser.StaticString(attr.Expr); ok && !strings.EqualFold(ruleType, "ingress") {
					continue
				}
			}
			if hasOpenCIDR(block.Body) {
				if port, exposed := awsBodyExposesSensitivePort(block.Body); exposed {
					findings = append(findings, newFinding(
						meta,
						ast.FilePath,
						ast.Lines,
						block.DefRange().Start.Line,
						block.Range().End.Line,
						fmt.Sprintf("Security group rule %q exposes sensitive port %d to 0.0.0.0/0 or ::/0.", resName, port),
						"Restrict cidr_blocks to a narrow internal CIDR range or reference a source_security_group_id.",
					))
				}
			}

		case "google_compute_firewall":
			if !hasOpenSourceRanges(block.Body) {
				continue
			}
			for _, allow := range block.Body.Blocks {
				if allow.Type != "allow" {
					continue
				}
				if port, exposed := gcpAllowExposesSensitivePort(allow.Body); exposed {
					findings = append(findings, newFinding(
						meta,
						ast.FilePath,
						ast.Lines,
						allow.DefRange().Start.Line,
						allow.Range().End.Line,
						fmt.Sprintf("GCP firewall %q exposes sensitive port %d to 0.0.0.0/0 or ::/0.", resName, port),
						"Restrict source_ranges to internal subnets or use Identity-Aware Proxy (IAP) ranges.",
					))
				}
			}
		}
	}

	return findings
}

func hasOpenCIDR(body *hclsyntax.Body) bool {
	for _, attrName := range []string{"cidr_blocks", "ipv6_cidr_blocks"} {
		attr, ok := body.Attributes[attrName]
		if !ok {
			continue
		}
		for _, cidr := range parser.StaticStringSlice(attr.Expr) {
			c := strings.TrimSpace(cidr)
			if c == "0.0.0.0/0" || c == "::/0" {
				return true
			}
		}
	}
	return false
}

func hasOpenSourceRanges(body *hclsyntax.Body) bool {
	attr, ok := body.Attributes["source_ranges"]
	if !ok {
		return false
	}
	for _, cidr := range parser.StaticStringSlice(attr.Expr) {
		c := strings.TrimSpace(cidr)
		if c == "0.0.0.0/0" || c == "::/0" {
			return true
		}
	}
	return false
}

func awsBodyExposesSensitivePort(body *hclsyntax.Body) (int64, bool) {
	proto := ""
	if attr, ok := body.Attributes["protocol"]; ok {
		if p, ok := parser.StaticString(attr.Expr); ok {
			proto = strings.TrimSpace(p)
		}
	}

	var fromPort, toPort int64
	hasFrom, hasTo := false, false
	if attr, ok := body.Attributes["from_port"]; ok {
		fromPort, hasFrom = parser.StaticInt(attr.Expr)
	}
	if attr, ok := body.Attributes["to_port"]; ok {
		toPort, hasTo = parser.StaticInt(attr.Expr)
	}

	// AWS protocol "-1" (all traffic) with 0..0 opens all ports.
	if proto == "-1" && (!hasFrom || fromPort == 0) && (!hasTo || toPort == 0) {
		return sensitiveFirewallPorts[0], true
	}

	if hasFrom && hasTo {
		for _, p := range sensitiveFirewallPorts {
			if p >= fromPort && p <= toPort {
				return p, true
			}
		}
	}
	return 0, false
}

func gcpAllowExposesSensitivePort(body *hclsyntax.Body) (int64, bool) {
	portsAttr, ok := body.Attributes["ports"]
	if !ok {
		// Omitting ports in a GCP allow block allows all ports for the protocol.
		return sensitiveFirewallPorts[0], true
	}
	for _, spec := range parser.StaticStringSlice(portsAttr.Expr) {
		start, end, ok := parsePortRange(strings.TrimSpace(spec))
		if !ok {
			continue
		}
		for _, p := range sensitiveFirewallPorts {
			if p >= int64(start) && p <= int64(end) {
				return p, true
			}
		}
	}
	return 0, false
}

// CG-TF-002: Public S3 / GCS storage bucket.
type tf002Rule struct{}

func (tf002Rule) Meta() RuleMetadata { return mustMeta("CG-TF-002") }

func (r tf002Rule) Evaluate(ast *parser.TerraformAST) []models.Finding {
	meta := r.Meta()
	var findings []models.Finding

	publicACLs := []string{"public-read", "public-read-write", "authenticated-read"}
	publicGCPMembers := []string{"allusers", "allauthenticatedusers"}
	publicGCPACLs := []string{"publicread", "publicreadwrite"}

	for _, block := range ast.Body.Blocks {
		if block.Type != "resource" || len(block.Labels) < 2 {
			continue
		}
		resType, resName := block.Labels[0], block.Labels[1]

		switch resType {
		case "aws_s3_bucket", "aws_s3_bucket_acl":
			if attr, ok := block.Body.Attributes["acl"]; ok {
				if val, ok := parser.StaticString(attr.Expr); ok && slices.Contains(publicACLs, strings.ToLower(strings.TrimSpace(val))) {
					findings = append(findings, newFinding(
						meta,
						ast.FilePath,
						ast.Lines,
						attr.Range().Start.Line,
						attr.Range().End.Line,
						fmt.Sprintf("S3 bucket resource %q sets public ACL %q.", resName, val),
						"Set acl = \"private\" and attach an aws_s3_bucket_public_access_block with all public access blocked.",
					))
				}
			}

		case "google_storage_bucket_iam_member":
			if attr, ok := block.Body.Attributes["member"]; ok {
				if val, ok := parser.StaticString(attr.Expr); ok && slices.Contains(publicGCPMembers, strings.ToLower(strings.TrimSpace(val))) {
					findings = append(findings, newFinding(
						meta,
						ast.FilePath,
						ast.Lines,
						attr.Range().Start.Line,
						attr.Range().End.Line,
						fmt.Sprintf("GCS bucket IAM member %q grants public access to %q.", resName, val),
						"Remove allUsers/allAuthenticatedUsers and grant access only to specific service accounts or groups.",
					))
				}
			}

		case "google_storage_bucket_iam_binding":
			if attr, ok := block.Body.Attributes["members"]; ok {
				for _, m := range parser.StaticStringSlice(attr.Expr) {
					if slices.Contains(publicGCPMembers, strings.ToLower(strings.TrimSpace(m))) {
						findings = append(findings, newFinding(
							meta,
							ast.FilePath,
							ast.Lines,
							attr.Range().Start.Line,
							attr.Range().End.Line,
							fmt.Sprintf("GCS bucket IAM binding %q grants public access to %q.", resName, m),
							"Remove allUsers/allAuthenticatedUsers from members.",
						))
						break
					}
				}
			}

		case "google_storage_bucket_acl":
			if attr, ok := block.Body.Attributes["predefined_acl"]; ok {
				if val, ok := parser.StaticString(attr.Expr); ok && slices.Contains(publicGCPACLs, strings.ToLower(strings.TrimSpace(val))) {
					findings = append(findings, newFinding(
						meta,
						ast.FilePath,
						ast.Lines,
						attr.Range().Start.Line,
						attr.Range().End.Line,
						fmt.Sprintf("GCS bucket ACL %q configures public predefined_acl %q.", resName, val),
						"Use predefined_acl = \"private\" and enable uniform bucket-level access.",
					))
				}
			}
		}
	}

	return findings
}

// CG-TF-003: Unencrypted database or storage volume.
type tf003Rule struct{}

func (tf003Rule) Meta() RuleMetadata { return mustMeta("CG-TF-003") }

func (r tf003Rule) Evaluate(ast *parser.TerraformAST) []models.Finding {
	meta := r.Meta()
	var findings []models.Finding

	for _, block := range ast.Body.Blocks {
		if block.Type != "resource" || len(block.Labels) < 2 {
			continue
		}
		resType, resName := block.Labels[0], block.Labels[1]

		switch resType {
		case "aws_ebs_volume":
			attr, exists := block.Body.Attributes["encrypted"]
			if !exists {
				findings = append(findings, newFinding(
					meta,
					ast.FilePath,
					ast.Lines,
					block.DefRange().Start.Line,
					block.DefRange().End.Line,
					fmt.Sprintf("EBS volume %q does not enable encryption at rest (encrypted defaults to false).", resName),
					"Set 'encrypted = true' on the aws_ebs_volume resource.",
				))
			} else if val, ok := parser.StaticBool(attr.Expr); ok && !val {
				findings = append(findings, newFinding(
					meta,
					ast.FilePath,
					ast.Lines,
					attr.Range().Start.Line,
					attr.Range().End.Line,
					fmt.Sprintf("EBS volume %q explicitly disables encryption (encrypted = false).", resName),
					"Set 'encrypted = true' (and optionally specify a KMS key via kms_key_id).",
				))
			}

		case "aws_db_instance", "aws_rds_cluster":
			attr, exists := block.Body.Attributes["storage_encrypted"]
			if !exists {
				findings = append(findings, newFinding(
					meta,
					ast.FilePath,
					ast.Lines,
					block.DefRange().Start.Line,
					block.DefRange().End.Line,
					fmt.Sprintf("RDS resource %q does not enable storage encryption (storage_encrypted defaults to false).", resName),
					"Set 'storage_encrypted = true' on the RDS resource.",
				))
			} else if val, ok := parser.StaticBool(attr.Expr); ok && !val {
				findings = append(findings, newFinding(
					meta,
					ast.FilePath,
					ast.Lines,
					attr.Range().Start.Line,
					attr.Range().End.Line,
					fmt.Sprintf("RDS resource %q explicitly disables storage encryption (storage_encrypted = false).", resName),
					"Set 'storage_encrypted = true' to protect database data at rest.",
				))
			}

		case "aws_instance":
			for _, nested := range block.Body.Blocks {
				if nested.Type != "root_block_device" && nested.Type != "ebs_block_device" {
					continue
				}
				if attr, ok := nested.Body.Attributes["encrypted"]; ok {
					if val, ok := parser.StaticBool(attr.Expr); ok && !val {
						findings = append(findings, newFinding(
							meta,
							ast.FilePath,
							ast.Lines,
							attr.Range().Start.Line,
							attr.Range().End.Line,
							fmt.Sprintf("Block device in aws_instance %q explicitly disables encryption (encrypted = false).", resName),
							"Set 'encrypted = true' inside the block device configuration.",
						))
					}
				}
			}
		}
	}

	return findings
}

// CG-TF-004: Oversized instance type on dev/staging resource.
type tf004Rule struct{}

func (tf004Rule) Meta() RuleMetadata { return mustMeta("CG-TF-004") }

func (r tf004Rule) Evaluate(ast *parser.TerraformAST) []models.Finding {
	meta := r.Meta()
	var findings []models.Finding

	instanceAttrByType := map[string]string{
		"aws_instance":            "instance_type",
		"google_compute_instance": "machine_type",
		"aws_db_instance":         "instance_class",
	}

	for _, block := range ast.Body.Blocks {
		if block.Type != "resource" || len(block.Labels) < 2 {
			continue
		}
		resType, resName := block.Labels[0], block.Labels[1]
		attrName, tracked := instanceAttrByType[resType]
		if !tracked {
			continue
		}

		if !isDevOrStagingResource(resName, block.Body) {
			continue
		}

		attr, ok := block.Body.Attributes[attrName]
		if !ok {
			continue
		}
		instType, ok := parser.StaticString(attr.Expr)
		if !ok {
			continue
		}
		if isOversizedInstanceType(instType) {
			findings = append(findings, newFinding(
				meta,
				ast.FilePath,
				ast.Lines,
				attr.Range().Start.Line,
				attr.Range().End.Line,
				fmt.Sprintf("Non-production resource %q (%s) uses oversized instance type %q.", resName, resType, instType),
				"Right-size dev/staging compute instances to smaller burstable tiers (e.g., t3.medium, e2-medium, or db.t3.medium).",
			))
		}
	}

	return findings
}

func isDevOrStagingResource(resName string, body *hclsyntax.Body) bool {
	if containsNonProdEnvToken(resName) {
		return true
	}
	for _, mapAttr := range []string{"tags", "labels"} {
		attr, ok := body.Attributes[mapAttr]
		if !ok {
			continue
		}
		for k, v := range parser.StaticStringMap(attr.Expr) {
			if containsNonProdEnvToken(v) || (strings.EqualFold(k, "env") && containsNonProdEnvToken(v)) {
				return true
			}
		}
	}
	if nameAttr, ok := body.Attributes["name"]; ok {
		if nameVal, ok := parser.StaticString(nameAttr.Expr); ok && containsNonProdEnvToken(nameVal) {
			return true
		}
	}
	return false
}

func containsNonProdEnvToken(s string) bool {
	tokens := strings.FieldsFunc(strings.ToLower(s), func(r rune) bool {
		return r == '-' || r == '_' || r == '.' || r == ' ' || r == '/'
	})
	for _, tok := range tokens {
		switch tok {
		case "dev", "development", "staging", "stage", "stg":
			return true
		}
	}
	return false
}

func isOversizedInstanceType(instType string) bool {
	lower := strings.ToLower(strings.TrimSpace(instType))
	if strings.Contains(lower, "xlarge") || strings.HasSuffix(lower, ".metal") {
		return true
	}
	// GCP / Azure numeric vCPU suffixes (e.g. n2-standard-16, e2-highmem-32).
	for _, suffix := range []string{"-16", "-32", "-48", "-64", "-80", "-96", "-128"} {
		if strings.HasSuffix(lower, suffix) {
			return true
		}
	}
	return false
}

// CG-TF-005: Legacy gp2 EBS volume or oversized volume > 500GB.
type tf005Rule struct{}

func (tf005Rule) Meta() RuleMetadata { return mustMeta("CG-TF-005") }

func (r tf005Rule) Evaluate(ast *parser.TerraformAST) []models.Finding {
	meta := r.Meta()
	var findings []models.Finding

	checkVolumeBody := func(resName string, body *hclsyntax.Body, typeAttrName, sizeAttrName string) {
		if attr, ok := body.Attributes[typeAttrName]; ok {
			if vType, ok := parser.StaticString(attr.Expr); ok && strings.EqualFold(strings.TrimSpace(vType), "gp2") {
				findings = append(findings, newFinding(
					meta,
					ast.FilePath,
					ast.Lines,
					attr.Range().Start.Line,
					attr.Range().End.Line,
					fmt.Sprintf("Volume in %q uses legacy 'gp2' storage type, which is ~20%% more expensive per GB than 'gp3' with lower baseline IOPS.", resName),
					fmt.Sprintf("Migrate %s from \"gp2\" to \"gp3\" for immediate cost savings and better baseline performance.", typeAttrName),
				))
			}
		}
		if attr, ok := body.Attributes[sizeAttrName]; ok {
			if size, ok := parser.StaticInt(attr.Expr); ok && size > 500 {
				findings = append(findings, newFinding(
					meta,
					ast.FilePath,
					ast.Lines,
					attr.Range().Start.Line,
					attr.Range().End.Line,
					fmt.Sprintf("Volume in %q allocates %d GB (> 500 GB), which may indicate over-provisioned storage cost.", resName, size),
					"Verify storage capacity requirements and right-size the EBS volume or use lifecycle policies/S3 for cold data.",
				))
			}
		}
	}

	for _, block := range ast.Body.Blocks {
		if block.Type != "resource" || len(block.Labels) < 2 {
			continue
		}
		resType, resName := block.Labels[0], block.Labels[1]

		if resType == "aws_ebs_volume" {
			checkVolumeBody(resName, block.Body, "type", "size")
		}

		for _, nested := range block.Body.Blocks {
			if nested.Type == "root_block_device" || nested.Type == "ebs_block_device" {
				checkVolumeBody(resName, nested.Body, "volume_type", "volume_size")
			}
		}
	}

	return findings
}

// CG-TF-006: Hardcoded credentials inside Terraform resource or provider blocks.
type tf006Rule struct{}

func (tf006Rule) Meta() RuleMetadata { return mustMeta("CG-TF-006") }

func (r tf006Rule) Evaluate(ast *parser.TerraformAST) []models.Finding {
	meta := r.Meta()
	var findings []models.Finding

	var walkBody func(owner string, body *hclsyntax.Body)
	walkBody = func(owner string, body *hclsyntax.Body) {
		for attrName, attr := range body.Attributes {
			if !isTerraformCredentialAttr(attrName) {
				continue
			}
			val, isLiteral := parser.StaticString(attr.Expr)
			if isLiteral && strings.TrimSpace(val) != "" {
				findings = append(findings, newFinding(
					meta,
					ast.FilePath,
					ast.Lines,
					attr.Range().Start.Line,
					attr.Range().End.Line,
					fmt.Sprintf("Hardcoded credential literal assigned to attribute %q in %s.", attrName, owner),
					"Replace hardcoded credentials with a sensitive Terraform variable (var.*), environment variables, IAM roles, or a secrets manager data source.",
				))
			}
		}
		for _, nested := range body.Blocks {
			walkBody(owner+"."+nested.Type, nested.Body)
		}
	}

	for _, block := range ast.Body.Blocks {
		if block.Type != "resource" && block.Type != "provider" {
			continue
		}
		owner := block.Type
		if len(block.Labels) > 0 {
			owner += " " + strings.Join(block.Labels, ".")
		}
		walkBody(owner, block.Body)
	}

	return findings
}

func isTerraformCredentialAttr(name string) bool {
	lower := strings.ToLower(strings.TrimSpace(name))
	switch lower {
	case "access_key", "secret_key", "password", "master_password", "admin_password", "token", "api_key", "private_key", "secret", "client_secret":
		return true
	default:
		return false
	}
}
