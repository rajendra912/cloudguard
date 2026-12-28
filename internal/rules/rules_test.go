package rules

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/rajendra912/cloudguard/internal/models"
	"github.com/rajendra912/cloudguard/internal/parser"
)

func collectRuleIDs(findings []models.Finding) map[string]int {
	m := make(map[string]int, len(findings))
	for _, f := range findings {
		m[f.RuleID]++
	}
	return m
}

func TestAll18RulesOnVulnerableFixtures(t *testing.T) {
	reg := NewRegistry(nil)

	t.Run("Dockerfile CG-DKR-001..006", func(t *testing.T) {
		raw, err := os.ReadFile(filepath.Join("..", "..", "testdata", "vulnerable", "Dockerfile"))
		if err != nil {
			t.Fatalf("read fixture: %v", err)
		}
		ast, err := parser.ParseDockerfile("testdata/vulnerable/Dockerfile", raw)
		if err != nil {
			t.Fatalf("parse fixture: %v", err)
		}
		findings := reg.EvaluateDockerfile(ast)
		got := collectRuleIDs(findings)
		for _, wantID := range []string{"CG-DKR-001", "CG-DKR-002", "CG-DKR-003", "CG-DKR-004", "CG-DKR-005", "CG-DKR-006"} {
			if got[wantID] != 1 {
				t.Errorf("expected 1 finding for %s, got %d (all=%v)", wantID, got[wantID], got)
			}
		}
		for _, f := range findings {
			if f.StartLine <= 0 || f.CodeSnippet == "" || f.Message == "" || f.Remediation == "" {
				t.Errorf("incomplete finding fields for %s: %+v", f.RuleID, f)
			}
			if f.Source != models.SourceStatic {
				t.Errorf("expected static source for %s, got %q", f.RuleID, f.Source)
			}
		}
	})

	t.Run("Docker Compose CG-CMP-001..006", func(t *testing.T) {
		raw, err := os.ReadFile(filepath.Join("..", "..", "testdata", "vulnerable", "docker-compose.yml"))
		if err != nil {
			t.Fatalf("read fixture: %v", err)
		}
		ast, err := parser.ParseCompose("testdata/vulnerable/docker-compose.yml", raw)
		if err != nil {
			t.Fatalf("parse fixture: %v", err)
		}
		findings := reg.EvaluateCompose(ast)
		got := collectRuleIDs(findings)
		for _, wantID := range []string{"CG-CMP-001", "CG-CMP-002", "CG-CMP-003", "CG-CMP-004", "CG-CMP-005", "CG-CMP-006"} {
			if got[wantID] != 1 {
				t.Errorf("expected 1 finding for %s, got %d (all=%v)", wantID, got[wantID], got)
			}
		}
	})

	t.Run("Terraform CG-TF-001..006", func(t *testing.T) {
		raw, err := os.ReadFile(filepath.Join("..", "..", "testdata", "vulnerable", "main.tf"))
		if err != nil {
			t.Fatalf("read fixture: %v", err)
		}
		ast, err := parser.ParseTerraform("testdata/vulnerable/main.tf", raw)
		if err != nil {
			t.Fatalf("parse fixture: %v", err)
		}
		findings := reg.EvaluateTerraform(ast)
		got := collectRuleIDs(findings)
		for _, wantID := range []string{"CG-TF-001", "CG-TF-002", "CG-TF-003", "CG-TF-004", "CG-TF-005", "CG-TF-006"} {
			if got[wantID] != 1 {
				t.Errorf("expected 1 finding for %s, got %d (all=%v)", wantID, got[wantID], got)
			}
		}
	})
}

func TestZeroFindingsOnSecureFixtures(t *testing.T) {
	reg := NewRegistry(nil)

	dfRaw, err := os.ReadFile(filepath.Join("..", "..", "testdata", "secure", "Dockerfile"))
	if err != nil {
		t.Fatalf("read secure Dockerfile: %v", err)
	}
	dfAST, err := parser.ParseDockerfile("testdata/secure/Dockerfile", dfRaw)
	if err != nil {
		t.Fatalf("parse secure Dockerfile: %v", err)
	}
	if findings := reg.EvaluateDockerfile(dfAST); len(findings) != 0 {
		t.Errorf("expected 0 findings on secure Dockerfile, got %d: %+v", len(findings), findings)
	}

	cmpRaw, err := os.ReadFile(filepath.Join("..", "..", "testdata", "secure", "docker-compose.yml"))
	if err != nil {
		t.Fatalf("read secure compose: %v", err)
	}
	cmpAST, err := parser.ParseCompose("testdata/secure/docker-compose.yml", cmpRaw)
	if err != nil {
		t.Fatalf("parse secure compose: %v", err)
	}
	if findings := reg.EvaluateCompose(cmpAST); len(findings) != 0 {
		t.Errorf("expected 0 findings on secure docker-compose.yml, got %d: %+v", len(findings), findings)
	}

	tfRaw, err := os.ReadFile(filepath.Join("..", "..", "testdata", "secure", "main.tf"))
	if err != nil {
		t.Fatalf("read secure main.tf: %v", err)
	}
	tfAST, err := parser.ParseTerraform("testdata/secure/main.tf", tfRaw)
	if err != nil {
		t.Fatalf("parse secure main.tf: %v", err)
	}
	if findings := reg.EvaluateTerraform(tfAST); len(findings) != 0 {
		t.Errorf("expected 0 findings on secure main.tf, got %d: %+v", len(findings), findings)
	}
}

func TestDockerfileMultiStageAndEdgeCases(t *testing.T) {
	reg := NewRegistry(nil)

	t.Run("stage alias, scratch, distroless nonroot, empty ARG, URL/tar ADD, cleaned apt", func(t *testing.T) {
		df := `FROM golang:1.23.0 AS builder
ARG API_KEY
ENV API_KEY=$API_KEY
ADD https://example.com/tool.tar.gz /tmp/
ADD bundle.tar.gz /opt/
RUN apt-get update && apt-get install -y --no-install-recommends ca-certificates && rm -rf /var/lib/apt/lists/*

FROM builder AS tester
RUN echo testing

FROM gcr.io/distroless/static:nonroot
COPY --from=builder /out/app /app
HEALTHCHECK CMD ["/app", "--health"]
`
		ast, err := parser.ParseDockerfile("Dockerfile", []byte(df))
		if err != nil {
			t.Fatalf("parse failed: %v", err)
		}
		if findings := reg.EvaluateDockerfile(ast); len(findings) != 0 {
			t.Errorf("expected 0 findings, got %+v", findings)
		}
	})

	t.Run("USER switching back to root triggers CG-DKR-002", func(t *testing.T) {
		df := `FROM alpine:3.20
USER appuser
USER 0
HEALTHCHECK CMD ["true"]
`
		ast, err := parser.ParseDockerfile("Dockerfile", []byte(df))
		if err != nil {
			t.Fatalf("parse failed: %v", err)
		}
		got := collectRuleIDs(reg.EvaluateDockerfile(ast))
		if got["CG-DKR-002"] != 1 {
			t.Errorf("expected CG-DKR-002 on USER 0, got %v", got)
		}
	})
}

func TestTerraformGCPAndOversizedVolumeEdgeCases(t *testing.T) {
	reg := NewRegistry(nil)

	tf := `
resource "google_compute_firewall" "open_db" {
  source_ranges = ["0.0.0.0/0"]
  allow {
    protocol = "tcp"
    ports    = ["5400-5500"]
  }
}

resource "google_storage_bucket_iam_member" "public_read" {
  bucket = "my-bucket"
  role   = "roles/storage.objectViewer"
  member = "allUsers"
}

resource "aws_db_instance" "unencrypted_db" {
  engine         = "postgres"
  instance_class = "db.t3.medium"
}

resource "google_compute_instance" "staging_box" {
  machine_type = "n2-standard-16"
  labels = {
    env = "staging"
  }
}

resource "aws_ebs_volume" "huge_vol" {
  encrypted = true
  type      = "gp3"
  size      = 1000
}
`
	ast, err := parser.ParseTerraform("gcp.tf", []byte(tf))
	if err != nil {
		t.Fatalf("parse failed: %v", err)
	}
	got := collectRuleIDs(reg.EvaluateTerraform(ast))
	for _, want := range []string{"CG-TF-001", "CG-TF-002", "CG-TF-003", "CG-TF-004", "CG-TF-005"} {
		if got[want] != 1 {
			t.Errorf("expected 1 finding for %s, got %d (all=%v)", want, got[want], got)
		}
	}
}

func TestDisabledRulesAndInlineIgnore(t *testing.T) {
	t.Run("Dockerfile previous-line ignore and disabled_rules", func(t *testing.T) {
		df := `# cloudguard:ignore CG-DKR-001
FROM ubuntu:latest
# cloudguard:ignore CG-DKR-003
ENV API_SECRET=hardcoded123
ADD local.txt /app/
USER appuser
HEALTHCHECK CMD ["true"]
`
		ast, err := parser.ParseDockerfile("Dockerfile", []byte(df))
		if err != nil {
			t.Fatalf("parse failed: %v", err)
		}

		// CG-DKR-001 and CG-DKR-003 suppressed by comments; disable CG-DKR-004 via config.
		reg := NewRegistry([]string{"CG-DKR-004"})
		if findings := reg.EvaluateDockerfile(ast); len(findings) != 0 {
			t.Errorf("expected 0 findings after ignore + disabled_rules, got %+v", findings)
		}
	})

	t.Run("Compose inline and previous-line ignore", func(t *testing.T) {
		yml := `services:
  app:
    image: nginx:latest # cloudguard:ignore CG-CMP-006
    # cloudguard:ignore CG-CMP-001
    privileged: true
    mem_limit: 256m
`
		ast, err := parser.ParseCompose("docker-compose.yml", []byte(yml))
		if err != nil {
			t.Fatalf("parse failed: %v", err)
		}
		reg := NewRegistry(nil)
		if findings := reg.EvaluateCompose(ast); len(findings) != 0 {
			t.Errorf("expected 0 findings on ignored compose rules, got %+v", findings)
		}
	})

	t.Run("Terraform inline // and previous-line # ignore", func(t *testing.T) {
		tf := `
provider "aws" {
  # cloudguard:ignore CG-TF-006
  secret_key = "hardcoded_secret"
}
resource "aws_s3_bucket" "b" {
  acl = "public-read" // cloudguard:ignore CG-TF-002
}
`
		ast, err := parser.ParseTerraform("main.tf", []byte(tf))
		if err != nil {
			t.Fatalf("parse failed: %v", err)
		}
		reg := NewRegistry(nil)
		if findings := reg.EvaluateTerraform(ast); len(findings) != 0 {
			t.Errorf("expected 0 findings on ignored terraform rules, got %+v", findings)
		}
	})
}
