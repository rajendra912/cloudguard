package parser

import (
	"strings"
	"testing"
)

func TestNormalizeContentCRLFAndSnippet(t *testing.T) {
	raw := []byte("line1\r\nline2\r\nline3\rline4")
	norm, lines := NormalizeContent(raw)
	if strings.Contains(norm, "\r") {
		t.Fatalf("expected all CR removed, got %q", norm)
	}
	if len(lines) != 4 {
		t.Fatalf("expected 4 lines, got %d", len(lines))
	}
	if got := Snippet(lines, 2, 2); got != "line2" {
		t.Errorf("Snippet(2,2) = %q, want line2", got)
	}
	if got := Snippet(lines, 1, 3); got != "line1\nline2\nline3" {
		t.Errorf("Snippet(1,3) = %q", got)
	}
}

func TestScanIgnoresDirectives(t *testing.T) {
	source := strings.Join([]string{
		"# cloudguard:ignore CG-DKR-001",                    // line 1: standalone -> suppresses line 2
		"FROM ubuntu:latest",                                // line 2
		"FROM alpine:latest # cloudguard:ignore CG-DKR-001", // line 3: inline -> suppresses line 3 ONLY
		"FROM debian:latest",                                // line 4: must NOT be suppressed by line 3 inline
		"# cloudguard:ignore CG-DKR-003, CG-DKR-004 -- ok",  // line 5: multi-rule standalone
		"ADD foo /bar",                                      // line 6
		"// cloudguard:ignore CG-TF-001",                    // line 7: slash comment
		`cidr_blocks = ["0.0.0.0/0"]`,                       // line 8
		"# cloudguard:ignore ALL",                           // line 9: wildcard
		"ENV SECRET=123",                                    // line 10
		`ENV MSG="# cloudguard:ignore ALL"`,                 // line 11: inside quotes -> ignored
		"ENV OTHER=abc",                                     // line 12
	}, "\n")

	lines := strings.Split(source, "\n")

	imHashOnly := ScanIgnores(lines, false)
	if !imHashOnly.IsIgnored(2, "CG-DKR-001") {
		t.Error("line 2 should be ignored via standalone comment on line 1")
	}
	if imHashOnly.IsIgnored(2, "CG-DKR-002") {
		t.Error("line 2 should NOT ignore CG-DKR-002")
	}
	if !imHashOnly.IsIgnored(3, "cg-dkr-001") {
		t.Error("line 3 should be ignored inline (case-insensitive)")
	}
	if imHashOnly.IsIgnored(4, "CG-DKR-001") {
		t.Error("line 3 inline ignore must NOT bleed into line 4")
	}
	if !imHashOnly.IsIgnored(6, "CG-DKR-003") || !imHashOnly.IsIgnored(6, "CG-DKR-004") {
		t.Error("line 6 should ignore both CG-DKR-003 and CG-DKR-004")
	}
	if imHashOnly.IsIgnored(8, "CG-TF-001") {
		t.Error("// comment should NOT be recognized when allowSlashComment=false")
	}
	if !imHashOnly.IsIgnored(10, "CG-DKR-003") || !imHashOnly.IsIgnored(10, "CG-ANY-999") {
		t.Error("line 10 should ignore ALL rules")
	}
	if imHashOnly.IsIgnored(11, "CG-DKR-003") || imHashOnly.IsIgnored(12, "CG-DKR-003") {
		t.Error("quoted '# cloudguard:ignore' must not be parsed as a directive")
	}

	imSlash := ScanIgnores(lines, true)
	if !imSlash.IsIgnored(8, "CG-TF-001") {
		t.Error("line 8 should be ignored via // comment when allowSlashComment=true")
	}
}

func TestParseDockerfileValidAndErrors(t *testing.T) {
	df := "FROM golang:1.23 AS builder\r\n" +
		"ARG BUILD_TOKEN\r\n" +
		"ARG SECRET_KEY=abc123\r\n" +
		"ENV APP_ENV=prod DB_PASSWORD=\"s3cr3t\"\r\n" +
		"FROM alpine:3.20\r\n" +
		"USER appuser\r\n"

	ast, err := ParseDockerfile("Dockerfile", []byte(df))
	if err != nil {
		t.Fatalf("ParseDockerfile failed: %v", err)
	}
	if len(ast.Stages) != 2 {
		t.Fatalf("expected 2 stages, got %d", len(ast.Stages))
	}
	if ast.Stages[0].Alias != "builder" || ast.Stages[0].FromLine != 1 {
		t.Errorf("stage 0 mismatch: %+v", ast.Stages[0])
	}
	if ast.Stages[1].BaseImage != "alpine:3.20" || ast.Stages[1].FromLine != 5 {
		t.Errorf("stage 1 mismatch: %+v", ast.Stages[1])
	}

	// Verify ENV parsed both key-value pairs.
	envInst := ast.Stages[0].Instructions[3]
	if envInst.Command != "ENV" || len(envInst.KeyValues) != 2 {
		t.Fatalf("expected 2 ENV key-values, got %+v", envInst.KeyValues)
	}
	if envInst.KeyValues[1].Key != "DB_PASSWORD" || envInst.KeyValues[1].Value != "s3cr3t" {
		t.Errorf("unexpected second ENV pair: %+v", envInst.KeyValues[1])
	}

	// Empty Dockerfile returns error.
	if _, err := ParseDockerfile("Dockerfile", []byte("   \r\n  ")); err == nil {
		t.Fatal("expected error for empty Dockerfile")
	}

	// Dockerfile missing FROM returns error.
	if _, err := ParseDockerfile("Dockerfile", []byte("RUN echo hi\n")); err == nil {
		t.Fatal("expected error for Dockerfile missing FROM")
	}
}

func TestParseComposeValidAndMalformed(t *testing.T) {
	yml := `services:
  db:
    image: postgres:16.4
    privileged: true
    ports:
      - "0.0.0.0:5432:5432"
      - target: 3306
        published: 3306
        host_ip: "127.0.0.1"
    environment:
      - POSTGRES_PASSWORD=rawpass
      - EMPTY_KEY
    volumes:
      - source: /var/run/docker.sock
        target: /var/run/docker.sock
    deploy:
      resources:
        limits:
          memory: 512M
`
	ast, err := ParseCompose("docker-compose.yml", []byte(yml))
	if err != nil {
		t.Fatalf("ParseCompose failed: %v", err)
	}
	if len(ast.Services) != 1 {
		t.Fatalf("expected 1 service, got %d", len(ast.Services))
	}
	svc := ast.Services[0]
	if svc.Name != "db" || svc.Line != 2 {
		t.Errorf("service name/line mismatch: %+v", svc)
	}
	if !svc.Privileged || svc.PrivilegedLine != 4 {
		t.Errorf("privileged mismatch: %+v", svc)
	}
	if !svc.HasMemLimit {
		t.Error("expected deploy.resources.limits.memory to set HasMemLimit=true")
	}
	if len(svc.Ports) != 2 {
		t.Fatalf("expected 2 ports, got %d", len(svc.Ports))
	}
	if svc.Ports[0].HostIP != "0.0.0.0" || svc.Ports[0].Target != "5432" || svc.Ports[0].Line != 6 {
		t.Errorf("short port mismatch: %+v", svc.Ports[0])
	}
	if svc.Ports[1].HostIP != "127.0.0.1" || svc.Ports[1].Target != "3306" {
		t.Errorf("long port mismatch: %+v", svc.Ports[1])
	}
	if len(svc.Environment) != 2 || !svc.Environment[0].HasValue || svc.Environment[1].HasValue {
		t.Errorf("environment mismatch: %+v", svc.Environment)
	}
	if len(svc.Volumes) != 1 || svc.Volumes[0].Source != "/var/run/docker.sock" {
		t.Errorf("volumes mismatch: %+v", svc.Volumes)
	}

	// Malformed YAML returns error.
	if _, err := ParseCompose("docker-compose.yml", []byte("services:\n\tbad: [unclosed\n")); err == nil {
		t.Fatal("expected error for malformed compose YAML")
	}
}

func TestParseTerraformValidAndSyntaxError(t *testing.T) {
	tf := `
resource "aws_db_instance" "main" {
  storage_encrypted = false
  allocated_storage = 600
  password          = var.db_password
  engine            = "postgres"
  tags = {
    Environment = "staging"
  }
}
`
	ast, err := ParseTerraform("main.tf", []byte(tf))
	if err != nil {
		t.Fatalf("ParseTerraform failed: %v", err)
	}
	if len(ast.Body.Blocks) != 1 {
		t.Fatalf("expected 1 block, got %d", len(ast.Body.Blocks))
	}
	attrs := ast.Body.Blocks[0].Body.Attributes

	if b, ok := StaticBool(attrs["storage_encrypted"].Expr); !ok || b {
		t.Errorf("StaticBool(storage_encrypted) = (%v, %v), want (false, true)", b, ok)
	}
	if n, ok := StaticInt(attrs["allocated_storage"].Expr); !ok || n != 600 {
		t.Errorf("StaticInt(allocated_storage) = (%d, %v), want (600, true)", n, ok)
	}
	if _, ok := StaticString(attrs["password"].Expr); ok {
		t.Error("var.db_password must NOT be treated as a static string literal")
	}
	if s, ok := StaticString(attrs["engine"].Expr); !ok || s != "postgres" {
		t.Errorf("StaticString(engine) = (%q, %v), want (postgres, true)", s, ok)
	}
	tags := StaticStringMap(attrs["tags"].Expr)
	if tags["Environment"] != "staging" {
		t.Errorf("StaticStringMap(tags) = %v, want Environment=staging", tags)
	}

	// Broken HCL syntax returns error.
	if _, err := ParseTerraform("broken.tf", []byte(`resource "aws_s3_bucket" "x" { acl = "private"`)); err == nil {
		t.Fatal("expected error for broken Terraform HCL")
	}
}
