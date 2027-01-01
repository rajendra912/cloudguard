package ai

import (
	"errors"
	"strings"
	"testing"

	"github.com/rajendra912/cloudguard/internal/models"
)

func TestRedactorDockerfileComposeTerraformAndTokens(t *testing.T) {
	r := NewRedactor()

	t.Run("Dockerfile ENV and ARG", func(t *testing.T) {
		fakeStripeKey := "sk_" + "live_" + "hardcoded_secret_12345"
		fakeGitHubToken := "ghp_" + strings.Repeat("a1", 18)
		fakeGoogleKey := "AIza" + "Sy" + strings.Repeat("A", 33)

		input := strings.Join([]string{
			"FROM alpine:3.20",
			"ENV API_SECRET=" + fakeStripeKey,
			"ENV DB_PASSWORD my_space_secret",
			`ARG AUTH_TOKEN="` + fakeGitHubToken + `"`,
			"ENV CLIENT_ID=" + fakeGoogleKey,
			"ARG API_KEY",
			"ENV SAFE_PASSWORD=$DB_PASS",
			"ENV PASSWORD_FILE=/run/secrets/db_pass",
		}, "\n")

		got := r.Redact(input)
		for _, leaked := range []string{fakeStripeKey, "my_space_secret", fakeGitHubToken, fakeGoogleKey} {
			if strings.Contains(got, leaked) {
				t.Errorf("redacted Dockerfile still contains secret %q:\n%s", leaked, got)
			}
		}
		if !strings.Contains(got, "ENV API_SECRET="+RedactedPlaceholder) {
			t.Errorf("expected redacted ENV API_SECRET, got:\n%s", got)
		}
		if !strings.Contains(got, "ENV DB_PASSWORD "+RedactedPlaceholder) {
			t.Errorf("expected redacted space-separated ENV DB_PASSWORD, got:\n%s", got)
		}
		if !strings.Contains(got, "ENV SAFE_PASSWORD=$DB_PASS") {
			t.Errorf("safe env ref should not be redacted:\n%s", got)
		}
		if !strings.Contains(got, "ENV PASSWORD_FILE=/run/secrets/db_pass") {
			t.Errorf("PASSWORD_FILE path should not be redacted:\n%s", got)
		}
	})

	t.Run("Docker Compose mapping and list env", func(t *testing.T) {
		input := strings.Join([]string{
			"services:",
			"  db:",
			"    environment:",
			`      POSTGRES_PASSWORD: "hardcoded_super_secret"`,
			`      SAFE_PASS: "${POSTGRES_PASSWORD}"`,
			"      - API_TOKEN=raw_list_token_999",
		}, "\n")

		got := r.Redact(input)
		for _, leaked := range []string{"hardcoded_super_secret", "raw_list_token_999"} {
			if strings.Contains(got, leaked) {
				t.Errorf("redacted Compose still contains secret %q:\n%s", leaked, got)
			}
		}
		if !strings.Contains(got, `POSTGRES_PASSWORD: "[REDACTED_SECRET]"`) {
			t.Errorf("expected quoted redacted POSTGRES_PASSWORD:\n%s", got)
		}
		if !strings.Contains(got, `SAFE_PASS: "${POSTGRES_PASSWORD}"`) {
			t.Errorf("expected ${POSTGRES_PASSWORD} preserved:\n%s", got)
		}
	})

	t.Run("Terraform credentials, AWS keys, private keys, JWT, and Bearer", func(t *testing.T) {
		fakeAWSKey := "AKIA" + "IOSFODNN7EXAMPLE"
		fakeAWSSecret := "wJalrXUtnFEMI/" + "K7MDENG/" + "bPxRfiCYEXAMPLEKEY"
		fakeJWT := strings.Join([]string{"eyJhbGciOiJIUzI1NiJ9", "eyJzdWIiOiIxMjM0NTY3ODkwIn0", "abc123def456ghi789"}, ".")
		pemHeader := "-----BEGIN " + "RSA PRIVATE KEY-----"
		pemFooter := "-----END " + "RSA PRIVATE KEY-----"

		input := strings.Join([]string{
			`provider "aws" {`,
			`  access_key = "` + fakeAWSKey + `"`,
			`  secret_key = "` + fakeAWSSecret + `"`,
			`  password   = var.db_password`,
			`}`,
			`Authorization: Bearer ` + fakeJWT,
			pemHeader,
			"MIIEowIBAAKCAQEAtestprivatekeybody12345",
			pemFooter,
		}, "\n")

		got := r.Redact(input)
		for _, leaked := range []string{
			fakeAWSKey,
			fakeAWSSecret,
			"eyJhbGciOiJIUzI1NiJ9",
			"MIIEowIBAAKCAQEAtestprivatekeybody12345",
		} {
			if strings.Contains(got, leaked) {
				t.Errorf("redacted Terraform/tokens still contains %q:\n%s", leaked, got)
			}
		}
		if !strings.Contains(got, "password   = var.db_password") {
			t.Errorf("Terraform var.db_password should not be redacted:\n%s", got)
		}
	})
}

func TestRedactFindingsDefensiveCopyAndDoubleRedaction(t *testing.T) {
	r := NewRedactor()
	fakeAWSKey := "AKIA" + "IOSFODNN7EXAMPLE"
	fakeAWSSecret := "wJalrXUtnFEMI/" + "K7MDENG/" + "bPxRfiCYEXAMPLEKEY"
	orig := []models.Finding{
		{
			RuleID:      "CG-TF-006",
			CodeSnippet: `secret_key = "` + fakeAWSSecret + `"`,
			Message:     `Hardcoded secret ` + fakeAWSKey + ` detected.`,
		},
	}

	redacted := r.RedactFindings(orig)
	if strings.Contains(redacted[0].CodeSnippet, "wJalrXUtnFEMI") {
		t.Fatalf("CodeSnippet was not redacted: %q", redacted[0].CodeSnippet)
	}
	if strings.Contains(redacted[0].Message, fakeAWSKey) {
		t.Fatalf("Message was not redacted: %q", redacted[0].Message)
	}
	// Original slice must remain unmutated.
	if !strings.Contains(orig[0].CodeSnippet, "wJalrXUtnFEMI") {
		t.Fatal("RedactFindings mutated original Finding slice")
	}
}

func TestNumberedLinesAndSanitizeError(t *testing.T) {
	numbered := NumberedLines("FROM alpine:3.20\r\nUSER app\r\n")
	if !strings.HasPrefix(numbered, "1: FROM alpine:3.20\n2: USER app") {
		t.Errorf("unexpected NumberedLines output: %q", numbered)
	}

	fakeKey := "AIza" + "Sy" + strings.Repeat("X", 33)
	err := errors.New("POST https://generativelanguage.googleapis.com/v1beta/models?key=" + fakeKey + " failed with " + fakeKey)
	sanitized := SanitizeError(err, fakeKey)
	if strings.Contains(sanitized, fakeKey) {
		t.Fatalf("SanitizeError leaked API key: %q", sanitized)
	}
	if !strings.Contains(sanitized, RedactedPlaceholder) {
		t.Fatalf("expected [REDACTED_SECRET] in sanitized error: %q", sanitized)
	}
}
