package ai

import (
	"context"
	"errors"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/rajendra912/cloudguard/internal/models"
	"google.golang.org/genai"
)

func TestMockAnalyzerSuccessRawJSONAndTimeout(t *testing.T) {
	t.Run("parses valid raw JSON response", func(t *testing.T) {
		m := &MockAnalyzer{
			RawJSON: `{
				"enrichments": [
					{
						"rule_id": "CG-TF-004",
						"start_line": 31,
						"message": "Oversized dev EC2 instance wastes ~$220/month.",
						"remediation": "Downsize to t3.medium.",
						"estimated_monthly_saving_usd": 220.5
					}
				],
				"extra_findings": []
			}`,
		}
		resp, err := m.Analyze(context.Background(), AnalysisRequest{FilePath: "main.tf"})
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		if len(resp.Enrichments) != 1 || resp.Enrichments[0].EstimatedMonthlySavingUSD != 220.5 {
			t.Fatalf("unexpected enrichments: %+v", resp.Enrichments)
		}
	})

	t.Run("returns error on truncated JSON", func(t *testing.T) {
		m := &MockAnalyzer{RawJSON: `{"enrichments": [{"rule_id": "CG-DKR-001"`}
		if _, err := m.Analyze(context.Background(), AnalysisRequest{FilePath: "Dockerfile"}); err == nil {
			t.Fatal("expected error for truncated JSON")
		}
	})

	t.Run("honors context deadline during delay", func(t *testing.T) {
		m := &MockAnalyzer{Delay: 200 * time.Millisecond}
		ctx, cancel := context.WithTimeout(context.Background(), 20*time.Millisecond)
		defer cancel()

		_, err := m.Analyze(ctx, AnalysisRequest{FilePath: "Dockerfile"})
		if !errors.Is(err, context.DeadlineExceeded) {
			t.Fatalf("expected context.DeadlineExceeded, got: %v", err)
		}
	})
}

func TestGeminiAnalyzerRetryPoliciesAndTimeout(t *testing.T) {
	validJSON := `{"enrichments":[{"rule_id":"CG-DKR-001","start_line":1,"message":"Pin image tag.","remediation":"Use ubuntu:24.04.","estimated_monthly_saving_usd":0}],"extra_findings":[]}`

	t.Run("retries transient 429 and 503 then succeeds", func(t *testing.T) {
		var attempts atomic.Int32
		g := &GeminiAnalyzer{
			apiKey:      "AIzaSyDummyTestKey12345678901234567890",
			model:       DefaultModel,
			timeout:     2 * time.Second,
			maxRetries:  3,
			baseBackoff: 1 * time.Millisecond,
			generateFn: func(ctx context.Context, prompt string) (string, error) {
				n := attempts.Add(1)
				switch n {
				case 1:
					return "", &StatusError{StatusCode: 429, Message: "rate limit exceeded"}
				case 2:
					return "", genai.APIError{Code: 503, Message: "service unavailable"}
				default:
					return validJSON, nil
				}
			},
		}

		resp, err := g.Analyze(context.Background(), AnalysisRequest{
			FilePath:        "Dockerfile",
			TargetType:      "dockerfile",
			RedactedContent: "1: FROM ubuntu:latest",
		})
		if err != nil {
			t.Fatalf("expected retry to succeed, got: %v", err)
		}
		if attempts.Load() != 3 {
			t.Errorf("attempts = %d, want 3", attempts.Load())
		}
		if len(resp.Enrichments) != 1 || resp.Enrichments[0].RuleID != "CG-DKR-001" {
			t.Errorf("unexpected response: %+v", resp)
		}
	})

	t.Run("does NOT retry fatal 401/403 and scrubs API key from error", func(t *testing.T) {
		secretKey := "AIzaSyVerySecretLeakCheck1234567890abcdef"
		var attempts atomic.Int32
		g := &GeminiAnalyzer{
			apiKey:      secretKey,
			model:       DefaultModel,
			timeout:     2 * time.Second,
			maxRetries:  3,
			baseBackoff: 1 * time.Millisecond,
			generateFn: func(ctx context.Context, prompt string) (string, error) {
				attempts.Add(1)
				return "", genai.APIError{Code: 401, Message: "invalid API key " + secretKey}
			},
		}

		_, err := g.Analyze(context.Background(), AnalysisRequest{FilePath: "Dockerfile"})
		if err == nil {
			t.Fatal("expected error for 401")
		}
		if attempts.Load() != 1 {
			t.Errorf("401 must not be retried; got %d attempts", attempts.Load())
		}
		if strings.Contains(err.Error(), secretKey) {
			t.Fatalf("error leaked GEMINI_API_KEY: %v", err)
		}
	})

	t.Run("per-file timeout aborts cleanly without retry", func(t *testing.T) {
		var attempts atomic.Int32
		g := &GeminiAnalyzer{
			apiKey:      "dummy-key",
			model:       DefaultModel,
			timeout:     25 * time.Millisecond,
			maxRetries:  3,
			baseBackoff: 1 * time.Millisecond,
			generateFn: func(ctx context.Context, prompt string) (string, error) {
				attempts.Add(1)
				<-ctx.Done()
				return "", ctx.Err()
			},
		}

		_, err := g.Analyze(context.Background(), AnalysisRequest{FilePath: "main.tf"})
		if err == nil || !strings.Contains(err.Error(), "deadline exceeded") {
			t.Fatalf("expected deadline exceeded error, got: %v", err)
		}
		if attempts.Load() != 1 {
			t.Errorf("timed-out call should not retry; got %d attempts", attempts.Load())
		}
	})
}

func TestBuildPromptAndResponseSchema(t *testing.T) {
	prompt, err := BuildPrompt(AnalysisRequest{
		FilePath:        "Dockerfile",
		TargetType:      "dockerfile",
		RedactedContent: "1: FROM ubuntu:latest\n2: ENV API_SECRET=[REDACTED_SECRET]",
		StaticFindings: []models.Finding{
			{RuleID: "CG-DKR-001", StartLine: 1, CodeSnippet: "FROM ubuntu:latest"},
		},
	})
	if err != nil {
		t.Fatalf("BuildPrompt failed: %v", err)
	}
	if !strings.Contains(prompt, "1: FROM ubuntu:latest") || !strings.Contains(prompt, "CG-DKR-001") {
		t.Errorf("prompt missing expected sections:\n%s", prompt)
	}

	schema := buildResponseSchema()
	if schema.Type != genai.TypeObject {
		t.Fatalf("root schema type = %v, want Object", schema.Type)
	}
	if _, ok := schema.Properties["enrichments"]; !ok {
		t.Error("schema missing enrichments property")
	}
	if _, ok := schema.Properties["extra_findings"]; !ok {
		t.Error("schema missing extra_findings property")
	}
	if !strings.Contains(geminiSystemInstruction, RedactedPlaceholder) {
		t.Error("system instruction must explicitly forbid [REDACTED_SECRET] in patch replacements")
	}
}
