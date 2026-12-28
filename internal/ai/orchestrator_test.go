package ai

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/rajendra912/cloudguard/internal/config"
)

func TestOrchestratorFallbackChain(t *testing.T) {
	t.Run("falls back from failing primary provider to secondary provider", func(t *testing.T) {
		primary := &MockAnalyzer{
			Err: &StatusError{StatusCode: 429, Message: "gemini rate limited"},
		}
		secondary := &MockAnalyzer{
			Response: &AnalysisResponse{
				Enrichments: []FindingEnrichment{
					{RuleID: "CG-DKR-001", StartLine: 1, Message: "Fixed by openrouter", Remediation: "Pin tag"},
				},
			},
		}

		orch := NewOrchestrator([]ProviderEntry{
			{Name: "gemini", Analyzer: primary},
			{Name: "openrouter", Analyzer: secondary},
		})

		resp, err := orch.Analyze(context.Background(), AnalysisRequest{FilePath: "Dockerfile"})
		if err != nil {
			t.Fatalf("expected fallback to succeed, got: %v", err)
		}
		if primary.CallCount() != 1 || secondary.CallCount() != 1 {
			t.Errorf("expected primary=1 secondary=1 calls, got primary=%d secondary=%d", primary.CallCount(), secondary.CallCount())
		}
		if resp.Provider != "openrouter" {
			t.Errorf("Provider = %q, want openrouter", resp.Provider)
		}
		if len(resp.Enrichments) != 1 || resp.Enrichments[0].Message != "Fixed by openrouter" {
			t.Errorf("unexpected response: %+v", resp)
		}
	})

	t.Run("skips provider with missing API key and runs local fallback", func(t *testing.T) {
		localMock := &MockAnalyzer{
			Response: &AnalysisResponse{
				Enrichments: []FindingEnrichment{
					{RuleID: "CG-TF-001", StartLine: 9, Message: "Analyzed offline by ollama"},
				},
			},
		}

		orch := NewOrchestrator([]ProviderEntry{
			{Name: "gemini", Analyzer: nil, SkipReason: "GEMINI_API_KEY not set"},
			{Name: "openrouter", Analyzer: nil, SkipReason: "OPENROUTER_API_KEY not set"},
			{Name: "ollama", Analyzer: localMock},
		})

		if !orch.HasRunnableProvider() {
			t.Fatal("expected HasRunnableProvider == true when ollama is configured")
		}

		resp, err := orch.Analyze(context.Background(), AnalysisRequest{FilePath: "main.tf"})
		if err != nil {
			t.Fatalf("expected ollama to succeed, got: %v", err)
		}
		if resp.Provider != "ollama" || localMock.CallCount() != 1 {
			t.Errorf("unexpected provider/call count: provider=%q calls=%d", resp.Provider, localMock.CallCount())
		}
	})

	t.Run("all providers fail returns clean sanitized aggregate error", func(t *testing.T) {
		secretKey := "sk-super-secret-provider-key-999999"
		p1 := &MockAnalyzer{Err: errors.New("429 quota exceeded for " + secretKey)}
		p2 := &MockAnalyzer{Err: errors.New("connection refused")}

		orch := NewOrchestrator([]ProviderEntry{
			{Name: "gemini", Analyzer: p1},
			{Name: "ollama", Analyzer: p2},
		}, secretKey)

		_, err := orch.Analyze(context.Background(), AnalysisRequest{FilePath: "main.tf"})
		if err == nil {
			t.Fatal("expected aggregate error when all providers fail")
		}
		if strings.Contains(err.Error(), secretKey) {
			t.Fatalf("aggregate error leaked secret: %v", err)
		}
		if !strings.Contains(err.Error(), "gemini") || !strings.Contains(err.Error(), "ollama") {
			t.Errorf("expected both provider names in error: %v", err)
		}
	})

	t.Run("no runnable providers reports unavailable cleanly", func(t *testing.T) {
		orch := NewOrchestrator([]ProviderEntry{
			{Name: "gemini", SkipReason: "GEMINI_API_KEY not set"},
			{Name: "openrouter", SkipReason: "OPENROUTER_API_KEY not set"},
		})
		if orch.HasRunnableProvider() {
			t.Error("expected HasRunnableProvider == false")
		}
		msg := orch.UnavailableMessage()
		if !strings.Contains(msg, "GEMINI_API_KEY not set") || !strings.Contains(msg, "OPENROUTER_API_KEY not set") {
			t.Errorf("unexpected UnavailableMessage: %q", msg)
		}
		if _, err := orch.Analyze(context.Background(), AnalysisRequest{FilePath: "Dockerfile"}); err == nil {
			t.Fatal("expected error when no providers are runnable")
		}
	})
}

func TestNewOrchestratorFromConfigEndToEndWithLocalOllama(t *testing.T) {
	t.Setenv("GEMINI_API_KEY", "")

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{
			"choices": [{
				"message": {
					"content": "{\"enrichments\":[{\"rule_id\":\"CG-DKR-001\",\"start_line\":1,\"message\":\"Local Ollama analysis\",\"remediation\":\"Pin tag\"}],\"extra_findings\":[]}"
				}
			}]
		}`))
	}))
	defer srv.Close()

	aiCfg := config.AIConfig{
		Model:          "gemini-2.5-flash",
		TimeoutSeconds: 10,
		FallbackOrder:  []string{"gemini", "ollama"},
		Providers: map[string]config.AIProviderConfig{
			"gemini": {
				Type:      config.ProviderTypeGemini,
				Model:     "gemini-2.5-flash",
				APIKeyEnv: "GEMINI_API_KEY",
			},
			"ollama": {
				Type:      config.ProviderTypeOpenAICompat,
				BaseURL:   srv.URL + "/v1",
				Model:     "qwen2.5-coder:7b",
				APIKeyEnv: "",
			},
		},
	}

	// Missing GEMINI_API_KEY skips gemini and succeeds automatically via local ollama!
	orch, err := NewOrchestratorFromConfig(context.Background(), aiCfg, "")
	if err != nil {
		t.Fatalf("NewOrchestratorFromConfig failed: %v", err)
	}
	if !orch.HasRunnableProvider() {
		t.Fatal("expected ollama to be runnable without API key")
	}

	resp, err := orch.Analyze(context.Background(), AnalysisRequest{
		FilePath:        "Dockerfile",
		TargetType:      "dockerfile",
		RedactedContent: "1: FROM ubuntu:latest",
	})
	if err != nil {
		t.Fatalf("Analyze failed: %v", err)
	}
	if resp.Provider != "ollama" {
		t.Errorf("Provider = %q, want ollama", resp.Provider)
	}

	// Unknown override provider must return error.
	if _, err := NewOrchestratorFromConfig(context.Background(), aiCfg, "nonexistent"); err == nil {
		t.Fatal("expected error for unknown overrideProvider")
	}
}
