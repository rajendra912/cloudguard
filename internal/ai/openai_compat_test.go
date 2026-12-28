package ai

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

func TestOpenAICompatAnalyzerValidAndMarkdownFence(t *testing.T) {
	t.Run("sends Bearer auth, response_format, and parses JSON", func(t *testing.T) {
		var gotAuth, gotPath, gotRespFmt string
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			gotAuth = r.Header.Get("Authorization")
			gotPath = r.URL.Path

			var reqBody openAIChatRequest
			if err := json.NewDecoder(r.Body).Decode(&reqBody); err != nil {
				t.Errorf("decode request: %v", err)
			}
			if reqBody.ResponseFormat != nil {
				gotRespFmt = reqBody.ResponseFormat.Type
			}

			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{
				"choices": [{
					"message": {
						"content": "{\"enrichments\":[{\"rule_id\":\"CG-TF-004\",\"start_line\":31,\"message\":\"Oversized dev instance.\",\"remediation\":\"Use t3.medium.\",\"estimated_monthly_saving_usd\":190.0}],\"extra_findings\":[]}"
					}
				}]
			}`))
		}))
		defer srv.Close()

		adapter, err := NewOpenAICompatAnalyzer(OpenAICompatConfig{
			Name:        "openrouter",
			BaseURL:     srv.URL + "/v1",
			Model:       "deepseek/deepseek-chat",
			APIKey:      "sk-or-test-key-1234567890",
			Timeout:     5 * time.Second,
			BaseBackoff: 1 * time.Millisecond,
		})
		if err != nil {
			t.Fatalf("NewOpenAICompatAnalyzer failed: %v", err)
		}

		resp, err := adapter.Analyze(context.Background(), AnalysisRequest{
			FilePath:        "main.tf",
			TargetType:      "terraform",
			RedactedContent: "1: resource \"aws_instance\" \"dev\" {}",
		})
		if err != nil {
			t.Fatalf("Analyze failed: %v", err)
		}
		if gotPath != "/v1/chat/completions" {
			t.Errorf("path = %q, want /v1/chat/completions", gotPath)
		}
		if gotAuth != "Bearer sk-or-test-key-1234567890" {
			t.Errorf("Authorization header = %q", gotAuth)
		}
		if gotRespFmt != "json_object" {
			t.Errorf("response_format.type = %q, want json_object", gotRespFmt)
		}
		if resp.Provider != "openrouter" || len(resp.Enrichments) != 1 || resp.Enrichments[0].EstimatedMonthlySavingUSD != 190.0 {
			t.Errorf("unexpected response: %+v", resp)
		}
	})

	t.Run("Ollama no-auth mode omits Authorization and parses markdown-fenced JSON + 400 fallback", func(t *testing.T) {
		var calls atomic.Int32
		var sawAuthHeader atomic.Bool

		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.Header.Get("Authorization") != "" {
				sawAuthHeader.Store(true)
			}
			var reqBody openAIChatRequest
			_ = json.NewDecoder(r.Body).Decode(&reqBody)
			n := calls.Add(1)

			// Simulate local Ollama rejecting response_format with HTTP 400 on first call.
			if n == 1 && reqBody.ResponseFormat != nil {
				w.WriteHeader(http.StatusBadRequest)
				_, _ = w.Write([]byte(`{"error":{"message":"response_format json_object is not supported"}}`))
				return
			}
			if reqBody.ResponseFormat != nil {
				t.Errorf("fallback call must omit response_format")
			}

			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{
				"choices": [{
					"message": {
						"content": "` + "```json\\n{\\\"enrichments\\\":[{\\\"rule_id\\\":\\\"CG-DKR-001\\\",\\\"start_line\\\":1,\\\"message\\\":\\\"Pin tag\\\",\\\"remediation\\\":\\\"Use alpine:3.20\\\"}],\\\"extra_findings\\\":[]}\\n```" + `"
					}
				}]
			}`))
		}))
		defer srv.Close()

		adapter, err := NewOpenAICompatAnalyzer(OpenAICompatConfig{
			Name:        "ollama",
			BaseURL:     srv.URL + "/v1",
			Model:       "qwen2.5-coder:7b",
			APIKey:      "", // Local endpoint: no API key
			Timeout:     5 * time.Second,
			BaseBackoff: 1 * time.Millisecond,
		})
		if err != nil {
			t.Fatalf("NewOpenAICompatAnalyzer failed: %v", err)
		}

		resp, err := adapter.Analyze(context.Background(), AnalysisRequest{
			FilePath:        "Dockerfile",
			TargetType:      "dockerfile",
			RedactedContent: "1: FROM alpine:latest",
		})
		if err != nil {
			t.Fatalf("Analyze failed on Ollama fallback: %v", err)
		}
		if sawAuthHeader.Load() {
			t.Error("expected NO Authorization header when APIKey is empty")
		}
		if calls.Load() != 2 {
			t.Errorf("expected 2 calls (initial 400 + 1x fallback without response_format), got %d", calls.Load())
		}
		if len(resp.Enrichments) != 1 || resp.Enrichments[0].RuleID != "CG-DKR-001" {
			t.Errorf("unexpected response: %+v", resp)
		}
	})
}

func TestOpenAICompatRetryPoliciesAndSecretSanitization(t *testing.T) {
	t.Run("retries 429 and 503 then succeeds", func(t *testing.T) {
		var attempts atomic.Int32
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			switch attempts.Add(1) {
			case 1:
				w.WriteHeader(http.StatusTooManyRequests)
				_, _ = w.Write([]byte(`{"error":{"message":"rate limited"}}`))
			case 2:
				w.WriteHeader(http.StatusServiceUnavailable)
				_, _ = w.Write([]byte(`{"error":{"message":"upstream unavailable"}}`))
			default:
				w.Header().Set("Content-Type", "application/json")
				_, _ = w.Write([]byte(`{"choices":[{"message":{"content":"{\"enrichments\":[],\"extra_findings\":[]}"}}]}`))
			}
		}))
		defer srv.Close()

		adapter, err := NewOpenAICompatAnalyzer(OpenAICompatConfig{
			Name:        "groq",
			BaseURL:     srv.URL,
			Model:       "llama-3.3-70b",
			APIKey:      "gsk_test_1234567890",
			Timeout:     5 * time.Second,
			MaxRetries:  3,
			BaseBackoff: 1 * time.Millisecond,
		})
		if err != nil {
			t.Fatalf("NewOpenAICompatAnalyzer failed: %v", err)
		}

		if _, err := adapter.Analyze(context.Background(), AnalysisRequest{FilePath: "Dockerfile"}); err != nil {
			t.Fatalf("expected retry to succeed, got: %v", err)
		}
		if attempts.Load() != 3 {
			t.Errorf("attempts = %d, want 3", attempts.Load())
		}
	})

	t.Run("does NOT retry 401 and scrubs ALL provider secrets from error", func(t *testing.T) {
		openRouterKey := "custom-openrouter-secret-xyz987654321"
		geminiKey := "AIzaSyOtherProviderKey1234567890abcdefg"
		var attempts atomic.Int32

		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			attempts.Add(1)
			w.WriteHeader(http.StatusUnauthorized)
			_, _ = w.Write([]byte("unauthorized key=" + openRouterKey + " secondary=" + geminiKey))
		}))
		defer srv.Close()

		adapter, err := NewOpenAICompatAnalyzer(OpenAICompatConfig{
			Name:        "openrouter",
			BaseURL:     srv.URL,
			Model:       "deepseek/deepseek-chat",
			APIKey:      openRouterKey,
			AllSecrets:  []string{geminiKey},
			Timeout:     5 * time.Second,
			MaxRetries:  3,
			BaseBackoff: 1 * time.Millisecond,
		})
		if err != nil {
			t.Fatalf("NewOpenAICompatAnalyzer failed: %v", err)
		}

		_, err = adapter.Analyze(context.Background(), AnalysisRequest{FilePath: "main.tf"})
		if err == nil {
			t.Fatal("expected error for 401")
		}
		if attempts.Load() != 1 {
			t.Errorf("401 must NOT retry; got %d attempts", attempts.Load())
		}
		if strings.Contains(err.Error(), openRouterKey) || strings.Contains(err.Error(), geminiKey) {
			t.Fatalf("error leaked provider secret: %v", err)
		}
	})

	t.Run("enforces per-file timeout", func(t *testing.T) {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			select {
			case <-time.After(300 * time.Millisecond):
			case <-r.Context().Done():
			}
		}))
		defer srv.Close()

		adapter, err := NewOpenAICompatAnalyzer(OpenAICompatConfig{
			Name:        "ollama",
			BaseURL:     srv.URL,
			Model:       "qwen2.5-coder:7b",
			Timeout:     30 * time.Millisecond,
			BaseBackoff: 1 * time.Millisecond,
		})
		if err != nil {
			t.Fatalf("NewOpenAICompatAnalyzer failed: %v", err)
		}

		_, err = adapter.Analyze(context.Background(), AnalysisRequest{FilePath: "main.tf"})
		if err == nil || !strings.Contains(err.Error(), "deadline exceeded") {
			t.Fatalf("expected deadline exceeded error, got: %v", err)
		}
	})
}
