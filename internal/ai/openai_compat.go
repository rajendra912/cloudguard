package ai

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"time"
)

const openAIJSONContractInstruction = geminiSystemInstruction + `

Required JSON structure (return raw JSON only with these exact top-level keys):
{
  "enrichments": [
    {
      "rule_id": "CG-DKR-001",
      "start_line": 1,
      "message": "Concise business risk explanation",
      "remediation": "Actionable remediation guidance",
      "estimated_monthly_saving_usd": 0,
      "patch": {
        "start_line": 1,
        "end_line": 1,
        "original": "exact line(s) without line number prefix",
        "replacement": "safe fixed code without [REDACTED_SECRET]"
      }
    }
  ],
  "extra_findings": [
    {
      "rule_id": "CG-AI-001",
      "title": "Short title",
      "severity": "CRITICAL|HIGH|MEDIUM|LOW",
      "category": "security|cost",
      "start_line": 1,
      "end_line": 1,
      "message": "Risk explanation",
      "remediation": "How to fix",
      "estimated_monthly_saving_usd": 0,
      "patch": null
    }
  ]
}`

// OpenAICompatConfig configures the stdlib net/http OpenAI-compatible / Ollama adapter.
type OpenAICompatConfig struct {
	Name        string
	BaseURL     string
	Model       string
	APIKey      string // Optional: leave empty for local endpoints (Ollama, LM Studio, vLLM)
	Timeout     time.Duration
	MaxRetries  int
	BaseBackoff time.Duration
	HTTPClient  *http.Client
	AllSecrets  []string
}

// OpenAICompatAnalyzer calls any OpenAI-compatible POST {base_url}/chat/completions endpoint
// (OpenAI, OpenRouter, Groq, DeepSeek, Together, Ollama, LM Studio, vLLM) using stdlib net/http.
type OpenAICompatAnalyzer struct {
	name        string
	endpointURL string
	model       string
	apiKey      string
	allSecrets  []string
	timeout     time.Duration
	maxRetries  int
	baseBackoff time.Duration
	httpClient  *http.Client
}

type openAIChatRequest struct {
	Model          string              `json:"model"`
	Messages       []openAIChatMessage `json:"messages"`
	Temperature    float32             `json:"temperature"`
	ResponseFormat *openAIResponseFmt  `json:"response_format,omitempty"`
}

type openAIChatMessage struct {
	Role    string `json:"role"`
	Content string `json:"content"`
}

type openAIResponseFmt struct {
	Type string `json:"type"`
}

type openAIChatResponse struct {
	Choices []struct {
		Message struct {
			Content string `json:"content"`
		} `json:"message"`
	} `json:"choices"`
	Error *struct {
		Message string `json:"message"`
	} `json:"error,omitempty"`
}

// NewOpenAICompatAnalyzer validates configuration and builds a stdlib HTTP OpenAI-compatible Analyzer.
func NewOpenAICompatAnalyzer(cfg OpenAICompatConfig) (*OpenAICompatAnalyzer, error) {
	baseURL := strings.TrimSpace(cfg.BaseURL)
	if baseURL == "" {
		return nil, errors.New("openai_compat base_url is required")
	}
	u, err := url.Parse(baseURL)
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") || strings.TrimSpace(u.Host) == "" {
		return nil, fmt.Errorf("invalid openai_compat base_url %q: must use http:// or https:// with host", baseURL)
	}

	model := strings.TrimSpace(cfg.Model)
	if model == "" {
		return nil, errors.New("openai_compat model is required")
	}

	timeout := cfg.Timeout
	if timeout <= 0 {
		timeout = DefaultTimeout
	}
	maxRetries := cfg.MaxRetries
	if maxRetries <= 0 {
		maxRetries = DefaultMaxRetries
	}
	baseBackoff := cfg.BaseBackoff
	if baseBackoff <= 0 {
		baseBackoff = DefaultBaseBackoff
	}

	client := cfg.HTTPClient
	if client == nil {
		client = &http.Client{}
	}

	apiKey := strings.TrimSpace(cfg.APIKey)
	secrets := make([]string, 0, len(cfg.AllSecrets)+1)
	if apiKey != "" {
		secrets = append(secrets, apiKey)
	}
	secrets = append(secrets, cfg.AllSecrets...)

	name := strings.TrimSpace(cfg.Name)
	if name == "" {
		name = "openai_compat"
	}

	return &OpenAICompatAnalyzer{
		name:        name,
		endpointURL: strings.TrimRight(baseURL, "/") + "/chat/completions",
		model:       model,
		apiKey:      apiKey,
		allSecrets:  secrets,
		timeout:     timeout,
		maxRetries:  maxRetries,
		baseBackoff: baseBackoff,
		httpClient:  client,
	}, nil
}

// Analyze calls POST {base_url}/chat/completions with per-file timeout, exponential backoff retry,
// and automatic 1x fallback without response_format if a local server rejects it with HTTP 400.
func (o *OpenAICompatAnalyzer) Analyze(ctx context.Context, req AnalysisRequest) (*AnalysisResponse, error) {
	callCtx, cancel := context.WithTimeout(ctx, o.timeout)
	defer cancel()

	prompt, err := BuildPrompt(req)
	if err != nil {
		return nil, err
	}

	useResponseFormat := true
	rawContent, err := retryWithBackoff(callCtx, o.maxRetries, o.baseBackoff, func(attemptCtx context.Context) (string, error) {
		content, callErr := o.doChatCompletion(attemptCtx, prompt, useResponseFormat)
		if callErr != nil && useResponseFormat {
			var statusErr *StatusError
			if errors.As(callErr, &statusErr) && statusErr.StatusCode == http.StatusBadRequest {
				// Worst-case #1: local LLM servers (Ollama/LM Studio) may reject response_format with 400.
				// Retry once without response_format and parse JSON via ParseAnalysisResponse.
				useResponseFormat = false
				return o.doChatCompletion(attemptCtx, prompt, false)
			}
		}
		return content, callErr
	})
	if err != nil {
		return nil, errors.New(SanitizeError(err, o.allSecrets...))
	}

	parsed, err := ParseAnalysisResponse(rawContent)
	if err != nil {
		return nil, fmt.Errorf("invalid structured output from %s: %s", o.name, SanitizeError(err, o.allSecrets...))
	}
	parsed.Provider = o.name
	return parsed, nil
}

func (o *OpenAICompatAnalyzer) doChatCompletion(ctx context.Context, prompt string, withResponseFormat bool) (string, error) {
	payload := openAIChatRequest{
		Model: o.model,
		Messages: []openAIChatMessage{
			{Role: "system", Content: openAIJSONContractInstruction},
			{Role: "user", Content: prompt},
		},
		Temperature: 0.1,
	}
	if withResponseFormat {
		payload.ResponseFormat = &openAIResponseFmt{Type: "json_object"}
	}

	bodyBytes, err := json.Marshal(payload)
	if err != nil {
		return "", fmt.Errorf("marshal chat completion request: %w", err)
	}

	httpReq, err := http.NewRequestWithContext(ctx, http.MethodPost, o.endpointURL, bytes.NewReader(bodyBytes))
	if err != nil {
		return "", fmt.Errorf("build chat completion request: %w", err)
	}
	httpReq.Header.Set("Content-Type", "application/json")
	httpReq.Header.Set("Accept", "application/json")
	if o.apiKey != "" {
		httpReq.Header.Set("Authorization", "Bearer "+o.apiKey)
	}

	resp, err := o.httpClient.Do(httpReq)
	if err != nil {
		return "", err
	}
	defer func() { _ = resp.Body.Close() }()

	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		errSnippet, _ := io.ReadAll(io.LimitReader(resp.Body, 4096))
		msg := strings.TrimSpace(string(errSnippet))
		if msg == "" {
			msg = http.StatusText(resp.StatusCode)
		}
		return "", &StatusError{
			StatusCode: resp.StatusCode,
			Message:    msg,
		}
	}

	respBytes, err := io.ReadAll(io.LimitReader(resp.Body, 4*1024*1024))
	if err != nil {
		return "", fmt.Errorf("read chat completion response: %w", err)
	}

	var chatResp openAIChatResponse
	if err := json.Unmarshal(respBytes, &chatResp); err != nil {
		return "", fmt.Errorf("decode chat completion response: %w", err)
	}
	if chatResp.Error != nil && strings.TrimSpace(chatResp.Error.Message) != "" {
		return "", errors.New(chatResp.Error.Message)
	}
	if len(chatResp.Choices) == 0 {
		return "", errors.New("chat completion returned empty choices")
	}

	content := strings.TrimSpace(chatResp.Choices[0].Message.Content)
	if content == "" {
		return "", errors.New("chat completion returned empty message content")
	}
	return content, nil
}
