package ai

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math/rand/v2"
	"net"
	"os"
	"strings"
	"time"

	"google.golang.org/genai"
)

const (
	DefaultModel       = "gemini-2.5-flash"
	DefaultTimeout     = 30 * time.Second
	DefaultMaxRetries  = 3
	DefaultBaseBackoff = 1 * time.Second
)

const geminiSystemInstruction = `You are CloudGuard AI, a senior Cloud Security and FinOps architect auditing Infrastructure as Code (Dockerfile, Docker Compose, Terraform).

Rules you MUST follow:
1. Return ONLY valid JSON adhering strictly to the provided response schema.
2. Enrich existing Layer 1 static_findings with concise real-world business risk explanations, actionable remediation steps, realistic estimated_monthly_saving_usd (for cost findings; 0 for pure security findings), and safe line-scoped code patches.
3. Add extra_findings ONLY for high-confidence contextual security or cost issues NOT already listed in static_findings. Use rule_id prefix "CG-AI-" (e.g., "CG-AI-001").
4. The source code includes 1-based line numbers formatted as "<line>: <code>". Every patch start_line and end_line MUST match those exact 1-based line numbers, and patch.original MUST match those lines without the "<line>: " prefix.
5. CRITICAL SECURITY RULE: The token "[REDACTED_SECRET]" is a local privacy redaction placeholder. You MUST NEVER include "[REDACTED_SECRET]" inside patch.replacement. When remediating hardcoded secrets, replace them with proper environment variable references (e.g., "${DB_PASSWORD}"), Terraform variables (e.g., "var.db_password"), or remove the hardcoded secret line cleanly.
6. If you cannot produce a syntactically valid patch for a finding, omit patch (set null) and still provide clear remediation text.`

// GeminiConfig configures the official Google GenAI SDK client and retry/timeout policies.
type GeminiConfig struct {
	APIKey      string
	Model       string
	Timeout     time.Duration
	MaxRetries  int
	BaseBackoff time.Duration
	AllSecrets  []string
}

// GeminiAnalyzer calls the Gemini API using Structured Output (JSON Schema) with
// per-file context timeouts, exponential backoff retries, and secret-safe error scrubbing.
type GeminiAnalyzer struct {
	apiKey      string
	allSecrets  []string
	model       string
	timeout     time.Duration
	maxRetries  int
	baseBackoff time.Duration
	client      *genai.Client
	generateFn  func(ctx context.Context, prompt string) (string, error)
}

// NewGeminiAnalyzer initializes a GeminiAnalyzer backed by google.golang.org/genai.
func NewGeminiAnalyzer(ctx context.Context, cfg GeminiConfig) (*GeminiAnalyzer, error) {
	apiKey := strings.TrimSpace(cfg.APIKey)
	if apiKey == "" {
		apiKey = strings.TrimSpace(os.Getenv("GEMINI_API_KEY"))
	}
	if apiKey == "" {
		return nil, errors.New("GEMINI_API_KEY is not set")
	}

	model := strings.TrimSpace(cfg.Model)
	if model == "" {
		model = DefaultModel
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

	secrets := append([]string{apiKey}, cfg.AllSecrets...)

	client, err := genai.NewClient(ctx, &genai.ClientConfig{
		APIKey:  apiKey,
		Backend: genai.BackendGeminiAPI,
	})
	if err != nil {
		return nil, fmt.Errorf("init gemini client: %s", SanitizeError(err, secrets...))
	}

	g := &GeminiAnalyzer{
		apiKey:      apiKey,
		allSecrets:  secrets,
		model:       model,
		timeout:     timeout,
		maxRetries:  maxRetries,
		baseBackoff: baseBackoff,
		client:      client,
	}
	g.generateFn = g.callGeminiAPI
	return g, nil
}

// Analyze sends a redacted IaC file and Layer 1 static findings to Gemini with timeout and retry resilience.
func (g *GeminiAnalyzer) Analyze(ctx context.Context, req AnalysisRequest) (*AnalysisResponse, error) {
	callCtx, cancel := context.WithTimeout(ctx, g.timeout)
	defer cancel()

	prompt, err := BuildPrompt(req)
	if err != nil {
		return nil, err
	}

	secrets := append([]string{g.apiKey}, g.allSecrets...)

	rawJSON, err := retryWithBackoff(callCtx, g.maxRetries, g.baseBackoff, func(attemptCtx context.Context) (string, error) {
		return g.generateFn(attemptCtx, prompt)
	})
	if err != nil {
		return nil, errors.New(SanitizeError(err, secrets...))
	}

	resp, err := ParseAnalysisResponse(rawJSON)
	if err != nil {
		return nil, fmt.Errorf("invalid structured output from Gemini: %s", SanitizeError(err, secrets...))
	}
	if resp.Provider == "" {
		resp.Provider = "gemini"
	}
	return resp, nil
}

func (g *GeminiAnalyzer) callGeminiAPI(ctx context.Context, prompt string) (string, error) {
	temp := float32(0.1)
	genCfg := &genai.GenerateContentConfig{
		SystemInstruction: &genai.Content{
			Parts: []*genai.Part{genai.NewPartFromText(geminiSystemInstruction)},
		},
		ResponseMIMEType: "application/json",
		ResponseSchema:   buildResponseSchema(),
		Temperature:      &temp,
	}

	resp, err := g.client.Models.GenerateContent(ctx, g.model, genai.Text(prompt), genCfg)
	if err != nil {
		return "", err
	}
	if resp == nil {
		return "", errors.New("gemini returned nil response")
	}
	return resp.Text(), nil
}

func retryWithBackoff(ctx context.Context, maxRetries int, baseBackoff time.Duration, fn func(context.Context) (string, error)) (string, error) {
	var lastErr error
	totalAttempts := maxRetries + 1
	if totalAttempts < 1 {
		totalAttempts = 1
	}

	for attempt := 0; attempt < totalAttempts; attempt++ {
		if err := ctx.Err(); err != nil {
			return "", err
		}

		res, err := fn(ctx)
		if err == nil {
			return res, nil
		}
		lastErr = err

		if !isRetryableError(err) || attempt == totalAttempts-1 {
			return "", err
		}

		backoff := computeBackoff(baseBackoff, attempt)
		timer := time.NewTimer(backoff)
		select {
		case <-ctx.Done():
			timer.Stop()
			return "", ctx.Err()
		case <-timer.C:
		}
	}

	return "", lastErr
}

func computeBackoff(base time.Duration, attempt int) time.Duration {
	if base <= 0 {
		base = DefaultBaseBackoff
	}
	delay := base << attempt // 1x -> 2x -> 4x
	// Add up to 25% random jitter to avoid thundering herd across workers.
	jitterRange := int64(delay / 4)
	if jitterRange > 0 {
		delay += time.Duration(rand.Int64N(jitterRange))
	}
	return delay
}

// isRetryableError classifies transient API/network failures (429, 5xx, temporary net errors)
// while immediately failing non-retryable errors (401, 403, 400, context cancellation/timeout).
func isRetryableError(err error) bool {
	if err == nil {
		return false
	}
	if errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded) {
		return false
	}

	var statusErr *StatusError
	if errors.As(err, &statusErr) {
		return isRetryableHTTPStatus(statusErr.StatusCode)
	}

	var apiErr genai.APIError
	if errors.As(err, &apiErr) {
		return isRetryableHTTPStatus(apiErr.Code)
	}

	var apiErrPtr *genai.APIError
	if errors.As(err, &apiErrPtr) && apiErrPtr != nil {
		return isRetryableHTTPStatus(apiErrPtr.Code)
	}

	if errors.Is(err, io.EOF) || errors.Is(err, io.ErrUnexpectedEOF) {
		return true
	}

	var netErr net.Error
	if errors.As(err, &netErr) {
		return true
	}

	return false
}

func isRetryableHTTPStatus(code int) bool {
	switch code {
	case 429, 500, 502, 503, 504:
		return true
	default:
		return false
	}
}

// BuildPrompt constructs the structured user prompt containing numbered redacted code and static findings.
func BuildPrompt(req AnalysisRequest) (string, error) {
	findingsJSON, err := json.MarshalIndent(req.StaticFindings, "", "  ")
	if err != nil {
		return "", fmt.Errorf("marshal static findings for prompt: %w", err)
	}

	var b strings.Builder
	fmt.Fprintf(&b, "Target Type: %s\n", req.TargetType)
	fmt.Fprintf(&b, "File Path: %s\n\n", req.FilePath)
	b.WriteString("Secret-Redacted File Content (with 1-based line numbers):\n")
	b.WriteString("```\n")
	b.WriteString(req.RedactedContent)
	b.WriteString("\n```\n\n")
	b.WriteString("Layer 1 Static Findings (JSON):\n")
	b.Write(findingsJSON)
	b.WriteString("\n\nProvide JSON matching the required schema with enrichments for the static findings and any high-confidence contextual extra_findings.")
	return b.String(), nil
}

func buildResponseSchema() *genai.Schema {
	nullableTrue := true

	patchSchema := &genai.Schema{
		Type:     genai.TypeObject,
		Nullable: &nullableTrue,
		Properties: map[string]*genai.Schema{
			"start_line":  {Type: genai.TypeInteger},
			"end_line":    {Type: genai.TypeInteger},
			"original":    {Type: genai.TypeString},
			"replacement": {Type: genai.TypeString},
		},
		Required: []string{"start_line", "end_line", "original", "replacement"},
	}

	enrichmentSchema := &genai.Schema{
		Type: genai.TypeObject,
		Properties: map[string]*genai.Schema{
			"rule_id":                      {Type: genai.TypeString},
			"start_line":                   {Type: genai.TypeInteger},
			"message":                      {Type: genai.TypeString},
			"remediation":                  {Type: genai.TypeString},
			"estimated_monthly_saving_usd": {Type: genai.TypeNumber},
			"patch":                        patchSchema,
		},
		Required: []string{"rule_id", "start_line", "message", "remediation"},
	}

	extraFindingSchema := &genai.Schema{
		Type: genai.TypeObject,
		Properties: map[string]*genai.Schema{
			"rule_id":                      {Type: genai.TypeString},
			"title":                        {Type: genai.TypeString},
			"severity":                     {Type: genai.TypeString, Enum: []string{"CRITICAL", "HIGH", "MEDIUM", "LOW"}},
			"category":                     {Type: genai.TypeString, Enum: []string{"security", "cost"}},
			"start_line":                   {Type: genai.TypeInteger},
			"end_line":                     {Type: genai.TypeInteger},
			"message":                      {Type: genai.TypeString},
			"remediation":                  {Type: genai.TypeString},
			"estimated_monthly_saving_usd": {Type: genai.TypeNumber},
			"patch":                        patchSchema,
		},
		Required: []string{"rule_id", "title", "severity", "category", "start_line", "end_line", "message", "remediation"},
	}

	return &genai.Schema{
		Type: genai.TypeObject,
		Properties: map[string]*genai.Schema{
			"enrichments": {
				Type:  genai.TypeArray,
				Items: enrichmentSchema,
			},
			"extra_findings": {
				Type:  genai.TypeArray,
				Items: extraFindingSchema,
			},
		},
		Required: []string{"enrichments", "extra_findings"},
	}
}
