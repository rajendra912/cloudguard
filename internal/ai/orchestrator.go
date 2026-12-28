package ai

import (
	"context"
	"errors"
	"fmt"
	"os"
	"strings"
	"time"

	"github.com/rajendra912/cloudguard/internal/config"
)

// ProviderEntry binds a named Analyzer (or a skipped entry when credentials are missing)
// into a Multi-LLM Orchestrator fallback chain.
type ProviderEntry struct {
	Name       string
	Analyzer   Analyzer
	SkipReason string
}

// Orchestrator implements Analyzer by executing a prioritized fallback chain of LLM providers.
// Providers with missing credentials are skipped cleanly, and runtime failures automatically
// fall through to the next provider in fallback_order.
type Orchestrator struct {
	entries    []ProviderEntry
	allSecrets []string
}

// NewOrchestrator constructs an Orchestrator from explicit provider entries (ideal for tests and DI).
func NewOrchestrator(entries []ProviderEntry, allSecrets ...string) *Orchestrator {
	cp := make([]ProviderEntry, len(entries))
	copy(cp, entries)
	secrets := make([]string, len(allSecrets))
	copy(secrets, allSecrets)
	return &Orchestrator{
		entries:    cp,
		allSecrets: secrets,
	}
}

// NewOrchestratorFromConfig builds a Multi-LLM Orchestrator from config.AIConfig.
// When overrideProvider is non-empty, only that single provider is scheduled.
func NewOrchestratorFromConfig(ctx context.Context, aiCfg config.AIConfig, overrideProvider string) (*Orchestrator, error) {
	order := aiCfg.FallbackOrder
	override := strings.TrimSpace(overrideProvider)
	if override != "" {
		if !aiCfg.HasProvider(override) {
			return nil, fmt.Errorf(
				"unknown AI provider %q (available providers: %s)",
				override,
				strings.Join(aiCfg.ProviderNames(), ", "),
			)
		}
		order = []string{override}
	}

	timeout := time.Duration(aiCfg.TimeoutSeconds) * time.Second
	if timeout <= 0 {
		timeout = DefaultTimeout
	}
	allSecrets := aiCfg.ActiveAPIKeySecrets()

	entries := make([]ProviderEntry, 0, len(order))
	for _, name := range order {
		pCfg, ok := aiCfg.Providers[name]
		if !ok {
			entries = append(entries, ProviderEntry{
				Name:       name,
				SkipReason: "not found in ai.providers",
			})
			continue
		}

		entry := buildProviderEntry(ctx, name, pCfg, timeout, allSecrets)
		entries = append(entries, entry)
	}

	return NewOrchestrator(entries, allSecrets...), nil
}

func buildProviderEntry(
	ctx context.Context,
	name string,
	pCfg config.AIProviderConfig,
	timeout time.Duration,
	allSecrets []string,
) ProviderEntry {
	switch pCfg.Type {
	case config.ProviderTypeGemini:
		envName := strings.TrimSpace(pCfg.APIKeyEnv)
		if envName == "" {
			envName = config.DefaultGeminiAPIKeyEnv
		}
		apiKey := strings.TrimSpace(os.Getenv(envName))
		if apiKey == "" {
			return ProviderEntry{
				Name:       name,
				SkipReason: fmt.Sprintf("%s not set", envName),
			}
		}
		client, err := NewGeminiAnalyzer(ctx, GeminiConfig{
			APIKey:     apiKey,
			Model:      pCfg.Model,
			Timeout:    timeout,
			AllSecrets: allSecrets,
		})
		if err != nil {
			return ProviderEntry{
				Name:       name,
				SkipReason: SanitizeError(err, allSecrets...),
			}
		}
		return ProviderEntry{Name: name, Analyzer: client}

	case config.ProviderTypeOpenAICompat:
		envName := strings.TrimSpace(pCfg.APIKeyEnv)
		apiKey := ""
		if envName != "" {
			apiKey = strings.TrimSpace(os.Getenv(envName))
			if apiKey == "" {
				return ProviderEntry{
					Name:       name,
					SkipReason: fmt.Sprintf("%s not set", envName),
				}
			}
		}
		client, err := NewOpenAICompatAnalyzer(OpenAICompatConfig{
			Name:       name,
			BaseURL:    pCfg.BaseURL,
			Model:      pCfg.Model,
			APIKey:     apiKey,
			Timeout:    timeout,
			AllSecrets: allSecrets,
		})
		if err != nil {
			return ProviderEntry{
				Name:       name,
				SkipReason: SanitizeError(err, allSecrets...),
			}
		}
		return ProviderEntry{Name: name, Analyzer: client}

	default:
		return ProviderEntry{
			Name:       name,
			SkipReason: fmt.Sprintf("unsupported provider type %q", pCfg.Type),
		}
	}
}

// HasRunnableProvider reports whether at least one provider in the chain is ready to execute.
func (o *Orchestrator) HasRunnableProvider() bool {
	if o == nil {
		return false
	}
	for _, e := range o.entries {
		if e.Analyzer != nil {
			return true
		}
	}
	return false
}

// UnavailableMessage returns a concise, secret-safe explanation of why no providers are runnable.
func (o *Orchestrator) UnavailableMessage() string {
	if o == nil || len(o.entries) == 0 {
		return "no AI providers configured"
	}
	reasons := make([]string, 0, len(o.entries))
	for _, e := range o.entries {
		reason := e.SkipReason
		if reason == "" {
			reason = "unavailable"
		}
		reasons = append(reasons, fmt.Sprintf("%s: %s", e.Name, reason))
	}
	return fmt.Sprintf("no AI providers available (%s)", strings.Join(reasons, "; "))
}

// Analyze executes providers in fallback_order until one succeeds, skipping unconfigured providers
// and falling through on errors. Returns a clean, sanitized aggregate error if all fail.
func (o *Orchestrator) Analyze(ctx context.Context, req AnalysisRequest) (*AnalysisResponse, error) {
	if o == nil || len(o.entries) == 0 {
		return nil, errors.New("no AI providers configured")
	}

	var failures []string
	attempted := 0

	for _, entry := range o.entries {
		if entry.Analyzer == nil {
			reason := entry.SkipReason
			if reason == "" {
				reason = "not configured"
			}
			failures = append(failures, fmt.Sprintf("%s (skipped: %s)", entry.Name, reason))
			continue
		}

		if err := ctx.Err(); err != nil {
			return nil, err
		}

		attempted++
		resp, err := entry.Analyzer.Analyze(ctx, req)
		if err == nil && resp != nil {
			resp.Provider = entry.Name
			return resp, nil
		}
		if err == nil && resp == nil {
			err = errors.New("empty response")
		}

		failures = append(failures, fmt.Sprintf("%s: %s", entry.Name, SanitizeError(err, o.allSecrets...)))
	}

	if attempted == 0 {
		return nil, fmt.Errorf("no AI providers available (%s)", strings.Join(failures, "; "))
	}
	return nil, fmt.Errorf("all AI providers failed (%s)", strings.Join(failures, "; "))
}
