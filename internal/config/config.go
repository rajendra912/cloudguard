package config

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"net/url"
	"os"
	"slices"
	"strings"
	"time"

	"github.com/rajendra912/cloudguard/internal/models"
	"github.com/rajendra912/cloudguard/internal/rules"
	"gopkg.in/yaml.v3"
)

const (
	DefaultConfigFileName    = ".cloudguard.yaml"
	DefaultFailOn            = models.SeverityHigh
	DefaultAIModel           = "gemini-2.5-flash"
	DefaultAITimeoutSec      = 30
	DefaultProviderName      = "gemini"
	DefaultGeminiAPIKeyEnv   = "GEMINI_API_KEY"
	ProviderTypeGemini       = "gemini"
	ProviderTypeOpenAICompat = "openai_compat"
)

var defaultIgnorePaths = []string{
	".git",
	"node_modules",
	".terraform",
	"vendor",
}

// AIProviderConfig configures a single BYOK LLM provider entry under ai.providers.
type AIProviderConfig struct {
	Type      string `yaml:"type"`
	BaseURL   string `yaml:"base_url,omitempty"`
	Model     string `yaml:"model"`
	APIKeyEnv string `yaml:"api_key_env,omitempty"`
}

// AIConfig holds Layer 2 LLM configuration, supporting both legacy single-model configs
// and BYOK multi-provider fallback chains.
type AIConfig struct {
	Model          string                      `yaml:"model"`
	TimeoutSeconds int                         `yaml:"timeout_seconds"`
	FallbackOrder  []string                    `yaml:"fallback_order,omitempty"`
	Providers      map[string]AIProviderConfig `yaml:"providers,omitempty"`
}

// ProviderNames returns the sorted list of configured provider names.
func (a AIConfig) ProviderNames() []string {
	names := make([]string, 0, len(a.Providers))
	for name := range a.Providers {
		names = append(names, name)
	}
	slices.Sort(names)
	return names
}

// HasProvider reports whether name is configured under ai.providers.
func (a AIConfig) HasProvider(name string) bool {
	_, ok := a.Providers[strings.TrimSpace(name)]
	return ok
}

// ActiveAPIKeySecrets collects non-empty API key values from all configured providers'
// api_key_env variables so error sanitizers can scrub every active key from logs.
func (a AIConfig) ActiveAPIKeySecrets() []string {
	seen := make(map[string]struct{})
	var secrets []string
	addEnv := func(envName string) {
		envName = strings.TrimSpace(envName)
		if envName == "" {
			return
		}
		if val := strings.TrimSpace(os.Getenv(envName)); val != "" {
			if _, ok := seen[val]; !ok {
				seen[val] = struct{}{}
				secrets = append(secrets, val)
			}
		}
	}

	for _, p := range a.Providers {
		envName := p.APIKeyEnv
		if envName == "" && p.Type == ProviderTypeGemini {
			envName = DefaultGeminiAPIKeyEnv
		}
		addEnv(envName)
	}
	addEnv(DefaultGeminiAPIKeyEnv)
	return secrets
}

// Config represents the runtime configuration loaded from .cloudguard.yaml.
type Config struct {
	DisabledRules []string        `yaml:"disabled_rules"`
	IgnorePaths   []string        `yaml:"ignore_paths"`
	FailOn        models.Severity `yaml:"fail_on"`
	AI            AIConfig        `yaml:"ai"`
}

// Default returns a new Config populated with CloudGuard's production defaults.
func Default() *Config {
	return &Config{
		DisabledRules: []string{},
		IgnorePaths:   slices.Clone(defaultIgnorePaths),
		FailOn:        DefaultFailOn,
		AI: AIConfig{
			Model:          DefaultAIModel,
			TimeoutSeconds: DefaultAITimeoutSec,
			FallbackOrder:  []string{DefaultProviderName},
			Providers: map[string]AIProviderConfig{
				DefaultProviderName: {
					Type:      ProviderTypeGemini,
					Model:     DefaultAIModel,
					APIKeyEnv: DefaultGeminiAPIKeyEnv,
				},
			},
		},
	}
}

// Load reads and validates a CloudGuard YAML config from path.
// If path is empty, DefaultConfigFileName (.cloudguard.yaml) is used.
// If the file does not exist, Default() is returned without error.
func Load(path string) (*Config, error) {
	if strings.TrimSpace(path) == "" {
		path = DefaultConfigFileName
	}

	data, err := os.ReadFile(path)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return Default(), nil
		}
		return nil, fmt.Errorf("read config %q: %w", path, err)
	}

	cfg, err := Parse(data)
	if err != nil {
		return nil, fmt.Errorf("load config %q: %w", path, err)
	}
	return cfg, nil
}

// LoadExplicit reads and validates a config file that MUST exist (e.g., passed via --config).
func LoadExplicit(path string) (*Config, error) {
	if strings.TrimSpace(path) == "" {
		return nil, errors.New("config path cannot be empty")
	}

	data, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("read config %q: %w", path, err)
	}

	cfg, err := Parse(data)
	if err != nil {
		return nil, fmt.Errorf("load config %q: %w", path, err)
	}
	return cfg, nil
}

// LoadForCLI resolves configuration for CLI commands:
// if explicitPath is provided it must exist; otherwise .cloudguard.yaml is optional.
func LoadForCLI(explicitPath string) (*Config, error) {
	if strings.TrimSpace(explicitPath) != "" {
		return LoadExplicit(explicitPath)
	}
	return Load(DefaultConfigFileName)
}

// Parse unmarshals YAML bytes on top of Default() and validates all fields.
func Parse(data []byte) (*Config, error) {
	cfg := Default()
	if len(bytes.TrimSpace(data)) == 0 {
		return cfg, nil
	}

	// Clear default Providers/FallbackOrder before decoding so yaml.v3 does not merge
	// default entries into user-supplied provider maps. Validate() restores the default
	// gemini provider when both are omitted (100% backward compatibility).
	cfg.AI.Providers = nil
	cfg.AI.FallbackOrder = nil

	dec := yaml.NewDecoder(bytes.NewReader(data))
	dec.KnownFields(true)

	if err := dec.Decode(cfg); err != nil {
		if errors.Is(err, io.EOF) {
			return Default(), nil
		}
		return nil, fmt.Errorf("invalid yaml: %w", err)
	}

	if err := cfg.Validate(); err != nil {
		return nil, err
	}

	return cfg, nil
}

// Validate normalizes and verifies all fields in Config.
func (c *Config) Validate() error {
	failOn, err := models.ParseFailOn(string(c.FailOn))
	if err != nil {
		return fmt.Errorf("invalid fail_on: %w", err)
	}
	c.FailOn = failOn

	if c.DisabledRules == nil {
		c.DisabledRules = []string{}
	}
	for i, id := range c.DisabledRules {
		trimmed := strings.ToUpper(strings.TrimSpace(id))
		if trimmed == "" {
			return fmt.Errorf("disabled_rules[%d] must not be empty", i)
		}
		if _, ok := rules.FindRule(trimmed); !ok {
			return fmt.Errorf("disabled_rules[%d]: unknown rule ID %q (run 'cloudguard rules' to list valid rule IDs)", i, trimmed)
		}
		c.DisabledRules[i] = trimmed
	}

	if c.IgnorePaths == nil {
		c.IgnorePaths = []string{}
	}
	for i, p := range c.IgnorePaths {
		trimmed := strings.TrimSpace(p)
		if trimmed == "" {
			return fmt.Errorf("ignore_paths[%d] must not be empty", i)
		}
		c.IgnorePaths[i] = trimmed
	}

	if err := c.validateAI(); err != nil {
		return err
	}

	return nil
}

func (c *Config) validateAI() error {
	c.AI.Model = strings.TrimSpace(c.AI.Model)
	if c.AI.Model == "" {
		return errors.New("ai.model must not be empty")
	}
	if c.AI.TimeoutSeconds <= 0 {
		return fmt.Errorf("ai.timeout_seconds must be > 0, got %d", c.AI.TimeoutSeconds)
	}

	// Backward compatibility: if providers block is omitted and no custom fallback_order is set,
	// auto-configure the default Gemini provider using ai.model and GEMINI_API_KEY.
	if len(c.AI.Providers) == 0 {
		if len(c.AI.FallbackOrder) > 0 {
			return fmt.Errorf("ai.fallback_order references %q but ai.providers is empty", c.AI.FallbackOrder[0])
		}
		c.AI.Providers = map[string]AIProviderConfig{
			DefaultProviderName: {
				Type:      ProviderTypeGemini,
				Model:     c.AI.Model,
				APIKeyEnv: DefaultGeminiAPIKeyEnv,
			},
		}
		c.AI.FallbackOrder = []string{DefaultProviderName}
		return nil
	}

	normalizedProviders := make(map[string]AIProviderConfig, len(c.AI.Providers))
	for rawName, p := range c.AI.Providers {
		name := strings.TrimSpace(rawName)
		if name == "" {
			return errors.New("ai.providers contains an empty provider name")
		}

		p.Type = strings.ToLower(strings.TrimSpace(p.Type))
		p.BaseURL = strings.TrimSpace(p.BaseURL)
		p.Model = strings.TrimSpace(p.Model)
		p.APIKeyEnv = strings.TrimSpace(p.APIKeyEnv)

		switch p.Type {
		case ProviderTypeGemini:
			if p.APIKeyEnv == "" {
				p.APIKeyEnv = DefaultGeminiAPIKeyEnv
			}
			if p.BaseURL != "" {
				if err := validateHTTPURL(p.BaseURL); err != nil {
					return fmt.Errorf("ai.providers.%s.base_url: %w", name, err)
				}
			}
		case ProviderTypeOpenAICompat:
			if p.BaseURL == "" {
				return fmt.Errorf("ai.providers.%s.base_url is required for type %q", name, ProviderTypeOpenAICompat)
			}
			if err := validateHTTPURL(p.BaseURL); err != nil {
				return fmt.Errorf("ai.providers.%s.base_url: %w", name, err)
			}
		default:
			return fmt.Errorf("ai.providers.%s.type %q is invalid: must be %q or %q", name, p.Type, ProviderTypeGemini, ProviderTypeOpenAICompat)
		}

		if p.Model == "" {
			return fmt.Errorf("ai.providers.%s.model must not be empty", name)
		}

		normalizedProviders[name] = p
	}
	c.AI.Providers = normalizedProviders

	if len(c.AI.FallbackOrder) == 0 {
		c.AI.FallbackOrder = c.AI.ProviderNames()
		return nil
	}

	cleanedOrder := make([]string, 0, len(c.AI.FallbackOrder))
	seen := make(map[string]struct{}, len(c.AI.FallbackOrder))
	for i, rawName := range c.AI.FallbackOrder {
		name := strings.TrimSpace(rawName)
		if name == "" {
			return fmt.Errorf("ai.fallback_order[%d] must not be empty", i)
		}
		if _, ok := c.AI.Providers[name]; !ok {
			return fmt.Errorf("ai.fallback_order[%d]: provider %q is not defined in ai.providers", i, name)
		}
		if _, dup := seen[name]; !dup {
			seen[name] = struct{}{}
			cleanedOrder = append(cleanedOrder, name)
		}
	}
	c.AI.FallbackOrder = cleanedOrder
	return nil
}

func validateHTTPURL(raw string) error {
	u, err := url.Parse(raw)
	if err != nil {
		return fmt.Errorf("invalid URL %q: %w", raw, err)
	}
	scheme := strings.ToLower(u.Scheme)
	if (scheme != "http" && scheme != "https") || strings.TrimSpace(u.Host) == "" {
		return fmt.Errorf("invalid URL %q: must use http:// or https:// with a non-empty host", raw)
	}
	return nil
}

// IsRuleDisabled reports whether the given rule ID is listed in DisabledRules.
func (c *Config) IsRuleDisabled(ruleID string) bool {
	target := strings.ToUpper(strings.TrimSpace(ruleID))
	for _, id := range c.DisabledRules {
		if strings.EqualFold(id, target) {
			return true
		}
	}
	return false
}

// AITimeout returns the configured AI request timeout as a time.Duration.
func (c *Config) AITimeout() time.Duration {
	return time.Duration(c.AI.TimeoutSeconds) * time.Second
}

// DefaultTemplate returns a well-documented starter .cloudguard.yaml template including BYOK examples.
func DefaultTemplate() string {
	return `# CloudGuard CLI configuration
# Documentation: https://github.com/rajendra912/cloudguard

# Static rule IDs to disable globally (e.g., CG-DKR-006, CG-TF-005).
disabled_rules: []

# Directories or glob patterns excluded from scanning.
ignore_paths:
  - ".git"
  - "node_modules"
  - ".terraform"
  - "vendor"

# Minimum severity level that causes 'cloudguard scan' to exit with code 1.
# Valid values: CRITICAL, HIGH, MEDIUM, LOW, NONE
fail_on: "HIGH"

# Layer 2 AI contextual analysis and auto-fix settings (BYOK Multi-LLM).
ai:
  model: "gemini-2.5-flash"
  timeout_seconds: 30
  # Priority order for automatic fallback if a provider hits rate limits or fails.
  fallback_order:
    - "gemini"
  providers:
    gemini:
      type: "gemini"
      model: "gemini-2.5-flash"
      api_key_env: "GEMINI_API_KEY"
    # Example BYOK OpenRouter / OpenAI-compatible provider:
    # openrouter:
    #   type: "openai_compat"
    #   base_url: "https://openrouter.ai/api/v1"
    #   model: "deepseek/deepseek-chat"
    #   api_key_env: "OPENROUTER_API_KEY"
    # Example fully offline local LLM (Ollama / LM Studio):
    # ollama:
    #   type: "openai_compat"
    #   base_url: "http://localhost:11434/v1"
    #   model: "qwen2.5-coder:7b"
    #   api_key_env: "" # Leave empty for unauthenticated local endpoints
`
}
