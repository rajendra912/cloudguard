package config

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"os"
	"slices"
	"strings"
	"time"

	"github.com/rajendra912/cloudguard/internal/models"
	"github.com/rajendra912/cloudguard/internal/rules"
	"gopkg.in/yaml.v3"
)

const (
	DefaultConfigFileName = ".cloudguard.yaml"
	DefaultFailOn         = models.SeverityHigh
	DefaultAIModel        = "gemini-2.5-flash"
	DefaultAITimeoutSec   = 30
)

var defaultIgnorePaths = []string{
	".git",
	"node_modules",
	".terraform",
	"vendor",
}

// AIConfig holds Layer 2 Gemini API configuration.
type AIConfig struct {
	Model          string `yaml:"model"`
	TimeoutSeconds int    `yaml:"timeout_seconds"`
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

	dec := yaml.NewDecoder(bytes.NewReader(data))
	dec.KnownFields(true)

	if err := dec.Decode(cfg); err != nil {
		if errors.Is(err, io.EOF) {
			return cfg, nil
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

	c.AI.Model = strings.TrimSpace(c.AI.Model)
	if c.AI.Model == "" {
		return errors.New("ai.model must not be empty")
	}
	if c.AI.TimeoutSeconds <= 0 {
		return fmt.Errorf("ai.timeout_seconds must be > 0, got %d", c.AI.TimeoutSeconds)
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

// DefaultTemplate returns a well-documented starter .cloudguard.yaml template.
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

# Layer 2 Gemini AI contextual analysis and auto-fix settings.
ai:
  model: "gemini-2.5-flash"
  timeout_seconds: 30
`
}
