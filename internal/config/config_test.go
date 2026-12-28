package config

import (
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/rajendra912/cloudguard/internal/models"
)

func TestLoadValidFile(t *testing.T) {
	dir := t.TempDir()
	cfgPath := filepath.Join(dir, ".cloudguard.yaml")

	content := `
disabled_rules:
  - cg-dkr-006
  - " CG-TF-005 "
ignore_paths:
  - "examples"
  - "build"
fail_on: critical
ai:
  model: "gemini-2.5-pro"
  timeout_seconds: 45
`
	if err := os.WriteFile(cfgPath, []byte(content), 0o644); err != nil {
		t.Fatalf("write temp config: %v", err)
	}

	cfg, err := Load(cfgPath)
	if err != nil {
		t.Fatalf("Load returned unexpected error: %v", err)
	}

	wantDisabled := []string{"CG-DKR-006", "CG-TF-005"}
	if !reflect.DeepEqual(cfg.DisabledRules, wantDisabled) {
		t.Errorf("DisabledRules = %v, want %v", cfg.DisabledRules, wantDisabled)
	}
	wantIgnore := []string{"examples", "build"}
	if !reflect.DeepEqual(cfg.IgnorePaths, wantIgnore) {
		t.Errorf("IgnorePaths = %v, want %v", cfg.IgnorePaths, wantIgnore)
	}
	if cfg.FailOn != models.SeverityCritical {
		t.Errorf("FailOn = %q, want %q", cfg.FailOn, models.SeverityCritical)
	}
	if cfg.AI.Model != "gemini-2.5-pro" {
		t.Errorf("AI.Model = %q, want %q", cfg.AI.Model, "gemini-2.5-pro")
	}
	if cfg.AI.TimeoutSeconds != 45 {
		t.Errorf("AI.TimeoutSeconds = %d, want 45", cfg.AI.TimeoutSeconds)
	}
	if cfg.AITimeout() != 45*time.Second {
		t.Errorf("AITimeout() = %v, want 45s", cfg.AITimeout())
	}
	if !cfg.IsRuleDisabled("cg-dkr-006") || !cfg.IsRuleDisabled("CG-TF-005") {
		t.Error("expected disabled rules to match case-insensitively")
	}
	if cfg.IsRuleDisabled("CG-DKR-001") {
		t.Error("expected CG-DKR-001 not to be disabled")
	}
}

func TestLoadFailOnNone(t *testing.T) {
	cfg, err := Parse([]byte("fail_on: \" none \"\n"))
	if err != nil {
		t.Fatalf("expected fail_on: NONE to be valid, got error: %v", err)
	}
	if cfg.FailOn != models.SeverityNone {
		t.Errorf("FailOn = %q, want %q", cfg.FailOn, models.SeverityNone)
	}
}

func TestLoadFallbackDefaultWhenFileMissing(t *testing.T) {
	missingPath := filepath.Join(t.TempDir(), "does-not-exist.yaml")

	cfg, err := Load(missingPath)
	if err != nil {
		t.Fatalf("expected default fallback without error, got: %v", err)
	}

	want := Default()
	if !reflect.DeepEqual(cfg, want) {
		t.Errorf("Load(missing) = %+v, want default %+v", cfg, want)
	}
}

func TestLoadExplicitErrorsWhenMissing(t *testing.T) {
	missingPath := filepath.Join(t.TempDir(), "missing.yaml")

	if _, err := LoadExplicit(missingPath); err == nil {
		t.Fatal("expected error from LoadExplicit on missing file, got nil")
	}
	if _, err := LoadForCLI(missingPath); err == nil {
		t.Fatal("expected error from LoadForCLI on explicit missing file, got nil")
	}
}

func TestLoadPartialAndCommentOnlyFiles(t *testing.T) {
	t.Run("partial overrides keep defaults", func(t *testing.T) {
		dir := t.TempDir()
		cfgPath := filepath.Join(dir, ".cloudguard.yaml")
		content := `
fail_on: MEDIUM
ai:
  model: "gemini-2.5-pro"
`
		if err := os.WriteFile(cfgPath, []byte(content), 0o644); err != nil {
			t.Fatalf("write temp config: %v", err)
		}

		cfg, err := Load(cfgPath)
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		if cfg.FailOn != models.SeverityMedium {
			t.Errorf("FailOn = %q, want MEDIUM", cfg.FailOn)
		}
		if cfg.AI.Model != "gemini-2.5-pro" {
			t.Errorf("AI.Model = %q, want gemini-2.5-pro", cfg.AI.Model)
		}
		if cfg.AI.TimeoutSeconds != DefaultAITimeoutSec {
			t.Errorf("AI.TimeoutSeconds = %d, want default %d", cfg.AI.TimeoutSeconds, DefaultAITimeoutSec)
		}
		if len(cfg.IgnorePaths) == 0 {
			t.Error("expected default IgnorePaths to be preserved when omitted")
		}
	})

	t.Run("explicit empty ignore_paths clears defaults", func(t *testing.T) {
		cfg, err := Parse([]byte("ignore_paths: []\n"))
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		if len(cfg.IgnorePaths) != 0 {
			t.Errorf("expected empty IgnorePaths, got %v", cfg.IgnorePaths)
		}
	})

	t.Run("comments-only file returns defaults", func(t *testing.T) {
		cfg, err := Parse([]byte("# just a comment\n   # another comment\n"))
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		if !reflect.DeepEqual(cfg, Default()) {
			t.Errorf("got %+v, want %+v", cfg, Default())
		}
	})
}

func TestLoadMalformedAndInvalidYAML(t *testing.T) {
	tests := []struct {
		name    string
		content string
	}{
		{
			name:    "broken yaml syntax",
			content: "fail_on: HIGH\nai:\n  model: [unclosed\n",
		},
		{
			name:    "tab indentation syntax error",
			content: "ai:\n\tmodel: gemini-2.5-flash\n",
		},
		{
			name:    "unknown field typo fail_onn",
			content: "fail_onn: HIGH\n",
		},
		{
			name:    "unknown field typo disable_rules",
			content: "disable_rules:\n  - CG-DKR-001\n",
		},
		{
			name:    "unknown rule id in disabled_rules",
			content: "disabled_rules:\n  - CG-DKR-999\n",
		},
		{
			name:    "invalid fail_on severity",
			content: "fail_on: EXTREME\n",
		},
		{
			name:    "non-positive ai timeout",
			content: "ai:\n  timeout_seconds: 0\n",
		},
		{
			name:    "negative ai timeout",
			content: "ai:\n  timeout_seconds: -5\n",
		},
		{
			name:    "blank ai model",
			content: "ai:\n  model: \"   \"\n",
		},
		{
			name:    "empty disabled rule item",
			content: "disabled_rules:\n  - \"\"\n",
		},
		{
			name:    "empty ignore path item",
			content: "ignore_paths:\n  - \"   \"\n",
		},
		{
			name:    "wrong type for timeout",
			content: "ai:\n  timeout_seconds: \"thirty\"\n",
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			dir := t.TempDir()
			cfgPath := filepath.Join(dir, ".cloudguard.yaml")
			if err := os.WriteFile(cfgPath, []byte(tc.content), 0o644); err != nil {
				t.Fatalf("write temp config: %v", err)
			}

			if _, err := Load(cfgPath); err == nil {
				t.Fatalf("expected error for %s, got nil", tc.name)
			}
		})
	}
}

func TestDefaultTemplateMatchesDefaultConfig(t *testing.T) {
	tmpl := DefaultTemplate()
	for _, want := range []string{"fallback_order", "providers", "gemini", "openrouter", "ollama"} {
		if !strings.Contains(tmpl, want) {
			t.Errorf("DefaultTemplate missing BYOK documentation keyword %q", want)
		}
	}

	parsed, err := Parse([]byte(tmpl))
	if err != nil {
		t.Fatalf("DefaultTemplate failed to parse: %v", err)
	}

	want := Default()
	if !reflect.DeepEqual(parsed, want) {
		t.Errorf("parsed DefaultTemplate = %+v, want %+v", parsed, want)
	}
}

func TestBYOKMultiProviderConfigAndBackwardCompatibility(t *testing.T) {
	t.Run("full BYOK config with gemini, openrouter, and local ollama", func(t *testing.T) {
		yml := `
ai:
  model: "gemini-2.5-flash"
  timeout_seconds: 25
  fallback_order:
    - gemini
    - openrouter
    - ollama
  providers:
    gemini:
      type: "gemini"
      model: "gemini-2.5-flash"
      api_key_env: "GEMINI_API_KEY"
    openrouter:
      type: "openai_compat"
      base_url: "https://openrouter.ai/api/v1"
      model: "deepseek/deepseek-chat"
      api_key_env: "OPENROUTER_API_KEY"
    ollama:
      type: "openai_compat"
      base_url: "http://localhost:11434/v1"
      model: "qwen2.5-coder:7b"
      api_key_env: ""
`
		cfg, err := Parse([]byte(yml))
		if err != nil {
			t.Fatalf("Parse BYOK config failed: %v", err)
		}
		wantOrder := []string{"gemini", "openrouter", "ollama"}
		if !reflect.DeepEqual(cfg.AI.FallbackOrder, wantOrder) {
			t.Errorf("FallbackOrder = %v, want %v", cfg.AI.FallbackOrder, wantOrder)
		}
		if len(cfg.AI.Providers) != 3 {
			t.Fatalf("expected 3 providers, got %d", len(cfg.AI.Providers))
		}
		if cfg.AI.Providers["ollama"].APIKeyEnv != "" {
			t.Errorf("expected empty api_key_env for ollama, got %q", cfg.AI.Providers["ollama"].APIKeyEnv)
		}
		if !cfg.AI.HasProvider("openrouter") || cfg.AI.HasProvider("nonexistent") {
			t.Error("HasProvider check mismatch")
		}

		t.Setenv("GEMINI_API_KEY", "AIzaSyGeminiKey12345678901234567890123")
		t.Setenv("OPENROUTER_API_KEY", "sk-or-v1-secret-openrouter-key-999999")
		secrets := cfg.AI.ActiveAPIKeySecrets()
		if len(secrets) != 2 {
			t.Errorf("expected 2 active secrets, got %d", len(secrets))
		}
	})

	t.Run("legacy config without providers auto-builds default gemini provider", func(t *testing.T) {
		yml := `
ai:
  model: "gemini-2.5-pro"
  timeout_seconds: 40
`
		cfg, err := Parse([]byte(yml))
		if err != nil {
			t.Fatalf("Parse legacy config failed: %v", err)
		}
		if !reflect.DeepEqual(cfg.AI.FallbackOrder, []string{"gemini"}) {
			t.Errorf("FallbackOrder = %v, want [gemini]", cfg.AI.FallbackOrder)
		}
		p, ok := cfg.AI.Providers["gemini"]
		if !ok || p.Model != "gemini-2.5-pro" || p.APIKeyEnv != "GEMINI_API_KEY" {
			t.Errorf("unexpected synthesized gemini provider: ok=%v p=%+v", ok, p)
		}
	})

	t.Run("providers without fallback_order does not merge default gemini", func(t *testing.T) {
		yml := `
ai:
  providers:
    ollama:
      type: "openai_compat"
      base_url: "http://localhost:11434/v1"
      model: "qwen2.5-coder:7b"
`
		cfg, err := Parse([]byte(yml))
		if err != nil {
			t.Fatalf("Parse ollama-only config failed: %v", err)
		}
		if len(cfg.AI.Providers) != 1 || cfg.AI.HasProvider("gemini") {
			t.Fatalf("expected only ollama provider, got %+v", cfg.AI.Providers)
		}
		if !reflect.DeepEqual(cfg.AI.FallbackOrder, []string{"ollama"}) {
			t.Errorf("FallbackOrder = %v, want [ollama]", cfg.AI.FallbackOrder)
		}
	})

	t.Run("rejects invalid BYOK provider configurations", func(t *testing.T) {
		cases := []struct {
			name string
			yml  string
		}{
			{
				name: "invalid provider type",
				yml:  "ai:\n  providers:\n    claude:\n      type: anthropic\n      model: claude-3\n",
			},
			{
				name: "openai_compat missing base_url",
				yml:  "ai:\n  providers:\n    or:\n      type: openai_compat\n      model: deepseek\n",
			},
			{
				name: "base_url missing http/https scheme",
				yml:  "ai:\n  providers:\n    ollama:\n      type: openai_compat\n      base_url: localhost:11434/v1\n      model: qwen2.5-coder\n",
			},
			{
				name: "base_url unsupported scheme",
				yml:  "ai:\n  providers:\n    ollama:\n      type: openai_compat\n      base_url: ftp://localhost:11434/v1\n      model: qwen2.5-coder\n",
			},
			{
				name: "empty model inside provider",
				yml:  "ai:\n  providers:\n    ollama:\n      type: openai_compat\n      base_url: http://localhost:11434/v1\n      model: \"\"\n",
			},
			{
				name: "fallback_order references unregistered provider",
				yml:  "ai:\n  fallback_order: [gemini, ghost]\n  providers:\n    gemini:\n      type: gemini\n      model: gemini-2.5-flash\n",
			},
			{
				name: "fallback_order set with empty providers",
				yml:  "ai:\n  fallback_order: [ghost]\n",
			},
		}

		for _, tc := range cases {
			t.Run(tc.name, func(t *testing.T) {
				if _, err := Parse([]byte(tc.yml)); err == nil {
					t.Fatalf("expected validation error for %s, got nil", tc.name)
				}
			})
		}
	})
}

func TestDefaultConfigConcurrencySafety(t *testing.T) {
	var wg sync.WaitGroup
	for i := 0; i < 16; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			cfg := Default()
			cfg.IgnorePaths[0] = "mutated"
			cfg.DisabledRules = append(cfg.DisabledRules, "CG-DKR-001")
		}()
	}
	wg.Wait()

	fresh := Default()
	if fresh.IgnorePaths[0] != ".git" {
		t.Errorf("Default() shared mutable slice; IgnorePaths[0] = %q", fresh.IgnorePaths[0])
	}
	if len(fresh.DisabledRules) != 0 {
		t.Errorf("Default() shared DisabledRules; got %v", fresh.DisabledRules)
	}
}
