package rules

import (
	"strings"
	"testing"
)

func TestAllRulesCatalogIntegrity(t *testing.T) {
	all := AllRules()
	if len(all) != 18 {
		t.Fatalf("expected 18 built-in rules, got %d", len(all))
	}

	seen := make(map[string]struct{}, len(all))
	byTarget := map[TargetType]int{}

	for _, r := range all {
		if r.ID == "" {
			t.Fatal("found rule with empty ID")
		}
		if _, dup := seen[r.ID]; dup {
			t.Errorf("duplicate rule ID %q", r.ID)
		}
		seen[r.ID] = struct{}{}

		if !r.Severity.IsValid() {
			t.Errorf("rule %s has invalid severity %q", r.ID, r.Severity)
		}
		if !r.Category.IsValid() {
			t.Errorf("rule %s has invalid category %q", r.ID, r.Category)
		}
		if strings.TrimSpace(r.Title) == "" {
			t.Errorf("rule %s has empty title", r.ID)
		}
		if strings.TrimSpace(r.Description) == "" {
			t.Errorf("rule %s has empty description", r.ID)
		}
		byTarget[r.Target]++
	}

	for _, target := range []TargetType{TargetDockerfile, TargetCompose, TargetTerraform} {
		if byTarget[target] != 6 {
			t.Errorf("expected 6 rules for %s, got %d", target, byTarget[target])
		}
	}
}

func TestAllRulesImmutabilityAndLookup(t *testing.T) {
	copy1 := AllRules()
	copy1[0].ID = "MUTATED"

	copy2 := AllRules()
	if copy2[0].ID != "CG-DKR-001" {
		t.Fatalf("catalog was mutated through returned slice: got %q", copy2[0].ID)
	}

	rule, ok := FindRule("cg-tf-006")
	if !ok {
		t.Fatal("expected FindRule to find cg-tf-006 case-insensitively")
	}
	if rule.ID != "CG-TF-006" {
		t.Errorf("got ID %q, want CG-TF-006", rule.ID)
	}

	if _, ok := FindRule("CG-UNKNOWN-999"); ok {
		t.Error("expected unknown rule ID lookup to return false")
	}
}
