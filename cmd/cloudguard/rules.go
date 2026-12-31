package main

import (
	"fmt"
	"strings"
	"text/tabwriter"

	"github.com/rajendra912/cloudguard/internal/models"
	"github.com/rajendra912/cloudguard/internal/rules"
	"github.com/spf13/cobra"
)

func newRulesCmd() *cobra.Command {
	var (
		filterTarget   string
		filterCategory string
		filterSeverity string
	)

	cmd := &cobra.Command{
		Use:   "rules",
		Short: "List all 18 built-in static audit rules",
		Long:  "Displays all built-in Layer 1 static rules for Dockerfile, Docker Compose, and Terraform.",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			var wantTarget rules.TargetType
			if strings.TrimSpace(filterTarget) != "" {
				parsed, err := parseTargetFilter(filterTarget)
				if err != nil {
					return &ExitError{Code: models.ExitCodeError, Err: err}
				}
				wantTarget = parsed
			}

			var wantCategory models.Category
			if strings.TrimSpace(filterCategory) != "" {
				c := models.Category(strings.ToLower(strings.TrimSpace(filterCategory)))
				if !c.IsValid() {
					return &ExitError{
						Code: models.ExitCodeError,
						Err:  fmt.Errorf("invalid --category %q: must be security or cost", filterCategory),
					}
				}
				wantCategory = c
			}

			var wantSeverity models.Severity
			if strings.TrimSpace(filterSeverity) != "" {
				s, err := models.ParseSeverity(filterSeverity)
				if err != nil {
					return &ExitError{Code: models.ExitCodeError, Err: fmt.Errorf("invalid --severity: %w", err)}
				}
				wantSeverity = s
			}

			all := rules.AllRules()
			matched := make([]rules.RuleMetadata, 0, len(all))
			counts := map[rules.TargetType]int{}

			for _, r := range all {
				if wantTarget != "" && r.Target != wantTarget {
					continue
				}
				if wantCategory != "" && r.Category != wantCategory {
					continue
				}
				if wantSeverity != "" && r.Severity != wantSeverity {
					continue
				}
				matched = append(matched, r)
				counts[r.Target]++
			}

			w := tabwriter.NewWriter(cmd.OutOrStdout(), 0, 0, 2, ' ', 0)
			if _, err := fmt.Fprintln(w, "RULE ID\tTARGET\tSEVERITY\tCATEGORY\tDESCRIPTION"); err != nil {
				return &ExitError{Code: models.ExitCodeError, Err: err}
			}
			if _, err := fmt.Fprintln(w, "-------\t------\t--------\t--------\t-----------"); err != nil {
				return &ExitError{Code: models.ExitCodeError, Err: err}
			}
			for _, r := range matched {
				if _, err := fmt.Fprintf(w, "%s\t%s\t%s\t%s\t%s\n", r.ID, r.Target, r.Severity, r.Category, r.Description); err != nil {
					return &ExitError{Code: models.ExitCodeError, Err: err}
				}
			}
			if err := w.Flush(); err != nil {
				return &ExitError{Code: models.ExitCodeError, Err: err}
			}

			if _, err := fmt.Fprintf(
				cmd.OutOrStdout(),
				"\nTotal: %d rules (dockerfile: %d, compose: %d, terraform: %d)\n",
				len(matched),
				counts[rules.TargetDockerfile],
				counts[rules.TargetCompose],
				counts[rules.TargetTerraform],
			); err != nil {
				return &ExitError{Code: models.ExitCodeError, Err: err}
			}
			return nil
		},
	}

	flags := cmd.Flags()
	flags.StringVar(&filterTarget, "target", "", "Filter rules by target (dockerfile|compose|terraform)")
	flags.StringVar(&filterCategory, "category", "", "Filter rules by category (security|cost)")
	flags.StringVar(&filterSeverity, "severity", "", "Filter rules by severity (CRITICAL|HIGH|MEDIUM|LOW)")

	return cmd
}

func parseTargetFilter(raw string) (rules.TargetType, error) {
	switch strings.ToLower(strings.TrimSpace(raw)) {
	case "dockerfile", "docker", "dkr":
		return rules.TargetDockerfile, nil
	case "compose", "docker-compose", "docker compose", "cmp":
		return rules.TargetCompose, nil
	case "terraform", "tf":
		return rules.TargetTerraform, nil
	default:
		return "", fmt.Errorf("invalid --target %q: must be one of dockerfile, compose, terraform", raw)
	}
}
