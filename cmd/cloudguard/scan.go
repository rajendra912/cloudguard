package main

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"runtime"
	"strings"
	"text/tabwriter"

	"github.com/rajendra912/cloudguard/internal/config"
	"github.com/rajendra912/cloudguard/internal/engine"
	"github.com/rajendra912/cloudguard/internal/models"
	"github.com/spf13/cobra"
)

var validFormats = map[string]struct{}{
	"table":    {},
	"json":     {},
	"markdown": {},
	"sarif":    {},
}

type scanOptions struct {
	format      string
	failOn      string
	noAI        bool
	aiProvider  string
	fix         bool
	fixYes      bool
	configPath  string
	outputPath  string
	concurrency int
}

type resolvedScanConfig struct {
	TargetPath  string
	Format      string
	FailOn      models.Severity
	NoAI        bool
	AIProvider  string
	Fix         bool
	FixYes      bool
	OutputPath  string
	Concurrency int
	AppConfig   *config.Config
}

func newScanCmd() *cobra.Command {
	opts := &scanOptions{
		format:      "table",
		concurrency: defaultConcurrency(),
	}

	cmd := &cobra.Command{
		Use:   "scan [path]",
		Short: "Audit IaC files for security vulnerabilities and cost waste",
		Long: "Scan a file or directory for Dockerfile, Docker Compose, and Terraform issues.\n" +
			"If [path] is omitted, the current working directory ('.') is scanned.",
		Args: cobra.MaximumNArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			targetPath := "."
			if len(args) == 1 {
				targetPath = args[0]
			}

			resolved, err := resolveScanConfig(targetPath, opts)
			if err != nil {
				return &ExitError{Code: models.ExitCodeError, Err: err}
			}

			eng := engine.New(resolved.AppConfig)
			result, warnings, err := eng.Scan(cmd.Context(), resolved.TargetPath, engine.Options{
				Concurrency: resolved.Concurrency,
				AIEnabled:   !resolved.NoAI,
				AIProvider:  resolved.AIProvider,
			})
			if err != nil {
				return &ExitError{Code: models.ExitCodeError, Err: err}
			}

			for _, w := range warnings {
				fmt.Fprintf(cmd.ErrOrStderr(), "Warning [%s]: %s\n", w.FilePath, w.Message)
			}
			if resolved.Fix {
				fmt.Fprintln(cmd.ErrOrStderr(), "Note: interactive --fix patch application will be activated in Phase 4; validated AI patches are included in the scan result.")
			}

			if err := writeInterimReport(cmd.OutOrStdout(), resolved.OutputPath, resolved.Format, result); err != nil {
				return &ExitError{Code: models.ExitCodeError, Err: err}
			}

			if result.HasFindingsAtLeast(resolved.FailOn) {
				return &ExitError{Code: models.ExitCodeViolation}
			}

			return nil
		},
	}

	flags := cmd.Flags()
	flags.StringVarP(&opts.format, "format", "f", opts.format, "Output format (table|json|markdown|sarif)")
	flags.StringVar(&opts.failOn, "fail-on", "", "Minimum severity to exit with code 1 (CRITICAL|HIGH|MEDIUM|LOW|NONE; defaults to config fail_on)")
	flags.BoolVar(&opts.noAI, "no-ai", false, "Disable AI Layer 2 analysis and run offline static rules only")
	flags.StringVar(&opts.aiProvider, "ai-provider", "", "Override AI provider from .cloudguard.yaml (e.g., gemini, openrouter, ollama)")
	flags.BoolVar(&opts.fix, "fix", false, "Interactively review and apply suggested code patches")
	flags.BoolVar(&opts.fixYes, "fix-yes", false, "Automatically apply suggested patches without confirmation (implies --fix)")
	flags.StringVarP(&opts.configPath, "config", "c", "", "Path to CloudGuard configuration file (default: .cloudguard.yaml)")
	flags.StringVarP(&opts.outputPath, "output", "o", "", "Write scan report to the specified file path instead of stdout")
	flags.IntVar(&opts.concurrency, "concurrency", opts.concurrency, "Number of parallel worker goroutines")

	return cmd
}

func defaultConcurrency() int {
	if n := runtime.NumCPU(); n > 0 {
		return n
	}
	return 1
}

func resolveScanConfig(targetPath string, opts *scanOptions) (*resolvedScanConfig, error) {
	format := strings.ToLower(strings.TrimSpace(opts.format))
	if _, ok := validFormats[format]; !ok {
		return nil, fmt.Errorf("invalid --format %q: must be one of table, json, markdown, sarif", opts.format)
	}

	if opts.concurrency < 1 {
		return nil, fmt.Errorf("invalid --concurrency %d: must be >= 1", opts.concurrency)
	}

	fix := opts.fix || opts.fixYes
	if opts.noAI && fix {
		return nil, errors.New("--fix and --fix-yes require Gemini AI Layer 2 and cannot be combined with --no-ai")
	}

	cfg, err := config.LoadForCLI(opts.configPath)
	if err != nil {
		return nil, err
	}

	failOn := cfg.FailOn
	if strings.TrimSpace(opts.failOn) != "" {
		parsed, err := models.ParseFailOn(opts.failOn)
		if err != nil {
			return nil, fmt.Errorf("invalid --fail-on: %w", err)
		}
		failOn = parsed
	}

	aiProvider := strings.TrimSpace(opts.aiProvider)
	if aiProvider != "" && !cfg.AI.HasProvider(aiProvider) {
		return nil, fmt.Errorf(
			"invalid --ai-provider %q: not defined in config (available providers: %s)",
			aiProvider,
			strings.Join(cfg.AI.ProviderNames(), ", "),
		)
	}

	if _, err := os.Stat(targetPath); err != nil {
		return nil, fmt.Errorf("invalid scan path %q: %w", targetPath, err)
	}

	return &resolvedScanConfig{
		TargetPath:  targetPath,
		Format:      format,
		FailOn:      failOn,
		NoAI:        opts.noAI,
		AIProvider:  aiProvider,
		Fix:         fix,
		FixYes:      opts.fixYes,
		OutputPath:  strings.TrimSpace(opts.outputPath),
		Concurrency: opts.concurrency,
		AppConfig:   cfg,
	}, nil
}

func writeInterimReport(stdout io.Writer, outputPath string, format string, result *models.ScanResult) error {
	var buf bytes.Buffer

	switch format {
	case "json":
		enc := json.NewEncoder(&buf)
		enc.SetIndent("", "  ")
		if err := enc.Encode(result); err != nil {
			return fmt.Errorf("encode json report: %w", err)
		}
	default:
		renderInterimTable(&buf, result)
	}

	if outputPath != "" {
		if err := os.WriteFile(outputPath, buf.Bytes(), 0o644); err != nil {
			return fmt.Errorf("write output %q: %w", outputPath, err)
		}
		return nil
	}

	_, err := io.Copy(stdout, &buf)
	return err
}

func renderInterimTable(w io.Writer, result *models.ScanResult) {
	if len(result.Findings) == 0 {
		fmt.Fprintln(w, "No security or cost violations detected.")
	} else {
		tw := tabwriter.NewWriter(w, 0, 0, 2, ' ', 0)
		fmt.Fprintln(tw, "SEVERITY\tRULE ID\tSOURCE\tCATEGORY\tLOCATION\tTITLE")
		fmt.Fprintln(tw, "--------\t-------\t------\t--------\t--------\t-----")
		for _, f := range result.Findings {
			loc := fmt.Sprintf("%s:%d", f.FilePath, f.StartLine)
			fmt.Fprintf(tw, "%s\t%s\t%s\t%s\t%s\t%s\n", f.Severity, f.RuleID, f.Source, f.Category, loc, f.Title)
		}
		_ = tw.Flush()
	}

	s := result.Summary
	savingStr := ""
	if s.TotalEstimatedSavingUSD > 0 {
		savingStr = fmt.Sprintf(", est_saving=$%.2f/mo", s.TotalEstimatedSavingUSD)
	}
	fmt.Fprintf(
		w,
		"\nSummary: scanned=%d files, findings=%d (CRITICAL=%d, HIGH=%d, MEDIUM=%d, LOW=%d), health_score=%d/100, ai=%v%s, duration=%dms\n",
		s.TotalFilesScanned,
		s.TotalFindings,
		s.BySeverity[string(models.SeverityCritical)],
		s.BySeverity[string(models.SeverityHigh)],
		s.BySeverity[string(models.SeverityMedium)],
		s.BySeverity[string(models.SeverityLow)],
		s.HealthScore,
		s.AIEnabled,
		savingStr,
		s.DurationMs,
	)
}
