package main

import (
	"fmt"
	"os"
	"runtime"
	"strings"

	"github.com/rajendra912/cloudguard/internal/config"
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

			return &ExitError{
				Code: models.ExitCodeError,
				Err: fmt.Errorf(
					"scan engine will be activated in Phase 2 (validated target=%q, format=%s, fail_on=%s, concurrency=%d, ai=%v)",
					resolved.TargetPath,
					resolved.Format,
					resolved.FailOn,
					resolved.Concurrency,
					!resolved.NoAI,
				),
			}
		},
	}

	flags := cmd.Flags()
	flags.StringVarP(&opts.format, "format", "f", opts.format, "Output format (table|json|markdown|sarif)")
	flags.StringVar(&opts.failOn, "fail-on", "", "Minimum severity to exit with code 1 (CRITICAL|HIGH|MEDIUM|LOW|NONE; defaults to config fail_on)")
	flags.BoolVar(&opts.noAI, "no-ai", false, "Disable Gemini AI Layer 2 analysis and run offline static rules only")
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

	if _, err := os.Stat(targetPath); err != nil {
		return nil, fmt.Errorf("invalid scan path %q: %w", targetPath, err)
	}

	fix := opts.fix || opts.fixYes

	return &resolvedScanConfig{
		TargetPath:  targetPath,
		Format:      format,
		FailOn:      failOn,
		NoAI:        opts.noAI,
		Fix:         fix,
		FixYes:      opts.fixYes,
		OutputPath:  strings.TrimSpace(opts.outputPath),
		Concurrency: opts.concurrency,
		AppConfig:   cfg,
	}, nil
}
