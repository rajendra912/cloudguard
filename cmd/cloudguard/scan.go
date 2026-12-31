package main

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"strings"

	"github.com/rajendra912/cloudguard/internal/config"
	"github.com/rajendra912/cloudguard/internal/engine"
	"github.com/rajendra912/cloudguard/internal/fixer"
	"github.com/rajendra912/cloudguard/internal/models"
	"github.com/rajendra912/cloudguard/internal/reporter"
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
				_, _ = fmt.Fprintf(cmd.ErrOrStderr(), "Warning [%s]: %s\n", w.FilePath, w.Message)
			}

			if err := writeScanReport(cmd.OutOrStdout(), resolved.OutputPath, resolved.Format, result); err != nil {
				return &ExitError{Code: models.ExitCodeError, Err: err}
			}

			if resolved.Fix {
				fixerOut := resolveFixerOutput(cmd.OutOrStdout(), cmd.ErrOrStderr(), resolved.Format, resolved.OutputPath)
				fx := fixer.New(fixer.Options{
					AutoApprove: resolved.FixYes,
					Color:       reporter.ShouldUseColor(fixerOut, false),
					In:          cmd.InOrStdin(),
					Out:         fixerOut,
					ErrOut:      cmd.ErrOrStderr(),
				})
				fixSummary, fixErr := fx.Apply(result)
				if fixErr != nil {
					return &ExitError{Code: models.ExitCodeError, Err: fixErr}
				}
				if fixSummary.PatchesApplied > 0 || fixSummary.PatchesSkipped > 0 || fixSummary.PatchesFailedAST > 0 {
					_, _ = fmt.Fprintf(
						cmd.ErrOrStderr(),
						"Auto-Fix Summary: files_modified=%d, applied=%d, skipped=%d, failed_ast=%d\n",
						fixSummary.FilesModified,
						fixSummary.PatchesApplied,
						fixSummary.PatchesSkipped,
						fixSummary.PatchesFailedAST,
					)
				}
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

func resolveFixerOutput(stdout, stderr io.Writer, format, outputPath string) io.Writer {
	if format != "table" && strings.TrimSpace(outputPath) == "" {
		return stderr
	}
	return stdout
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
		return nil, errors.New("--fix and --fix-yes require AI Layer 2 and cannot be combined with --no-ai")
	}

	aiProvider := strings.TrimSpace(opts.aiProvider)
	if opts.noAI && aiProvider != "" {
		return nil, errors.New("--ai-provider cannot be combined with --no-ai")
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

func writeScanReport(stdout io.Writer, outputPath string, format string, result *models.ScanResult) error {
	isFileOutput := outputPath != ""
	rep, err := reporter.New(format, reporter.Options{
		Color:   reporter.ShouldUseColor(stdout, isFileOutput),
		Version: version,
	})
	if err != nil {
		return err
	}

	if isFileOutput {
		var buf bytes.Buffer
		if err := rep.Write(&buf, result); err != nil {
			return fmt.Errorf("render %s report: %w", format, err)
		}
		if dir := filepath.Dir(outputPath); dir != "" && dir != "." {
			if err := os.MkdirAll(dir, 0o755); err != nil {
				return fmt.Errorf("create output directory %q: %w", dir, err)
			}
		}
		if err := os.WriteFile(outputPath, buf.Bytes(), 0o644); err != nil {
			return fmt.Errorf("write output %q: %w", outputPath, err)
		}
		return nil
	}

	return rep.Write(stdout, result)
}
