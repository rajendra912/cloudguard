package engine

import (
	"cmp"
	"context"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"sync"
	"time"

	"github.com/rajendra912/cloudguard/internal/config"
	"github.com/rajendra912/cloudguard/internal/models"
	"github.com/rajendra912/cloudguard/internal/parser"
	"github.com/rajendra912/cloudguard/internal/rules"
	"golang.org/x/sync/errgroup"
)

// Options controls parallel execution and limits for a single scan run.
type Options struct {
	Concurrency      int
	AIEnabled        bool
	MaxFileSizeBytes int64
}

// Engine orchestrates file discovery, AST parsing, and parallel rule evaluation.
type Engine struct {
	cfg      *config.Config
	registry *rules.Registry
}

// New constructs an Engine bound to the given runtime configuration.
func New(cfg *config.Config) *Engine {
	if cfg == nil {
		cfg = config.Default()
	}
	return &Engine{
		cfg:      cfg,
		registry: rules.NewRegistry(cfg.DisabledRules),
	}
}

// Scan audits targetPath concurrently using errgroup and returns deterministically ordered findings.
func (e *Engine) Scan(ctx context.Context, targetPath string, opts Options) (*models.ScanResult, []ScanWarning, error) {
	start := time.Now()

	concurrency := opts.Concurrency
	if concurrency < 1 {
		concurrency = runtime.NumCPU()
		if concurrency < 1 {
			concurrency = 1
		}
	}

	maxSize := opts.MaxFileSizeBytes
	if maxSize <= 0 {
		maxSize = DefaultMaxFileSizeBytes
	}

	targets, warnings, err := DiscoverFiles(targetPath, e.cfg.IgnorePaths, maxSize)
	if err != nil {
		return nil, warnings, err
	}

	var (
		mu           sync.Mutex
		findings     []models.Finding
		scannedCount int
	)

	g, gctx := errgroup.WithContext(ctx)
	g.SetLimit(concurrency)

	for _, tf := range targets {
		tf := tf
		g.Go(func() error {
			if err := gctx.Err(); err != nil {
				return err
			}

			displayPath := filepath.ToSlash(tf.Path)
			raw, readErr := os.ReadFile(tf.Path)
			if readErr != nil {
				mu.Lock()
				warnings = append(warnings, ScanWarning{
					FilePath: displayPath,
					Message:  fmt.Sprintf("read error: %v", readErr),
				})
				mu.Unlock()
				return nil
			}
			if int64(len(raw)) > maxSize {
				mu.Lock()
				warnings = append(warnings, ScanWarning{
					FilePath: displayPath,
					Message:  fmt.Sprintf("skipped file exceeding max size limit (%d bytes > %d bytes)", len(raw), maxSize),
				})
				mu.Unlock()
				return nil
			}

			fileFindings, parseErr := e.scanFile(displayPath, tf.Target, raw)
			mu.Lock()
			if parseErr != nil {
				warnings = append(warnings, ScanWarning{
					FilePath: displayPath,
					Message:  parseErr.Error(),
				})
			} else {
				scannedCount++
				findings = append(findings, fileFindings...)
			}
			mu.Unlock()
			return nil
		})
	}

	if err := g.Wait(); err != nil {
		return nil, warnings, err
	}

	sortFindingsDeterministically(findings)
	sortWarningsDeterministically(warnings)

	if findings == nil {
		findings = []models.Finding{}
	}

	summary := buildSummary(scannedCount, findings, time.Since(start), opts.AIEnabled)

	return &models.ScanResult{
		Findings: findings,
		Summary:  summary,
	}, warnings, nil
}

func (e *Engine) scanFile(displayPath string, target rules.TargetType, raw []byte) ([]models.Finding, error) {
	switch target {
	case rules.TargetDockerfile:
		ast, err := parser.ParseDockerfile(displayPath, raw)
		if err != nil {
			return nil, err
		}
		return e.registry.EvaluateDockerfile(ast), nil

	case rules.TargetCompose:
		ast, err := parser.ParseCompose(displayPath, raw)
		if err != nil {
			return nil, err
		}
		return e.registry.EvaluateCompose(ast), nil

	case rules.TargetTerraform:
		ast, err := parser.ParseTerraform(displayPath, raw)
		if err != nil {
			return nil, err
		}
		return e.registry.EvaluateTerraform(ast), nil

	default:
		return nil, fmt.Errorf("unsupported target type %q", target)
	}
}

func sortFindingsDeterministically(findings []models.Finding) {
	slices.SortFunc(findings, func(a, b models.Finding) int {
		if c := cmp.Compare(a.FilePath, b.FilePath); c != 0 {
			return c
		}
		if c := cmp.Compare(a.StartLine, b.StartLine); c != 0 {
			return c
		}
		return cmp.Compare(a.RuleID, b.RuleID)
	})
}

func sortWarningsDeterministically(warnings []ScanWarning) {
	slices.SortFunc(warnings, func(a, b ScanWarning) int {
		if c := cmp.Compare(a.FilePath, b.FilePath); c != 0 {
			return c
		}
		return cmp.Compare(a.Message, b.Message)
	})
}

func buildSummary(scannedFiles int, findings []models.Finding, elapsed time.Duration, aiEnabled bool) models.ScanSummary {
	bySev := map[string]int{
		string(models.SeverityCritical): 0,
		string(models.SeverityHigh):     0,
		string(models.SeverityMedium):   0,
		string(models.SeverityLow):      0,
	}

	var totalSaving float64
	penalty := 0
	for _, f := range findings {
		bySev[string(f.Severity)]++
		totalSaving += f.EstimatedMonthlySavingUSD
		switch f.Severity {
		case models.SeverityCritical:
			penalty += 25
		case models.SeverityHigh:
			penalty += 15
		case models.SeverityMedium:
			penalty += 8
		case models.SeverityLow:
			penalty += 3
		}
	}

	health := 100 - penalty
	if health < 0 {
		health = 0
	}

	return models.ScanSummary{
		TotalFilesScanned:       scannedFiles,
		TotalFindings:           len(findings),
		BySeverity:              bySev,
		HealthScore:             health,
		TotalEstimatedSavingUSD: totalSaving,
		DurationMs:              elapsed.Milliseconds(),
		AIEnabled:               aiEnabled,
	}
}
