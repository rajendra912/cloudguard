package engine

import (
	"cmp"
	"context"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/rajendra912/cloudguard/internal/ai"
	"github.com/rajendra912/cloudguard/internal/config"
	"github.com/rajendra912/cloudguard/internal/models"
	"github.com/rajendra912/cloudguard/internal/parser"
	"github.com/rajendra912/cloudguard/internal/rules"
	"golang.org/x/sync/errgroup"
)

// DefaultAIConcurrency caps simultaneous Layer 2 Gemini API calls to prevent HTTP 429 bursts.
const DefaultAIConcurrency = 3

// Options controls parallel execution, AI wiring, and safety limits for a single scan run.
type Options struct {
	Concurrency      int
	AIConcurrency    int
	AIEnabled        bool
	AIProvider       string
	Analyzer         ai.Analyzer
	MaxFileSizeBytes int64
}

// Engine orchestrates file discovery, AST parsing, Layer 1 static rules, and Layer 2 AI enrichment.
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

type scannedFile struct {
	displayPath string
	target      rules.TargetType
	rawLines    []string
	ignores     *parser.IgnoreMap
	findings    []models.Finding
}

// Scan audits targetPath concurrently using errgroup, optionally enriches results via Layer 2 AI
// with graceful fallback, and returns deterministically ordered findings.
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

	// Layer 1: Full-speed offline static AST scan.
	var (
		mu          sync.Mutex
		parsedFiles []*scannedFile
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

			sf, parseErr := e.scanFile(displayPath, tf.Target, raw)
			mu.Lock()
			if parseErr != nil {
				warnings = append(warnings, ScanWarning{
					FilePath: displayPath,
					Message:  parseErr.Error(),
				})
			} else {
				parsedFiles = append(parsedFiles, sf)
			}
			mu.Unlock()
			return nil
		})
	}

	if err := g.Wait(); err != nil {
		return nil, warnings, err
	}

	slices.SortFunc(parsedFiles, func(a, b *scannedFile) int {
		return cmp.Compare(a.displayPath, b.displayPath)
	})

	// Layer 2: Optional rate-limited AI contextual enrichment with graceful fallback.
	aiActive := false
	var aiProviders []string
	if opts.AIEnabled {
		analyzer, initWarning := e.resolveAnalyzer(ctx, opts)
		if initWarning != nil {
			warnings = append(warnings, *initWarning)
		}
		if analyzer != nil {
			aiActive, aiProviders, warnings = e.runLayer2(ctx, analyzer, parsedFiles, opts.AIConcurrency, warnings)
		}
	}

	findings := make([]models.Finding, 0)
	for _, sf := range parsedFiles {
		findings = append(findings, sf.findings...)
	}

	sortFindingsDeterministically(findings)
	sortWarningsDeterministically(warnings)

	summary := buildSummary(len(parsedFiles), findings, time.Since(start), aiActive, aiProviders)

	return &models.ScanResult{
		Findings: findings,
		Summary:  summary,
	}, warnings, nil
}

func (e *Engine) resolveAnalyzer(ctx context.Context, opts Options) (ai.Analyzer, *ScanWarning) {
	if opts.Analyzer != nil {
		return opts.Analyzer, nil
	}

	orch, err := ai.NewOrchestratorFromConfig(ctx, e.cfg.AI, opts.AIProvider)
	if err != nil {
		return nil, &ScanWarning{
			FilePath: "ai",
			Message:  fmt.Sprintf("failed to initialize AI orchestrator (falling back to Layer 1): %s", ai.SanitizeError(err, e.cfg.AI.ActiveAPIKeySecrets()...)),
		}
	}
	if !orch.HasRunnableProvider() {
		return nil, &ScanWarning{
			FilePath: "ai",
			Message:  orch.UnavailableMessage() + "; falling back to Layer 1 static analysis",
		}
	}
	return orch, nil
}

func (e *Engine) runLayer2(
	ctx context.Context,
	analyzer ai.Analyzer,
	parsedFiles []*scannedFile,
	aiConcurrency int,
	warnings []ScanWarning,
) (bool, []string, []ScanWarning) {
	if len(parsedFiles) == 0 {
		return true, nil, warnings
	}

	if aiConcurrency <= 0 {
		aiConcurrency = DefaultAIConcurrency
	}

	redactor := ai.NewRedactor()
	activeSecrets := e.cfg.AI.ActiveAPIKeySecrets()

	var (
		mu             sync.Mutex
		anyAISucceeded bool
		providerSet    = make(map[string]struct{})
	)

	g, gctx := errgroup.WithContext(ctx)
	g.SetLimit(aiConcurrency)

	for _, sf := range parsedFiles {
		sf := sf
		g.Go(func() error {
			if err := gctx.Err(); err != nil {
				return err
			}

			rawJoined := strings.Join(sf.rawLines, "\n")
			redactedContent := redactor.Redact(rawJoined)
			redactedLines := strings.Split(redactedContent, "\n")
			redactedFindings := redactor.RedactFindings(sf.findings)

			req := ai.AnalysisRequest{
				FilePath:        sf.displayPath,
				TargetType:      string(sf.target),
				RedactedContent: ai.NumberedLines(redactedContent),
				StaticFindings:  redactedFindings,
			}

			resp, err := analyzer.Analyze(gctx, req)
			if err != nil {
				mu.Lock()
				warnings = append(warnings, ScanWarning{
					FilePath: sf.displayPath,
					Message:  fmt.Sprintf("AI analysis failed (falling back to Layer 1): %s", ai.SanitizeError(err, activeSecrets...)),
				})
				mu.Unlock()
				return nil
			}
			if resp == nil {
				return nil
			}

			patchWarnings := e.mergeAIResponse(sf, resp, redactedLines)

			mu.Lock()
			anyAISucceeded = true
			if p := strings.TrimSpace(resp.Provider); p != "" {
				providerSet[p] = struct{}{}
			}
			warnings = append(warnings, patchWarnings...)
			mu.Unlock()
			return nil
		})
	}

	_ = g.Wait()

	var providers []string
	if len(providerSet) > 0 {
		providers = make([]string, 0, len(providerSet))
		for p := range providerSet {
			providers = append(providers, p)
		}
		slices.Sort(providers)
	}

	return anyAISucceeded, providers, warnings
}

func (e *Engine) mergeAIResponse(sf *scannedFile, resp *ai.AnalysisResponse, redactedLines []string) []ScanWarning {
	var warnings []ScanWarning

	// 1. Apply enrichments to matching Layer 1 findings.
	for _, enr := range resp.Enrichments {
		idx := findMatchingFindingIndex(sf.findings, enr.RuleID, enr.StartLine)
		if idx == -1 {
			continue
		}

		f := &sf.findings[idx]
		if msg := strings.TrimSpace(enr.Message); msg != "" {
			f.Message = msg
		}
		if rem := strings.TrimSpace(enr.Remediation); rem != "" {
			f.Remediation = rem
		}
		if enr.EstimatedMonthlySavingUSD > 0 {
			f.EstimatedMonthlySavingUSD = enr.EstimatedMonthlySavingUSD
		}
		if enr.Patch != nil {
			validPatch, err := ai.ValidatePatch(enr.Patch, sf.rawLines, redactedLines)
			if err != nil {
				warnings = append(warnings, ScanWarning{
					FilePath: sf.displayPath,
					Message:  fmt.Sprintf("discarded invalid AI patch for %s (line %d): %v", f.RuleID, f.StartLine, err),
				})
			} else {
				f.Patch = validPatch
			}
		}
	}

	// 2. Append validated contextual ExtraFindings (Source: models.SourceAI), respecting ignores & disabled_rules.
	for _, extra := range resp.ExtraFindings {
		validated, patchWarn, ok := ai.ValidateExtraFinding(extra, sf.displayPath, sf.rawLines, redactedLines)
		if !ok {
			warnings = append(warnings, ScanWarning{
				FilePath: sf.displayPath,
				Message:  fmt.Sprintf("discarded malformed AI extra finding %q (line %d)", extra.RuleID, extra.StartLine),
			})
			continue
		}
		if patchWarn != "" {
			warnings = append(warnings, ScanWarning{
				FilePath: sf.displayPath,
				Message:  patchWarn,
			})
		}
		if e.cfg.IsRuleDisabled(validated.RuleID) {
			continue
		}
		if sf.ignores.IsIgnored(validated.StartLine, validated.RuleID) {
			continue
		}
		sf.findings = append(sf.findings, validated)
	}

	return warnings
}

func findMatchingFindingIndex(findings []models.Finding, ruleID string, startLine int) int {
	wantID := strings.ToUpper(strings.TrimSpace(ruleID))
	if wantID == "" {
		return -1
	}

	// Exact (RuleID, StartLine) match first.
	for i := range findings {
		if strings.EqualFold(findings[i].RuleID, wantID) && findings[i].StartLine == startLine {
			return i
		}
	}

	// Fallback: unique RuleID match within the file (tolerates ±1 line drift in enrichment reference).
	matchedIdx := -1
	count := 0
	for i := range findings {
		if strings.EqualFold(findings[i].RuleID, wantID) {
			matchedIdx = i
			count++
		}
	}
	if count == 1 {
		return matchedIdx
	}
	return -1
}

func (e *Engine) scanFile(displayPath string, target rules.TargetType, raw []byte) (*scannedFile, error) {
	switch target {
	case rules.TargetDockerfile:
		ast, err := parser.ParseDockerfile(displayPath, raw)
		if err != nil {
			return nil, err
		}
		return &scannedFile{
			displayPath: displayPath,
			target:      target,
			rawLines:    ast.Lines,
			ignores:     ast.Ignores,
			findings:    e.registry.EvaluateDockerfile(ast),
		}, nil

	case rules.TargetCompose:
		ast, err := parser.ParseCompose(displayPath, raw)
		if err != nil {
			return nil, err
		}
		return &scannedFile{
			displayPath: displayPath,
			target:      target,
			rawLines:    ast.Lines,
			ignores:     ast.Ignores,
			findings:    e.registry.EvaluateCompose(ast),
		}, nil

	case rules.TargetTerraform:
		ast, err := parser.ParseTerraform(displayPath, raw)
		if err != nil {
			return nil, err
		}
		return &scannedFile{
			displayPath: displayPath,
			target:      target,
			rawLines:    ast.Lines,
			ignores:     ast.Ignores,
			findings:    e.registry.EvaluateTerraform(ast),
		}, nil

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

func buildSummary(scannedFiles int, findings []models.Finding, elapsed time.Duration, aiEnabled bool, aiProviders []string) models.ScanSummary {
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
		AIProviders:             aiProviders,
	}
}
