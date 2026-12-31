package fixer

import (
	"bufio"
	"cmp"
	"errors"
	"fmt"
	"io"
	"os"
	"path"
	"path/filepath"
	"slices"
	"strings"

	"github.com/rajendra912/cloudguard/internal/models"
	"github.com/rajendra912/cloudguard/internal/parser"
)

// Options configures interactive or automatic patch application.
type Options struct {
	AutoApprove bool
	Color       bool
	In          io.Reader
	Out         io.Writer
	ErrOut      io.Writer
}

// Summary reports the outcome of an auto-fix session.
type Summary struct {
	FilesModified    int
	PatchesApplied   int
	PatchesSkipped   int
	PatchesFailedAST int
	OverlapsSkipped  int
	Aborted          bool
	Warnings         []string
}

// Fixer previews, validates (via in-memory AST re-parse), and atomically applies AI code patches.
type Fixer struct {
	opts Options
}

// New constructs a Fixer with safe defaults for I/O streams.
func New(opts Options) *Fixer {
	if opts.In == nil {
		opts.In = os.Stdin
	}
	if opts.Out == nil {
		opts.Out = os.Stdout
	}
	if opts.ErrOut == nil {
		opts.ErrOut = os.Stderr
	}
	return &Fixer{opts: opts}
}

// Apply iterates through findings containing valid Patches, resolves overlaps per file,
// prompts the user (unless AutoApprove is true), applies approved patches bottom-up,
// verifies resulting syntax via in-memory AST re-parsing, and writes atomically.
func (f *Fixer) Apply(result *models.ScanResult) (*Summary, error) {
	summary := &Summary{}
	if result == nil || len(result.Findings) == 0 {
		return summary, nil
	}

	byFile := make(map[string][]models.Finding)
	var filePaths []string
	for _, finding := range result.Findings {
		if finding.Patch == nil {
			continue
		}
		if _, exists := byFile[finding.FilePath]; !exists {
			filePaths = append(filePaths, finding.FilePath)
		}
		byFile[finding.FilePath] = append(byFile[finding.FilePath], finding)
	}
	if len(filePaths) == 0 {
		return summary, nil
	}

	slices.Sort(filePaths)
	reader := bufio.NewReader(f.opts.In)
	applyAll := f.opts.AutoApprove

	for _, filePath := range filePaths {
		candidates, overlapWarnings := resolveOverlaps(byFile[filePath])
		for _, w := range overlapWarnings {
			summary.OverlapsSkipped++
			summary.PatchesSkipped++
			summary.Warnings = append(summary.Warnings, w)
			_, _ = fmt.Fprintf(f.opts.ErrOut, "Warning [%s]: %s\n", filePath, w)
		}

		var approved []models.Finding
		for _, cand := range candidates {
			_, _ = fmt.Fprintf(
				f.opts.Out,
				"\n[%s] %s (%s:%d) — %s\n",
				cand.Severity,
				cand.RuleID,
				filePath,
				cand.Patch.StartLine,
				cand.Title,
			)
			_, _ = fmt.Fprint(f.opts.Out, RenderUnifiedDiff(filePath, cand.Patch, f.opts.Color))

			if applyAll {
				approved = append(approved, cand)
				continue
			}

			choice, eof := promptPatchChoice(reader, f.opts.Out)
			switch choice {
			case "y":
				approved = append(approved, cand)
			case "a":
				applyAll = true
				approved = append(approved, cand)
			case "q":
				summary.Aborted = true
				if eof {
					summary.Warnings = append(summary.Warnings, "non-interactive EOF received on stdin; aborted interactive --fix safely")
				}
			default:
				summary.PatchesSkipped++
			}

			if summary.Aborted {
				break
			}
		}

		if len(approved) > 0 {
			appliedCount, err := f.applyFilePatches(filePath, approved, summary)
			if err != nil {
				return summary, err
			}
			if appliedCount > 0 {
				summary.FilesModified++
				summary.PatchesApplied += appliedCount
			}
		}

		if summary.Aborted {
			break
		}
	}

	return summary, nil
}

func (f *Fixer) applyFilePatches(filePath string, approved []models.Finding, summary *Summary) (int, error) {
	info, err := os.Stat(filePath)
	if err != nil {
		return 0, fmt.Errorf("stat %q before patching: %w", filePath, err)
	}
	origBytes, err := os.ReadFile(filePath)
	if err != nil {
		return 0, fmt.Errorf("read %q before patching: %w", filePath, err)
	}

	patches := make([]*models.Patch, len(approved))
	for i := range approved {
		patches[i] = approved[i].Patch
	}

	patchedBytes, err := applyPatchesBottomUp(origBytes, patches)
	if err != nil {
		warn := fmt.Sprintf("skipped writing %s: %v", filePath, err)
		summary.Warnings = append(summary.Warnings, warn)
		summary.PatchesSkipped += len(approved)
		_, _ = fmt.Fprintf(f.opts.ErrOut, "Warning [%s]: %s\n", filePath, warn)
		return 0, nil
	}

	// Mandatory in-memory AST re-parse validation before touching disk.
	if err := validatePatchedAST(filePath, patchedBytes); err != nil {
		warn := fmt.Sprintf("aborted patch write for %s: patched content failed AST validation (%v)", filePath, err)
		summary.Warnings = append(summary.Warnings, warn)
		summary.PatchesFailedAST += len(approved)
		_, _ = fmt.Fprintf(f.opts.ErrOut, "Warning [%s]: %s\n", filePath, warn)
		return 0, nil
	}

	if err := atomicWriteFile(filePath, patchedBytes, info.Mode().Perm()); err != nil {
		return 0, fmt.Errorf("atomic write %q: %w", filePath, err)
	}
	return len(approved), nil
}

// resolveOverlaps greedily selects non-overlapping patches prioritizing higher Severity,
// then returns selected patches ordered ascending by StartLine for top-to-bottom review.
func resolveOverlaps(findings []models.Finding) ([]models.Finding, []string) {
	sorted := make([]models.Finding, len(findings))
	copy(sorted, findings)

	slices.SortFunc(sorted, func(a, b models.Finding) int {
		if c := cmp.Compare(b.Severity.Rank(), a.Severity.Rank()); c != 0 {
			return c
		}
		if c := cmp.Compare(a.Patch.StartLine, b.Patch.StartLine); c != 0 {
			return c
		}
		if c := cmp.Compare(a.Patch.EndLine, b.Patch.EndLine); c != 0 {
			return c
		}
		return cmp.Compare(a.RuleID, b.RuleID)
	})

	var (
		accepted []models.Finding
		warnings []string
	)

	for _, cand := range sorted {
		conflictIdx := -1
		for i, chosen := range accepted {
			if patchesOverlap(cand.Patch, chosen.Patch) {
				conflictIdx = i
				break
			}
		}
		if conflictIdx != -1 {
			chosen := accepted[conflictIdx]
			warnings = append(warnings, fmt.Sprintf(
				"skipped overlapping patch for %s (lines %d-%d) conflicting with %s (lines %d-%d)",
				cand.RuleID,
				cand.Patch.StartLine,
				cand.Patch.EndLine,
				chosen.RuleID,
				chosen.Patch.StartLine,
				chosen.Patch.EndLine,
			))
			continue
		}
		accepted = append(accepted, cand)
	}

	slices.SortFunc(accepted, func(a, b models.Finding) int {
		if c := cmp.Compare(a.Patch.StartLine, b.Patch.StartLine); c != 0 {
			return c
		}
		return cmp.Compare(a.RuleID, b.RuleID)
	})

	return accepted, warnings
}

func patchesOverlap(a, b *models.Patch) bool {
	if a == nil || b == nil {
		return false
	}
	return a.StartLine <= b.EndLine && b.StartLine <= a.EndLine
}

// applyPatchesBottomUp applies non-overlapping patches strictly from bottom to top
// (StartLine descending) so line insertions or deletions never shift earlier line numbers.
func applyPatchesBottomUp(origBytes []byte, patches []*models.Patch) ([]byte, error) {
	lineEnding := "\n"
	if strings.Contains(string(origBytes), "\r\n") {
		lineEnding = "\r\n"
	}

	normalized, lines := parser.NormalizeContent(origBytes)
	hasTrailingNewline := strings.HasSuffix(normalized, "\n")
	if hasTrailingNewline && len(lines) > 0 && lines[len(lines)-1] == "" {
		lines = lines[:len(lines)-1]
	}

	ordered := make([]*models.Patch, len(patches))
	copy(ordered, patches)
	slices.SortFunc(ordered, func(a, b *models.Patch) int {
		return cmp.Compare(b.StartLine, a.StartLine)
	})

	for _, p := range ordered {
		if p == nil {
			continue
		}
		if p.StartLine < 1 || p.EndLine < p.StartLine || p.EndLine > len(lines) {
			return nil, fmt.Errorf("patch line range %d-%d out of bounds (file has %d lines)", p.StartLine, p.EndLine, len(lines))
		}

		var replLines []string
		if p.Replacement != "" {
			replNorm := strings.ReplaceAll(p.Replacement, "\r\n", "\n")
			replNorm = strings.ReplaceAll(replNorm, "\r", "\n")
			replLines = strings.Split(replNorm, "\n")
		}

		prefix := append([]string(nil), lines[:p.StartLine-1]...)
		suffix := lines[p.EndLine:]
		lines = append(prefix, append(replLines, suffix...)...)
	}

	out := strings.Join(lines, lineEnding)
	if hasTrailingNewline && len(lines) > 0 {
		out += lineEnding
	}
	return []byte(out), nil
}

// validatePatchedAST re-parses the patched content in memory with the matching Phase 2 AST parser.
func validatePatchedAST(filePath string, content []byte) error {
	base := path.Base(strings.ReplaceAll(strings.TrimSpace(filePath), `\`, "/"))
	lower := strings.ToLower(base)

	switch {
	case base == "Dockerfile" || strings.HasSuffix(lower, ".dockerfile"):
		_, err := parser.ParseDockerfile(filePath, content)
		return err
	case lower == "docker-compose.yml" || lower == "docker-compose.yaml" || lower == "compose.yml" || lower == "compose.yaml":
		_, err := parser.ParseCompose(filePath, content)
		return err
	case strings.HasSuffix(lower, ".tf"):
		_, err := parser.ParseTerraform(filePath, content)
		return err
	default:
		return nil
	}
}

// atomicWriteFile writes content safely on both Windows and Unix by syncing and closing the
// temporary file BEFORE calling os.Rename, preserving the original file permissions.
func atomicWriteFile(targetPath string, content []byte, perm os.FileMode) error {
	dir := filepath.Dir(targetPath)
	tmpFile, err := os.CreateTemp(dir, ".cloudguard-fix-*")
	if err != nil {
		return fmt.Errorf("create temp file: %w", err)
	}
	tmpPath := tmpFile.Name()

	renamed := false
	defer func() {
		if !renamed {
			_ = os.Remove(tmpPath)
		}
	}()

	if _, err := tmpFile.Write(content); err != nil {
		_ = tmpFile.Close()
		return fmt.Errorf("write temp file: %w", err)
	}
	if err := tmpFile.Sync(); err != nil {
		_ = tmpFile.Close()
		return fmt.Errorf("sync temp file: %w", err)
	}
	if err := tmpFile.Close(); err != nil {
		return fmt.Errorf("close temp file: %w", err)
	}

	if perm != 0 {
		_ = os.Chmod(tmpPath, perm)
	}

	if err := os.Rename(tmpPath, targetPath); err != nil {
		return fmt.Errorf("rename temp file to %q: %w", targetPath, err)
	}
	renamed = true
	return nil
}

func promptPatchChoice(r *bufio.Reader, out io.Writer) (choice string, gotEOF bool) {
	for attempts := 0; attempts < 5; attempts++ {
		_, _ = fmt.Fprint(out, "Apply patch? [y] terapkan / [n] lewati / [a] terapkan semua / [q] batal: ")
		line, err := r.ReadString('\n')
		trimmed := strings.ToLower(strings.TrimSpace(line))

		if trimmed == "" && errors.Is(err, io.EOF) {
			return "q", true
		}

		switch trimmed {
		case "y", "yes":
			return "y", false
		case "n", "no", "":
			return "n", false
		case "a", "all":
			return "a", false
		case "q", "quit":
			return "q", false
		default:
			if errors.Is(err, io.EOF) {
				return "q", true
			}
			_, _ = fmt.Fprintln(out, "Invalid input. Enter y, n, a, or q.")
		}
	}
	return "n", false
}
