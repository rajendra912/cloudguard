package engine

import (
	"fmt"
	"io/fs"
	"os"
	"path"
	"path/filepath"
	"slices"
	"strings"

	"github.com/rajendra912/cloudguard/internal/rules"
)

// DefaultMaxFileSizeBytes caps individual IaC files at 5 MB to prevent OOM or parser hangs.
const DefaultMaxFileSizeBytes int64 = 5 * 1024 * 1024

// TargetFile represents a discovered IaC file ready for AST parsing and auditing.
type TargetFile struct {
	Path    string
	RelPath string
	Target  rules.TargetType
}

// ScanWarning records a non-fatal per-file warning (e.g., oversized file or syntax error)
// so a single bad file never aborts scanning the rest of a repository.
type ScanWarning struct {
	FilePath string
	Message  string
}

// ClassifyFile determines whether a filename is a supported CloudGuard IaC target.
func ClassifyFile(filename string) (rules.TargetType, bool) {
	base := path.Base(strings.ReplaceAll(strings.TrimSpace(filename), `\`, "/"))
	lower := strings.ToLower(base)

	if base == "Dockerfile" || strings.HasSuffix(base, ".Dockerfile") || strings.HasSuffix(lower, ".dockerfile") {
		return rules.TargetDockerfile, true
	}

	switch lower {
	case "docker-compose.yml", "docker-compose.yaml", "compose.yml", "compose.yaml":
		return rules.TargetCompose, true
	}

	if strings.HasSuffix(lower, ".tf") && len(lower) > len(".tf") {
		return rules.TargetTerraform, true
	}

	return "", false
}

// DiscoverFiles walks root (file or directory), applying ignore_paths, symlink safety,
// and maxFileSize limits.
func DiscoverFiles(root string, ignorePaths []string, maxFileSize int64) ([]TargetFile, []ScanWarning, error) {
	if maxFileSize <= 0 {
		maxFileSize = DefaultMaxFileSizeBytes
	}

	info, err := os.Stat(root)
	if err != nil {
		return nil, nil, fmt.Errorf("stat scan target %q: %w", root, err)
	}

	var (
		files    []TargetFile
		warnings []ScanWarning
	)

	if !info.IsDir() {
		target, ok := ClassifyFile(root)
		if !ok {
			warnings = append(warnings, ScanWarning{
				FilePath: filepath.ToSlash(root),
				Message:  "unsupported file type; expected Dockerfile, Docker Compose, or Terraform (.tf)",
			})
			return files, warnings, nil
		}
		if info.Size() > maxFileSize {
			warnings = append(warnings, ScanWarning{
				FilePath: filepath.ToSlash(root),
				Message:  fmt.Sprintf("skipped file exceeding max size limit (%d bytes > %d bytes)", info.Size(), maxFileSize),
			})
			return files, warnings, nil
		}
		files = append(files, TargetFile{
			Path:    root,
			RelPath: filepath.ToSlash(filepath.Base(root)),
			Target:  target,
		})
		return files, warnings, nil
	}

	matcher := NewIgnoreMatcher(ignorePaths)

	walkErr := filepath.WalkDir(root, func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			warnings = append(warnings, ScanWarning{
				FilePath: filepath.ToSlash(p),
				Message:  fmt.Sprintf("walk error: %v", err),
			})
			return nil
		}

		if p == root {
			return nil
		}

		// Protect against symlink loops: filepath.WalkDir never follows symlinks,
		// and returning nil skips the symlink entry without aborting sibling entries.
		if d.Type()&os.ModeSymlink != 0 {
			return nil
		}

		rel, relErr := filepath.Rel(root, p)
		if relErr != nil {
			rel = p
		}
		relSlash := filepath.ToSlash(rel)

		if d.IsDir() {
			if matcher.Match(relSlash, true) {
				return filepath.SkipDir
			}
			return nil
		}

		if matcher.Match(relSlash, false) {
			return nil
		}

		target, ok := ClassifyFile(d.Name())
		if !ok {
			return nil
		}

		fi, statErr := d.Info()
		if statErr != nil {
			warnings = append(warnings, ScanWarning{
				FilePath: filepath.ToSlash(p),
				Message:  fmt.Sprintf("stat error: %v", statErr),
			})
			return nil
		}
		if fi.Size() > maxFileSize {
			warnings = append(warnings, ScanWarning{
				FilePath: filepath.ToSlash(p),
				Message:  fmt.Sprintf("skipped file exceeding max size limit (%d bytes > %d bytes)", fi.Size(), maxFileSize),
			})
			return nil
		}

		files = append(files, TargetFile{
			Path:    p,
			RelPath: relSlash,
			Target:  target,
		})
		return nil
	})
	if walkErr != nil {
		return nil, warnings, fmt.Errorf("walk %q: %w", root, walkErr)
	}

	slices.SortFunc(files, func(a, b TargetFile) int {
		return strings.Compare(filepath.ToSlash(a.Path), filepath.ToSlash(b.Path))
	})

	return files, warnings, nil
}
