package reporter

import (
	"encoding/json"
	"io"
	"path/filepath"
	"slices"
	"strings"

	"github.com/rajendra912/cloudguard/internal/models"
	"github.com/rajendra912/cloudguard/internal/rules"
)

const (
	sarifSchemaURI = "https://json.schemastore.org/sarif-2.1.0.json"
	sarifVersion   = "2.1.0"
	toolInfoURI    = "https://github.com/rajendra912/cloudguard"
)

// SARIFReporter renders scan findings in SARIF v2.1.0 format compatible with GitHub Code Scanning.
type SARIFReporter struct {
	version string
}

type sarifLog struct {
	Schema  string     `json:"$schema"`
	Version string     `json:"version"`
	Runs    []sarifRun `json:"runs"`
}

type sarifRun struct {
	Tool    sarifTool     `json:"tool"`
	Results []sarifResult `json:"results"`
}

type sarifTool struct {
	Driver sarifDriver `json:"driver"`
}

type sarifDriver struct {
	Name           string      `json:"name"`
	InformationURI string      `json:"informationUri"`
	Version        string      `json:"version"`
	Rules          []sarifRule `json:"rules"`
}

type sarifRule struct {
	ID                   string                 `json:"id"`
	Name                 string                 `json:"name,omitempty"`
	ShortDescription     sarifMessage           `json:"shortDescription"`
	FullDescription      *sarifMessage          `json:"fullDescription,omitempty"`
	Help                 *sarifMessage          `json:"help,omitempty"`
	DefaultConfiguration sarifRuleConfiguration `json:"defaultConfiguration"`
	Properties           map[string]any         `json:"properties,omitempty"`
}

type sarifRuleConfiguration struct {
	Level string `json:"level"`
}

type sarifResult struct {
	RuleID     string          `json:"ruleId"`
	RuleIndex  int             `json:"ruleIndex"`
	Level      string          `json:"level"`
	Message    sarifMessage    `json:"message"`
	Locations  []sarifLocation `json:"locations"`
	Properties map[string]any  `json:"properties,omitempty"`
}

type sarifMessage struct {
	Text string `json:"text"`
}

type sarifLocation struct {
	PhysicalLocation sarifPhysicalLocation `json:"physicalLocation"`
}

type sarifPhysicalLocation struct {
	ArtifactLocation sarifArtifactLocation `json:"artifactLocation"`
	Region           sarifRegion           `json:"region"`
}

type sarifArtifactLocation struct {
	URI string `json:"uri"`
}

type sarifRegion struct {
	StartLine int           `json:"startLine"`
	EndLine   int           `json:"endLine"`
	Snippet   *sarifMessage `json:"snippet,omitempty"`
}

// Write serializes ScanResult as a valid SARIF v2.1.0 JSON document.
func (r *SARIFReporter) Write(w io.Writer, result *models.ScanResult) error {
	res := safeResult(result)

	sarifRules, ruleIndexByID := buildSARIFRules(res.Findings)
	results := make([]sarifResult, 0, len(res.Findings))

	for _, f := range res.Findings {
		ruleID := strings.TrimSpace(f.RuleID)
		if ruleID == "" {
			ruleID = "CG-UNKNOWN"
		}

		startLine := f.StartLine
		if startLine < 1 {
			startLine = 1
		}
		endLine := f.EndLine
		if endLine < startLine {
			endLine = startLine
		}

		msgText := strings.TrimSpace(f.Message)
		if msgText == "" {
			msgText = f.Title
		}
		if rem := strings.TrimSpace(f.Remediation); rem != "" {
			msgText += " Remediation: " + rem
		}

		region := sarifRegion{
			StartLine: startLine,
			EndLine:   endLine,
		}
		if snip := strings.TrimSpace(f.CodeSnippet); snip != "" {
			region.Snippet = &sarifMessage{Text: snip}
		}

		props := map[string]any{
			"category": string(f.Category),
			"severity": string(f.Severity),
			"source":   string(f.Source),
		}
		if f.EstimatedMonthlySavingUSD > 0 {
			props["estimatedMonthlySavingUSD"] = f.EstimatedMonthlySavingUSD
		}

		results = append(results, sarifResult{
			RuleID:    ruleID,
			RuleIndex: ruleIndexByID[ruleID],
			Level:     sarifLevel(f.Severity),
			Message:   sarifMessage{Text: msgText},
			Locations: []sarifLocation{
				{
					PhysicalLocation: sarifPhysicalLocation{
						ArtifactLocation: sarifArtifactLocation{
							URI: normalizeSARIFURI(f.FilePath),
						},
						Region: region,
					},
				},
			},
			Properties: props,
		})
	}

	logDoc := sarifLog{
		Schema:  sarifSchemaURI,
		Version: sarifVersion,
		Runs: []sarifRun{
			{
				Tool: sarifTool{
					Driver: sarifDriver{
						Name:           "CloudGuard",
						InformationURI: toolInfoURI,
						Version:        r.version,
						Rules:          sarifRules,
					},
				},
				Results: results,
			},
		},
	}

	enc := json.NewEncoder(w)
	enc.SetIndent("", "  ")
	enc.SetEscapeHTML(false)
	return enc.Encode(logDoc)
}

// buildSARIFRules registers every unique RuleID appearing in findings (including dynamic CG-AI-* rules)
// in deterministic order so GitHub Code Scanning accepts every result's ruleId/ruleIndex.
func buildSARIFRules(findings []models.Finding) ([]sarifRule, map[string]int) {
	firstByID := make(map[string]models.Finding)
	ids := make([]string, 0)

	for _, f := range findings {
		id := strings.TrimSpace(f.RuleID)
		if id == "" {
			id = "CG-UNKNOWN"
		}
		if _, exists := firstByID[id]; !exists {
			firstByID[id] = f
			ids = append(ids, id)
		}
	}

	slices.Sort(ids)

	sarifRules := make([]sarifRule, 0, len(ids))
	indexByID := make(map[string]int, len(ids))

	for idx, id := range ids {
		indexByID[id] = idx
		sample := firstByID[id]

		if meta, ok := rules.FindRule(id); ok {
			sr := sarifRule{
				ID:               meta.ID,
				Name:             meta.Title,
				ShortDescription: sarifMessage{Text: meta.Title},
				FullDescription:  &sarifMessage{Text: meta.Description},
				DefaultConfiguration: sarifRuleConfiguration{
					Level: sarifLevel(meta.Severity),
				},
				Properties: map[string]any{
					"category": string(meta.Category),
					"severity": string(meta.Severity),
					"target":   string(meta.Target),
					"tags":     []string{"cloudguard", string(meta.Category), string(meta.Target)},
				},
			}
			if rem := strings.TrimSpace(sample.Remediation); rem != "" {
				sr.Help = &sarifMessage{Text: rem}
			}
			sarifRules = append(sarifRules, sr)
			continue
		}

		// Dynamic rule (e.g., Layer 2 AI finding CG-AI-001).
		shortDesc := strings.TrimSpace(sample.Title)
		if shortDesc == "" {
			shortDesc = id
		}
		fullDesc := strings.TrimSpace(sample.Message)
		if fullDesc == "" {
			fullDesc = shortDesc
		}
		sr := sarifRule{
			ID:               id,
			Name:             shortDesc,
			ShortDescription: sarifMessage{Text: shortDesc},
			FullDescription:  &sarifMessage{Text: fullDesc},
			DefaultConfiguration: sarifRuleConfiguration{
				Level: sarifLevel(sample.Severity),
			},
			Properties: map[string]any{
				"category": string(sample.Category),
				"severity": string(sample.Severity),
				"source":   string(sample.Source),
				"tags":     []string{"cloudguard", string(sample.Category), string(sample.Source)},
			},
		}
		if rem := strings.TrimSpace(sample.Remediation); rem != "" {
			sr.Help = &sarifMessage{Text: rem}
		}
		sarifRules = append(sarifRules, sr)
	}

	return sarifRules, indexByID
}

func sarifLevel(sev models.Severity) string {
	switch sev {
	case models.SeverityCritical, models.SeverityHigh:
		return "error"
	case models.SeverityMedium:
		return "warning"
	default:
		return "note"
	}
}

func normalizeSARIFURI(p string) string {
	// Normalize both Windows backslashes and OS filepath separators to forward slashes.
	s := strings.ReplaceAll(strings.TrimSpace(p), `\`, "/")
	s = filepath.ToSlash(s)
	for strings.HasPrefix(s, "./") {
		s = strings.TrimPrefix(s, "./")
	}
	s = strings.TrimLeft(s, "/")
	return s
}
