package parser

import (
	"errors"
	"fmt"
	"strings"

	bkparser "github.com/moby/buildkit/frontend/dockerfile/parser"
)

// KeyValue represents a parsed KEY=VALUE pair from an ENV or ARG instruction.
type KeyValue struct {
	Key      string
	Value    string
	HasValue bool
}

// DockerfileInstruction represents a single parsed Dockerfile AST instruction.
type DockerfileInstruction struct {
	Command   string
	Args      []string
	Flags     []string
	Original  string
	StartLine int
	EndLine   int
	KeyValues []KeyValue
	IsJSON    bool
}

// DockerfileStage represents one FROM stage in a single- or multi-stage Dockerfile.
type DockerfileStage struct {
	Index        int
	BaseImage    string
	Alias        string
	FromLine     int
	FromEndLine  int
	Instructions []DockerfileInstruction
}

// DockerfileAST holds the structured Buildkit AST representation of a Dockerfile.
type DockerfileAST struct {
	FilePath string
	Lines    []string
	Ignores  *IgnoreMap
	Stages   []DockerfileStage
	// Preamble holds instructions appearing before the first FROM (e.g. global ARG).
	Preamble []DockerfileInstruction
}

// ParseDockerfile parses a Dockerfile using Buildkit's official Dockerfile AST parser.
func ParseDockerfile(filePath string, raw []byte) (*DockerfileAST, error) {
	normalized, lines := NormalizeContent(raw)
	if strings.TrimSpace(normalized) == "" {
		return nil, fmt.Errorf("parse dockerfile %q: empty file", filePath)
	}

	res, err := bkparser.Parse(strings.NewReader(normalized))
	if err != nil {
		return nil, fmt.Errorf("parse dockerfile %q: %w", filePath, err)
	}
	if res == nil || res.AST == nil || len(res.AST.Children) == 0 {
		return nil, fmt.Errorf("parse dockerfile %q: %w", filePath, errors.New("no Dockerfile instructions found"))
	}

	ast := &DockerfileAST{
		FilePath: filePath,
		Lines:    lines,
		Ignores:  ScanIgnores(lines, false),
	}

	var currentStage *DockerfileStage

	for _, child := range res.AST.Children {
		cmd := strings.ToUpper(strings.TrimSpace(child.Value))
		startLine := child.StartLine
		endLine := child.EndLine
		if endLine < startLine {
			endLine = startLine
		}

		args := collectNodeArgs(child.Next)
		isJSON := child.Attributes != nil && child.Attributes["json"]

		inst := DockerfileInstruction{
			Command:   cmd,
			Args:      args,
			Flags:     append([]string(nil), child.Flags...),
			Original:  child.Original,
			StartLine: startLine,
			EndLine:   endLine,
			IsJSON:    isJSON,
		}

		switch cmd {
		case "ENV":
			inst.KeyValues = parseEnvNodeArgs(args)
		case "ARG":
			inst.KeyValues = parseArgNodeArgs(args)
		}

		if cmd == "FROM" {
			baseImage, alias := parseFromArgs(args)
			stage := DockerfileStage{
				Index:       len(ast.Stages),
				BaseImage:   baseImage,
				Alias:       alias,
				FromLine:    startLine,
				FromEndLine: endLine,
			}
			ast.Stages = append(ast.Stages, stage)
			currentStage = &ast.Stages[len(ast.Stages)-1]
			currentStage.Instructions = append(currentStage.Instructions, inst)
			continue
		}

		if currentStage == nil {
			ast.Preamble = append(ast.Preamble, inst)
		} else {
			currentStage.Instructions = append(currentStage.Instructions, inst)
		}
	}

	if len(ast.Stages) == 0 {
		return nil, fmt.Errorf("parse dockerfile %q: missing FROM instruction", filePath)
	}

	return ast, nil
}

func collectNodeArgs(n *bkparser.Node) []string {
	var args []string
	for cur := n; cur != nil; cur = cur.Next {
		args = append(args, cur.Value)
	}
	return args
}

func parseFromArgs(args []string) (baseImage string, alias string) {
	if len(args) == 0 {
		return "", ""
	}
	baseImage = strings.TrimSpace(args[0])
	for i := 1; i+1 < len(args); i++ {
		if strings.EqualFold(args[i], "AS") {
			alias = strings.ToLower(strings.TrimSpace(args[i+1]))
			break
		}
	}
	return baseImage, alias
}

// parseEnvNodeArgs converts Buildkit's ENV AST tokens into KeyValue pairs.
// Buildkit emits triples (key, value, op) where op is "=" or "".
func parseEnvNodeArgs(args []string) []KeyValue {
	if len(args) == 0 {
		return nil
	}

	var kvs []KeyValue
	if len(args)%3 == 0 {
		validTriples := true
		for i := 2; i < len(args); i += 3 {
			if args[i] != "=" && args[i] != "" {
				validTriples = false
				break
			}
		}
		if validTriples {
			for i := 0; i+2 < len(args); i += 3 {
				key := strings.TrimSpace(args[i])
				val := unquoteDockerfileValue(args[i+1])
				if key != "" {
					kvs = append(kvs, KeyValue{
						Key:      key,
						Value:    val,
						HasValue: val != "",
					})
				}
			}
			return kvs
		}
	}

	// Fallback for unexpected 2-token form.
	if len(args) >= 2 {
		key := strings.TrimSpace(args[0])
		val := unquoteDockerfileValue(strings.Join(args[1:], " "))
		if key != "" {
			kvs = append(kvs, KeyValue{Key: key, Value: val, HasValue: val != ""})
		}
	}
	return kvs
}

func parseArgNodeArgs(args []string) []KeyValue {
	var kvs []KeyValue
	for _, tok := range args {
		if key, val, ok := strings.Cut(tok, "="); ok {
			cleaned := unquoteDockerfileValue(val)
			kvs = append(kvs, KeyValue{
				Key:      strings.TrimSpace(key),
				Value:    cleaned,
				HasValue: cleaned != "",
			})
		} else {
			key := strings.TrimSpace(tok)
			if key != "" {
				kvs = append(kvs, KeyValue{
					Key:      key,
					Value:    "",
					HasValue: false,
				})
			}
		}
	}
	return kvs
}

func unquoteDockerfileValue(s string) string {
	trimmed := strings.TrimSpace(s)
	if len(trimmed) >= 2 {
		if (trimmed[0] == '"' && trimmed[len(trimmed)-1] == '"') ||
			(trimmed[0] == '\'' && trimmed[len(trimmed)-1] == '\'') {
			return trimmed[1 : len(trimmed)-1]
		}
	}
	return trimmed
}
