package parser

import (
	"errors"
	"fmt"
	"strings"

	"gopkg.in/yaml.v3"
)

// ComposePort represents a published/target port mapping on a Docker Compose service.
type ComposePort struct {
	Raw       string
	HostIP    string
	Published string
	Target    string
	Line      int
}

// ComposeEnvVar represents a single environment variable entry in list or mapping form.
type ComposeEnvVar struct {
	Key      string
	Value    string
	HasValue bool
	Line     int
}

// ComposeVolume represents a volume mount in short or long syntax.
type ComposeVolume struct {
	Source string
	Target string
	Raw    string
	Line   int
}

// ComposeService holds AST-extracted fields with exact 1-based line numbers.
type ComposeService struct {
	Name           string
	Line           int
	Image          string
	ImageLine      int
	Privileged     bool
	PrivilegedLine int
	HasMemLimit    bool
	Ports          []ComposePort
	Environment    []ComposeEnvVar
	Volumes        []ComposeVolume
}

// ComposeAST holds the parsed yaml.Node view of a Docker Compose file.
type ComposeAST struct {
	FilePath string
	Lines    []string
	Ignores  *IgnoreMap
	Services []ComposeService
}

// ParseCompose parses a Docker Compose YAML file using yaml.Node to preserve exact line numbers.
func ParseCompose(filePath string, raw []byte) (*ComposeAST, error) {
	normalized, lines := NormalizeContent(raw)
	if strings.TrimSpace(normalized) == "" {
		return nil, fmt.Errorf("parse compose %q: empty file", filePath)
	}

	var doc yaml.Node
	if err := yaml.Unmarshal([]byte(normalized), &doc); err != nil {
		return nil, fmt.Errorf("parse compose %q: %w", filePath, err)
	}

	if doc.Kind != yaml.DocumentNode || len(doc.Content) == 0 {
		return nil, fmt.Errorf("parse compose %q: %w", filePath, errors.New("empty YAML document"))
	}

	root := doc.Content[0]
	if root.Kind != yaml.MappingNode {
		return nil, fmt.Errorf("parse compose %q: root YAML node must be a mapping", filePath)
	}

	ast := &ComposeAST{
		FilePath: filePath,
		Lines:    lines,
		Ignores:  ScanIgnores(lines, false),
	}

	servicesNode := findMappingValue(root, "services")
	if servicesNode == nil || servicesNode.Kind != yaml.MappingNode {
		return ast, nil
	}

	for i := 0; i+1 < len(servicesNode.Content); i += 2 {
		nameNode := servicesNode.Content[i]
		svcNode := servicesNode.Content[i+1]

		svc := ComposeService{
			Name: strings.TrimSpace(nameNode.Value),
			Line: nameNode.Line,
		}

		if svcNode.Kind == yaml.MappingNode {
			parseComposeService(svcNode, &svc)
		}

		ast.Services = append(ast.Services, svc)
	}

	return ast, nil
}

func parseComposeService(svcNode *yaml.Node, svc *ComposeService) {
	for i := 0; i+1 < len(svcNode.Content); i += 2 {
		keyNode := svcNode.Content[i]
		valNode := svcNode.Content[i+1]

		switch keyNode.Value {
		case "image":
			if valNode.Kind == yaml.ScalarNode {
				svc.Image = strings.TrimSpace(valNode.Value)
				svc.ImageLine = valNode.Line
			}
		case "privileged":
			if valNode.Kind == yaml.ScalarNode && strings.EqualFold(strings.TrimSpace(valNode.Value), "true") {
				svc.Privileged = true
				svc.PrivilegedLine = valNode.Line
			}
		case "mem_limit":
			if valNode.Kind == yaml.ScalarNode && strings.TrimSpace(valNode.Value) != "" {
				svc.HasMemLimit = true
			}
		case "deploy":
			if hasDeployMemoryLimit(valNode) {
				svc.HasMemLimit = true
			}
		case "ports":
			svc.Ports = append(svc.Ports, parseComposePorts(valNode)...)
		case "environment":
			svc.Environment = append(svc.Environment, parseComposeEnv(valNode)...)
		case "volumes":
			svc.Volumes = append(svc.Volumes, parseComposeVolumes(valNode)...)
		}
	}
}

func hasDeployMemoryLimit(deployNode *yaml.Node) bool {
	if deployNode == nil || deployNode.Kind != yaml.MappingNode {
		return false
	}
	resources := findMappingValue(deployNode, "resources")
	if resources == nil || resources.Kind != yaml.MappingNode {
		return false
	}
	limits := findMappingValue(resources, "limits")
	if limits == nil || limits.Kind != yaml.MappingNode {
		return false
	}
	mem := findMappingValue(limits, "memory")
	return mem != nil && mem.Kind == yaml.ScalarNode && strings.TrimSpace(mem.Value) != ""
}

func parseComposePorts(portsNode *yaml.Node) []ComposePort {
	if portsNode == nil || portsNode.Kind != yaml.SequenceNode {
		return nil
	}

	var out []ComposePort
	for _, item := range portsNode.Content {
		switch item.Kind {
		case yaml.ScalarNode:
			p := parseShortPort(item.Value)
			p.Line = item.Line
			out = append(out, p)
		case yaml.MappingNode:
			p := ComposePort{Line: item.Line}
			if v := findMappingValue(item, "host_ip"); v != nil && v.Kind == yaml.ScalarNode {
				p.HostIP = strings.TrimSpace(v.Value)
			}
			if v := findMappingValue(item, "published"); v != nil && v.Kind == yaml.ScalarNode {
				p.Published = strings.TrimSpace(v.Value)
			}
			if v := findMappingValue(item, "target"); v != nil && v.Kind == yaml.ScalarNode {
				p.Target = strings.TrimSpace(v.Value)
				if p.Line == 0 || v.Line < p.Line {
					p.Line = v.Line
				}
			}
			p.Raw = fmt.Sprintf("host_ip=%s published=%s target=%s", p.HostIP, p.Published, p.Target)
			out = append(out, p)
		}
	}
	return out
}

func parseShortPort(raw string) ComposePort {
	trimmed := strings.TrimSpace(raw)
	p := ComposePort{Raw: trimmed}

	// Strip optional protocol suffix (/tcp, /udp).
	withoutProto := trimmed
	if idx := strings.LastIndex(withoutProto, "/"); idx != -1 {
		withoutProto = withoutProto[:idx]
	}

	// Handle bracketed IPv6 host IP like "[::1]:5432:5432" or "[::]:5432:5432".
	if strings.HasPrefix(withoutProto, "[") {
		if closeIdx := strings.Index(withoutProto, "]"); closeIdx != -1 {
			p.HostIP = withoutProto[1:closeIdx]
			rest := strings.TrimPrefix(withoutProto[closeIdx+1:], ":")
			parts := strings.Split(rest, ":")
			switch len(parts) {
			case 2:
				p.Published = parts[0]
				p.Target = parts[1]
			case 1:
				p.Target = parts[0]
			}
			return p
		}
	}

	parts := strings.Split(withoutProto, ":")
	switch len(parts) {
	case 3:
		p.HostIP = parts[0]
		p.Published = parts[1]
		p.Target = parts[2]
	case 2:
		p.Published = parts[0]
		p.Target = parts[1]
	case 1:
		p.Target = parts[0]
	}
	return p
}

func parseComposeEnv(envNode *yaml.Node) []ComposeEnvVar {
	if envNode == nil {
		return nil
	}

	var out []ComposeEnvVar
	switch envNode.Kind {
	case yaml.SequenceNode:
		for _, item := range envNode.Content {
			if item.Kind != yaml.ScalarNode {
				continue
			}
			raw := item.Value
			if key, val, ok := strings.Cut(raw, "="); ok {
				out = append(out, ComposeEnvVar{
					Key:      strings.TrimSpace(key),
					Value:    strings.TrimSpace(val),
					HasValue: strings.TrimSpace(val) != "",
					Line:     item.Line,
				})
			} else if strings.TrimSpace(raw) != "" {
				out = append(out, ComposeEnvVar{
					Key:      strings.TrimSpace(raw),
					HasValue: false,
					Line:     item.Line,
				})
			}
		}
	case yaml.MappingNode:
		for i := 0; i+1 < len(envNode.Content); i += 2 {
			k := envNode.Content[i]
			v := envNode.Content[i+1]
			val := ""
			hasVal := false
			if v.Kind == yaml.ScalarNode && v.Tag != "!!null" {
				val = strings.TrimSpace(v.Value)
				hasVal = val != ""
			}
			out = append(out, ComposeEnvVar{
				Key:      strings.TrimSpace(k.Value),
				Value:    val,
				HasValue: hasVal,
				Line:     k.Line,
			})
		}
	}
	return out
}

func parseComposeVolumes(volNode *yaml.Node) []ComposeVolume {
	if volNode == nil || volNode.Kind != yaml.SequenceNode {
		return nil
	}

	var out []ComposeVolume
	for _, item := range volNode.Content {
		switch item.Kind {
		case yaml.ScalarNode:
			raw := strings.TrimSpace(item.Value)
			src, tgt := splitShortVolume(raw)
			out = append(out, ComposeVolume{
				Source: src,
				Target: tgt,
				Raw:    raw,
				Line:   item.Line,
			})
		case yaml.MappingNode:
			v := ComposeVolume{Line: item.Line}
			if src := findMappingValue(item, "source"); src != nil && src.Kind == yaml.ScalarNode {
				v.Source = strings.TrimSpace(src.Value)
				v.Line = src.Line
			}
			if tgt := findMappingValue(item, "target"); tgt != nil && tgt.Kind == yaml.ScalarNode {
				v.Target = strings.TrimSpace(tgt.Value)
			}
			v.Raw = v.Source + ":" + v.Target
			out = append(out, v)
		}
	}
	return out
}

func splitShortVolume(raw string) (source, target string) {
	parts := strings.Split(raw, ":")
	switch len(parts) {
	case 0:
		return "", ""
	case 1:
		return parts[0], ""
	default:
		return strings.TrimSpace(parts[0]), strings.TrimSpace(parts[1])
	}
}

func findMappingValue(m *yaml.Node, key string) *yaml.Node {
	if m == nil || m.Kind != yaml.MappingNode {
		return nil
	}
	for i := 0; i+1 < len(m.Content); i += 2 {
		if m.Content[i].Value == key {
			return m.Content[i+1]
		}
	}
	return nil
}
