package parser

import (
	"fmt"
	"strings"

	"github.com/hashicorp/hcl/v2"
	"github.com/hashicorp/hcl/v2/hclsyntax"
	"github.com/zclconf/go-cty/cty"
)

// TerraformAST holds the parsed HCL v2 syntax tree and line-based metadata for a .tf file.
type TerraformAST struct {
	FilePath string
	Lines    []string
	Ignores  *IgnoreMap
	File     *hcl.File
	Body     *hclsyntax.Body
}

// ParseTerraform parses a Terraform (.tf) file using HashiCorp's official hcl/v2 hclsyntax parser.
func ParseTerraform(filePath string, raw []byte) (*TerraformAST, error) {
	normalized, lines := NormalizeContent(raw)

	file, diags := hclsyntax.ParseConfig([]byte(normalized), filePath, hcl.Pos{Line: 1, Column: 1})
	if diags.HasErrors() {
		return nil, fmt.Errorf("parse terraform %q: %s", filePath, diags.Error())
	}

	body, ok := file.Body.(*hclsyntax.Body)
	if !ok {
		return nil, fmt.Errorf("parse terraform %q: unexpected HCL body type %T", filePath, file.Body)
	}

	return &TerraformAST{
		FilePath: filePath,
		Lines:    lines,
		Ignores:  ScanIgnores(lines, true),
		File:     file,
		Body:     body,
	}, nil
}

// StaticString extracts a literal string value from an HCL expression.
// It returns ("", false) for variable references (var.*), traversals, or interpolated templates.
func StaticString(expr hclsyntax.Expression) (string, bool) {
	if expr == nil {
		return "", false
	}

	switch e := expr.(type) {
	case *hclsyntax.LiteralValueExpr:
		if e.Val.Type() == cty.String && !e.Val.IsNull() && e.Val.IsKnown() {
			return e.Val.AsString(), true
		}
		return "", false
	case *hclsyntax.TemplateExpr:
		if !e.IsStringLiteral() {
			return "", false
		}
		val, diags := e.Value(nil)
		if diags.HasErrors() || val.Type() != cty.String || val.IsNull() || !val.IsKnown() {
			return "", false
		}
		return val.AsString(), true
	default:
		return "", false
	}
}

// StaticBool extracts a literal boolean value from an HCL expression.
func StaticBool(expr hclsyntax.Expression) (bool, bool) {
	if expr == nil {
		return false, false
	}
	if len(expr.Variables()) > 0 {
		return false, false
	}
	val, diags := expr.Value(nil)
	if diags.HasErrors() || val.IsNull() || !val.IsKnown() || val.Type() != cty.Bool {
		return false, false
	}
	return val.True(), true
}

// StaticInt extracts a literal integer value from an HCL expression.
func StaticInt(expr hclsyntax.Expression) (int64, bool) {
	if expr == nil {
		return 0, false
	}
	if len(expr.Variables()) > 0 {
		return 0, false
	}
	val, diags := expr.Value(nil)
	if diags.HasErrors() || val.IsNull() || !val.IsKnown() || val.Type() != cty.Number {
		return 0, false
	}
	bf := val.AsBigFloat()
	i, _ := bf.Int64()
	return i, true
}

// StaticStringSlice extracts literal string elements from a tuple/list HCL expression.
func StaticStringSlice(expr hclsyntax.Expression) []string {
	tuple, ok := expr.(*hclsyntax.TupleConsExpr)
	if !ok {
		return nil
	}
	var out []string
	for _, elem := range tuple.Exprs {
		if s, ok := StaticString(elem); ok {
			out = append(out, s)
		}
	}
	return out
}

// StaticStringMap extracts literal string key/value pairs from an HCL object expression (e.g. tags = {...}).
func StaticStringMap(expr hclsyntax.Expression) map[string]string {
	obj, ok := expr.(*hclsyntax.ObjectConsExpr)
	if !ok {
		return nil
	}
	out := make(map[string]string, len(obj.Items))
	for _, item := range obj.Items {
		k := extractObjectKey(item.KeyExpr)
		v, ok := StaticString(item.ValueExpr)
		if k != "" && ok {
			out[k] = v
		}
	}
	return out
}

func extractObjectKey(expr hclsyntax.Expression) string {
	if keyExpr, ok := expr.(*hclsyntax.ObjectConsKeyExpr); ok {
		expr = keyExpr.Wrapped
	}
	if s, ok := StaticString(expr); ok {
		return s
	}
	if trav, ok := expr.(*hclsyntax.ScopeTraversalExpr); ok && len(trav.Traversal) > 0 {
		if root, ok := trav.Traversal[0].(hcl.TraverseRoot); ok {
			return strings.TrimSpace(root.Name)
		}
	}
	return ""
}
