package audit

import (
	"context"
	"go/ast"
	"go/parser"
	"go/token"
	"strings"
)

const declarationEvidenceCheck = "DISCOVERY_DECLARATION_DOES_NOT_BIND_OPERATION"

// Limit the decoder on the metered local server. The host still validates the
// original response, resolves each evidence ID, and checks source and policy.
func discoveryResponseFormat(ctx context.Context, c ModelConfig, input, output interface{}) interface{} {
	if format := numberedDiscoveryFormat(ctx); format != nil {
		return format
	}
	if format := packageAnchorResponseFormat(ctx); format != nil {
		return format
	}
	if c.ProviderLabel == "llama-cpp-local" && c.JSONMode {
		if _, ok := output.(*ReviewOutput); ok && ctx.Value(pathResponseFormatKey{}) == nil {
			return managedReviewResponseFormat()
		}
		if _, ok := output.(*ModelOutput); ok {
			return map[string]interface{}{"type": "json_schema", "json_schema": map[string]interface{}{
				"name": "chainmaker_audit", "strict": true, "schema": modelSchema(),
			}}
		}
	}
	packet, indexed := input.(indexedDiscoveryPacket)
	_, reply := output.(*scopedIndexedReply)
	if !indexed || !reply || packet.evidenceCount == 0 || c.LocalContextTokens == 0 || (c.ProviderLabel != "ollama-local" && c.ProviderLabel != "llama-cpp-local") {
		return pathResponseFormat(ctx)
	}
	text := map[string]interface{}{"type": "string", "minLength": 1}
	item := map[string]interface{}{
		"type": "object", "additionalProperties": false,
		"required": []string{"category", "evidence_id", "reason", "preconditions", "suggestion"},
		"properties": map[string]interface{}{
			"category":    map[string]interface{}{"type": "string", "enum": []string{"CM-G01", "CM-G02", "CM-G03", "CM-G04", "CM-G05", "CM-G06"}},
			"evidence_id": map[string]interface{}{"type": "integer", "minimum": 1, "maximum": packet.evidenceCount},
			"reason":      text, "preconditions": text, "suggestion": text,
		},
	}
	return map[string]interface{}{"type": "json_schema", "json_schema": map[string]interface{}{
		"name": "chainmaker_scoped_discovery", "strict": true, "schema": map[string]interface{}{
			"type": "object", "additionalProperties": false, "required": []string{"findings"},
			"properties": map[string]interface{}{
				"findings": map[string]interface{}{"type": "array", "items": item, "maxItems": maxScopedModelFindings},
			},
		},
	}}
}

// A type declaration has no mutable storage instance. A package identifier or
// function signature does not perform a time/random operation or ledger write.
// A quote that also includes a statement stays eligible for normal review.
func declarationOnlyDiscoveryEvidence(s Snapshot, f Finding) bool {
	switch f.Category {
	case "CM-G01", "CM-G03", "CM-G04":
	default:
		return false
	}
	e := f.Evidence
	quote := strings.TrimSpace(e.Quote)
	if quote == "" {
		return false
	}
	start := e.Start + strings.Index(e.Quote, quote)
	end := start + len(quote)
	for _, file := range s.Manifest.Files {
		if file.Path != e.File {
			continue
		}
		fs := token.NewFileSet()
		tree, err := parser.ParseFile(fs, file.Path, file.Data, 0)
		if err != nil {
			return false
		}
		covers := func(a, b token.Pos) bool {
			return fs.PositionFor(a, false).Offset >= start && fs.PositionFor(b, false).Offset <= end
		}
		quotedWithin := func(a, b token.Pos) bool {
			return fs.PositionFor(a, false).Offset == start && end <= fs.PositionFor(b, false).Offset
		}
		if covers(tree.Package, tree.Name.End()) && quotedWithin(tree.Package, tree.Name.End()) {
			return true
		}
		for _, decl := range tree.Decls {
			switch d := decl.(type) {
			case *ast.FuncDecl:
				if d.Body != nil && covers(d.Pos(), d.Name.End()) && quotedWithin(d.Pos(), d.Body.Lbrace+1) {
					return true
				}
			case *ast.GenDecl:
				if d.Tok == token.TYPE && covers(d.Pos(), d.TokPos+4) && quotedWithin(d.Pos(), d.End()) {
					return true
				}
			}
		}
		return false
	}
	return false
}
