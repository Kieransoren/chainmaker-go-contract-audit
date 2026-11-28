package audit

import (
	"bytes"
	"go/ast"
	"go/parser"
	"go/token"
)

// A Go method signature identifies the method but contains no executed checks
// or state operations. Retain that model proposal until it has body evidence.
func authoritySignatureOnly(s Snapshot, finding Finding) string {
	if finding.Category != "CM-G06" || finding.Origin != "LLM" {
		return ""
	}
	e := finding.Evidence // consumeDiscovery has validated the exact byte span.
	for _, f := range s.Manifest.Files {
		if f.Path != e.File {
			continue
		}
		set := token.NewFileSet()
		tree, err := parser.ParseFile(set, f.Path, f.Data, parser.SkipObjectResolution)
		if err != nil {
			return ""
		}
		file := set.File(tree.Pos())
		quote := f.Data[e.Start:e.End]
		first := e.Start + len(quote) - len(bytes.TrimLeft(quote, " \r\t\n"))
		last := e.Start + len(bytes.TrimRight(quote, " \r\t\n"))
		for _, decl := range tree.Decls {
			fn, ok := decl.(*ast.FuncDecl)
			if !ok || fn.Body == nil {
				continue
			}
			if first >= file.Offset(fn.Pos()) && first <= file.Offset(fn.Name.Pos()) &&
				last >= file.Offset(fn.Name.End()) && last <= file.Offset(fn.Body.Lbrace)+1 {
				// A signature can locate a separately checked implementation.
				// The existing identity reviewer binds SDK reads and comparisons to
				// the declared caller policy and checks the proposed correction.
				if len(s.Policy.Callers) > 0 && len(identityLiteralLocals213(s, finding)) > 0 {
					return ""
				}
				return fn.Name.Name
			}
		}
		return ""
	}
	return ""
}
