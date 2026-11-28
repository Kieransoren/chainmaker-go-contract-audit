package audit

import (
	"go/ast"
	"go/parser"
	"go/token"
	"strings"
)

type HostDecisionWitness struct {
	Actor        string   `json:"actor"`
	Policy       string   `json:"policy"`
	SourceDigest string   `json:"source_digest"`
	Decision     string   `json:"decision"`
	Fact         string   `json:"fact"`
	Evidence     Evidence `json:"evidence"`
}

// Closed source subset only: Log(FormatInt(Now().UnixNano(),10)); return raw.
// No aliasing, assignments, branches, callbacks, unknown calls or SDK versions.
// This proves where this particular time value is used, not whole-contract safety.
func diagnosticTimeWitness(s Snapshot, f Finding) *HostDecisionWitness {
	if f.Category != "CM-G01" || sdkReference(s).Status != "DECLARED_VERSION_MATCH" {
		return nil
	}
	for _, file := range s.Manifest.Files {
		if file.Path != f.Evidence.File {
			continue
		}
		fs := token.NewFileSet()
		tree, err := parser.ParseFile(fs, file.Path, file.Data, 0)
		if err != nil {
			return nil
		}
		imports := factImports(tree)
		pkgCall := func(c *ast.CallExpr, path, name string) bool {
			sel, ok := c.Fun.(*ast.SelectorExpr)
			if !ok || sel.Sel.Name != name {
				return false
			}
			id, ok := sel.X.(*ast.Ident)
			return ok && id.Obj == nil && imports[id.Name] == path
		}
		for _, decl := range tree.Decls {
			fn, ok := decl.(*ast.FuncDecl)
			if !ok || fn.Body == nil || len(fn.Body.List) != 2 || len(fn.Type.Params.List) != 1 || len(fn.Type.Params.List[0].Names) != 1 || fn.Type.Results == nil || len(fn.Type.Results.List) != 1 {
				continue
			}
			param := fn.Type.Params.List[0]
			pt, ok := param.Type.(*ast.Ident)
			if !ok || pt.Name != "string" || pt.Obj != nil {
				continue
			}
			rt, ok := fn.Type.Results.List[0].Type.(*ast.Ident)
			if !ok || rt.Name != "string" || rt.Obj != nil {
				continue
			}
			ret, ok := fn.Body.List[1].(*ast.ReturnStmt)
			if !ok || len(ret.Results) != 1 {
				continue
			}
			value, ok := ret.Results[0].(*ast.Ident)
			if !ok || value.Obj != param.Names[0].Obj {
				continue
			}
			expr, ok := fn.Body.List[0].(*ast.ExprStmt)
			if !ok {
				continue
			}
			log, ok := expr.X.(*ast.CallExpr)
			if !ok || sdkCallName(log, imports) != "Log" || len(log.Args) != 1 {
				continue
			}
			if f.Evidence.Start < fs.Position(log.Pos()).Offset || f.Evidence.End > fs.Position(log.End()).Offset {
				continue
			}
			format, ok := log.Args[0].(*ast.CallExpr)
			if !ok || !pkgCall(format, "strconv", "FormatInt") || len(format.Args) != 2 {
				continue
			}
			base, bok := numericLiteral(format.Args[1])
			if !bok || base != 10 {
				continue
			}
			nano, ok := format.Args[0].(*ast.CallExpr)
			if !ok || len(nano.Args) != 0 {
				continue
			}
			sel, ok := nano.Fun.(*ast.SelectorExpr)
			if !ok || sel.Sel.Name != "UnixNano" {
				continue
			}
			now, ok := sel.X.(*ast.CallExpr)
			if !ok || len(now.Args) != 0 || !pkgCall(now, "time", "Now") {
				continue
			}
			e := Evidence{File: file.Path, Start: fs.Position(now.Pos()).Offset, End: fs.Position(now.End()).Offset, StartLine: fs.Position(now.Pos()).Line, EndLine: fs.Position(now.End()).Line, Quote: string(file.Data[fs.Position(now.Pos()).Offset:fs.Position(now.End()).Offset])}
			if ValidateEvidence(s, e) != nil || !factOverlaps(e, f.Evidence) || !strings.Contains(f.Evidence.Quote, "time") {
				continue
			}
			return &HostDecisionWitness{Actor: "HOST_DIAGNOSTIC_SCOPE_VERIFIER", Policy: "diagnostic-time/1.0", SourceDigest: s.Digest, Decision: "withdraw", Fact: "This time.Now value is used only inside the declared SDK Log argument in a two-statement function that returns the original string parameter; no source value reaches a return/write/branch through this function. Not complete safety, execution or fix approval.", Evidence: e}
		}
	}
	return nil
}
