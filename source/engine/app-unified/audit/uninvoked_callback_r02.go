package audit

import (
	"go/ast"
	"path/filepath"
)

const uninvokedCallbackPolicyR02 = "closed-uninvoked-callback/1.0"

// This proves non-invocation of one literal argument, not purity of its caller.
// It never reuses serialized witnesses or model assertions as source authority.
func uninvokedCallbackFlowR02(s Snapshot, f Finding) *ClosedFlowWitness211 {
	if !s.closedFlows211 || !s.sourceFixes217 || (f.Category != "CM-G01" && f.Category != "CM-G02") ||
		!sourceFixPins217(s) || Hash(JSON(s.Manifest)) != s.Digest || ValidateEvidence(s, f.Evidence) != nil {
		return nil
	}
	x := indexFlows211(s)
	if x == nil {
		return nil
	}
	var selected *ClosedFlowWitness211
	ambiguous := false
	for _, caller := range x.allFunctions {
		if caller.decl.Body == nil {
			continue
		}
		ast.Inspect(caller.decl.Body, func(n ast.Node) bool {
			call, ok := n.(*ast.CallExpr)
			if !ok || call.Ellipsis.IsValid() {
				return true
			}
			name, ok := call.Fun.(*ast.Ident)
			if !ok || name.Obj != nil && name.Obj.Kind != ast.Fun || len(x.functions[name.Name]) != 1 || x.names[name.Name] != 1 {
				return true
			}
			target := x.functions[name.Name][0]
			if target.decl.Recv != nil || target.decl.Body == nil || target.decl.Type.TypeParams != nil || target.decl.Type.Params == nil ||
				filepath.Dir(target.unit.file.Path) != filepath.Dir(caller.unit.file.Path) {
				return true
			}
			var params []*ast.Ident
			var types []ast.Expr
			for _, field := range target.decl.Type.Params.List {
				if _, variadic := field.Type.(*ast.Ellipsis); variadic || len(field.Names) == 0 {
					return true
				}
				for _, id := range field.Names {
					params = append(params, id)
					types = append(types, field.Type)
				}
			}
			if len(params) != len(call.Args) {
				return true
			}
			for i, arg := range call.Args {
				literal, ok := arg.(*ast.FuncLit)
				if !ok || literal.Body == nil || params[i].Obj == nil || params[i].Name == "_" {
					continue
				}
				if _, ok := types[i].(*ast.FuncType); !ok {
					continue
				}
				e := caller.unit.evidence(literal)
				if e.File != f.Evidence.File || e.Start > f.Evidence.Start || f.Evidence.End > e.End {
					continue
				}
				used := false
				ast.Inspect(target.decl.Body, func(n ast.Node) bool {
					if id, ok := n.(*ast.Ident); ok && id.Obj == params[i].Obj {
						used = true
					}
					return true
				})
				if used {
					continue
				}
				sourceMatched := false
				ast.Inspect(literal.Body, func(n ast.Node) bool {
					c, ok := n.(*ast.CallExpr)
					if !ok {
						return true
					}
					isSource := f.Category == "CM-G01" && packageCall211(c, caller.unit, "time", "Now") ||
						f.Category == "CM-G02" && (packageCall211(c, caller.unit, "os", "Getenv") || packageCall211(c, caller.unit, "os", "LookupEnv"))
					ce := caller.unit.evidence(c)
					if isSource && ce.File == f.Evidence.File && ce.Start <= f.Evidence.Start && f.Evidence.End <= ce.End {
						sourceMatched = true
					}
					return true
				})
				if !sourceMatched {
					continue
				}
				kind := "uninvoked_callback_environment"
				if f.Category == "CM-G01" {
					kind = "uninvoked_callback_clock"
				}
				ref := sdkReference(s)
				w := ClosedFlowWitness211{Actor: "HOST_UNINVOKED_CALLBACK_VERIFIER", Policy: uninvokedCallbackPolicyR02,
					SourceDigest: s.Digest, BusinessPolicyDigest: Hash(JSON(s.Policy)), Kind: kind,
					Function: target.decl.Name.Name, Parameter: params[i].Name, Evidence: e,
					References: []Evidence{caller.unit.evidence(call), target.unit.evidence(target.decl)},
					SDKStatus:  ref.Status, SDKVersion: ref.DeclaredVersion, SDKInterfaceSHA: ref.InterfaceSHA,
					Scope: "The exact literal argument is passed directly to the unique supplied same-directory plain function. Its function-typed parameter has no identifier use anywhere in that body, including nested closures; therefore this literal body is not invoked or forwarded by that call. Only canonical os.Getenv/os.LookupEnv or time.Now evidence inside that literal is covered. Other effects, aliases, escapes, methods, dynamic targets, broad evidence, runtime reachability, SDK outcomes, ledger effects, whole-contract safety and patches are not proved. No target source is executed."}
				valid := ValidateEvidence(s, w.Evidence) == nil
				for _, e := range w.References {
					valid = valid && ValidateEvidence(s, e) == nil
				}
				if !valid {
					continue
				}
				w.ID = "uc_" + Hash(JSON(w))[:32]
				if selected != nil {
					ambiguous = true
				}
				copy := w
				selected = &copy
			}
			return true
		})
	}
	if ambiguous {
		return nil
	}
	return selected
}
