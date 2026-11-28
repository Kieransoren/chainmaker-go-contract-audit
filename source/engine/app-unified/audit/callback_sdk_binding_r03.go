package audit

import (
	"go/ast"
	"go/token"
	"path/filepath"
	"sort"
)

// This is a source operation/error binding, never a model decision or SDK trace.
type CallbackSDKBindingR03 struct {
	ID              string     `json:"binding_id"`
	Actor           string     `json:"actor"`
	Policy          string     `json:"policy"`
	SourceDigest    string     `json:"source_digest"`
	SDKInterfaceSHA string     `json:"sdk_reference_sha256"`
	SDKStatus       string     `json:"sdk_reference_status"`
	Helper          string     `json:"helper"`
	Callback        string     `json:"callback_parameter"`
	SDKAlias        string     `json:"sdk_alias"`
	SDKMethod       string     `json:"sdk_method"`
	Evidence        Evidence   `json:"finding_evidence"`
	Discard         Evidence   `json:"discarded_call"`
	Caller          Evidence   `json:"direct_caller"`
	Write           Evidence   `json:"bound_sdk_write"`
	References      []Evidence `json:"source_references"`
	Scope           string     `json:"scope"`
}

func namedBuiltinR03(expr ast.Expr, name string) bool {
	id, ok := expr.(*ast.Ident)
	return ok && id.Name == name && id.Obj == nil
}
func errorResultR03(ft *ast.FuncType) bool {
	return ft != nil && ft.TypeParams == nil && ft.Results != nil && len(ft.Results.List) == 1 &&
		len(ft.Results.List[0].Names) == 0 && namedBuiltinR03(ft.Results.List[0].Type, "error")
}
func twoStringCallbackR03(ft *ast.FuncType) bool {
	if !errorResultR03(ft) || ft.Params == nil {
		return false
	}
	count := 0
	for _, field := range ft.Params.List {
		if !namedBuiltinR03(field.Type, "string") {
			return false
		}
		n := len(field.Names)
		if n == 0 {
			n = 1
		}
		count += n
	}
	return count == 2
}
func loopStringArgumentR03(expr ast.Expr, unit *factUnit, key, value *ast.Ident) bool {
	if sameID211(expr, value) {
		return true
	}
	if _, ok := literalString(expr); ok {
		return true
	}
	call, ok := expr.(*ast.CallExpr)
	return ok && !call.Ellipsis.IsValid() && packageCall211(call, unit, "strconv", "Itoa") && len(call.Args) == 1 && sameID211(call.Args[0], key)
}

func callbackSDKBindingR03(s Snapshot, f Finding) *CallbackSDKBindingR03 {
	if !s.closedFlows211 || !s.sourceFixes217 || f.Category != "CM-G04" || !sourceFixPins217(s) ||
		Hash(JSON(s.Manifest)) != s.Digest || ValidateEvidence(s, f.Evidence) != nil {
		return nil
	}
	ref := sdkReference(s)
	if ref.Status != "DECLARED_VERSION_MATCH" && ref.Status != "REFERENCE_ONLY_UNDECLARED_SDK" {
		return nil
	}
	x := indexFlows211(s)
	if x == nil || x.names["error"] != 0 {
		return nil
	}
	var owner *factFunction
	for _, fn := range x.ordered {
		e := fn.unit.evidence(fn.decl)
		if e.File == f.Evidence.File && e.Start <= f.Evidence.Start && f.Evidence.End <= e.End {
			if owner != nil {
				return nil
			}
			copy := fn
			owner = &copy
		}
	}
	if owner == nil || owner.decl.Body == nil || !errorResultR03(owner.decl.Type) || owner.decl.Type.Params == nil || len(owner.decl.Type.Params.List) != 2 ||
		len(owner.decl.Body.List) != 2 || len(x.functions[owner.decl.Name.Name]) != 1 {
		return nil
	}
	fields := owner.decl.Type.Params.List
	if len(fields[0].Names) != 1 || len(fields[1].Names) != 1 || fields[0].Names[0].Obj == nil || fields[1].Names[0].Obj == nil {
		return nil
	}
	parts, callback := fields[0].Names[0], fields[1].Names[0]
	slice, ok := fields[0].Type.(*ast.ArrayType)
	if !ok || slice.Len != nil || !namedBuiltinR03(slice.Elt, "string") {
		return nil
	}
	callbackType, ok := fields[1].Type.(*ast.FuncType)
	if !ok || !twoStringCallbackR03(callbackType) {
		return nil
	}
	loop, ok := owner.decl.Body.List[0].(*ast.RangeStmt)
	if !ok || loop.Tok != token.DEFINE || !sameID211(loop.X, parts) || len(loop.Body.List) != 1 {
		return nil
	}
	key, keyOK := loop.Key.(*ast.Ident)
	value, valueOK := loop.Value.(*ast.Ident)
	if !keyOK || !valueOK || key.Obj == nil || value.Obj == nil || key.Name == "_" || value.Name == "_" {
		return nil
	}
	discard, ok := loop.Body.List[0].(*ast.AssignStmt)
	if !ok || discard.Tok != token.ASSIGN || len(discard.Lhs) != 1 || len(discard.Rhs) != 1 {
		return nil
	}
	blank, ok := discard.Lhs[0].(*ast.Ident)
	if !ok || blank.Name != "_" || blank.Obj != nil {
		return nil
	}
	invoke, ok := discard.Rhs[0].(*ast.CallExpr)
	if !ok || invoke.Ellipsis.IsValid() || !sameID211(invoke.Fun, callback) || len(invoke.Args) != 2 ||
		!loopStringArgumentR03(invoke.Args[0], owner.unit, key, value) || !loopStringArgumentR03(invoke.Args[1], owner.unit, key, value) {
		return nil
	}
	de := owner.unit.evidence(invoke)
	if de.End <= f.Evidence.Start || f.Evidence.End <= de.Start {
		return nil
	}
	last, ok := owner.decl.Body.List[1].(*ast.ReturnStmt)
	if !ok || len(last.Results) != 1 || !namedBuiltinR03(last.Results[0], "nil") {
		return nil
	}
	// All supplied-source references must be this one direct call. Aliases,
	// passing the function value or a second call cannot borrow one callback.
	uses := 0
	for _, unit := range x.units {
		ast.Inspect(unit.tree, func(n ast.Node) bool {
			id, ok := n.(*ast.Ident)
			if ok && id != owner.decl.Name && id.Name == owner.decl.Name.Name && (id.Obj == nil || id.Obj.Kind == ast.Fun) {
				uses++
			}
			return true
		})
	}
	if uses != 1 {
		return nil
	}
	var found *CallbackSDKBindingR03
	for _, caller := range x.allFunctions {
		if caller.decl.Body == nil || filepath.Dir(caller.unit.file.Path) != filepath.Dir(owner.unit.file.Path) {
			continue
		}
		ast.Inspect(caller.decl.Body, func(n ast.Node) bool {
			call, ok := n.(*ast.CallExpr)
			if !ok || call.Ellipsis.IsValid() || len(call.Args) != 2 {
				return true
			}
			name, ok := call.Fun.(*ast.Ident)
			if !ok || name.Name != owner.decl.Name.Name || name.Obj != nil && name.Obj.Kind != ast.Fun {
				return true
			}
			literal, ok := call.Args[1].(*ast.FuncLit)
			if !ok || !twoStringCallbackR03(literal.Type) || len(literal.Body.List) != 1 {
				return true
			}
			var ids []*ast.Ident
			for _, field := range literal.Type.Params.List {
				ids = append(ids, field.Names...)
			}
			if len(ids) != 2 || ids[0].Obj == nil || ids[1].Obj == nil {
				return true
			}
			ret, ok := literal.Body.List[0].(*ast.ReturnStmt)
			if !ok || len(ret.Results) != 1 {
				return true
			}
			write, ok := ret.Results[0].(*ast.CallExpr)
			if !ok || write.Ellipsis.IsValid() {
				return true
			}
			method := sdkCallName(write, caller.unit.imports)
			args := write.Args
			if method == "PutState" && len(args) == 3 {
				if _, ok := literalString(args[0]); !ok {
					return true
				}
				args = args[1:]
			} else if method != "PutStateFromKey" || len(args) != 2 {
				return true
			}
			if ref.Methods[method] == "" || !sameID211(args[0], ids[0]) || !sameID211(args[1], ids[1]) {
				return true
			}
			alias := write.Fun.(*ast.SelectorExpr).X.(*ast.SelectorExpr).X.(*ast.Ident).Name
			w := CallbackSDKBindingR03{Actor: "HOST_CALLBACK_SDK_BINDER", Policy: "sdk-callback-discard-binding/1.0",
				SourceDigest: s.Digest, SDKInterfaceSHA: ref.InterfaceSHA, SDKStatus: ref.Status,
				Helper: owner.decl.Name.Name, Callback: callback.Name, SDKAlias: alias, SDKMethod: method,
				Evidence: f.Evidence, Discard: owner.unit.evidence(discard), Caller: caller.unit.evidence(call), Write: caller.unit.evidence(write),
				References: []Evidence{owner.unit.evidence(owner.decl), caller.unit.evidence(literal)},
				Scope:      "One direct supplied same-directory plain-function call binds its literal two-string error callback to a canonical pinned SDK PutState/PutStateFromKey. The helper ranges over its string-slice input, explicitly discards each callback error and then returns nil on normal loop completion. Only this operation/error flow is established. Aliases, multiple call sites, forwarded callbacks, propagated errors, unsupported syntax and SDK replacements remain unknown. No source execution, caller reachability/termination, callback invocation count, actual SDK outcome, application/commit/rollback, arbitrary prose or tested-patch approval."}
			for _, e := range append([]Evidence{w.Evidence, w.Discard, w.Caller, w.Write}, w.References...) {
				if ValidateEvidence(s, e) != nil {
					return true
				}
			}
			w.ID = "cb_" + Hash(JSON(w))[:32]
			found = &w
			return true
		})
	}
	return found
}

func callbackWriteTargetsR03(w *CallbackSDKBindingR03) ([]string, []Evidence) {
	if w == nil {
		return nil, nil
	}
	names := []string{w.SDKMethod, w.SDKAlias + ".Instance." + w.SDKMethod, w.Callback, "SDK写入", "写入"}
	sort.Slice(names, func(i, j int) bool { return len(names[i]) > len(names[j]) })
	return names, []Evidence{w.Write}
}
