package audit

import (
	"fmt"
	"go/ast"
	"go/parser"
	"go/token"
	"strings"
)

const ClosedFlowPolicy211 = "closed-source-value-flow/1.0"

type ClosedFlowWitness211 struct {
	GlobalBinding219     *GlobalDeclarationBinding219 `json:"host_global_declaration_binding,omitempty"`
	ID                   string                       `json:"fact_id"`
	Actor                string                       `json:"actor"`
	Policy               string                       `json:"policy"`
	SourceDigest         string                       `json:"source_digest"`
	BusinessPolicyDigest string                       `json:"business_policy_digest"`
	SDKStatus            string                       `json:"sdk_reference_status"`
	SDKVersion           string                       `json:"declared_sdk_version,omitempty"`
	SDKInterfaceSHA      string                       `json:"sdk_reference_sha256,omitempty"`
	Kind                 string                       `json:"kind"`
	Function             string                       `json:"function"`
	Parameter            string                       `json:"parameter"`
	Symbol               string                       `json:"package_map,omitempty"`
	Key                  string                       `json:"map_key,omitempty"`
	Evidence             Evidence                     `json:"evidence"`
	References           []Evidence                   `json:"source_references"`
	Scope                string                       `json:"scope"`
}
type ClosedFlowAnalysis211 struct {
	index                *flowIndex211
	Status               string                 `json:"status"`
	Scope                string                 `json:"scope"`
	Policy               string                 `json:"policy"`
	SourceDigest         string                 `json:"source_digest"`
	BusinessPolicyDigest string                 `json:"business_policy_digest"`
	Witnesses            []ClosedFlowWitness211 `json:"witnesses"`
}
type flowIndex211 struct {
	strictBindings bool
	units          []*factUnit
	functions      map[string][]factFunction
	ordered        []factFunction
	allFunctions   []factFunction
	writes         map[string]bool
	names          map[string]int
	globals        map[string][]*ast.Ident
	unsafe         bool
}

func stringParameter211(fn *ast.FuncDecl) (*ast.Ident, bool) {
	if fn.Recv != nil || fn.Body == nil || fn.Type.TypeParams != nil || fn.Type.Params == nil || len(fn.Type.Params.List) != 1 {
		return nil, false
	}
	f := fn.Type.Params.List[0]
	typ, ok := f.Type.(*ast.Ident)
	if !ok || typ.Name != "string" || typ.Obj != nil || len(f.Names) != 1 || f.Names[0].Obj == nil {
		return nil, false
	}
	return f.Names[0], true
}
func stringResult211(fn *ast.FuncDecl) bool {
	if fn.Type.Results == nil || len(fn.Type.Results.List) != 1 {
		return false
	}
	f := fn.Type.Results.List[0]
	typ, ok := f.Type.(*ast.Ident)
	return ok && typ.Name == "string" && typ.Obj == nil && len(f.Names) == 0
}
func sameID211(expr ast.Expr, id *ast.Ident) bool {
	v, ok := expr.(*ast.Ident)
	return ok && v.Name == id.Name && v.Obj == id.Obj
}
func packageCall211(call *ast.CallExpr, u *factUnit, path, name string) bool {
	sel, ok := call.Fun.(*ast.SelectorExpr)
	if !ok || sel.Sel.Name != name {
		return false
	}
	pkg, ok := sel.X.(*ast.Ident)
	return ok && pkg.Obj == nil && u.imports[pkg.Name] == path
}
func returnParameter211(stmt ast.Stmt, id *ast.Ident) bool {
	r, ok := stmt.(*ast.ReturnStmt)
	return ok && len(r.Results) == 1 && sameID211(r.Results[0], id)
}

func indexFlows211(s Snapshot) *flowIndex211 {
	x := &flowIndex211{strictBindings: !s.legacyClosedBindings212, functions: map[string][]factFunction{}, globals: map[string][]*ast.Ident{}, writes: map[string]bool{}, names: map[string]int{}}
	pkg := ""
	bytes := 0
	for _, file := range s.Manifest.Files {
		if !strings.HasSuffix(file.Path, ".go") {
			continue
		}
		bytes += len(file.Data)
		if bytes > 256*1024 || len(x.units) >= 64 {
			return nil
		}
		fs := token.NewFileSet()
		tree, e := parser.ParseFile(fs, file.Path, file.Data, 0)
		if e != nil {
			return nil
		}
		if pkg != "" && pkg != tree.Name.Name {
			return nil
		}
		pkg = tree.Name.Name
		u := &factUnit{file, tree, fs, factImports(tree)}
		x.units = append(x.units, u)
		for alias, path := range u.imports {
			if alias == "." || alias == "_" || alias == "string" || alias == "byte" || alias == "nil" || path == "unsafe" || path == "reflect" {
				x.unsafe = true
			}
		}
		ast.Inspect(tree, func(n ast.Node) bool {
			if _, ok := n.(*ast.GoStmt); ok {
				x.unsafe = true
			}
			if sel, ok := n.(*ast.SelectorExpr); ok {
				if id, ok := sel.X.(*ast.Ident); ok && id.Obj == nil && u.imports[id.Name] == "log" && sel.Sel.Name != "Print" && sel.Sel.Name != "Println" && sel.Sel.Name != "Printf" {
					x.unsafe = true
				}
			}
			return true
		})
		for _, decl := range tree.Decls {
			if fn, ok := decl.(*ast.FuncDecl); ok {
				if fn.Body == nil {
					return nil
				}
				x.allFunctions = append(x.allFunctions, factFunction{u, fn})
			}
			if fn, ok := decl.(*ast.FuncDecl); ok && fn.Recv == nil {
				x.names[fn.Name.Name]++
				x.functions[fn.Name.Name] = append(x.functions[fn.Name.Name], factFunction{u, fn})
				x.ordered = append(x.ordered, factFunction{u, fn})
			}
			if gen, ok := decl.(*ast.GenDecl); ok && gen.Tok == token.VAR {
				for _, spec := range gen.Specs {
					if v, ok := spec.(*ast.ValueSpec); ok {
						for _, id := range v.Names {
							x.globals[id.Name] = append(x.globals[id.Name], id)
						}
					}
				}
			}
			if gen, ok := decl.(*ast.GenDecl); ok {
				for _, spec := range gen.Specs {
					switch v := spec.(type) {
					case *ast.ValueSpec:
						for _, id := range v.Names {
							x.names[id.Name]++
						}
					case *ast.TypeSpec:
						x.names[v.Name.Name]++
					}
				}
			}
		}
	}
	if len(x.allFunctions) > 128 {
		return nil
	}
	for name, count := range x.names {
		if count > 1 || name == "string" || name == "byte" || name == "nil" || name == "true" || name == "false" {
			x.unsafe = true
		}
	}
	if x.unsafe {
		return nil
	}
	for pass := 0; pass < len(x.ordered); pass++ {
		changed := false
		for _, fn := range x.ordered {
			if x.writes[fn.decl.Name.Name] {
				continue
			}
			has := false
			ast.Inspect(fn.decl.Body, func(n ast.Node) bool {
				if _, ok := n.(*ast.FuncLit); ok {
					return false
				}
				call, ok := n.(*ast.CallExpr)
				if !ok {
					return true
				}
				has = has || stateWriteName(sdkCallName(call, fn.unit.imports))
				if name, ok := call.Fun.(*ast.Ident); ok && (name.Obj == nil || name.Obj.Kind == ast.Fun) && len(x.functions[name.Name]) == 1 {
					has = has || x.writes[name.Name]
				}
				return true
			})
			if has {
				x.writes[fn.decl.Name.Name] = true
				changed = true
			}
		}
		if !changed {
			break
		}
	}
	return x
}

func durableCaller211(f factFunction, helper string, strict bool) (*ast.Ident, *ast.Ident, bool) {
	fn, u := f.decl, f.unit
	param, ok := stringParameter211(fn)
	if !ok || len(fn.Body.List) != 3 {
		return nil, nil, false
	}
	a, ok := fn.Body.List[0].(*ast.AssignStmt)
	if !ok || a.Tok != token.DEFINE || len(a.Lhs) != 1 || len(a.Rhs) != 1 {
		return nil, nil, false
	}
	value, ok := a.Lhs[0].(*ast.Ident)
	if !ok {
		return nil, nil, false
	}
	call, ok := a.Rhs[0].(*ast.CallExpr)
	if !ok || len(call.Args) != 1 || !sameID211(call.Args[0], param) {
		return nil, nil, false
	}
	name, ok := call.Fun.(*ast.Ident)
	if !ok || name.Name != helper || name.Obj != nil && name.Obj.Kind != ast.Fun {
		return nil, nil, false
	}
	guard, ok := fn.Body.List[1].(*ast.IfStmt)
	if !ok {
		return nil, nil, false
	}
	init, ok := guard.Init.(*ast.AssignStmt)
	if !ok || len(init.Lhs) != 1 || len(init.Rhs) != 1 {
		return nil, nil, false
	}
	errID, ok := init.Lhs[0].(*ast.Ident)
	if !ok || !errorReject(guard, errID, u.imports) {
		return nil, nil, false
	}
	if strict && !durableCallerBindings212(f, param, value, a, guard, init, errID) {
		return nil, nil, false
	}
	write, ok := init.Rhs[0].(*ast.CallExpr)
	if !ok || sdkCallName(write, u.imports) != "PutState" || len(write.Args) != 3 || !sameID211(write.Args[2], value) {
		return nil, nil, false
	}
	for _, arg := range write.Args[:2] {
		if _, ok := literalString(arg); !ok {
			return nil, nil, false
		}
	}
	ret, ok := fn.Body.List[2].(*ast.ReturnStmt)
	if !ok || len(ret.Results) != 1 {
		return nil, nil, false
	}
	success, ok := ret.Results[0].(*ast.CallExpr)
	if !ok || len(success.Args) != 1 || !packageCall211(success, u, "chainmaker.org/chainmaker/contract-sdk-go/v2/sdk", "Success") {
		return nil, nil, false
	}
	conversion, ok := success.Args[0].(*ast.CallExpr)
	if !ok || len(conversion.Args) != 1 || !sameID211(conversion.Args[0], value) {
		return nil, nil, false
	}
	arr, ok := conversion.Fun.(*ast.ArrayType)
	if !ok || arr.Len != nil {
		return nil, nil, false
	}
	elt, ok := arr.Elt.(*ast.Ident)
	if !ok || elt.Name != "byte" || elt.Obj != nil {
		return nil, nil, false
	}
	return name, param, true
}

func globalMap211(x *flowIndex211, helper factFunction) (string, string, Evidence, []Evidence, bool) {
	return globalMapStatements211(x, helper, 0, nil)
}
func globalMapStatements211(x *flowIndex211, helper factFunction, offset int, extra []*ast.Ident) (string, string, Evidence, []Evidence, bool) {
	fn, u := helper.decl, helper.unit
	param, ok := stringParameter211(fn)
	if !ok || !stringResult211(fn) || offset < 0 || offset > 1 || len(fn.Body.List) != 2+offset || ast.IsExported(fn.Name.Name) {
		return "", "", Evidence{}, nil, false
	}
	a, ok := fn.Body.List[offset].(*ast.AssignStmt)
	if !ok || a.Tok != token.ASSIGN || len(a.Lhs) != 1 || len(a.Rhs) != 1 || !sameID211(a.Rhs[0], param) {
		return "", "", Evidence{}, nil, false
	}
	slot, ok := a.Lhs[0].(*ast.IndexExpr)
	if !ok {
		return "", "", Evidence{}, nil, false
	}
	name, ok := slot.X.(*ast.Ident)
	if !ok || ast.IsExported(name.Name) || len(x.globals[name.Name]) != 1 {
		return "", "", Evidence{}, nil, false
	}
	definition := x.globals[name.Name][0]
	if name.Obj != nil && name.Obj != definition.Obj {
		return "", "", Evidence{}, nil, false
	}
	key, ok := literalString(slot.Index)
	if !ok {
		return "", "", Evidence{}, nil, false
	}
	spec, ok := definition.Obj.Decl.(*ast.ValueSpec)
	if !ok || len(spec.Names) != 1 || len(spec.Values) != 1 {
		return "", "", Evidence{}, nil, false
	}
	initial, ok := spec.Values[0].(*ast.CompositeLit)
	if !ok || len(initial.Elts) != 0 {
		return "", "", Evidence{}, nil, false
	}
	typ, ok := initial.Type.(*ast.MapType)
	if !ok {
		return "", "", Evidence{}, nil, false
	}
	for _, expr := range []ast.Expr{typ.Key, typ.Value} {
		id, ok := expr.(*ast.Ident)
		if !ok || id.Name != "string" || id.Obj != nil {
			return "", "", Evidence{}, nil, false
		}
	}
	ret, ok := fn.Body.List[1+offset].(*ast.ReturnStmt)
	if !ok || len(ret.Results) != 1 {
		return "", "", Evidence{}, nil, false
	}
	read, ok := ret.Results[0].(*ast.IndexExpr)
	if !ok {
		return "", "", Evidence{}, nil, false
	}
	readName, ok := read.X.(*ast.Ident)
	other, kok := literalString(read.Index)
	if !ok || readName.Name != name.Name || readName.Obj != name.Obj || !kok || other != key {
		return "", "", Evidence{}, nil, false
	}
	allowed := map[*ast.Ident]bool{definition: true, name: true, readName: true, fn.Name: true}
	for _, id := range extra {
		allowed[id] = true
	}
	refs := []Evidence{u.evidence(fn)}
	callers := 0
	for _, caller := range x.ordered {
		if id, _, ok := durableCaller211(caller, fn.Name.Name, x.strictBindings); ok {
			allowed[id] = true
			refs = append(refs, caller.unit.evidence(caller.decl))
			callers++
		}
	}
	if callers == 0 {
		return "", "", Evidence{}, nil, false
	}
	safe := true
	for _, unit := range x.units {
		ast.Inspect(unit.tree, func(n ast.Node) bool {
			id, ok := n.(*ast.Ident)
			if !ok || allowed[id] {
				return true
			}
			if id.Name == name.Name && (id.Obj == nil || id.Obj == definition.Obj) {
				safe = false
			}
			if id.Name == fn.Name.Name && (id.Obj == nil || id.Obj == fn.Name.Obj) {
				safe = false
			}
			return true
		})
	}
	if !safe {
		return "", "", Evidence{}, nil, false
	}
	for _, unit := range x.units {
		if definition.Pos() >= unit.tree.Pos() && definition.End() <= unit.tree.End() && unit.tree.Scope.Objects[name.Name] == definition.Obj {
			refs = append(refs, unit.evidence(spec))
			break
		}
	}
	return name.Name, key, u.evidence(a), refs, true
}

func diagnosticSource211(expr ast.Expr, u *factUnit) (string, bool) {
	return diagnosticSourceDepth211(expr, u, 0)
}
func diagnosticSourceDepth211(expr ast.Expr, u *factUnit, depth int) (string, bool) {
	if depth > 4 {
		return "", false
	}
	c, ok := expr.(*ast.CallExpr)
	if !ok {
		return "", false
	}
	if packageCall211(c, u, "strings", "TrimSpace") && len(c.Args) == 1 {
		return diagnosticSourceDepth211(c.Args[0], u, depth+1)
	}
	if packageCall211(c, u, "os", "Getenv") && len(c.Args) == 1 {
		_, ok := literalString(c.Args[0])
		return "diagnostic_environment_only", ok
	}
	if packageCall211(c, u, "strconv", "FormatInt") && len(c.Args) == 2 {
		base, ok := numericLiteral(c.Args[1])
		if !ok || base != 10 {
			return "", false
		}
		nano, ok := c.Args[0].(*ast.CallExpr)
		if !ok || len(nano.Args) != 0 {
			return "", false
		}
		sel, ok := nano.Fun.(*ast.SelectorExpr)
		if !ok || sel.Sel.Name != "UnixNano" {
			return "", false
		}
		now, ok := sel.X.(*ast.CallExpr)
		return "diagnostic_clock_only", ok && len(now.Args) == 0 && packageCall211(now, u, "time", "Now")
	}
	return "", false
}

func diagnosticHelper211(f factFunction, strict bool) (string, Evidence, []Evidence, bool) {
	fn, u := f.decl, f.unit
	param, ok := stringParameter211(fn)
	if !ok || !stringResult211(fn) || len(fn.Body.List) < 2 || len(fn.Body.List) > 3 || !returnParameter211(fn.Body.List[len(fn.Body.List)-1], param) {
		return "", Evidence{}, nil, false
	}
	if strict && !closedCallShape212(fn) {
		return "", Evidence{}, nil, false
	}
	var source ast.Expr
	var value *ast.Ident
	at := 0
	if len(fn.Body.List) == 3 {
		a, ok := fn.Body.List[0].(*ast.AssignStmt)
		if !ok || a.Tok != token.DEFINE || len(a.Lhs) != 1 || len(a.Rhs) != 1 {
			return "", Evidence{}, nil, false
		}
		value, ok = a.Lhs[0].(*ast.Ident)
		if !ok {
			return "", Evidence{}, nil, false
		}
		if strict && !newLocalBinding212(value, a, param) {
			return "", Evidence{}, nil, false
		}
		source = a.Rhs[0]
		at = 1
	}
	stmt, ok := fn.Body.List[at].(*ast.ExprStmt)
	if !ok {
		return "", Evidence{}, nil, false
	}
	log, ok := stmt.X.(*ast.CallExpr)
	if !ok || len(log.Args) != 1 || !packageCall211(log, u, "log", "Print") && !packageCall211(log, u, "log", "Println") {
		return "", Evidence{}, nil, false
	}
	if value != nil {
		if !sameID211(log.Args[0], value) {
			return "", Evidence{}, nil, false
		}
	} else {
		source = log.Args[0]
	}
	kind, ok := diagnosticSource211(source, u)
	if !ok {
		return "", Evidence{}, nil, false
	}
	return kind, u.evidence(source), []Evidence{u.evidence(fn)}, true
}

func buildClosedFlows211(s Snapshot) *ClosedFlowAnalysis211 {
	out := &ClosedFlowAnalysis211{Policy: closedFlowPolicy212(s), SourceDigest: s.Digest, BusinessPolicyDigest: Hash(JSON(s.Policy)), Witnesses: []ClosedFlowWitness211{}, Status: "UNSUPPORTED_SOURCE_OR_CLOSED_GRAMMAR_BUDGET", Scope: "Bounded supplied-source analysis: at most64 Go files/256KiB/128 functions, closed shapes only. Absence of a witness is unknown, not a vulnerability or safety verdict."}
	if s.sourceFixes217 && !sourceFixPins217(s) {
		return out
	}
	x := indexFlows211(s)
	if x == nil {
		return out
	}
	out.index = x
	out.Status = "BOUNDED_SOURCE_ANALYSIS_ONLY"
	ref := sdkReference(s)
	for _, unit := range x.units {
		for _, decl := range unit.tree.Decls {
			fn, ok := decl.(*ast.FuncDecl)
			if !ok || len(x.functions[fn.Name.Name]) != 1 {
				continue
			}
			f := factFunction{unit, fn}
			param, ok := stringParameter211(fn)
			if !ok {
				continue
			}
			kind, e, refs, valid := diagnosticHelper211(f, x.strictBindings)
			symbol, key := "", ""
			if !valid {
				if ref.Status != "DECLARED_VERSION_MATCH" && ref.Status != "REFERENCE_ONLY_UNDECLARED_SDK" {
					continue
				}
				symbol, key, e, refs, valid = globalMap211(x, f)
				kind = "current_input_map_overwrite"
				if !valid && s.sourceFixes217 {
					symbol, key, e, refs, valid = globalMapDelete217(x, f)
					kind = "current_input_map_delete_overwrite"
				}
			}
			if !valid {
				continue
			}
			w := ClosedFlowWitness211{Actor: "HOST_CLOSED_FLOW_VERIFIER", Policy: out.Policy, SourceDigest: s.Digest, BusinessPolicyDigest: out.BusinessPolicyDigest, Kind: kind, Function: fn.Name.Name, Parameter: param.Name, Symbol: symbol, Key: key, Evidence: e, References: refs, Scope: "Bounded sequential supplied-source value flow only. Canonical imports and local diagnostic logging; no source logger redirection, aliases/escapes or goroutines. Checked syntactic durable caller required for map flow. Not execution, deployed SDK behavior, concurrency safety, commitment, rollback or whole-contract/fix approval."}
			w.SDKStatus, w.SDKVersion, w.SDKInterfaceSHA = ref.Status, ref.DeclaredVersion, ref.InterfaceSHA
			w.ID = "vf_" + Hash(JSON(w))[:32]
			out.Witnesses = append(out.Witnesses, w)
		}
	}
	return out
}

func closedFlowFor211(s Snapshot, f Finding) *ClosedFlowWitness211 {
	if !s.closedFlows211 || ValidateEvidence(s, f.Evidence) != nil {
		return nil
	}
	if s.sourceFixes217 && !sourceFixPins217(s) {
		return nil
	}
	if s.claimComposition219 && Hash(JSON(s.Manifest)) != s.Digest {
		return nil
	}
	if w := uninvokedCallbackFlowR02(s, f); w != nil {
		return w
	}
	a := s.closedFlowAnalysis211
	if a == nil {
		a = buildClosedFlows211(s)
	}
	if a.Policy != closedFlowPolicy212(s) || a.SourceDigest != s.Digest || a.BusinessPolicyDigest != Hash(JSON(s.Policy)) {
		return nil
	}
	ref := sdkReference(s)
	for _, w := range a.Witnesses {
		if w.Kind == "current_input_map_delete_overwrite" && (!s.sourceFixes217 || a.Policy != ClosedFlowPolicy217) {
			continue
		}
		category := "CM-G03"
		if w.Kind == "diagnostic_clock_only" {
			category = "CM-G01"
		} else if w.Kind == "diagnostic_environment_only" {
			category = "CM-G02"
		} else if !closedMapKind217(w.Kind) {
			continue
		}
		if f.Category != category {
			continue
		}
		if w.SDKStatus != ref.Status || w.SDKVersion != ref.DeclaredVersion || w.SDKInterfaceSHA != ref.InterfaceSHA || closedMapKind217(w.Kind) && ref.Status != "DECLARED_VERSION_MATCH" && ref.Status != "REFERENCE_ONLY_UNDECLARED_SDK" {
			continue
		}
		original := w
		original.ID = ""
		if w.ID != "vf_"+Hash(JSON(original))[:32] || w.Policy != a.Policy || w.Actor != "HOST_CLOSED_FLOW_VERIFIER" || w.SourceDigest != s.Digest || w.BusinessPolicyDigest != a.BusinessPolicyDigest || ValidateEvidence(s, w.Evidence) != nil {
			continue
		}
		matched, valid := false, true
		for _, e := range w.References {
			valid = valid && ValidateEvidence(s, e) == nil
			matched = matched || e.File == f.Evidence.File && e.Start <= f.Evidence.Start && f.Evidence.End <= e.End
		}
		if matched && valid {
			copy := w
			copy.References = append([]Evidence(nil), w.References...)
			return &copy
		}
		if valid {
			if bound := globalDeclarationFlow219(s, a, f, w); bound != nil {
				return bound
			}
		}
	}
	return nil
}

func applyClosedFlow211(c *CandidateRecord, w *ClosedFlowWitness211) {
	if c.InitialChecks == nil {
		c.InitialChecks = append([]string(nil), c.Checks...)
	}
	c.ClosedFlowChecks211 = append([]string(nil), c.Checks...)
	c.Checks = []string{}
	c.Disposition = "withdraw"
	c.ClosedFlow211 = w
	fact := fmt.Sprintf("程序以固定源码%s及策略%s核验函数%s的受支持顺序值流（%s，%s）。本候选的值仅用于本地诊断，或在已检查的持久化调用前由当前参数覆盖再读取；未建立所报类别的历史/外部值影响。适用范围：%s", w.SourceDigest, w.BusinessPolicyDigest, w.Function, w.Kind, w.ID, w.Scope)
	c.HostDecision = &HostDecisionWitness{Actor: w.Actor, Policy: w.Policy, SourceDigest: w.SourceDigest, Decision: "withdraw", Fact: fact, Evidence: w.Evidence}
	if w.Policy == uninvokedCallbackPolicyR02 {
		fact = fmt.Sprintf("程序以固定源码%s及策略%s核验直接传入函数%s的闭包：函数参数%s在该函数体（含嵌套闭包）没有任何引用，因此该次调用不会调用或转交此闭包。所报环境/时钟调用仅出现在此闭包体内，创建闭包本身不执行该调用（%s）。只撤销此来源候选，不证明其他副作用、SDK结果或整个合约安全。适用范围：%s", w.SourceDigest, w.BusinessPolicyDigest, w.Function, w.Parameter, w.ID, w.Scope)
		c.HostDecision.Fact = fact
	}
	c.Basis = fact
}

func skipClosedFlowReview211(s *unifiedSession) bool {
	if !s.source.closedFlows211 || len(s.r.Quality.Candidates) == 0 || len(s.r.Quality.BusinessChecks) > 0 || len(s.r.Quality.TransferTopics) > 0 || len(s.r.Quality.SourceReturns) > 0 {
		return false
	}
	witnesses := make([]*ClosedFlowWitness211, len(s.r.Quality.Candidates))
	for i, c := range s.r.Quality.Candidates {
		witnesses[i] = closedFlowFor211(s.source, c.Draft)
		if witnesses[i] == nil {
			return false
		}
	}
	for i, w := range witnesses {
		applyClosedFlow211(&s.r.Quality.Candidates[i], w)
	}
	s.r.Findings = []Finding{}
	s.r.Diagnostics = append(s.r.Diagnostics, Diagnostic{"review", "CLOSED_FLOW_REVIEW_NOT_REQUESTED", "所有基础候选均有固定源码的有限值流撤回证据，无其他复核义务；原始AI提议保留，未授予语义或修复验证通过。"})
	return true
}
