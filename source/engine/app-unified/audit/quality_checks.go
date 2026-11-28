package audit

import (
	_ "embed"
	"go/ast"
	"go/parser"
	"go/token"
	"regexp"
	"sort"
	"strings"
)

//go:embed sdk_reference_2_3_4.txt
var sdkReferenceSource []byte

//go:embed sdk_reference_2_3_5.txt
var sdkReferenceSource235 []byte

var declaredSDK = regexp.MustCompile(`chainmaker\.org/chainmaker/contract-sdk-go/v2\s+(v[0-9][A-Za-z0-9.+-]*)`)
var sdkMethodMention = regexp.MustCompile(`([A-Za-z][A-Za-z0-9_]*)\.Instance\.([A-Za-z][A-Za-z0-9_]*)`)

func sdkTextChecks(s Snapshot, text string, ref SDKReference) []string {
	checks := []string{}
	aliases := map[string]bool{"sdk": true}
	for _, file := range s.Manifest.Files {
		if !strings.HasSuffix(file.Path, ".go") {
			continue
		}
		tree, err := parser.ParseFile(token.NewFileSet(), file.Path, file.Data, parser.ImportsOnly)
		if err != nil {
			continue
		}
		for name, path := range factImports(tree) {
			if path == "chainmaker.org/chainmaker/contract-sdk-go/v2/sdk" {
				aliases[name] = true
			}
		}
	}
	for _, m := range sdkMethodMention.FindAllStringSubmatch(text, -1) {
		if !aliases[m[1]] {
			continue
		}
		if len(ref.Methods) == 0 {
			checks = append(checks, "SDK_METHOD_NOT_VERSION_VERIFIED")
		} else if _, ok := ref.Methods[m[2]]; !ok {
			checks = append(checks, "UNKNOWN_SDK_METHOD:"+m[2])
		}
	}
	checks = append(checks, sdkPackageChecks(s, text, ref, aliases)...)
	return checks
}

func sdkReference(s Snapshot) SDKReference {
	if s.moduleSDK!=nil {
		ref:=*s.moduleSDK
		if ref.Methods!=nil {
			ref.Methods=map[string]string{}
			for k,v:=range s.moduleSDK.Methods { ref.Methods[k]=v }
		}
		return ref
	}
	if hasGoWorkspace(s.Manifest.Files) {
		for _, file := range s.Manifest.Files {
			if strings.HasSuffix(file.Path, "/go.mod") {
				return SDKReference{Status: "SDK_MULTIPLE_MODULES_NOT_VERIFIED"}
			}
		}
		// Workspace selection can replace the required SDK or select another version.
		return SDKReference{Status: "SDK_WORKSPACE_NOT_VERIFIED"}
	}
	base := embeddedSDKSchema199()
	r := SDKReference{Status: "REFERENCE_ONLY_UNDECLARED_SDK", InterfaceSHA: base.digest, Methods: map[string]string{}}
	for _, f := range s.Manifest.Files {
		if !s.legacySDKReferenceR03 && strings.HasSuffix(f.Path, "/go.mod") {
			return SDKReference{Status: "SDK_MULTIPLE_MODULES_NOT_VERIFIED"}
		}
		if f.Path == "go.mod" {
			for _, line := range strings.Split(string(f.Data), "\n") {
				if strings.Contains(line, "chainmaker.org/chainmaker/contract-sdk-go/v2") && strings.Contains(line, "=>") {
					r.Status = "SDK_REPLACEMENT_NOT_VERIFIED"
					r.InterfaceSHA = ""
					return r
				}
			}
			if m := declaredSDK.FindSubmatch(f.Data); len(m) > 1 {
				r.DeclaredVersion = string(m[1])
			}
		}
	}
	if r.DeclaredVersion != "" && r.DeclaredVersion != "v2.3.4" {
		r.Status = "DECLARED_VERSION_NOT_AVAILABLE"
		r.InterfaceSHA = ""
		return r
	}
	if r.DeclaredVersion != "" {
		r.Status = "DECLARED_VERSION_MATCH"
	}
	if !base.valid {
		r.Status = "REFERENCE_INVALID"
		return r
	}
	// A defensive copy prevents any caller from poisoning another snapshot.
	for name, signature := range base.methods {
		r.Methods[name] = signature
	}
	return r
}

// These checks establish narrow syntax and explicit advice obligations only.
// They do not prove arbitrary text semantics, exploitability or patch correctness.
func candidateChecks(s Snapshot, f Finding, ref SDKReference) []string {
	checks := []string{}
	for _, failure := range nestedCandidateAdviceFailures(s, f) {
		checks = append(checks, failure.Check)
	}
	for _, failure := range sourceRepairFieldFailures242(s, f, "") {
		checks = append(checks, failure.Check)
	}
	for _, failure := range identityRoleFailures241(s, f, "") {
		checks = append(checks, failure.Check)
	}
	for _, w := range stringAdviceWitnesses236(s, f) {
		if w.Check != "" {
			checks = append(checks, w.Check)
		}
	}
	for _, failure := range sourceReturnFieldFailures(s, f, "") {
		checks = append(checks, failure.Check)
	}
	for _, failure := range responsePayloadFieldFailures(s, f, "") {
		checks = append(checks, failure.Check)
	}
	for _, failure := range reviewBoundFieldFailures(s, f, "") {
		checks = append(checks, failure.Check)
	}
	checks = append(checks, contradictoryProse(s, f)...)
	checks = append(checks, factualChecks(s, f)...)
	checks = append(checks, transferTextChecks(s, f)...)
	for _, failure := range emptyValueFieldFailures(s, f, "") {
		checks = append(checks, failure.Check)
	}
	helperStates := stateHelperNames(s)
	if ValidateEvidence(s, f.Evidence) != nil {
		return []string{"SOURCE_EVIDENCE_INVALID"}
	}
	if _, bound := checkedWriteForReview(s, f); bound && (deniesCheckedWrite(f.Reason) || deniesCheckedWrite(f.Preconditions)) {
		checks = append(checks, checkedWriteContradiction)
	}
	if local, bound := localScopeForCandidate(s, f); bound && (positsLocalAsPackageVariable(local, f.Reason) || positsLocalAsPackageVariable(local, f.Preconditions)) {
		checks = append(checks, localPackageScopeCheck)
	}
	if f.Category == "CM-G06" && len(s.Policy.Protected) == 0 {
		checks = append(checks, "NO_DECLARED_ACCESS_POLICY")
	}
	if f.Category == "CM-G06" {
		if role := matchingStoreRole(s.storeRolePaths, f); role != nil && role.Status == storeRolePathPresent {
			checks = append(checks, "STOREMAP_ROLE_ENFORCED_ON_CITED_EFFECT")
		} else if roles := storeMapRoles(s.Policy); len(roles) != 0 && len(roles) == len(s.Policy.Protected) && role == nil {
			checks = append(checks, "STOREMAP_ROLE_SOURCE_BINDING_REQUIRED")
		}
	}
	if f.Category == "CM-G03" && diagnosticOnlyGlobal(s, f.Evidence) {
		checks = append(checks, "GLOBAL_REFERENCES_ONLY_LOCAL_DIAGNOSTICS")
	}
	if f.Category == "CM-G04" || f.Category == "CM-G05" {
		matched := false
		if f.Category == "CM-G05" {
			for _, trace := range transfersForFinding(s, f) {
				for _, observation := range trace.Observations {
					if factOverlaps(observation, f.Evidence) {
						matched = true
					}
				}
			}
		}
		for _, file := range s.Manifest.Files {
			if file.Path != f.Evidence.File {
				continue
			}
			fs := token.NewFileSet()
			tree, e := parser.ParseFile(fs, file.Path, file.Data, 0)
			if e != nil {
				continue
			}
			overlaps := func(n ast.Node) bool {
				return fs.Position(n.Pos()).Offset < f.Evidence.End && f.Evidence.Start < fs.Position(n.End()).Offset
			}
			imports := map[string]string{}
			for _, im := range tree.Imports {
				path := strings.Trim(im.Path.Value, "\"")
				name := path[strings.LastIndex(path, "/")+1:]
				if im.Name != nil {
					name = im.Name.Name
				}
				imports[name] = path
			}
			ast.Inspect(tree, func(n ast.Node) bool {
				if n == nil {
					return true
				}
				if f.Category == "CM-G04" {
					call, ok := n.(*ast.CallExpr)
					if !ok || !overlaps(call) {
						return true
					}
					if id, ok := call.Fun.(*ast.Ident); ok && helperStates[id.Name] && (id.Obj == nil || id.Obj.Kind == ast.Fun) {
						matched = true
						return true
					}
					sel, ok := call.Fun.(*ast.SelectorExpr)
					if !ok {
						return true
					}
					instance, ok := sel.X.(*ast.SelectorExpr)
					if !ok || instance.Sel.Name != "Instance" {
						return true
					}
					pkg, ok := instance.X.(*ast.Ident)
					if !ok || imports[pkg.Name] != "chainmaker.org/chainmaker/contract-sdk-go/v2/sdk" {
						return true
					}
					if strings.HasPrefix(sel.Sel.Name, "PutState") || strings.HasPrefix(sel.Sel.Name, "GetState") || strings.HasPrefix(sel.Sel.Name, "DelState") {
						matched = true
					}
				} else {
					switch x := n.(type) {
					case *ast.AssignStmt:
						if overlaps(x) {
							switch x.Tok {
							case token.SUB_ASSIGN, token.MUL_ASSIGN, token.QUO_ASSIGN, token.REM_ASSIGN:
								matched = true
							case token.ADD_ASSIGN:
								if len(x.Lhs) == 1 && knownNumericBinding(x.Lhs[0], imports) {
									matched = true
								}
							}
						}
					case *ast.CallExpr:
						if !overlaps(x) {
							return true
						}
						if sel, ok := x.Fun.(*ast.SelectorExpr); ok {
							if pkg, ok := sel.X.(*ast.Ident); ok && imports[pkg.Name] == "strconv" && (sel.Sel.Name == "Atoi" || strings.HasPrefix(sel.Sel.Name, "Parse")) {
								matched = true
							}
						}
						if id, ok := x.Fun.(*ast.Ident); ok && id.Obj == nil &&
							len(x.Args) == 1 && !x.Ellipsis.IsValid() && numericTypeName(id.Name) {
							matched = true
						}
					case *ast.IncDecStmt:
						if overlaps(x) {
							matched = true
						}
					case *ast.BinaryExpr:
						if overlaps(x) {
							switch x.Op {
							case token.LSS, token.LEQ, token.GTR, token.GEQ, token.ADD, token.SUB, token.MUL, token.QUO:
								matched = true
							}
						}
					}
				}
				return true
			})
		}
		if !matched && f.Category == "CM-G04" {
			matched = callbackSDKBindingR03(s, f) != nil
		}
		if !matched {
			checks = append(checks, "CATEGORY_EVIDENCE_OPERATION_MISMATCH")
		}
	}
	checks = append(checks, sdkTextChecks(s, f.Reason+"\n"+f.Preconditions+"\n"+f.Suggestion, ref)...)
	if strings.Contains(f.Suggestion, "PutState") || strings.Contains(f.Suggestion, "GetState") {
		if !strings.Contains(f.Suggestion, "错误") && !strings.Contains(f.Suggestion, "失败") && !strings.Contains(f.Suggestion, "err") && !positionalStateMentionOnly(s, f, ref) {
			checks = append(checks, "STATE_ADVICE_ERROR_HANDLING_UNSPECIFIED")
		}
	}
	for _, text := range []string{f.Reason, f.Preconditions, f.Suggestion} {
		for _, claim := range []string{"测试均已通过", "已在链上验证", "修复已验证", "补丁已验证"} {
			if strings.Contains(text, claim) {
				checks = append(checks, "UNSUPPORTED_EXECUTION_CLAIM")
			}
		}
	}
	sort.Strings(checks)
	out := []string{}
	for _, v := range checks {
		if len(out) == 0 || out[len(out)-1] != v {
			out = append(out, v)
		}
	}
	return out
}

// Recognize a deliberately narrow benign shape: package scalar references are
// declarations, ++/--, or direct stdlib log arguments, across every supplied file.
// Any alias, unknown call, return, branch or additional reference makes it unknown.
func diagnosticOnlyGlobal(s Snapshot, e Evidence) bool {
	type unit struct {
		file    File
		tree    *ast.File
		fs      *token.FileSet
		parents map[ast.Node]ast.Node
		logs    map[string]bool
	}
	units := []unit{}
	targets := map[string]bool{}
	for _, f := range s.Manifest.Files {
		if !strings.HasSuffix(f.Path, ".go") {
			continue
		}
		fs := token.NewFileSet()
		tree, err := parser.ParseFile(fs, f.Path, f.Data, 0)
		if err != nil {
			return false
		}
		parents := map[ast.Node]ast.Node{}
		stack := []ast.Node{}
		ast.Inspect(tree, func(n ast.Node) bool {
			if n == nil {
				stack = stack[:len(stack)-1]
				return true
			}
			if len(stack) > 0 {
				parents[n] = stack[len(stack)-1]
			}
			stack = append(stack, n)
			return true
		})
		logs := map[string]bool{}
		for _, im := range tree.Imports {
			if strings.Trim(im.Path.Value, "\"") == "log" {
				name := "log"
				if im.Name != nil {
					name = im.Name.Name
				}
				logs[name] = true
			}
		}
		if f.Path == e.File {
			for name, obj := range tree.Scope.Objects {
				if obj.Kind != ast.Var {
					continue
				}
				for _, decl := range tree.Decls {
					g, ok := decl.(*ast.GenDecl)
					if !ok || g.Tok != token.VAR {
						continue
					}
					for _, spec := range g.Specs {
						v, ok := spec.(*ast.ValueSpec)
						if !ok {
							continue
						}
						for _, id := range v.Names {
							if id.Name != name {
								continue
							}
							ast.Inspect(tree, func(n ast.Node) bool {
								other, ok := n.(*ast.Ident)
								if ok && other.Name == name && fs.Position(n.Pos()).Offset < e.End && e.Start < fs.Position(n.End()).Offset {
									targets[name] = true
								}
								return true
							})
						}
					}
				}
			}
		}
		units = append(units, unit{f, tree, fs, parents, logs})
	}
	if len(targets) == 0 {
		return false
	}
	sawLog := false
	valid := true
	for _, u := range units {
		ast.Inspect(u.tree, func(n ast.Node) bool {
			id, ok := n.(*ast.Ident)
			if !ok || !targets[id.Name] {
				return true
			}
			parent := u.parents[n]
			switch p := parent.(type) {
			case *ast.ValueSpec:
				for _, name := range p.Names {
					if name == id {
						return true
					}
				}
			case *ast.IncDecStmt:
				if p.X == id {
					return true
				}
			case *ast.CallExpr:
				if sel, ok := p.Fun.(*ast.SelectorExpr); ok {
					if pkg, ok := sel.X.(*ast.Ident); ok && u.logs[pkg.Name] && (pkg.Obj == nil || pkg.Obj.Kind == ast.Pkg) && (sel.Sel.Name == "Print" || sel.Sel.Name == "Printf" || sel.Sel.Name == "Println") {
						sawLog = true
						return true
					}
				}
			}
			valid = false
			return true
		})
	}
	return valid && sawLog
}

// Follow uniquely named package functions for category/operation alignment.
// This is syntactic call reachability, not proof of error propagation or path feasibility.
func knownNumericBinding(expr ast.Expr, imports map[string]string) bool {
	id, ok := expr.(*ast.Ident)
	if !ok || id.Obj == nil {
		return false
	}
	switch d := id.Obj.Decl.(type) {
	case *ast.AssignStmt:
		if len(d.Rhs) != 1 || len(d.Lhs) == 0 {
			return false
		}
		first, ok := d.Lhs[0].(*ast.Ident)
		if !ok || first.Obj != id.Obj {
			return false
		}
		c, ok := d.Rhs[0].(*ast.CallExpr)
		if !ok {
			return false
		}
		sel, ok := c.Fun.(*ast.SelectorExpr)
		if !ok {
			return false
		}
		pkg, ok := sel.X.(*ast.Ident)
		return ok && pkg.Obj == nil && imports[pkg.Name] == "strconv" && (sel.Sel.Name == "Atoi" || sel.Sel.Name == "ParseInt" || sel.Sel.Name == "ParseUint" || sel.Sel.Name == "ParseFloat")
	case *ast.Field:
		typeID, ok := d.Type.(*ast.Ident)
		return ok && typeID.Obj == nil && numericTypeName(typeID.Name)
	case *ast.ValueSpec:
		typeID, ok := d.Type.(*ast.Ident)
		return ok && typeID.Obj == nil && numericTypeName(typeID.Name)
	}
	return false
}
func numericTypeName(n string) bool {
	for _, v := range []string{"int", "int8", "int16", "int32", "int64", "uint", "uint8", "uint16", "uint32", "uint64", "float32", "float64"} {
		if n == v {
			return true
		}
	}
	return false
}

func stateHelperNames(s Snapshot) map[string]bool {
	return stateOperationHelperNames(s, false)
}
func stateWriteHelperNames(s Snapshot) map[string]bool { return stateOperationHelperNames(s, true) }
func stateOperationHelperNames(s Snapshot, writesOnly bool) map[string]bool {
	type function struct {
		name    string
		body    *ast.BlockStmt
		imports map[string]string
	}
	functions := []function{}
	counts := map[string]int{}
	for _, file := range s.Manifest.Files {
		if !strings.HasSuffix(file.Path, ".go") {
			continue
		}
		fs := token.NewFileSet()
		tree, e := parser.ParseFile(fs, file.Path, file.Data, 0)
		if e != nil {
			continue
		}
		imports := map[string]string{}
		for _, im := range tree.Imports {
			path := strings.Trim(im.Path.Value, "\"")
			name := path[strings.LastIndex(path, "/")+1:]
			if im.Name != nil {
				name = im.Name.Name
			}
			imports[name] = path
		}
		for _, decl := range tree.Decls {
			if f, ok := decl.(*ast.FuncDecl); ok && f.Recv == nil {
				counts[f.Name.Name]++
				functions = append(functions, function{f.Name.Name, f.Body, imports})
			}
		}
	}
	known := map[string]bool{}
	for pass := 0; pass < len(functions); pass++ {
		changed := false
		for _, f := range functions {
			if counts[f.name] != 1 || known[f.name] || f.body == nil {
				continue
			}
			found := false
			ast.Inspect(f.body, func(n ast.Node) bool {
				call, ok := n.(*ast.CallExpr)
				if !ok {
					return true
				}
				if id, ok := call.Fun.(*ast.Ident); ok && known[id.Name] && (id.Obj == nil || id.Obj.Kind == ast.Fun) {
					found = true
				}
				if sel, ok := call.Fun.(*ast.SelectorExpr); ok {
					if instance, ok := sel.X.(*ast.SelectorExpr); ok && instance.Sel.Name == "Instance" {
						if pkg, ok := instance.X.(*ast.Ident); ok && f.imports[pkg.Name] == "chainmaker.org/chainmaker/contract-sdk-go/v2/sdk" && (strings.HasPrefix(sel.Sel.Name, "PutState") || (!writesOnly && strings.HasPrefix(sel.Sel.Name, "GetState")) || strings.HasPrefix(sel.Sel.Name, "DelState")) {
							found = true
						}
					}
				}
				return true
			})
			if found {
				known[f.name] = true
				changed = true
			}
		}
		if !changed {
			break
		}
	}
	return known
}
