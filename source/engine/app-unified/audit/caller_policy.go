package audit

import (
	"fmt"
	"go/ast"
	"go/parser"
	"go/token"
	"sort"
	"strconv"
	"strings"
)

// An explicit predicate over successful SDK identity reads. These are public
// identities, never signing keys. No default all/any assumption is made.
type CallerRequirement struct {
	PublicKey    string `json:"public_key,omitempty"`
	Organization string `json:"organization,omitempty"`
	Match        string `json:"match"`
}
type CallerSourceCase struct {
	KeyMatches          bool `json:"key_matches"`
	OrganizationMatches bool `json:"organization_matches"`
	ExpectedAllowed     bool `json:"expected_allowed"`
	SourceGuardAllows   bool `json:"source_guard_allows"`
}
type CallerPolicyCheck struct {
	Method   string             `json:"method"`
	Guard    string             `json:"guard"`
	Status   string             `json:"status"`
	Scope    string             `json:"scope"`
	Evidence *Evidence          `json:"evidence,omitempty"`
	Cases    []CallerSourceCase `json:"source_cases,omitempty"`
}

func validateCallerRequirements(p Policy) error {
	if len(p.Callers) > 64 {
		return fmt.Errorf("caller requirements limit")
	}
	for method, c := range p.Callers {
		if !token.IsIdentifier(method) || p.Protected[method] == "" || !token.IsIdentifier(p.Protected[method]) {
			return fmt.Errorf("caller requirement needs a declared protected method and guard")
		}
		if c.Match != "all" && c.Match != "any" {
			return fmt.Errorf("caller match must explicitly be all or any")
		}
		if (c.PublicKey == "" && c.Organization == "") || len(c.PublicKey) > 4096 || len(c.Organization) > 1024 || strings.TrimSpace(c.PublicKey) != c.PublicKey || strings.TrimSpace(c.Organization) != c.Organization {
			return fmt.Errorf("caller identity requirement invalid")
		}
	}
	return nil
}

type guardValue struct {
	kind      byte
	text      string
	flag      bool
	binding   byte
	reference string
}
type guardSource struct {
	file    File
	fs      *token.FileSet
	fn      *ast.FuncDecl
	imports map[string]string
}

const callerScope = "Bounded AST equality-class evaluation of a plain zero-argument error guard, successful SDK identity reads only. No target code execution, credential validation, call-chain reachability, identity-read failures, ledger commit or rollback proof. Unsupported syntax remains unknown."

func checkCallerPolicies(s Snapshot, ref SDKReference) []CallerPolicyCheck {
	keys := []string{}
	for name := range s.Policy.Callers {
		keys = append(keys, name)
	}
	sort.Strings(keys)
	sources := map[string][]guardSource{}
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
			path, e := strconv.Unquote(im.Path.Value)
			if e != nil {
				continue
			}
			name := path[strings.LastIndex(path, "/")+1:]
			if im.Name != nil {
				name = im.Name.Name
			}
			imports[name] = path
		}
		for _, d := range tree.Decls {
			fn, ok := d.(*ast.FuncDecl)
			if ok && fn.Recv == nil {
				sources[fn.Name.Name] = append(sources[fn.Name.Name], guardSource{file, fs, fn, imports})
			}
		}
	}
	out := []CallerPolicyCheck{}
	for _, method := range keys {
		requirement := s.Policy.Callers[method]
		guard := s.Policy.Protected[method]
		row := CallerPolicyCheck{Method: method, Guard: guard, Status: "UNSUPPORTED", Scope: callerScope}
		candidates := sources[guard]
		if ref.Status != "DECLARED_VERSION_MATCH" || len(candidates) != 1 {
			out = append(out, row)
			continue
		}
		source := candidates[0]
		fn := source.fn
		if fn.Body == nil || fn.Type.Params.NumFields() != 0 || fn.Type.Results == nil || fn.Type.Results.NumFields() != 1 {
			out = append(out, row)
			continue
		}
		result, ok := fn.Type.Results.List[0].Type.(*ast.Ident)
		if !ok || result.Name != "error" {
			out = append(out, row)
			continue
		}
		a, b := source.fs.Position(fn.Pos()).Offset, source.fs.Position(fn.End()).Offset
		row.Evidence = &Evidence{source.file.Path, a, b, source.fs.Position(fn.Pos()).Line, source.fs.Position(fn.End()).Line, string(source.file.Data[a:b])}
		keyValues := []bool{true}
		if requirement.PublicKey != "" {
			keyValues = append(keyValues, false)
		}
		orgValues := []bool{true}
		if requirement.Organization != "" {
			orgValues = append(orgValues, false)
		}
		supported, bypass, mismatch := true, false, false
		for _, keyMatch := range keyValues {
			for _, orgMatch := range orgValues {
				key, org := requirement.PublicKey, requirement.Organization
				if !keyMatch {
					key += "#different-equality-class"
				}
				if !orgMatch {
					org += "#different-equality-class"
				}
				allowed, known := source.evaluate(key, org, requirement)
				if !known {
					supported = false
					continue
				}
				expected := true
				if requirement.Match == "all" {
					expected = (requirement.PublicKey == "" || keyMatch) && (requirement.Organization == "" || orgMatch)
				} else {
					expected = (requirement.PublicKey != "" && keyMatch) || (requirement.Organization != "" && orgMatch)
				}
				row.Cases = append(row.Cases, CallerSourceCase{keyMatch, orgMatch, expected, allowed})
				if expected != allowed {
					mismatch = true
				}
				if !expected && allowed {
					bypass = true
				}
			}
		}
		if supported {
			row.Status = "NO_COUNTEREXAMPLE_IN_SUPPORTED_SUBSET"
			if mismatch {
				row.Status = "PREDICATE_MISMATCH"
			}
			if bypass {
				row.Status = "UNAUTHORIZED_EQUALITY_CLASS_ACCEPTED"
			}
		} else {
			row.Cases = nil
		}
		out = append(out, row)
	}
	return out
}

// This is deliberately not a general interpreter. Top-level SDK reads, bounded
// boolean comparisons, and returning nil/a literal error are the whole language.
func (g guardSource) evaluate(key, org string, requirement CallerRequirement) (bool, bool) {
	env := map[string]guardValue{}
	for _, statement := range g.fn.Body.List {
		switch n := statement.(type) {
		case *ast.AssignStmt:
			if len(n.Lhs) != 2 || len(n.Rhs) != 1 || (n.Tok != token.DEFINE && n.Tok != token.ASSIGN) {
				return false, false
			}
			lhs, ok := n.Lhs[0].(*ast.Ident)
			rhs, ok2 := n.Lhs[1].(*ast.Ident)
			call, ok3 := n.Rhs[0].(*ast.CallExpr)
			if !ok || !ok2 || !ok3 || len(call.Args) != 0 || lhs.Name == rhs.Name || lhs.Name == "nil" || rhs.Name == "nil" || g.imports[lhs.Name] != "" || g.imports[rhs.Name] != "" {
				return false, false
			}
			method, ok := call.Fun.(*ast.SelectorExpr)
			if !ok {
				return false, false
			}
			instance, ok := method.X.(*ast.SelectorExpr)
			if !ok || instance.Sel.Name != "Instance" {
				return false, false
			}
			alias, ok := instance.X.(*ast.Ident)
			if !ok || g.imports[alias.Name] != "chainmaker.org/chainmaker/contract-sdk-go/v2/sdk" {
				return false, false
			}
			value, reference, binding := "", "", byte(0)
			switch method.Sel.Name {
			case "GetSenderPk":
				value, reference, binding = key, requirement.PublicKey, 'k'
			case "GetSenderOrgId":
				value, reference, binding = org, requirement.Organization, 'o'
			default:
				return false, false
			}
			if reference == "" {
				return false, false
			}
			if lhs.Name != "_" {
				env[lhs.Name] = guardValue{kind: 's', text: value, binding: binding, reference: reference}
			}
			if rhs.Name != "_" {
				env[rhs.Name] = guardValue{kind: 'n', binding: 'e'}
			}
		case *ast.IfStmt:
			if n.Init != nil || n.Else != nil || len(n.Body.List) != 1 {
				return false, false
			}
			condition, ok := guardExpression(n.Cond, env, 0)
			if !ok || condition.kind != 'b' {
				return false, false
			}
			ret, ok := n.Body.List[0].(*ast.ReturnStmt)
			if !ok {
				return false, false
			}
			// Validate both branches' syntax even when this equality class skips one.
			allowed, known := g.guardReturn(ret, env)
			if !known {
				return false, false
			}
			if condition.flag {
				return allowed, true
			}
		case *ast.ReturnStmt:
			return g.guardReturn(n, env)
		default:
			return false, false
		}
	}
	return false, false
}
func (g guardSource) guardReturn(r *ast.ReturnStmt, env map[string]guardValue) (bool, bool) {
	if len(r.Results) != 1 {
		return false, false
	}
	value, known := guardExpression(r.Results[0], env, 0)
	if known && value.kind == 'n' {
		return true, true
	}
	call, ok := r.Results[0].(*ast.CallExpr)
	if !ok || len(call.Args) != 1 {
		return false, false
	}
	literal, ok := call.Args[0].(*ast.BasicLit)
	if !ok || literal.Kind != token.STRING {
		return false, false
	}
	selector, ok := call.Fun.(*ast.SelectorExpr)
	if !ok {
		return false, false
	}
	alias, ok := selector.X.(*ast.Ident)
	if !ok {
		return false, false
	}
	path := g.imports[alias.Name]
	if (path == "fmt" && selector.Sel.Name == "Errorf") || (path == "errors" && selector.Sel.Name == "New") {
		return false, true
	}
	return false, false
}
func guardExpression(e ast.Expr, env map[string]guardValue, depth int) (guardValue, bool) {
	if depth > 16 {
		return guardValue{}, false
	}
	switch n := e.(type) {
	case *ast.Ident:
		if n.Name == "nil" {
			return guardValue{kind: 'n'}, true
		}
		v, ok := env[n.Name]
		return v, ok
	case *ast.BasicLit:
		if n.Kind == token.STRING {
			v, e := strconv.Unquote(n.Value)
			return guardValue{kind: 's', text: v}, e == nil
		}
	case *ast.ParenExpr:
		return guardExpression(n.X, env, depth+1)
	case *ast.UnaryExpr:
		v, ok := guardExpression(n.X, env, depth+1)
		if ok && n.Op == token.NOT && v.kind == 'b' {
			return guardValue{kind: 'b', flag: !v.flag}, true
		}
	case *ast.BinaryExpr:
		a, ok := guardExpression(n.X, env, depth+1)
		b, ok2 := guardExpression(n.Y, env, depth+1)
		if !ok || !ok2 {
			return guardValue{}, false
		}
		if (n.Op == token.EQL || n.Op == token.NEQ) && a.kind == b.kind && (a.kind == 's' || a.kind == 'n') {
			variable, literal := a, b
			if variable.binding == 0 {
				variable, literal = b, a
			}
			if variable.binding == 0 || literal.binding != 0 || (variable.kind == 's' && literal.text != variable.reference) {
				return guardValue{}, false
			}
			equal := a.text == b.text
			if n.Op == token.NEQ {
				equal = !equal
			}
			return guardValue{kind: 'b', flag: equal}, true
		}
		if a.kind == 'b' && b.kind == 'b' {
			if n.Op == token.LAND {
				return guardValue{kind: 'b', flag: a.flag && b.flag}, true
			}
			if n.Op == token.LOR {
				return guardValue{kind: 'b', flag: a.flag || b.flag}, true
			}
		}
	}
	return guardValue{}, false
}
func callerPolicyFindings(checks []CallerPolicyCheck) []Finding {
	out := []Finding{}
	seen := map[string]bool{}
	for _, check := range checks {
		if check.Status != "UNAUTHORIZED_EQUALITY_CLASS_ACCEPTED" || check.Evidence == nil {
			continue
		}
		f := Finding{Category: "CM-G06", Title: "声明身份策略与 guard 条件不一致（候选）", Severity: "Medium", Origin: "POLICY_TOOL", Kind: "HEURISTIC", Function: check.Guard, Evidence: *check.Evidence,
			Fact:          "Bounded source guard evaluation accepts an equality class forbidden by explicit caller_requirements; not executed target code.",
			Reason:        "在成功读取 SDK 身份的受限源码分支模型中，声明策略禁止的身份等价类仍可使 guard 返回 nil。需结合受保护方法的实际调用及写入路径复核。",
			Preconditions: "提供明确 caller_requirements；当前 guard 位于受支持的直线 SDK 读取及布尔比较子集。尚未证明完整调用链、身份读取失败或真实账本提交行为。",
			Suggestion:    "按声明的 match=all/any 条件校验所有指定身份字段，处理 SDK 身份读取错误，并在状态写入之前拒绝不满足声明策略的调用。", Review: "UNREVIEWED", Verification: "UNVERIFIED"}
		f.ID = FindingID(f)
		if !seen[f.ID] {
			out = append(out, f)
			seen[f.ID] = true
		}
	}
	return out
}
