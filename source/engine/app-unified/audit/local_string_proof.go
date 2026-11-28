package audit

import (
	"fmt"
	"go/ast"
	"go/token"
	"strconv"
	"strings"
	"unicode/utf8"
)

const LocalStringProofPolicy = "bounded-local-string-symbolic-paths/1.1"

type LocalStringAtom struct {
	Kind  string `json:"kind"`
	Value string `json:"value"`
}
type LocalStringExpr []LocalStringAtom
type LocalStringCondition struct {
	Left     LocalStringExpr `json:"left"`
	Operator string          `json:"operator"`
	Right    LocalStringExpr `json:"right"`
	Evidence Evidence        `json:"source_condition"`
}
type LocalStringOperation struct {
	Kind      string                `json:"operation"`
	Target    string                `json:"target,omitempty"`
	Value     LocalStringExpr       `json:"value"`
	Evidence  Evidence              `json:"source"`
	Condition *LocalStringCondition `json:"required_branch_condition,omitempty"`
}
type LocalStringPath struct {
	Conditions []LocalStringCondition `json:"conditions"`
	Operations []LocalStringOperation `json:"ordered_operations"`
	Returned   LocalStringExpr        `json:"returned_expression"`
}
type LocalStringProof struct {
	ID                string                 `json:"proof_id"`
	Policy            string                 `json:"policy"`
	SourceDigest      string                 `json:"source_digest"`
	BusinessPolicySHA string                 `json:"business_policy_sha256"`
	Function          Evidence               `json:"source_function"`
	Parameter         string                 `json:"input_parameter"`
	Paths             []LocalStringPath      `json:"syntactic_conditional_paths"`
	Scope             string                 `json:"scope"`
	Dependence        *LocalStringDependence `json:"local_return_dependence,omitempty"`
}
type localStringState struct {
	env     map[*ast.Object]LocalStringExpr
	globals map[string]LocalStringExpr
	path    LocalStringPath
}
type localStringEvaluator struct {
	index *flowIndex211
	fn    factFunction
	steps int
}

func cloneLocalStringState(s localStringState) localStringState {
	x := localStringState{env: map[*ast.Object]LocalStringExpr{}, globals: map[string]LocalStringExpr{}, path: s.path}
	for k, v := range s.env {
		x.env[k] = append(LocalStringExpr(nil), v...)
	}
	for k, v := range s.globals {
		x.globals[k] = append(LocalStringExpr(nil), v...)
	}
	x.path.Conditions = append([]LocalStringCondition(nil), s.path.Conditions...)
	x.path.Operations = append([]LocalStringOperation(nil), s.path.Operations...)
	return x
}

// Only uniquely declared package string variables or flat, nonpointer struct
// fields with the builtin string type. Imported objects, aliases, receivers,
// embedded fields and local shadows are outside this language.
func (e *localStringEvaluator) global(expr ast.Expr) (string, bool) {
	var root *ast.Ident
	field := ""
	switch x := expr.(type) {
	case *ast.Ident:
		root = x
	case *ast.SelectorExpr:
		root, _ = x.X.(*ast.Ident)
		field = x.Sel.Name
	default:
		return "", false
	}
	if root == nil || e.fn.unit.imports[root.Name] != "" || e.index.names[root.Name] != 1 || len(e.index.globals[root.Name]) != 1 || e.index.names["string"] != 0 {
		return "", false
	}
	id := e.index.globals[root.Name][0]
	if id.Obj == nil || root.Obj != nil && root.Obj != id.Obj {
		return "", false
	}
	v, ok := id.Obj.Decl.(*ast.ValueSpec)
	if !ok {
		return "", false
	}
	t, ok := v.Type.(*ast.Ident)
	if !ok {
		return "", false
	}
	if field == "" {
		return root.Name, t.Name == "string" && t.Obj == nil
	}
	var structure *ast.StructType
	for _, u := range e.index.units {
		for _, d := range u.tree.Decls {
			g, ok := d.(*ast.GenDecl)
			if !ok || g.Tok != token.TYPE {
				continue
			}
			for _, sp := range g.Specs {
				ts, ok := sp.(*ast.TypeSpec)
				if !ok || ts.Name.Name != t.Name {
					continue
				}
				if structure != nil || ts.Assign.IsValid() || ts.TypeParams != nil || e.index.names[t.Name] != 1 {
					return "", false
				}
				structure, _ = ts.Type.(*ast.StructType)
			}
		}
	}
	if structure == nil {
		return "", false
	}
	for _, f := range structure.Fields.List {
		for _, n := range f.Names {
			if n.Name == field {
				ft, ok := f.Type.(*ast.Ident)
				return root.Name + "." + field, ok && ft.Name == "string" && ft.Obj == nil
			}
		}
	}
	return "", false
}

func (e *localStringEvaluator) expr(x ast.Expr, s *localStringState) (LocalStringExpr, bool) {
	switch v := x.(type) {
	case *ast.ParenExpr:
		return e.expr(v.X, s)
	case *ast.BasicLit:
		if v.Kind != token.STRING {
			return nil, false
		}
		value, err := strconv.Unquote(v.Value)
		return LocalStringExpr{{"literal", value}}, err == nil && len(value) <= 1024 && utf8.ValidString(value)
	case *ast.Ident:
		if v.Obj != nil {
			if value, ok := s.env[v.Obj]; ok {
				return append(LocalStringExpr(nil), value...), true
			}
		}
	case *ast.BinaryExpr:
		if v.Op != token.ADD {
			return nil, false
		}
		a, ok := e.expr(v.X, s)
		if !ok {
			return nil, false
		}
		b, ok := e.expr(v.Y, s)
		if !ok || len(a)+len(b) > 32 {
			return nil, false
		}
		return append(a, b...), true
	}
	name, ok := e.global(x)
	if !ok {
		return nil, false
	}
	if v, found := s.globals[name]; found {
		return append(LocalStringExpr(nil), v...), true
	}
	v := LocalStringExpr{{"entry_global", name}}
	s.globals[name] = v
	return append(LocalStringExpr(nil), v...), true
}

func (e *localStringEvaluator) block(stmts []ast.Stmt, states []localStringState, depth int) ([]localStringState, []LocalStringPath, bool) {
	if depth > 4 {
		return nil, nil, false
	}
	done := []LocalStringPath{}
	for _, stmt := range stmts {
		next := []localStringState{}
		for _, s := range states {
			e.steps++
			if e.steps > 128 {
				return nil, nil, false
			}
			switch v := stmt.(type) {
			case *ast.AssignStmt:
				if len(v.Lhs) != 1 || len(v.Rhs) != 1 || v.Tok != token.ASSIGN && v.Tok != token.DEFINE {
					return nil, nil, false
				}
				value, ok := e.expr(v.Rhs[0], &s)
				if !ok {
					return nil, nil, false
				}
				target, kind := "", "local_assignment"
				if id, ok := v.Lhs[0].(*ast.Ident); ok && id.Obj != nil && id.Name != "_" {
					_, exists := s.env[id.Obj]
					if v.Tok == token.DEFINE && !exists || v.Tok == token.ASSIGN && exists {
						s.env[id.Obj] = value
						target = id.Name
					}
				}
				if target == "" {
					if v.Tok != token.ASSIGN {
						return nil, nil, false
					}
					name, ok := e.global(v.Lhs[0])
					if !ok {
						return nil, nil, false
					}
					s.globals[name] = value
					target, kind = name, "global_assignment"
				}
				s.path.Operations = append(s.path.Operations, LocalStringOperation{Kind: kind, Target: target, Value: value, Evidence: e.fn.unit.evidence(v)})
				next = append(next, s)
			case *ast.ReturnStmt:
				if len(v.Results) != 1 {
					return nil, nil, false
				}
				value, ok := e.expr(v.Results[0], &s)
				if !ok {
					return nil, nil, false
				}
				s.path.Returned = value
				s.path.Operations = append(s.path.Operations, LocalStringOperation{Kind: "return", Value: value, Evidence: e.fn.unit.evidence(v)})
				done = append(done, s.path)
			case *ast.IfStmt:
				if v.Init != nil {
					return nil, nil, false
				}
				cond, ok := v.Cond.(*ast.BinaryExpr)
				if !ok || cond.Op != token.EQL && cond.Op != token.NEQ {
					return nil, nil, false
				}
				left, ok := e.expr(cond.X, &s)
				if !ok {
					return nil, nil, false
				}
				right, ok := e.expr(cond.Y, &s)
				if !ok {
					return nil, nil, false
				}
				var otherwise []ast.Stmt
				if v.Else != nil {
					b, ok := v.Else.(*ast.BlockStmt)
					if !ok {
						return nil, nil, false
					}
					otherwise = b.List
				}
				for branch, body := range [][]ast.Stmt{v.Body.List, otherwise} {
					x := cloneLocalStringState(s)
					op := cond.Op.String()
					if branch == 1 {
						if op == "==" {
							op = "!="
						} else {
							op = "=="
						}
					}
					condition := LocalStringCondition{left, op, right, e.fn.unit.evidence(cond)}
					x.path.Conditions = append(x.path.Conditions, condition)
					x.path.Operations = append(x.path.Operations, LocalStringOperation{Kind: "branch_guard", Evidence: e.fn.unit.evidence(cond), Condition: &condition})
					pending, returned, ok := e.block(body, []localStringState{x}, depth+1)
					if !ok {
						return nil, nil, false
					}
					next = append(next, pending...)
					done = append(done, returned...)
				}
			default:
				return nil, nil, false
			}
		}
		states = next
		if len(states)+len(done) > 16 {
			return nil, nil, false
		}
	}
	return states, done, true
}

func sourceLocalStringProof(s Snapshot, f Finding) *LocalStringProof {
	if f.Category != "CM-G03" {
		return nil
	}
	x := Snapshot{Manifest: s.Manifest, Digest: s.Digest, Policy: s.Policy, semanticGuards218: true}
	index, fn, ok := semanticOwner218(x, f)
	if !ok || index.names["string"] != 0 || !stringResult211(fn.decl) {
		return nil
	}
	param, ok := stringParameter211(fn.decl)
	if !ok {
		return nil
	}
	e := localStringEvaluator{index: index, fn: fn}
	initial := localStringState{env: map[*ast.Object]LocalStringExpr{param.Obj: {{"input", param.Name}}}, globals: map[string]LocalStringExpr{}}
	pending, paths, ok := e.block(fn.decl.Body.List, []localStringState{initial}, 0)
	if !ok || len(pending) > 0 || len(paths) == 0 {
		return nil
	}
	p := &LocalStringProof{Policy: LocalStringProofPolicy, SourceDigest: s.Digest, BusinessPolicySHA: Hash(JSON(s.Policy)), Function: fn.unit.evidence(fn.decl), Parameter: param.Name, Paths: paths, Scope: "Conditional symbolic evaluation of a bounded local string AST. Entry globals are arbitrary; no interleaving, panic, resource exhaustion or other execution assumed. Conditions do not prove satisfiability/reachability. No call-site argument, SDK payload, business-policy violation, runtime/ledger outcome or patch proof. Target source was not executed."}
	p.Dependence = analyzeLocalStringDependence(p)
	p.ID = "ls_" + Hash(JSON(p))
	return p
}

func localStringExpressionText(expr LocalStringExpr) string {
	parts := []string{}
	for _, a := range expr {
		switch a.Kind {
		case "literal":
			parts = append(parts, strconv.Quote(a.Value))
		case "input":
			parts = append(parts, "入参("+a.Value+")")
		case "entry_global":
			parts = append(parts, "进入函数时的("+a.Value+")")
		}
	}
	return strings.Join(parts, " + ")
}
func localStringProofText(p *LocalStringProof) string {
	text := "程序核对的局部字符串源码事实（未执行合约）：在函数进入后的正常局部求值、期间没有其他执行改写所读包变量的假设下，"
	if d := p.Dependence; d != nil && d.Status == localReturnWitness && d.First != nil && d.Second != nil {
		text += fmt.Sprintf("条件代入见证：固定同一入参%s，入口包变量假设分别为%s和%s时，满足对应源码分支条件的局部返回值分别为%s和%s。这是入口假设下的符号计算，不是实际调用或可达入口状态。", strconv.Quote(d.First.Input), string(JSON(d.First.EntryGlobals)), string(JSON(d.Second.EntryGlobals)), strconv.Quote(d.First.Returned), strconv.Quote(d.Second.Returned))
	}
	for i, path := range p.Paths {
		conditions := []string{}
		for _, c := range path.Conditions {
			conditions = append(conditions, localStringExpressionText(c.Left)+" "+c.Operator+" "+localStringExpressionText(c.Right))
		}
		when := "无额外分支条件"
		if len(conditions) > 0 {
			when = strings.Join(conditions, " 且 ")
		}
		text += fmt.Sprintf("条件路径%d为[%s]。按源码顺序：", i+1, when)
		for _, op := range path.Operations {
			if op.Kind == "branch_guard" && op.Condition != nil {
				c := op.Condition
				text += "此处分支选择要求[" + localStringExpressionText(c.Left) + " " + c.Operator + " " + localStringExpressionText(c.Right) + "]；"
			} else if op.Kind == "return" {
				text += "返回表达式为" + localStringExpressionText(op.Value) + "；"
			} else {
				text += op.Target + "赋值为" + localStringExpressionText(op.Value) + "；"
			}
		}
	}
	return text + "以上只描述局部变量/包变量与返回表达式；不证明这些条件可达、调用方传参、SDK写入载荷、业务规则违背、SDK实际效果、账本提交或回滚。修复建议仍须单独核验。"
}
func sourceLocalStringFields(s Snapshot, f Finding, add sourceFieldAdder242) {
	if p := sourceLocalStringProof(s, f); p != nil && p.Dependence != nil && p.Dependence.Status == localReturnWitness {
		txt := localStringProofText(p)
		for _, field := range []string{"reason", "basis"} {
			add(field, "local_string_symbolic_paths", txt, "Satisfying symbolic entry assignments give differing local returns for the same input, plus exact ordered local operations. No actual entry reachability, category, business, SDK payload or ledger proof.", p)
		}
	}
}
