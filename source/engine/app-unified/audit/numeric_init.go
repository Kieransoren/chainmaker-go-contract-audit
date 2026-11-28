package audit

import (
	"fmt"
	"go/ast"
	"go/parser"
	"go/token"
	"reflect"
	"strconv"
)

const numericInitPolicy = "package-numeric-initialization/1"

// This proof concerns an assignment site, not the lifetime of the variable.
type NumericInitProof struct {
	Policy      string   `json:"policy"`
	Source      string   `json:"source_digest"`
	FindingID   string   `json:"finding_id"`
	Name        string   `json:"variable"`
	Declaration Evidence `json:"declaration"`
	Initializer Evidence `json:"initializer"`
	Assignment  Evidence `json:"assignment"`
}

func (p *NumericInitProof) basis() string {
	return fmt.Sprintf("包级变量 %s 的这次赋值位于 Go 的 init 函数，数值来自整数常量与本地计算。业务入口对该变量的后续写入应按其各自的源码位置审计。", p.Name)
}

type initExpressions struct {
	tree    *ast.File
	imports map[string]string
	locals  map[*ast.Object]bool
}

func (v initExpressions) bigSelector(expr ast.Expr, name string) bool {
	sel, ok := expr.(*ast.SelectorExpr)
	if !ok || sel.Sel.Name != name {
		return false
	}
	id, ok := sel.X.(*ast.Ident)
	return ok && id.Obj == nil && v.tree.Scope.Lookup(id.Name) == nil && v.imports[id.Name] == "math/big"
}

func literalInt64(expr ast.Expr) (int64, bool) {
	sign := ""
	if unary, ok := expr.(*ast.UnaryExpr); ok && (unary.Op == token.SUB || unary.Op == token.ADD) {
		sign, expr = unary.Op.String(), unary.X
	}
	lit, ok := expr.(*ast.BasicLit)
	if !ok || lit.Kind != token.INT {
		return 0, false
	}
	value, err := strconv.ParseInt(sign+lit.Value, 0, 64)
	return value, err == nil
}

// Every permitted method has a locally owned *big.Int receiver. Arguments must
// be literal or local too. A method with the same spelling on another type has
// no standing here. The audit never evaluates the contract's arithmetic.
func (v initExpressions) localBig(expr ast.Expr) bool {
	switch e := unparen217(expr).(type) {
	case *ast.Ident:
		return e.Obj != nil && v.locals[e.Obj]
	case *ast.CallExpr:
		if v.bigSelector(e.Fun, "NewInt") && len(e.Args) == 1 {
			_, ok := literalInt64(e.Args[0])
			return ok
		}
		method, ok := e.Fun.(*ast.SelectorExpr)
		if !ok || len(e.Args) != 2 || !v.localBig(method.X) || !v.localBig(e.Args[0]) {
			return false
		}
		switch method.Sel.Name {
		case "Add", "Sub", "Mul":
			return v.localBig(e.Args[1])
		case "Lsh", "Rsh":
			shift, ok := literalInt64(e.Args[1])
			return ok && shift >= 0
		}
	}
	return false
}

func (v initExpressions) bigPointer(expr ast.Expr) bool {
	ptr, ok := unparen217(expr).(*ast.StarExpr)
	if !ok {
		return false
	}
	if v.bigSelector(ptr.X, "Int") {
		return true
	}
	id, ok := ptr.X.(*ast.Ident)
	if !ok || id.Obj == nil || v.tree.Scope.Lookup(id.Name) != id.Obj {
		return false
	}
	spec, ok := id.Obj.Decl.(*ast.TypeSpec)
	return ok && v.bigSelector(spec.Type, "Int")
}

func (v initExpressions) samePointer(a, b ast.Expr) bool {
	if !v.bigPointer(a) || !v.bigPointer(b) {
		return false
	}
	x, y := unparen217(a).(*ast.StarExpr).X, unparen217(b).(*ast.StarExpr).X
	if v.bigSelector(x, "Int") {
		return v.bigSelector(y, "Int")
	}
	l, lok := x.(*ast.Ident)
	r, rok := y.(*ast.Ident)
	return lok && rok && l.Obj != nil && l.Obj == r.Obj
}

func (v initExpressions) initializer(fn *ast.FuncDecl, p parsed, f Finding) *NumericInitProof {
	if fn.Recv != nil || fn.Name.Name != "init" || fn.Body == nil || fn.Type.TypeParams != nil ||
		fn.Type.Params.NumFields() != 0 || fn.Type.Results.NumFields() != 0 {
		return nil
	}
	for _, stmt := range fn.Body.List {
		assign, ok := stmt.(*ast.AssignStmt)
		if !ok || len(assign.Lhs) != 1 || len(assign.Rhs) != 1 {
			return nil
		}
		id, ok := assign.Lhs[0].(*ast.Ident)
		if !ok || id.Obj == nil || id.Name == "_" {
			return nil
		}
		rhs := assign.Rhs[0]
		if v.tree.Scope.Lookup(id.Name) != id.Obj {
			if (assign.Tok != token.DEFINE && (assign.Tok != token.ASSIGN || !v.locals[id.Obj])) || !v.localBig(rhs) {
				return nil
			}
			v.locals[id.Obj] = true
			continue
		}
		decl, ok := id.Obj.Decl.(*ast.ValueSpec)
		if !ok || id.Obj.Kind != ast.Var || decl.Type == nil || len(decl.Values) != 0 || assign.Tok != token.ASSIGN || !v.bigPointer(decl.Type) {
			return nil
		}
		if cast, ok := rhs.(*ast.CallExpr); ok && v.samePointer(decl.Type, cast.Fun) && len(cast.Args) == 1 {
			rhs = cast.Args[0]
		} else if ptr := unparen217(decl.Type).(*ast.StarExpr); !v.bigSelector(ptr.X, "Int") {
			return nil
		}
		if !v.localBig(rhs) {
			return nil
		}
		site := detectionEvidence(p, assign)
		if site == f.Evidence {
			return &NumericInitProof{Policy: numericInitPolicy, FindingID: f.ID, Name: id.Name,
				Declaration: detectionEvidence(p, decl), Initializer: detectionEvidence(p, fn), Assignment: site}
		}
	}
	return nil
}

func numericInitSource(s Snapshot, f Finding) *NumericInitProof {
	if f.Category != "CM-G03" || f.Origin != "RULE" || f.Fact != "function writes package variable" || f.Function != "init" || f.ID != FindingID(f) || ValidateEvidence(s, f.Evidence) != nil {
		return nil
	}
	for _, file := range s.Manifest.Files {
		if file.Path != f.Evidence.File {
			continue
		}
		fs := token.NewFileSet()
		tree, err := parser.ParseFile(fs, file.Path, file.Data, parser.DeclarationErrors)
		if err != nil {
			return nil
		}
		p := parsed{f: file, tree: tree, set: fs}
		for _, d := range tree.Decls {
			fn, ok := d.(*ast.FuncDecl)
			if !ok || f.Evidence.Start < fs.Position(fn.Pos()).Offset || f.Evidence.End > fs.Position(fn.End()).Offset {
				continue
			}
			v := initExpressions{tree, factImports(tree), map[*ast.Object]bool{}}
			proof := v.initializer(fn, p, f)
			if proof == nil || ValidateEvidence(s, proof.Declaration) != nil || ValidateEvidence(s, proof.Initializer) != nil {
				return nil
			}
			proof.Source = s.Digest
			return proof
		}
	}
	return nil
}

func eligibleNumericInit(c CandidateRecord) bool {
	if c.Proposal == nil || c.Proposal.Disposition != "withdraw" || c.Original.ID != c.Draft.ID || c.Original.Evidence != c.Draft.Evidence {
		return false
	}
	for _, check := range c.Checks {
		if check != withdrawalPolarityCheck {
			return false
		}
	}
	return true
}

func resolveNumericInit(s Snapshot, c *CandidateRecord) {
	if !eligibleNumericInit(*c) {
		return
	}
	if proof := numericInitSource(s, c.Original); proof != nil {
		c.NumericInit = proof
		c.Disposition, c.Basis, c.Checks = "withdraw", proof.basis(), []string{}
	}
}

func validateNumericInit(s Snapshot, r Report) error {
	if r.Quality == nil || len(r.Quality.Packages) != 0 {
		return nil
	}
	for _, c := range r.Quality.Candidates {
		if c.NumericInit == nil && r.EngineDigest != EngineDigest() {
			continue
		}
		var expected *NumericInitProof
		if eligibleNumericInit(c) {
			expected = numericInitSource(s, c.Original)
		}
		if !reflect.DeepEqual(c.NumericInit, expected) {
			return fmt.Errorf("NUMERIC_INIT_SOURCE_BINDING_INVALID")
		}
		if expected == nil {
			continue
		}
		if c.Disposition != "withdraw" || c.Basis != expected.basis() || len(c.Checks) != 0 {
			return fmt.Errorf("NUMERIC_INIT_DECISION_INVALID")
		}
		for _, f := range r.Findings {
			if f.ID == expected.FindingID {
				return fmt.Errorf("NUMERIC_INIT_FINDING_STILL_PRESENT")
			}
		}
	}
	return nil
}
