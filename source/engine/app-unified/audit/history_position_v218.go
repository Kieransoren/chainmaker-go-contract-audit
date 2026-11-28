package audit

import (
	"go/ast"
	"go/token"
)

type HistoryPositionProof218 struct {
	ID             string     `json:"proof_id"`
	SourceDigest   string     `json:"source_digest"`
	PolicyDigest   string     `json:"business_policy_digest"`
	Function       string     `json:"function"`
	Map            string     `json:"source_map"`
	Previous       string     `json:"previous_local"`
	Position       string     `json:"history_component_position"`
	Expression     Evidence   `json:"source_return"`
	References     []Evidence `json:"source_references"`
	CurrentExample string     `json:"current_input_example"`
	HistoryExample string     `json:"historical_value_example"`
	SourceValue    string     `json:"source_expression_value"`
	ReorderedValue string     `json:"opposite_position_value"`
	Scope          string     `json:"scope"`
}

func stringComponents218(e ast.Expr, out *[]ast.Expr, depth int) bool {
	if depth > 16 || len(*out) > 16 {
		return false
	}
	e = unparen217(e)
	if b, ok := e.(*ast.BinaryExpr); ok {
		return b.Op == token.ADD && stringComponents218(b.X, out, depth+1) && stringComponents218(b.Y, out, depth+1)
	}
	if _, ok := e.(*ast.Ident); ok {
		*out = append(*out, e)
		return true
	}
	if v, ok := literalString(e); ok && len(v) <= 128 {
		*out = append(*out, e)
		return true
	}
	return false
}
func historyHelper218(x *flowIndex211, fn factFunction) *HistoryPositionProof218 {
	d := fn.decl
	param, ok := stringParameter211(d)
	if !ok || !stringResult211(d) || len(d.Body.List) != 3 || !closedCallShape212(d) {
		return nil
	}
	a, ok := d.Body.List[0].(*ast.AssignStmt)
	if !ok || a.Tok != token.DEFINE || len(a.Lhs) != 1 || len(a.Rhs) != 1 {
		return nil
	}
	previous, ok := a.Lhs[0].(*ast.Ident)
	if !ok || previous.Name == "_" || !newLocalBinding212(previous, a, param) {
		return nil
	}
	read, ok := a.Rhs[0].(*ast.IndexExpr)
	if !ok {
		return nil
	}
	name, ok := read.X.(*ast.Ident)
	if !ok || len(x.globals[name.Name]) != 1 {
		return nil
	}
	decl := x.globals[name.Name][0]
	if decl.Obj == nil || name.Obj != nil && name.Obj != decl.Obj {
		return nil
	}
	spec, ok := decl.Obj.Decl.(*ast.ValueSpec)
	if !ok || len(spec.Names) != 1 || len(spec.Values) != 1 {
		return nil
	}
	lit, ok := spec.Values[0].(*ast.CompositeLit)
	if !ok {
		return nil
	}
	typ, ok := lit.Type.(*ast.MapType)
	if !ok {
		return nil
	}
	for _, part := range []ast.Expr{typ.Key, typ.Value} {
		id, yes := part.(*ast.Ident)
		if !yes || id.Name != "string" || id.Obj != nil {
			return nil
		}
	}
	key, ok := literalString(read.Index)
	if !ok {
		return nil
	}
	write, ok := d.Body.List[1].(*ast.AssignStmt)
	if !ok || write.Tok != token.ASSIGN || len(write.Lhs) != 1 || len(write.Rhs) != 1 || !sameID211(write.Rhs[0], param) {
		return nil
	}
	slot, ok := write.Lhs[0].(*ast.IndexExpr)
	if !ok || !sameID211(slot.X, name) {
		return nil
	}
	other, ok := literalString(slot.Index)
	if !ok || other != key {
		return nil
	}
	ret, ok := d.Body.List[2].(*ast.ReturnStmt)
	if !ok || len(ret.Results) != 1 {
		return nil
	}
	parts := []ast.Expr{}
	if !stringComponents218(ret.Results[0], &parts, 0) || len(parts) < 2 {
		return nil
	}
	pAt, hAt := -1, -1
	actual := ""
	separator := ""
	for i, part := range parts {
		switch {
		case sameID211(part, param):
			if pAt >= 0 {
				return nil
			}
			pAt = i
			actual += "now"
		case sameID211(part, previous):
			if hAt >= 0 {
				return nil
			}
			hAt = i
			actual += "old"
		default:
			v, yes := literalString(part)
			if !yes {
				return nil
			}
			separator += v
			actual += v
		}
	}
	if pAt < 0 || hAt < 0 || pAt != 0 && hAt != 0 || pAt != len(parts)-1 && hAt != len(parts)-1 {
		return nil
	}
	position, opposite := "后缀", "old"+separator+"now"
	if hAt < pAt {
		position = "前缀"
		opposite = "now" + separator + "old"
	}
	if actual == opposite {
		return nil
	}
	p := &HistoryPositionProof218{Function: d.Name.Name, Map: name.Name, Previous: previous.Name, Position: position, Expression: fn.unit.evidence(ret), References: []Evidence{fn.unit.evidence(d), fn.unit.evidence(read), fn.unit.evidence(write)}, CurrentExample: "now", HistoryExample: "old", SourceValue: actual, ReorderedValue: opposite, Scope: "Ordered two-identifier/string-literal source concatenation after a bound package string-map read and overwrite; normal helper completion assumed. No deployed historical value, map lifetime/concurrency, SDK effect or whole-program proof."}
	for _, unit := range x.units {
		if object := unit.tree.Scope.Objects[name.Name]; object == decl.Obj {
			p.References = append(p.References, unit.evidence(spec))
			break
		}
	}
	return p
}
func historyPositionProof218(s Snapshot, f Finding) *HistoryPositionProof218 {
	x, owner, ok := semanticOwner218(s, f)
	if !ok {
		return nil
	}
	queue := []factFunction{owner}
	seen := map[*ast.FuncDecl]bool{}
	var found *HistoryPositionProof218
	for pass := 0; len(queue) > 0 && pass < 32; pass++ {
		fn := queue[0]
		queue = queue[1:]
		if seen[fn.decl] {
			continue
		}
		seen[fn.decl] = true
		if p := historyHelper218(x, fn); p != nil {
			if found != nil {
				return nil
			}
			found = p
		}
		ast.Inspect(fn.decl.Body, func(n ast.Node) bool {
			if _, yes := n.(*ast.FuncLit); yes {
				return false
			}
			c, yes := n.(*ast.CallExpr)
			if !yes {
				return true
			}
			id, yes := c.Fun.(*ast.Ident)
			if yes && (id.Obj == nil || id.Obj.Kind == ast.Fun) && len(x.functions[id.Name]) == 1 {
				queue = append(queue, x.functions[id.Name][0])
			}
			return true
		})
	}
	if len(queue) > 0 || found == nil {
		return nil
	}
	for _, e := range found.References {
		if ValidateEvidence(s, e) != nil {
			return nil
		}
	}
	found.SourceDigest = s.Digest
	found.PolicyDigest = Hash(JSON(s.Policy))
	found.ID = "hp_" + Hash(JSON(found))[:32]
	return found
}
