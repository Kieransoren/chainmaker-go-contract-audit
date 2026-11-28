package rangeproof

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"go/ast"
	"go/parser"
	"go/token"
	"strconv"
)

type Binding struct {
	Spec         Spec   `json:"spec"`
	SourceSHA256 string `json:"source_sha256"`
	Function     string `json:"function"`
	StartByte    int    `json:"start_byte"`
	EndByte      int    `json:"end_byte"`
	Quote        string `json:"quote"`
	Scope        string `json:"scope"`
}

func importedAlias(tree *ast.File, path string) string {
	aliases := map[string]int{}
	paths := map[string]int{}
	for _, im := range tree.Imports {
		p, err := strconv.Unquote(im.Path.Value)
		if err != nil {
			return ""
		}
		paths[p]++
		name := p
		for i := len(p) - 1; i >= 0; i-- {
			if p[i] == '/' {
				name = p[i+1:]
				break
			}
		}
		if im.Name != nil {
			name = im.Name.Name
		}
		aliases[name]++
	}
	if paths[path] != 1 {
		return ""
	}
	for _, im := range tree.Imports {
		p, e := strconv.Unquote(im.Path.Value)
		if e != nil || p != path {
			continue
		}
		if im.Name != nil {
			if im.Name.Name == "." || im.Name.Name == "_" {
				return ""
			}
			if aliases[im.Name.Name] != 1 {
				return ""
			}
			return im.Name.Name
		}
		for i := len(path) - 1; i >= 0; i-- {
			if path[i] == '/' {
				if aliases[path[i+1:]] != 1 {
					return ""
				}
				return path[i+1:]
			}
		}
		if aliases[path] != 1 {
			return ""
		}
		return path
	}
	return ""
}
func sameIdentifier(e ast.Expr, id *ast.Ident) bool {
	x, ok := e.(*ast.Ident)
	return ok && id.Obj != nil && x.Obj == id.Obj && x.Name == id.Name
}
func rejectsSDK(stmt ast.Stmt, sdkAlias string) bool {
	r, ok := stmt.(*ast.ReturnStmt)
	if !ok || len(r.Results) != 1 || sdkAlias == "" {
		return false
	}
	c, ok := r.Results[0].(*ast.CallExpr)
	if !ok || len(c.Args) != 1 {
		return false
	}
	sel, ok := c.Fun.(*ast.SelectorExpr)
	if !ok || sel.Sel.Name != "Error" {
		return false
	}
	p, ok := sel.X.(*ast.Ident)
	return ok && p.Obj == nil && p.Name == sdkAlias
}
func checkedParseError(stmt ast.Stmt, errID *ast.Ident, sdkAlias string) bool {
	g, ok := stmt.(*ast.IfStmt)
	if !ok || g.Init != nil || g.Else != nil || len(g.Body.List) != 1 || !rejectsSDK(g.Body.List[0], sdkAlias) {
		return false
	}
	b, ok := g.Cond.(*ast.BinaryExpr)
	if !ok || b.Op != token.NEQ || !sameIdentifier(b.X, errID) {
		return false
	}
	n, ok := b.Y.(*ast.Ident)
	return ok && n.Obj == nil && n.Name == "nil"
}
func sourceRangeGuard(stmt ast.Stmt, id *ast.Ident, sdkAlias string, min, max int64) bool {
	g, ok := stmt.(*ast.IfStmt)
	if !ok || g.Init != nil || g.Else != nil || len(g.Body.List) != 1 || !rejectsSDK(g.Body.List[0], sdkAlias) {
		return false
	}
	b, ok := g.Cond.(*ast.BinaryExpr)
	if !ok || b.Op != token.LOR {
		return false
	}
	a, ok := b.X.(*ast.BinaryExpr)
	z, zok := b.Y.(*ast.BinaryExpr)
	if !ok || !zok || a.Op != token.LSS || z.Op != token.GTR || !sameIdentifier(a.X, id) || !sameIdentifier(z.X, id) {
		return false
	}
	lo, lok := integer(a.Y)
	hi, hok := integer(z.Y)
	return lok && hok && lo == min && hi == max
}

// BindSource accepts only the same closed direct parse/error/cast/range shape
// used by the host numeric facts. Caller supplies policy bounds; the source
// guard must exactly agree. Go is parsed, never imported, compiled or executed.
func BindSource(source []byte, function string, min, max int64) (Binding, error) {
	var out Binding
	if len(source) == 0 || len(source) > 65536 || min > max {
		return out, errors.New("SOURCE_BINDING_LIMIT")
	}
	fs := token.NewFileSet()
	tree, e := parser.ParseFile(fs, "bound.go", source, 0)
	if e != nil {
		return out, errors.New("INVALID_SOURCE_SYNTAX")
	}
	strAlias := importedAlias(tree, "strconv")
	sdkAlias := importedAlias(tree, "chainmaker.org/chainmaker/contract-sdk-go/v2/sdk")
	if strAlias == "" || sdkAlias == "" {
		return out, errors.New("UNBOUND_SOURCE_IMPORT")
	}
	var fn *ast.FuncDecl
	count := 0
	for _, d := range tree.Decls {
		if f, ok := d.(*ast.FuncDecl); ok && f.Name.Name == function {
			fn = f
			count++
		}
	}
	if count != 1 || fn.Body == nil {
		return out, errors.New("AMBIGUOUS_SOURCE_FUNCTION")
	}
	matches := 0
	for i, stmt := range fn.Body.List {
		if i < 2 || i+1 >= len(fn.Body.List) {
			continue
		}
		a, ok := stmt.(*ast.AssignStmt)
		if !ok || a.Tok != token.DEFINE || len(a.Lhs) != 1 || len(a.Rhs) != 1 {
			continue
		}
		cast, ok := a.Rhs[0].(*ast.CallExpr)
		if !ok || len(cast.Args) != 1 || cast.Ellipsis.IsValid() {
			continue
		}
		typ, ok := cast.Fun.(*ast.Ident)
		if !ok || typ.Obj != nil {
			continue
		}
		width := map[string]int{"int8": 8, "int16": 16, "int32": 32, "int64": 64}[typ.Name]
		if width == 0 {
			continue
		}
		parsed, ok := cast.Args[0].(*ast.Ident)
		if !ok || parsed.Obj == nil {
			continue
		}
		decl, ok := fn.Body.List[i-2].(*ast.AssignStmt)
		if !ok || decl.Tok != token.DEFINE || len(decl.Lhs) != 2 || len(decl.Rhs) != 1 || !sameIdentifier(decl.Lhs[0], parsed) {
			continue
		}
		errID, ok := decl.Lhs[1].(*ast.Ident)
		if !ok || !checkedParseError(fn.Body.List[i-1], errID, sdkAlias) {
			continue
		}
		call, ok := decl.Rhs[0].(*ast.CallExpr)
		if !ok || len(call.Args) != 3 || call.Ellipsis.IsValid() {
			continue
		}
		sel, ok := call.Fun.(*ast.SelectorExpr)
		if !ok || sel.Sel.Name != "ParseInt" {
			continue
		}
		pkg, ok := sel.X.(*ast.Ident)
		if !ok || pkg.Obj != nil || pkg.Name != strAlias {
			continue
		}
		base, bok := integer(call.Args[1])
		bits, kok := integer(call.Args[2])
		_, _, valid := domain(int(bits))
		if !bok || !kok || base != 10 || !valid || int(bits) <= width {
			continue
		}
		narrow, ok := a.Lhs[0].(*ast.Ident)
		if !ok || !sourceRangeGuard(fn.Body.List[i+1], narrow, sdkAlias, min, max) {
			continue
		}
		low, high, _ := domain(int(bits))
		narrowLow, narrowHigh, _ := domain(width)
		if min < low || max > high || min < narrowLow || max > narrowHigh {
			continue
		}
		start, end := fs.Position(fn.Pos()).Offset, fs.Position(fn.End()).Offset
		sum := sha256.Sum256(source)
		out = Binding{Spec: Spec{parsed.Name, int(bits), min, max}, SourceSHA256: hex.EncodeToString(sum[:]), Function: function, StartByte: start, EndByte: end, Quote: string(source[start:end]), Scope: "Exact source file, unique function, canonical strconv/SDK imports and directly checked ParseInt/cast/range prefix. Policy bounds supplied by trusted host must separately be pinned. No source execution, SDK effect, whole-program or patch approval."}
		matches++
	}
	if matches != 1 {
		return Binding{}, errors.New("UNSUPPORTED_OR_AMBIGUOUS_SOURCE_RANGE")
	}
	return out, nil
}
