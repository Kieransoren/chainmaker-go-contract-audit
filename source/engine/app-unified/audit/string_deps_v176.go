package audit

import "go/ast"

type stringDeps map[*ast.Object]bool

func expressionStringDeps(expr ast.Expr, env map[*ast.Object]stringDeps) stringDeps {
	out := stringDeps{}
	nodes := 0
	valid := true
	ast.Inspect(expr, func(n ast.Node) bool {
		if n == nil {
			return false
		}
		nodes++
		if nodes > 4096 {
			valid = false
			return false
		}
		if id, ok := n.(*ast.Ident); ok {
			for obj := range env[id.Obj] {
				out[obj] = true
				if len(out) > 64 {
					valid = false
					return false
				}
			}
		}
		return true
	})
	if !valid {
		return nil
	}
	return out
}

// Called only after affineWrite has proved this supported direct/helper shape.
// Bind dependencies through the helper's ACTUAL value expression, never all
// arguments indiscriminately (unused parameters do not influence the value).
func writtenStringDeps(c *ast.CallExpr, u *factUnit, functions map[string][]factFunction, env map[*ast.Object]stringDeps) stringDeps {
	if sdkCallName(c, u.imports) == "PutState" {
		return expressionStringDeps(c.Args[2], env)
	}
	id := c.Fun.(*ast.Ident)
	f := functions[id.Name][0]
	bindings := map[*ast.Object]stringDeps{}
	at := 0
	for _, field := range f.decl.Type.Params.List {
		for _, name := range field.Names {
			bindings[name.Obj] = expressionStringDeps(c.Args[at], env)
			if bindings[name.Obj] == nil {
				return nil
			}
			at++
		}
	}
	direct := f.decl.Body.List[0].(*ast.ReturnStmt).Results[0].(*ast.CallExpr)
	return expressionStringDeps(direct.Args[2], bindings)
}
