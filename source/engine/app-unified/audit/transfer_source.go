package audit

import (
	"go/ast"
	"go/parser"
	"go/token"
	"strings"
)

type TransferTrace struct {
	Version        string            `json:"tool_version"`
	ID             string            `json:"fact_id"`
	Function       string            `json:"function"`
	Evidence       Evidence          `json:"evidence"`
	Observations   []Evidence        `json:"observations"`
	AmountArgument string            `json:"amount_argument"`
	FromArgument   string            `json:"sender_argument"`
	ToArgument     string            `json:"receiver_argument"`
	WriteOrder     []string          `json:"write_order"`
	GuardKinds     []string          `json:"guard_kinds"`
	Symbols        map[string]string `json:"symbols"`
	FullyGuarded   bool              `json:"closed_arithmetic_guards_complete"`
	Scope          string            `json:"scope"`
	Cases          []TransferCase    `json:"source_transition_cases"`
	kernel         *transferKernel
}

type transferMatch struct {
	u                *factUnit
	f                *ast.FuncDecl
	pos              int
	args             *ast.Ident
	keys             map[*ast.Object]string
	amount, from, to *ast.Ident
	kernel           *transferKernel
	observations     []Evidence
	errors           map[*ast.Object]bool
}

func stdCall(c *ast.CallExpr, imports map[string]string, path, name string) bool {
	sel, ok := c.Fun.(*ast.SelectorExpr)
	if !ok || sel.Sel.Name != name {
		return false
	}
	id, ok := sel.X.(*ast.Ident)
	return ok && id.Obj == nil && imports[id.Name] == path
}

func localID(e ast.Expr) (*ast.Ident, bool) {
	id, ok := e.(*ast.Ident)
	return id, ok && id.Name != "_" && id.Obj != nil
}
func boundID(e ast.Expr, id *ast.Ident) bool {
	v, ok := e.(*ast.Ident)
	return ok && id != nil && v.Obj == id.Obj && v.Name == id.Name
}

func (m *transferMatch) current() ast.Stmt {
	if m.pos >= len(m.f.Body.List) {
		return nil
	}
	return m.f.Body.List[m.pos]
}

func (m *transferMatch) pureError(body *ast.BlockStmt) bool {
	ok := true
	ast.Inspect(body, func(n ast.Node) bool {
		if _, yes := n.(*ast.FuncLit); yes {
			ok = false
			return false
		}
		c, yes := n.(*ast.CallExpr)
		if !yes {
			return true
		}
		if stdCall(c, m.u.imports, "chainmaker.org/chainmaker/contract-sdk-go/v2/sdk", "Error") || stdCall(c, m.u.imports, "fmt", "Sprintf") {
			return true
		}
		if sel, yes := c.Fun.(*ast.SelectorExpr); yes && sel.Sel.Name == "Error" && len(c.Args) == 0 {
			if id, yes := sel.X.(*ast.Ident); yes && m.errors[id.Obj] {
				return true
			}
		}
		ok = false
		return false
	})
	return ok
}

func (m *transferMatch) checkedPair(method string, arg ast.Expr, path string) (*ast.Ident, bool) {
	a, ok := m.current().(*ast.AssignStmt)
	if !ok || len(a.Lhs) != 2 || len(a.Rhs) != 1 {
		return nil, false
	}
	id, ok := localID(a.Lhs[0])
	if !ok {
		return nil, false
	}
	er, ok := localID(a.Lhs[1])
	if !ok {
		return nil, false
	}
	c, ok := a.Rhs[0].(*ast.CallExpr)
	if !ok || len(c.Args) != 1 {
		return nil, false
	}
	if path == "sdk" {
		if sdkCallName(c, m.u.imports) != method {
			return nil, false
		}
	} else if !stdCall(c, m.u.imports, path, method) {
		return nil, false
	}
	if arg != nil {
		if v, ok := arg.(*ast.Ident); !ok || !boundID(c.Args[0], v) {
			return nil, false
		}
	}
	if m.pos+1 >= len(m.f.Body.List) || !errorReject(m.f.Body.List[m.pos+1], er, m.u.imports) {
		return nil, false
	}
	m.errors[er.Obj] = true
	guard := m.f.Body.List[m.pos+1].(*ast.IfStmt)
	if !m.pureError(guard.Body) {
		return nil, false
	}
	m.observations = append(m.observations, m.u.evidence(c))
	m.pos += 2
	return id, true
}

func (m *transferMatch) inputString(e ast.Expr) (string, bool) {
	c, ok := e.(*ast.CallExpr)
	if !ok || len(c.Args) != 1 {
		return "", false
	}
	id, ok := c.Fun.(*ast.Ident)
	if !ok || id.Name != "string" || id.Obj != nil {
		return "", false
	}
	index, ok := c.Args[0].(*ast.IndexExpr)
	if !ok || !boundID(index.X, m.args) {
		return "", false
	}
	return literalString(index.Index)
}

func (m *transferMatch) prefix() (string, bool) {
	a, ok := m.current().(*ast.AssignStmt)
	if !ok || len(a.Lhs) != 1 || len(a.Rhs) != 1 {
		return "", false
	}
	id, ok := localID(a.Lhs[0])
	if !ok {
		return "", false
	}
	c, ok := a.Rhs[0].(*ast.CallExpr)
	if !ok || sdkCallName(c, m.u.imports) != "GetArgs" || len(c.Args) != 0 {
		return "", false
	}
	m.args = id
	m.pos++
	for i := 0; i < 2; i++ {
		a, ok := m.current().(*ast.AssignStmt)
		if !ok || len(a.Lhs) != 1 || len(a.Rhs) != 1 {
			return "", false
		}
		key, ok := localID(a.Lhs[0])
		if !ok {
			return "", false
		}
		name, ok := m.inputString(a.Rhs[0])
		if !ok || name == "" {
			return "", false
		}
		m.keys[key.Obj] = name
		m.pos++
	}
	a, ok = m.current().(*ast.AssignStmt)
	if !ok || len(a.Rhs) != 1 {
		return "", false
	}
	parse, ok := a.Rhs[0].(*ast.CallExpr)
	if !ok || len(parse.Args) != 1 {
		return "", false
	}
	name, ok := m.inputString(parse.Args[0])
	if !ok || name == "" {
		return "", false
	}
	m.amount, ok = m.checkedPair("Atoi", nil, "strconv")
	return name, ok
}

func (m *transferMatch) guards() bool {
	for {
		g, ok := m.current().(*ast.IfStmt)
		if !ok {
			return true
		}
		if g.Init != nil || g.Else != nil || !returnsSDKError(g.Body, m.u.imports) || !m.pureError(g.Body) {
			return false
		}
		parts, ok := m.guardParts(g.Cond)
		if !ok {
			return false
		}
		m.kernel.guards = append(m.kernel.guards, parts...)
		m.observations = append(m.observations, m.u.evidence(g))
		m.pos++
	}
}

func (m *transferMatch) guardParts(e ast.Expr) ([]transferGuard, bool) {
	b, ok := e.(*ast.BinaryExpr)
	if !ok {
		return nil, false
	}
	if b.Op == token.LOR {
		a, ok := m.guardParts(b.X)
		if !ok {
			return nil, false
		}
		c, ok := m.guardParts(b.Y)
		return append(a, c...), ok
	}
	value, lit := numericLiteral(b.Y)
	if boundID(b.X, m.amount) && lit {
		switch b.Op {
		case token.LSS:
			return []transferGuard{{"amount_below", value}}, true
		case token.LEQ:
			if value < 9223372036854775807 {
				return []transferGuard{{"amount_below", value + 1}}, true
			}
		case token.GTR:
			return []transferGuard{{"amount_above", value}}, true
		}
	}
	if (boundID(b.X, m.from) || boundID(b.X, m.to)) && lit && value == 0 && b.Op == token.LSS {
		kind := "sender_negative"
		if boundID(b.X, m.to) {
			kind = "receiver_negative"
		}
		return []transferGuard{{kind, 0}}, true
	}
	if boundID(b.X, m.from) && boundID(b.Y, m.amount) && b.Op == token.LSS {
		return []transferGuard{{"insufficient_balance", 0}}, true
	}
	if b.Op == token.EQL {
		x, xok := b.X.(*ast.Ident)
		y, yok := b.Y.(*ast.Ident)
		if xok && yok && x.Obj != y.Obj && m.keys[x.Obj] != "" && m.keys[y.Obj] != "" {
			return []transferGuard{{"same_account", 0}}, true
		}
	}
	if boundID(b.X, m.to) && b.Op == token.GTR {
		minus, ok := b.Y.(*ast.BinaryExpr)
		if !ok || minus.Op != token.SUB || !boundID(minus.Y, m.amount) {
			return nil, false
		}
		limit, ok := minus.X.(*ast.SelectorExpr)
		if !ok || limit.Sel.Name != "MaxInt" {
			return nil, false
		}
		pkg, ok := limit.X.(*ast.Ident)
		if !ok || pkg.Obj != nil || m.u.imports[pkg.Name] != "math" {
			return nil, false
		}
		return []transferGuard{{"receiver_upper_bound", 0}}, true
	}
	return nil, false
}

func (m *transferMatch) balance() (*ast.Ident, *ast.Ident, bool) {
	a, ok := m.current().(*ast.AssignStmt)
	if !ok || len(a.Rhs) != 1 {
		return nil, nil, false
	}
	call, ok := a.Rhs[0].(*ast.CallExpr)
	if !ok || len(call.Args) != 1 {
		return nil, nil, false
	}
	key, ok := localID(call.Args[0])
	if !ok || m.keys[key.Obj] == "" {
		return nil, nil, false
	}
	text, ok := m.checkedPair("GetStateFromKey", key, "sdk")
	if !ok {
		return nil, nil, false
	}
	value, ok := m.checkedPair("Atoi", text, "strconv")
	return value, key, ok
}

func (m *transferMatch) update(id *ast.Ident, op token.Token) bool {
	a, ok := m.current().(*ast.AssignStmt)
	if !ok || a.Tok != op || len(a.Lhs) != 1 || len(a.Rhs) != 1 || !boundID(a.Lhs[0], id) || !boundID(a.Rhs[0], m.amount) {
		return false
	}
	m.observations = append(m.observations, m.u.evidence(a))
	m.pos++
	return true
}

func (m *transferMatch) write(fromKey, toKey *ast.Ident) (string, bool) {
	stmt := m.current()
	a, ok := stmt.(*ast.AssignStmt)
	next := m.pos + 1
	if g, yes := stmt.(*ast.IfStmt); yes {
		a, ok = g.Init.(*ast.AssignStmt)
		next = m.pos
	}
	if !ok || len(a.Lhs) != 1 || len(a.Rhs) != 1 || next >= len(m.f.Body.List) {
		return "", false
	}
	er, ok := localID(a.Lhs[0])
	if !ok {
		return "", false
	}
	c, ok := a.Rhs[0].(*ast.CallExpr)
	if !ok || sdkCallName(c, m.u.imports) != "PutStateFromKey" || len(c.Args) != 2 {
		return "", false
	}
	role := ""
	var value *ast.Ident
	if boundID(c.Args[0], fromKey) {
		role = "sender"
		value = m.from
	} else if boundID(c.Args[0], toKey) {
		role = "receiver"
		value = m.to
	} else {
		return "", false
	}
	format, ok := c.Args[1].(*ast.CallExpr)
	if !ok || !stdCall(format, m.u.imports, "strconv", "Itoa") || len(format.Args) != 1 || !boundID(format.Args[0], value) {
		return "", false
	}
	if !errorReject(m.f.Body.List[next], er, m.u.imports) {
		return "", false
	}
	m.errors[er.Obj] = true
	if !m.pureError(m.f.Body.List[next].(*ast.IfStmt).Body) {
		return "", false
	}
	m.observations = append(m.observations, m.u.evidence(c))
	m.pos = next + 1
	return role, true
}

func (m *transferMatch) success() bool {
	if m.pos != len(m.f.Body.List)-1 {
		return false
	}
	ret, ok := m.current().(*ast.ReturnStmt)
	if !ok || len(ret.Results) != 1 {
		return false
	}
	c, ok := ret.Results[0].(*ast.CallExpr)
	if !ok || !stdCall(c, m.u.imports, "chainmaker.org/chainmaker/contract-sdk-go/v2/sdk", "Success") || len(c.Args) != 1 {
		return false
	}
	if id, ok := c.Args[0].(*ast.Ident); ok && id.Obj == nil && id.Name == "nil" {
		return true
	}
	bytes, ok := c.Args[0].(*ast.CallExpr)
	if !ok || len(bytes.Args) != 1 {
		return false
	}
	typ, ok := bytes.Fun.(*ast.ArrayType)
	if !ok || typ.Len != nil {
		return false
	}
	elt, ok := typ.Elt.(*ast.Ident)
	if !ok || elt.Name != "byte" || elt.Obj != nil {
		return false
	}
	_, ok = literalString(bytes.Args[0])
	return ok
}

func buildTransferTraces(s Snapshot) []TransferTrace {
	out := []TransferTrace{}
	if sdkReference(s).Status != "DECLARED_VERSION_MATCH" {
		return out
	}
	units := []*factUnit{}
	counts := map[string]int{}
	packageName := ""
	for _, file := range s.Manifest.Files {
		if !strings.HasSuffix(file.Path, ".go") {
			continue
		}
		fs := token.NewFileSet()
		tree, err := parser.ParseFile(fs, file.Path, file.Data, 0)
		if err != nil {
			return out
		}
		if packageName != "" && packageName != tree.Name.Name {
			return out
		}
		packageName = tree.Name.Name
		u := &factUnit{file, tree, fs, factImports(tree)}
		units = append(units, u)
		for _, d := range tree.Decls {
			if fn, ok := d.(*ast.FuncDecl); ok {
				counts[fn.Name.Name]++
			}
		}
	}
	for _, u := range units {
		for _, d := range u.tree.Decls {
			fn, ok := d.(*ast.FuncDecl)
			if !ok || fn.Body == nil || counts[fn.Name.Name] != 1 || len(fn.Body.List) > 80 || len(fn.Type.Params.List) != 0 || !replayEntryFound(units, fn) {
				continue
			}
			m := &transferMatch{u: u, f: fn, keys: map[*ast.Object]string{}, errors: map[*ast.Object]bool{}, kernel: &transferKernel{}}
			amountArg, ok := m.prefix()
			if !ok || !m.guards() {
				continue
			}
			from, fromKey, ok := m.balance()
			if !ok {
				continue
			}
			m.from = from
			if !m.guards() {
				continue
			}
			to, toKey, ok := m.balance()
			if !ok || from.Obj == to.Obj || fromKey.Obj == toKey.Obj {
				continue
			}
			m.to = to
			if !m.guards() || !m.update(from, token.SUB_ASSIGN) || !m.update(to, token.ADD_ASSIGN) {
				continue
			}
			a, ok := m.write(fromKey, toKey)
			if !ok {
				continue
			}
			b, ok := m.write(fromKey, toKey)
			if !ok || a == b || !m.success() {
				continue
			}
			m.kernel.writeOrder = []string{a, b}
			m.kernel.keysAlwaysAlias = m.keys[fromKey.Obj] == m.keys[toKey.Obj]
			e := u.evidence(fn)
			id := "tf_" + Hash([]byte(TransferFactsVersion + "\x00" + s.Digest + "\x00" + string(JSON(e))))[:32]
			kinds := []string{}
			for _, g := range m.kernel.guards {
				kinds = append(kinds, g.kind)
			}
			out = append(out, TransferTrace{Version: TransferFactsVersion, ID: id, Function: fn.Name.Name, Evidence: e, Observations: m.observations, AmountArgument: amountArg, FromArgument: m.keys[fromKey.Obj], ToArgument: m.keys[toKey.Obj], WriteOrder: m.kernel.writeOrder, GuardKinds: kinds, Symbols: map[string]string{"sender_balance": from.Name, "receiver_balance": to.Name, "amount": m.amount.Name, "sender_key": fromKey.Name, "receiver_key": toKey.Name}, FullyGuarded: m.kernel.fullyGuarded() && len(s.Policy.Numeric) == 0, Scope: "Conditional AST transition with successful SDK reads and both writes; native int width explicit, totals count distinct keys, same-key final value follows write order. No uploaded source execution, real commit/rollback, caller trust or whole-business conservation proof.", Cases: m.kernel.examples(), kernel: m.kernel})
		}
	}
	return out
}
