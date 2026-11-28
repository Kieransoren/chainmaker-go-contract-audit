package audit

import (
	"bytes"
	"go/ast"
	"go/format"
	"go/parser"
	"go/token"
	"regexp"
	"sort"
	"strings"
)

const SDKSuccessPathPolicy222 = "source-necessary-sdk-success-path/1.0"

// A necessary error==nil condition on the explicitly shown Success path.
// This record does not establish helper purity, argument value flow or reachability.
type SDKSuccessPath222 struct {
	Policy            string     `json:"policy"`
	SourceDigest      string     `json:"source_digest"`
	Owner             Evidence   `json:"finding_owner"`
	ResponseFunctions []Evidence `json:"response_functions"`
	CallEdges         []Evidence `json:"ordinary_call_edges"`
	Scope             string     `json:"scope"`
}
type sdkPathIndex222 struct {
	digest    string
	functions []factFunction
	ordinary  map[string][]factFunction
	names     map[string]int
}

func buildSDKPathIndex222(s Snapshot) *sdkPathIndex222 {
	x := &sdkPathIndex222{digest: s.Digest, ordinary: map[string][]factFunction{}, names: map[string]int{}}
	size, files := 0, 0
	pkg := ""
	for _, f := range s.Manifest.Files {
		if !strings.HasSuffix(f.Path, ".go") {
			continue
		}
		size += len(f.Data)
		files++
		if size > 256*1024 || files > 64 {
			return nil
		}
		fs := token.NewFileSet()
		tree, e := parser.ParseFile(fs, f.Path, f.Data, 0)
		if e != nil || pkg != "" && pkg != tree.Name.Name {
			return nil
		}
		pkg = tree.Name.Name
		u := &factUnit{f, tree, fs, factImports(tree)}
		for _, d := range tree.Decls {
			if fn, ok := d.(*ast.FuncDecl); ok {
				v := factFunction{u, fn}
				x.functions = append(x.functions, v)
				if fn.Recv == nil {
					x.ordinary[fn.Name.Name] = append(x.ordinary[fn.Name.Name], v)
					x.names[fn.Name.Name]++
				}
			}
			if g, ok := d.(*ast.GenDecl); ok {
				for _, sp := range g.Specs {
					switch v := sp.(type) {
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
	if len(x.functions) > 128 {
		return nil
	}
	return x
}
func (x *sdkPathIndex222) callee(c *ast.CallExpr, u *factUnit) (factFunction, bool) {
	id, ok := c.Fun.(*ast.Ident)
	if !ok || c.Ellipsis.IsValid() || id.Obj != nil && id.Obj.Kind != ast.Fun || u.imports[id.Name] != "" || x.names[id.Name] != 1 || len(x.ordinary[id.Name]) != 1 {
		return factFunction{}, false
	}
	f := x.ordinary[id.Name][0]
	if id.Obj != nil && id.Obj.Decl != f.decl {
		return factFunction{}, false
	}
	return f, true
}
func pathBody222(f factFunction) bool {
	if f.decl.Body == nil || len(f.decl.Body.List) > 80 || f.decl.Type.TypeParams != nil {
		return false
	}
	valid := true
	ast.Inspect(f.decl.Body, func(n ast.Node) bool {
		switch n.(type) {
		case *ast.DeferStmt, *ast.GoStmt, *ast.FuncLit, *ast.BranchStmt, *ast.LabeledStmt, *ast.RangeStmt, *ast.ForStmt, *ast.SwitchStmt, *ast.TypeSwitchStmt, *ast.SelectStmt:
			valid = false
			return false
		}
		return valid
	})
	return valid
}
func responseType222(f factFunction) bool {
	r := f.decl.Type.Results
	if r == nil || len(r.List) != 1 || len(r.List[0].Names) != 0 {
		return false
	}
	sel, ok := r.List[0].Type.(*ast.SelectorExpr)
	if !ok || sel.Sel.Name != "Response" {
		return false
	}
	id, ok := sel.X.(*ast.Ident)
	return ok && id.Obj == nil && f.unit.imports[id.Name] == "chainmaker.org/chainmaker/contract-sdk-go/v2/pb/protogo"
}
func localSDKGuard222(f factFunction) (*ast.CallExpr, *ast.IfStmt, ast.Stmt, bool) {
	if !responseType222(f) || !pathBody222(f) || len(f.decl.Body.List) < 2 {
		return nil, nil, nil, false
	}
	list := f.decl.Body.List
	ret := list[len(list)-1]
	if _, ok := successCall218(ret, f.unit); !ok {
		return nil, nil, nil, false
	}
	successes, writes := 0, 0
	ast.Inspect(f.decl.Body, func(n ast.Node) bool {
		if c, ok := n.(*ast.CallExpr); ok {
			if packageCall211(c, f.unit, "chainmaker.org/chainmaker/contract-sdk-go/v2/sdk", "Success") {
				successes++
			}
			if stateWriteName(sdkCallName(c, f.unit.imports)) {
				writes++
			}
		}
		return true
	})
	if successes != 1 || writes != 1 {
		return nil, nil, nil, false
	}
	for i, stmt := range list[:len(list)-1] {
		var a *ast.AssignStmt
		var g *ast.IfStmt
		if v, ok := stmt.(*ast.IfStmt); ok {
			g = v
			a, _ = v.Init.(*ast.AssignStmt)
		} else {
			a, _ = stmt.(*ast.AssignStmt)
			if i+1 < len(list) {
				g, _ = list[i+1].(*ast.IfStmt)
				if g != nil && g.Init != nil {
					g = nil
				}
			}
		}
		if a == nil || g == nil || len(a.Lhs) != 1 || len(a.Rhs) != 1 || a.Tok != token.DEFINE && a.Tok != token.ASSIGN {
			continue
		}
		id, ok := a.Lhs[0].(*ast.Ident)
		if !ok || id.Name == "_" || id.Obj == nil {
			continue
		}
		decl, ok := id.Obj.Decl.(ast.Node)
		if !ok || decl.Pos() < f.decl.Body.Pos() || decl.End() > f.decl.Body.End() {
			continue
		}
		call, ok := a.Rhs[0].(*ast.CallExpr)
		if !ok || call.Ellipsis.IsValid() {
			continue
		}
		method := sdkCallName(call, f.unit.imports)
		arity := 3
		if method == "PutStateFromKey" {
			arity = 2
		}
		if method != "PutState" && method != "PutStateByte" && method != "PutStateFromKey" || len(call.Args) != arity || !errorReject(g, id, f.unit.imports) {
			continue
		}
		r := g.Body.List[0].(*ast.ReturnStmt)
		c := r.Results[0].(*ast.CallExpr)
		if c.Ellipsis.IsValid() || len(c.Args) != 1 {
			continue
		}
		return call, g, ret, true
	}
	return nil, nil, nil, false
}

// Walk only a unique terminal ordinary response delegation. Calls and all prefix
// statements are assumed to complete normally; no branch reachability is claimed.
func (x *sdkPathIndex222) responsePath(root factFunction) (factFunction, *ast.CallExpr, *ast.IfStmt, ast.Stmt, []Evidence, []Evidence, bool) {
	seen := map[*ast.FuncDecl]bool{}
	route := []Evidence{}
	edges := []Evidence{}
	f := root
	for depth := 0; depth < 8; depth++ {
		if seen[f.decl] || !responseType222(f) || !pathBody222(f) {
			break
		}
		seen[f.decl] = true
		route = append(route, f.unit.evidence(f.decl))
		if c, g, r, ok := localSDKGuard222(f); ok {
			return f, c, g, r, route, edges, true
		}
		if len(f.decl.Body.List) != 1 {
			break
		}
		r, ok := f.decl.Body.List[0].(*ast.ReturnStmt)
		if !ok || len(r.Results) != 1 {
			break
		}
		call, ok := r.Results[0].(*ast.CallExpr)
		if !ok {
			break
		}
		next, ok := x.callee(call, f.unit)
		if !ok {
			break
		}
		edges = append(edges, f.unit.evidence(call))
		f = next
	}
	return factFunction{}, nil, nil, nil, nil, nil, false
}
func (x *sdkPathIndex222) uniqueMethod(root factFunction, method string) bool {
	active := map[*ast.FuncDecl]bool{}
	steps, count := 0, 0
	valid := true
	var visit func(factFunction)
	visit = func(f factFunction) {
		steps++
		if steps > 32 || active[f.decl] || f.decl.Body == nil {
			valid = false
			return
		}
		active[f.decl] = true
		ast.Inspect(f.decl.Body, func(n ast.Node) bool {
			if !valid {
				return false
			}
			if _, ok := n.(*ast.FuncLit); ok {
				valid = false
				return false
			}
			c, ok := n.(*ast.CallExpr)
			if !ok {
				return true
			}
			if sdkCallName(c, f.unit.imports) == method {
				count++
				if count > 1 {
					valid = false
					return false
				}
			}
			if callee, ok := x.callee(c, f.unit); ok {
				visit(callee)
			}
			return valid
		})
		active[f.decl] = false
	}
	visit(root)
	return valid && count == 1
}
func sourceSDKPathDependency222(s Snapshot, f Finding) *SourceSDKDependency216 {
	if !s.sdkPaths222 || !s.sourceDependencies216 || !sourceFixPins217(s) || Hash(JSON(s.Manifest)) != s.Digest || ValidateEvidence(s, f.Evidence) != nil {
		return nil
	}
	if f.Category != "CM-G01" && f.Category != "CM-G02" && f.Category != "CM-G03" && f.Category != "CM-G05" {
		return nil
	}
	x := s.sdkPathIndex222
	if x == nil || x.digest != s.Digest {
		return nil
	}
	owners := []factFunction{}
	for _, fn := range x.functions {
		e := fn.unit.evidence(fn.decl)
		if e.File == f.Evidence.File && e.Start <= f.Evidence.Start && f.Evidence.End <= e.End {
			owners = append(owners, fn)
		}
	}
	if len(owners) != 1 {
		return nil
	}
	owner := owners[0]
	root := owner
	edges := []Evidence{}
	seen := map[*ast.FuncDecl]bool{}
	for depth := 0; !responseType222(root); depth++ {
		if depth >= 8 || root.decl.Recv != nil || seen[root.decl] {
			return nil
		}
		seen[root.decl] = true
		var parent factFunction
		var edge Evidence
		count := 0
		for _, fn := range x.functions {
			if fn.decl.Body == nil {
				continue
			}
			ast.Inspect(fn.decl.Body, func(n ast.Node) bool {
				if _, ok := n.(*ast.FuncLit); ok {
					return false
				}
				if c, ok := n.(*ast.CallExpr); ok {
					if callee, ok := x.callee(c, fn.unit); ok && callee.decl == root.decl {
						count++
						parent = fn
						edge = fn.unit.evidence(c)
					}
				}
				return true
			})
		}
		if count != 1 || !pathBody222(parent) || len(parent.decl.Body.List) != 1 {
			return nil
		}
		ret, ok := parent.decl.Body.List[0].(*ast.ReturnStmt)
		if !ok || len(ret.Results) != 1 {
			return nil
		}
		outer, ok := ret.Results[0].(*ast.CallExpr)
		if !ok {
			return nil
		}
		callee, ok := x.callee(outer, parent.unit)
		if !ok || !responseType222(callee) {
			return nil
		}
		// The finding's helper must be in a delegated argument, not an unrelated log.
		inside := false
		for _, arg := range outer.Args {
			e := parent.unit.evidence(arg)
			inside = inside || e.Start <= edge.Start && edge.End <= e.End
		}
		if !inside {
			return nil
		}
		edges = append(edges, edge)
		root = parent
	}
	writer, call, guard, success, route, delegations, ok := x.responsePath(root)
	if !ok {
		return nil
	}
	method := sdkCallName(call, writer.unit.imports)
	if !x.uniqueMethod(root, method) {
		return nil
	}
	ref := sdkReference(s)
	if ref.Status != "DECLARED_VERSION_MATCH" && ref.Status != "REFERENCE_ONLY_UNDECLARED_SDK" || ref.Methods[method] == "" {
		return nil
	}
	path := &SDKSuccessPath222{Policy: SDKSuccessPathPolicy222, SourceDigest: s.Digest, Owner: owner.unit.evidence(owner.decl), ResponseFunctions: route, CallEdges: append(edges, delegations...), Scope: "Bounded necessary nil-error condition on the shown canonical Success path, possibly through unique ordinary response delegation. Prefix/argument/helper completion is assumed. Not helper purity, payload value-flow, whole-program typing, prefix reachability, actual SDK effects, persistence/commit/rollback or whole-finding/advice proof."}
	d := &SourceSDKDependency216{Path222: path, Actor: "HOST_NECESSARY_SDK_PATH_VERIFIER", Policy: SDKSuccessPathPolicy222, SourceDigest: s.Digest, SDKStatus: ref.Status, SDKInterfaceSHA: ref.InterfaceSHA, Helper: owner.decl.Name.Name, Caller: writer.decl.Name.Name, SDKMethod: method, HelperEvidence: path.Owner, CallerEvidence: writer.unit.evidence(writer.decl), WriteEvidence: writer.unit.evidence(call), ErrorGuard: writer.unit.evidence(guard), Success: writer.unit.evidence(success), Required: "The shown SDK call returns error==nil before the shown Success can be reached, assuming all other shown path steps complete normally.", Scope: path.Scope}
	for a, p := range writer.unit.imports {
		if p == "chainmaker.org/chainmaker/contract-sdk-go/v2/sdk" {
			d.SDKAliases = append(d.SDKAliases, a)
		}
	}
	sort.Strings(d.SDKAliases)
	refs := []Evidence{d.HelperEvidence, d.CallerEvidence, d.WriteEvidence, d.ErrorGuard, d.Success}
	refs = append(refs, path.CallEdges...)
	refs = append(refs, path.ResponseFunctions...)
	for _, e := range refs {
		if ValidateEvidence(s, e) != nil {
			return nil
		}
	}
	d.ID = "sd_" + Hash(JSON(d))[:32]
	return d
}

var sourceWriteEffect222 = regexp.MustCompile(sourceWriteEffect216.String() + `|并持久化|(?:最终)?经[ \t]*[A-Za-z_][A-Za-z0-9_]{0,64}[ \t]*写入链(?:上)?状态`)

func sdkPathCallMatches222(text string, d SourceSDKDependency216) bool {
	e, err := parser.ParseExpr(text)
	if err != nil {
		return false
	}
	c, ok := e.(*ast.CallExpr)
	if !ok || c.Ellipsis.IsValid() || !sourceWriteCallee217(c.Fun, d) {
		return false
	}
	if len(c.Args) == 0 {
		return true
	}
	e, err = parser.ParseExpr(d.WriteEvidence.Quote)
	if err != nil {
		return false
	}
	want, ok := e.(*ast.CallExpr)
	if !ok || len(want.Args) != len(c.Args) {
		return false
	}
	for i, arg := range c.Args {
		a, b := bytes.Buffer{}, bytes.Buffer{}
		if format.Node(&a, token.NewFileSet(), arg) != nil || format.Node(&b, token.NewFileSet(), want.Args[i]) != nil || a.String() != b.String() {
			return false
		}
	}
	return true
}
func normalizedSDKPathProse222(text string, d SourceSDKDependency216) (string, bool) {
	if len(text) > 8192 {
		return "", false
	}
	out := []byte(text)
	at := 0
	for count := 0; at < len(text); count++ {
		loc := proseCallStart217.FindStringIndex(text[at:])
		if loc == nil {
			break
		}
		if count >= 32 {
			return "", false
		}
		start := at + loc[0]
		if start > 0 && asciiIdentifierByte217(text[start-1]) {
			at = start + 1
			continue
		}
		end, ok := proseCallEnd217(text, start)
		if !ok {
			maskProse217(out, start, len(out), "_")
			break
		}
		term := "_"
		if sdkPathCallMatches222(text[start:end], d) {
			term = d.SDKMethod
			normalizeImmediateSDKAnaphora(text, start, end, d, out)
		}
		maskProse217(out, start, end, term)
		at = end
	}
	text = string(out)
	needle := d.SDKMethod
	for at = 0; at < len(text); {
		i := strings.Index(text[at:], needle)
		if i < 0 {
			break
		}
		start := at + i
		end := start + len(needle)
		at = end
		if start > 0 && asciiIdentifierByte217(text[start-1]) || end < len(text) && asciiIdentifierByte217(text[end]) {
			continue
		}
		q := dottedOutcomeQualifier207.FindStringIndex(text[:start])
		if q == nil {
			continue
		}
		term := "_"
		e, err := parser.ParseExpr(text[q[0]:end])
		if err == nil && sourceWriteCallee217(e, d) {
			term = d.SDKMethod
		}
		maskProse217(out, q[0], end, term)
	}
	return string(out), true
}
