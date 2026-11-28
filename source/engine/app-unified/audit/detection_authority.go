package audit

import (
	"go/ast"
	"go/token"
)

// AuthorityBinding is a source-side check associated with the write it
// precedes. The authority of ledger initialization is outside this proof.
type AuthorityBinding struct {
	Kind           string         `json:"kind"`
	IdentityMethod string         `json:"identity_method"`
	IdentityScope  string         `json:"identity_scope"`
	Identity       Evidence       `json:"identity_source"`
	Authority      Evidence       `json:"authority_source"`
	Decision       Evidence       `json:"deny_on_mismatch"`
	RoleRead       *RoleStateRead `json:"role_state_read,omitempty"`
}

type detectionAuthority struct {
	AuthorityBinding
	resource     detectionValue
	lookupMethod string
}

type authorityRead struct {
	evidence Evidence
	method   string
	scope    string
	keys     []detectionValue
	checked  bool
}

const senderAttributeMatch = "SDK_TRANSACTION_SENDER_ATTRIBUTE_LITERAL"

func senderAttributeScope(method string) string {
	switch method {
	case "GetSenderOrgId":
		return "TRANSACTION_SENDER_ORGANIZATION"
	case "GetSenderRole":
		return "TRANSACTION_SENDER_ROLE"
	default:
		return ""
	}
}

func detectionIdentityScope(method string) string {
	switch method {
	case "Origin", "GetSenderAddr":
		return "TRANSACTION_ORIGIN_ADDRESS"
	case "Sender":
		return "IMMEDIATE_CALLER_ADDRESS"
	case "GetSenderPk":
		return "TRANSACTION_SENDER_PUBLIC_KEY"
	default:
		return ""
	}
}

func bindAuthority(kind string, identity, lookup *authorityRead, decision Evidence, resource detectionValue) detectionAuthority {
	return detectionAuthority{
		AuthorityBinding: AuthorityBinding{
			Kind: kind, IdentityMethod: identity.method, IdentityScope: identity.scope,
			Identity: identity.evidence, Authority: lookup.evidence, Decision: decision,
		},
		resource: resource, lookupMethod: lookup.method,
	}
}

func (a detectionAuthority) matchesSDK(ref SDKReference) bool {
	if ref.Status != "DECLARED_VERSION_MATCH" || ref.Methods[a.IdentityMethod] != a.IdentityMethod+"() (string, error)" {
		return false
	}
	if a.Kind == senderAttributeMatch {
		return ref.InterfaceSHA == sdkInterface240SHA && (ref.DeclaredVersion == "v2.3.10" || ref.DeclaredVersion == "v2.4.0")
	}
	return ref.Methods[a.lookupMethod] != ""
}

// Locate a read-only error guard that binds the SDK caller to a ledger
// subject, or checks a role stored under that caller's key. Only the exact
// rejecting comparison and the checked reads are interpreted.
func detectionNamedAuthority(guard ruleFunction, values map[*ast.Object]detectionValue, senderAttributes bool) []detectionAuthority {
	p, fn := guard.p, guard.fn
	reads := map[*ast.Object]*authorityRead{}
	var pendingError *ast.Ident
	var pendingRead *authorityRead
	var bindings []detectionAuthority
	for _, stmt := range fn.Body.List {
		switch n := stmt.(type) {
		case *ast.AssignStmt:
			if n.Tok != token.DEFINE || len(n.Lhs) != 2 || len(n.Rhs) != 1 {
				return nil
			}
			target, ok := n.Lhs[0].(*ast.Ident)
			errID, errOK := n.Lhs[1].(*ast.Ident)
			call, callOK := n.Rhs[0].(*ast.CallExpr)
			if !ok || !errOK || !callOK || target.Obj == nil || errID.Obj == nil || call.Ellipsis.IsValid() {
				return nil
			}
			method := sdkCallName(call, p.imports)
			read := &authorityRead{evidence: detectionEvidence(p, call), method: method, scope: detectionIdentityScope(method)}
			switch {
			case read.scope != "" || senderAttributes && senderAttributeScope(method) != "":
				if len(call.Args) != 0 {
					return nil
				}
			case method == "GetState" || method == "GetStateFromKey":
				if len(call.Args) != detectionKeys(method) {
					return nil
				}
				for _, arg := range call.Args {
					read.keys = append(read.keys, detectionString(arg, values))
				}
			default:
				return nil
			}
			reads[target.Obj] = read
			values[target.Obj] = detectionValue{object: target.Obj, definition: stmt.Pos()}
			pendingError, pendingRead = errID, read
		case *ast.IfStmt:
			if guardReturnsReadError(n, pendingError, p) {
				pendingRead.checked = true
				pendingRead, pendingError = nil, nil
				continue
			}
			if senderAttributes {
				if checked := senderAttributeComparisons(n, p, reads); len(checked) != 0 {
					bindings = append(bindings, checked...)
					continue
				}
			}
			binding, ok := authorityComparison(n, p, reads, values)
			if !ok {
				return nil
			}
			bindings = append(bindings, binding)
		case *ast.ReturnStmt:
			if len(n.Results) == 1 && nilLiteral(n.Results[0]) {
				return bindings
			}
			return nil
		default:
			return nil
		}
	}
	return nil
}

// Returning an error for either mismatch makes both equalities necessary for
// continuation. Rejecting only when both mismatch has a different meaning.
func senderAttributeComparisons(stmt *ast.IfStmt, p parsed, reads map[*ast.Object]*authorityRead) []detectionAuthority {
	if stmt.Init != nil || stmt.Else != nil || len(stmt.Body.List) != 1 {
		return nil
	}
	ret, ok := stmt.Body.List[0].(*ast.ReturnStmt)
	if !ok || !guardReturnsConcreteError(ret, p) {
		return nil
	}
	cond, ok := unparen217(stmt.Cond).(*ast.BinaryExpr)
	if !ok {
		return nil
	}
	decision := detectionEvidence(p, stmt)
	if cond.Op == token.LOR {
		left, leftOK := senderAttributeComparison(cond.X, p, reads, decision)
		right, rightOK := senderAttributeComparison(cond.Y, p, reads, decision)
		if leftOK && rightOK && left.IdentityScope != right.IdentityScope {
			return []detectionAuthority{left, right}
		}
		return nil
	}
	if check, ok := senderAttributeComparison(cond, p, reads, decision); ok {
		return []detectionAuthority{check}
	}
	return nil
}

func senderAttributeComparison(expr ast.Expr, p parsed, reads map[*ast.Object]*authorityRead, decision Evidence) (detectionAuthority, bool) {
	cond, ok := unparen217(expr).(*ast.BinaryExpr)
	if !ok || cond.Op != token.NEQ {
		return detectionAuthority{}, false
	}
	value, expected := unparen217(cond.X), unparen217(cond.Y)
	id, ok := value.(*ast.Ident)
	if !ok {
		id, ok = expected.(*ast.Ident)
		expected = value
	}
	if !ok {
		return detectionAuthority{}, false
	}
	read := reads[id.Obj]
	if read == nil || !read.checked {
		return detectionAuthority{}, false
	}
	scope := senderAttributeScope(read.method)
	literal := detectionString(expected, nil)
	if scope == "" || !literal.known || literal.value == "" {
		return detectionAuthority{}, false
	}
	return detectionAuthority{AuthorityBinding: AuthorityBinding{
		Kind: senderAttributeMatch, IdentityMethod: read.method, IdentityScope: scope,
		Identity: read.evidence, Authority: detectionEvidence(p, expected), Decision: decision,
	}}, true
}

func guardReturnsReadError(n *ast.IfStmt, errID *ast.Ident, p parsed) bool {
	if errID == nil || n.Init != nil || n.Else != nil || len(n.Body.List) != 1 ||
		!guardComparison(n.Cond, errID, nilLiteral) {
		return false
	}
	ret, ok := n.Body.List[0].(*ast.ReturnStmt)
	if !ok || len(ret.Results) != 1 {
		return false
	}
	if sameID211(ret.Results[0], errID) {
		return true
	}
	return guardReturnsConcreteError(ret, p)
}

func guardComparison(expr ast.Expr, value *ast.Ident, other func(ast.Expr) bool) bool {
	match, ok := expr.(*ast.BinaryExpr)
	return ok && match.Op == token.NEQ &&
		(sameID211(match.X, value) && other(match.Y) || sameID211(match.Y, value) && other(match.X))
}

func guardReturnsConcreteError(ret *ast.ReturnStmt, p parsed) bool {
	if len(ret.Results) != 1 {
		return false
	}
	call, ok := ret.Results[0].(*ast.CallExpr)
	return ok && (p.symbol(call.Fun) == "errors.New" || p.symbol(call.Fun) == "fmt.Errorf")
}

func authorityComparison(stmt *ast.IfStmt, p parsed, reads map[*ast.Object]*authorityRead,
	values map[*ast.Object]detectionValue) (detectionAuthority, bool) {
	out := detectionAuthority{}
	if stmt.Init != nil || stmt.Else != nil || len(stmt.Body.List) != 1 {
		return out, false
	}
	ret, ok := stmt.Body.List[0].(*ast.ReturnStmt)
	cond, compare := stmt.Cond.(*ast.BinaryExpr)
	if !ok || !guardReturnsConcreteError(ret, p) || !compare || cond.Op != token.NEQ {
		return out, false
	}
	left, leftOK := cond.X.(*ast.Ident)
	right, rightOK := cond.Y.(*ast.Ident)
	if leftOK && rightOK {
		a, b := reads[left.Obj], reads[right.Obj]
		if a != nil && b != nil && a.checked && b.checked && (a.scope == "") != (b.scope == "") {
			if b.scope != "" {
				a, b = b, a
			}
			if len(b.keys) == 2 && (b.keys[1].object != nil || b.keys[1].known) {
				return bindAuthority("SDK_CALLER_EQUALS_OBJECT_OWNER", a, b, detectionEvidence(p, stmt), b.keys[1]), true
			}
		}
	}
	lookup, constant := left, cond.Y
	if !leftOK {
		lookup, constant = right, cond.X
	}
	functionRole := detectionString(constant, nil)
	if lookup != nil && functionRole.known && functionRole.value != "" {
		role := reads[lookup.Obj]
		if role != nil && role.checked && role.scope == "" && len(role.keys) == 2 {
			for obj, principal := range reads {
				if principal.checked && principal.scope != "" && values[obj] == role.keys[1] {
					return bindAuthority("SDK_CALLER_KEYED_LEDGER_ROLE", principal, role, detectionEvidence(p, stmt), detectionValue{}), true
				}
			}
		}
	}
	return out, false
}

func authorityAtEffect(effect detectionEffect, ref SDKReference) []AuthorityBinding {
	var out []AuthorityBinding
	for _, guard := range effect.authorities {
		if guard.matchesSDK(ref) && (guard.Kind == "SDK_CALLER_KEYED_LEDGER_ROLE" || guard.Kind == senderAttributeMatch ||
			len(effect.keys) == 2 && guard.resource == effect.keys[1]) {
			out = append(out, guard.AuthorityBinding)
		}
	}
	return out
}

func disjointOwnerChecks(effect detectionEffect, ref SDKReference) []AuthorityBinding {
	if len(effect.keys) != 2 || !effect.keys[1].known {
		return nil
	}
	var different []AuthorityBinding
	for _, guard := range effect.authorities {
		if guard.matchesSDK(ref) && guard.Kind == "SDK_CALLER_EQUALS_OBJECT_OWNER" && guard.resource.known &&
			guard.resource.value != effect.keys[1].value {
			different = append(different, guard.AuthorityBinding)
		}
	}
	return different
}
