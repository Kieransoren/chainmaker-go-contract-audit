package audit

import (
	"go/ast"
	"go/token"
	"regexp"
	"strconv"
	"strings"
)

type ModularScopeProof220 struct {
	sourceGuard          Range
	OrdinaryErrorReturn  bool       `json:"ordinary_error_return,omitempty"`
	ID                   string     `json:"proof_id"`
	Policy               string     `json:"policy"`
	SourceDigest         string     `json:"source_digest"`
	BusinessPolicyDigest string     `json:"business_policy_digest"`
	Function             string     `json:"function"`
	Original             string     `json:"original_symbol"`
	Narrowed             string     `json:"narrowed_symbol"`
	Parser               string     `json:"parser"`
	ParseBits            int        `json:"parse_bits"`
	NarrowType           string     `json:"narrow_type"`
	NarrowBits           int        `json:"narrow_bits"`
	Modulus              uint64     `json:"modulus"`
	Business             Range      `json:"declared_original_interval"`
	Input                string     `json:"counterexample_input"`
	Residue              uint64     `json:"counterexample_residue"`
	ParseSucceeds        bool       `json:"counterexample_parse_succeeds"`
	GuardsAllow          bool       `json:"counterexample_passes_source_prefix_guards"`
	BusinessAllows       bool       `json:"counterexample_allowed_by_original_interval"`
	UpperBoundBypass     bool       `json:"counterexample_is_upper_bound_bypass"`
	References           []Evidence `json:"source_references"`
	Scope                string     `json:"scope"`
}

func modularParser220(x *flowIndex211, owner factFunction, call *ast.CallExpr, input *ast.Ident) (string, int, []Evidence, bool) {
	if call == nil || call.Ellipsis.IsValid() {
		return "", 0, nil, false
	}
	u := owner.unit
	refs := []Evidence{u.evidence(call)}
	if id, ok := call.Fun.(*ast.Ident); ok {
		if id.Obj != nil && id.Obj.Kind != ast.Fun || len(x.functions[id.Name]) != 1 || len(call.Args) != 1 || !sameID211(call.Args[0], input) {
			return "", 0, nil, false
		}
		helper := x.functions[id.Name][0]
		param, yes := stringParameter211(helper.decl)
		if !yes || len(helper.decl.Body.List) != 1 || !closedCallShape212(helper.decl) {
			return "", 0, nil, false
		}
		r, yes := helper.decl.Body.List[0].(*ast.ReturnStmt)
		if !yes || len(r.Results) != 1 {
			return "", 0, nil, false
		}
		inner, yes := r.Results[0].(*ast.CallExpr)
		if !yes || len(inner.Args) != 3 || !sameID211(inner.Args[0], param) {
			return "", 0, nil, false
		}
		refs = append(refs, helper.unit.evidence(helper.decl))
		call, u = inner, helper.unit
	} else if len(call.Args) != 3 || !sameID211(call.Args[0], input) {
		return "", 0, nil, false
	}
	if call.Ellipsis.IsValid() || len(call.Args) != 3 {
		return "", 0, nil, false
	}
	name := ""
	for _, method := range []string{"ParseUint", "ParseInt"} {
		if packageCall211(call, u, "strconv", method) {
			name = method
		}
	}
	base, bok := numericLiteral(call.Args[1])
	bits, kok := numericLiteral(call.Args[2])
	if name == "" || !bok || !kok || base != 10 || (bits != 8 && bits != 16 && bits != 32 && bits != 64) {
		return "", 0, nil, false
	}
	return name, int(bits), refs, true
}

// Recognize a checked parse, immediate built-in narrowing and immediate range
// guard against the explicitly declared original interval. This is a read-only
// source-prefix counterexample, not whole-program typing or reachability proof.
func modularScopeProof220(s Snapshot, f Finding) *ModularScopeProof220 {
	return sourceNarrowingProof(s, f, false)
}

func sourceNarrowingProof(s Snapshot, f Finding, allowOrdinaryHelper bool) *ModularScopeProof220 {
	if !s.claimScope220 || f.Category != "CM-G05" {
		return nil
	}
	x, owner, ok := semanticOwner218(s, f)
	if !ok {
		return nil
	}
	ordinary := !responseFunction218(owner)
	if ordinary && (!allowOrdinaryHelper || !ordinaryStringErrorResult(owner.decl) || x.names["string"] != 0 ||
		x.names["error"] != 0 || x.names["nil"] != 0) {
		return nil
	}
	input, ok := stringParameter211(owner.decl)
	if !ok || len(owner.decl.Body.List) < 5 {
		return nil
	}
	stmts := owner.decl.Body.List
	a, ok := stmts[0].(*ast.AssignStmt)
	if !ok || a.Tok != token.DEFINE || len(a.Lhs) != 2 || len(a.Rhs) != 1 {
		return nil
	}
	n, nok := a.Lhs[0].(*ast.Ident)
	errID, eok := a.Lhs[1].(*ast.Ident)
	call, cok := a.Rhs[0].(*ast.CallExpr)
	if !nok || !eok || !cok || !newLocalBinding212(n, a, input) || !newLocalBinding212(errID, a, input) || n.Obj == errID.Obj {
		return nil
	}
	parseGuard, ok := stmts[1].(*ast.IfStmt)
	if !ok || parseGuard.Init != nil {
		return nil
	}
	if ordinary && !ordinaryParseReject(parseGuard, errID) ||
		!ordinary && !errorReject(parseGuard, errID, owner.unit.imports) {
		return nil
	}
	parser, width, refs, ok := modularParser220(x, owner, call, input)
	if !ok {
		return nil
	}
	conv, ok := stmts[2].(*ast.AssignStmt)
	if !ok || conv.Tok != token.DEFINE || len(conv.Lhs) != 1 || len(conv.Rhs) != 1 {
		return nil
	}
	v, vok := conv.Lhs[0].(*ast.Ident)
	c, cok := conv.Rhs[0].(*ast.CallExpr)
	if !vok || !cok || !newLocalBinding212(v, conv, input) || v.Obj == n.Obj || v.Obj == errID.Obj || c.Ellipsis.IsValid() || len(c.Args) != 1 || !sameID211(c.Args[0], n) {
		return nil
	}
	typ, ok := c.Fun.(*ast.Ident)
	if !ok || typ.Obj != nil || x.names[typ.Name] != 0 || owner.unit.imports[typ.Name] != "" {
		return nil
	}
	bits := map[string]int{"uint8": 8, "uint16": 16, "uint32": 32, "int8": 8, "int16": 16, "int32": 32}[typ.Name]
	if bits == 0 || bits >= width {
		return nil
	}
	lo, hi, ok := rangeGuard(stmts[3], v, owner.unit.imports)
	if ordinary {
		lo, hi, ok = ordinaryNumericRange(stmts[3], v, owner.unit)
	}
	if !ok {
		return nil
	}
	business, ok := s.Policy.Numeric[v.Name]
	if lo < 0 || !ordinary && (!ok || business.Min != lo || business.Max != hi) {
		return nil
	}
	max := int64((uint64(1) << uint(bits)) - 1)
	if strings.HasPrefix(typ.Name, "int") {
		max = int64((uint64(1) << uint(bits-1)) - 1)
	}
	if hi > max {
		return nil
	}
	if parser == "ParseInt" && uint64(lo) > ((uint64(1)<<uint(width-1))-1) {
		return nil
	}
	refs = append(refs, owner.unit.evidence(a), owner.unit.evidence(stmts[1]), owner.unit.evidence(conv), owner.unit.evidence(stmts[3]))
	for _, e := range refs {
		if ValidateEvidence(s, e) != nil {
			return nil
		}
	}
	mod := uint64(1) << uint(bits)
	residue := uint64(lo) % mod
	p := &ModularScopeProof220{sourceGuard: Range{Min: lo, Max: hi}, OrdinaryErrorReturn: ordinary, Policy: ClaimScopePolicy220, SourceDigest: s.Digest, BusinessPolicyDigest: Hash(JSON(s.Policy)), Function: owner.decl.Name.Name, Original: n.Name, Narrowed: v.Name, Parser: parser, ParseBits: width, NarrowType: typ.Name, NarrowBits: bits, Modulus: mod, Business: business, Input: strconv.FormatInt(lo, 10), Residue: residue, ParseSucceeds: true, GuardsAllow: residue >= uint64(lo) && residue <= uint64(hi), BusinessAllows: true, UpperBoundBypass: false, References: refs, Scope: "Finite source-prefix counterexample to a universal residue-only business-violation claim. Nonnegative in-range input is unchanged by this built-in narrowing and passes the shown checked decimal parse/range prefix. A guard-passing original value inside the explicitly declared interval is not an upper-bound bypass. No uploaded code execution, caller/prefix reachability, later control-flow, SDK application/commit/rollback, arbitrary prose or patch approval."}
	if ordinary {
		p.Business = Range{}
		p.BusinessAllows = false
		p.Scope = "Bound checked decimal conversion in an ordinary-error helper. The source-local guard does not establish a business policy binding, caller reachability or a runtime effect."
	}
	if !p.GuardsAllow {
		return nil
	}
	p.ID = "ms_" + Hash(JSON(p))[:32]
	return p
}

var modularUniversal220 = regexp.MustCompile(`任何|所有|任意|只要`)
var modularHedge220 = regexp.MustCompile(`可能|不一定|未必|不保证|不能保证`)
var modularBypass220 = regexp.MustCompile(`绕过(?:了)?(?:声明的)?(?:上界|范围|检查|校验)`)
var modularScopeDenied220 = regexp.MustCompile(`(?:不要求|不需要|无需|无须|并非|不是|不能认定|不能说|不应认为|否认)[ \t]*$`)
var modularDenied220 = regexp.MustCompile(`(?:不|未|不能|无法|并非|不构成)[^。；;\n]{0,8}$`)

func modularScopeWitnesses220(s Snapshot, f Finding, basis string) []SemanticGuardWitness218 {
	p := sourceNarrowingProof(s, f, true)
	if p == nil {
		return nil
	}
	out := sourceConversionExamples(s, f, basis, p)
	if p.OrdinaryErrorReturn {
		return out
	}
	interval := `[\[［][ \t]*` + strconv.FormatInt(p.Business.Min, 10) + `[ \t]*[,，][ \t]*` + strconv.FormatInt(p.Business.Max, 10) + `[ \t]*[\]］]`
	mod := regexp.MustCompile(`\b` + regexp.QuoteMeta(p.Original) + `[ \t]*(?:mod|%|模)[ \t]*` + strconv.FormatUint(p.Modulus, 10) + `\b[^。；;\n]{0,36}(?:落在|位于|属于|∈)[ \t]*` + interval)
	qualified := regexp.MustCompile(`\b` + regexp.QuoteMeta(p.Original) + `[ \t]*(?:>[ \t]*` + strconv.FormatInt(p.Business.Max, 10) + `\b|大于[ \t]*` + strconv.FormatInt(p.Business.Max, 10) + `\b|(?:超出|不在)[ \t]*` + interval + `)`)
	for _, field := range []struct{ name, text string }{{"reason", f.Reason}, {"preconditions", f.Preconditions}, {"basis", basis}} {
		if len(field.text) > 8192 {
			continue
		}
		for _, m := range mod.FindAllStringIndex(field.text, 16) {
			start := len(field.text[:m[0]]) - len(afterBoundary215(field.text[:m[0]], "。；;\n"))
			end := len(field.text)
			if i := strings.IndexAny(field.text[m[1]:], "。；;\n"); i >= 0 {
				end = m[1] + i
			}
			clause := field.text[start:end]
			before := field.text[start:m[0]]
			markers := modularUniversal220.FindAllStringIndex(before, 16)
			if len(markers) == 0 {
				continue
			}
			if !sourceConditionOccurrence218(field.text, m[0], m[1]) {
				continue
			}
			for _, b := range modularBypass220.FindAllStringIndex(clause, 16) {
				if start+b[0] < m[1] || modularDenied220.MatchString(clause[:b[0]]) || modularHedge220.MatchString(clause[markers[0][0]:b[0]]) || !sourceConditionOccurrence218(field.text, start+b[0], start+b[1]) {
					continue
				}
				qualifiedScope := false
				antecedent := clause[:b[0]]
				for _, q := range qualified.FindAllStringIndex(antecedent, 16) {
					if !modularScopeDenied220.MatchString(antecedent[:q[0]]) && sourceConditionOccurrence218(antecedent, q[0], q[1]) {
						qualifiedScope = true
					}
				}
				if qualifiedScope {
					continue
				}
				w := semanticWitness218(s, field.name, field.text, start, end, "SOURCE_MODULAR_RESIDUE_NOT_BUSINESS_VIOLATION", p.References, "Qualify this actual field's universal assertion by the ORIGINAL parsed value being outside the declared business interval, or remove/limit the universal bypass claim. The in-range source witness "+p.Input+" passes the same residue window but is legitimate. Correct examples or a condition only in another field do not repair this claim.")
				w.Policy = ClaimScopePolicy220
				copy := *p
				copy.References = append([]Evidence(nil), p.References...)
				w.ModularScope220 = &copy
				out = append(out, w)
				break
			}
		}
	}
	return out
}
