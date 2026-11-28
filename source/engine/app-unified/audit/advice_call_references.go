package audit

import (
	"go/ast"
	"go/parser"
	"go/types"
	"regexp"
	"sort"
	"strings"
)

type AdviceCallReferenceWitness struct {
	Actor        string   `json:"actor"`
	SourceDigest string   `json:"source_digest"`
	Field        string   `json:"field"`
	Start        int      `json:"start_byte"`
	End          int      `json:"end_byte"`
	Quote        string   `json:"quote"`
	Check        string   `json:"check"`
	Caller       Evidence `json:"source_caller"`
	OriginalCall Evidence `json:"source_call"`
	Callee       Evidence `json:"source_callee"`
	Unbound      []string `json:"unbound_identifiers"`
	Scope        string   `json:"scope"`
}

func adviceSourceCallee(x *flowIndex211, call *ast.CallExpr, unit *factUnit) (factFunction, bool) {
	id, ok := call.Fun.(*ast.Ident)
	if !ok || id.Obj != nil && id.Obj.Kind != ast.Fun || unit.imports[id.Name] != "" || len(x.functions[id.Name]) != 1 {
		return factFunction{}, false
	}
	return x.functions[id.Name][0], true
}

// Prose order is not edit order: an explicit declaration may be described
// after its use. This only suppresses a missing-binding claim, not validates
// the declaration's scope, initializer or position in an executable patch.
func adviceIntroducesName(text, name string) bool {
	p := regexp.MustCompile(`(?:\b` + regexp.QuoteMeta(name) + `[ \t]*:=|\bvar[ \t]+` + regexp.QuoteMeta(name) + `\b|(?:定义|声明)[ \t]*` + regexp.QuoteMeta(name) + `\b)`)
	for _, m := range p.FindAllStringIndex(text, 32) {
		if !negativeCodeExample190(text, m[0], m[1]) && sourceConditionOccurrence218(text, m[0], m[1]) {
			return true
		}
	}
	return false
}

// This checks only an offered replacement of one unique, source-related call.
// It never asserts arbitrary prose is executable, rewrites source, or approves
// an otherwise well-bound expression's types, error handling or runtime behavior.
func adviceCallReferenceWitnesses(s Snapshot, f Finding) []AdviceCallReferenceWitness {
	text := f.Suggestion
	if !s.sourceRepairs242 || len(text) > 8192 || strings.Contains(text, "func ") {
		return nil
	}
	x, owner, ok := semanticOwner218(s, f)
	if !ok {
		return nil
	}
	out := []AdviceCallReferenceWitness{}
	for at, count := 0, 0; at < len(text) && count < 32; count++ {
		loc := proseCallStart217.FindStringIndex(text[at:])
		if loc == nil {
			break
		}
		start := at + loc[0]
		end, valid := proseCallEnd217(text, start)
		if !valid {
			break
		}
		at = end
		if start > 0 && asciiIdentifierByte217(text[start-1]) {
			continue
		}
		expr, err := parser.ParseExpr(text[start:end])
		if err != nil {
			continue
		}
		call, ok := expr.(*ast.CallExpr)
		if !ok || call.Ellipsis.IsValid() {
			continue
		}
		id, ok := call.Fun.(*ast.Ident)
		if !ok || len(x.functions[id.Name]) != 1 {
			continue
		}
		target := x.functions[id.Name][0]
		if negativeCodeExample190(text, start, end) || !sourceConditionOccurrence218(text, start, end) {
			continue
		}
		type site struct {
			fn   factFunction
			call *ast.CallExpr
		}
		sites := []site{}
		for _, fn := range x.allFunctions {
			ast.Inspect(fn.decl.Body, func(n ast.Node) bool {
				if _, ok := n.(*ast.FuncLit); ok {
					return false
				}
				c, ok := n.(*ast.CallExpr)
				if ok {
					callee, bound := adviceSourceCallee(x, c, fn.unit)
					if bound && callee.decl == target.decl {
						sites = append(sites, site{fn, c})
					}
				}
				return true
			})
		}
		if len(sites) != 1 {
			continue
		}
		actual := sites[0]
		related := actual.fn.decl == owner.decl
		ast.Inspect(actual.call, func(n ast.Node) bool {
			if c, ok := n.(*ast.CallExpr); ok {
				callee, bound := adviceSourceCallee(x, c, actual.fn.unit)
				related = related || bound && callee.decl == owner.decl
			}
			return true
		})
		if !related {
			continue
		}
		prefix := afterBoundary215(text[:start], "。；;\n")
		callerCue := regexp.MustCompile(regexp.QuoteMeta(actual.fn.decl.Name.Name) + `[ \t]*(?:中|内)`).MatchString(prefix)
		ownerCue := regexp.MustCompile(`(?:移除|删除)[ \t]*` + regexp.QuoteMeta(owner.decl.Name.Name) + `[ \t]*调用`).MatchString(prefix)
		replacementCue := regexp.MustCompile(`(?:改为|改成|替换为|替换成|改用)[^。；;\n]{0,160}$`).MatchString(prefix)
		if !callerCue && !ownerCue && !replacementCue {
			continue
		}
		names := map[string]bool{}
		for name := range x.names {
			names[name] = true
		}
		for name := range actual.fn.unit.imports {
			names[name] = true
		}
		// A declaration anywhere in the existing caller prevents a missing-name
		// claim here; finer lexical visibility and new declarations need compilation.
		ast.Inspect(actual.fn.decl, func(n ast.Node) bool {
			if id, ok := n.(*ast.Ident); ok && id.Obj != nil {
				names[id.Name] = true
			}
			return true
		})
		ignored := map[*ast.Ident]bool{}
		unsupported := false
		ast.Inspect(call, func(n ast.Node) bool {
			switch v := n.(type) {
			case *ast.SelectorExpr:
				ignored[v.Sel] = true
			case *ast.CompositeLit, *ast.FuncLit:
				unsupported = true
			}
			return true
		})
		if unsupported {
			continue
		}
		missing := map[string]bool{}
		ast.Inspect(call, func(n ast.Node) bool {
			ref, ok := n.(*ast.Ident)
			if !ok || ignored[ref] || names[ref.Name] || types.Universe.Lookup(ref.Name) != nil {
				return true
			}
			introduced := adviceIntroducesName(text, ref.Name)
			if !introduced {
				missing[ref.Name] = true
			}
			return true
		})
		if len(missing) == 0 {
			continue
		}
		unbound := []string{}
		for name := range missing {
			unbound = append(unbound, name)
		}
		sort.Strings(unbound)
		evidence := []Evidence{actual.fn.unit.evidence(actual.fn.decl), actual.fn.unit.evidence(actual.call), target.unit.evidence(target.decl)}
		valid = true
		for _, e := range evidence {
			valid = valid && ValidateEvidence(s, e) == nil
		}
		if !valid {
			continue
		}
		out = append(out, AdviceCallReferenceWitness{Actor: "HOST_SOURCE_ADVICE_REFERENCE_CHECKER", SourceDigest: s.Digest, Field: "suggestion", Start: start, End: end, Quote: text[start:end], Check: "SOURCE_ADVICE_CALL_ARGUMENT_UNBOUND", Caller: evidence[0], OriginalCall: evidence[1], Callee: evidence[2], Unbound: unbound, Scope: "A proposed call replacement uses names absent from its unique source-related caller/package/imports and without an explicit non-negated declaration in the advice. Repair the actual reference or define the new binding and validate an exact patch. This is an unresolved advice obligation, not whole-program typing, execution or patch approval."})
	}
	return out
}
