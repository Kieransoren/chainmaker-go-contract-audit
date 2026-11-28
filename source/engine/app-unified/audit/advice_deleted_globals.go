package audit

import (
	"go/ast"
	"go/parser"
	"regexp"
	"sort"
	"strings"
)

type AdviceGlobalUse struct {
	Function   string   `json:"function"`
	Definition Evidence `json:"function_definition"`
	Reference  Evidence `json:"reference"`
}
type AdviceDeletedGlobalWitness struct {
	Actor        string            `json:"actor"`
	SourceDigest string            `json:"source_digest"`
	Field        string            `json:"field"`
	Start        int               `json:"start_byte"`
	End          int               `json:"end_byte"`
	Quote        string            `json:"quote"`
	Check        string            `json:"check"`
	Symbol       string            `json:"symbol"`
	Declaration  Evidence          `json:"declaration"`
	References   []AdviceGlobalUse `json:"existing_references"`
	Unaddressed  []string          `json:"unaddressed_function_bodies"`
	Alternatives []string          `json:"unresolved_alternatives,omitempty"`
	Scope        string            `json:"scope"`
}

func advicePositiveAction(text string, start, end int) bool {
	return !negativeCodeExample190(text, start, end) && sourceConditionOccurrence218(text, start, end)
}

// An explicit body edit addresses this prose obligation only. Its correctness
// still requires the other source checks and an exact compiled patch.
func adviceAddressesBody(text, name, symbol string) bool {
	n := regexp.QuoteMeta(name)
	patterns := []string{
		`(?:删除|移除)[ \t]*` + n + `[ \t]*(?:整个)?(?:函数体|函数定义|函数|定义)`,
		`(?:(?:将|把)[ \t]*)?` + n + `[ \t]*(?:的)?(?:函数体)?[ \t]*(?:替换为|改为|改成|应|应该|仅)[^。；;\n（）]{0,64}(?:return\b|返回)`,
		`(?:删除|移除)[ \t]*(?:包级|全局)?[ \t]*(?:变量[ \t]*)?` + regexp.QuoteMeta(symbol) + `[ \t]*(?:及|和)[ \t]*` + n + `[ \t]*(?:中的|的|中)[ \t]*(?:历史)?(?:读写|读取/写入|拼接|引用)`,
	}
	for i, pattern := range patterns {
		for _, m := range regexp.MustCompile(pattern).FindAllStringIndex(text, 16) {
			if strings.HasPrefix(text[m[1]:], "调用") {
				continue
			}
			if i == 1 && adviceReturnedGlobal(text[m[1]:], symbol) {
				continue
			}
			if advicePositiveAction(text, m[0], m[1]) {
				return true
			}
		}
	}
	return false
}

func adviceReturnedGlobal(tail, symbol string) bool {
	end := len(tail)
	for _, boundary := range []string{"。", "；", ";", "\n", "，", "（", "）"} {
		if n := strings.Index(tail, boundary); n >= 0 && n < end {
			end = n
		}
	}
	expr, err := parser.ParseExpr(strings.Trim(tail[:end], " `\t"))
	if err != nil {
		return false
	}
	ignored := map[*ast.Ident]bool{}
	ast.Inspect(expr, func(n ast.Node) bool {
		if v, ok := n.(*ast.SelectorExpr); ok {
			ignored[v.Sel] = true
		}
		return true
	})
	found := false
	ast.Inspect(expr, func(n ast.Node) bool {
		if id, ok := n.(*ast.Ident); ok && id.Name == symbol && !ignored[id] {
			found = true
		}
		return true
	})
	return found
}

// A primary proposal to rewrite a body does not silently repair a separate
// alternative that bypasses its call. Common cleanup can address both.
func adviceUnresolvedCallAlternatives(text, name, symbol string) []string {
	out := []string{}
	remove := regexp.MustCompile(`(?:删除|移除|绕过)[ \t]*` + regexp.QuoteMeta(name) + `[ \t]*调用`)
	for _, alt := range regexp.MustCompile(`或(?:者)?`).FindAllStringIndex(text, 16) {
		end := len(text)
		for _, boundary := range []string{"）", "。", "；", ";", "\n"} {
			if n := strings.Index(text[alt[1]:], boundary); n >= 0 && alt[1]+n < end {
				end = alt[1] + n
			}
		}
		if end-alt[0] > 1200 {
			continue
		}
		branch := text[alt[0]:end]
		for _, m := range remove.FindAllStringIndex(branch, 8) {
			if !advicePositiveAction(text, alt[0]+m[0], alt[0]+m[1]) {
				continue
			}
			if !adviceAddressesBody(branch, name, symbol) && !adviceAddressesBody(text[end:], name, symbol) {
				out = append(out, branch)
				break
			}
		}
	}
	return out
}

func adviceDeletedGlobalWitnesses(s Snapshot, f Finding) []AdviceDeletedGlobalWitness {
	text := f.Suggestion
	if !s.sourceRepairs242 || len(text) > 8192 || strings.Contains(text, "func ") {
		return nil
	}
	x, owner, ok := semanticOwner218(s, f)
	if !ok {
		return nil
	}
	symbols := []string{}
	for name := range x.globals {
		symbols = append(symbols, name)
	}
	sort.Strings(symbols)
	out := []AdviceDeletedGlobalWitness{}
	for _, name := range symbols {
		defs := x.globals[name]
		if len(defs) != 1 || defs[0].Obj == nil {
			continue
		}
		definition := defs[0]
		removal := regexp.MustCompile(`(?:删除|移除)[ \t]*(?:(?:不再引用的|不再使用的|未使用的)[ \t]*)?(?:(?:包级|全局)(?:可变)?[ \t]*)?(?:变量[ \t]*)?` + regexp.QuoteMeta(name) + `\b`)
		locations := removal.FindAllStringIndex(text, 16)
		if len(locations) == 0 {
			continue
		}
		var declaration Evidence
		for _, u := range x.units {
			if u.tree.Scope.Objects[name] == definition.Obj {
				if spec, yes := definition.Obj.Decl.(*ast.ValueSpec); yes {
					declaration = u.evidence(spec)
				}
			}
		}
		if ValidateEvidence(s, declaration) != nil {
			continue
		}
		refs := []AdviceGlobalUse{}
		related := false
		for _, fn := range x.allFunctions {
			ignored := map[*ast.Ident]bool{}
			ast.Inspect(fn.decl.Body, func(n ast.Node) bool {
				switch v := n.(type) {
				case *ast.SelectorExpr:
					ignored[v.Sel] = true
				case *ast.KeyValueExpr:
					if id, yes := v.Key.(*ast.Ident); yes {
						ignored[id] = true
					}
				}
				return true
			})
			ast.Inspect(fn.decl.Body, func(n ast.Node) bool {
				id, yes := n.(*ast.Ident)
				if !yes || id.Name != name || ignored[id] || fn.unit.imports[name] != "" || id.Obj != nil && id.Obj != definition.Obj {
					return true
				}
				e := fn.unit.evidence(id)
				if ValidateEvidence(s, e) != nil {
					return true
				}
				related = related || fn.decl == owner.decl
				refs = append(refs, AdviceGlobalUse{Function: fn.decl.Name.Name, Definition: fn.unit.evidence(fn.decl), Reference: e})
				return true
			})
		}
		if !related || len(refs) == 0 {
			continue
		}
		sort.Slice(refs, func(i, j int) bool {
			if refs[i].Reference.File != refs[j].Reference.File {
				return refs[i].Reference.File < refs[j].Reference.File
			}
			return refs[i].Reference.Start < refs[j].Reference.Start
		})
		names := map[string]bool{}
		for _, r := range refs {
			names[r.Function] = true
		}
		missing := []string{}
		alternatives := []string{}
		for fn := range names {
			branches := adviceUnresolvedCallAlternatives(text, fn, name)
			if !adviceAddressesBody(text, fn, name) || len(branches) > 0 {
				missing = append(missing, fn)
				alternatives = append(alternatives, branches...)
			}
		}
		if len(missing) == 0 {
			continue
		}
		sort.Strings(missing)
		sort.Strings(alternatives)
		for _, loc := range locations {
			if strings.HasPrefix(strings.TrimLeft(text[loc[1]:], " \t"), ".") || strings.HasPrefix(strings.TrimLeft(text[loc[1]:], " \t"), "[") || !advicePositiveAction(text, loc[0], loc[1]) {
				continue
			}
			out = append(out, AdviceDeletedGlobalWitness{Actor: "HOST_SOURCE_ADVICE_REFERENCE_CHECKER", SourceDigest: s.Digest, Field: "suggestion", Start: loc[0], End: loc[1], Quote: text[loc[0]:loc[1]], Check: "SOURCE_ADVICE_DELETED_GLOBAL_REFERENCES_UNRESOLVED", Symbol: name, Declaration: declaration, References: refs, Unaddressed: missing, Alternatives: alternatives, Scope: "The suggestion removes a bound package variable while existing function-body references have no explicit source-bound body rewrite/removal in all recognized alternatives. Removing a call does not remove its compiled function body. This is an unresolved cleanup obligation, not an executed patch, a general prose interpretation or proof that an explicitly addressed edit compiles or preserves behavior."})
		}
	}
	return out
}
