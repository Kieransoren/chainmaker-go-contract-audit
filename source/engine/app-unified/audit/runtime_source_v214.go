package audit

import (
	"go/ast"
	"regexp"
	"sort"
	"strings"
	"unicode/utf8"
)

const RuntimeSourcePolicy214 = "source-runtime-assumption-scope/1.0"

// This is an unproved deployment assumption, never proof of the opposite effect.
type RuntimeAssumptionWitness214 struct {
	Actor                string     `json:"actor"`
	Policy               string     `json:"policy"`
	SourceDigest         string     `json:"source_digest"`
	BusinessPolicyDigest string     `json:"business_policy_digest"`
	SDKInterfaceSHA      string     `json:"sdk_reference_sha256"`
	Kind                 string     `json:"kind"`
	Field                string     `json:"field"`
	Start                int        `json:"start_byte"`
	End                  int        `json:"end_byte"`
	Quote                string     `json:"quote"`
	SourceReferences     []Evidence `json:"source_references"`
	Check                string     `json:"check"`
	Scope                string     `json:"scope"`
}

var memoryRollback214 = regexp.MustCompile(`(?:包级|全局)[ \t]*(?:内存|map|变量)[ \t]*(?:不随(?:交易|事务)回滚|随(?:交易|事务)回滚|不会随(?:交易|事务)回滚|会随(?:交易|事务)回滚)`)
var sandboxFailure214 = regexp.MustCompile(`(?:沙箱|(?i:sandbox))[ \t]*(?:禁止|拒绝|不允许)[ \t]*(?:读取|访问)环境变量[ \t]*(?:导致|使得|因而)(?:合约)?(?:执行失败|报错|抛出异常)`)
var runtimeHypothesis214 = regexp.MustCompile(`(?:假设|如果|若|仅当|限定在)[^。；;\n]{0,64}$`)
var runtimeNonassertion214 = regexp.MustCompile(`(?:不能(?:证明|断言|认定|确认|说明)|无法(?:证明|断言|认定)|不(?:能据此|足以)证明|不证明|不是|不要依赖|不应(?:把|将)|不能把|不应依赖)[ \t]*$`)
var runtimeLogData214 = regexp.MustCompile("(?:日志字符串(?:字面量)?(?:为|是)|log\\.Print(?:ln|f)?\\()[ \\t]*[\"“` ]*$")
var runtimeUnprovedSuffix214 = regexp.MustCompile(`^(?:的)?(?:表述|断言|说法|结论|主张)?(?:未被(?:源码)?证明|不成立|没有(?:源码)?依据|缺乏(?:源码)?依据|不能从源码推出)`)

func runtimeTextAsserted214(text string, start, end int) bool {
	if start < 0 || end < start || end > len(text) {
		return false
	}
	prefix := text[:start]
	if at := strings.LastIndexAny(prefix, "。；;\n"); at >= 0 {
		_, size := utf8.DecodeRuneInString(prefix[at:])
		prefix = prefix[at+size:]
	}
	if runtimeHypothesis214.MatchString(prefix) || runtimeNonassertion214.MatchString(prefix) || uncertainEffect211.MatchString(prefix) || runtimeLogData214.MatchString(prefix) {
		return false
	}
	critic, negated := quotedCriticismScope207(text, start, end)
	if critic {
		return negated
	}
	after := strings.TrimLeft(text[end:], " \t\"”」`")
	if runtimeUnprovedSuffix214.MatchString(after) {
		return false
	}
	return true
}

func runtimeSourceReferences214(s Snapshot, f Finding) []Evidence {
	if s.runtimeLanguage234 && (!sourceFixPins217(s) || Hash(JSON(s.Manifest)) != s.Digest) {
		return nil
	}
	if !s.runtimeAssertions214 || ValidateEvidence(s, f.Evidence) != nil || (f.Category != "CM-G03" && f.Category != "CM-G02") {
		return nil
	}
	for _, file := range s.Manifest.Files {
		if strings.HasSuffix(file.Path, ".go") && Hash(file.Data) != file.SHA256 {
			return nil
		}
	}
	var x *flowIndex211
	if a := s.closedFlowAnalysis211; a != nil && a.SourceDigest == s.Digest {
		x = a.index
	}
	if x == nil {
		x = indexFlows211(s)
	}
	if x == nil {
		return nil
	}
	selected := []factFunction{}
	for _, fn := range x.allFunctions {
		e := fn.unit.evidence(fn.decl)
		if e.File == f.Evidence.File && e.Start <= f.Evidence.Start && f.Evidence.End <= e.End {
			selected = append(selected, fn)
		}
	}
	if len(selected) != 1 {
		return nil
	}
	refs := []Evidence{selected[0].unit.evidence(selected[0].decl)}
	seen := map[*ast.FuncDecl]bool{}
	bindings := []Evidence{}
	for passes := 0; len(selected) > 0 && passes < 32; passes++ {
		fn := selected[0]
		selected = selected[1:]
		if seen[fn.decl] {
			continue
		}
		seen[fn.decl] = true
		ast.Inspect(fn.decl.Body, func(node ast.Node) bool {
			if _, ok := node.(*ast.FuncLit); ok {
				return false
			}
			if call, ok := node.(*ast.CallExpr); ok {
				if f.Category == "CM-G02" && (packageCall211(call, fn.unit, "os", "Getenv") || packageCall211(call, fn.unit, "os", "LookupEnv")) {
					bindings = append(bindings, fn.unit.evidence(call))
				}
				if id, ok := call.Fun.(*ast.Ident); ok && (id.Obj == nil || id.Obj.Kind == ast.Fun) && len(x.functions[id.Name]) == 1 {
					selected = append(selected, x.functions[id.Name][0])
				}
			}
			if f.Category != "CM-G03" {
				return true
			}
			slot, ok := node.(*ast.IndexExpr)
			if !ok {
				return true
			}
			id, ok := slot.X.(*ast.Ident)
			if !ok || len(x.globals[id.Name]) != 1 {
				return true
			}
			decl := x.globals[id.Name][0]
			if decl.Obj == nil || (id.Obj != nil && id.Obj != decl.Obj) {
				return true
			}
			spec, ok := decl.Obj.Decl.(*ast.ValueSpec)
			if !ok || len(spec.Names) != 1 {
				return true
			}
			var typ ast.Expr = spec.Type
			if typ == nil && len(spec.Values) == 1 {
				if lit, ok := spec.Values[0].(*ast.CompositeLit); ok {
					typ = lit.Type
				}
			}
			m, ok := typ.(*ast.MapType)
			if !ok {
				return true
			}
			for _, part := range []ast.Expr{m.Key, m.Value} {
				name, ok := part.(*ast.Ident)
				if !ok || name.Name != "string" || name.Obj != nil {
					return true
				}
			}
			bindings = append(bindings, fn.unit.evidence(slot))
			for _, u := range x.units {
				for _, d := range u.tree.Decls {
					if gen, ok := d.(*ast.GenDecl); ok {
						for _, candidate := range gen.Specs {
							if candidate == spec {
								bindings = append(bindings, u.evidence(spec))
							}
						}
					}
				}
			}
			return true
		})
	}
	if len(selected) > 0 || len(bindings) == 0 {
		return nil
	}
	refs = append(refs, bindings...)
	sort.Slice(refs, func(i, j int) bool {
		if refs[i].File != refs[j].File {
			return refs[i].File < refs[j].File
		}
		if refs[i].Start != refs[j].Start {
			return refs[i].Start < refs[j].Start
		}
		return refs[i].End < refs[j].End
	})
	unique := []Evidence{}
	for _, e := range refs {
		if ValidateEvidence(s, e) != nil {
			return nil
		}
		if len(unique) == 0 || unique[len(unique)-1].File != e.File || unique[len(unique)-1].Start != e.Start || unique[len(unique)-1].End != e.End {
			unique = append(unique, e)
		}
	}
	return unique
}

func runtimeAssumptionWitnesses214(s Snapshot, f Finding, basis string) []RuntimeAssumptionWitness214 {
	if !s.runtimeAssertions214 {
		return nil
	}
	var pattern *regexp.Regexp
	kind, check := "", ""
	switch f.Category {
	case "CM-G03":
		pattern = memoryRollback214
		kind = "PACKAGE_MAP_ROLLBACK"
		check = "SOURCE_MEMORY_ROLLBACK_UNPROVEN"
	case "CM-G02":
		pattern = sandboxFailurePattern234(s)
		kind = "ENVIRONMENT_SANDBOX_FAILURE"
		check = "SOURCE_ENV_SANDBOX_FAILURE_UNPROVEN"
	default:
		return nil
	}
	fields := []struct{ name, text string }{{"reason", f.Reason}, {"preconditions", f.Preconditions}, {"suggestion", f.Suggestion}, {"basis", basis}}
	matches := map[string][][]int{}
	relevant := false
	for _, field := range fields {
		if len(field.text) <= 8192 {
			matches[field.name] = pattern.FindAllStringIndex(field.text, 16)
			relevant = relevant || len(matches[field.name]) > 0
		}
	}
	if !relevant {
		return nil
	}
	refs := runtimeSourceReferences214(s, f)
	if len(refs) == 0 {
		return nil
	}
	out := []RuntimeAssumptionWitness214{}
	for _, field := range fields {
		for _, m := range matches[field.name] {
			if !runtimeTextAsserted234(s, f.Category, field.text, m[0], m[1]) {
				continue
			}
			out = append(out, RuntimeAssumptionWitness214{Actor: "HOST_SOURCE_SCOPE_REVIEWER", Policy: runtimeSourcePolicyFor234(s, f.Category, field.text[m[0]:m[1]]), SourceDigest: s.Digest, BusinessPolicyDigest: Hash(JSON(s.Policy)), SDKInterfaceSHA: sdkReference(s).InterfaceSHA, Kind: kind, Field: field.name, Start: m[0], End: m[1], Quote: field.text[m[0]:m[1]], SourceReferences: append([]Evidence(nil), refs...), Check: check, Scope: "Finite explicit runtime assertion bound to an actual supplied package-map reference or canonical os environment read. Contract source and supplied business policy do not establish deployed VM transaction rollback, memory lifetime or sandbox access-failure behavior. This is an unproved deployment assumption, not proof of its opposite; explicit hypothetical/critical wording is distinct. No source execution, complete prose or patch approval."})
		}
	}
	return out
}
func runtimeAssumptionFieldFailures214(s Snapshot, f Finding, basis string) []RepairFieldFailure {
	out := []RepairFieldFailure{}
	for _, w := range runtimeAssumptionWitnesses214(s, f, basis) {
		out = append(out, RepairFieldFailure{w.Field, w.Check, w.Quote})
	}
	return out
}
