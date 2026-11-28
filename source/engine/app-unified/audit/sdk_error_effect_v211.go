package audit

import (
	"go/ast"
	"regexp"
	"sort"
	"strings"
	"unicode/utf8"
)

type SDKErrorEffectWitness211 struct {
	WriteConservationID222 string     `json:"host_write_conservation222_id,omitempty"`
	Actor                  string     `json:"actor"`
	Policy                 string     `json:"policy"`
	SourceDigest           string     `json:"source_digest"`
	Field                  string     `json:"field"`
	Target                 string     `json:"source_target"`
	Start                  int        `json:"start_byte"`
	End                    int        `json:"end_byte"`
	Quote                  string     `json:"quote"`
	WriteEvidence          []Evidence `json:"source_write_evidence"`
	Check                  string     `json:"check"`
	Scope                  string     `json:"scope"`
}

func stateWriteTargets211(s Snapshot, f Finding) ([]string, []Evidence) {
	if !s.closedFlows211 || f.Category != "CM-G04" || ValidateEvidence(s, f.Evidence) != nil {
		return nil, nil
	}
	var x *flowIndex211
	if a := s.closedFlowAnalysis211; a != nil && a.SourceDigest == s.Digest {
		x = a.index
	}
	if x == nil {
		x = indexFlows211(s)
	}
	if x == nil {
		return nil, nil
	}
	selected := []factFunction{}
	for _, fn := range x.allFunctions {
		e := fn.unit.evidence(fn.decl)
		if e.File == f.Evidence.File && e.Start <= f.Evidence.Start && f.Evidence.End <= e.End {
			selected = append(selected, fn)
		}
	}
	if len(selected) != 1 {
		return nil, nil
	}
	seen := map[*ast.FuncDecl]bool{}
	targets := map[string]bool{}
	writes := []Evidence{}
	for pass := 0; len(selected) > 0 && pass < 32; pass++ {
		fn := selected[0]
		selected = selected[1:]
		if seen[fn.decl] {
			continue
		}
		seen[fn.decl] = true
		ast.Inspect(fn.decl.Body, func(n ast.Node) bool {
			if _, ok := n.(*ast.FuncLit); ok {
				return false
			}
			call, ok := n.(*ast.CallExpr)
			if !ok {
				return true
			}
			method := sdkCallName(call, fn.unit.imports)
			if stateWriteName(method) {
				targets[method] = true
				targets["sdk.Instance."+method] = true
				for alias, path := range fn.unit.imports {
					if path == "chainmaker.org/chainmaker/contract-sdk-go/v2/sdk" {
						targets[alias+".Instance."+method] = true
					}
				}
				writes = append(writes, fn.unit.evidence(call))
			}
			if name, ok := call.Fun.(*ast.Ident); ok && (name.Obj == nil || name.Obj.Kind == ast.Fun) && len(x.functions[name.Name]) == 1 && x.writes[name.Name] {
				selected = append(selected, x.functions[name.Name][0])
				targets[name.Name] = true
			}
			return true
		})
	}
	if len(writes) == 0 {
		return callbackWriteTargetsR03(callbackSDKBindingR03(s, f))
	}
	targets["写入"] = true
	targets["SDK写入"] = true
	names := []string{}
	for name := range targets {
		names = append(names, name)
	}
	sort.Slice(names, func(i, j int) bool {
		if len(names[i]) != len(names[j]) {
			return len(names[i]) > len(names[j])
		}
		return names[i] < names[j]
	})
	return names, writes
}

var uncertainEffect211 = regexp.MustCompile(`(?:可能|也许|或许|未必|不一定|不能(?:认定|确认|说明|证明|断言|认为)|无法(?:认定|确认|证明)|不意味着|不代表|并非|不保证|(?i:may|might|not necessarily))(?:(?:该|其|发送方|接收方)?(?:余额|扣减|状态|值|分片|数据|记录))?[ \t]*$`)
var beforeApply211 = regexp.MustCompile(`(?:假设|如果|若|限定|仅在|仅当)[^。；;\n]{0,64}(?:实际写入前|写入之前|应用前)`)
var normativeEffect211 = regexp.MustCompile(`(?:应当|应该|建议|必须|要求|需要)(?:确保|保证)?[ \t]*$`)

// Only this failure/application assertion grammar needs the extra nonassertion
// words. Keep the shared effect grammar stable for other source dependencies.
var noApplicationNonassertion222 = regexp.MustCompile(`(?:不主张|未(?:被)?(?:源码)?证明)(?:(?:该|其|发送方|接收方)?(?:余额|扣减|状态|值|分片|数据|记录))?[ \t]*$`)

func scopedSDKApplicationUncertainty222(prefix string) bool {
	for _, pattern := range []*regexp.Regexp{uncertainEffect211, noApplicationNonassertion222} {
		if loc := pattern.FindStringIndex(prefix); loc != nil && !criticismNegated215(prefix[:loc[0]]) {
			return true
		}
	}
	return false
}

func sdkErrorEffectWitnesses211(s Snapshot, f Finding, basis string) []SDKErrorEffectWitness211 {
	extra := writeConservationWitnesses222(s, f, basis)
	names, writes := stateWriteTargets211(s, f)
	if len(writes) == 0 {
		return extra
	}
	quoted := make([]string, len(names))
	for i, name := range names {
		quoted[i] = regexp.QuoteMeta(name)
	}
	failure := `(?:\(\))?[ \t]*(?:(?:调用|操作)[ \t]*)?(?:失败|返回[ \t]*(?:非[ \t]*nil[ \t]*(?:错误|error)?|non-nil(?:[ \t]*error)?|error[ \t]*!=[ \t]*nil|错误)|(?i:failed|returned a non-nil error))`
	effect := `(?:并)?(?:没有|未|不会|不曾)(?:实际)?(?:写入|应用|生效|存储成功|持久化(?:成功)?)|(?i:no state was written|nothing was written)`
	pattern := regexp.MustCompile(`(` + strings.Join(quoted, `|`) + `)` + failure + `[^。；;\n]{0,80}?(` + effect + `)`)
	out := []SDKErrorEffectWitness211{}
	for _, field := range []struct{ name, text string }{{"reason", f.Reason}, {"preconditions", f.Preconditions}, {"suggestion", f.Suggestion}, {"basis", basis}} {
		if len(field.text) > 8192 {
			continue
		}
		for _, m := range pattern.FindAllStringSubmatchIndex(field.text, 32) {
			if m[0] > 0 {
				b := field.text[m[0]-1]
				if b >= 'A' && b <= 'Z' || b >= 'a' && b <= 'z' || b >= '0' && b <= '9' || b == '_' {
					continue
				}
			}
			prefix := field.text[:m[0]]
			effectPrefix := field.text[:m[4]]
			critic, negated := quotedCriticismScope207(field.text, m[0], m[1])
			after := strings.TrimLeft(field.text[m[1]:], " \t\"”」`")
			localCritic := !critic && localCriticism207.MatchString(after) && !criticismNegated215(prefix)
			if scopedSDKApplicationUncertainty222(prefix) || scopedSDKApplicationUncertainty222(effectPrefix) || normativeEffect211.MatchString(effectPrefix) || critic && !negated || localCritic {
				continue
			}
			clause := field.text[:m[1]]
			if at := strings.LastIndexAny(clause[:m[0]], "。；;\n"); at >= 0 {
				_, size := utf8.DecodeRuneInString(clause[at:])
				clause = clause[at+size:]
			}
			if beforeApply211.MatchString(clause) {
				continue
			}
			out = append(out, SDKErrorEffectWitness211{Actor: "HOST_SDK_ERROR_EFFECT_REVIEWER", Policy: "sdk-error-application-scope/1.0", SourceDigest: s.Digest, Field: field.name, Target: field.text[m[2]:m[3]], Start: m[0], End: m[1], Quote: field.text[m[0]:m[1]], WriteEvidence: append([]Evidence(nil), writes...), Check: "STATE_SDK_ERROR_NO_APPLICATION_UNPROVEN", Scope: "The supplied source binds this state write but does not establish that non-nil error implies no application. Applying a value before returning an error is a countermodel, not a claim of executed target behavior, chain rollback/commitment or arbitrary prose proof. Explicit local uncertainty, criticism and fail-before-apply assumptions are outside this assertion."})
		}
	}
	return append(out, extra...)
}
func sdkErrorEffectFieldFailures211(s Snapshot, f Finding, basis string) []RepairFieldFailure {
	out := []RepairFieldFailure{}
	for _, w := range sdkErrorEffectWitnesses211(s, f, basis) {
		out = append(out, RepairFieldFailure{w.Field, w.Check, w.Quote})
	}
	return out
}
