package audit

import (
	"regexp"
	"strings"
)

type SemanticGuardWitness218 struct {
	ModularScope220      *ModularScopeProof220    `json:"source_modular_scope_counterexample,omitempty"`
	Actor                string                   `json:"actor"`
	Policy               string                   `json:"policy"`
	SourceDigest         string                   `json:"source_digest"`
	BusinessPolicyDigest string                   `json:"business_policy_digest"`
	Field                string                   `json:"field"`
	Start                int                      `json:"start_byte"`
	End                  int                      `json:"end_byte"`
	Quote                string                   `json:"quote"`
	Check                string                   `json:"check"`
	References           []Evidence               `json:"source_references"`
	SDKGuard             *SDKGuardProof218        `json:"source_sdk_guard,omitempty"`
	History              *HistoryPositionProof218 `json:"source_history_position,omitempty"`
	Required             string                   `json:"required_correction"`
	Scope                string                   `json:"scope"`
}

var rollbackConstraint218 = regexp.MustCompile(`(?:包级(?:可变)?(?:内存|状态|map|变量)|全局(?:内存|状态|map|变量))[^。；;\n]{0,80}(?:不受(?:交易|事务)回滚约束|不参与(?:交易|事务)回滚)`)
var readValueAlternative218 = regexp.MustCompile(`(?:GetStateByte|GetState)[ \t]*(?:返回[ \t]*nil[ \t]*(?:错误|error)|成功返回|读取成功)[ \t]*[（(][ \t]*或[ \t]*(?:返回|读到|读取到)?(?:旧值|非空(?:值|内容)|可用(?:值|内容))[ \t]*[）)]`)
var historyRole218 = regexp.MustCompile(`(?:历史|previous)[ \t]*(?:值)?[ \t]*(前缀|后缀)`)
var proposedRole218 = regexp.MustCompile(`(?:修复后|修改后|改为|建议)[^。；;\n]{0,96}$`)

func semanticWitness218(s Snapshot, field, text string, start, end int, check string, refs []Evidence, required string) SemanticGuardWitness218 {
	return SemanticGuardWitness218{Actor: "HOST_SOURCE_SEMANTIC_GUARD", Policy: SemanticGuardPolicy218, SourceDigest: s.Digest, BusinessPolicyDigest: Hash(JSON(s.Policy)), Field: field, Start: start, End: end, Quote: text[start:end], Check: check, References: append([]Evidence(nil), refs...), Required: required, Scope: "Finite source-bound claim/necessary-condition counterevidence. Original text is retained. Not execution, deployment/SDK outcome, commitment/rollback, arbitrary prose or patch approval."}
}
func semanticOccurrence218(s Snapshot, text string, start, end int) bool {
	return !excludedOccurrence190(text, start, end) && !quotedNonAdvice193(text, start, end) && runtimeTextAssertedForSource215(s, text, start, end)
}

// A hypothetical input does not change a fixed source component order or the
// necessity of a read error==nil. Deployment hypotheses use the separate214
// polarity path; preserve quotations/criticism/denial here without that hedge.
func sourceConditionOccurrence218(text string, start, end int) bool {
	if start < 0 || end < start || end > len(text) || excludedOccurrence190(text, start, end) || quotedNonAdvice193(text, start, end) {
		return false
	}
	if critic, negated := quotedObservationCriticism215(text, start, end); critic {
		return negated
	}
	if critic, negated := quotedCriticismScope207(text, start, end); critic {
		return negated
	}
	prefix := afterBoundary215(text[:start], "。；;\n")
	if runtimeNonassertion214.MatchString(prefix) || uncertainEffect211.MatchString(prefix) || runtimeLogData214.MatchString(prefix) {
		return false
	}
	after := strings.TrimLeft(text[end:], " \t\"”」`")
	if runtimeUnprovedSuffix214.MatchString(after) {
		return false
	}
	if observationCriticism215.MatchString(after) {
		return criticismNegated215(prefix)
	}
	return true
}
func semanticGuardWitnesses218(s Snapshot, f Finding, basis string) []SemanticGuardWitness218 {
	if !s.semanticGuards218 || len(f.Preconditions) > 8192 {
		return nil
	}
	_, _, ok := semanticOwner218(s, f)
	if !ok {
		return nil
	}
	out := []SemanticGuardWitness218{}
	fields := []struct{ name, text string }{{"reason", f.Reason}, {"preconditions", f.Preconditions}, {"suggestion", f.Suggestion}, {"basis", basis}}
	if f.Category == "CM-G03" {
		refs := runtimeSourceReferences214(s, f)
		for _, v := range fields {
			if len(v.text) > 8192 || len(refs) == 0 {
				continue
			}
			for _, m := range rollbackConstraint218.FindAllStringIndex(v.text, 16) {
				if semanticOccurrence218(s, v.text, m[0], m[1]) {
					out = append(out, semanticWitness218(s, v.name, v.text, m[0], m[1], "SOURCE_MEMORY_ROLLBACK_UNPROVEN", refs, "Remove the deployed no-rollback guarantee or explicitly mark an independently unverified deployment hypothesis; do not infer the opposite."))
				}
			}
		}
		if p := historyPositionProof218(s, f); p != nil {
			for _, v := range fields {
				if v.name == "suggestion" || len(v.text) > 8192 {
					continue
				}
				for _, m := range historyRole218.FindAllStringSubmatchIndex(v.text, 16) {
					role := v.text[m[2]:m[3]]
					if role == p.Position || !historyConditionOccurrence219(s, v.text, m[0], m[1]) || proposedRole218.MatchString(v.text[:m[0]]) {
						continue
					}
					w := semanticWitness218(s, v.name, v.text, m[0], m[1], "SOURCE_HISTORY_COMPONENT_POSITION_MISMATCH", p.References, "Use the actual ordered source expression; history is a "+p.Position+", not "+role+". The fixed current/history countermodel distinguishes the two values.")
					w.History = p
					out = append(out, w)
				}
			}
		}
	}
	if f.Category == "CM-G05" {
		if p := sdkGuardProof218(s, f, false); p != nil {
			normalized, yes := normalizedSDKProse218(f.Preconditions, *p)
			positive, denied := false, false
			if yes {
				positive, denied = sourceSDKSuccessLegacy216(normalized, SourceSDKDependency216{SDKMethod: p.Method, SDKAliases: p.Aliases})
			}
			if !positive || denied {
				effect := false
				for _, v := range fields {
					if v.name == "suggestion" || len(v.text) > 8192 {
						continue
					}
					for _, m := range sourceWriteEffect216.FindAllStringIndex(v.text, 16) {
						if sourceConditionOccurrence218(v.text, m[0], m[1]) && !sourceEffectNegation216.MatchString(v.text[:m[0]]) && !sourceEffectHedge216.MatchString(v.text[m[0]:m[1]]) && !uncertainEffect211.MatchString(v.text[:m[0]]) {
							effect = true
						}
					}
				}
				if effect {
					w := semanticWitness218(s, "preconditions", f.Preconditions, 0, len(f.Preconditions), "SOURCE_GUARDED_WRITE_SUCCESS_UNSPECIFIED", []Evidence{p.FunctionEvidence, p.Call, p.Guard, p.Success}, "Parsing and numeric guard passage only reach an SDK write attempt. State the shown actual SDK call's error==nil prerequisite before claiming this source Success/written effect, or consistently limit claims to guard passage/attempt.")
					w.SDKGuard = p
					out = append(out, w)
				}
			}
		}
	}
	if f.Category == "CM-G04" {
		if p := sdkGuardProof218(s, f, true); p != nil {
			normalized, yes := normalizedSDKProse218(f.Preconditions, *p)
			if yes {
				for _, m := range readValueAlternative218.FindAllStringIndex(normalized, 16) {
					if !strings.HasPrefix(normalized[m[0]:m[1]], p.Method) || !sourceConditionOccurrence218(f.Preconditions, m[0], m[1]) {
						continue
					}
					w := semanticWitness218(s, "preconditions", f.Preconditions, m[0], m[1], "SOURCE_READ_VALUE_NOT_NIL_ERROR", []Evidence{p.FunctionEvidence, p.Call, p.Guard, p.Success}, "Require the actual read error==nil. A returned old/nonempty value is not an alternative to that condition: the source error branch returns sdk.Error regardless of returned bytes.")
					w.SDKGuard = p
					out = append(out, w)
				}
			}
		}
	}
	out = append(out, clockDivergenceWitnesses(s, f, basis)...)
	out = append(out, readSuccessConditionWitnesses(s, f, basis)...)
	out = append(out, readAbsenceErrorWitnesses(s, f, basis)...)
	out = append(out, numericRouteTextWitnesses(s, f, basis)...)
	return append(out, modularScopeWitnesses220(s, f, basis)...)
}
func semanticGuardFailures218(s Snapshot, f Finding, basis string) []RepairFieldFailure {
	out := []RepairFieldFailure{}
	for _, w := range semanticGuardWitnesses218(s, f, basis) {
		out = append(out, RepairFieldFailure{w.Field, w.Check, w.Quote})
	}
	return out
}
