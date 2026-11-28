package audit

import (
	"regexp"
	"strings"
)

var actualLedgerNecessity242 = regexp.MustCompile(`(?:需(?:要)?|只有|仅当)[^。；;\n]{0,60}(PutState(?:Byte|FromKey)?)[^。；;\n]{0,28}(?:成功|(?:返回)?[ \t]*(?:error[ \t]*==[ \t]*)?nil)[^。；;\n]{0,16}(?:才(?:会|能)|方可)[^。；;\n]{0,16}(?:真正|实际)?(?:落账|提交|持久化)`)
var tupleReturnAdvice242 = regexp.MustCompile(`\breturn[ \t]+(?:"(?:[^"\\]|\\.)*"|[A-Za-z_][A-Za-z0-9_]*)[ \t]*,[ \t]*[A-Za-z_][A-Za-z0-9_]*`)

func sourceRepairFieldFailures242(s Snapshot, f Finding, basis string) []RepairFieldFailure {
	if !s.sourceRepairs242 {
		return nil
	}
	out := append([]RepairFieldFailure{}, functionContractFailuresR05(s, f, basis)...)
	out = append(out, ledgerEffectProseFailures(s, f, basis)...)
	out = append(out, loggedStateErrorFailures(s, f, basis)...)
	out = append(out, unsignedSumResponseFailures(s, f, basis)...)
	out = append(out, delegatedIdentityScopeFailures(s, f, basis)...)
	out = append(out, environmentProjectionFailures(s, f, basis, environmentPayloadPath(s, f))...)
	if proof, owner := environmentAdviceCleanup(s, f); proof != nil {
		if failure := environmentImportFailure(f, proof); failure != nil {
			out = append(out, *failure)
		}
		if failure := environmentArgumentFailure(f, owner); failure != nil {
			out = append(out, *failure)
		}
	}
	for _, w := range adviceDeletedGlobalWitnesses(s, f) {
		out = append(out, RepairFieldFailure{Field: w.Field, Check: w.Check, Text: w.Quote})
	}
	for _, w := range adviceCallReferenceWitnesses(s, f) {
		out = append(out, RepairFieldFailure{Field: w.Field, Check: w.Check, Text: w.Quote})
	}
	out = append(out, helperContextFailuresR06(s, f, basis)...)
	if f.Category == "CM-G05" && (strings.Contains(f.Reason+f.Preconditions+basis, "落账") || strings.Contains(f.Reason+f.Preconditions+basis, "提交") || strings.Contains(f.Reason+f.Preconditions+basis, "持久化")) {
		d := successDependency240(s, f)
		if d != nil {
			for _, field := range []struct{ name, text string }{{"reason", f.Reason}, {"preconditions", f.Preconditions}, {"basis", basis}} {
				if len(field.text) > 8192 {
					continue
				}
				for _, m := range actualLedgerNecessity242.FindAllStringSubmatchIndex(field.text, 16) {
					if field.text[m[2]:m[3]] != d.SDKMethod || !runtimeTextAssertedForSource215(s, field.text, m[0], m[1]) || immediateNegation207(field.text[:m[0]]) {
						continue
					}
					out = append(out, RepairFieldFailure{field.name, "SOURCE_ACTUAL_LEDGER_EFFECT_NECESSITY_UNPROVEN242", field.text})
					break
				}
			}
		}
	}
	if f.Category == "CM-G04" && len(f.Suggestion) <= 8192 && strings.Contains(f.Suggestion, "return") {
		if p := relocationSource242(s, f); p != nil {
			target := p.Caller.decl.Name.Name
			helper := p.Helper.decl.Name.Name
			migration := regexp.MustCompile(`(?:移(?:动|入|到)|迁(?:移|入)|推迟到|推后到)[^。\n]{0,36}` + regexp.QuoteMeta(target))
			for _, move := range migration.FindAllStringIndex(f.Suggestion, 8) {
				end := len(f.Suggestion)
				if n := strings.Index(f.Suggestion[move[1]:], "。"); n >= 0 {
					end = move[1] + n
				}
				if end-move[0] > 1400 {
					end = move[0] + 1400
				}
				for _, ret := range tupleReturnAdvice242.FindAllStringIndex(f.Suggestion[move[1]:end], 8) {
					start, stop := move[1]+ret[0], move[1]+ret[1]
					prefix := f.Suggestion[move[1]:start]
					if strings.Contains(prefix, "func") || strings.LastIndex(prefix, helper) > strings.LastIndex(prefix, target) || !runtimeTextAssertedForSource215(s, f.Suggestion, move[0], stop) || negativeCodeExample190(f.Suggestion, start, stop) || quotedNonAdvice193(f.Suggestion, start, stop) {
						continue
					}
					out = append(out, RepairFieldFailure{"suggestion", "ADVICE_RELOCATION_RETURN_CONTEXT_UNRESOLVED242", f.Suggestion})
					return out
				}
			}
		}
	}
	return out
}
