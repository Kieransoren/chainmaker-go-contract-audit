package audit

import (
	"regexp"
)

const businessInputPolicy230 = "source-bound-admitted-marker-input/1.0"
const businessInputCode230 = "BUSINESS_ADVICE_RESTRICTS_ADMITTED_MARKER_INPUT"
const businessInputScope230 = "Finite original-source input countermodel with fresh empty reads and nil SDK errors, under normal evaluation. A new guard on this original marker input changes the admitted input domain. This is a compatibility diagnostic, not a business requirement inferred from comments, a general prose theorem, source execution, an approved redesign or a tested patch. Only the explicitly matched asserted language is covered."

var inputNegatedEnglish230 = regexp.MustCompile(`(?i)(?:do[ \t]+not|don't|must[ \t]+not|should[ \t]+not|never|avoid)[ \t]*$`)

var approvedInputRedesign230 = regexp.MustCompile(`(?:只有|仅在|若|如果|如)(?:业务(?:方)?)?(?:已经|已)?(?:另行|单独)(?:业务)?(?:批准|审批)(?:对)?(?:改变|变更|收紧|缩小|限制)[^。；;\n]{0,32}(?:输入|接受范围|业务范围)`)

// A constant alternative in a later clause cannot license an earlier input
// restriction. Only an explicitly conditional, separately approved redesign
// in the same sentence can mark a restriction as outside the primary repair.
func inputRedesignScoped230(text string, start, end int) bool {
	if start < 0 || start >= end || end > len(text) {
		return false
	}
	before := afterBoundary215(text[:start], "。；;\n")
	return approvedInputRedesign230.MatchString(before)
}

func businessInputPreservationChecks230(s Snapshot, c BusinessCheck, d BusinessDecision) ([]BusinessQualityWitness227, []string) {
	if !s.businessInputPreservation230 || d.Disposition == "unresolved" || c.SourceStatus == "UNSUPPORTED_FLOW" || !emptyMarkerCause222(c) {
		return nil, nil
	}
	f, ok := boundBusinessFunction227(s, c)
	if !ok {
		return nil, nil
	}
	write, _, ok := markerSource222(s, c, f)
	if !ok || !sourceMarkerInputPathMatches226(s, c, f, write) {
		return nil, nil
	}
	actual := sourceMarkerInputPath226(s, c.Requirement, f, write)
	if actual == nil || actual.Status != markerEmptyStatus226 || actual.AdmittedInputs == nil || actual.ValueParameter == "" || actual.AdmittedInputs[actual.ValueParameter] != "" {
		return nil, nil
	}
	text := d.Suggestion
	if len(text) > 7200 {
		return nil, nil
	} // Existing overall prose limit still applies.
	name := regexp.QuoteMeta(actual.ValueParameter)
	// The generic marker-value check is bound to the original direct string
	// parameter, not an inferred value after a proposed constant replacement.
	target := `(?:` + name + `|标记值|标记输入|载荷|payload)`
	direct := `(?:` + name + `|载荷|payload)`
	patterns := []string{
		`(?i)(?:增加|添加|新增|加入)(?:对)?[ \t]*(?:原(?:有)?[ \t]*)?` + target + `(?:的)?[ \t]*(?:非空(?:值)?(?:检查|校验|验证)|空值(?:检查|校验|验证))`,
		`(?i)(?:拒绝|禁止|不允许|不接受)[ \t]*(?:空(?:字符串)?(?:的)?[ \t]*` + direct + `|` + direct + `[ \t]*(?:为|是)?[ \t]*(?:空串|空字符串|空值|empty))`,
		`(?i)(?:要求|强制)[ \t]*` + direct + `[ \t]*(?:必须)?(?:为)?[ \t]*非空`,
		`(?i)(?:reject|disallow|forbid)[ \t]+(?:an?[ \t]+)?empty[ \t]+` + direct + `\b`,
		`(?i)(?:require|enforce)[ \t]+` + direct + `[ \t]+(?:to[ \t]+be[ \t]+)?non[- ]?empty\b`,
		`(?i)add[ \t]+(?:an?[ \t]+)?non[- ]?empty[ \t]+check[ \t]+(?:on|for)[ \t]+(?:the[ \t]+)?(?:original[ \t]+)?(?:marker[ \t]+value|` + name + `)\b`,
		`\bif[ \t]+(?:` + name + `[ \t]*==[ \t]*""|len\(` + name + `\)[ \t]*==[ \t]*0)[ \t]*\{[ \t]*return\b`,
	}
	witnesses := []BusinessQualityWitness227{}
	checks := []string{}
	seen := map[[2]int]bool{}
	for _, pattern := range patterns {
		for _, loc := range regexp.MustCompile(pattern).FindAllStringIndex(text, -1) {
			span := [2]int{loc[0], loc[1]}
			if seen[span] || !assertedBusinessSpan227(text, loc[0], loc[1]) || businessOutcomeDenied227(afterBoundary215(text[:loc[0]], "。；;\n，,")) || inputNegatedEnglish230.MatchString(afterBoundary215(text[:loc[0]], "。；;\n，,")) || inputRedesignScoped230(text, loc[0], loc[1]) {
				continue
			}
			seen[span] = true
			ev := []Evidence{f.unit.evidence(f.decl), f.unit.evidence(write)}
			valid := true
			for _, e := range ev {
				valid = valid && ValidateEvidence(s, e) == nil
			}
			if !valid {
				continue
			}
			inputs := map[string]string{}
			for k, v := range actual.AdmittedInputs {
				inputs[k] = v
			}
			witnesses = append(witnesses, BusinessQualityWitness227{Policy: businessInputPolicy230, SourceDigest: s.Digest, CheckID: c.ID, Field: "suggestion", TextDigest: Hash([]byte(text)), Start: loc[0], End: loc[1], Quote: text[loc[0]:loc[1]], Code: businessInputCode230, Evidence: ev, Scope: businessInputScope230, ProtectedInput230: actual.ValueParameter, Countermodel230: inputs})
			checks = append(checks, businessInputCode230+":suggestion")
		}
	}
	return witnesses, checks
}

var preservedIdentifierSuffix230 = regexp.MustCompile(`^[ \t]*(?:参数|标识符|标识参数)[ \t]*(?:[、，,与和。；;\n]|$)`)
var preserveListVerb230 = regexp.MustCompile(`(?:保留|保持)`)
var preserveListMarkerIntent230 = regexp.MustCompile(`(?:写入|写成|写为|改为|改用|使用|采用|作为标记|用作标记)`)
var preserveListEnd230 = regexp.MustCompile(`[、，,][ \t]*$`)

// A named identifier in an explicit preservation list is not a proposed marker
// value. A marker-writing verb after the preservation verb, a marker-value
// suffix or an actual PutState expression never receives this exception.
func preservedIdentifierMention230(text string, start, end int) bool {
	if start < 0 || end > len(text) || start >= end || !preservedIdentifierSuffix230.MatchString(text[end:]) {
		return false
	}
	clause := afterBoundary215(text[:start], "。；;\n")
	verbs := preserveListVerb230.FindAllStringIndex(clause, -1)
	if len(verbs) == 0 {
		return false
	}
	tail := clause[verbs[len(verbs)-1][1]:]
	return len(tail) <= 512 && preserveListEnd230.MatchString(tail) && !preserveListMarkerIntent230.MatchString(tail)
}
