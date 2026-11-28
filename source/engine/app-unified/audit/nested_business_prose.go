package audit

import (
	"regexp"
	"sort"
	"strings"
)

const nestedSDKKeyValueCode = "BUSINESS_NESTED_SDK_KEY_VALUE_SWAPPED"
const nestedLaterReadCode = "BUSINESS_NESTED_LATER_READ_ASSUMED_EMPTY"
const nestedReadSufficiencyCode = "BUSINESS_NESTED_EMPTY_READ_NOT_SUFFICIENT_FOR_SUCCESS"
const nestedCandidateSDKKeyValueCode = "NESTED_SDK_ADVICE_KEY_VALUE_SWAPPED"

// Limited to explicitly labelled tuples. Unlabelled helper argument lists use
// their own signatures and must not be interpreted as SDK argument assertions.
var labelledSDKRoles = regexp.MustCompile(`命名空间[ 	]*/[ 	]*键[ 	]*/[ 	]*值[ 	]*[（(：:][ 	]*([^/。；;\n（）()]{1,64})[ 	]*/[ 	]*([^/。；;\n（）()]{1,64})[ 	]*/[ 	]*([^/。；;\n（）()，,]{1,64})`)
var laterReadQualifier = regexp.MustCompile(`(?:若|如果|假设|可能|只有|仅当)`)
var laterReadConjunction = regexp.MustCompile(`(?:并且|且|同时)`)
var laterReadConditionSuffix = regexp.MustCompile(`^[ \t]*[）)\x60]?[ \t]*(?:时[，,]|的情况下|的条件下|的前提下)`)
var laterReadDenialPrefix = regexp.MustCompile(`(?:(?:不应|不能|不得|不该|不要)(?:声称|推断|断言|宣称)|不声称|不宣称|不能据此推断)[ \t]*$`)
var laterReadNecessityPrefix = regexp.MustCompile(`(?:只有|仅当)[ \t]*$`)
var laterReadNecessityLink = regexp.MustCompile(`才[ \t]*(?:可能|会|能)?[ \t]*$`)
var emptyReadAlone = regexp.MustCompile(`(?:读到|读取到|读回|返回)(?:了)?[ 	]*空(?:标记|字符串|串|值)[ 	]*(?:即|就|便)(?:可|能|会)?[^。；;\n]{0,26}(?:再次成功|返回成功|返回[ 	]*(?:sdk\.)?Success)`)

func nestedSDKArgumentMatches(p *ReplayDelegationProof, arg NestedSDKValue, token string) bool {
	token = strings.Trim(strings.TrimSpace(token), "\"'\x60”’")
	switch arg.Kind {
	case "literal":
		return token == arg.Value
	case "string":
		return token == arg.Value || p.Inputs[token] == arg.Value || p.Aliases[token] == arg.Value
	}
	return false
}

func swappedSDKRoleSpans(text string, p *ReplayDelegationProof, op NestedSDKOperation) [][2]int {
	if op.Method != "PutState" || len(op.Arguments) != 3 || len(text) > 7200 {
		return nil
	}
	args := op.Arguments
	var spans [][2]int
	for _, loc := range labelledSDKRoles.FindAllStringSubmatchIndex(text, -1) {
		space, key, value := text[loc[2]:loc[3]], text[loc[4]:loc[5]], text[loc[6]:loc[7]]
		if nestedSDKArgumentMatches(p, args[0], space) &&
			nestedSDKArgumentMatches(p, args[2], key) && nestedSDKArgumentMatches(p, args[1], value) &&
			!nestedSDKArgumentMatches(p, args[1], key) && !nestedSDKArgumentMatches(p, args[2], value) {
			spans = append(spans, [2]int{loc[0], loc[1]})
		}
	}
	return spans
}

func assertedNestedProseSpan(text string, start, end int) bool {
	return assertedBusinessSpan227(text, start, end) &&
		!businessOutcomeDenied227(afterBoundary215(text[:start], "。；;\n，,"))
}

func nestedCandidateAdviceFailures(s Snapshot, f Finding) []RepairFieldFailure {
	if f.Category != "CM-G04" || len(s.Policy.Replays) == 0 || len(f.Suggestion) > 7200 ||
		ValidateEvidence(s, f.Evidence) != nil {
		return nil
	}
	var failures []RepairFieldFailure
	for _, check := range checkReplayRequirements(s) {
		if check.ToolVersion != nestedReplayVersion || check.Delegation == nil {
			continue
		}
		for _, op := range check.Delegation.Operations {
			if op.Discard == nil || !factOverlaps(f.Evidence, *op.Discard) {
				continue
			}
			for _, mismatch := range wrapperArityMismatches(f.Suggestion, boundProseWrappers(s, check.Delegation)) {
				failures = append(failures, RepairFieldFailure{"suggestion", nestedWrapperArityCode, f.Suggestion[mismatch.start:mismatch.end]})
			}
			for _, span := range ambiguousSDKRoleSpans(f.Suggestion, check.Delegation, op) {
				if assertedNestedProseSpan(f.Suggestion, span[0], span[1]) {
					failures = append(failures, RepairFieldFailure{"suggestion", nestedAmbiguousRolesCode, f.Suggestion[span[0]:span[1]]})
				}
			}
			for _, span := range swappedSDKRoleSpans(f.Suggestion, check.Delegation, op) {
				if assertedNestedProseSpan(f.Suggestion, span[0], span[1]) {
					failures = append(failures, RepairFieldFailure{"suggestion", nestedCandidateSDKKeyValueCode, f.Suggestion[span[0]:span[1]]})
				}
			}
		}
	}
	return failures
}

func laterReadClaim(p *ReplayDelegationProof, f *ReplayAttemptConditions) *regexp.Regexp {
	if f == nil || f.PayloadKey == "" {
		return nil
	}
	roles := []string{regexp.QuoteMeta(f.PayloadKey)}
	for _, names := range []map[string]string{p.Inputs, p.Aliases} {
		for name, key := range names {
			if key == f.PayloadKey && name != f.PayloadKey {
				roles = append(roles, regexp.QuoteMeta(name))
			}
		}
	}
	sort.Slice(roles, func(i, j int) bool {
		if len(roles[i]) != len(roles[j]) {
			return len(roles[i]) > len(roles[j])
		}
		return roles[i] < roles[j]
	})
	role := `[ \t]*[\x60]?(?:` + strings.Join(roles, "|") + `)`
	empty := `(?:空标记|空字符串|空串|空值)`
	read := `(?:读取到|读到|读回)`
	outcome := `(?:(?:读取的是|(?:就|会|将|一定|必然)?` + read + `)[^。；;\n]{0,28}` + empty +
		`|读取的是[^。；;\n]{0,35}(?:其|该)(?:值|读取结果)(?:为|是)空(?:字符串|串|值)?` +
		`|` + read + `的(?:标记|字符串|值|结果)(?:为|是)[ \t]*(?:空(?:字符串|串|值)?|""))`
	// Keep explicit input changes in scope. Concrete conditional examples
	// without an asserted link from input change remain available for review.
	return regexp.MustCompile(`(?i)(?:不同(?:的)?|换一个|更换|改用(?:另一个|新的)?|改变)` + role +
		`((?:[^a-z0-9_。；;\n][^。；;\n]{0,35})?)` + outcome)
}

func laterReadOutcomeQualified(text string, loc []int) bool {
	between := text[loc[2]:loc[3]]
	if laterReadQualifier.MatchString(between) || laterReadConditionSuffix.MatchString(text[loc[1]:]) {
		return true
	}
	prefix := afterBoundary215(text[:loc[0]], "。；;\n，,")
	if denial := laterReadDenialPrefix.FindStringIndex(prefix); denial != nil && !criticismNegated215(prefix[:denial[0]]) {
		return true
	}
	if laterReadNecessityPrefix.MatchString(prefix) && laterReadNecessityLink.MatchString(between) {
		return true
	}
	// A conjunction inside an explicit conditional can make the read result a
	// separate premise. A conjunction by itself can assert both events.
	return laterReadConjunction.MatchString(between) && laterReadQualifier.MatchString(prefix)
}

// The caller verifies canonical operations against the complete source first.
func nestedBusinessProseChecks(s Snapshot, c BusinessCheck, d BusinessDecision) ([]BusinessQualityWitness227, []string) {
	p := c.Delegation
	wrappers := boundProseWrappers(s, p)
	readClaim := laterReadClaim(p, c.ReplayConditions)
	markerInputFailure := nestedMarkerInputFailure(c, d)
	witnesses := []BusinessQualityWitness227{}
	checks := []string{}
	for _, field := range []struct{ name, text string }{
		{"basis", d.Basis}, {"preconditions", d.Preconditions}, {"suggestion", d.Suggestion},
	} {
		if len(field.text) > 7200 {
			continue
		}
		add := func(start, end int, code, scope string, evidence []Evidence) {
			if !assertedNestedProseSpan(field.text, start, end) {
				return
			}
			witnesses = append(witnesses, BusinessQualityWitness227{Policy: nestedReplayVersion,
				SourceDigest: s.Digest, CheckID: c.ID, Field: field.name, TextDigest: Hash([]byte(field.text)),
				Start: start, End: end, Quote: field.text[start:end], Code: code, Evidence: evidence, Scope: scope})
			checks = append(checks, code+":"+field.name)
		}
		for _, mismatch := range wrapperArityMismatches(field.text, wrappers) {
			add(mismatch.start, mismatch.end, nestedWrapperArityCode,
				"This asserted call has a different argument count from the bound source wrapper. SDK and wrapper signatures differ; proposed signature changes need a concrete checked patch.", []Evidence{mismatch.evidence})
		}
		if d.Disposition == "candidate_violation" && field.name != "suggestion" {
			for _, missing := range laterWriteReachabilityFailures(s, p, field.text) {
				add(missing.start, missing.end, nestedLaterWriteReachabilityCode,
					"Reaching the later marker write requires the preceding checked business write to return nil on that same attempt. A nil read or a successful write on the first attempt is not this premise. Narrow the claim to reaching the first write, or state the required same-attempt write return condition.", missing.evidence)
			}
		}
		for _, op := range p.Operations {
			for _, span := range ambiguousSDKRoleSpans(field.text, p, op) {
				add(span[0], span[1], nestedAmbiguousRolesCode,
					"The key/value label lists three bound SDK roles. Explicitly distinguish namespace, key and value; preserve the actual wrapper parameter order.", []Evidence{op.Call, op.SDKCall})
			}
			for _, span := range swappedSDKRoleSpans(field.text, p, op) {
				add(span[0], span[1], nestedSDKKeyValueCode,
					"The labelled namespace/key/value swaps the bound SDK key and value. Keep wrapper parameter order distinct from SDK roles.",
					[]Evidence{op.Call, op.SDKCall})
			}
		}
		if markerInputFailure && field.name == "preconditions" && p.Operations[0].ErrorFlow == "PROPAGATED" {
			read := p.Operations[0]
			for _, loc := range laterMarkerReadErrorsUnspecified(field.text) {
				add(loc[0], loc[1], nestedLaterReadErrorCode,
					"The checked GetState error must be nil on the later attempt. An empty value, a consistent view or successful writes on the first attempt do not establish the later read error.",
					[]Evidence{read.Call, read.SDKCall})
			}
		}
		if markerInputFailure && field.name == "suggestion" {
			marker := p.Operations[2]
			for _, loc := range nestedMarkerAlternative.FindAllStringIndex(field.text, -1) {
				before := afterBoundary215(field.text[:loc[0]], "。；;\n")
				if markerContext233.MatchString(before) && !inputRedesignScoped230(field.text, loc[0], loc[1]) {
					add(loc[0], loc[1], nestedMarkerAlternativeCode,
						"This marker alternative has no expressed source-bound derivation. Preserve admissible empty inputs and retain a specified, nonempty replacement for the original marker value.",
						[]Evidence{marker.Call, marker.SDKCall})
				}
			}
		}
		if readClaim != nil && d.Disposition == "candidate_violation" {
			for _, loc := range readClaim.FindAllStringSubmatchIndex(field.text, -1) {
				if !laterReadOutcomeQualified(field.text, loc) {
					add(loc[0], loc[1], nestedLaterReadCode,
						"A changed input only selects a different bound key. The later marker read returning empty without an error is a separate premise.",
						[]Evidence{p.Operations[0].Call, p.Operations[0].SDKCall})
				}
			}
			for _, loc := range emptyReadAlone.FindAllStringIndex(field.text, -1) {
				add(loc[0], loc[1], nestedReadSufficiencyCode,
					"An empty marker read passes the duplicate guard only when the read has no error. Later checked actions must also succeed before a source success response.",
					[]Evidence{p.Operations[0].Call, p.Operations[1].Call, p.Operations[2].Call})
			}
		}
	}
	return witnesses, checks
}
