package audit

import (
	"go/parser"
	"regexp"
	"strings"
)

func predicateTextFailures192(s Snapshot, flow ResponsePayloadFlowFact, reason, preconditions, suggestion, basis string) []RepairFieldFailure {
	if !responsePredicatesEnabled192(s) {
		return nil
	}
	var proof *ResponsePredicateFact192
	for _, p := range SourceResponsePredicates(s) {
		p := p
		if p.FlowID == flow.ID && p.Kind == "EQUAL_IFF_INPUT_EQUALS_CONSTANT" && p.EqualityInput != nil {
			proof = &p
			break
		}
	}
	if proof == nil {
		return nil
	}
	allMismatch := regexp.MustCompile(`(?:对|对于)?(?:所有|任意)(?:的)?输入(?:均|都|一律|总是)?(?:不|无法|不能)(?:相等|匹配|回显|原样返回)`)
	emptyMismatch := regexp.MustCompile(`(?:空输入|空字符串输入|空串输入)(?:也|仍|依然)?(?:不|未|无法|不能)(?:原样)?(?:回显|返回|匹配|相等)|既非[^。；;\n]{0,24}也非空输入原样回显`)
	out := []RepairFieldFailure{}
	for _, v := range []struct{ field, text string }{{"reason", reason}, {"preconditions", preconditions}, {"suggestion", suggestion}, {"basis", basis}} {
		text := strings.NewReplacer(" ", "", "\t", "", "`", "").Replace(v.text)
		patterns := []*regexp.Regexp{allMismatch}
		if *proof.EqualityInput == "" {
			patterns = append(patterns, emptyMismatch)
		}
		for _, p := range patterns {
			for _, loc := range p.FindAllStringIndex(text, -1) {
				if strings.HasSuffix(text[:loc[0]], "非") {
					continue
				}
				if !excludedOccurrence190(text, loc[0], loc[1]) && !negatedEventClause189(text, loc[0], loc[1]) {
					out = append(out, RepairFieldFailure{v.field, "SOURCE_INPUT_EQUALITY_EXCEPTION_CONTRADICTED", v.text})
					break
				}
			}
		}
	}
	return out
}

// Only an asserted assignment to a uniquely bound original source target is
// checked here. Future suggestions are deliberately not compared to old code.
func sourceAssertionFailures192(s Snapshot, f Finding, basis string) []RepairFieldFailure {
	if !responsePredicatesEnabled192(s) {
		return nil
	}
	out := []RepairFieldFailure{}
	for _, trace := range SourceResponseEvents(s) {
		bound := false
		for _, flow := range responsePayloadsForFinding(s, f) {
			bound = bound || trace.FlowID == flow.ID
		}
		if !bound {
			continue
		}
		counts := map[string]int{}
		for _, e := range trace.Events {
			if e.Kind == "LOCAL_ASSIGN" || e.Kind == "GLOBAL_ASSIGN" {
				counts[e.Target]++
			}
		}
		for _, v := range []struct{ field, text string }{{"reason", f.Reason}, {"preconditions", f.Preconditions}, {"basis", basis}} {
			for _, e := range trace.Events {
				if counts[e.Target] != 1 || (e.Kind != "LOCAL_ASSIGN" && e.Kind != "GLOBAL_ASSIGN") {
					continue
				}
				actual, err := parser.ParseExpr(e.RHS)
				if err != nil {
					continue
				}
				canonical, valid := canonicalStringExpression192(actual)
				if !valid {
					continue
				}
				p := regexp.MustCompile(regexp.QuoteMeta(e.Target) + `[ \t]*(?::=|=)[ \t]*`)
				for _, loc := range p.FindAllStringIndex(v.text, -1) {
					if !sourceAssignmentClaim193(s, v.field, v.text, loc[0]) {
						continue
					}
					proposed, size, valid := parseSourceExpressionPrefix192(v.text[loc[1]:])
					if !valid {
						continue
					}
					end := loc[1] + size
					if negatedEventClause189(v.text, loc[0], end) || excludedOccurrence190(v.text, loc[0], end) {
						continue
					}
					before := v.text[:loc[0]]
					if cut := strings.LastIndexAny(before, "。；;\n"); cut >= 0 {
						before = before[cut:]
					}
					if regexp.MustCompile(`(?:建议|应当|改为|改成|替换为|修复后|修改后|假设|如果|例如)`).MatchString(before) {
						continue
					}
					other, valid := canonicalStringExpression192(proposed)
					if !valid || expressionJoinedWithProse192(v.text, loc[0], canonical, other) {
						continue
					}
					wrong := string(JSON(canonical)) != string(JSON(other))
					if wrong {
						out = append(out, RepairFieldFailure{v.field, "SOURCE_ASSIGNMENT_EXPRESSION_MISMATCH", v.text})
						break
					}
				}
			}
			p := regexp.MustCompile(`(?:持久化|写入|返回|业务)?(?:结果|值|内容|行为|运行|执行)(?:是|为)?(?:不确定|不可复现|不可审计|非确定)`)
			for _, loc := range p.FindAllStringIndex(v.text, -1) {
				if runtimeAssertion207(s, v.text, loc[0], loc[1]) {
					out = append(out, RepairFieldFailure{v.field, "SOURCE_RUNTIME_NONDETERMINISM_NOT_ESTABLISHED", v.text})
					break
				}
			}
		}
	}
	return out
}

type AdviceDependencyBinding192 struct {
	Version              string   `json:"version"`
	Actor                string   `json:"actor"`
	SourceDigest         string   `json:"source_digest"`
	CandidateID          string   `json:"candidate_id"`
	WithdrawnCandidateID string   `json:"withdrawn_candidate_id"`
	FlowID               string   `json:"payload_fact_id"`
	Check                string   `json:"check"`
	ModelSuggestionSHA   string   `json:"model_suggestion_sha256"`
	Evidence             Evidence `json:"source_input_copy_evidence"`
	Scope                string   `json:"scope"`
}

func dependencyNegated192(text string, start, end int) bool {
	if excludedOccurrence190(text, start, end) {
		return true
	}
	before := strings.TrimRight(text[:start], "`\"“「 \t")
	if loc := regexp.MustCompile(`(?:不是|并非)(?:无需|无须|不必|不需要)$`).FindStringIndex(before); loc != nil {
		// Evaluate an outer negation at the start of the double negative, not
		// the inner 不是 alone. Each later assertion gets its own scope.
		return negatedEventClause189(text, loc[0], end)
	}
	return negatedEventClause189(text, start, end)
}

func positiveWithdrawnRepair192(suggestion string) bool {
	text := strings.NewReplacer(" ", "", "\t", "", "`", "").Replace(suggestion)
	p := regexp.MustCompile(`(?:配合|依赖|需要|必须)(?:该)?CM-G03(?:的)?修复后(?:才|即|方)(?:为|是|等于|能)`)
	for _, loc := range p.FindAllStringIndex(text, -1) {
		before := text[:loc[0]]
		if cut := strings.LastIndexAny(before, "。；;\n，,"); cut >= 0 {
			before = before[cut:]
		}
		optional := strings.Contains(before, "可选") || strings.Contains(before, "独立重构")
		if !optional && !dependencyNegated192(text, loc[0], loc[1]) {
			return true
		}
	}
	return false
}

func adviceDependencyRepairFailures192(s Snapshot, c CandidateRecord, f Finding) []RepairFieldFailure {
	if !responsePredicatesEnabled192(s) || !positiveWithdrawnRepair192(f.Suggestion) {
		return nil
	}
	for _, b := range c.AdviceDependencyBindings {
		if b.Actor == "HOST_SOURCE_VERIFIER" && b.Version == "source-advice-dependency/1.0" && b.SourceDigest == s.Digest && b.CandidateID == c.ID && b.Check == "ADVICE_DEPENDS_ON_WITHDRAWN_SOURCE_REPAIR" && b.ModelSuggestionSHA == Hash([]byte(f.Suggestion)) && ValidateEvidence(s, b.Evidence) == nil {
			return []RepairFieldFailure{{"suggestion", b.Check, f.Suggestion}}
		}
	}
	return nil
}

func applyAdviceDependencies192(s Snapshot, rows []CandidateRecord) []CandidateRecord {
	if !responsePredicatesEnabled192(s) {
		return rows
	}
	for i, c := range rows {
		rows[i].AdviceDependencyBindings = nil
		if c.Proposal == nil || (c.Proposal.Disposition != "accept" && c.Proposal.Disposition != "revise") {
			continue
		}
		f := patchFinding(c.Draft, effectiveCandidateDecision244(c).Patch)
		for _, flow := range responsePayloadsForFinding(s, f) {
			removedCandidates := []CandidateRecord{}
			for _, other := range rows {
				if other.Draft.Category != "CM-G03" || other.Disposition != "withdraw" || len(other.Checks) != 0 {
					continue
				}
				for _, bound := range responsePayloadsForFinding(s, other.Draft) {
					if bound.ID == flow.ID {
						removedCandidates = append(removedCandidates, other)
					}
				}
			}
			if len(removedCandidates) != 1 {
				continue
			}
			removed := removedCandidates[0]
			copyProof := false
			for _, p := range SourceResponsePredicates(s) {
				copyProof = copyProof || p.FlowID == flow.ID && p.AttemptedWriteRelation == "ALL_INPUTS_EQUAL_WITHIN_SCOPE"
			}
			if !copyProof {
				continue
			}
			if positiveWithdrawnRepair192(f.Suggestion) {
				rows[i].AdviceDependencyBindings = append(rows[i].AdviceDependencyBindings, AdviceDependencyBinding192{"source-advice-dependency/1.0", "HOST_SOURCE_VERIFIER", s.Digest, c.ID, removed.ID, flow.ID, "ADVICE_DEPENDS_ON_WITHDRAWN_SOURCE_REPAIR", Hash([]byte(f.Suggestion)), flow.CallerDefinition, "Only the unique validated same-flow withdrawn G03 input-copy repair dependency is rejected. Original suggestion preserved; no optional independent refactor, business or patch approval."})
				rows[i].Checks = append(rows[i].Checks, "ADVICE_DEPENDS_ON_WITHDRAWN_SOURCE_REPAIR")
				rows[i].Disposition = "unresolved"
				rows[i].PreconditionBinding = nil
			}
		}
	}
	return rows
}
