package audit

import (
	"regexp"
	"sort"
	"strings"
)

const replayConditionPolicy = "source-bound-replay-attempt-conditions/1.0"
const replayConditionCode = "BUSINESS_REPLAY_SECOND_READ_EMPTY_CONDITION_UNSPECIFIED"
const replayConditionScope = "Finite abstract transitions of the canonical supplied-source marker read/guard/write only. Every SDK operation and normal source call/return is assumed successful; the chosen read view applies prior modeled writes. Empty initial marker view is a scenario assumption, not a ledger observation. No target execution, deployed reachability, real SDK, commit/rollback, concurrency, whole-contract safety or tested-patch proof. A changed payload alone does not establish an empty marker read. Recognized prose conditions are bounded; unrecognized wording remains unresolved."

type ReplayAttemptStep struct {
	Inputs     map[string]string `json:"input_values"`
	Identifier string            `json:"identifier_value"`
	ReadKey    string            `json:"marker_read_key"`
	ReadValue  string            `json:"marker_read_value"`
	Outcome    string            `json:"conditional_source_outcome"`
	WriteKey   string            `json:"marker_write_key,omitempty"`
	WriteValue string            `json:"marker_write_value,omitempty"`
}

type ReplayAttemptScenario struct {
	Kind        string              `json:"kind"`
	InitialView map[string]string   `json:"assumed_initial_marker_view"`
	Calls       []ReplayAttemptStep `json:"abstract_source_calls"`
}

type ReplayAttemptConditions struct {
	ID                string                 `json:"fact_id"`
	Policy            string                 `json:"policy"`
	ProofID           string                 `json:"delegation_proof_id"`
	SourceDigest      string                 `json:"source_digest"`
	PolicyDigest      string                 `json:"replay_policy_digest"`
	SDKSHA            string                 `json:"sdk_interface_sha256"`
	Namespace         string                 `json:"marker_namespace"`
	ReadSymbol        string                 `json:"source_read_symbol"`
	IdentifierKey     string                 `json:"identifier_input_key"`
	PayloadKey        string                 `json:"payload_input_key"`
	RequiredCondition string                 `json:"required_attempt_condition"`
	Possible          *ReplayAttemptScenario `json:"conditional_replay_example"`
	Countermodel      *ReplayAttemptScenario `json:"changed_payload_not_sufficient_countermodel"`
	Scope             string                 `json:"scope"`
}

// Interpret only the already proved read != "" guard and constant marker write.
// This is a host-side mathematical model, never compilation/invocation of the
// uploaded program. Business/marker namespace separation is proved by its caller.
func replayAttemptModel(p *ReplayDelegationProof, initial map[string]string, calls []map[string]string) []ReplayAttemptStep {
	if p.MarkerInputKey != "" || (len(p.Operations) == 3 && p.Operations[2].Discard != nil) {
		// This model only represents constant markers with checked writes.
		return nil
	}
	state := map[string]string{}
	for key, value := range initial {
		state[key] = value
	}
	steps := []ReplayAttemptStep{}
	for _, input := range calls {
		if len(input) != 2 {
			return nil
		}
		identifier, iok := input[p.IdentifierKey]
		read, rok := input[p.ReadKey]
		write, wok := input[p.WriteKey]
		if !iok || !rok || !wok {
			return nil
		}
		copyInput := map[string]string{}
		for key, value := range input {
			copyInput[key] = value
		}
		step := ReplayAttemptStep{Inputs: copyInput, Identifier: identifier, ReadKey: read, ReadValue: state[read], Outcome: "REJECT_DUPLICATE"}
		if p.EmptyIdentifierGuard != nil && identifier == "" {
			step.Outcome = "REJECT_EMPTY_IDENTIFIER_BEFORE_STATE_READ"
			step.ReadKey, step.ReadValue = "", ""
		} else if step.ReadValue == "" {
			step.Outcome = "SOURCE_SUCCESS_UNDER_ASSUMPTIONS"
			step.WriteKey, step.WriteValue = write, p.Marker
			state[write] = p.Marker
		}
		steps = append(steps, step)
	}
	return steps
}

func buildReplayAttemptConditions(c BusinessCheck, readSymbol string) *ReplayAttemptConditions {
	p := c.Delegation
	if p == nil || p.Marker == "" || (p.ReadKey == p.IdentifierKey && p.WriteKey == p.IdentifierKey) || readSymbol == "" {
		return nil
	}
	keys := map[string]bool{}
	for _, key := range p.Inputs {
		keys[key] = true
	}
	if len(keys) != 2 || !keys[p.IdentifierKey] || !keys[p.ReadKey] || !keys[p.WriteKey] {
		return nil
	}
	payloadKey := ""
	for key := range keys {
		if key != p.IdentifierKey {
			payloadKey = key
		}
	}
	input := func(identifier, payload string) map[string]string {
		return map[string]string{p.IdentifierKey: identifier, payloadKey: payload}
	}
	first, second := input("rid-a", "payload-a"), input("rid-a", "payload-b")
	positive := replayAttemptModel(p, nil, []map[string]string{first, second})
	if len(positive) != 2 || positive[0].Outcome != "SOURCE_SUCCESS_UNDER_ASSUMPTIONS" || positive[1].Outcome != "SOURCE_SUCCESS_UNDER_ASSUMPTIONS" {
		return nil
	}
	var negative []ReplayAttemptStep
	target := second[p.ReadKey]
	for _, otherID := range []string{"rid-b", target, "rid-c"} {
		if otherID == first[p.IdentifierKey] {
			continue
		}
		for _, otherPayload := range []string{"payload-c", target, "payload-d"} {
			trial := replayAttemptModel(p, nil, []map[string]string{first, input(otherID, otherPayload), second})
			if len(trial) == 3 && trial[0].Outcome == "SOURCE_SUCCESS_UNDER_ASSUMPTIONS" && trial[1].Outcome == "SOURCE_SUCCESS_UNDER_ASSUMPTIONS" && trial[2].Outcome == "REJECT_DUPLICATE" && trial[2].ReadValue != "" {
				negative = trial
				break
			}
		}
		if negative != nil {
			break
		}
	}
	if negative == nil {
		return nil
	}
	facts := &ReplayAttemptConditions{Policy: replayConditionPolicy, ProofID: p.ID, SourceDigest: p.SourceDigest, PolicyDigest: p.PolicyDigest, SDKSHA: p.SDKSHA, Namespace: c.Requirement.Namespace, ReadSymbol: readSymbol, IdentifierKey: p.IdentifierKey, PayloadKey: payloadKey,
		RequiredCondition: "For a repeated-call success example, the attempted repeated call's marker read must return the empty string. Explicitly bind that condition in preconditions; a different payload can already have a nonempty marker. SDK nil errors and a consistent read view alone are insufficient.",
		Possible:          &ReplayAttemptScenario{Kind: "SAME_IDENTIFIER_DIFFERENT_PAYLOAD_CAN_SUCCEED", InitialView: map[string]string{}, Calls: positive},
		Countermodel:      &ReplayAttemptScenario{Kind: "OTHER_IDENTIFIER_MARKS_FINAL_READ_KEY_THEN_REPEATED_CALL_REJECTS", InitialView: map[string]string{}, Calls: negative}, Scope: replayConditionScope}
	facts.ID = "rcond_" + Hash(JSON(facts))[:32]
	return facts
}

var replayFirstCall = regexp.MustCompile(`(?i)(?:第一次|首次|第一笔|first[ \t]+call)`)
var replayRepeatedCall = regexp.MustCompile(`(?i)(?:第二次|再次|重复调用|后一次|后续调用|两次|每次|second|repeat|each[ \t]+call)`)
var replayConditionNegation = regexp.MustCompile(`(?i)(?:不声称|不宣称|不要求|不需要|无需|不必|不能|不应|不得|不要|do[ \t]+not|not[ \t]+required|must[ \t]+not)`)
var replayConditionAlternative = regexp.MustCompile(`(?i)^[ \t，,]*(?:或|或者|无论|不论|or\b|whether\b)`)

// Match an explicit, positive empty-read premise for this source's unique read.
// First-call-only descriptions, criticism, negated premises, alternatives and
// foreign namespaces/symbols cannot license the repeated-call success claim.
func replayEmptyAttemptCondition(c BusinessCheck, text string) bool {
	f := c.ReplayConditions
	if f == nil || c.Delegation == nil || len(text) > 7200 {
		return false
	}
	names := map[string]bool{}
	for formal, key := range c.Delegation.Inputs {
		if key == c.Delegation.ReadKey {
			names[formal] = true
		}
	}
	for alias, key := range c.Delegation.Aliases {
		if key == c.Delegation.ReadKey {
			names[alias] = true
		}
	}
	roles := []string{}
	for name := range names {
		roles = append(roles, regexp.QuoteMeta(name)+`[0-9]*`)
	}
	sort.Strings(roles)
	if len(roles) == 0 {
		return false
	}
	role := `(?:` + strings.Join(roles, "|") + `)`
	// Concrete example values are supplied by the canonical source proof, not
	// arbitrary words in model prose. In particular, the first payload's empty
	// read cannot stand in for the repeated attempt's different marker key.
	if f.Possible != nil && len(f.Possible.Calls) == 2 {
		attempt := f.Possible.Calls[1]
		if attempt.ReadKey != "" && attempt.ReadValue == "" && attempt.Outcome == "SOURCE_SUCCESS_UNDER_ASSUMPTIONS" {
			literal := regexp.QuoteMeta(attempt.ReadKey)
			role = `(?:` + role + `|` + literal + `|"` + literal + `")`
		}
	}
	// A repeated call's marker slot in the read view describes the read value.
	// Limit this wording to an explicit repeated call and a bound key role.
	viewPremise, err := regexp.Compile(`(?i)(?:^|[。；;，,\n])[ \t]*((?:且|并且)?(?:第二次|后一次|重复)调用时[ \t]*对应[ \t]*(?:` +
		strings.Join(roles, "|") + `)[ \t]*的标记键在读取视图中(?:必须|须|需)?为空(?:字符串|串|值)?)(?:$|[ \t。；;，,（(\n])`)
	if err != nil {
		return false
	}
	for _, match := range viewPremise.FindAllStringSubmatchIndex(text, 16) {
		start, end := match[2], match[3]
		if assertedBusinessSpan227(text, start, end) && !replayConditionAlternative.MatchString(text[end:]) {
			return true
		}
	}
	ns := regexp.QuoteMeta(f.Namespace)
	term := `(?:` + regexp.QuoteMeta(f.ReadSymbol) + `|GetState|标记(?:读取|读回|读值|值)?|` + ns + `[ \t]*/[ \t]*` + role + `|GetState\([ \t]*"` + ns + `"[ \t]*,[ \t]*` + role + `[ \t]*\))`
	value := `(?:(?:必须|须|需)?为空(?:字符串|串|值)?|为[ \t]*(?:空字符串|空串|空值|空)|(?:返回|读到|得到)[ \t]*(?:空字符串|空串|空值|空)|返回[ \t]*nil[ \t]*(?:错误|error)[ \t]*(?:且|并且|并|and)[ \t]*(?:返回[ \t]*)?(?:空字符串|空串)|==[ \t]*""|is[ \t]+empty|returns?[ \t]+(?:an?[ \t]+)?empty(?:[ \t]+string)?)`
	pattern, err := regexp.Compile(`(?i)(?:^|[^a-z0-9_])(` + term + `[ \t]*(?:的(?:标记)?(?:读取结果|读取|结果|值)|调用|读取结果|结果|值)?[ \t]*` + value + `)`)
	if err != nil {
		return false
	}
	for _, loc := range pattern.FindAllStringSubmatchIndex(text, -1) {
		start, end := loc[2], loc[3]
		if !assertedBusinessSpan227(text, start, end) {
			continue
		}
		prefix := afterBoundary215(text[:start], "。；;\n，,")
		if replayFirstCall.MatchString(prefix) && !replayRepeatedCall.MatchString(prefix) || replayConditionNegation.MatchString(prefix) || replayConditionAlternative.MatchString(text[end:]) {
			continue
		}
		return true
	}
	return false
}

func replayAttemptQualityChecks(s Snapshot, c BusinessCheck, d BusinessDecision) ([]BusinessQualityWitness227, []string) {
	if c.ReplayConditions == nil || d.Disposition != "candidate_violation" || c.SourceStatus != "DECLARED_GUARD_MISSING" || !delegatedReplayCanonical(s, c) {
		return nil, nil
	}
	if replayEmptyAttemptCondition(c, d.Preconditions) {
		if witness := replayPriorVisibilityFailure(s, c, d.Preconditions); witness != nil {
			return []BusinessQualityWitness227{*witness}, []string{witness.Code + ":preconditions"}
		}
		return nil, nil
	}
	f := c.ReplayConditions
	witnesses := []BusinessQualityWitness227{}
	checks := []string{}
	for _, field := range []struct{ name, text string }{{"basis", d.Basis}, {"preconditions", d.Preconditions}} {
		if field.text == "" || len(field.text) > 7200 {
			continue
		}
		// The absent premise invalidates the combined explanation; correction
		// targets both operative fields, not just an appended disclaimer.
		witnesses = append(witnesses, BusinessQualityWitness227{Policy: replayConditionPolicy, SourceDigest: s.Digest, CheckID: c.ID, Field: field.name, TextDigest: Hash([]byte(field.text)), Start: 0, End: len(field.text), Quote: field.text, Code: replayConditionCode, Evidence: c.Delegation.Evidence, Scope: replayConditionScope, ReplayCountermodel: f.Countermodel})
		checks = append(checks, replayConditionCode+":"+field.name)
	}
	return witnesses, checks
}
