package audit

import (
	"encoding/json"
	"regexp"
	"strings"
)

const receiverConditionPolicyR03 = "receiver-source-condition-contract/1.0"
const receiverConditionScopeR03 = "A source-bound assumption contract,not observed execution. The model must explicitly return the contract's preconditions in its own output;the host never inserts missing conditions into accepted model prose. Basis and suggestion remain model-authored and subject to existing SDK,source,advice and separate semantic review. Matching this contract is not general natural-language entailment,patch approval or whole-contract safety."

// The contract is built only from a canonical HOST proof. It is not a model vote.
type ReceiverConditionContractR03 struct {
	ID            string `json:"contract_id"`
	Policy        string `json:"policy"`
	ProofID       string `json:"source_proof_id"`
	ClaimKind     string `json:"claim_kind"`
	WitnessDigest string `json:"conditional_witness_sha256,omitempty"`
	Preconditions string `json:"required_preconditions"`
	Scope         string `json:"scope"`
}

// Identifiers are copied from the input contract,not calculated by the model.
type ReceiverExplanationR03 struct {
	ProofID    string `json:"source_proof_id"`
	ContractID string `json:"condition_contract_id"`
	ClaimKind  string `json:"claim_kind"`
}

func receiverInputsJSONR03(inputs map[string]string) string {
	data, err := json.Marshal(inputs)
	if err != nil {
		panic(err)
	} // This fixed map[string]string type cannot fail JSON encoding.
	return string(data)
}

func receiverConditionContractR03(p *ReceiverReplayProofR01) *ReceiverConditionContractR03 {
	if p == nil {
		return nil
	}
	c := &ReceiverConditionContractR03{Policy: receiverConditionPolicyR03, ProofID: p.ID, Scope: receiverConditionScopeR03}
	if p.Counterexample != nil {
		c.ClaimKind = "conditional_two_calls"
		c.WitnessDigest = Hash(JSON(p.Counterexample))
		c.Preconditions = "仅在条件源码模型下：首次输入为" + receiverInputsJSONR03(p.Counterexample.First) + "；第二次输入为" + receiverInputsJSONR03(p.Counterexample.Second) + "；两组输入均通过本证明列出的原输入守卫；每次调用和求值均正常返回，且每次GetState及两次PutState的错误均为nil；初始标记读取为空，首次所示写入在选定抽象状态视图中一致应用，第二次标记读取仍为空。以上为给定源码反例的假设，不是实际源码或SDK执行、账本提交、回滚或并发安全的证据。"
	} else {
		c.ClaimKind = "source_pattern"
		c.Preconditions = "仅确认所附证明覆盖的源码形状：调用和求值正常返回，相关GetState与PutState错误均为nil。未建立实际状态应用、未来重复拒绝、部署可达、提交、回滚或并发安全的证明。"
	}
	c.ID = "rcnd_" + Hash(JSON(c))[:32]
	return c
}

// Restrict a source-pattern decision to source shape. A positive future outcome
// requires state observations that this proof does not supply. This intentionally
// bounded check does not pretend to parse all possible prose paraphrases.
var receiverFutureGuaranteeR03 = regexp.MustCompile(`(?:重复[ \t]*(?:[a-zA-Z_][a-zA-Z0-9_]*|票据|调用)|后续(?:重复)?[ \t]*(?:[a-zA-Z_][a-zA-Z0-9_]*|票据|调用)?)[^。；;\n，,]{0,48}(?:会被拒绝|将被拒绝|一定被拒绝|必然被拒绝|必定被拒绝|必拒绝|必然失败|一定失败)`)
var receiverObservedCommitR03 = regexp.MustCompile(`(?:SDK|GetState|PutState)[^。；;\n，,]{0,32}(?:nil|成功)[^。；;\n，,]{0,16}(?:意味着|等于|即表示|即证明|就是)[^。；;\n，,]{0,16}(?:提交|持久化|写入账本)`)
var receiverDenialR03 = regexp.MustCompile(`^(?:(?:本报告|此处|当前|源码证明|这)[ \t]*)?(?:不|未|不能|不得|不应)(?:保证|证明|认为|断言|声称|确认|表示|意味着)(?:了)?[ \t]*$`)

func receiverAssertedR03(text string, start, end int) bool {
	if !assertedBusinessSpan227(text, start, end) {
		return false
	}
	prefix := strings.TrimSpace(afterBoundary215(text[:start], "。；;\n，,"))
	return !receiverDenialR03.MatchString(prefix)
}

func receiverConditionChecksR03(s Snapshot, c BusinessCheck, d BusinessDecision) ([]BusinessQualityWitness227, []string) {
	if c.ReceiverR02 == nil {
		if d.ReceiverExplanationR03 != nil {
			return nil, []string{"RECEIVER_CONDITION_FOREIGN_PROOF"}
		}
		return nil, nil
	}
	if d.Disposition == "unresolved" {
		return nil, nil
	}
	witnesses, checks := []BusinessQualityWitness227{}, []string{}
	add := func(field, text string, start, end int, code string) {
		if start < 0 || end < start || end > len(text) {
			return
		}
		witnesses = append(witnesses, BusinessQualityWitness227{Policy: receiverConditionPolicyR03, SourceDigest: s.Digest, CheckID: c.ID, Field: field, TextDigest: Hash([]byte(text)), Start: start, End: end, Quote: text[start:end], Code: code, Evidence: append([]Evidence{}, c.ReceiverR02.Evidence...), Scope: receiverConditionScopeR03})
		checks = append(checks, code+":"+field)
	}
	actual := receiverConditionContractR03(c.ReceiverR02)
	if c.ConditionsR03 == nil || string(JSON(c.ConditionsR03)) != string(JSON(actual)) {
		add("preconditions", d.Preconditions, 0, len(d.Preconditions), "RECEIVER_CONDITION_HOST_CONTRACT_NOT_BOUND")
		return witnesses, checks
	}
	e := d.ReceiverExplanationR03
	if e == nil || e.ProofID != actual.ProofID || e.ContractID != actual.ID || e.ClaimKind != actual.ClaimKind {
		add("preconditions", d.Preconditions, 0, len(d.Preconditions), "RECEIVER_EXPLANATION_CONTRACT_REFERENCE_INVALID")
	}
	// This compares model-authored bytes,not a host-completed merged paragraph.
	// Missing/altered conditions and extra weakening text stay unresolved.
	if strings.TrimSpace(d.Preconditions) != actual.Preconditions {
		add("preconditions", d.Preconditions, 0, len(d.Preconditions), "RECEIVER_PRECONDITION_CONTRACT_NOT_ACKNOWLEDGED")
	}
	for _, field := range []struct{ name, text string }{{"basis", d.Basis}, {"preconditions", d.Preconditions}, {"suggestion", d.Suggestion}} {
		if actual.ClaimKind == "source_pattern" {
			for _, loc := range receiverFutureGuaranteeR03.FindAllStringIndex(field.text, -1) {
				if receiverAssertedR03(field.text, loc[0], loc[1]) {
					add(field.name, field.text, loc[0], loc[1], "RECEIVER_SOURCE_PATTERN_FUTURE_GUARANTEE_UNPROVED")
				}
			}
		}
		for _, loc := range receiverObservedCommitR03.FindAllStringIndex(field.text, -1) {
			if receiverAssertedR03(field.text, loc[0], loc[1]) {
				add(field.name, field.text, loc[0], loc[1], "RECEIVER_NIL_IS_NOT_OBSERVED_COMMIT")
			}
		}
	}
	return witnesses, checks
}

func selectedReceiverCorrectionR03(checks []BusinessCheck, selected map[string]bool) bool {
	for _, c := range checks {
		if selected[c.ID] && c.ReceiverR02 != nil {
			return true
		}
	}
	return false
}

const receiverConditionOutputContractR03 = ` For a business_check with receiver_condition_contract_r03,you MUST add receiver_explanation_r03:{source_proof_id:copy source_proof_id,condition_contract_id:copy contract_id,claim_kind:copy claim_kind}. If agreeing with that conditional source scope,copy required_preconditions VERBATIM as your own preconditions JSON string;the host will not add omitted conditions. Do not calculate IDs or hashes.Do not append extra conditions or change the two input maps. For source_pattern describe only actual guards/reads/checked writes/nonempty marker;do not turn the static pattern into a guarantee that a future duplicate will be refused. For conditional_two_calls limit every outcome to the copied assumptions and source witness. Explain the specific source cause in your own Chinese basis and provide source-preserving suggestion and required receiver_repair_plan;those free-text fields retain all prior checks and are not approved just by correct contract IDs. If you cannot agree or cannot bind the conditions,return unresolved. No execution,commit,safety or tested-patch claims. `
