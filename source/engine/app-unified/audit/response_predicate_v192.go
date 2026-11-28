package audit

import "go/ast"

const ResponsePredicateVersion192 = "source-response-predicate/1.0"

func responsePredicatesEnabled192(s Snapshot) bool {
	return responseCompositionEnabled191(s) && !s.legacyResponsePredicate192
}

// These are conditional source evaluations, never observed VM/ledger values.
type ResponsePredicateCase192 struct {
	ID              string            `json:"case_id"`
	Input           string            `json:"input"`
	WriteSucceeds   bool              `json:"assumed_sdk_write_success"`
	AttemptedWrite  string            `json:"attempted_write_payload"`
	SuccessReturned bool              `json:"source_returns_success"`
	SuccessPayload  *string           `json:"success_payload,omitempty"`
	EqualsInput     *bool             `json:"success_equals_input,omitempty"`
	GlobalsBefore   map[string]string `json:"assumed_globals_before"`
}

type ResponsePredicateFact192 struct {
	Version                string                     `json:"version"`
	ID                     string                     `json:"predicate_id"`
	SourceDigest           string                     `json:"source_digest"`
	FlowID                 string                     `json:"payload_fact_id"`
	ReturnCheckID          string                     `json:"return_check_id,omitempty"`
	InputParameter         string                     `json:"caller_input_parameter"`
	SuccessCondition       string                     `json:"source_success_condition"`
	Kind                   string                     `json:"input_equality_relation"`
	AttemptedWriteRelation string                     `json:"attempted_write_relation"`
	EqualityInput          *string                    `json:"equality_exception_input,omitempty"`
	HasMismatchWitness     bool                       `json:"has_conditional_mismatch_witness"`
	SourceReturnStatus     string                     `json:"source_return_support_status,omitempty"`
	Cases                  []ResponsePredicateCase192 `json:"conditional_source_cases"`
	Evidence               []Evidence                 `json:"evidence"`
	Scope                  string                     `json:"scope"`
}

func buildResponsePredicates192(s Snapshot, functions map[string][]factFunction, flows []ResponsePayloadFlowFact, returns []SourceReturnCheck) []ResponsePredicateFact192 {
	if !responsePredicatesEnabled192(s) {
		return nil
	}
	out := []ResponsePredicateFact192{}
	for _, flow := range flows {
		fs := functions[flow.Caller]
		if len(fs) != 1 {
			continue
		}
		caller, ok := boundReturnCaller(s, fs[0])
		if !ok {
			continue
		}
		fact := ResponsePredicateFact192{Version: ResponsePredicateVersion192, SourceDigest: s.Digest, FlowID: flow.ID, InputParameter: caller.param.Name, SuccessCondition: "SDK_WRITE_SUCCEEDS", Kind: "CONDITIONAL_EXAMPLES_ONLY", Cases: []ResponsePredicateCase192{}, Evidence: []Evidence{flow.CallerDefinition, flow.Call, flow.Write, flow.SuccessReturn}, Scope: "Fixed-input/state/SDK-result closed sequential source evaluation, assuming well-typed source and no external callbacks. An existential mismatch is not a universal mismatch; matching one input is not a correct echo function. No uploaded-source execution, routing/shared-instance/concurrency, VM, ledger commit/rollback, external policy or tested repair proof."}
		if flow.SDKErrorMode == "DISCARDED" {
			fact.SuccessCondition = "ANY_SDK_WRITE_RESULT"
		}
		var existingWitness *SourceReturnWitness
		for _, c := range returns {
			if c.FlowID == flow.ID {
				fact.ReturnCheckID = c.ID
				fact.SourceReturnStatus = c.SourceStatus
				existingWitness = c.Witness
			}
		}
		v := caller.value
		fact.AttemptedWriteRelation = "CONDITIONAL_EXAMPLES_ONLY"
		if v.raw && !v.prior && v.prefix == "" && v.suffix == "" {
			fact.AttemptedWriteRelation = "ALL_INPUTS_EQUAL_WITHIN_SCOPE"
		}
		literal := flow.SuccessLiteral
		if literal == nil && flow.SuccessKind == "HELPER_PARAMETER" && !v.raw && !v.prior {
			value := v.prefix + v.suffix
			literal = &value
		}
		if literal != nil {
			value := *literal
			fact.Kind = "EQUAL_IFF_INPUT_EQUALS_CONSTANT"
			fact.EqualityInput = &value
		} else if flow.SuccessKind == "HELPER_PARAMETER" && v.raw && !v.prior && v.prefix == "" && v.suffix == "" {
			fact.Kind = "ALL_SUCCESS_INPUTS_EQUAL"
		}
		inputs := []string{"", "current"}
		if literal != nil {
			inputs = append(inputs, *literal)
			if *literal == "current" {
				inputs = append(inputs, "other")
			}
		}
		seen := map[string]bool{}
		for _, input := range inputs {
			if seen[input] {
				continue
			}
			seen[input] = true
			for _, writeOK := range []bool{true, false} {
				state := map[*ast.Object]string{}
				for obj := range caller.globals {
					state[obj] = ""
				}
				step, valid := responseStringStep(caller.fn, caller.param, caller.call, state, input, writeOK)
				if !valid {
					continue
				}
				c := ResponsePredicateCase192{Input: input, WriteSucceeds: writeOK, AttemptedWrite: step.Written, SuccessReturned: writeOK || flow.SDKErrorMode == "DISCARDED", GlobalsBefore: step.Before}
				if c.SuccessReturned {
					value := step.Written
					if flow.SuccessLiteral != nil {
						value = *flow.SuccessLiteral
					}
					equal := value == input
					c.SuccessPayload = &value
					c.EqualsInput = &equal
					fact.HasMismatchWitness = fact.HasMismatchWitness || !equal
				}
				c.ID = "pc_" + Hash([]byte(ResponsePredicateVersion192 + "\x00" + s.Digest + "\x00" + flow.ID + "\x00" + string(JSON(c))))[:32]
				fact.Cases = append(fact.Cases, c)
			}
		}
		if existingWitness != nil && existingWitness.SuccessPayload != nil {
			w := existingWitness
			equal := *w.SuccessPayload == w.Input
			c := ResponsePredicateCase192{Input: w.Input, WriteSucceeds: true, AttemptedWrite: w.AttemptedWrite, SuccessReturned: true, SuccessPayload: w.SuccessPayload, EqualsInput: &equal, GlobalsBefore: w.GlobalsBefore}
			c.ID = "pc_" + Hash([]byte(ResponsePredicateVersion192 + "\x00" + s.Digest + "\x00" + flow.ID + "\x00" + string(JSON(c))))[:32]
			duplicate := false
			for _, old := range fact.Cases {
				duplicate = duplicate || old.ID == c.ID
			}
			if !duplicate {
				fact.Cases = append(fact.Cases, c)
			}
			fact.HasMismatchWitness = fact.HasMismatchWitness || !equal
		}
		if len(fact.Cases) == 0 || len(fact.Cases) > 8 {
			continue
		}
		fact.ID = "rp_" + Hash([]byte(ResponsePredicateVersion192 + "\x00" + string(JSON(fact))))[:32]
		if len(JSON(fact)) <= 14000 {
			out = append(out, fact)
		}
	}
	if len(out) > 8 || len(JSON(out)) > 48000 {
		return nil
	}
	return out
}

func SourceResponsePredicates(s Snapshot) []ResponsePredicateFact192 {
	if !responsePredicatesEnabled192(s) {
		return nil
	}
	index := s.decisionProofs
	if index == nil {
		index = buildDecisionProofs(s)
	}
	return append([]ResponsePredicateFact192(nil), index.predicates...)
}

// The full source/facts remain in the report. Cases use a named column table
// in model context to avoid repeating a long schema for every conditional row.
func responsePredicateInput192(facts []ResponsePredicateFact192) []map[string]interface{} {
	out := []map[string]interface{}{}
	for _, f := range facts {
		rows := [][]interface{}{}
		for _, c := range f.Cases {
			rows = append(rows, []interface{}{c.ID, c.Input, c.WriteSucceeds, c.AttemptedWrite, c.SuccessReturned, c.SuccessPayload, c.EqualsInput, c.GlobalsBefore})
		}
		v := map[string]interface{}{"predicate_id": f.ID, "payload_fact_id": f.FlowID, "caller_input_parameter": f.InputParameter, "source_success_condition": f.SuccessCondition, "input_equality_relation": f.Kind, "has_conditional_mismatch_witness": f.HasMismatchWitness, "case_columns": []string{"case_id", "input", "assumed_sdk_write_success", "attempted_write_payload", "source_returns_success", "success_payload", "success_equals_input", "assumed_globals_before"}, "cases": rows}
		if f.EqualityInput != nil {
			v["equality_exception_input"] = *f.EqualityInput
		}
		v["attempted_write_relation"] = f.AttemptedWriteRelation
		if f.ReturnCheckID != "" {
			v["return_check_id"] = f.ReturnCheckID
			v["source_return_support_status"] = f.SourceReturnStatus
		}
		out = append(out, v)
	}
	return out
}

const responsePredicateGuide192 = ` RESPONSE PREDICATES: source_response_predicates bind actual caller input, source success condition, exact relation and conditional case table. EQUAL_IFF_INPUT_EQUALS_CONSTANT has a matching exception input, including empty; a counterexample proves functional mismatch, never that EVERY input differs. ALL_SUCCESS_INPUTS_EQUAL is source-scoped only, not proof of successful persistence. Keep write failure, Success payload and source comment authority separate. UNKNOWN_ROUTE means unsupported finite route binding, independently of unconfirmed external authority. Explain current identifier expressions accurately, do not turn an identifier read into a quoted string. History dependence alone does not establish deployed uncertainty/irreproducibility. After a related candidate is withdrawn, remove stale mandatory repair dependencies from retained advice; an independent optional refactor is different. rp_/pc_ IDs are context only, never claims.fact_id or precondition_cases. No source execution, deployed determinism, business approval or tested patch is implied. `

func responsePredicatePrompt192(s Snapshot, base string) string {
	if len(SourceResponsePredicates(s)) > 0 {
		return appendResponseGuide191(s, base, responsePredicateGuide192)
	}
	return base
}
