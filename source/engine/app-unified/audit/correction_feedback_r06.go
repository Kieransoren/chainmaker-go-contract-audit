package audit

// New source-bound failures must participate in the same bounded correction
// route as earlier failures. Unknown usage, cancellation and the one-request
// budget remain enforced by repairReview; this function never sends a request.
func helperCorrectionFeedbackR06(s Snapshot, check string) (string, bool) {
	if s.functionContractsR05 {
		switch check {
		case "CANONICAL_DECIMAL_TEXT_IDENTITY_CONTRADICTED_R05":
			return "Correct the actual basis/field using host_function_contract_r05. The closed ParseInt/guard/narrow/FormatInt countermodel preserves the parsed number but changes input text (for example +0002 becomes 2). Do not claim byte-for-byte string identity. A safe narrowing withdrawal still needs its original source proof and strict claim shape; do not relabel source execution or whole-contract safety.", true
		case "HELPER_SDK_RESPONSE_RETURN_CONTEXT_UNRESOLVED_R05":
			return "Correct the actual suggestion using the source result types and syntactic caller. A helper returning (int64,int64,error) returns an ordinary error; explicitly identify the source caller that checks it and constructs SDK Error/Response before writes. Merely mentioning a caller does not establish that boundary. Preserve source guards, zero rules, all read/parse/write errors and conditional SDK prerequisites; no compiled patch or execution is proved.", true
		}
	}
	if s.helperContextsR06 {
		switch check {
		case "ENV_HELPER_WRITE_RETURN_COMPARISON_UNRESOLVED_R06":
			return "Correct the actual reason/basis. host_helper_context_r06 binds a single publisher parameter used by BOTH PutState and Success in the SAME conditional invocation. Distinguish differences across runs/nodes from a comparison inside one invocation. Describe attempted payloads and conditional Success, not observed persistence/commit. Preserve the exact publisher error check.", true
		case "ENV_HELPER_EFFECTIVE_PREFIX_CONDITION_UNSPECIFIED_R06":
			return "Correct preconditions using the EXACT source_normalizer_expression in host_helper_context_r06.environment. Mere presence, nonemptiness or different raw strings is insufficient: the trimmed value must be nonempty and differ from the actual fallback prefix. The finite cases show raw-different/same-output countermodels. Use the bound variable, not another variable or a denied prerequisite, retain normal-completion and checked PutState nil-error conditions; do not infer actual environment or commit.", true
		case "IDENTITY_HELPER_ADVICE_WRITE_ERROR_HANDLING_UNSPECIFIED_R06":
			return "Correct the actual suggestion: preserve both SDK identity-read error checks, the root guard rejection BEFORE the publisher, and the publisher PutState error check/early return as explicitly bound by host_helper_context_r06. Retain full literal references and declared all/any semantics. Do not infer that the conceptual suggestion is compiled, executed or approved.", true
		case "IDENTITY_ADVICE_BOUND_LITERAL_CHANGED":
			for _, ctx := range helperContextInputsR06(s) {
				if ctx.Identity != nil {
					return "Correct the actual suggestion. The explicitly bound pure helper maps its parameters to canonical SDK identity reads and the FULL agreeing source/public-policy literals. Preserve those complete literals while correcting the Boolean combination; never abbreviate a key in executable-looking code. Retain both identity-read and publisher write errors and reject-before-write boundaries. This remains source-only, not credential, reachable-write or patch approval.", true
				}
			}
		}
	}
	return "", false
}
