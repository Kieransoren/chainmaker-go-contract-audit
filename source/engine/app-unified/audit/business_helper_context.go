package audit

// The report retains full byte-bound evidence. The model already receives all
// source files, so project tool evidence into compact line references instead
// of resending entire helper bodies and caller statements.
func compactReplayHelperInspections(in []ReplayHelperInspection) []map[string]interface{} {
	out := []map[string]interface{}{}
	ref := func(e Evidence) map[string]interface{} {
		return map[string]interface{}{"file": e.File, "start_line": e.StartLine, "end_line": e.EndLine}
	}
	for _, h := range in {
		calls := []map[string]interface{}{}
		for _, c := range h.SDKCalls {
			calls = append(calls, map[string]interface{}{"sdk_method": c.Method, "error_explicitly_discarded": c.ErrorDiscarded, "source_ref": ref(c.Evidence)})
		}
		v := map[string]interface{}{"caller_function": h.Caller, "helper_function": h.HelperName, "helper_ref": ref(h.Helper), "direct_sdk_syntax": calls, "tail_read_returns_error_unchanged": h.TailRead != nil, "caller_rejects_error_immediately": h.CallerErrorGuard != nil}
		if h.LeadingWrite != nil {
			v["leading_write_before_tail_read"] = ref(*h.LeadingWrite)
			v["required_repair_constraint"] = "Remove the leading write or defer it until after caller duplicate rejection; propagating its error alone is insufficient."
		}
		out = append(out, v)
	}
	return out
}
