package audit

import "encoding/json"

// The full AST proofs remain in the report. Each index entry identifies one
// verified declaration without sending its entire body a second time.
type fieldPromptRow struct {
	ID         string `json:"id"`
	Receiver   string `json:"receiver_type"`
	Method     string `json:"method"`
	UseFile    string `json:"call_file"`
	UseLine    int    `json:"call_line"`
	Field      string `json:"field_declaration"`
	TargetFile string `json:"target_file"`
	TargetLine int    `json:"target_line"`
}

const fieldIndexQualifier = " The declared_field_calls index links exact source locations through concrete field types. Its targets identify methods, not execution or authority. The original report retains full declarations."

func addLocalPackageContext(s Snapshot, prompt string, data interface{}, limit int) (string, interface{}) {
	var base []LocalCallBinding
	var fields []fieldPromptRow
	for _, c := range s.localCallUses {
		if c.Kind != "CONCRETE_FIELD_METHOD" || c.ReceiverOrigin == nil {
			base = append(base, c)
			continue
		}
		fields = append(fields, fieldPromptRow{c.ID, c.Receiver, c.Target, c.Use.File, c.Use.StartLine, c.ReceiverOrigin.Quote, c.Declaration.File, c.Declaration.StartLine})
	}
	if len(fields) == 0 {
		return baseLocalPackageContext(s, prompt, data, limit)
	}
	s.localCallUses = base
	basePrompt, baseData := baseLocalPackageContext(s, prompt, data, limit)
	input, ok := baseData.(map[string]interface{})
	if !ok {
		return basePrompt, baseData
	}
	original, err := json.Marshal(input)
	if err != nil {
		return basePrompt, baseData
	}
	// Preserve the earlier packet before admitting additional evidence.
	// This byte budget is for the supplement, not an estimate of token count.
	if max := len(basePrompt) + len(original) + 6000; max < limit {
		limit = max
	}
	out := make(map[string]interface{}, len(input)+2)
	for k, v := range input {
		out[k] = v
	}
	bound := basePrompt + fieldIndexQualifier
	out["declared_field_calls_total"] = len(fields)
	var kept []fieldPromptRow
	for _, f := range fields {
		next := append(kept, f)
		out["declared_field_calls"] = next
		if packageContextFits(bound, out, limit) {
			kept = next
		}
	}
	if len(kept) == 0 {
		return basePrompt, baseData
	}
	out["declared_field_calls"] = kept
	return bound, out
}
