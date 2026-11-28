package audit

import (
	"strings"
)

const SourceFieldPolicy242 = "source-bound-field-selection/1.0"
const sourceFieldProtocol242 = ` SOURCE FIELD REFERENCES: optional source_field_catalog242 entries are HOST-generated local source facts, not whole-audit or patch approval. To replace a failed finding field, use disposition:"revise", patch:{source_fields242:[{field:"reason|preconditions|suggestion",template_id:"exact offered ID"}]}; do not also provide free text for the SAME field. Other desired raw patch fields and required evidence/transfer claims remain mandatory. To replace basis with a HOST factual statement, set source_basis242 to its offered basis ID; basis may be empty then. IDs bind source, policy, category and this candidate evidence. Never invent/copy a different candidate's ID. Source selection does not approve unselected model text, business impact, deployed SDK results or patches. Refuse/unresolved when no applicable offered field exists. `

type SourceFieldRef242 struct {
	Field string `json:"field"`
	ID    string `json:"template_id"`
}
type SourceFieldTemplate242 struct {
	ID           string   `json:"template_id"`
	Field        string   `json:"field"`
	Kind         string   `json:"kind"`
	SourceDigest string   `json:"source_digest"`
	PolicyDigest string   `json:"business_policy_digest"`
	Evidence     Evidence `json:"candidate_evidence"`
	ProofSHA     string   `json:"source_proof_sha256"`
	Text         string   `json:"host_rendered_text"`
	Summary      string   `json:"summary"`
	Scope        string   `json:"scope"`
}
type SourceFieldMaterialization242 struct {
	Actor              string                            `json:"actor"`
	Policy             string                            `json:"policy"`
	SourceDigest       string                            `json:"source_digest"`
	PolicyDigest       string                            `json:"business_policy_digest"`
	RawDecisionSHA     string                            `json:"resolved_model_decision_sha256,omitempty"`
	HostDecisionSHA244 string                            `json:"resolved_host_decision_sha256244,omitempty"`
	Incoming           map[string]string                 `json:"unapproved_incoming_fields"`
	Fields             map[string]SourceFieldTemplate242 `json:"host_rendered_fields"`
	Semantics          string                            `json:"semantics"`
	FixVerification    string                            `json:"fix_verification"`
}

func sourceFieldRegistry242(s Snapshot, f Finding) []SourceFieldTemplate242 {
	if !s.sourceRepairs242 || (f.Category != "CM-G02" && f.Category != "CM-G03" && f.Category != "CM-G04" && f.Category != "CM-G05") || !sourceFixPins217(s) || !sourcePolicyPins241(s) || Hash(JSON(s.Manifest)) != s.Digest || ValidateEvidence(s, f.Evidence) != nil {
		return nil
	}
	out := []SourceFieldTemplate242{}
	add := func(field, kind, text, summary string, proof interface{}) {
		if strings.TrimSpace(text) == "" || len(text) > 7200 {
			return
		}
		t := SourceFieldTemplate242{Field: field, Kind: kind, SourceDigest: s.Digest, PolicyDigest: Hash(JSON(s.Policy)), Evidence: f.Evidence, ProofSHA: Hash(JSON(proof)), Text: text, Summary: summary, Scope: "HOST local source facts selected by MODEL ID. This replaces only the named field; other prose, business impact, deployed outcomes and executable patches remain unapproved. No source execution."}
		prefix := "sf_"
		if s.hostFieldSelector244 {
			t.Scope = "HOST-selected source fact after a bound field failure; not a model selection. Only this field is rendered. Other prose, business judgments, deployed effects and executable patches remain unapproved. No source execution."
			prefix = "hf244_"
		}
		t.ID = prefix + Hash(JSON(t))[:32]
		out = append(out, t)
	}
	if f.Category == "CM-G02" {
		sourceEnvironmentWriteFields(s, f, add)
	}
	if f.Category == "CM-G03" {
		sourceLocalStringFields(s, f, add)
	}
	if f.Category == "CM-G05" {
		c := CandidateRecord{ID: "source-field-catalog", Draft: f, Disposition: "accept", Checks: []string{}}
		if b := nativeReportBinding198(s, c, f); b != nil {
			proof := map[string]string{"trace": b.TraceID, "trace_sha": b.TraceSHA, "cases_sha": b.CasesSHA, "sdk_sha": b.SDKInterfaceSHA}
			add("reason", "native_machine_stages", b.Reason, "Exact source machine arithmetic and guard-allowed cases, including MaxInt increment wrapping and each subsequent operation separately.", proof)
			add("preconditions", "native_machine_stages", b.Preconditions, "All local parse/read/guard/width/write-nil conditions; write payloads are not observed balances.", proof)
			add("basis", "native_machine_stages", b.FactualBasis, "HOST source-stage factual rationale only; no unqualified direction or mathematical increment assertion.", proof)
		}
		sourceNumericSDKFields242(s, f, add)
		if route := unsignedRouteForFinding(s, f); route != nil {
			add("reason", "unsigned_numeric_write_arguments",
				route.finding.Reason+" 此处仅核对源码调用和写入参数，未观测真实 SDK 返回或链上提交。",
				"Bound unsigned conversion and write arguments; source-only outcome.",
				struct{ Conversion, Write Evidence }{route.finding.Evidence, route.write})
		}
		sourceUnsignedSumFields(s, f, add)
	}
	if f.Category == "CM-G04" {
		sourceDiscardedLoopFields242(s, f, add)
		sourceLoggedErrorFields(s, f, add)
		sourceReadBeforeGuardFields242(s, f, add)
	}
	return out
}
func sourceFieldCatalog242(s Snapshot, f Finding) []map[string]interface{} {
	out := []map[string]interface{}{}
	for _, t := range sourceFieldRegistry242(s, f) {
		out = append(out, map[string]interface{}{"template_id": t.ID, "field": t.Field, "kind": t.Kind, "summary": t.Summary})
	}
	return out
}
func sourceFieldPrompt242(s Snapshot, data map[string]interface{}, prompt string) string {
	if !s.sourceRepairs242 {
		return prompt
	}
	items, _ := data["candidates"].([]map[string]interface{})
	for _, item := range items {
		offers, _ := item["source_field_catalog242"].([]map[string]interface{})
		if len(offers) > 0 {
			data["source_field_context242"] = map[string]string{"policy": SourceFieldPolicy242, "source_digest": s.Digest, "business_policy_digest": Hash(JSON(s.Policy)), "scope": "Exact offered IDs bind named fields to current candidate evidence, source and policy; HOST regenerates every selection. Other prose, deployed effects and patches remain unapproved."}
			return prompt + sourceFieldProtocol242
		}
	}
	return prompt
}

func rawPatchValue242(p *ReviewPatch, field string) *string {
	if p == nil {
		return nil
	}
	switch field {
	case "reason":
		return p.Reason
	case "preconditions":
		return p.Preconditions
	case "suggestion":
		return p.Suggestion
	}
	return nil
}
func sourceFieldPresent242(p *ReviewPatch, field string) bool {
	if p == nil {
		return false
	}
	if rawPatchValue242(p, field) != nil {
		return true
	}
	for _, r := range p.SourceFields242 {
		if r.Field == field {
			return true
		}
	}
	return false
}

// The optional native fields below are unexported and cannot be filled by JSON.
// Every materialization regenerates its catalog from the pinned current source.
func materializeSourceFields242(s Snapshot, f Finding, d *ReviewDecision) (*SourceFieldMaterialization242, []string) {
	if d.Patch != nil {
		p := *d.Patch
		p.nativeFields242 = nil
		d.Patch = &p
	}
	refs := []SourceFieldRef242{}
	if d.Patch != nil {
		for _, r := range d.Patch.SourceFields242 {
			if r.Field != "reason" && r.Field != "preconditions" && r.Field != "suggestion" {
				return nil, []string{"SOURCE_FIELD_SELECTION_INVALID242"}
			}
		}
		refs = append(refs, d.Patch.SourceFields242...)
	}
	if d.SourceBasis242 != "" {
		refs = append(refs, SourceFieldRef242{"basis", d.SourceBasis242})
	}
	if len(refs) == 0 {
		return nil, nil
	}
	bad := []string{"SOURCE_FIELD_SELECTION_INVALID242"}
	if !s.sourceRepairs242 || len(refs) > 4 || (d.Disposition != "revise" && d.Disposition != "accept") {
		return nil, bad
	}
	catalog := map[string]SourceFieldTemplate242{}
	for _, t := range sourceFieldRegistry242(s, f) {
		catalog[t.ID] = t
	}
	fields := map[string]SourceFieldTemplate242{}
	incoming := map[string]string{}
	for _, r := range refs {
		t, ok := catalog[r.ID]
		if !ok || t.Field != r.Field || len(r.ID) > 128 {
			return nil, bad
		}
		if _, exists := fields[r.Field]; exists {
			return nil, bad
		}
		if r.Field != "basis" {
			if d.Disposition != "revise" || rawPatchValue242(d.Patch, r.Field) != nil {
				return nil, bad
			}
			switch r.Field {
			case "reason":
				incoming[r.Field] = f.Reason
			case "preconditions":
				incoming[r.Field] = f.Preconditions
			case "suggestion":
				incoming[r.Field] = f.Suggestion
			default:
				return nil, bad
			}
		} else {
			incoming[r.Field] = d.Basis
		}
		fields[r.Field] = t
	}
	m := &SourceFieldMaterialization242{Actor: "MODEL_SELECTION_WITH_HOST_SOURCE_RENDERING", Policy: SourceFieldPolicy242, SourceDigest: s.Digest, PolicyDigest: Hash(JSON(s.Policy)), RawDecisionSHA: Hash(JSON(d)), Incoming: incoming, Fields: fields, Semantics: "SOURCE_FACT_SCOPE_ONLY_OTHER_CONTENT_UNREVIEWED", FixVerification: "NOT_TESTED"}
	if s.hostFieldSelector244 {
		m.Actor = "HOST_VERIFIED_FIELD_REPAIR"
		m.RawDecisionSHA, m.HostDecisionSHA244 = "", Hash(JSON(d))
	}
	if d.Patch != nil {
		d.Patch.nativeFields242 = map[string]string{}
		for name, t := range fields {
			if name != "basis" {
				d.Patch.nativeFields242[name] = t.Text
			}
		}
	}
	return m, nil
}
func sourceFieldFeedback242(s Snapshot, check string) (string, bool) {
	if !s.sourceRepairs242 {
		return "", false
	}
	switch check {
	case "SOURCE_FIELD_SELECTION_INVALID242":
		return "Use only exact current source_field_catalog242 IDs for this candidate and their named fields. No duplicate fields, cross-source IDs, raw/native conflicts or IDs for unsupported source shapes. Keep required claims and previous valid field corrections; otherwise unresolved.", true
	case identityExclusiveMatchUnspecified:
		return "State the actual at-least-one guard semantics. To claim bypass of the other identity check, explicitly limit that condition to exactly one configured identity field matching and the other not matching. Both matching is not the claimed discrepancy. Use the complete source references and leave unspecified authorization policy and ledger effects unverified.", true
	case environmentLedgerProjectionUnproved:
		return "Separate the environment-dependent write arguments, the nil-error condition for the source response, and unobserved ledger state. Use the source fields only for the proved literal-prefix transport. Retain the checked import cleanup and other independent review obligations.", true
	case ledgerEffectNotObserved:
		return "Prose cannot establish actual ledger recording, persistence or commit from the observed source. Correct the named field to describe the actual SDK call or conditional source response. Keep source facts and explicit preconditions.", true
	case "SOURCE_ACTUAL_LEDGER_EFFECT_NECESSITY_UNPROVEN242":
		return "The pinned source proves checked error==nil before its shown Success, not a necessary condition for actual ledger recording/commit. Correct the actual indicated field. An offered HOST preconditions template can state local numeric and source-response conditions without asserting deployed effects. Other business/path/patch claims remain unapproved.", true
	case "ADVICE_RELOCATION_RETURN_CONTEXT_UNRESOLVED242":
		return "The explicitly named destination returns one Response, while the nearby relocation snippet returns two values. Its old helper has a different return signature and is called before the rejection guard. Correct/remove that alternative; offered source advice templates preserve the primary removal and existing error/order obligations. Never claim compilation or execution.", true
	}
	return "", false
}
func sourceFieldBindingText242(m *SourceFieldMaterialization242, field string) string {
	if m == nil {
		return ""
	}
	return m.Fields[field].Text
}

func sourceNativeReviewOnly242(s Snapshot, records []CandidateRecord) bool {
	if !s.sourceRepairs242 || len(records) == 0 {
		return false
	}
	for _, c := range records {
		if c.Draft.Category != "CM-G05" || len(requiredClaimFacts(s, c.Draft)) > 0 {
			return false
		}
		found := false
		for _, t := range sourceFieldRegistry242(s, c.Draft) {
			found = found || t.Kind == "native_machine_stages"
		}
		if !found {
			return false
		}
	}
	return true
}
