package audit

import (
	"go/ast"
	"go/token"
	"regexp"
	"strings"
)

const ClaimCompositionPolicy219 = "source-claim-composition/1.0"

type GlobalDeclarationBinding219 struct {
	Policy               string   `json:"policy"`
	SourceDigest         string   `json:"source_digest"`
	BusinessPolicyDigest string   `json:"business_policy_digest"`
	Symbol               string   `json:"package_map"`
	Declaration          Evidence `json:"declaration"`
	Identifier           Evidence `json:"declaration_identifier"`
	BaseFlowID           string   `json:"base_closed_flow_id"`
	Scope                string   `json:"scope"`
}

// The underlying map proof already rejects every additional use/escape and
// requires canonical checked durable callers. A GenDecl includes the var token,
// which is outside its ValueSpec reference. Bind that exact one-object boundary
// only after rechecking the closed grammar; never match a name in arbitrary prose.
func globalDeclarationFlow219(s Snapshot, a *ClosedFlowAnalysis211, f Finding, w ClosedFlowWitness211) *ClosedFlowWitness211 {
	if !s.claimComposition219 || !s.semanticGuards218 || !closedMapKind217(w.Kind) || f.Category != "CM-G03" || w.Symbol == "" || a == nil || a.index == nil || !a.index.strictBindings || Hash(JSON(s.Manifest)) != s.Digest {
		return nil
	}
	x := a.index
	if len(x.functions[w.Function]) != 1 || len(x.globals[w.Symbol]) != 1 {
		return nil
	}
	fn := x.functions[w.Function][0]
	symbol, key, operation, _, ok := globalMap211(x, fn)
	if w.Kind == "current_input_map_delete_overwrite" {
		symbol, key, operation, _, ok = globalMapDelete217(x, fn)
	}
	if !ok || symbol != w.Symbol || key != w.Key || operation != w.Evidence {
		return nil
	}
	definition := x.globals[w.Symbol][0]
	if definition.Obj == nil {
		return nil
	}
	for _, unit := range x.units {
		if unit.tree.Scope.Objects[w.Symbol] != definition.Obj {
			continue
		}
		for _, decl := range unit.tree.Decls {
			gen, ok := decl.(*ast.GenDecl)
			if !ok || gen.Tok != token.VAR || len(gen.Specs) != 1 {
				continue
			}
			spec, ok := gen.Specs[0].(*ast.ValueSpec)
			if !ok || definition.Obj.Decl != spec || len(spec.Names) != 1 || spec.Names[0] != definition {
				continue
			}
			declaration, identifier := unit.evidence(gen), unit.evidence(definition)
			e := f.Evidence
			if declaration.File != e.File || declaration.Start > e.Start || e.End > declaration.End || e.Start > identifier.Start || identifier.End > e.End || ValidateEvidence(s, declaration) != nil || ValidateEvidence(s, identifier) != nil {
				continue
			}
			copy := w
			copy.References = append(append([]Evidence(nil), w.References...), declaration, identifier)
			copy.GlobalBinding219 = &GlobalDeclarationBinding219{Policy: ClaimCompositionPolicy219, SourceDigest: s.Digest, BusinessPolicyDigest: Hash(JSON(s.Policy)), Symbol: symbol, Declaration: declaration, Identifier: identifier, BaseFlowID: w.ID, Scope: "Exact one-object source declaration bound to the rechecked closed map helper and all admitted uses/canonical checked durable callers. Sequential current-input value only; no execution, VM lifetime/concurrency, SDK application/commit/rollback or whole-contract safety proof."}
			copy.ID = ""
			copy.ID = "vf_" + Hash(JSON(copy))[:32]
			return &copy
		}
	}
	return nil
}

var historyCriticismSuffix219 = regexp.MustCompile(`^[，,]?[ \t]*(?:(并非|并不是|不是|不能认定|不能说|不应认为)[ \t]*)?与(?:该)?源码(?:实际)?(?:拼接|连接)?顺序(?:不符|不一致)`)

func historyConditionOccurrence219(s Snapshot, text string, start, end int) bool {
	if !sourceConditionOccurrence218(text, start, end) {
		return false
	}
	if !s.claimComposition219 {
		return true
	}
	for _, quotes := range [][2]string{{"“", "”"}, {"「", "」"}} {
		open := strings.LastIndex(text[:start], quotes[0])
		if open < 0 || start-open > 192 || strings.LastIndex(text[:start], quotes[1]) > open {
			continue
		}
		close := strings.Index(text[end:], quotes[1])
		if close < 0 || close > 192 {
			continue
		}
		after := text[end+close+len(quotes[1]):]
		pattern := historyCriticismSuffix219
		if s.claimScope220 {
			pattern = historyCriticismSuffix220
		}
		if m := pattern.FindStringSubmatch(after); m != nil {
			return m[1] != "" // Denied criticism affirms the quoted role; keep checking it.
		}
	}
	return true
}

type PriorFieldRestatement219 struct {
	Actor                string `json:"actor"`
	Policy               string `json:"policy"`
	SourceDigest         string `json:"source_digest"`
	BusinessPolicyDigest string `json:"business_policy_digest"`
	CandidateID          string `json:"candidate_id"`
	Field                string `json:"field"`
	Decision             string `json:"decision"`
	OriginalSHA          string `json:"original_field_sha256"`
	PreviousSHA          string `json:"previous_proposed_field_sha256"`
	Scope                string `json:"scope"`
}

func addPriorFieldRestatements219(s Snapshot, c CandidateRecord, plan *RepairFieldPlan) {
	if !s.claimComposition219 || plan == nil || len(plan.Failures) == 0 || c.Proposal == nil || c.Proposal.Disposition != "revise" || c.Proposal.Patch == nil || !sourceFixPins217(s) || Hash(JSON(s.Manifest)) != s.Digest || ValidateEvidence(s, c.Draft.Evidence) != nil {
		return
	}
	failed, required := map[string]bool{}, map[string]bool{}
	for _, v := range plan.Failures {
		failed[v.Field] = true
	}
	for _, field := range plan.RequiredPatchFields {
		required[field] = true
	}
	p := c.Proposal.Patch
	values := []struct {
		field, original string
		proposed        *string
	}{{"reason", c.Draft.Reason, p.Reason}, {"preconditions", c.Draft.Preconditions, p.Preconditions}, {"suggestion", c.Draft.Suggestion, p.Suggestion}}
	// A mixed proposal needs an explicit complete field decision. An isolated
	// harmful change over a valid ORIGINAL can still be dropped as before.
	hasRetainedDelta := false
	for _, v := range values {
		hasRetainedDelta = hasRetainedDelta || v.proposed != nil && *v.proposed != v.original && !failed[v.field]
	}
	if !hasRetainedDelta {
		return
	}
	for _, v := range values {
		if v.proposed == nil || *v.proposed == v.original {
			continue
		}
		decision := "RESTATE_OR_EXPLICITLY_REVERT_PREVIOUS_DELTA"
		if failed[v.field] {
			decision = "CORRECT_OR_EXPLICITLY_REVERT_FAILED_FIELD_IN_MIXED_PROPOSAL"
		}
		required[v.field] = true
		plan.PriorFieldRestatements219 = append(plan.PriorFieldRestatements219, PriorFieldRestatement219{Actor: "HOST_STRUCTURED_OUTPUT_DELTA", Policy: ClaimCompositionPolicy219, SourceDigest: s.Digest, BusinessPolicyDigest: Hash(JSON(s.Policy)), CandidateID: c.ID, Field: v.field, Decision: decision, OriginalSHA: Hash([]byte(v.original)), PreviousSHA: Hash([]byte(*v.proposed)), Scope: "Complete field decision for a mixed previous proposal, not semantic approval. Explicitly supply the desired complete replacement or the ORIGINAL value to intentionally revert; every resulting field remains checked. An isolated harmful prior change over a valid ORIGINAL may still be omitted. No patch merge, execution or extra correction."})
	}
	plan.RequiredPatchFields = []string{}
	for _, field := range []string{"reason", "preconditions", "suggestion"} {
		if required[field] {
			plan.RequiredPatchFields = append(plan.RequiredPatchFields, field)
		}
	}
}

func repairFieldContract219(s Snapshot) string {
	if !s.claimComposition219 {
		return repairFieldContract
	}
	return strings.Replace(repairFieldContract, "because that original draft field is invalid.", "because the ORIGINAL is invalid or this previous field change needs an explicit restatement/reversion decision.", 1) + ` PRIOR FIELD DELTAS: host_prior_field_restatement_obligations binds original/previous field hashes to this source and policy. This is not semantic approval. Explicitly supply desired complete text, or the ORIGINAL value to intentionally revert; omitted fields are never merged from previous patches. Harmful prior changes over a valid ORIGINAL may be dropped as specified by the field plan. `
}
