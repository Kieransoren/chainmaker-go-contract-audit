package audit

import (
	"context"
	"encoding/json"
	"fmt"
	"sort"
	"strings"
	"time"
)

const HostSourceRepairPolicy244 = "source-proved-field-repair/full-gate-revalidation/1.0"

type HostSourceRepairAttempt244 struct {
	ID            string         `json:"candidate_id"`
	Status        string         `json:"status"`
	Before        []string       `json:"checks_before"`
	After         []string       `json:"checks_after,omitempty"`
	ModelDecision ReviewDecision `json:"unapproved_resolved_model_decision"`
	HostDecision  ReviewDecision `json:"host_field_decision"`
	Fields        []string       `json:"source_fields"`
}

type HostSourceRepairTrace244 struct {
	Actor        string                       `json:"actor"`
	Policy       string                       `json:"policy"`
	SourceDigest string                       `json:"source_digest"`
	PolicyDigest string                       `json:"business_policy_digest"`
	RawReviewSHA string                       `json:"raw_model_review_sha256"`
	Attempts     []HostSourceRepairAttempt244 `json:"attempts"`
	DurationMS   int64                        `json:"duration_ms"`
	CallsAdded   int                          `json:"model_calls_added"`
	Scope        string                       `json:"scope"`
}

func hostRepairCheck244(check string) bool {
	switch strings.SplitN(check, ":", 2)[0] {
	case environmentLedgerProjectionUnproved, environmentArgumentCheck, ledgerEffectNotObserved:
		return true
	case "STATE_SDK_ERROR_NO_APPLICATION_UNPROVEN", "ADVICE_RELOCATION_RETURN_CONTEXT_UNRESOLVED242",
		sdkLogResponseConditionMissing, sdkLoggedErrorApplicationUnproved,
		sumSDKConditionMissing, sumWriteValueUnproved,
		"SOURCE_ACTUAL_LEDGER_EFFECT_NECESSITY_UNPROVEN242", "NUMERIC_SDK_EFFECT_SUCCESS_PRECONDITION_UNSPECIFIED",
		"NUMERIC_SDK_EFFECT_SUCCESS_PRECONDITION_DENIED", "SOURCE_EFFECT_SDK_SUCCESS_PRECONDITION_UNSPECIFIED",
		"SOURCE_EFFECT_SDK_SUCCESS_PRECONDITION_DENIED", "SOURCE_GUARDED_WRITE_SUCCESS_UNSPECIFIED", "SOURCE_READ_VALUE_NOT_NIL_ERROR",
		"NATIVE_SIGNED_DIRECTION_COUNTEREXAMPLE", "NATIVE_ZERO_SUM_COUNTEREXAMPLE", "NATIVE_AMOUNT_EQUALITY_SCOPE_UNSPECIFIED",
		"NATIVE_AMOUNT_POSITIVE_NECESSITY_COUNTEREXAMPLE":
		return true
	}
	return false
}

func hostTemplateCovers244(t SourceFieldTemplate242, failure RepairFieldFailure) bool {
	if t.Field != failure.Field {
		return false
	}
	check := strings.SplitN(failure.Check, ":", 2)[0]
	switch t.Kind {
	case "environment_sdk_payload_path":
		return check == environmentLedgerProjectionUnproved || check == environmentArgumentCheck
	case "unsigned_numeric_write_arguments":
		return check == ledgerEffectNotObserved
	case "unsigned_sum_source_response":
		return check == sumSDKConditionMissing || check == sumWriteValueUnproved
	case "logged_sdk_error_response":
		return check == sdkLogResponseConditionMissing || check == sdkLoggedErrorApplicationUnproved
	case "discarded_loop_error_control":
		return check == "STATE_SDK_ERROR_NO_APPLICATION_UNPROVEN"
	case "read_before_guard_advice":
		return check == "ADVICE_RELOCATION_RETURN_CONTEXT_UNRESOLVED242"
	case "native_machine_stages":
		return strings.HasPrefix(check, "NATIVE_") && hostRepairCheck244(check)
	case "numeric_source_response":
		return hostRepairCheck244(check) && (strings.Contains(check, "SUCCESS") || check == "SOURCE_READ_VALUE_NOT_NIL_ERROR" ||
			check == "SOURCE_ACTUAL_LEDGER_EFFECT_NECESSITY_UNPROVEN242" || check == ledgerEffectNotObserved)
	}
	return false
}

// A proposed repair may use failed local facts and the paired fields of a closed effect proof.
// It never changes disposition to withdraw, claims, evidence, category or source.
// Every candidate must pass the entire existing applyReview gate before commit.
func sourceRepairDecision244(s Snapshot, base CandidateRecord, checked CandidateRecord, d ReviewDecision) (ReviewDecision, []string, bool) {
	if !s.hostSourceRepair244 || (d.Disposition != "accept" && d.Disposition != "revise") || base.ID != d.ID {
		return ReviewDecision{}, nil, false
	}
	catalog := sourceFieldRegistry242(s, base.Draft)
	chosen := map[string]SourceFieldTemplate242{}
	switch checked.Disposition {
	case "unresolved":
		if len(checked.Checks) == 0 {
			return ReviewDecision{}, nil, false
		}
		for _, check := range checked.Checks {
			if !hostRepairCheck244(check) {
				return ReviewDecision{}, nil, false
			}
		}
		plan := buildRepairFieldPlan(s, checked)
		if len(plan.Failures) == 0 {
			return ReviewDecision{}, nil, false
		}
		for _, failure := range plan.Failures {
			var match []SourceFieldTemplate242
			for _, field := range catalog {
				if hostTemplateCovers244(field, failure) {
					match = append(match, field)
				}
			}
			if len(match) != 1 {
				return ReviewDecision{}, nil, false
			}
			if previous, ok := chosen[failure.Field]; ok && previous.ID != match[0].ID {
				return ReviewDecision{}, nil, false
			}
			chosen[failure.Field] = match[0]
		}
	case "accept", "revise":
		// A separate valid model template selection has its own provenance.
		if len(checked.Checks) != 0 || d.SourceBasis242 != "" || d.Patch != nil && len(d.Patch.SourceFields242) != 0 {
			return ReviewDecision{}, nil, false
		}
	default:
		return ReviewDecision{}, nil, false
	}
	addPairedEffectFields(catalog, chosen)
	if len(chosen) == 0 {
		return ReviewDecision{}, nil, false
	}
	var decision ReviewDecision
	if err := json.Unmarshal(JSON(d), &decision); err != nil {
		return ReviewDecision{}, nil, false
	}
	var fields []string
	for field := range chosen {
		fields = append(fields, field)
	}
	sort.Strings(fields)
	for _, field := range fields {
		if field == "basis" {
			decision.SourceBasis242, decision.Basis = chosen[field].ID, ""
			continue
		}
		if decision.Patch == nil {
			decision.Patch = &ReviewPatch{}
		}
		decision.Disposition = "revise"
		switch field {
		case "reason":
			decision.Patch.Reason = nil
		case "preconditions":
			decision.Patch.Preconditions = nil
		case "suggestion":
			decision.Patch.Suggestion = nil
		default:
			return ReviewDecision{}, nil, false
		}
		kept := []SourceFieldRef242{}
		for _, ref := range decision.Patch.SourceFields242 {
			if ref.Field != field {
				kept = append(kept, ref)
			}
		}
		decision.Patch.SourceFields242 = append(kept, SourceFieldRef242{Field: field, ID: chosen[field].ID})
	}
	return decision, fields, len(fields) > 0
}

func (s *unifiedSession) hostSourceRepair(ctx context.Context, original []CandidateRecord, first ReviewOutput, checked []CandidateRecord, rawFirst ReviewOutput) []CandidateRecord {
	if !s.source.hostSourceRepair244 || ctx.Err() != nil || s.r.Quality.HostSourceRepair244 != nil {
		return checked
	}
	start := time.Now()
	trace := &HostSourceRepairTrace244{Actor: "HOST_VERIFIED_FIELD_REPAIR", Policy: HostSourceRepairPolicy244, SourceDigest: s.source.Digest, PolicyDigest: Hash(JSON(s.source.Policy)), RawReviewSHA: Hash(JSON(rawFirst)), Scope: "Only failed local source-fact fields or the paired explanation and conditions of one closed effect proof may change. Original model output is retained. Other content remains UNREVIEWED; patches NOT_TESTED. No model, source, SDK or chain execution."}
	hostSource := s.source
	hostSource.hostFieldSelector244 = true
	result := append([]CandidateRecord{}, checked...)
	for i, c := range checked {
		if ctx.Err() != nil {
			return checked
		}
		var base *CandidateRecord
		var proposal *ReviewDecision
		for j := range original {
			if original[j].ID == c.ID {
				base = &original[j]
				break
			}
		}
		for j := range first.Decisions {
			if first.Decisions[j].ID == c.ID {
				proposal = &first.Decisions[j]
				break
			}
		}
		if base == nil || proposal == nil {
			continue
		}
		decision, fields, ok := sourceRepairDecision244(hostSource, *base, c, *proposal)
		if !ok {
			continue
		}
		attempt := HostSourceRepairAttempt244{ID: c.ID, Status: "DECLINED_FULL_GATE", Before: append([]string{}, c.Checks...), ModelDecision: *proposal, HostDecision: decision, Fields: fields}
		updated, err := applyReviewConfigured(hostSource, []CandidateRecord{*base}, ReviewOutput{Decisions: []ReviewDecision{decision}}, s.r.Quality.SDK, !s.q.DisableDecisionConstraintsForEvaluation)
		if err == nil && len(updated) == 1 {
			attempt.After = append([]string{}, updated[0].Checks...)
			if updated[0].Disposition != "unresolved" && len(updated[0].Checks) == 0 && updated[0].SourceFields242 != nil && updated[0].SourceFields242.Actor == "HOST_VERIFIED_FIELD_REPAIR" {
				// Keep Proposal as the actual incoming MODEL decision. The synthetic
				// effective decision and HOST provenance are separate in this trace.
				updated[0].Proposal = c.Proposal
				// Preserve the materialized, private field text for final assembly.
				materialized := decision
				if decision.Patch != nil {
					patch := *decision.Patch
					patch.nativeFields242 = map[string]string{}
					for field, template := range updated[0].SourceFields242.Fields {
						if field != "basis" {
							patch.nativeFields242[field] = template.Text
						}
					}
					materialized.Patch = &patch
				}
				updated[0].HostSourceDecision244 = &materialized
				updated[0].ReferenceBinding = c.ReferenceBinding
				result[i] = updated[0]
				attempt.Status = "APPLIED_FULL_GATE_CONTENT_REVIEW_REQUIRED"
			}
		} else if err != nil {
			attempt.After = []string{err.Error()}
		}
		trace.Attempts = append(trace.Attempts, attempt)
	}
	if ctx.Err() != nil {
		return checked
	}
	if len(trace.Attempts) > 0 {
		trace.DurationMS = time.Since(start).Milliseconds()
		s.r.Quality.HostSourceRepair244 = trace
	}
	return result
}

func effectiveCandidateDecision244(c CandidateRecord) *ReviewDecision {
	if c.HostSourceDecision244 != nil && c.SourceFields242 != nil && c.SourceFields242.Actor == "HOST_VERIFIED_FIELD_REPAIR" {
		return c.HostSourceDecision244
	}
	return c.Proposal
}

// A later MODEL correction of another candidate must not replay an earlier,
// rejected MODEL field over a committed HOST repair. Preserve only the current
// source-bound, locally generated result; still validate every other candidate.
func applyReviewPreservingHost244(source Snapshot, original []CandidateRecord, output ReviewOutput, previous []CandidateRecord, ref SDKReference, constrained bool) ([]CandidateRecord, error) {
	preserved := map[string]CandidateRecord{}
	baseByID := map[string]CandidateRecord{}
	for _, c := range original {
		baseByID[c.ID] = c
	}
	if source.hostSourceRepair244 {
		for _, c := range previous {
			m := c.SourceFields242
			if c.HostSourceDecision244 != nil && c.Disposition != "unresolved" && len(c.Checks) == 0 && m != nil && m.Actor == "HOST_VERIFIED_FIELD_REPAIR" && m.SourceDigest == source.Digest && m.PolicyDigest == Hash(JSON(source.Policy)) && m.HostDecisionSHA244 == Hash(JSON(c.HostSourceDecision244)) && ValidateEvidence(source, c.Draft.Evidence) == nil {
				base, ok := baseByID[c.ID]
				if !ok || c.HostSourceDecision244.ID != c.ID || (c.HostSourceDecision244.Disposition != "accept" && c.HostSourceDecision244.Disposition != "revise") {
					continue
				}
				host := source
				host.hostFieldSelector244 = true
				fresh, err := applyReviewConfigured(host, []CandidateRecord{base}, ReviewOutput{Decisions: []ReviewDecision{*c.HostSourceDecision244}}, ref, constrained)
				if err != nil || len(fresh) != 1 || fresh[0].Disposition == "unresolved" || len(fresh[0].Checks) != 0 || fresh[0].SourceFields242 == nil || fresh[0].SourceFields242.Actor != "HOST_VERIFIED_FIELD_REPAIR" {
					continue
				}
				// Regenerate private text rather than trusting a persisted or mutable
				// nativeFields map merely because its JSON-visible decision hashes.
				fresh[0].HostSourceDecision244, fresh[0].Proposal = fresh[0].Proposal, c.Proposal
				fresh[0].ReferenceBinding = c.ReferenceBinding
				preserved[c.ID] = fresh[0]
			}
		}
	}
	if len(preserved) == 0 {
		return applyReviewConfigured(source, original, output, ref, constrained)
	}
	if len(output.Decisions) != len(original) {
		return nil, fmt.Errorf("REVIEW_INCOMPLETE")
	}
	originalIDs := map[string]bool{}
	seen := map[string]bool{}
	var remaining []CandidateRecord
	for _, c := range original {
		if originalIDs[c.ID] {
			return nil, fmt.Errorf("REVIEW_DUPLICATE_ID")
		}
		originalIDs[c.ID] = true
		if _, ok := preserved[c.ID]; !ok {
			remaining = append(remaining, c)
		}
	}
	review := output
	review.Decisions = []ReviewDecision{}
	for _, d := range output.Decisions {
		if !originalIDs[d.ID] || seen[d.ID] {
			return nil, fmt.Errorf("REVIEW_FOREIGN_OR_DUPLICATE_ID")
		}
		seen[d.ID] = true
		if _, ok := preserved[d.ID]; !ok {
			review.Decisions = append(review.Decisions, d)
		}
	}
	updated, err := applyReviewConfigured(source, remaining, review, ref, constrained)
	if err != nil {
		return nil, err
	}
	byID := map[string]CandidateRecord{}
	for _, c := range updated {
		byID[c.ID] = c
	}
	for id, c := range preserved {
		byID[id] = c
	}
	result := make([]CandidateRecord, len(original))
	for i, c := range original {
		var ok bool
		result[i], ok = byID[c.ID]
		if !ok {
			return nil, fmt.Errorf("REVIEW_FOREIGN_OR_MISSING_ID")
		}
	}
	return result, nil
}
