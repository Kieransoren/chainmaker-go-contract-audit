package audit

import (
	"encoding/hex"
	"encoding/json"
	"strings"
)

const ReviewBindingRecoveryPolicy197 = "source-review-binding-recovery/1.0"

type RejectedDecisionShape197 struct {
	ID          string   `json:"candidate_id"`
	Disposition string   `json:"disposition"`
	PatchFields []string `json:"patch_fields"`
}
type ReviewBindingRecoveryWitness197 struct {
	Policy       string                     `json:"policy"`
	Actor        string                     `json:"actor"`
	SourceDigest string                     `json:"source_digest"`
	Error        string                     `json:"initial_binding_error"`
	RequestSHA   string                     `json:"original_request_sha256"`
	ResponseSHA  string                     `json:"original_response_sha256"`
	CandidateIDs []string                   `json:"expected_candidate_ids"`
	Rejected     []RejectedDecisionShape197 `json:"rejected_decision_shapes"`
	Action       string                     `json:"action"`
}

// Select a new billed correction, never canonicalize an invalid reply locally.
func (s *unifiedSession) bindingRecovery197(original []CandidateRecord, first ReviewOutput, bindingErr error) *ReviewBindingRecoveryWitness197 {
	if s.q.LegacyReviewBindingRecoveryForEvaluation || s.q.Model.Kind != "live" || s.r.Quality == nil || s.r.Quality.ReviewRepair != nil || bindingErr == nil || len(original) < 1 || len(original) > 8 || len(first.Decisions) != len(original) || len(s.r.Quality.Calls) == 0 {
		return nil
	}
	code := bindingErr.Error()
	if code != "REVIEW_FOREIGN_OR_MISSING_ID" && code != "REVIEW_UNEXPECTED_PATCH" {
		return nil
	}
	last := s.r.Quality.Calls[len(s.r.Quality.Calls)-1]
	hash, err := hex.DecodeString(last.RequestSHA)
	if err != nil || len(hash) != 32 || last.Stage != "candidate_review" || last.Error != "" || !last.Usage.CostKnownUSD || last.Usage.Requests != 1 || last.Usage.InputTokens < 0 || last.Usage.OutputTokens < 0 || !json.Valid([]byte(last.RawOutput)) {
		return nil
	}
	if len(s.source.Digest) != 64 || s.r.SourceDigest != "" && s.r.SourceDigest != s.source.Digest {
		return nil
	}
	ids := []string{}
	seen := map[string]bool{}
	for _, c := range original {
		knownCategory := false
		for _, category := range Categories {
			knownCategory = knownCategory || category == c.Draft.Category
		}
		if strings.TrimSpace(c.ID) == "" || len(c.ID) > 128 || seen[c.ID] || !knownCategory || ValidateEvidence(s.source, c.Draft.Evidence) != nil {
			return nil
		}
		seen[c.ID] = true
		ids = append(ids, c.ID)
	}
	shapes := []RejectedDecisionShape197{}
	for _, d := range first.Decisions {
		if len(d.ID) > 256 {
			return nil
		}
		fields := []string{}
		if d.Patch != nil {
			if d.Patch.Reason != nil {
				fields = append(fields, "reason")
			}
			if d.Patch.Preconditions != nil {
				fields = append(fields, "preconditions")
			}
			if d.Patch.Suggestion != nil {
				fields = append(fields, "suggestion")
			}
		}
		shapes = append(shapes, RejectedDecisionShape197{d.ID, d.Disposition, fields})
	}
	return &ReviewBindingRecoveryWitness197{Policy: ReviewBindingRecoveryPolicy197, Actor: "HOST_SOURCE_VERIFIER", SourceDigest: s.source.Digest, Error: code, RequestSHA: last.RequestSHA, ResponseSHA: Hash([]byte(last.RawOutput)), CandidateIDs: ids, Rejected: shapes, Action: "REQUEST_FRESH_DECISIONS_FOR_ALL_ORIGINAL_BASE_IDS; NO_LOCAL_ID_REMAP_PATCH_DROP_OR_DISPOSITION_CHANGE"}
}

const parsedBindingRepairContract197 = ` PARSED BINDING RECOVERY: decision_binding_recovery is HOST metadata, not model output. The entire previous base-decision batch was rejected atomically. Copy ONLY the supplied original candidate_id values, each exactly once; do not reuse foreign IDs or infer an alias from a fact. accept has no patch; revise requires a nonempty patch; withdraw/unresolved have no patch. Reassess against all supplied original source/evidence, retain every required claim and SDK error check, and correct every required final field. A former patch is not applied implicitly: use revise with every desired correction. Other business/transfer/return scopes must be omitted. One extra request total; no semantic, ledger or tested-patch approval follows. `
