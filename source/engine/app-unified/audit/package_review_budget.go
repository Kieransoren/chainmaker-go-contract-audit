package audit

import (
	"context"
	"encoding/json"
	"fmt"
)

const packageReviewPrerequisites = " In basis, check the candidate's actual category and the earlier checks and returns that gate the cited operation. Revise incomplete prerequisites, or use unresolved if a necessary call or policy is unavailable. Preserve valid inputs and existing error handling in any advice. Keep each decision concise."

// Review never drops source, policy, SDK reference, or individual candidate
// obligations. When a package's base review is too large, only the candidate
// array may be partitioned. A two-packet limit preserves the previous maximum
// of four calls for a package (discovery, two reviews, one correction).
func (s *unifiedSession) dispatchCandidateReview(ctx context.Context, prompt string, data map[string]interface{}, candidates []map[string]interface{}, out *ReviewOutput) error {
	if s.packageContext && s.r.RulesetVersion == RuleVersion && s.q.Model.LocalContextTokens != 0 {
        return s.dispatchMeteredPackageReview(ctx, prompt, data, candidates, out)
    }
    q := s.r.Quality
	if !s.packageContext || len(candidates) < 2 || len(q.BusinessChecks)+len(q.TransferTopics)+len(q.SourceReturns) != 0 {
		return s.model(ctx, "candidate_review", prompt, data, out)
	}
	fullPrompt := prompt + packageAuditQualifier + packageReviewPrerequisites
	if len(candidates) <= 8 && reviewFits(s.source, fullPrompt, data, qualityInputByteLimit) {
		return s.model(ctx, "candidate_review", prompt, data, out)
	}
	next := make(map[string]interface{}, len(data))
	for key, value := range data {
		next[key] = value
	}
	cut := packageReviewSplit(s.source, fullPrompt, next, candidates, qualityInputByteLimit)
	if cut == 0 {
		cut = packageReviewSplit(s.source, fullPrompt, next, candidates, packageReviewByteLimit)
	}
	if cut == 0 {
		return s.model(ctx, "candidate_review", prompt, data, out)
	}
	var merged ReviewOutput
	for _, packet := range [][]map[string]interface{}{candidates[:cut], candidates[cut:]} {
		next["candidates"] = packet
		limit := qualityInputByteLimit
		if !reviewFits(s.source, fullPrompt, next, limit) {
			limit = packageReviewByteLimit
		}
		var result ReviewOutput
		if err := s.modelWithInputLimit(ctx, "candidate_review", prompt, next, &result, limit); err != nil {
			return err
		}
		if !reviewPacketCoverage(packet, result) {
			return fmt.Errorf("PACKAGE_REVIEW_PACKET_BINDING_INVALID")
		}
		merged.Decisions = append(merged.Decisions, result.Decisions...)
	}
	*out = merged
	return nil
}

func packageReviewSplit(source Snapshot, prompt string, next map[string]interface{}, candidates []map[string]interface{}, limit int) int {
	// Start near the midpoint and try the other possible partitions. The
	// complete packets, including any reversible evidence encoding, must fit
	// before the first one can be sent.
	middle := len(candidates) / 2
	for i := 0; i < len(candidates)-1; i++ {
		n := middle
		if i%2 == 0 {
			n -= i / 2
		} else {
			n += (i + 1) / 2
		}
		next["candidates"] = candidates[:n]
		if !reviewFits(source, prompt, next, limit) {
			continue
		}
		next["candidates"] = candidates[n:]
		if reviewFits(source, prompt, next, limit) {
			return n
		}
	}
	return 0
}

func reviewFits(source Snapshot, prompt string, data map[string]interface{}, limit int) bool {
	encoded, err := json.Marshal(data)
	if err != nil {
		return false
	}
	if len(encoded)+len(prompt) <= qualityInputByteLimit {
		return true
	}
	prompt, data, _ = prepareReviewContext(source, prompt, data)
	encoded, err = json.Marshal(data)
	return err == nil && len(prompt)+len(encoded) <= limit
}

func reviewPacketCoverage(candidates []map[string]interface{}, result ReviewOutput) bool {
	if len(result.Decisions) != len(candidates) || len(result.SourceReturnDecisions)+len(result.BusinessDecisions)+len(result.TransferTopicDecisions) != 0 {
		return false
	}
	ids := make(map[string]bool, len(candidates))
	for _, candidate := range candidates {
		id, _ := candidate["candidate_id"].(string)
		ids[id] = id != ""
	}
	for _, decision := range result.Decisions {
		if !ids[decision.ID] {
			return false
		}
		delete(ids, decision.ID)
	}
	return len(ids) == 0
}
