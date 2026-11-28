package audit

import (
	"context"
	"fmt"
)

// Keep source and shared obligations in both packets. Try a bounded split only
// after a proven preflight refusal before the first generation request.
func (s *unifiedSession) dispatchMeteredPackageReview(ctx context.Context, prompt string, data map[string]interface{}, candidates []map[string]interface{}, out *ReviewOutput) error {
	before := len(s.r.Quality.Calls)
	err := s.modelWithInputLimit(ctx, "candidate_review", prompt, data, out, packageReviewByteLimit)
	if err == nil || (err.Error() != discoveryInputTooLarge && err.Error() != localContextExceeded.Error()) ||
		ctx.Err() != nil || s.recoveryHalted || len(candidates) < 2 || len(s.r.Quality.Calls) != before+1 {
		return err
	}
	q := s.r.Quality
	last := q.Calls[before]
	if last.Usage.Requests != 0 || last.RequestSHA != "" || last.RawOutput != "" ||
		len(q.BusinessChecks)+len(q.TransferTopics)+len(q.SourceReturns) != 0 {
		return err
	}
	parts := make(map[string]interface{}, len(data))
	for k, v := range data {
		parts[k] = v
	}
	cut := len(candidates) / 2
	var merged ReviewOutput
	for _, packet := range [][]map[string]interface{}{candidates[:cut], candidates[cut:]} {
		parts["candidates"] = packet
		var result ReviewOutput
		if err := s.modelWithInputLimit(ctx, "candidate_review", prompt, parts, &result, packageReviewByteLimit); err != nil {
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
