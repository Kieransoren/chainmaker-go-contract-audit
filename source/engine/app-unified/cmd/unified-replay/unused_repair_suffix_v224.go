package main

import "byns/audit/audit"

// The original response stays in the immutable input. Only one final repair
// may remain unused after a newly source-validated first review completes.
// Prefix HTTP bodies remain strictly bound by replayTransport; this function
// does not send, consume, synthesize or approve a model response.
func unusedRepairSuffix224(enabled bool, calls []audit.QualityCall, consumed int, report audit.Report) bool {
	q := report.Quality
	if !enabled || consumed < 2 || consumed >= len(calls) || len(calls)-consumed != 1 || q == nil ||
		q.Execution != "COMPLETE" || report.Gate != "REVIEW_REQUIRED" || q.SourceExecuted ||
		q.Semantics != "UNREVIEWED" || q.FixVerification != "NOT_TESTED" || q.ReviewRepair != nil ||
		len(q.Calls) != consumed || len(q.Candidates) == 0 ||
		calls[consumed].Stage != "candidate_review_repair" || calls[consumed-1].Stage != "candidate_review" {
		return false
	}
	for _, c := range q.Candidates {
		if len(c.Checks) != 0 || (c.Disposition != "keep" && c.Disposition != "revise" && c.Disposition != "withdraw") {
			return false
		}
	}
	for i, c := range q.Calls {
		original := calls[i]
		if c.Stage != original.Stage || c.RequestSHA == "" || c.RequestSHA != original.RequestSHA ||
			c.RawOutput != original.RawOutput || c.Error != original.Error {
			return false
		}
	}
	return true
}
