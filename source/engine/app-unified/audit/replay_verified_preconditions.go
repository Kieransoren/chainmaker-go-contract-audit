package audit

import (
	"bytes"
	"context"
	"fmt"
	"strconv"
)

type ReplayPreconditionsBinding struct {
	ID               string `json:"binding_id"`
	CheckID          string `json:"check_id"`
	SourceDigest     string `json:"source_digest"`
	PolicyDigest     string `json:"policy_digest"`
	SourceFactSHA    string `json:"source_fact_sha256"`
	ModelDecisionSHA string `json:"raw_model_decision_sha256"`
	Rendered         string `json:"rendered"`
}

// Render the local conditions only when the audited marker uses the same
// unrelated payload key for its read and write and the two calls in the
// canonical proof have distinct marker slots. Never infer marker history.
func verifiedReplayPreconditions(s Snapshot, c BusinessCheck, d BusinessDecision) *ReplayPreconditionsBinding {
	f, p := c.ReplayConditions, c.Delegation
	if f == nil || p == nil || d.ID != c.ID || d.Disposition != "candidate_violation" || c.SourceStatus != "DECLARED_GUARD_MISSING" ||
		len(c.Causes) != 1 || c.Causes[0].Code != "REPLAY_IDENTIFIER_KEY_MISMATCH" ||
		p.ReadKey != f.PayloadKey || p.WriteKey != f.PayloadKey || p.IdentifierKey == f.PayloadKey ||
		f.Possible == nil || len(f.Possible.Calls) != 2 || !replayEmptyAttemptCondition(c, d.Preconditions) ||
		!delegatedReplayCanonical(s, c) {
		return nil
	}
	first, second := f.Possible.Calls[0], f.Possible.Calls[1]
	if first.Identifier == "" || first.Identifier != second.Identifier || first.WriteKey == "" || second.ReadKey == "" ||
		first.WriteKey == second.ReadKey || second.ReadValue != "" ||
		first.Outcome != "SOURCE_SUCCESS_UNDER_ASSUMPTIONS" || second.Outcome != "SOURCE_SUCCESS_UNDER_ASSUMPTIONS" {
		return nil
	}
	text := fmt.Sprintf("在此顺序源码场景中，两次调用使用相同 %s、不同 %s。假设第一次到达源码成功响应，第二次到达所示检查且相关表达式正常求值。后一次从命名空间 %s 读取的标记必须为空字符串，并且所示读取及写入的错误均为 nil，才走到源码成功响应。前一次标记的写入键与这次读取键不同，因此无需把前一次写入可见列为这条路径的必要前提。空字符串只描述本次读取值，无法据此确定写入历史。未观测真实 SDK 执行、账本提交、回滚或并发结果。",
		strconv.Quote(f.IdentifierKey), strconv.Quote(f.PayloadKey), strconv.Quote(f.Namespace))
	binding := &ReplayPreconditionsBinding{CheckID: c.ID, SourceDigest: s.Digest, PolicyDigest: Hash(JSON(s.Policy)),
		SourceFactSHA: Hash(JSON(f)), ModelDecisionSHA: Hash(JSON(d)), Rendered: text}
	binding.ID = "rpc_" + Hash(JSON(binding))[:32]
	return binding
}

// Only clear the field-specific prior-visibility objection. Independent model
// deficiencies, missing evidence, and business input or SDK checks still apply.
func replayEffectivePreconditions(s Snapshot, c BusinessCheck, d BusinessDecision, checks []string) *ReplayPreconditionsBinding {
	if !s.hostSourceRepair244 {
		return nil
	}
	for _, check := range checks {
		if check != replayVisibilityCode+":preconditions" {
			return nil
		}
	}
	binding := verifiedReplayPreconditions(s, c, d)
	if binding == nil {
		return nil
	}
	d.Preconditions = binding.Rendered
	if _, checks := businessQualityChecks227(s, c, d); len(checks) != 0 {
		return nil
	}
	return binding
}

func hasReplayPreconditionsBindings(q *QualityReport) bool {
	for _, c := range q.BusinessChecks {
		if c.ReplayPreconditions != nil {
			return true
		}
	}
	return false
}

func validateReplayPreconditions(s Snapshot, r Report) error {
	if !hasReplayPreconditionsBindings(r.Quality) {
		return nil
	}
	// Stored snapshots do not retain request-local analysis state. Recreate
	// the policy origin from the pinned files before verifying the binding.
	s.replayOrigin237 = true
	s.replayOriginContext237 = buildReplayOriginContext237(context.Background(), s)
	for _, c := range r.Quality.BusinessChecks {
		if c.ReplayPreconditions == nil {
			continue
		}
		if c.Status != "CANDIDATE_VIOLATION_REVIEW_REQUIRED" || c.Proposal == nil || r.SourceDigest != s.Digest {
			return fmt.Errorf("REPLAY_PRECONDITIONS_SOURCE_BINDING_INVALID")
		}
		want := verifiedReplayPreconditions(s, c, *c.Proposal)
		if want == nil || !bytes.Equal(JSON(c.ReplayPreconditions), JSON(want)) {
			return fmt.Errorf("REPLAY_PRECONDITIONS_SOURCE_BINDING_INVALID")
		}
	}
	return nil
}
