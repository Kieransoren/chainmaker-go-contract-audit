package audit

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"math"
	"path/filepath"
)

// Recovery covers this read-only audit workflow and its paid model calls only.
// Chain writes are never routed through this workflow or automatically retried.
type WorkflowRecovery struct {
	ID                string `json:"checkpoint_id"`
	Resumed           bool   `json:"resumed"`
	ReplayedCalls     int    `json:"replayed_calls"`
	Blocked           bool   `json:"blocked"`
	UnresolvedEffects int    `json:"unresolved_effects"`
}
type RecoveryReplay struct {
	CheckpointID    string `json:"checkpoint_id"`
	Index           int    `json:"call_index"`
	ReceiptDigest   string `json:"receipt_sha256"`
	HistoricalUsage Usage  `json:"historical_usage"`
}
type recoveryModelReceipt struct {
	Stage      string
	Usage      Usage
	RawOutput  string
	RequestSHA string
	Output     json.RawMessage
	Error      string
}

func validateRecoveryRequest(q Request) error {
	if q.CheckpointID == "" && !q.ResumeCheckpoint {
		return nil
	}
	if q.Mode != "audit" || !ValidID(q.CheckpointID) {
		return fmt.Errorf("RECOVERY_AUDIT_MODE_AND_ID_REQUIRED")
	}
	return nil
}
func (s *unifiedSession) openRecovery() error {
	if s.q.CheckpointID == "" {
		return nil
	}
	// Path is upload-location dependent; the content digest is authoritative.
	// All exported evaluation switches/model settings remain bound. Credentials
	// are never persisted or hashed, allowing a host-side credential rotation.
	safe := s.q
	safe.Path = ""
	safe.CheckpointID = ""
	safe.ResumeCheckpoint = false
	safe.Model.Key = ""
	binding := recoveryBinding{
		Source: s.source.Digest, Policy: Hash(JSON(s.source.Policy)), Engine: EngineDigest(), Rules: RuleDigest(),
		Prompt: s.r.PromptDigest, SDK: Hash(JSON(s.r.Quality.SDK)),
		Config: Hash(JSON(struct {
			Request Request
			Build   string
		}{safe, DeliveryBuild})),
	}
	j, e := openRecoveryJournal(filepath.Join(filepath.Dir(s.store.Root), "audit-checkpoints"), s.q.CheckpointID, binding, !s.q.ResumeCheckpoint)
	if e != nil {
		return e
	}
	s.checkpoint = j
	s.r.Quality.Recovery = &WorkflowRecovery{ID: s.q.CheckpointID, Resumed: s.q.ResumeCheckpoint}
	return nil
}
func zeroRecoveryUsage(c ModelConfig) Usage {
	return Usage{Provider: c.ProviderLabel, Model: c.Model, CostKnownUSD: true, CostKnown: true, PriceSource: "No new provider dispatch; checkpoint recovery"}
}
func settledRecoveryUsage(u Usage) bool {
	if u.Requests < 0 || u.InputTokens < 0 || u.OutputTokens < 0 {
		return false
	}
	if u.Requests == 0 {
		return u.CostEstimateUSD == 0 && u.CostEstimate == 0
	}
	return u.CostKnownUSD && !math.IsNaN(u.CostEstimateUSD) && !math.IsInf(u.CostEstimateUSD, 0) && u.CostEstimateUSD >= 0
}
func (s *unifiedSession) recoverableModel(ctx context.Context, stage, prompt string, data, out interface{}, c ModelConfig, rawOutput, requestSHA *string) (Usage, error, *RecoveryReplay) {
	invoke := func() (Usage, error) {
		if s.checkpoint != nil && s.q.Model.Kind == "live" {
			reservationMu.Lock()
			e := s.store.Reserve(c)
			reservationMu.Unlock()
			if e != nil {
				return zeroRecoveryUsage(c), e
			}
		}
		return s.caller(ctx, c, prompt, data, out)
	}
	if s.checkpoint == nil {
		u, e := invoke()
		return u, e, nil
	}
	if s.recoveryHalted {
		return zeroRecoveryUsage(c), fmt.Errorf("RECOVERY_HALTED_NO_NEW_DISPATCH"), nil
	}
	s.recoveryIndex++
	safe := c
	safe.Key = ""
	input, e := json.Marshal(struct {
		Stage, Prompt string
		Config        ModelConfig
		Data          interface{}
	}{stage, prompt, safe, data})
	if e != nil {
		s.recoveryHalted = true
		return zeroRecoveryUsage(c), fmt.Errorf("RECOVERY_INPUT_SERIALIZATION"), nil
	}
	step, e := s.checkpoint.begin(s.recoveryIndex, Hash(input), "MODEL_REQUEST")
	if e != nil {
		s.recoveryHalted = true
		return zeroRecoveryUsage(c), e, nil
	}
	if step.Action == "REPLAY_RESULT" {
		var receipt recoveryModelReceipt
		if e = recoveryDecode(step.Result, &receipt); e != nil || receipt.Stage != stage || !settledRecoveryUsage(receipt.Usage) {
			s.recoveryHalted = true
			return zeroRecoveryUsage(c), fmt.Errorf("RECOVERY_MODEL_RECEIPT_INVALID"), nil
		}
		if e = recoveryDecode(receipt.Output, out); e != nil {
			s.recoveryHalted = true
			return zeroRecoveryUsage(c), e, nil
		}
		*rawOutput = receipt.RawOutput
		*requestSHA = receipt.RequestSHA
		replay := &RecoveryReplay{CheckpointID: s.q.CheckpointID, Index: s.recoveryIndex, ReceiptDigest: Hash(step.Result), HistoricalUsage: receipt.Usage}
		s.r.Quality.Recovery.ReplayedCalls++
		if receipt.Error != "" {
			e = fmt.Errorf("%s", receipt.Error)
		} else {
			e = nil
		}
		return zeroRecoveryUsage(c), e, replay
	}
	if step.Action != "EXECUTE_ONCE" {
		s.recoveryHalted = true
		return zeroRecoveryUsage(c), fmt.Errorf("RECOVERY_PAID_CALL_NOT_READ_ONLY"), nil
	}
	u, callErr := invoke()
	parsed, marshalErr := json.Marshal(out)
	receipt := recoveryModelReceipt{Stage: stage, Usage: u, RawOutput: *rawOutput, RequestSHA: *requestSHA, Output: parsed}
	if callErr != nil {
		receipt.Error = callErr.Error()
	}
	encoded, encodeErr := json.Marshal(receipt)
	if marshalErr != nil || encodeErr != nil || (c.Key != "" && bytes.Contains(encoded, []byte(c.Key))) {
		s.recoveryHalted = true
		return u, fmt.Errorf("RECOVERY_RECEIPT_SERIALIZATION_OR_SECRET"), nil
	}
	if !settledRecoveryUsage(u) {
		// Retain the observed failure, but never turn unknown usage into a replayable
		// success. The unresolved intent remains the authoritative stop condition.
		s.recoveryHalted = true
		if e = recoveryWrite(s.checkpoint.path(s.recoveryIndex, "unsettled"), receipt); e != nil {
			return u, fmt.Errorf("RECOVERY_UNKNOWN_USAGE_RECORD: %w", e), nil
		}
		return u, fmt.Errorf("RECOVERY_MODEL_USAGE_UNKNOWN_NO_RETRY"), nil
	}
	if e = s.checkpoint.settle(step, encoded); e != nil {
		s.recoveryHalted = true
		return u, fmt.Errorf("RECOVERY_RESULT_PERSIST_FAILED: %w", e), nil
	}
	return u, callErr, nil
}
