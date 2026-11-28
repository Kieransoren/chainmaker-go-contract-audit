package audit

import (
	"bytes"
	"encoding/json"
	"strings"
)

const discoveryEvidenceOutputContract = ` Discovery response evidence must still contain the full source_lines citation object, never an evidence_ref242 token. `

// An input encoding witness, not a semantic approval or provider measurement.
type ReviewContextCompaction struct {
	OriginalSHA string                       `json:"original_input_canonical_sha256"`
	ExpandedSHA string                       `json:"expanded_input_canonical_sha256"`
	BeforeBytes int                          `json:"before_message_bytes"`
	AfterBytes  int                          `json:"after_message_bytes"`
	Evidence    *RepairEvidenceCompaction242 `json:"evidence"`
}

// Only try pooling when the first review would otherwise be refused locally.
// Work on a separate map and commit only after exact whole-input expansion and
// a net size reduction including the reference protocol. The caller's original
// input, complete source, policy, SDK reference and all model prose are retained.
func prepareReviewContext(s Snapshot, prompt string, data map[string]interface{}) (string, map[string]interface{}, *ReviewContextCompaction) {
	_, original, ok := genericHelperInputR06(data)
	if !ok || len(original)+len(prompt) <= qualityInputByteLimit {
		return prompt, data, nil
	}
	bestPrompt, bestData, best := poolReviewContext(s, prompt, data, original, 256)
	if best != nil && best.AfterBytes <= qualityInputByteLimit {
		return bestPrompt, bestData, best
	}
	shortPrompt, shortData, short := poolReviewContext(s, prompt, data, original, 0)
	if short != nil && (best == nil || short.AfterBytes < best.AfterBytes) {
		return shortPrompt, shortData, short
	}
	return bestPrompt, bestData, best
}

func poolReviewContext(s Snapshot, prompt string, data map[string]interface{}, original []byte, minBytes int) (string, map[string]interface{}, *ReviewContextCompaction) {
	return poolModelContext(s, prompt, data, original, minBytes, false)
}

// Pool only repeated source evidence inside discovery's business_checks.
// The candidate is used only when its complete expanded input is identical.
func prepareDiscoveryContext(s Snapshot, prompt string, data map[string]interface{}) (string, map[string]interface{}, *ReviewContextCompaction) {
	checks, ok := data["business_checks"].([]BusinessCheck)
	if !ok || !s.sourceRepairs242 {
		return prompt, data, nil
	}
	for _, check := range checks {
		if check.ToolVersion == nestedReplayVersion && check.Delegation != nil {
			_, original, ok := genericHelperInputR06(data)
			if ok {
				return poolModelContext(s, prompt, data, original, 0, true)
			}
			break
		}
	}
	return prompt, data, nil
}

// Reuse the exact-line binder when a derived line index would otherwise
// suppress discovery entirely. Source bytes and all analytical inputs remain
// in the request. This does not change the evidence validation on responses.
func fitIndexedDiscoveryContext(s Snapshot, prompt string, data map[string]interface{}, useEvidencePool bool) (string, map[string]interface{}) {
	if data["source_lines"] == nil || !strings.Contains(prompt, indexedDiscoveryOutput) {
		return prompt, data
	}
	fits := func(p string, in map[string]interface{}) bool {
		raw, err := json.Marshal(in)
		if err != nil {
			return false
		}
		if len(raw)+len(p) <= qualityInputByteLimit {
			return true
		}
		if useEvidencePool {
			_, _, proof := prepareDiscoveryContext(s, p, in)
			return proof != nil && proof.AfterBytes <= qualityInputByteLimit
		}
		return false
	}
	if fits(prompt, data) {
		if short, index, ok := compactDiscoveryLines(s, prompt, data); ok && fits(short, index) { return short, index }
		return prompt, data
	}
	compact := make(map[string]interface{}, len(data)-1)
	for key, value := range data {
		if key != "source_lines" {
			compact[key] = value
		}
	}
	short := strings.Replace(prompt, indexedDiscoveryOutput, verifiedLineDiscoveryOutput, 1)
	if fits(short, compact) {
		return short, compact
	}
	return prompt, data
}

func poolModelContext(s Snapshot, prompt string, data map[string]interface{}, original []byte, minBytes int, discovery bool) (string, map[string]interface{}, *ReviewContextCompaction) {
	next := make(map[string]interface{}, len(data))
	for k, v := range data {
		next[k] = v
	}
	stats := compactModelEvidence(s, next, minBytes, discovery)
	if stats == nil {
		return prompt, data, nil
	}
	generic, wire, ok := genericHelperInputR06(next)
	if !ok {
		return prompt, data, nil
	}
	root := generic.(map[string]interface{})
	pool, ok := root["source_repair_evidence_pool242"].(map[string]interface{})
	if !ok {
		return prompt, data, nil
	}
	delete(root, "source_repair_evidence_pool242")
	expanded, ok := expandRepairEvidence242(root, pool)
	if !ok {
		return prompt, data, nil
	}
	restored, e := json.Marshal(expanded)
	if e != nil || !bytes.Equal(original, restored) {
		return prompt, data, nil
	}
	newPrompt := prompt + sourceEvidenceProtocol242
	if discovery && data["source_lines"] != nil {
		newPrompt += discoveryEvidenceOutputContract
	}
	before, after := len(original)+len(prompt), len(wire)+len(newPrompt)
	if after >= before || validateModelInput210(wire) != nil {
		return prompt, data, nil
	}
	stats.BeforeMessageBytes, stats.AfterMessageBytes = before, after
	return newPrompt, next, &ReviewContextCompaction{OriginalSHA: Hash(original), ExpandedSHA: Hash(restored), BeforeBytes: before, AfterBytes: after, Evidence: stats}
}
