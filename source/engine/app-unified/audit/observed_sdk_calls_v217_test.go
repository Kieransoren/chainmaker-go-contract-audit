// Evaluation-only normative reproduction, added to the extracted216 source.
package audit

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestV217ActualThreeFullCallSDKAssumptions(t *testing.T) {
	root := os.Getenv("AUDIT_PROJECT_ROOT")
	path := os.Getenv("AUDIT_ASSUMPTION_OBSERVATIONS216")
	if root == "" {
		t.Skip("fixed216 actual replies required")
	}
	if path == "" {
		path = filepath.Join(t.TempDir(), "observations.json")
	}
	observations := []map[string]interface{}{}
	for _, tc := range []struct {
		block int
		id    string
		stage int
	}{{2, "f70372dd6aef", 2}, {6, "3da4ac650fa0", 1}, {9, "e2d3d10cf379", 1}} {
		t.Run(fmt.Sprintf("%02d-%s", tc.block, tc.id), func(t *testing.T) {
			p := filepath.Join(root, "outputs/quality-v2.1.6-live-pair", fmt.Sprintf("block-%02d/checkpoint/attempt/results.json", tc.block))
			raw, e := os.ReadFile(p)
			if e != nil {
				t.Fatal(e)
			}
			var value struct {
				Tasks []struct {
					ID     string `json:"case_id"`
					Report Report `json:"report"`
				} `json:"tasks"`
			}
			if json.Unmarshal(raw, &value) != nil {
				t.Fatal("report decode")
			}
			var original CandidateRecord
			var call QualityCall
			found := false
			for _, v := range value.Tasks {
				if v.ID == tc.id {
					original = v.Report.Quality.Candidates[0]
					call = v.Report.Quality.Calls[tc.stage]
					found = true
				}
			}
			if !found {
				t.Fatal("fixed case missing")
			}
			var result ReviewOutput
			if json.Unmarshal([]byte(call.RawOutput), &result) != nil {
				t.Fatal("raw review decode")
			}
			var decision ReviewDecision
			found = false
			for _, d := range result.Decisions {
				if d.ID == original.ID {
					decision = d
					found = true
				}
			}
			if !found {
				t.Fatal("actual target decision absent")
			}
			f := patchFinding(original.Draft, decision.Patch)
			s, e := SnapshotDir(filepath.Join(root, "datasets-explicit-input-v216/contracts", tc.id))
			if e != nil {
				t.Fatal(e)
			}
			s.sourceDependencies216 = true
			s.sourceFixes217 = true
			d := sourceSDKDependency216(s, f)
			if d == nil || !strings.Contains(f.Preconditions, d.WriteEvidence.Quote) || !strings.Contains(f.Preconditions, "返回 nil 错误") {
				t.Fatal("exact source call/nil phrase not bound")
			}
			bare, denied := sourceSDKSuccessSpecified216("PutState返回nil错误。", *d)
			if !bare || denied {
				t.Fatal("bare-outcome negative control changed")
			}
			positive, denied := sourceSDKSuccessSpecified216(f.Preconditions, *d)
			observations = append(observations, map[string]interface{}{"case_id": tc.id, "block": tc.block, "recorded_report_sha256": Hash(raw), "raw_review_sha256": Hash([]byte(call.RawOutput)), "source_digest": s.Digest, "sdk_reference_status": d.SDKStatus, "source_call": d.WriteEvidence, "preconditions": f.Preconditions, "recognized_positive": positive, "recognized_denied": denied, "expected_recognized_positive": true, "scope": "Exact shown canonical source call with explicit nil-error condition. This checks assumption recognition only; not correctness of the rest of this finding, category, advice, SDK deployment or ledger application."})
			if !positive || denied {
				t.Error("valid full source SDK call's explicit nil outcome was not recognized")
			}
		})
	}
	if e := AtomicWrite(path, JSON(map[string]interface{}{"observations": observations, "scope": "Normative failure reproduction from three original recorded replies; no model/chain call, no rewritten original report or fixed answer."})); e != nil {
		t.Fatal(e)
	}
}
