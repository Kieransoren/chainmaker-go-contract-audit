package audit

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestBusinessMarkerGateRetake(t *testing.T) {
	tapes, sources := os.Getenv("AUDIT_MARKER_GATE_TAPES"), os.Getenv("AUDIT_NESTED_CONTEXT_ROOT")
	if tapes == "" || sources == "" {
		t.Skip("requires sealed model records and the retired development cohort")
	}
	const caseID = "97b5feb63512"
	for _, block := range []int{3, 4} {
		t.Run(fmt.Sprintf("recorded-block-%d", block), func(t *testing.T) {
			var results struct {
				Tasks []struct {
					ID     string `json:"case_id"`
					Report Report `json:"report"`
				} `json:"tasks"`
			}
			path := filepath.Join(tapes, fmt.Sprintf("block-%02d", block), "checkpoint", "attempt", "results.json")
			raw, err := os.ReadFile(path)
			if err != nil || json.Unmarshal(raw, &results) != nil {
				t.Fatal("sealed result is unavailable", err)
			}
			for _, item := range results.Tasks {
				if item.ID == caseID {
					checkBusinessMarkerRetake(t, filepath.Join(sources, "sources", caseID), item.Report, block == 4)
					return
				}
			}
			t.Fatal("sealed case missing")
		})
	}
}

func checkBusinessMarkerRetake(t *testing.T, path string, recorded Report, hasIndependentSuggestionIssue bool) {
	t.Helper()
	if recorded.Quality == nil || len(recorded.Quality.Calls) != 3 ||
		recorded.Quality.Calls[1].Stage != "candidate_review" ||
		recorded.Quality.Calls[2].Stage != "business_review_repair" {
		t.Fatal("expected discovery, review and erroneous correction evidence")
	}
	calls := recorded.Quality.Calls
	var initial ReviewOutput
	var previousRepair BusinessFieldRepairOutput229
	if json.Unmarshal([]byte(calls[1].RawOutput), &initial) != nil || len(initial.BusinessDecisions) != 1 ||
		json.Unmarshal([]byte(calls[2].RawOutput), &previousRepair) != nil ||
		len(previousRepair.Corrections) != 1 || len(previousRepair.Corrections[0].Edits) != 1 {
		t.Fatal("sealed review schema disagrees")
	}
	requiredField := initial.BusinessDecisions[0].Preconditions
	controls := []struct {
		label, field, wantCode string
	}{
		{"unaltered-candidate-review", "", ""},
		{"reject-previous-model-correction", previousRepair.Corrections[0].Edits[0].Replacement,
			"BUSINESS_DISCARDED_MARKER_ERROR_PRECONDITION_REQUIRED"},
		{"reject-wrong-operation", "业务写入的 PutState 返回非 nil 错误。仅为源码条件。",
			"BUSINESS_SUCCESS_SDK_ERROR_CONTRADICTION"},
		{"reject-unbound-operation", "PutState 返回非 nil 错误。仅为源码条件。",
			"BUSINESS_DISCARDED_MARKER_ERROR_PRECONDITION_REQUIRED"},
		{"reject-both-nil-and-error", requiredField + "标记写入的 PutState 返回 nil 错误。",
			"BUSINESS_MARKER_ERROR_PRECONDITION_CONFLICT"},
	}
	for _, tc := range controls {
		t.Run(tc.label, func(t *testing.T) {
			count := 0
			caller := func(_ context.Context, _ ModelConfig, p string, input, output interface{}) (Usage, error) {
				count++
				if count > 2 {
					t.Fatal("unexpected automatic correction")
				}
				body, err := json.Marshal(input)
				if err != nil || validateModelInput210(body) != nil || len(p)+len(body) > 48000 {
					t.Fatalf("request exceeds production admission limits (%d bytes)", len(p)+len(body))
				}
				err = json.Unmarshal([]byte(calls[count-1].RawOutput), output)
				if tc.field != "" && count == 2 && err == nil {
					output.(*ReviewOutput).BusinessDecisions[0].Preconditions = tc.field
				}
				return Usage{Requests: 1, InputTokens: 1, OutputTokens: 1, CostKnownUSD: true,
					Provider: "offline-recorded-response"}, err
			}
			store := Store{Root: t.TempDir()}
			r, err := runUnified(context.Background(), store, Request{Path: path, Project: "marker quality gate",
				Mode: "audit", Model: qualityTestConfig(), DisableReviewRepairForEvaluation: true,
				DisableBusinessRepairForEvaluation: tc.wantCode != "" || hasIndependentSuggestionIssue}, caller)
			if err != nil || count != 2 || r.Quality == nil || len(r.Quality.BusinessChecks) != 1 ||
				r.Quality.SourceExecuted || r.Gate != "REVIEW_REQUIRED" || r.Quality.Semantics != "UNREVIEWED" {
				t.Fatalf("incorrect offline workflow: %v, callbacks=%d, diagnostics=%v", err, count, r.Diagnostics)
			}
			check := r.Quality.BusinessChecks[0]
			if tc.wantCode == "" {
				if hasIndependentSuggestionIssue {
					if check.Status != "UNRESOLVED" || check.Proposal == nil || check.Proposal.Preconditions != requiredField ||
						len(check.Checks) != 1 || check.Checks[0] != nestedSDKKeyValueCode+":suggestion" {
						t.Fatal("only the independent suggestion issue should remain", check.Checks)
					}
					return
				}
				if check.Status != "CANDIDATE_VIOLATION_REVIEW_REQUIRED" || r.Quality.BusinessRepair227 != nil ||
					check.Proposal == nil || check.Proposal.Preconditions != requiredField || r.Quality.Execution != "COMPLETE" {
					t.Fatal("original correct condition was still rejected or rewritten", check.Checks, r.Diagnostics)
				}
				return
			}
			want := tc.wantCode + ":preconditions"
			if check.Status != "UNRESOLVED" || !strings.Contains(strings.Join(check.Checks, " "), want) {
				t.Fatal("incorrect precondition was not rejected", check.Checks)
			}
			for _, witness := range check.QualityClaims227 {
				if witness.Code != tc.wantCode {
					continue
				}
				if witness.TextDigest != Hash([]byte(tc.field)) || witness.Quote != tc.field[witness.Start:witness.End] {
					t.Fatal("witness not bound to original field bytes")
				}
				return
			}
			t.Fatal("missing source witness")
		})
	}
}
