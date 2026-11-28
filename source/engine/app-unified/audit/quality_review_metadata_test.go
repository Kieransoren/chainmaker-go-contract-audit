package audit

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func focusedReviewRecord(t *testing.T, block int, id string) ([]QualityCall, string) {
	t.Helper()
	tapes, sources := os.Getenv("AUDIT_FOCUSED_PROSE_TAPES"), os.Getenv("AUDIT_NESTED_CONTEXT_ROOT")
	if tapes == "" || sources == "" {
		t.Skip("requires sealed focused responses and retired development sources")
	}
	raw, err := os.ReadFile(filepath.Join(tapes, fmt.Sprintf("block-%02d", block), "checkpoint", "attempt", "results.json"))
	var results struct {
		Tasks []struct {
			ID     string `json:"case_id"`
			Report Report `json:"report"`
		} `json:"tasks"`
	}
	if err != nil || json.Unmarshal(raw, &results) != nil {
		t.Fatal("sealed response batch missing or invalid", err)
	}
	for _, entry := range results.Tasks {
		if entry.ID == id && entry.Report.Quality != nil && len(entry.Report.Quality.Calls) >= 2 {
			return entry.Report.Quality.Calls, filepath.Join(sources, "sources", id)
		}
	}
	t.Fatal("sealed response missing")
	return nil, ""
}

func TestReviewMetadataStrictControls(t *testing.T) {
	good := `{"type":"json_object","decisions":[],"business_decisions":[{"check_id":"check","disposition":"unresolved"}]}`
	out, witness := normalizeBusinessReviewFormatMarker(good)
	if witness == nil || witness.OriginalSHA != Hash([]byte(good)) || witness.CanonicalSHA == witness.OriginalSHA ||
		len(out.BusinessDecisions) != 1 || out.BusinessDecisions[0].Disposition != "unresolved" {
		t.Fatal("valid marker was not normalized with its original content and witness")
	}
	for _, input := range []string{
		strings.Replace(good, "json_object", "text", 1),
		strings.Replace(good, `"type":`, `"extra":true,"type":`, 1),
		strings.Replace(good, `"type":`, `"type":"json_object","type":`, 1),
		strings.Replace(good, `"check_id":`, `"unknown":true,"check_id":`, 1),
		strings.Replace(good, `"check_id":`, `"check_id":"duplicate","check_id":`, 1),
		strings.Replace(good, `"decisions":[]`, `"decisions":null`, 1),
		strings.Replace(good, `"decisions":[]`, `"decisions":[{"candidate_id":"candidate-0001"}]`, 1),
		strings.Replace(good, `"business_decisions":`, `"Business_Decisions":`, 1),
		strings.Repeat(" ", 128*1024) + good,
		good + "{}",
	} {
		if _, witness := normalizeBusinessReviewFormatMarker(input); witness != nil {
			t.Fatal("out-of-scope response normalized")
		}
	}
}

func TestFocusedReviewMetadataReplay(t *testing.T) {
	for block := 0; block < 4; block++ {
		t.Run(fmt.Sprintf("block-%02d", block), func(t *testing.T) {
			record, source := focusedReviewRecord(t, block, "e89a92542625")
			if record[1].Error != "MODEL_SCHEMA_INVALID" {
				t.Fatal("expected recorded schema rejection")
			}
			var object map[string]json.RawMessage
			if err := json.Unmarshal([]byte(record[1].RawOutput), &object); err != nil {
				t.Fatal(err)
			}
			delete(object, "type")
			canonical, err := json.Marshal(object)
			if err != nil {
				t.Fatal(err)
			}
			config, err := DeepSeekConfig("offline-only")
			if err != nil {
				t.Fatal(err)
			}
			calls := 0
			transport := http.DefaultTransport
			t.Cleanup(func() { http.DefaultTransport = transport })
			http.DefaultTransport = roundTrip209(func(r *http.Request) (*http.Response, error) {
				if calls >= 2 {
					return nil, fmt.Errorf("offline transport: unexpected request")
				}
				payload, err := json.Marshal(map[string]interface{}{
					"choices": []interface{}{map[string]interface{}{
						"finish_reason": "stop",
						"message":       map[string]string{"content": record[calls].RawOutput},
					}},
					"usage": map[string]int{"prompt_tokens": 2, "completion_tokens": 3},
				})
				calls++
				return &http.Response{StatusCode: 200, Body: io.NopCloser(bytes.NewReader(payload)), Request: r}, err
			})
			report, err := runUnified(context.Background(), Store{Root: t.TempDir()},
				Request{Path: source, Project: "offline metadata review", Mode: "audit", Model: config,
					DisableReviewRepairForEvaluation: true, DisableBusinessRepairForEvaluation: true}, callQualityJSON)
			if err != nil || calls != 2 || report.Quality == nil || report.Quality.SourceExecuted ||
				len(report.Quality.Calls) != 2 || len(report.Quality.BusinessChecks) != 1 {
				t.Fatal("offline workflow did not reach both gates", err, calls, report.Diagnostics)
			}
			review := report.Quality.Calls[1]
			witness := review.ReviewMetadata
			if review.Error != "" || witness == nil || review.RawOutput != record[1].RawOutput ||
				witness.OriginalSHA != Hash([]byte(review.RawOutput)) || witness.CanonicalSHA != Hash(canonical) ||
				report.Quality.Calls[0].ReviewMetadata != nil {
				t.Fatal("format witness or preserved raw response missing", review.Error)
			}
			business := report.Quality.BusinessChecks[0]
			if business.Proposal == nil || business.Status == "" || report.Gate != "REVIEW_REQUIRED" {
				t.Fatal("format compatibility bypassed application and review")
			}
			if block < 3 && (business.Status != "UNRESOLVED" ||
				!strings.Contains(strings.Join(business.Checks, " "), nestedLaterReadCode+":basis")) {
				t.Fatal("compatibility bypassed the recorded prose contradiction", business.Status, business.Checks)
			}
			if block == 3 && business.Status != "CANDIDATE_VIOLATION_REVIEW_REQUIRED" {
				t.Fatal("concrete conditional example must remain available for manual review", business.Status, business.Checks)
			}
			t.Logf("business status=%s checks=%v", business.Status, business.Checks)
		})
	}
}

func TestFocusedAdviceSDKRolesReplay(t *testing.T) {
	record, source := focusedReviewRecord(t, 2, "97b5feb63512")
	for _, correct := range []bool{false, true} {
		t.Run(fmt.Sprint(correct), func(t *testing.T) {
			calls := 0
			const swapped = "命名空间/键/值（consumed/used/receipt）"
			const valid = "命名空间/键/值（consumed/receipt/used）"
			caller := func(_ context.Context, _ ModelConfig, prompt string, input, output interface{}) (Usage, error) {
				calls++
				if calls > 2 {
					t.Fatal("unexpected offline stage")
				}
				body, err := json.Marshal(input)
				if err != nil || validateModelInput210(body) != nil || len(prompt)+len(body) > 48000 {
					t.Fatal("request left production bounds", len(prompt)+len(body), err)
				}
				raw := record[calls-1].RawOutput
				if !strings.Contains(raw, swapped) {
					t.Fatal("recorded advice does not contain the scoped mismatch", calls)
				}
				if correct {
					raw = strings.ReplaceAll(raw, swapped, valid)
				}
				return Usage{Requests: 1, InputTokens: 1, OutputTokens: 1, CostKnownUSD: true,
					Provider: "offline-recorded-response"}, json.Unmarshal([]byte(raw), output)
			}
			report, err := runUnified(context.Background(), Store{Root: t.TempDir()},
				Request{Path: source, Project: "offline advice review", Mode: "audit", Model: qualityTestConfig(),
					DisableReviewRepairForEvaluation: true, DisableBusinessRepairForEvaluation: true}, caller)
			if err != nil || calls != 2 || report.Quality == nil || report.Quality.SourceExecuted ||
				len(report.Quality.Candidates) != 1 || len(report.Quality.BusinessChecks) != 1 {
				t.Fatal("offline workflow did not reach both advice gates", err, calls, report.Diagnostics)
			}
			candidate, business := report.Quality.Candidates[0], report.Quality.BusinessChecks[0]
			gotBase := strings.Contains(strings.Join(candidate.Checks, " "), nestedCandidateSDKKeyValueCode)
			gotBusiness := strings.Contains(strings.Join(business.Checks, " "), nestedSDKKeyValueCode+":suggestion")
			if gotBase == correct || gotBusiness == correct || !correct &&
				(candidate.Disposition != "unresolved" || business.Status != "UNRESOLVED") {
				t.Fatal("unexpected decisions", candidate.Disposition, candidate.Checks, business.Status, business.Checks)
			}
			snapshot, err := SnapshotDir(source)
			if err != nil {
				t.Fatal(err)
			}
			plan := buildRepairFieldPlan(snapshot, candidate)
			required := strings.Contains(strings.Join(plan.RequiredPatchFields, " "), "suggestion")
			if required == correct {
				t.Fatal("repair plan lost or invented suggestion work", plan.Failures)
			}
		})
	}
}
