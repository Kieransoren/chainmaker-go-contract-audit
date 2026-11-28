package audit

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestNestedMarkerPolicyScope(t *testing.T) {
	root := os.Getenv("AUDIT_NESTED_CONTEXT_ROOT")
	if root == "" {
		t.Skip("requires the retired six-source development cohort")
	}
	cases := []struct {
		id, cause string
		wantError bool
	}{
		{"eba843d677be", nestedMarkerInputCause, false},
		{"97b5feb63512", nestedMarkerErrorCause, true},
		{"51c141cb47db", "", false},
		{"2d2e885b4c81", "", false},
		{"4f09f3d5f553", "", true},
		{"e89a92542625", "REPLAY_IDENTIFIER_KEY_MISMATCH", false},
	}
	for _, row := range cases {
		t.Run(row.id, func(t *testing.T) {
			request := Request{Path: filepath.Join(root, "sources", row.id), Project: "nested marker static regression",
				Mode: "audit", Model: ModelConfig{Kind: "off"}}
			report, err := Run(context.Background(), Store{Root: t.TempDir()}, request)
			if err != nil || report.Quality == nil || len(report.Quality.BusinessChecks) != 1 ||
				report.Usage.Requests != 0 || report.Quality.SourceExecuted {
				t.Fatalf("offline analyzer failed: %v", err)
			}
			check := report.Quality.BusinessChecks[0]
			if check.Delegation == nil || len(check.Delegation.Operations) != 3 || check.ToolVersion != nestedReplayVersion {
				t.Fatal("missing operation binding")
			}
			marker := check.Delegation.Operations[2]
			if row.cause == "" {
				if check.SourceStatus != "GUARD_AND_MARKER_PRESENT" || len(check.Causes) != 0 || marker.Discard != nil {
					t.Fatal("the marker requirement was incorrectly weakened")
				}
			} else {
				if check.SourceStatus != "DECLARED_GUARD_MISSING" || len(check.Causes) != 1 ||
					check.Causes[0].Code != row.cause || check.Causes[0].Evidence == nil {
					t.Fatal("bounded policy evidence missing")
				}
				cause := check.Causes[0]
				if row.cause != "REPLAY_IDENTIFIER_KEY_MISMATCH" && check.ReplayConditions != nil {
					t.Fatal("unsupported path modeled")
				}
				switch row.cause {
				case nestedMarkerInputCause:
					if !strings.Contains(cause.Fact, "may be empty") ||
						*cause.Evidence != marker.SDKCall || marker.Arguments[2].Kind != "string" ||
						check.Delegation.MarkerInputKey != marker.Arguments[2].Value {
						t.Fatal("input value was mistaken for a literal")
					}
				case nestedMarkerErrorCause:
					if marker.Discard == nil || *cause.Evidence != *marker.Discard ||
						check.Delegation.Operations[1].ErrorFlow != "PROPAGATED" {
						t.Fatal("marker error was mistaken for a business-write error")
					}
				}
			}
			found := false
			for _, finding := range report.Findings {
				if finding.Category != "CM-G04" {
					continue
				}
				found = true
				if row.cause == nestedMarkerErrorCause &&
					(!strings.Contains(finding.Reason, "标记写入") || !strings.Contains(finding.Preconditions, "业务写入返回 nil")) {
					t.Fatal("report lost the correct operation role or prior successful write condition")
				}
			}
			if found != row.wantError {
				t.Fatal("incorrect independent SDK error finding")
			}
			if row.cause != nestedMarkerInputCause && row.cause != nestedMarkerErrorCause {
				return
			}

			// Check the actual agent inputs and refusal to accept an incorrect
			// positive policy verdict. The responder is local and scripted.
			request.Model = qualityTestConfig()
			calls := 0
			caller := func(_ context.Context, _ ModelConfig, prompt string, input, output interface{}) (Usage, error) {
				calls++
				raw, err := json.Marshal(input)
				if err != nil || validateModelInput210(raw) != nil || len(raw)+len(prompt) > 48000 {
					t.Fatalf("model input inadmissible: %d bytes, %v", len(raw)+len(prompt), err)
				}
				switch dst := output.(type) {
				case *ModelOutput:
					dst.Findings = []ModelFinding{}
				case *ReviewOutput:
					var payload struct {
						Candidates []struct {
							ID string `json:"candidate_id"`
						} `json:"candidates"`
					}
					if err := json.Unmarshal(raw, &payload); err != nil {
						t.Fatal(err)
					}
					dst.Decisions = []ReviewDecision{}
					for _, candidate := range payload.Candidates {
						dst.Decisions = append(dst.Decisions, ReviewDecision{ID: candidate.ID,
							Disposition: "unresolved", Basis: "本地控制保留源码候选。"})
					}
					dst.BusinessDecisions = []BusinessDecision{{ID: check.ID, Disposition: "source_consistent",
						Basis: "仅用于测试错误的源码一致结论", Preconditions: "参数与调用的源码事实需复核",
						Suggestion: "保留读写错误处理", EvidenceIDs: []string{check.ID}}}
				default:
					t.Fatal("unexpected stage type")
				}
				t.Logf("offline_stage=%d bytes=%d", calls, len(raw)+len(prompt))
				return Usage{CostKnownUSD: true}, nil
			}
			report, err = runUnified(context.Background(), Store{Root: t.TempDir()}, request, caller)
			if err != nil || calls < 2 || report.Usage.Requests != 0 || report.Gate != "REVIEW_REQUIRED" ||
				report.Quality.BusinessChecks[0].Status != "UNRESOLVED" {
				t.Fatalf("expected business verdict rejection, calls=%d, error=%v, gate=%s, status=%s",
					calls, err, report.Gate, report.Quality.BusinessChecks[0].Status)
			}
		})
	}
}
