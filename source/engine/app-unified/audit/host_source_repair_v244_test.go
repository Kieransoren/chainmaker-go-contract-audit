package audit

import (
	"context"
	"encoding/json"
	"os"
	"strings"
	"testing"
)

type capturedHostRepair244 struct {
	capturedRejectedList223
	Repair ReviewOutput `json:"repair"`
}

func capturedLoop244(t testing.TB) capturedHostRepair244 {
	t.Helper()
	raw, err := os.ReadFile("testdata/v244/recorded-loop.json")
	if err != nil {
		t.Fatal(err)
	}
	var row capturedHostRepair244
	if err := json.Unmarshal(raw, &row); err != nil || row.CaseID != "d9a771e576e0" {
		t.Fatal("captured fixture", err)
	}
	return row
}

func TestV244CapturedWholeRunRetainsModelAndSkipsFailedCorrection(t *testing.T) {
	row := capturedLoop244(t)
	var results []map[string]interface{}
	for _, legacy := range []bool{true, false} {
		t.Run(map[bool]string{true: "v243", false: "v244"}[legacy], func(t *testing.T) {
			dir, _ := materializeRejectedSource223(t, row.capturedRejectedList223)
			calls := 0
			caller := func(_ context.Context, _ ModelConfig, prompt string, _ interface{}, output interface{}) (Usage, error) {
				calls++
				var value interface{} = row.Review
				if prompt == discoveryContract {
					value = row.Discovery
				} else if calls == 3 {
					value = row.Repair
				}
				if calls > 3 {
					t.Fatal("extra request")
				}
				if err := json.Unmarshal(JSON(value), output); err != nil {
					t.Fatal(err)
				}
				return Usage{Requests: 1, InputTokens: 10, OutputTokens: 10, CostKnownUSD: true}, nil
			}
			r, err := runUnified(context.Background(), Store{Root: t.TempDir()}, Request{Path: dir, Project: row.CaseID, Mode: "audit", Model: qualityTestConfig(), LegacyHostSourceRepairForEvaluation: legacy}, caller)
			want, callsWant := "COMPLETE", 2
			if legacy {
				want, callsWant = "PARTIAL", 3
			}
			if err != nil || r.Quality == nil || r.Quality.Execution != want || calls != callsWant {
				t.Fatalf("legacy=%t calls=%d err=%v report=%s", legacy, calls, err, JSON(r))
			}
			if len(r.Quality.Candidates) != 1 || len(r.Findings) != 1 {
				t.Fatal("candidate scope changed")
			}
			if r.Quality.SourceExecuted || r.Quality.Semantics != "UNREVIEWED" || r.Quality.FixVerification != "NOT_TESTED" || r.Gate != "REVIEW_REQUIRED" {
				t.Fatal("approval or execution widened")
			}
			c := r.Quality.Candidates[0]
			if !legacy {
				if r.Quality.ReviewRepair != nil || r.Quality.HostSourceRepair244 == nil || len(r.Quality.HostSourceRepair244.Attempts) != 1 {
					t.Fatal("unexpected correction route")
				}
				m := c.SourceFields242
				if c.HostSourceDecision244 == nil || m == nil || m.Actor != "HOST_VERIFIED_FIELD_REPAIR" || m.RawDecisionSHA != "" || len(m.HostDecisionSHA244) != 64 || len(m.Fields) != 2 {
					t.Fatal("HOST attribution missing", JSON(c))
				}
				if string(JSON(c.Proposal)) != string(JSON(row.Review.Decisions[0])) {
					t.Fatal("incoming MODEL proposal rewritten")
				}
				if r.Findings[0].Reason != m.Fields["reason"].Text || c.Basis != m.Fields["basis"].Text {
					t.Fatal("HOST values lost in final assembly")
				}
				if r.Findings[0].Suggestion != row.Discovery.Findings[0].Suggestion {
					t.Fatal("unselected model advice changed")
				}
				var saved Report
				if err := json.Unmarshal(JSON(r), &saved); err != nil {
					t.Fatal(err)
				}
				markdown := Markdown(saved)
				if !strings.Contains(markdown, "由程序依据源码修订") || strings.Contains(markdown, "按模型选择的源码事实生成") {
					t.Fatal("Markdown misattributes HOST correction")
				}
				if saved.Findings[0].Reason != r.Findings[0].Reason || saved.Quality.HostSourceRepair244.RawReviewSHA != Hash(JSON(row.Review)) {
					t.Fatal("persisted lineage changed")
				}
			}
			results = append(results, map[string]interface{}{"legacy243": legacy, "scripted_model_callbacks": calls, "execution": r.Quality.Execution, "report": r})
		})
	}
	if output := os.Getenv("AUDIT_REPLAY_OUTPUT244"); output != "" {
		f, err := os.OpenFile(output, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0600)
		if err != nil {
			t.Fatal(err)
		}
		defer f.Close()
		if err := json.NewEncoder(f).Encode(map[string]interface{}{"scope": "Captured response replay, not new inference or full79 accuracy", "new_provider_requests": 0, "results": results}); err != nil {
			t.Fatal(err)
		}
	}
}

func TestV244PrivateHostIDsCannotBeSelectedByModel(t *testing.T) {
	row := capturedLoop244(t)
	_, s := materializeRejectedSource223(t, row.capturedRejectedList223)
	c := row.Report.Quality.Candidates[0]
	host := s
	host.hostFieldSelector244 = true
	d, _, ok := sourceRepairDecision244(host, c, c, row.Review.Decisions[0])
	if !ok {
		t.Fatal("expected closed host candidate")
	}
	checked, err := applyReview(s, []CandidateRecord{c}, ReviewOutput{Decisions: []ReviewDecision{d}}, sdkReference(s))
	if err != nil || checked[0].Disposition != "unresolved" || !strings.Contains(strings.Join(checked[0].Checks, ","), "SOURCE_FIELD_SELECTION_INVALID242") {
		t.Fatal("MODEL forged private host selection", err, JSON(checked))
	}
}

func TestV244CannotRepairUnknownEvidenceAdviceOrUncertainty(t *testing.T) {
	row := capturedLoop244(t)
	for _, variant := range []string{"unsupported_check", "withdraw", "unresolved", "wrong_evidence", "stale_source_digest", "sdk_replacement", "bad_unselected_advice", "canceled"} {
		t.Run(variant, func(t *testing.T) {
			dir, s := materializeRejectedSource223(t, row.capturedRejectedList223)
			var original CandidateRecord
			if err := json.Unmarshal(JSON(row.Report.Quality.Candidates[0]), &original); err != nil {
				t.Fatal(err)
			}
			first := row.Review
			var copyFirst ReviewOutput
			json.Unmarshal(JSON(first), &copyFirst)
			first = copyFirst
			switch variant {
			case "unsupported_check":
				original.Checks = append(original.Checks, "BUSINESS_UNKNOWN")
			case "withdraw":
				first.Decisions[0].Disposition = "withdraw"
				first.Decisions[0].Patch = nil
			case "unresolved":
				first.Decisions[0].Disposition = "unresolved"
				first.Decisions[0].Patch = nil
			case "wrong_evidence":
				original.Draft.Evidence.Quote = "forged"
			case "stale_source_digest":
				s.Digest = "forged-digest"
			case "sdk_replacement":
				for i := range s.Manifest.Files {
					if s.Manifest.Files[i].Path == "go.mod" {
						s.Manifest.Files[i].Data = append(s.Manifest.Files[i].Data, []byte("\nreplace chainmaker.org/chainmaker/contract-sdk-go/v2 => ./unverified-sdk\n")...)
					}
				}
				s = currentSnapshot207(t, s)
			case "bad_unselected_advice":
				v := "调用sdk.Instance.MethodThatDoesNotExist修复。"
				first.Decisions[0].Patch.Suggestion = &v
			}
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			if variant == "canceled" {
				cancel()
			}
			session := &unifiedSession{q: Request{Path: dir}, source: s, r: Report{Quality: &QualityReport{SDK: sdkReference(s)}}}
			before := string(JSON(original))
			out := session.hostSourceRepair(ctx, []CandidateRecord{original}, first, []CandidateRecord{original}, first)
			if len(out) != 1 || string(JSON(out[0])) != before {
				t.Fatal("unsupported repair committed", JSON(out))
			}
			if len(session.r.Quality.Calls) != 0 {
				t.Fatal("unexpected model call")
			}
		})
	}
}
