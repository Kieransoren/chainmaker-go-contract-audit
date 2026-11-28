package audit

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestNumericMachineRejectionRecomputesAllQuotedFields(t *testing.T) {
	s, f, _ := numericFactFixture(t, "int8", true)
	for _, tc := range []struct {
		text  string
		valid bool
	}{
		{"如 346 的 converted=90 但 passes_parse_and_range_guards=false，属于被范围检查拒绝的输入，不是绕过。", true},
		{"如 346 的 parse_succeeds=true converted=90 passes_guards=false，不是绕过。", true},
		{"如 346 的 converted=129 passes_guards=false，不是绕过。", false},
		{"如 346 的 parse_succeeds=false passes_guards=false，不是绕过。", false},
		{"如 346 的 passes_guards=true，可以通过。", false},
		{"如 346 的 passes_guards=false passes_guards=true，可以通过。", false},
		{"如 346 的 passes_guards=false，但仍可绕过。", false},
		{"如 1 的 passes_guards=false，不是绕过。", false},
	} {
		t.Run(tc.text, func(t *testing.T) {
			f.Reason = tc.text
			checks := factualChecks(s, f)
			if (len(checks) == 0) != tc.valid {
				t.Fatal(tc, checks)
			}
		})
	}
	legacy := s
	legacy.legacyHostValidation = true
	f.Reason = "如 346 的 converted=90 但 passes_parse_and_range_guards=false，属于被范围检查拒绝的输入，不是绕过。"
	if !strings.Contains(strings.Join(factualChecks(legacy, f), ","), "NUMERIC_TRIGGER_EXAMPLE_REJECTED:346") {
		t.Fatal("legacy rejection changed")
	}
	unsafe, uf, _ := numericFactFixture(t, "int8", false)
	uf.Reason = "如 257 的 converted=1 passes_guards=false，不是绕过。"
	if !strings.Contains(strings.Join(factualChecks(unsafe, uf), ","), "NUMERIC_MACHINE_GUARD_FLAG_MISMATCH:257") {
		t.Fatal("false rejection claim hid a real bypass")
	}
}

func TestSignedWidthsAreNotInputValueMappings(t *testing.T) {
	s, f, _ := numericFactFixture(t, "int8", false)
	for _, tc := range []struct {
		text  string
		valid bool
	}{
		{"执行有符号 64→8 位收窄。", true},
		{"位宽64 -> 8位转换。", true},
		{"执行有符号 63→8 位收窄。", false},
		{"执行有符号 64→16 位收窄。", false},
		{"int8(64)→8。", false},
		{"64→8。", false},
	} {
		t.Run(tc.text, func(t *testing.T) {
			f.Reason = tc.text
			if (len(factualChecks(s, f)) == 0) != tc.valid {
				t.Fatal(tc, factualChecks(s, f))
			}
		})
	}
}

func referenceRecords() []CandidateRecord {
	return []CandidateRecord{{ID: "candidate-0001", Draft: Finding{ID: "finding-a"}}, {ID: "candidate-0002", Draft: Finding{ID: "finding-b"}}}
}

func TestReferenceBindingIsExactScopedAndPreservesTheOriginal(t *testing.T) {
	s := Snapshot{Digest: "source-policy-pin"}
	records := referenceRecords()
	out := ReviewOutput{Decisions: []ReviewDecision{{ID: "finding-b", Disposition: "accept", Basis: "B"}, {ID: "candidate-0001", Disposition: "accept", Basis: "A"}}}
	raw := string(JSON(out))
	bound, w := resolveReviewReferences(s, records, out, "candidate_review")
	if string(JSON(out)) != raw || bound.Decisions[0].ID != "candidate-0002" || len(w) != 1 || w["candidate-0002"].SourceDigest != s.Digest || w["candidate-0002"].ModelID != "finding-b" {
		t.Fatal(bound, w)
	}
	s.legacyHostValidation = true
	bound, w = resolveReviewReferences(s, records, out, "candidate_review")
	if string(JSON(bound)) != raw || len(w) != 0 {
		t.Fatal("legacy identity gate changed")
	}
}

func TestReferenceBindingRejectsUnknownAmbiguousAndDuplicateTargetsAtomically(t *testing.T) {
	for _, tc := range []struct {
		name      string
		ids       []string
		ambiguous bool
	}{
		{"unknown", []string{"finding-a", "unknown"}, false},
		{"duplicate-target", []string{"finding-a", "candidate-0001"}, false},
		{"duplicate-alias", []string{"finding-a", "finding-a"}, false},
		{"ambiguous", []string{"finding-a", "candidate-0002"}, true},
		{"incomplete", []string{"finding-a"}, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			rs := referenceRecords()
			if tc.ambiguous {
				rs[1].Draft.ID = "finding-a"
			}
			out := ReviewOutput{Decisions: []ReviewDecision{}}
			for _, id := range tc.ids {
				out.Decisions = append(out.Decisions, ReviewDecision{ID: id})
			}
			before := string(JSON(out))
			bound, w := resolveReviewReferences(Snapshot{Digest: "pin"}, rs, out, "candidate_review")
			if string(JSON(bound)) != before || len(w) != 0 {
				t.Fatal("partial or guessed mapping", bound, w)
			}
		})
	}
}

func TestBoundReferenceDoesNotBypassTheDecisionSchema(t *testing.T) {
	s := Snapshot{Digest: "pin"}
	rs := referenceRecords()[:1]
	out := ReviewOutput{Decisions: []ReviewDecision{{ID: "finding-a", Disposition: "accept", Basis: "basis", Patch: &ReviewPatch{}}}}
	if _, err := applyReviewConfigured(s, rs, out, SDKReference{}, false); err == nil || err.Error() != "REVIEW_UNEXPECTED_PATCH" {
		t.Fatal("identifier binding bypassed schema", err)
	}
}

func TestReferenceBindingSurvivesSelectedRepairAndPreservesBothRawResponses(t *testing.T) {
	s, original, first, _, good := repairFixture(t)
	if original[0].Draft.ID == "" {
		original[0].Draft.ID = "finding-first"
	}
	second := Finding{ID: "finding-second", Category: "CM-G04", Evidence: original[0].Draft.Evidence, Reason: "source candidate", Preconditions: "conditional", Suggestion: "inspect"}
	original = append(original, CandidateRecord{ID: "candidate-0002", Original: second, Draft: second})
	first.Decisions = append(first.Decisions, ReviewDecision{ID: second.ID, Disposition: "withdraw", Basis: "No discarded call is established for this separate candidate."})
	checked, err := applyReview(s.source, original, first, s.r.Quality.SDK)
	if err != nil || checked[1].Disposition != "withdraw" {
		t.Fatal(err, checked)
	}
	s.caller = func(_ context.Context, _ ModelConfig, _ string, _, out interface{}) (Usage, error) {
		good.ID = original[0].Draft.ID
		out.(*ReviewOutput).Decisions = []ReviewDecision{good}
		return Usage{Requests: 1, CostKnownUSD: true, InputTokens: 10, OutputTokens: 10}, nil
	}
	u, err := s.repairReview(context.Background(), original, first, checked, nil)
	trace := s.r.Quality.ReviewRepair
	if err != nil || trace == nil || trace.Status != "PASSED_HOST_CHECKS_REVIEW_REQUIRED" || u[1].ReferenceBinding == nil || u[1].ReferenceBinding.ModelID != second.ID || u[0].ReferenceBinding == nil || u[0].ReferenceBinding.Stage != "candidate_review_repair" || trace.InitialOutput.Decisions[1].ID != second.ID || trace.Output.Decisions[0].ID != original[0].Draft.ID {
		t.Fatal(err, u, trace)
	}
}

func TestRecordedV172HostValidationRecoversOnlyTheTwoKnownRejections(t *testing.T) {
	root := os.Getenv("AUDIT_PROJECT_ROOT")
	paths, _ := filepath.Glob(filepath.Join(root, "outputs/quality-v1.7.2-mixed/block-0[03]/checkpoint/attempt/store/*/*/report.json"))
	if root == "" || len(paths) == 0 {
		t.Skip("preserved v172 experiment not included")
	}
	if len(paths) != 14 {
		t.Fatal("incomplete preserved candidate arm", len(paths))
	}
	changed := 0
	reviewed := 0
	for _, path := range paths {
		var report Report
		raw, err := os.ReadFile(path)
		if err != nil || json.Unmarshal(raw, &report) != nil {
			t.Fatal(err, path)
		}
		s, err := SnapshotDir(filepath.Join(filepath.Dir(path), "source"))
		if err != nil || s.Digest != report.SourceDigest {
			t.Fatal("source pin mismatch", err, path)
		}
		var out *ReviewOutput
		for _, call := range report.Quality.Calls {
			if call.Stage == "candidate_review" {
				var v ReviewOutput
				if call.Error != "" || json.Unmarshal([]byte(call.RawOutput), &v) != nil {
					t.Fatal("invalid old response", path)
				}
				out = &v
			}
		}
		if out == nil || len(report.Quality.Candidates) == 0 {
			continue
		}
		if tr := report.Quality.ReviewRepair; tr != nil && tr.Status == "PASSED_HOST_CHECKS_REVIEW_REQUIRED" {
			for _, d := range tr.Output.Decisions {
				for i := range out.Decisions {
					if out.Decisions[i].ID == d.ID {
						out.Decisions[i] = d
					}
				}
			}
		}
		before := string(JSON(out))
		legacy := s
		s.legacySemanticBounds = true // Isolate the historical v172/v173 host-validation delta.
		legacy.legacySemanticBounds = true
		legacy.legacyHostValidation = true
		old, oldErr := applyReview(legacy, report.Quality.Candidates, *out, sdkReference(legacy))
		next, err := applyReview(s, report.Quality.Candidates, *out, sdkReference(s))
		if err != nil {
			t.Fatal("new reference gate failed", path, err)
		}
		if string(JSON(out)) != before {
			t.Fatal("raw proposal mutated", path)
		}
		reviewed++
		for i, c := range next {
			if c.Disposition == "unresolved" || len(c.Checks) > 0 {
				t.Fatal("still unresolved", path, c)
			}
			if oldErr != nil || old[i].Disposition != c.Disposition {
				cid := filepath.Base(filepath.Dir(filepath.Dir(path)))
				if cid != "a6bdf86afbfd" && cid != "f112e1bbaa53" {
					t.Fatal("unexpected gate change", cid, c)
				}
				changed++
			}
		}
	}
	if changed != 2 || reviewed != 10 {
		t.Fatal("gate replay denominator changed", changed, reviewed)
	}
	t.Log("14 pinned reports, 10 ordinary review outputs, exactly 2 host admission repairs, no inference or content approval")
}
