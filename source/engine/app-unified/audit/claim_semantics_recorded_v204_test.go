package audit

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
)

func recordedReport204(t *testing.T, block, id, expectedVersion string) (string, Report) {
	t.Helper()
	root := os.Getenv("AUDIT_PROJECT_ROOT")
	if root == "" {
		t.Skip("requires immutable203 source/report fixtures")
	}
	folder := filepath.Join(root, "outputs/quality-v2.0.3-identity", block)
	raw, e := os.ReadFile(filepath.Join(folder, "public-manifest.json"))
	if e != nil {
		t.Fatal(e)
	}
	var manifest []struct {
		ID    string            `json:"case_id"`
		Path  string            `json:"path"`
		Files map[string]string `json:"files"`
	}
	if json.Unmarshal(raw, &manifest) != nil {
		t.Fatal("manifest")
	}
	path := ""
	for _, item := range manifest {
		if item.ID != id {
			continue
		}
		path = filepath.Join(root, filepath.FromSlash(item.Path))
		for n, h := range item.Files {
			data, e := os.ReadFile(filepath.Join(path, filepath.FromSlash(n)))
			if e != nil || Hash(data) != h {
				t.Fatal("source pin", n, e)
			}
		}
	}
	if path == "" {
		t.Fatal("required fixture missing", id)
	}
	raw, e = os.ReadFile(filepath.Join(folder, "checkpoint/attempt/results.json"))
	if e != nil {
		t.Fatal(e)
	}
	var tape struct {
		Tasks []struct {
			ID     string `json:"case_id"`
			Report Report `json:"report"`
		} `json:"tasks"`
	}
	if json.Unmarshal(raw, &tape) != nil {
		t.Fatal("recorded report")
	}
	for _, row := range tape.Tasks {
		if row.ID == id {
			s, e := SnapshotDir(path)
			if e != nil || s.Digest != row.Report.SourceDigest || row.Report.Quality == nil || row.Report.Quality.Version != expectedVersion {
				t.Fatal("not the original pinned cohort source/report", expectedVersion, e)
			}
			return path, row.Report
		}
	}
	t.Fatal("required report absent", id)
	return "", Report{}
}

func TestV204Actual203FalseRejectionWithdrawsWithoutASecondRequest(t *testing.T) {
	path, original := recordedReport204(t, "block-02", "73c99885fb17", "unified-audit-v2.0.3")
	before := string(JSON(original))
	if original.Quality.Execution != "PARTIAL" || len(original.Quality.Calls) != 3 {
		t.Fatal("not the actual failed203 case")
	}
	for _, legacy := range []bool{true, false} {
		index := 0
		caller := func(_ context.Context, _ ModelConfig, _ string, _, out interface{}) (Usage, error) {
			if index >= len(original.Quality.Calls) {
				t.Fatal("extra correction")
			}
			call := original.Quality.Calls[index]
			index++
			if call.Error != "" || json.Unmarshal([]byte(call.RawOutput), out) != nil {
				t.Fatal("invalid original parsed reply")
			}
			return call.Usage, nil
		}
		r, e := runUnified(context.Background(), Store{Root: t.TempDir()}, Request{Path: path, Project: "actual203-negation", Mode: "audit", Model: qualityTestConfig(), LegacyClaimSemanticsForEvaluation: legacy}, caller)
		if e != nil || r.Gate != "REVIEW_REQUIRED" || r.Quality.Semantics != "UNREVIEWED" || r.Quality.FixVerification != "NOT_TESTED" {
			t.Fatal(e, r.Diagnostics)
		}
		if legacy {
			if index != 3 || r.Quality.Execution != "PARTIAL" || len(r.Findings) != 1 {
				t.Fatal("original203 failure not reproduced", index, r.Diagnostics)
			}
		} else {
			if index != 2 || r.Quality.Execution != "COMPLETE" || len(r.Findings) != 0 || r.Quality.ReviewRepair != nil {
				t.Fatal("correct sequential withdrawal still rejected", index, r.Diagnostics)
			}
		}
	}
	if string(JSON(original)) != before {
		t.Fatal("original failure overwritten")
	}
}

func TestV204Actual203NumericProseBindsItsOriginalFailedFields(t *testing.T) {
	for _, tc := range []struct{ block, check, version string }{{"block-01", "NATIVE_SIGNED_DIRECTION_COUNTEREXAMPLE", "unified-audit-v2.0.3"}, {"block-03", "NATIVE_ZERO_SUM_COUNTEREXAMPLE", "unified-audit-v2.0.2"}} {
		path, original := recordedReport204(t, tc.block, "f93f9d8c6568", tc.version)
		s, e := SnapshotDir(path)
		if e != nil {
			t.Fatal(e)
		}
		a := SourceNativeStages196(s)
		s.nativeStages196, s.claimEvidence203, s.claimSemantics204 = &a, true, true
		if len(original.Quality.Candidates) != 1 {
			t.Fatal("unexpected actual candidates")
		}
		c := original.Quality.Candidates[0]
		if !hasExplanationCheck189(reviewBoundFieldFailures(s, c.Draft, c.Basis), tc.check) {
			t.Fatal("actual accepted wrong prose not found", tc)
		}
		plan := buildRepairFieldPlan(s, c)
		if len(plan.NativeClaimEvidence203) == 0 {
			t.Fatal("no actual-field counterevidence")
		}
		found := false
		for _, field := range plan.RequiredPatchFields {
			found = found || field == "reason"
		}
		if !found {
			t.Fatal("the original reason is required, not only its basis", plan)
		}
	}
}
