package audit

import (
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
)

// Original191 reports and scores remain immutable. This is a current-policy
// diagnostic against the actually preserved prose, not new provider inference.
func TestV192All32Frozen191ReportsExposeActualContentDefects(t *testing.T) {
	root := os.Getenv("AUDIT_PROJECT_ROOT")
	folder := filepath.Join(root, "outputs", "quality-v1.9.1-returns")
	raw, err := os.ReadFile(filepath.Join(folder, "schedule.json"))
	if os.IsNotExist(err) {
		t.Skip("optional191 records not distributed with core")
	}
	if err != nil {
		t.Fatal(err)
	}
	var schedule []struct {
		Arm   string `json:"arm"`
		Items []struct {
			ID   string `json:"case_id"`
			Path string `json:"path"`
		} `json:"items"`
	}
	if err = json.Unmarshal(raw, &schedule); err != nil {
		t.Fatal(err)
	}
	count := 0
	observed := map[string]bool{}
	for i, b := range schedule {
		raw, err = os.ReadFile(filepath.Join(folder, "block-"+twoDigits188(i), "checkpoint", "attempt", "results.json"))
		if err != nil {
			t.Fatal(err)
		}
		var result struct {
			Tasks []struct {
				ID     string `json:"case_id"`
				Report Report `json:"report"`
			} `json:"tasks"`
		}
		if err = json.Unmarshal(raw, &result); err != nil {
			t.Fatal(err)
		}
		paths := map[string]string{}
		for _, x := range b.Items {
			paths[x.ID] = x.Path
		}
		for _, row := range result.Tasks {
			s, e := SnapshotDir(filepath.Join(root, filepath.FromSlash(paths[row.ID])))
			if e != nil || s.Digest != row.Report.SourceDigest {
				t.Fatal(row.ID, e)
			}
			out := ReviewOutput{Decisions: []ReviewDecision{}}
			originals := []CandidateRecord{}
			for _, c := range row.Report.Quality.Candidates {
				if c.Proposal != nil {
					out.Decisions = append(out.Decisions, *c.Proposal)
				}
				originals = append(originals, CandidateRecord{ID: c.ID, Original: c.Original, Draft: c.Draft, Checks: c.InitialChecks})
			}
			for _, r := range row.Report.Quality.SourceReturns {
				if r.Proposal != nil {
					out.SourceReturnDecisions = append(out.SourceReturnDecisions, *r.Proposal)
				}
			}
			updated, e := applyReview(s, originals, out, sdkReference(s))
			if e != nil {
				t.Fatal(row.ID, e)
			}
			topics, _ := applySourceReturnReview(s, SourceReturnChecks(s), out.SourceReturnDecisions)
			checks := []string{}
			for _, c := range updated {
				checks = append(checks, c.Checks...)
			}
			for _, topic := range topics {
				checks = append(checks, topic.Checks...)
			}
			key := b.Arm + ":" + row.ID
			want := ""
			if b.Arm == "candidate" {
				switch row.ID {
				case "9cde460ecb44":
					want = "SOURCE_INPUT_EQUALITY_EXCEPTION_CONTRADICTED"
				case "3e72d5fcc219":
					want = "ADVICE_DEPENDS_ON_WITHDRAWN_SOURCE_REPAIR"
				case "19560f0d0585":
					want = "SOURCE_ASSIGNMENT_EXPRESSION_MISMATCH"
				case "9aaf1b439063":
					want = "SOURCE_RUNTIME_NONDETERMINISM_NOT_ESTABLISHED"
				}
			}
			if b.Arm == "baseline" && (row.ID == "9cde460ecb44" || row.ID == "2e2cd3a9ae52") {
				want = "SOURCE_RUNTIME_NONDETERMINISM_NOT_ESTABLISHED"
			}
			if want != "" {
				found := false
				for _, code := range checks {
					found = found || code == want
				}
				if !found {
					t.Fatal("actual preserved defect escaped", key, want, checks)
				}
				observed[key] = true
			}
			t.Log(string(JSON(map[string]interface{}{"case_id": row.ID, "arm": b.Arm, "current_checks": checks, "original_execution_unchanged": row.Report.Quality.Execution, "scope": "Diagnostic only, original report/score untouched"})))
			count++
		}
	}
	if count != 32 || len(observed) != 6 {
		t.Fatal(count, observed)
	}
}
