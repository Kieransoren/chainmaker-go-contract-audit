package audit

import (
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
)

// Original reports retain their original scores. This is a separate diagnostic
// of actual prose, including no-findings withdrawal bases, against pinned source.
func TestV189All24Frozen188ReportsAreCheckedWithoutRewritingScores(t *testing.T) {
	root := os.Getenv("AUDIT_PROJECT_ROOT")
	folder := filepath.Join(root, "outputs", "quality-v1.8.8-returns")
	raw, err := os.ReadFile(filepath.Join(folder, "schedule.json"))
	if os.IsNotExist(err) {
		t.Skip("optional historical188 evidence not distributed with core")
	}
	if err != nil {
		t.Fatal(err)
	}
	var blocks []struct {
		Arm   string `json:"arm"`
		Items []struct {
			ID   string `json:"case_id"`
			Path string `json:"path"`
		} `json:"items"`
	}
	if err = json.Unmarshal(raw, &blocks); err != nil {
		t.Fatal(err)
	}
	detected := map[string]map[string]bool{}
	count := 0
	for i, b := range blocks {
		body, e := os.ReadFile(filepath.Join(folder, "block-"+twoDigits188(i), "checkpoint", "attempt", "results.json"))
		if e != nil {
			t.Fatal(e)
		}
		var result struct {
			Tasks []struct {
				ID     string `json:"case_id"`
				Report Report `json:"report"`
			} `json:"tasks"`
		}
		if e = json.Unmarshal(body, &result); e != nil {
			t.Fatal(e)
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
			s.stringSequencesEnabled = true
			s.decisionProofs = buildDecisionProofs(s)
			failures := []RepairFieldFailure{}
			for _, f := range row.Report.Findings {
				failures = append(failures, responseExplanationFieldFailures189(s, f, "")...)
			}
			for _, c := range row.Report.Quality.Candidates {
				failures = append(failures, responseExplanationFieldFailures189(s, c.Draft, c.Basis)...)
			}
			key := b.Arm + ":" + row.ID
			detected[key] = map[string]bool{}
			for _, f := range failures {
				detected[key][f.Check] = true
			}
			count++
			if len(failures) > 0 {
				t.Log(key, detected[key])
			}
		}
	}
	if count != 24 {
		t.Fatal("incomplete diagnostic", count)
	}
	for _, cid := range []string{"9cde460ecb44", "2e2cd3a9ae52", "5e5c85832dce"} {
		if !detected["candidate:"+cid]["SOURCE_STATEMENT_ORDER_CONTRADICTED"] {
			t.Errorf("actual prior order error missed: %s", cid)
		}
	}
	if !detected["candidate:0fe4f040a9c4"]["SOURCE_GLOBAL_MEMORY_LIFETIME_UNVERIFIED"] {
		t.Fatal("actual no-findings withdrawal basis escaped")
	}
}
