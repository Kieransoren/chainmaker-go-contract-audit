package audit

import (
	"encoding/json"
	"os"
	"path/filepath"
	"reflect"
	"sort"
	"testing"
)

// This checks actual preserved final prose, not a new model call or patch run.
func TestV188All24FrozenReportsBindAdviceToActualSourceParameters(t *testing.T) {
	root := os.Getenv("AUDIT_PROJECT_ROOT")
	folder := filepath.Join(root, "outputs", "quality-v1.8.7-returns")
	raw, err := os.ReadFile(filepath.Join(folder, "schedule.json"))
	if os.IsNotExist(err) {
		t.Skip("optional historical v187 reports not distributed with core")
	}
	if err != nil {
		t.Fatal(err)
	}
	type item struct {
		ID   string `json:"case_id"`
		Path string `json:"path"`
	}
	var blocks []struct {
		Arm   string `json:"arm"`
		Items []item `json:"items"`
	}
	if err = json.Unmarshal(raw, &blocks); err != nil {
		t.Fatal(err)
	}
	badFinal, badTopic := []string{}, []string{}
	count := 0
	for i, b := range blocks {
		var result struct {
			Tasks []struct {
				ID     string `json:"case_id"`
				Report Report `json:"report"`
			} `json:"tasks"`
		}
		// The block count is fixed by the pre-inference schedule, not chosen by score.
		name := filepath.Join(folder, "block-"+twoDigits188(i), "checkpoint", "attempt", "results.json")
		body, e := os.ReadFile(name)
		if e != nil {
			t.Fatal(e)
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
			flows := SourceResponsePayloadFlows(s)
			if len(flows) != 1 {
				t.Fatal(row.ID, flows)
			}
			invalid := false
			for _, f := range row.Report.Findings {
				invalid = invalid || len(helperSuccessExampleFailures188(flows[0], f.Suggestion)) > 0
			}
			if invalid {
				badFinal = append(badFinal, b.Arm+":"+row.ID)
			}
			for _, topic := range row.Report.Quality.SourceReturns {
				if topic.Proposal != nil && len(helperSuccessExampleFailures188(flows[0], topic.Proposal.Suggestion)) > 0 {
					badTopic = append(badTopic, b.Arm+":"+row.ID)
				}
			}
			count++
		}
	}
	sort.Strings(badFinal)
	sort.Strings(badTopic)
	if count != 24 || !reflect.DeepEqual(badFinal, []string{"baseline:9cde460ecb44", "candidate:5e5c85832dce"}) || !reflect.DeepEqual(badTopic, []string{"candidate:5e5c85832dce"}) {
		t.Fatal(count, badFinal, badTopic)
	}
	t.Log("24 original reports read against pinned source; two final advice examples and one topic example require scope correction. No model/SDK execution or score replacement.")
}

func twoDigits188(i int) string { return string([]byte{'0' + byte(i/10), '0' + byte(i%10)}) }
