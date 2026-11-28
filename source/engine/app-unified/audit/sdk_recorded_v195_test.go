package audit

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"reflect"
	"testing"
)

// Parsed-proposal diagnostics are NOT new inference or new content scores.
// Every original194 report, request, gate and strict judgment is immutable.
func TestV195Recorded194SourceConditionsAndQuotedCorrections(t *testing.T) {
	root := os.Getenv("AUDIT_PROJECT_ROOT")
	folder := filepath.Join(root, "outputs/quality-v1.9.4-sdkpaths")
	raw, e := os.ReadFile(filepath.Join(folder, "schedule.json"))
	if os.IsNotExist(e) {
		t.Skip("optional original194 records absent")
	}
	if e != nil {
		t.Fatal(e)
	}
	var schedule []struct {
		Arm   string `json:"arm"`
		Items []struct {
			ID   string `json:"case_id"`
			Path string `json:"path"`
		} `json:"items"`
	}
	if e = json.Unmarshal(raw, &schedule); e != nil {
		t.Fatal(e)
	}
	checked := 0
	observed := map[string]bool{}
	for i, block := range schedule {
		raw, e = os.ReadFile(filepath.Join(folder, "block-"+twoDigits188(i), "checkpoint/attempt/results.json"))
		if e != nil {
			t.Fatal(e)
		}
		var result struct {
			Tasks []struct {
				ID     string `json:"case_id"`
				Report Report `json:"report"`
			} `json:"tasks"`
		}
		if e = json.Unmarshal(raw, &result); e != nil {
			t.Fatal(e)
		}
		paths := map[string]string{}
		for _, item := range block.Items {
			paths[item.ID] = item.Path
		}
		for _, task := range result.Tasks {
			session := &unifiedSession{q: Request{Path: filepath.Join(root, filepath.FromSlash(paths[task.ID]))}, r: Report{Quality: &QualityReport{}}}
			if e = snapshotStage(context.Background(), session); e != nil {
				t.Fatal(e)
			}
			s := session.source
			if s.Digest != task.Report.SourceDigest {
				t.Fatal("source changed", task.ID)
			}
			out := ReviewOutput{Decisions: []ReviewDecision{}}
			for _, c := range task.Report.Quality.Candidates {
				if c.Proposal == nil {
					t.Fatal("missing stored proposal", task.ID)
				}
				out.Decisions = append(out.Decisions, *c.Proposal)
			}
			before := JSON(task.Report)
			got, e := applyReview(s, task.Report.Quality.Candidates, out, sdkReference(s))
			if e != nil {
				t.Fatal(task.ID, e)
			}
			if !reflect.DeepEqual(before, JSON(task.Report)) {
				t.Fatal("diagnostic changed original report", task.ID)
			}
			for _, c := range got {
				if c.SDKPreconditionBinding != nil {
					b := c.SDKPreconditionBinding
					if b.Actor != "HOST_SOURCE_VERIFIER" || b.SourceDigest != s.Digest || b.ModelText != patchFinding(c.Draft, c.Proposal.Patch).Preconditions {
						t.Fatal("model/host attribution lost", task.ID, c)
					}
				}
				key := block.Arm + ":" + task.ID
				switch key {
				case "candidate:3bc976b80955":
					if c.SDKPreconditionBinding == nil || !reflect.DeepEqual(c.SDKPreconditionBinding.RequiredNilErrors, []string{"sdk_2"}) {
						t.Fatal("recorded OR read condition left unbound", c)
					}
					observed[key] = true
				case "candidate:fccb293a5d78":
					if c.SDKPreconditionBinding == nil || !reflect.DeepEqual(c.SDKPreconditionBinding.RequiredNilErrors, []string{"sdk_2", "sdk_3"}) || len(c.SDKPreconditionBinding.OtherGuards) != 1 {
						t.Fatal("recorded dropped-read conditions incomplete", c)
					}
					observed[key] = true
				case "candidate:52cc72888d23":
					for _, check := range c.Checks {
						if check == "STATE_SUCCESS_PRECONDITION_READ_UNSPECIFIED" || check == "STATE_SUCCESS_REASON_READ_UNSPECIFIED" {
							t.Fatal("explicit nil error still falsely rejected", c)
						}
					}
					observed[key] = true
				case "baseline:a16c88b00bd5", "baseline:20d35fcfd8d1":
					for _, check := range c.Checks {
						if check == "WRITE_ERROR_CHECK_LOCATION_CONTRADICTS_SOURCE" {
							t.Fatal("recorded attributed correction still falsely rejected", key, c)
						}
					}
					observed[key] = true
				}
			}
			checked++
		}
	}
	if checked != 32 || len(observed) != 5 {
		t.Fatal("recorded diagnostic coverage", checked, observed)
	}
}
