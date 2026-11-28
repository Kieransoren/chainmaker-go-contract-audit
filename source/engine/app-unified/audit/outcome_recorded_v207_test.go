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

func TestV207Actual206RejectedProposalsAreCheckedWithoutRescoring(t *testing.T) {
	root := os.Getenv("AUDIT_PROJECT_ROOT")
	if root == "" {
		t.Skip("recorded project inputs required")
	}
	cohort := filepath.Join(root, "outputs/quality-v2.0.6-pair")
	for _, tc := range []struct {
		block int
		cid   string
	}{{1, "fac5cb3e00d3"}, {2, "fac5cb3e00d3"}, {1, "49fbe7ef5817"}, {1, "f93f9d8c6568"}} {
		t.Run(fmt.Sprintf("%d-%s", tc.block, tc.cid), func(t *testing.T) {
			var manifest []struct {
				ID    string            `json:"case_id"`
				Path  string            `json:"path"`
				Files map[string]string `json:"files"`
			}
			raw, e := os.ReadFile(filepath.Join(cohort, fmt.Sprintf("block-%02d/public-manifest.json", tc.block)))
			if e != nil || json.Unmarshal(raw, &manifest) != nil {
				t.Fatal(e)
			}
			path := ""
			for _, item := range manifest {
				if item.ID != tc.cid {
					continue
				}
				path = filepath.Join(root, filepath.FromSlash(item.Path))
				for n, h := range item.Files {
					b, err := os.ReadFile(filepath.Join(path, n))
					if err != nil || Hash(b) != h {
						t.Fatal("source pin", n, err)
					}
				}
			}
			if path == "" {
				t.Fatal("source missing")
			}
			var result struct {
				Tasks []struct {
					ID     string `json:"case_id"`
					Report Report `json:"report"`
				} `json:"tasks"`
			}
			raw, e = os.ReadFile(filepath.Join(cohort, fmt.Sprintf("block-%02d/checkpoint/attempt/results.json", tc.block)))
			if e != nil || json.Unmarshal(raw, &result) != nil {
				t.Fatal(e)
			}
			var r *Report
			for i := range result.Tasks {
				if result.Tasks[i].ID == tc.cid {
					r = &result.Tasks[i].Report
				}
			}
			if r == nil || r.Quality.Execution != "PARTIAL" || r.Quality.ReviewRepair == nil || r.Quality.ReviewRepair.Output == nil {
				t.Fatal("expected original partial and repair")
			}
			session := &unifiedSession{q: Request{Path: path}, r: Report{Quality: &QualityReport{}}}
			if err := snapshotStage(context.Background(), session); err != nil {
				t.Fatal(err)
			}
			s := session.source
			if s.Digest != r.SourceDigest {
				t.Fatal("source changed")
			}
			c := r.Quality.Candidates[0]
			out := *r.Quality.ReviewRepair.Output
			updated, err := applyReview(s, []CandidateRecord{c}, out, sdkReference(s))
			if err != nil || len(updated) != 1 {
				t.Fatal(err)
			}
			if updated[0].Disposition != "revise" || len(updated[0].Checks) != 0 {
				t.Fatalf("source-supported actual repair still rejected: %s", JSON(updated))
			}
			if tc.cid == "fac5cb3e00d3" {
				if len(updated[0].RangeAdviceProofs206) != 1 || updated[0].RangeAdviceProofs206[0].Proof.Status != "EQUIVALENT_IN_BOUND_DOMAIN" {
					t.Fatal("actual corrected predicate not passed through tool")
				}
				bindings := updated[0].SDKOutcomeBindings207
				ok := false
				for _, b := range bindings {
					if b.Required && !b.Denied {
						ok = true
					}
				}
				if !ok {
					t.Fatal("actual nil-error prerequisite not bound", bindings)
				}
			}
			if r.Quality.Execution != "PARTIAL" || !strings.Contains(string(JSON(r.Quality.Candidates)), "unresolved") {
				t.Fatal("original result changed")
			}
		})
	}
}
