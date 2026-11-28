package audit

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"testing"
)

func TestV213Actual96DeliveredFieldsPreserveScoresAndBindTwoLiteralErrors(t *testing.T) {
	root := os.Getenv("AUDIT_PROJECT_ROOT")
	if root == "" {
		t.Skip("frozen prospective212 inputs required")
	}
	cohort := filepath.Join(root, "outputs/quality-v2.1.2-live-pair")
	var schedule []struct {
		Arm   string `json:"arm"`
		Round int    `json:"round"`
	}
	raw, e := os.ReadFile(filepath.Join(cohort, "schedule.json"))
	if e != nil || json.Unmarshal(raw, &schedule) != nil {
		t.Fatal(e)
	}
	var manifest []struct {
		ID    string            `json:"case_id"`
		Path  string            `json:"path"`
		Files map[string]string `json:"files"`
	}
	raw, e = os.ReadFile(filepath.Join(cohort, "public-manifest.json"))
	if e != nil || json.Unmarshal(raw, &manifest) != nil {
		t.Fatal(e)
	}
	reports, fields, flagged := 0, 0, 0
	for i, b := range schedule {
		path := filepath.Join(cohort, fmt.Sprintf("block-%02d/checkpoint/attempt/results.json", i))
		raw, e = os.ReadFile(path)
		if e != nil {
			t.Fatal(e)
		}
		originalSHA := Hash(raw)
		var value struct {
			Tasks []struct {
				ID     string `json:"case_id"`
				Report Report `json:"report"`
			} `json:"tasks"`
		}
		if json.Unmarshal(raw, &value) != nil {
			t.Fatal("report")
		}
		for _, task := range value.Tasks {
			sourcePath := ""
			for _, item := range manifest {
				if item.ID == task.ID {
					sourcePath = filepath.Join(root, filepath.FromSlash(item.Path))
					for name, h := range item.Files {
						bytes, e := os.ReadFile(filepath.Join(sourcePath, name))
						if e != nil || Hash(bytes) != h {
							t.Fatal("source pin", name, e)
						}
					}
				}
			}
			s, e := SnapshotDir(sourcePath)
			if e != nil {
				t.Fatal(e)
			}
			s.identityLiterals213 = true
			for _, f := range task.Report.Findings {
				fields++
				w := identityLiteralWitnesses213(s, f)
				bad := task.ID == "246716696411" && ((b.Arm == "baseline" && b.Round == 1) || (b.Arm == "candidate" && b.Round == 2))
				if (len(w) > 0) != bad {
					t.Fatalf("actual field %d %s/%d/%s mismatch=%d want%t", i, b.Arm, b.Round, task.ID, len(w), bad)
				}
				if bad {
					flagged++
					if len(w) != 1 || w[0].SourceDigest != s.Digest || w[0].BusinessPolicyDigest != Hash(JSON(s.Policy)) || w[0].ProposedReference != "7777...7777" || ValidateEvidence(s, w[0].ReadEvidence) != nil {
						t.Fatal("actual error lost source/policy/read binding")
					}
				}
			}
			reports++
		}
		unchanged, e := os.ReadFile(path)
		if e != nil || Hash(unchanged) != originalSHA {
			t.Fatal("original paid report overwritten")
		}
	}
	if reports != 96 || fields != 54 || flagged != 2 {
		t.Fatal("wrong controlled coverage", reports, fields, flagged)
	}
}
