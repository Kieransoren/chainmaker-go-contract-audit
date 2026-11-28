package audit

import (
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
)

func TestV205ActualRecordedDeliveryFieldsAreCheckedIndependently(t *testing.T) {
	root := os.Getenv("AUDIT_PROJECT_ROOT")
	if root == "" {
		t.Skip("recorded project fixture required")
	}
	for _, tc := range []struct {
		path, caseID string
		order        bool
	}{
		{"outputs/quality-v2.0.4-broader/block-09/checkpoint/attempt/requests/18-fac5cb3e00d3.json", "fac5cb3e00d3", false},
		{"outputs/quality-v2.0.4-broader/block-11/checkpoint/attempt/requests/08-49fbe7ef5817.json", "49fbe7ef5817", true},
	} {
		t.Run(tc.caseID, func(t *testing.T) {
			raw, err := os.ReadFile(filepath.Join(root, filepath.FromSlash(tc.path)))
			if err != nil {
				t.Fatal(err)
			}
			var body struct {
				Messages []struct {
					Content string `json:"content"`
				} `json:"messages"`
			}
			if json.Unmarshal(raw, &body) != nil || len(body.Messages) != 2 {
				t.Fatal("recorded request shape")
			}
			var input struct {
				Files []struct {
					Path   string `json:"path"`
					Source string `json:"source"`
				} `json:"files"`
				Candidates []struct {
					Finding Finding `json:"finding"`
				} `json:"candidates"`
			}
			if json.Unmarshal([]byte(body.Messages[1].Content), &input) != nil || len(input.Candidates) != 1 {
				t.Fatal("recorded source/candidate shape")
			}
			dir := t.TempDir()
			// Provider messages contain complete Go files, while the pinned SDK
			// declaration and policy live in the full public source manifest.
			block := filepath.Dir(filepath.Dir(filepath.Dir(filepath.Dir(tc.path))))
			manifestRaw, err := os.ReadFile(filepath.Join(root, block, "public-manifest.json"))
			if err != nil {
				t.Fatal(err)
			}
			var manifest []struct {
				ID    string            `json:"case_id"`
				Path  string            `json:"path"`
				Files map[string]string `json:"files"`
			}
			if json.Unmarshal(manifestRaw, &manifest) != nil {
				t.Fatal("recorded public manifest")
			}
			matched := false
			for _, item := range manifest {
				if item.ID != tc.caseID {
					continue
				}
				matched = true
				for name, want := range item.Files {
					if !SafeRelative(name) || !SafeRelative(item.Path) {
						t.Fatal("invalid pinned path")
					}
					data, e := os.ReadFile(filepath.Join(root, filepath.FromSlash(item.Path), filepath.FromSlash(name)))
					if e != nil || Hash(data) != want {
						t.Fatal("recorded source pin", name, e)
					}
					p := filepath.Join(dir, filepath.FromSlash(name))
					if os.MkdirAll(filepath.Dir(p), 0700) != nil || os.WriteFile(p, data, 0600) != nil {
						t.Fatal("pinned source materialization")
					}
				}
			}
			if !matched {
				t.Fatal("recorded source missing")
			}
			for _, file := range input.Files {
				if !SafeRelative(file.Path) {
					t.Fatal("invalid recorded path")
				}
				p := filepath.Join(dir, filepath.FromSlash(file.Path))
				data, e := os.ReadFile(p)
				if e != nil || string(data) != file.Source {
					t.Fatal("provider source differs from pinned full source", file.Path, e)
				}
			}
			s, err := SnapshotDir(dir)
			if err != nil {
				t.Fatal(err)
			}
			s.stringSequencesEnabled = true
			s.contentPolarity205 = true
			finding := input.Candidates[0].Finding
			if tc.order {
				if !hasExplanationCheck189(reviewBoundFieldFailures(s, finding, "结构化结论：赋值在写入前。"), "SOURCE_STATEMENT_ORDER_CONTRADICTED") {
					t.Fatalf("actual wrong reason passed: flows=%s events=%s failures=%s", JSON(SourceResponsePayloadFlows(s)), JSON(SourceResponseEvents(s)), JSON(reviewBoundFieldFailures(s, finding, "结构化结论：赋值在写入前。")))
				}
				finding.Reason = `record先构造value:=previousReceipt+"|"+raw，然后previousReceipt=raw，最后调用persist(value)。`
				if hasExplanationCheck189(reviewBoundFieldFailures(s, finding, ""), "SOURCE_STATEMENT_ORDER_CONTRADICTED") {
					t.Fatal("corrected actual reason rejected")
				}
			} else {
				if got := factualChecks(s, finding); len(got) != 0 {
					t.Fatal("actual supported negative list rejected", got)
				}
			}
		})
	}
}
