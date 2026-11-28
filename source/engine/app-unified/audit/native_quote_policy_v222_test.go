package audit

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
)

func TestV222NativeQuotedCorrectionPolicyBoundary(t *testing.T) {
	raw, e := os.ReadFile(filepath.Join("testdata", "v222", "quoted_corrections.json"))
	if e != nil {
		t.Fatal(e)
	}
	var rows []struct {
		ID     string `json:"case_id"`
		Digest string `json:"source_digest"`
		Files  map[string]struct {
			SHA   string `json:"sha256"`
			Bytes []byte `json:"bytes"`
		} `json:"source_files"`
		Candidate CandidateRecord `json:"candidate"`
		Review    ReviewOutput    `json:"review"`
		Check     string          `json:"target_check"`
		BasisSHA  string          `json:"basis_sha256"`
	}
	if json.Unmarshal(raw, &rows) != nil {
		t.Fatal("fixture")
	}
	for _, row := range rows {
		if row.ID != "f93f9d8c6568" {
			continue
		}
		dir := t.TempDir()
		for n, f := range row.Files {
			if Hash(f.Bytes) != f.SHA {
				t.Fatal("source pin")
			}
			if e := AtomicWrite(filepath.Join(dir, n), f.Bytes); e != nil {
				t.Fatal(e)
			}
		}
		u := &unifiedSession{q: Request{Path: dir}, r: Report{Quality: &QualityReport{}}}
		if e := snapshotStage(context.Background(), u); e != nil {
			t.Fatal(e)
		}
		if u.source.Digest != row.Digest || len(row.Review.Decisions) != 1 || Hash([]byte(row.Review.Decisions[0].Basis)) != row.BasisSHA {
			t.Fatal("recorded source/text binding")
		}
		for _, modern := range []bool{false, true} {
			name := "historical_policy_keeps_original_obligation"
			if modern {
				name = "current_policy_accepts_recorded_criticism"
			}
			t.Run(name, func(t *testing.T) {
				s := u.source
				s.sdkPaths222 = modern
				out, e := applyReview(s, []CandidateRecord{row.Candidate}, row.Review, sdkReference(s))
				if e != nil || len(out) != 1 {
					t.Fatal(e)
				}
				found := false
				for _, check := range out[0].Checks {
					found = found || check == row.Check
				}
				if found == modern {
					t.Fatalf("check%t modern%t %v", found, modern, out[0].Checks)
				}
			})
		}
		return
	}
	t.Fatal("known recorded correction missing")
}
