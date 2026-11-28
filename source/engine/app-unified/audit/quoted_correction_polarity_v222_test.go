package audit

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
)

// Exercise negation through each real review path, rather than only checking
// the shared recognizer's return value.
func TestV222RecordedCorrectionPolarityAcrossGates(t *testing.T) {
	raw, err := os.ReadFile(filepath.Join("testdata", "v222", "quoted_corrections.json"))
	if err != nil {
		t.Fatal(err)
	}
	var cases []struct {
		ID     string `json:"case_id"`
		Digest string `json:"source_digest"`
		Files  map[string]struct {
			SHA   string `json:"sha256"`
			Bytes []byte `json:"bytes"`
		} `json:"source_files"`
		Candidate CandidateRecord `json:"candidate"`
		Review    ReviewOutput    `json:"review"`
		Check     string          `json:"target_check"`
	}
	if err := json.Unmarshal(raw, &cases); err != nil {
		t.Fatal(err)
	}
	criticism := map[string]string{
		"b49924a0a46b": `原建议中“保留writeEntry中PutState的错误检查”表述不准确。`,
		"d9a771e576e0": `原reason中“PutState失败时没有应用”的表述超出了源码可证范围。`,
		"970ce3faed08": `原reason称“amtTrans为负时fromBal>=amtTrans恒成立”不成立。`,
		"f93f9d8c6568": `原reason中“A1=A0+1”的表述在A0==MaxInt的回绕分支不成立。`,
	}
	if len(cases) != len(criticism) {
		t.Fatal("case coverage")
	}
	for _, tc := range cases {
		t.Run(tc.ID, func(t *testing.T) {
			dir := t.TempDir()
			for n, f := range tc.Files {
				if Hash(f.Bytes) != f.SHA {
					t.Fatal("source pin", n)
				}
				if err := AtomicWrite(filepath.Join(dir, n), f.Bytes); err != nil {
					t.Fatal(err)
				}
			}
			session := &unifiedSession{q: Request{Path: dir}, r: Report{Quality: &QualityReport{}}}
			if err := snapshotStage(context.Background(), session); err != nil {
				t.Fatal(err)
			}
			s := session.source
			if s.Digest != tc.Digest {
				t.Fatal("source digest")
			}
			for _, c := range []struct {
				name, prefix string
				blocked      bool
			}{
				{"criticized", "", false}, {"denied", "不能说", true}, {"double_negation", "并非不能说", false}, {"triple_negation", "并非不是不能说", true},
			} {
				t.Run(c.name, func(t *testing.T) {
					out := tc.Review
					out.Decisions = append([]ReviewDecision{}, tc.Review.Decisions...)
					out.Decisions[0].Basis = c.prefix + criticism[tc.ID]
					updated, err := applyReview(s, []CandidateRecord{tc.Candidate}, out, sdkReference(s))
					if err != nil || len(updated) != 1 {
						t.Fatal(err)
					}
					found := false
					for _, x := range updated[0].Checks {
						found = found || x == tc.Check
					}
					if found != c.blocked {
						t.Fatalf("blocked=%t want%t: %v", found, c.blocked, updated[0].Checks)
					}
				})
			}
		})
	}
}
