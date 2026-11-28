package audit

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestV222RecordedEffectiveDifference(t *testing.T) {
	raw, err := os.ReadFile(filepath.Join("testdata", "v222", "effective_difference.json"))
	if err != nil {
		t.Fatal(err)
	}
	var cases []struct {
		Arm    string `json:"arm"`
		Digest string `json:"source_digest"`
		Files  map[string]struct {
			SHA   string `json:"sha256"`
			Bytes []byte `json:"bytes"`
		} `json:"source_files"`
		Candidate CandidateRecord `json:"candidate"`
		Review    ReviewOutput    `json:"review"`
		BasisSHA  string          `json:"basis_sha256"`
	}
	if json.Unmarshal(raw, &cases) != nil || len(cases) != 2 {
		t.Fatal("fixture coverage")
	}
	for _, tc := range cases {
		t.Run(tc.Arm, func(t *testing.T) {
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
			if s.Digest != tc.Digest || len(tc.Review.Decisions) != 1 || Hash([]byte(tc.Review.Decisions[0].Basis)) != tc.BasisSHA {
				t.Fatal("source/review pin")
			}
			if len(environmentNormalizationWitnesses216(s, tc.Candidate.Draft, "")) != 1 {
				t.Fatal("original insufficient condition no longer blocked")
			}
			f := patchFinding(tc.Candidate.Draft, tc.Review.Decisions[0].Patch)
			if got := environmentNormalizationWitnesses216(s, f, tc.Review.Decisions[0].Basis); len(got) != 0 {
				t.Fatalf("recorded effective condition falsely rejected: %s", JSON(got))
			}
			updated, err := applyReview(s, []CandidateRecord{tc.Candidate}, tc.Review, sdkReference(s))
			if err != nil || len(updated) != 1 {
				t.Fatal(err)
			}
			for _, c := range updated[0].Checks {
				if c == "SOURCE_ENV_EFFECTIVE_DIFFERENCE_UNSPECIFIED" {
					t.Fatal("full review still rejects corrected condition")
				}
			}
			t.Logf("other checks retained: %v; disposition=%s", updated[0].Checks, updated[0].Disposition)
		})
	}
}

func TestV222EffectiveDifferenceWordingControls(t *testing.T) {
	for _, tc := range []struct {
		name, text string
		blocked    bool
	}{
		{"normalization", `环境变量经str.TrimSpace归一化后的有效取值不同。`, false},
		{"canonicalization", `环境变量经str.TrimSpace 规范化后的有效值在不同节点间不同。`, false},
		{"spaces", "环境变量经str.TrimSpace\t归一化\t后的有效取值不同。", false},
		{"bare_name", `环境变量经TrimSpace归一化后的有效取值不同。`, false},
		{"old_processing", `环境变量经str.TrimSpace处理后的有效取值不同。`, false},
		{"wrong_alias", `环境变量经other.TrimSpace归一化后的有效取值不同。`, true},
		{"wrong_unbound_alias", `环境变量经strings.TrimSpace归一化后的有效取值不同。`, true},
		{"before_normalization", `环境变量经str.TrimSpace归一化前的有效取值不同。`, true},
		{"raw_only", `环境原始字符串不同。`, true},
		{"hedged", `环境变量经str.TrimSpace归一化后的有效取值可能不同。`, true},
		{"not_required", `不要求str.TrimSpace归一化后的有效取值不同；环境原始值不同。`, true},
		{"not_asserted", `原preconditions中“str.TrimSpace归一化后的有效取值不同”缺乏依据；环境原始值不同。`, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s, f := normalizedSnapshot216(t, "")
			f.Preconditions = tc.text + "环境原始值不同；PutState返回nil错误。"
			w := environmentNormalizationWitnesses216(s, f, "")
			if (len(w) > 0) != tc.blocked {
				t.Fatalf("blocked=%t want%t", len(w) > 0, tc.blocked)
			}
			for _, v := range w {
				if v.SourceDigest != s.Digest || v.EffectiveA != v.EffectiveB || v.EnvironmentA == v.EnvironmentB || ValidateEvidence(s, v.Normalizer) != nil {
					t.Fatal("countermodel binding changed")
				}
			}
		})
	}
	// The text extension must not make unrelated or shadowed normalizers a
	// supported source model. The existing source grammar remains decisive.
	s, f := normalizedSnapshot216(t, "")
	code := string(s.Manifest.Files[0].Data)
	for _, tc := range []struct{ name, code string }{
		{"unrelated_call", strings.Replace(code, `str.TrimSpace(env.Getenv("ZONE"))`, `str.TrimSpace(raw)`, 1)},
		{"noncanonical_package", strings.Replace(code, `str "strings"`, `str "example.test/strings"`, 1)},
		{"shadowed", strings.Replace(code, `region:=str.TrimSpace`, `str:=struct{TrimSpace func(string)string}{nil};region:=str.TrimSpace`, 1)},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s, f = normalizedSnapshot216(t, tc.code)
			f.Preconditions = "环境原始值不同。"
			if len(environmentNormalizationWitnesses216(s, f, "")) != 0 {
				t.Fatal("unsupported normalizer treated as canonical")
			}
		})
	}
}
