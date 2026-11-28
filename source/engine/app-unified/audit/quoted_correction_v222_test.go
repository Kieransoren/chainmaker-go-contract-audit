package audit

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// Recorded first reviews are replayed locally, without sending a request or
// editing the historical reports. Only the named false-positive check is tested;
// unrelated content is not declared approved.
func TestV222RecordedQuotedCorrections(t *testing.T) {
	raw, err := os.ReadFile(filepath.Join("testdata", "v222", "quoted_corrections.json"))
	if err != nil {
		t.Fatal(err)
	}
	var cases []struct {
		ID           string `json:"case_id"`
		SourceDigest string `json:"source_digest"`
		SourceFiles  map[string]struct {
			SHA   string `json:"sha256"`
			Bytes []byte `json:"bytes"`
		} `json:"source_files"`
		Candidate CandidateRecord `json:"candidate"`
		Review    ReviewOutput    `json:"review"`
		Check     string          `json:"target_check"`
		Later     string          `json:"later_assertion"`
		BasisSHA  string          `json:"basis_sha256"`
	}
	if json.Unmarshal(raw, &cases) != nil || len(cases) != 4 {
		t.Fatal("recorded fixture invalid")
	}
	for _, tc := range cases {
		t.Run(tc.ID, func(t *testing.T) {
			dir := t.TempDir()
			for name, file := range tc.SourceFiles {
				if Hash(file.Bytes) != file.SHA {
					t.Fatal("source bytes changed", name)
				}
				if err := AtomicWrite(filepath.Join(dir, name), file.Bytes); err != nil {
					t.Fatal(err)
				}
			}
			session := &unifiedSession{q: Request{Path: dir}, r: Report{Quality: &QualityReport{}}}
			if err := snapshotStage(context.Background(), session); err != nil {
				t.Fatal(err)
			}
			s := session.source
			if s.Digest != tc.SourceDigest || len(tc.Review.Decisions) != 1 || Hash([]byte(tc.Review.Decisions[0].Basis)) != tc.BasisSHA {
				t.Fatal("source or recorded basis pin changed")
			}
			for _, later := range []bool{false, true} {
				t.Run(map[bool]string{false: "original_correction", true: "later_assertion_blocked"}[later], func(t *testing.T) {
					out := tc.Review
					out.Decisions = append([]ReviewDecision{}, tc.Review.Decisions...)
					if later {
						out.Decisions[0].Basis += "但" + tc.Later
					}
					updated, err := applyReview(s, []CandidateRecord{tc.Candidate}, out, sdkReference(s))
					if err != nil || len(updated) != 1 {
						t.Fatal(err)
					}
					found := false
					for _, check := range updated[0].Checks {
						found = found || check == tc.Check
					}
					if found != later {
						t.Fatalf("target check present=%t want=%t: %v", found, later, updated[0].Checks)
					}
					t.Logf("other checks retained: %v; disposition=%s", updated[0].Checks, updated[0].Disposition)
				})
			}
		})
	}
}

func TestV222QuotedCorrectionScopeControls(t *testing.T) {
	claim := "A1=A0+1"
	for _, tc := range []struct {
		name, text      string
		critic, negated bool
	}{
		{"recorded_native", "原 reason 中“" + claim + "”的表述在 A0==MaxInt 的回绕分支不成立，需限定。", true, false},
		{"recorded_location", "原建议中“" + claim + "”表述不准确：检查在调用方。", true, false},
		{"recorded_effect", "原reason中“" + claim + "”的表述超出了源码可证范围：未证明。", true, false},
		{"ASCII_quotes", `原 reason 中 "` + claim + `" 的表述超出了源码可证范围。`, true, false},
		{"prior_closed_ASCII_quotes", `上下文"其他"。原 reason 中 "` + claim + `" 表述不准确。`, true, false},
		{"single_Chinese_quotes", "原建议中‘" + claim + "’表述不准确。", true, false},
		{"backticks", "原reason中`" + claim + "`表述不准确。", true, false},
		{"negated", "不能说原reason中“" + claim + "”表述不准确。", true, true},
		{"double_negated", "并非不能说原reason中“" + claim + "”表述不准确。", true, false},
		{"triple_negated", "并非不是不能说原reason中“" + claim + "”表述不准确。", true, true},
		{"earlier_negation_boundary", "不能说已有证据，原reason中“" + claim + "”表述不准确。", true, false},
		{"unattributed_new_form", "“" + claim + "”表述不准确。", false, false},
		{"unrelated_attribution", "原reason已修改。新的“" + claim + "”表述不准确。", false, false},
		{"affirmative", "原reason中“" + claim + "”表述准确。", false, false},
		{"missing_close", "原reason中“" + claim + "表述不准确。", false, false},
		{"mismatched_close", "原reason中“" + claim + "’表述不准确。", false, false},
		{"intervening_close", "原reason中“其他”" + claim + "”表述不准确。", false, false},
		{"quote_in_another_sentence", "原reason中“别的内容。" + claim + "”表述不准确。", false, false},
		{"denied_criticism_suffix", "原reason中“" + claim + "”表述不准确是错误判断。", false, false},
		{"unclosed_earlier_ASCII", `原reason中 "other" ` + claim + `"表述不准确。`, false, false},
		{"distant_open", "原reason中“" + strings.Repeat("x", 513) + claim + "”表述不准确。", false, false},
		{"distant_close", "原reason中“" + claim + strings.Repeat("x", 513) + "”表述不准确。", false, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			start := strings.Index(tc.text, claim)
			critic, negated := quotedCriticismScope207(tc.text, start, start+len(claim))
			if critic != tc.critic || negated != tc.negated {
				t.Fatalf("got critic=%t negated=%t want %t/%t", critic, negated, tc.critic, tc.negated)
			}
		})
	}
}

func TestV222SDKCriticismDenialRemainsBlocked(t *testing.T) {
	source := `package p
import("chainmaker.org/chainmaker/contract-sdk-go/v2/sdk";"chainmaker.org/chainmaker/contract-sdk-go/v2/pb/protogo")
func commit(raw string)protogo.Response{_=sdk.Instance.PutState("k","f",raw);return sdk.Success([]byte(raw))}`
	s := flowSnapshot211(t, map[string]string{"main.go": source})
	f := flowFinding211(t, s, "main.go", `sdk.Instance.PutState("k","f",raw)`, "CM-G04")
	for _, tc := range []struct {
		name, text string
		blocked    bool
	}{
		{"correction", "原reason中“PutState失败时没有应用”的表述不成立。", false},
		{"denied_correction", "不能说原reason中“PutState失败时没有应用”的表述不成立。", true},
		{"double_negated_correction", "并非不能说原reason中“PutState失败时没有应用”的表述不成立。", false},
		{"later_affirmative", "原reason中“PutState失败时没有应用”的表述不成立；但PutState失败时没有应用。", true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f.Reason = tc.text
			if got := len(sdkErrorEffectWitnesses211(s, f, "")) > 0; got != tc.blocked {
				t.Fatalf("got blocked=%t want%t", got, tc.blocked)
			}
		})
	}
}
