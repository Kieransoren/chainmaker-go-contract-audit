package audit

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
)

func TestV222RecordedErrorApplicationClaims(t *testing.T) {
	raw, err := os.ReadFile(filepath.Join("testdata", "v222", "sdk_error_effect.json"))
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
		Finding Finding `json:"finding"`
		Basis   string  `json:"basis"`
	}
	if json.Unmarshal(raw, &cases) != nil || len(cases) != 2 {
		t.Fatal("recorded coverage")
	}
	for _, tc := range cases {
		t.Run(tc.Arm, func(t *testing.T) {
			dir := t.TempDir()
			for n, f := range tc.Files {
				if Hash(f.Bytes) != f.SHA {
					t.Fatal("source pin", n)
				}
				if e := AtomicWrite(filepath.Join(dir, n), f.Bytes); e != nil {
					t.Fatal(e)
				}
			}
			session := &unifiedSession{q: Request{Path: dir}, r: Report{Quality: &QualityReport{}}}
			if e := snapshotStage(context.Background(), session); e != nil {
				t.Fatal(e)
			}
			s := session.source
			if s.Digest != tc.Digest || ValidateEvidence(s, tc.Finding.Evidence) != nil {
				t.Fatal("source/evidence changed")
			}
			for _, field := range []string{"reason", "basis"} {
				t.Run(field, func(t *testing.T) {
					found := false
					for _, failure := range reviewBoundFieldFailures(s, tc.Finding, tc.Basis) {
						found = found || failure.Field == field && failure.Check == "STATE_SDK_ERROR_NO_APPLICATION_UNPROVEN"
					}
					if !found {
						t.Fatal("real no-application assertion escaped", field)
					}
				})
			}
		})
	}
}

func TestV222SDKApplicationPhrasingControls(t *testing.T) {
	source := `package p
import("chainmaker.org/chainmaker/contract-sdk-go/v2/sdk";"chainmaker.org/chainmaker/contract-sdk-go/v2/pb/protogo")
func commit(raw string)protogo.Response{_=sdk.Instance.PutState("k","f",raw);return sdk.Success([]byte(raw))}`
	s := flowSnapshot211(t, map[string]string{"main.go": source})
	f := flowFinding211(t, s, "main.go", `sdk.Instance.PutState("k","f",raw)`, "CM-G04")
	for _, tc := range []struct {
		name, text string
		blocked    bool
	}{
		{"bare_persist", `PutState失败时，发送方扣减未持久化却返回成功。`, true},
		{"not_persisted", `PutState返回非nil错误，余额没有实际持久化。`, true},
		{"old_persist_success", `PutState失败时余额未持久化成功。`, true},
		{"uncertain", `PutState失败时，余额可能未持久化。`, false},
		{"failure_does_not_prove", `PutState失败不能证明余额未持久化。`, false},
		{"not_necessarily", `PutState失败时，余额不一定未持久化。`, false},
		{"fail_before_apply_assumption", `假设PutState在实际写入前返回错误，则余额未持久化。`, false},
		{"normative", `PutState失败时应当确保未持久化。`, false},
		{"old_quoted_criticism", `原reason中“PutState失败时余额未持久化”的表述超出了源码可证范围。`, false},
		{"denied_criticism", `不能说原reason中“PutState失败时余额未持久化”的表述超出了源码可证范围。`, true},
		{"later_affirmative", `原reason中“PutState失败时余额未持久化”的表述超出了源码可证范围；但PutState失败时余额未持久化。`, true},
		{"guard_clause_not_assertion", `PutState失败时返回错误；这里不主张余额未持久化。`, false},
		{"unbound_operation", `ParseInt失败时余额未持久化。`, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			for _, field := range []string{"reason", "preconditions", "suggestion", "basis"} {
				g := f
				basis := ""
				switch field {
				case "reason":
					g.Reason = tc.text
				case "preconditions":
					g.Preconditions = tc.text
				case "suggestion":
					g.Suggestion = tc.text
				case "basis":
					basis = tc.text
				}
				w := sdkErrorEffectWitnesses211(s, g, basis)
				if (len(w) > 0) != tc.blocked {
					t.Fatalf("field=%s got blocked=%t want%t", field, len(w) > 0, tc.blocked)
				}
				for _, v := range w {
					if v.SourceDigest != s.Digest || v.Field != field || v.Quote != tc.text[v.Start:v.End] || len(v.WriteEvidence) == 0 {
						t.Fatal("bound witness changed")
					}
				}
			}
		})
	}
}
