package audit

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

type effectiveFixture241 struct {
	ID      string  `json:"case_id"`
	Digest  string  `json:"source_digest"`
	Finding Finding `json:"finding"`
	Basis   string  `json:"basis"`
}

func effectiveFixtures241(t testing.TB) []effectiveFixture241 {
	t.Helper()
	raw, e := os.ReadFile("testdata/v241/recorded.json")
	if e != nil {
		t.Fatal(e)
	}
	var rows []effectiveFixture241
	if json.Unmarshal(raw, &rows) != nil || len(rows) != 3 {
		t.Fatal("fixture count")
	}
	return rows
}
func session241(t testing.TB, path string, legacy bool) *unifiedSession {
	t.Helper()
	s := &unifiedSession{q: Request{Path: path, Project: "effective241", Model: qualityTestConfig(), LegacyEffectiveConditionsForEvaluation: legacy}, store: Store{Root: t.TempDir()}, r: Report{AIStatus: "OK", Quality: &QualityReport{Semantics: "UNREVIEWED", FixVerification: "NOT_TESTED"}}}
	if e := snapshotStage(context.Background(), s); e != nil {
		t.Fatal(e)
	}
	return s
}
func TestV241EnvironmentEffectiveConditionsUseExactSourceMapping(t *testing.T) {
	for _, row := range effectiveFixtures241(t) {
		if row.Finding.Category != "CM-G02" {
			continue
		}
		t.Run(row.ID, func(t *testing.T) {
			s := session241(t, filepath.Join("testdata/v241/cases", row.ID), false)
			if s.source.Digest != row.Digest {
				t.Fatal("source pin")
			}
			c := environmentContract241(s.source, row.Finding)
			if c == nil {
				t.Fatal("known mapping missing")
			}
			if c.SourceDigest != s.source.Digest || c.BusinessPolicyDigest != Hash(JSON(s.source.Policy)) || c.Positive[0].Output == c.Positive[1].Output || c.Countermodel[0].Output != c.Countermodel[1].Output {
				t.Fatal("mapping/provenance invalid")
			}
			for _, e := range []Evidence{c.Function, c.Read, c.Branch} {
				if ValidateEvidence(s.source, e) != nil {
					t.Fatal("evidence invalid")
				}
			}
			b := environmentBinding241(s.source, row.Finding)
			if b == nil || b.Incoming != row.Finding.Preconditions || !strings.Contains(b.Text, row.Finding.Preconditions) || !strings.Contains(b.Text, c.Condition) || !strings.Contains(b.Text, "策略违例本身不要求") {
				t.Fatal("conditional scope or model data lost")
			}
			f := row.Finding
			f.Preconditions = b.Text
			b2 := environmentBinding241(s.source, f)
			if b2 == nil || b2.Text != b.Text {
				t.Fatal("repeated binding duplicated rendered text")
			}
			legacy := session241(t, filepath.Join("testdata/v241/cases", row.ID), true)
			if environmentContract241(legacy.source, row.Finding) != nil {
				t.Fatal("baseline changed")
			}
			if row.ID == "93f9522b69e6" {
				if c.Kind != "lookup_fallback" || c.Fallback != "default" || c.Countermodel[0].Present || !c.Countermodel[1].Present {
					t.Fatal("lookup presence/default semantics")
				}
			}
			if row.ID == "ad1d7cd50746" {
				if c.Kind != "getenv_equality_branch" || c.Selector != "north" || c.Equal != "fee-A|" || c.Other != "fee-B|" {
					t.Fatal("branch semantics")
				}
			}
		})
	}
}
func TestV241OriginalIdentityTruthRolesAreNotSyntheticReplacements(t *testing.T) {
	row := effectiveFixtures241(t)[2]
	s := session241(t, filepath.Join("testdata/v241/cases", row.ID), false)
	p := identityRoles241(s.source, row.Finding)
	if p == nil || p.Equivalent || !p.OriginalIsInequalityAnd || len(p.Cases) != 4 || p.OriginalNegatedMatchingOr == "" {
		t.Fatal("source role proof missing", p)
	}
	differences := 0
	for _, v := range p.Cases {
		if v.OriginalRejects != v.ReplacementRejects {
			differences++
		}
	}
	if differences != 2 {
		t.Fatal("truth classes wrong")
	}
	old := identityBooleanEquivalence201(s.source, row.Finding)
	if old == nil || old.ExpressionRole241 != "SYNTHETIC_REPLACEMENTS_ONLY_NOT_ORIGINAL_GUARD" || old.OriginalSourceRoles241 == nil {
		t.Fatal("synthetic/source roles conflated")
	}
	failures := identityRoleFailures241(s.source, row.Finding, row.Basis)
	if len(failures) != 1 || failures[0].Field != "basis" {
		t.Fatal("recorded false equivalence not blocked", failures)
	}
	old201 := s.source
	old201.legacyIdentityReferences201 = true
	if identityRoles241(old201, row.Finding) != nil {
		t.Fatal("original identity-reference ablation widened")
	}
	legacy := session241(t, filepath.Join("testdata/v241/cases", row.ID), true)
	if len(identityRoleFailures241(legacy.source, row.Finding, row.Basis)) != 0 {
		t.Fatal("private240 behavior changed")
	}
}
func TestV241CorrectedAndQuotedIdentityRelationsRemainUnapprovedButNotFalselyBlocked(t *testing.T) {
	row := effectiveFixtures241(t)[2]
	s := session241(t, filepath.Join("testdata/v241/cases", row.ID), false)
	for _, text := range []string{"原 && 条件与修复后的 || 条件并不等价。", "注意不是说 || 形式与原 && 表达式等价。", "旧错误说法：|| 形式与原 && 表达式等价。应当分别计算。", "原条件拒绝两项都不匹配；修复后拒绝任一不匹配，单项匹配两类不同。"} {
		if got := identityRoleFailures241(s.source, row.Finding, text); len(got) > 0 {
			t.Errorf("negative/quoted/valid relation blocked: %s", text)
		}
	}
}
func TestV241AffirmativeAndDoubleNegativeIdentityRoleClaimsStillFail(t *testing.T) {
	row := effectiveFixtures241(t)[2]
	s := session241(t, filepath.Join("testdata/v241/cases", row.ID), false)
	for _, text := range []string{"|| 形式与原 && 表达式在四类上等价。", "原 && 条件与修复 || 条件并非不等价。", "不是不是说 || 形式与原 && 表达式等价。", "前一句不成立。|| 形式与原 && 表达式等价。", "原 && 条件与修复后的 || 条件不等价，但 || 形式与原 && 表达式确实等价。"} {
		if got := identityRoleFailures241(s.source, row.Finding, text); len(got) != 1 {
			t.Errorf("false positive-equivalence passed: %s", text)
		}
	}
}
func TestV241FinalReviewCarriesEnvironmentEvidenceAndRepairsIdentityBasisOnce(t *testing.T) {
	for _, row := range effectiveFixtures241(t) {
		t.Run(row.ID, func(t *testing.T) {
			s := session241(t, filepath.Join("testdata/v241/cases", row.ID), false)
			s.r.Findings = []Finding{row.Finding}
			calls := 0
			s.caller = func(_ context.Context, _ ModelConfig, prompt string, in, out interface{}) (Usage, error) {
				calls++
				items := in.(map[string]interface{})["candidates"].([]map[string]interface{})
				if len(items) != 1 {
					t.Fatal("candidate count")
				}
				item := items[0]
				d := ReviewDecision{ID: item["candidate_id"].(string), Disposition: "accept", Basis: row.Basis}
				if row.Finding.Category == "CM-G02" && calls == 1 && item["host_effective_environment_contract241"] == nil {
					t.Fatal("source mapping not sent for review")
				}
				if row.Finding.Category == "CM-G06" {
					if calls == 1 && item["host_original_identity_roles241"] == nil {
						t.Fatal("source/synthetic role facts missing")
					}
					if calls == 2 {
						if !strings.Contains(prompt, reviewRepairContract) || !strings.Contains(string(JSON(in)), "host_original_identity_roles241") {
							t.Fatal("typed correction facts missing")
						}
						d.Basis = "原不匹配 AND 拒绝条件等于匹配 OR 的否定；建议的不匹配 OR 拒绝条件等于匹配 AND 的否定，两者在只匹配一项的两类身份上不同。保留完整常量、SDK身份读取错误返回与写入前检查；未运行补丁。"
					}
				}
				*out.(*ReviewOutput) = ReviewOutput{Decisions: []ReviewDecision{d}}
				return Usage{Requests: 0, CostKnownUSD: true}, nil
			}
			if e := reviewStage(context.Background(), s); e != nil {
				t.Fatal(e)
			}
			want := 1
			if row.Finding.Category == "CM-G06" {
				want = 2
			}
			if calls != want || len(s.r.Findings) != 1 || len(s.r.Quality.Candidates) != 1 || s.r.Quality.Candidates[0].Disposition == "unresolved" {
				t.Fatal("review/repair failed", calls, s.r.Diagnostics, s.r.Quality.Candidates[0].Checks)
			}
			c := s.r.Quality.Candidates[0]
			if row.Finding.Category == "CM-G02" && (c.EnvironmentConditions241 == nil || s.r.Findings[0].Preconditions != c.EnvironmentConditions241.Text) {
				t.Fatal("final field not bound")
			}
			if row.Finding.Category == "CM-G06" && (s.r.Quality.ReviewRepair == nil || s.r.Quality.ReviewRepair.CallsAdded != 1) {
				t.Fatal("repair bound lost")
			}
			if s.r.Quality.Semantics != "UNREVIEWED" || s.r.Quality.FixVerification != "NOT_TESTED" || s.r.Quality.SourceExecuted || s.r.Usage.Requests != 0 {
				t.Fatal("approval/execution/usage inflated")
			}
		})
	}
}
func TestV241SourcePolicyAndEvidenceTamperingCannotCreateContracts(t *testing.T) {
	for _, row := range effectiveFixtures241(t) {
		t.Run(row.ID, func(t *testing.T) {
			s := session241(t, filepath.Join("testdata/v241/cases", row.ID), false).source
			forged := row.Finding
			forged.Evidence.Quote += "forged"
			if environmentContract241(s, forged) != nil || identityRoles241(s, forged) != nil {
				t.Fatal("forged evidence accepted")
			}
			changed := s
			changed.Policy = Policy{Protected: map[string]string{"__not_in_source__": "deny"}}
			if environmentContract241(changed, row.Finding) != nil || identityRoles241(changed, row.Finding) != nil {
				t.Fatal("foreign policy accepted")
			}
			changed = s
			changed.Digest = Hash([]byte("foreign"))
			if environmentContract241(changed, row.Finding) != nil || identityRoles241(changed, row.Finding) != nil {
				t.Fatal("foreign source accepted")
			}
		})
	}
}
func TestV241UnsupportedEnvironmentMappingsStayUnknown(t *testing.T) {
	for name, body := range map[string]string{
		"same_outputs":         `func f()string{if os.Getenv("K")=="x"{return "a"};return "a"}`,
		"ignored_presence":     `func f()string{v,ok:=os.LookupEnv("K");if ok{return "default"};return v}`,
		"other_presence_guard": `func f()string{v,ok:=os.LookupEnv("K");other:=ok;if !other{return "default"};return v}`,
		"computed_return":      `func f()string{v,ok:=os.LookupEnv("K");if !ok{return "default"};return strings.TrimSpace(v)}`,
		"loop":                 `func f()string{for{};if os.Getenv("K")=="x"{return "a"};return "b"}`,
		"additional_read":      `func f()string{_=os.Getenv("J");if os.Getenv("K")=="x"{return "a"};return "b"}`,
	} {
		t.Run(name, func(t *testing.T) {
			dir, _ := qualityFixture(t, "package p\nimport(\"os\";\"strings\")\n"+body)
			s := session241(t, dir, false).source
			for _, fn := range s.sdkPathIndex222.functions {
				if fn.decl.Name.Name == "f" {
					f := Finding{Category: "CM-G02", Evidence: fn.unit.evidence(fn.decl), Preconditions: "different raw environment"}
					if environmentContract241(s, f) != nil {
						t.Fatal("unsupported grammar promoted")
					}
					return
				}
			}
			t.Fatal("fixture missing")
		})
	}
}
