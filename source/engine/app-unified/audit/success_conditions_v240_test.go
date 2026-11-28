package audit

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

type successFixture240 struct {
	ID          string         `json:"case_id"`
	Digest      string         `json:"source_digest"`
	Finding     Finding        `json:"finding"`
	Decision    ReviewDecision `json:"decision"`
	NeedsAppend bool           `json:"needs_append"`
}

func successFixtures240(t testing.TB) []successFixture240 {
	t.Helper()
	b, e := os.ReadFile("testdata/v240/recorded.json")
	if e != nil {
		t.Fatal(e)
	}
	var rows []successFixture240
	if json.Unmarshal(b, &rows) != nil || len(rows) != 4 {
		t.Fatal("recorded cases")
	}
	return rows
}
func session240(t testing.TB, path string, legacy bool) *unifiedSession {
	t.Helper()
	s := &unifiedSession{q: Request{Path: path, Project: "source-success240", Model: qualityTestConfig(), LegacySuccessConditionsForEvaluation: legacy}, store: Store{Root: t.TempDir()}, r: Report{AIStatus: "OK", Quality: &QualityReport{Semantics: "UNREVIEWED", FixVerification: "NOT_TESTED"}}}
	if e := snapshotStage(context.Background(), s); e != nil {
		t.Fatal(e)
	}
	return s
}
func TestV240KnownSDKConditionsAreSourceBoundAndModelTextPreserved(t *testing.T) {
	for _, row := range successFixtures240(t) {
		t.Run(row.ID, func(t *testing.T) {
			s := session240(t, filepath.Join("testdata/v240/cases", row.ID), false)
			if s.source.Digest != row.Digest {
				t.Fatal("source bytes/digest changed")
			}
			if sdkSuccessPreconditions195(s.source, row.Finding) != nil {
				t.Fatal("old CM04-only binding unexpectedly covers different category")
			}
			d := successDependency240(s.source, row.Finding)
			if d == nil {
				t.Fatal("supported necessary path missing")
			}
			b := sourceSuccessBinding240(s.source, row.Finding)
			if !row.NeedsAppend {
				if b != nil {
					t.Fatal("already explicit SDK nil condition duplicated")
				}
				return
			}
			if b == nil || b.ModelText != row.Finding.Preconditions || !strings.Contains(b.Text, row.Finding.Preconditions) || !strings.Contains(b.Text, "error == nil") || b.SourceDigest != s.source.Digest || b.BusinessPolicyDigest != Hash(JSON(s.source.Policy)) {
				t.Fatal("binding attribution/conditions missing", b)
			}
			for _, e := range []Evidence{b.FindingEvidence, b.Dependency.WriteEvidence, b.Dependency.ErrorGuard, b.Dependency.Success} {
				if ValidateEvidence(s.source, e) != nil {
					t.Fatal("evidence invalid")
				}
			}
			if b.SDKStatus != sdkReference(s.source).Status {
				t.Fatal("SDK reference status changed")
			}
			legacy := session240(t, filepath.Join("testdata/v240/cases", row.ID), true)
			if sourceSuccessBinding240(legacy.source, row.Finding) != nil {
				t.Fatal("private baseline replay changed")
			}
		})
	}
}
func TestV240FinalReviewUsesBindingWithoutApprovingSourceOrPatch(t *testing.T) {
	for _, row := range successFixtures240(t) {
		if !row.NeedsAppend {
			continue
		}
		t.Run(row.ID, func(t *testing.T) {
			s := session240(t, filepath.Join("testdata/v240/cases", row.ID), false)
			s.r.Findings = []Finding{row.Finding}
			s.caller = func(_ context.Context, _ ModelConfig, _ string, in, out interface{}) (Usage, error) {
				data := in.(map[string]interface{})
				items := data["candidates"].([]map[string]interface{})
				if len(items) != 1 {
					t.Fatal("candidate count")
				}
				d := row.Decision
				d.ID = items[0]["candidate_id"].(string)
				*out.(*ReviewOutput) = ReviewOutput{Decisions: []ReviewDecision{d}}
				return Usage{Requests: 0}, nil
			}
			if e := reviewStage(context.Background(), s); e != nil {
				t.Fatal(e)
			}
			if len(s.r.Findings) != 1 || len(s.r.Quality.Candidates) != 1 {
				t.Fatal("report shape")
			}
			c := s.r.Quality.Candidates[0]
			if c.Disposition == "unresolved" {
				t.Fatal("new binding unresolved", c.Checks)
			}
			if c.SuccessConditions240 == nil || s.r.Findings[0].Preconditions != c.SuccessConditions240.Text || !strings.Contains(s.r.Findings[0].Preconditions, row.Finding.Preconditions) {
				t.Fatal("retained final field not bound")
			}
			if s.r.Quality.Semantics != "UNREVIEWED" || s.r.Quality.FixVerification != "NOT_TESTED" || s.r.Quality.SourceExecuted {
				t.Fatal("approval inflated")
			}
		})
	}
}
func successSynthetic240(t *testing.T, body string) (Snapshot, Finding) {
	source := `package p
import("chainmaker.org/chainmaker/contract-sdk-go/v2/sdk";"chainmaker.org/chainmaker/contract-sdk-go/v2/pb/protogo")
func f(v string)protogo.Response{` + body + `}
`
	dir, _ := qualityFixture(t, source)
	os.WriteFile(filepath.Join(dir, "go.mod"), []byte("module x\ngo 1.18\nrequire chainmaker.org/chainmaker/contract-sdk-go/v2 v2.3.4\n"), 0600)
	s := session240(t, dir, false).source
	x := s.sdkPathIndex222
	for _, fn := range x.functions {
		if fn.decl.Name.Name == "f" {
			return s, Finding{Category: "CM-G05", Evidence: fn.unit.evidence(fn.decl), Reason: "conditional risk", Preconditions: "numeric input", Suggestion: "preserve errors"}
		}
	}
	t.Fatal("no f")
	return Snapshot{}, Finding{}
}
func TestV240UnprovedOrBypassedSDKGuardsDoNotCreateBindings(t *testing.T) {
	for name, body := range map[string]string{
		"dropped":           `_=sdk.Instance.PutState("n","k",v);return sdk.Success([]byte(v))`,
		"overwritten":       `e:=sdk.Instance.PutState("n","k",v);e=nil;if e!=nil{return sdk.Error("e")};return sdk.Success([]byte(v))`,
		"early_success":     `if v==""{return sdk.Success(nil)};if e:=sdk.Instance.PutState("n","k",v);e!=nil{return sdk.Error("e")};return sdk.Success([]byte(v))`,
		"conditional_write": `if v!=""{if e:=sdk.Instance.PutState("n","k",v);e!=nil{return sdk.Error("e")}};return sdk.Success([]byte(v))`,
		"goroutine":         `go func(){}();if e:=sdk.Instance.PutState("n","k",v);e!=nil{return sdk.Error("e")};return sdk.Success([]byte(v))`,
		"two_writes":        `if e:=sdk.Instance.PutState("n","k",v);e!=nil{return sdk.Error("e")};if e:=sdk.Instance.PutState("n","j",v);e!=nil{return sdk.Error("e")};return sdk.Success([]byte(v))`,
	} {
		t.Run(name, func(t *testing.T) {
			s, f := successSynthetic240(t, body)
			if sourceSuccessBinding240(s, f) != nil {
				t.Fatal("unproved SDK nil binding")
			}
		})
	}
}
func TestV240SDKDenialAndTamperedPinsStayUnresolved(t *testing.T) {
	s, f := successSynthetic240(t, `if e:=sdk.Instance.PutState("n","k",v);e!=nil{return sdk.Error("e")};return sdk.Success([]byte(v))`)
	if sourceSuccessBinding240(s, f) == nil {
		t.Fatal("positive control missing")
	}
	denied := f
	denied.Preconditions = "\u65e0\u9700PutState\u6210\u529f"
	if sourceSuccessBinding240(s, denied) != nil || len(successConditionFailures240(s, denied)) == 0 {
		t.Fatal("denial silently repaired")
	}
	forged := f
	forged.Evidence.Quote += "forged"
	if sourceSuccessBinding240(s, forged) != nil {
		t.Fatal("forged evidence accepted")
	}
	s.Manifest.Files[0].Data = append([]byte{}, s.Manifest.Files[0].Data...)
	s.Manifest.Files[0].Data = append(s.Manifest.Files[0].Data, ' ')
	if sourceSuccessBinding240(s, f) != nil {
		t.Fatal("changed source accepted")
	}
}
