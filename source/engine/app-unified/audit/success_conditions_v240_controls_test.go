package audit

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestV240SDKReferenceScopeIsNeverPromoted(t *testing.T) {
	body := `package p
import("chainmaker.org/chainmaker/contract-sdk-go/v2/sdk";"chainmaker.org/chainmaker/contract-sdk-go/v2/pb/protogo")
func f(v string)protogo.Response{if e:=sdk.Instance.PutState("n","k",v);e!=nil{return sdk.Error("e")};return sdk.Success([]byte(v))}`
	for _, row := range []struct {
		name, mod, status string
		bind              bool
	}{
		{"undeclared", "module x\ngo 1.18\n", "REFERENCE_ONLY_UNDECLARED_SDK", true},
		{"unavailable_version", "module x\ngo 1.18\nrequire chainmaker.org/chainmaker/contract-sdk-go/v2 v2.4.0\n", "DECLARED_VERSION_NOT_AVAILABLE", false},
		{"replacement", "module x\ngo 1.18\nrequire chainmaker.org/chainmaker/contract-sdk-go/v2 v2.3.4\nreplace chainmaker.org/chainmaker/contract-sdk-go/v2 => ./replacement\n", "SDK_REPLACEMENT_NOT_VERIFIED", false},
	} {
		t.Run(row.name, func(t *testing.T) {
			dir, _ := qualityFixture(t, body)
			if e := os.WriteFile(filepath.Join(dir, "go.mod"), []byte(row.mod), 0600); e != nil {
				t.Fatal(e)
			}
			s := session240(t, dir, false).source
			if sdkReference(s).Status != row.status {
				t.Fatal("wrong reference status")
			}
			for _, fn := range s.sdkPathIndex222.functions {
				if fn.decl.Name.Name != "f" {
					continue
				}
				f := Finding{Category: "CM-G05", Evidence: fn.unit.evidence(fn.decl), Preconditions: "input reaches source Success"}
				b := sourceSuccessBinding240(s, f)
				if (b != nil) != row.bind {
					t.Fatal("unsupported reference accepted or undeclared control lost")
				}
				if b != nil && (b.SDKStatus != row.status || !strings.Contains(b.Text, row.status)) {
					t.Fatal("undeclared reference promoted")
				}
				return
			}
			t.Fatal("fixture owner missing")
		})
	}
}

func TestV240SourceSuccessGuardRejectsAmbiguousReturnAndMutation(t *testing.T) {
	for name, body := range map[string]string{
		"arbitrary_prefix_response": `if v==""{return protogo.Response{}};if e:=sdk.Instance.PutState("n","k",v);e!=nil{return sdk.Error("e")};return sdk.Success(nil)`,
		"address_escape":            `e:=sdk.Instance.PutState("n","k",v);_=&e;if e!=nil{return sdk.Error("e")};return sdk.Success(nil)`,
		"nested_guard":              `e:=sdk.Instance.PutState("n","k",v);if v!=""{if e!=nil{return sdk.Error("e")}};return sdk.Success(nil)`,
		"different_error":           `e:=sdk.Instance.PutState("n","k",v);_=e;var other error;if other!=nil{return sdk.Error("e")};return sdk.Success(nil)`,
		"else_returns_success":      `if e:=sdk.Instance.PutState("n","k",v);e!=nil{return sdk.Error("e")}else{return sdk.Success(nil)};return sdk.Success(nil)`,
	} {
		t.Run(name, func(t *testing.T) {
			s, f := successSynthetic240(t, body)
			if sourceSuccessBinding240(s, f) != nil {
				t.Fatal("unproved terminal path accepted")
			}
		})
	}
}

// Replays only the local review stage with recorded provider outputs. This
// includes its unchanged gates, but no snapshot I/O, network, or model latency.
func BenchmarkV240RecordedReviewStage(b *testing.B) {
	for _, row := range successFixtures240(b) {
		row := row
		for _, legacy := range []bool{true, false} {
			legacy := legacy
			name := "candidate240"
			if legacy {
				name = "baseline239"
			}
			b.Run(row.ID+"/"+name, func(b *testing.B) {
				template := session240(b, filepath.Join("testdata/v240/cases", row.ID), legacy)
				call := func(_ context.Context, _ ModelConfig, _ string, in, out interface{}) (Usage, error) {
					items := in.(map[string]interface{})["candidates"].([]map[string]interface{})
					if len(items) != 1 {
						b.Fatal("candidate count")
					}
					d := row.Decision
					d.ID = items[0]["candidate_id"].(string)
					*out.(*ReviewOutput) = ReviewOutput{Decisions: []ReviewDecision{d}}
					return Usage{Requests: 0}, nil
				}
				once := func() {
					report := template.r
					quality := *template.r.Quality
					report.Quality = &quality
					report.Findings = []Finding{row.Finding}
					s := &unifiedSession{q: template.q, store: template.store, source: template.source, caller: call, r: report}
					if len(s.r.Quality.SDK.Methods) == 0 || s.r.Quality.SDK.InterfaceSHA != sdkReference(s.source).InterfaceSHA {
						b.Fatal("snapshot SDK context omitted")
					}
					if e := reviewStage(context.Background(), s); e != nil {
						b.Fatal(e)
					}
					if len(s.r.Findings) != 1 || len(s.r.Quality.Candidates) != 1 || s.r.Quality.Candidates[0].Disposition == "unresolved" {
						b.Fatal("replay quality regression")
					}
					if !legacy && row.NeedsAppend && s.r.Quality.Candidates[0].SuccessConditions240 == nil {
						b.Fatal("binding missing")
					}
					if s.r.Quality.SourceExecuted || s.r.Quality.FixVerification != "NOT_TESTED" || s.r.Quality.Semantics != "UNREVIEWED" {
						b.Fatal("approval inflated")
					}
				}
				once()
				b.ReportAllocs()
				b.ResetTimer()
				for i := 0; i < b.N; i++ {
					once()
				}
			})
		}
	}
}
