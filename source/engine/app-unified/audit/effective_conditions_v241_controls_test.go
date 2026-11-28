package audit

import (
	"context"
	"path/filepath"
	"testing"
)

func TestV241RepeatedFalseIdentityBasisCannotPassAfterOneRepair(t *testing.T) {
	row := effectiveFixtures241(t)[2]
	s := session241(t, filepath.Join("testdata/v241/cases", row.ID), false)
	s.r.Findings = []Finding{row.Finding}
	calls := 0
	s.caller = func(_ context.Context, _ ModelConfig, _ string, in, out interface{}) (Usage, error) {
		calls++
		items := in.(map[string]interface{})["candidates"].([]map[string]interface{})
		*out.(*ReviewOutput) = ReviewOutput{Decisions: []ReviewDecision{{ID: items[0]["candidate_id"].(string), Disposition: "accept", Basis: row.Basis}}}
		return Usage{Requests: 0, CostKnownUSD: true}, nil
	}
	if e := reviewStage(context.Background(), s); e != nil {
		t.Fatal(e)
	}
	if calls != 2 || !s.partial || len(s.r.Quality.Candidates) != 1 || s.r.Quality.Candidates[0].Disposition != "unresolved" || s.r.Quality.ReviewRepair == nil || s.r.Quality.ReviewRepair.CallsAdded != 1 {
		t.Fatal("unchanged false rationale passed or exceeded repair budget", calls)
	}
	if s.r.Quality.Semantics != "UNREVIEWED" || s.r.Quality.FixVerification != "NOT_TESTED" || s.r.Quality.SourceExecuted {
		t.Fatal("approval inflated")
	}
}
func TestV241EquivalentEnvironmentSyntaxKeepsItsActualSemantics(t *testing.T) {
	for name, body := range map[string]string{
		"inequality_branch": `func f()string{if env.Getenv("K")!="zone"{return "other"};return "equal"}`,
		"literal_left":      `func f()string{if "zone"==env.Getenv("K"){return "equal"};return "other"}`,
		"empty_selector":    `func f()string{if env.Getenv("K")==""{return "equal"};return "other"}`,
		"empty_fallback":    `func f()string{v,ok:=env.LookupEnv("K");if !ok{return ""};return v}`,
		"named_receiver":    `type cfg struct{};func(c cfg)f()string{v,ok:=env.LookupEnv("K");if !ok{return "default"};return v}`,
	} {
		t.Run(name, func(t *testing.T) {
			dir, _ := qualityFixture(t, "package p\nimport env \"os\"\n"+body)
			s := session241(t, dir, false).source
			for _, fn := range s.sdkPathIndex222.functions {
				if fn.decl.Name.Name != "f" {
					continue
				}
				f := Finding{Category: "CM-G02", Evidence: fn.unit.evidence(fn.decl), Preconditions: "fixed other inputs"}
				c := environmentContract241(s, f)
				if c == nil {
					t.Fatal("supported canonical mapping lost")
				}
				if c.Kind == "getenv_equality_branch" && (c.Equal != "equal" || c.Other != "other") {
					t.Fatal("equality/inequality branches reversed")
				}
				if name == "empty_selector" && c.sample("", false).Output != "equal" {
					t.Fatal("Getenv absence must be empty string")
				}
				if c.Positive[0].Output == c.Positive[1].Output || c.Countermodel[0].Output != c.Countermodel[1].Output {
					t.Fatal("countermodel arithmetic invalid")
				}
				return
			}
			t.Fatal("missing source function")
		})
	}
}

// Local reviewStage only, using identical hand-corrected decisions in each arm.
// The malformed historical rationale is exercised by separate correctness tests,
// not silently removed from the quality record or counted as a benchmark success.
func BenchmarkV241RecordedReviewStage(b *testing.B) {
	for _, row := range effectiveFixtures241(b) {
		row := row
		for _, legacy := range []bool{true, false} {
			legacy := legacy
			name := "candidate241"
			if legacy {
				name = "baseline240"
			}
			b.Run(row.ID+"/"+name, func(b *testing.B) {
				template := session241(b, filepath.Join("testdata/v241/cases", row.ID), legacy)
				inputBytes := 0
				call := func(_ context.Context, _ ModelConfig, _ string, in, out interface{}) (Usage, error) {
					inputBytes = len(JSON(in))
					items := in.(map[string]interface{})["candidates"].([]map[string]interface{})
					d := ReviewDecision{ID: items[0]["candidate_id"].(string), Disposition: "accept", Basis: row.Basis}
					if row.Finding.Category == "CM-G06" {
						d.Basis = "The original guard and the proposed replacement differ for exactly one matching identity. Full source constants and checked SDK errors are retained. Source and patch were not executed."
					}
					*out.(*ReviewOutput) = ReviewOutput{Decisions: []ReviewDecision{d}}
					return Usage{Requests: 0, CostKnownUSD: true}, nil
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
						b.Fatal("recorded corrected review quality regressed", s.r.Diagnostics)
					}
					if !legacy && row.Finding.Category == "CM-G02" && s.r.Quality.Candidates[0].EnvironmentConditions241 == nil {
						b.Fatal("source condition missing")
					}
					if s.r.Quality.Semantics != "UNREVIEWED" || s.r.Quality.FixVerification != "NOT_TESTED" || s.r.Quality.SourceExecuted {
						b.Fatal("approval inflated")
					}
				}
				once()
				b.ReportAllocs()
				b.ResetTimer()
				for i := 0; i < b.N; i++ {
					once()
				}
				b.ReportMetric(float64(inputBytes), "input-json-B")
			})
		}
	}
}

func TestV241RelationsDoNotConsumeLaterUnrelatedEquivalence(t *testing.T) {
	row := effectiveFixtures241(t)[2]
	s := session241(t, filepath.Join("testdata/v241/cases", row.ID), false)
	text := "原 && 条件与修复后的 || 条件不等价，但另一组写法 A 和 B 等价。"
	if failures := identityRoleFailures241(s.source, row.Finding, text); len(failures) > 0 {
		t.Fatal("separate equivalence relation consumed into an earlier correctly negated relation")
	}
}
