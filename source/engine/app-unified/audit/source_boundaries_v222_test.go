package audit

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestV222ExplicitAppliedErrorScenario(t *testing.T) {
	s, f := sdkPathCacheFixture222(t, "receiver")
	ordinary := `该值被写入，但函数返回sdk.Error。`
	assumed := `假设sdk.Instance.PutStateByte先应用写入，再返回非nil错误。`
	for _, c := range []struct {
		name, pre, reason string
		blocked           bool
	}{
		{"explicit_hypothesis", assumed, ordinary, false},
		{"bound_full_call", `假设sdk.Instance.PutStateByte("n","k",[]byte(raw))先应用写入，再返回非nil错误。`, ordinary, false},
		{"bound_bare_method", `假设PutStateByte先应用写入，再返回非nil错误。`, ordinary, false},
		{"wrong_alias", `假设other.Instance.PutStateByte先应用写入，再返回非nil错误。`, ordinary, true},
		{"wrong_arguments", `假设sdk.Instance.PutStateByte("wrong","k",[]byte(raw))先应用写入，再返回非nil错误。`, ordinary, true},
		{"negated_hypothesis", `不能假设sdk.Instance.PutStateByte先应用写入，再返回非nil错误。`, ordinary, true},
		{"only_possible", `假设sdk.Instance.PutStateByte可能先应用写入，再返回非nil错误。`, ordinary, true},
		{"success_unreachable", assumed, `该值被写入，并返回sdk.Success。`, true},
		{"later_success_unreachable", assumed, ordinary + `但最终返回sdk.Success。`, true},
		{"mixed_nil_and_error", assumed + `PutStateByte返回nil错误。`, ordinary, true},
	} {
		t.Run(c.name, func(t *testing.T) {
			g := f
			g.Reason = c.reason
			g.Preconditions = c.pre
			found := false
			for _, w := range reviewBoundFieldFailures(s, g, "") {
				found = found || strings.HasPrefix(w.Check, "SOURCE_EFFECT_SDK_SUCCESS_PRECONDITION_") || w.Check == "SOURCE_SDK_OUTCOME_ASSUMPTIONS_UNRESOLVED"
			}
			if found != c.blocked {
				t.Fatalf("blocked=%t want%t", found, c.blocked)
			}
		})
	}
	// Exempted effects are an explicit assumption, never an observed SDK result.
	f.Reason = ordinary
	f.Preconditions = assumed
	out := ReviewOutput{Decisions: []ReviewDecision{{ID: "one", Disposition: "accept", Basis: ordinary}}}
	rows, e := applyReview(s, []CandidateRecord{{ID: "one", Original: f, Draft: f}}, out, sdkReference(s))
	if e != nil || len(rows) != 1 {
		t.Fatal(e)
	}
	var provenance []struct {
		Scenario *struct {
			Assumed  bool `json:"assumed"`
			Observed bool `json:"observed"`
		} `json:"host_assumed_sdk_scenario"`
	}
	if e := json.Unmarshal(JSON(rows), &provenance); e != nil || len(provenance) != 1 || provenance[0].Scenario == nil || !provenance[0].Scenario.Assumed || provenance[0].Scenario.Observed {
		t.Fatal("assumption provenance missing", e, string(JSON(rows)))
	}
}

func TestV222BodylessWholeAuditRemainsPartial(t *testing.T) {
	imports := `import("chainmaker.org/chainmaker/contract-sdk-go/v2/sdk";"chainmaker.org/chainmaker/contract-sdk-go/v2/pb/protogo")`
	for _, c := range []struct{ name, decl, prefix string }{
		{"ordinary_called", `func external()`, `external();`},
		{"ordinary_not_called", `func external()`, ``},
		{"receiver_decl", `type C struct{};func(*C)external()`, ``},
	} {
		for _, mode := range []string{"live", "off", "mock"} {
			t.Run(c.name+"/"+mode, func(t *testing.T) {
				dir := t.TempDir()
				raw := []byte("package p\n" + imports + "\n" + c.decl + "\n" + `func save(raw string)protogo.Response{` + c.prefix + `_=sdk.Instance.PutState("n","k",raw);return sdk.Success([]byte(raw))}`)
				if e := os.WriteFile(filepath.Join(dir, "main.go"), raw, 0600); e != nil {
					t.Fatal(e)
				}
				calls := 0
				caller := func(_ context.Context, _ ModelConfig, _ string, _ interface{}, out interface{}) (Usage, error) {
					calls++
					if x, ok := out.(*ModelOutput); ok {
						x.Findings = []ModelFinding{}
					}
					return Usage{Requests: 1, CostKnownUSD: true}, nil
				}
				cfg := qualityTestConfig()
				cfg.Kind = mode
				store := Store{Root: t.TempDir()}
				r, e := runUnified(context.Background(), store, Request{Path: dir, Project: "incomplete-source222", Mode: "audit", Model: cfg}, caller)
				if e != nil || r.Quality == nil || r.Quality.Execution != "PARTIAL" || r.Gate != "REVIEW_REQUIRED" || r.AnalysisStatus != "PARTIAL" || calls != 0 || r.Usage.Requests != 0 || r.Quality.SourceExecuted {
					t.Fatalf("e=%v calls=%d report=%s", e, calls, JSON(r))
				}
				diagnostic := false
				for _, d := range r.Diagnostics {
					diagnostic = diagnostic || d.Code == "SOURCE_IMPLEMENTATION_UNAVAILABLE"
				}
				if !diagnostic {
					t.Fatal("source gap misreported", r.Diagnostics)
				}
				if len(r.Findings) != 1 || r.Findings[0].Category != "CM-G04" {
					t.Fatal("visible static write-error finding lost", r.Findings)
				}
				if r.AIStatus != "SKIPPED_INCOMPLETE_SOURCE" || !strings.Contains(string(JSON(r.Quality)), "source_implementation_gaps") {
					t.Fatal("missing supported-scope status")
				}
				loaded, reportBytes, e := store.Load(r.ID)
				if e != nil || loaded.ID != r.ID || loaded.SourceDigest != r.SourceDigest || len(reportBytes) == 0 {
					t.Fatal("partial report/source not preserved", e)
				}
				artifact, e := store.Dir(r.ID)
				if e != nil {
					t.Fatal(e)
				}
				saved, e := os.ReadFile(filepath.Join(artifact, "source", "main.go"))
				if e != nil || string(saved) != string(raw) {
					t.Fatal("saved source bytes changed", e)
				}
			})
		}
	}
}

func TestV222InterfaceAndEmptyBodiesAreNotSourceGaps(t *testing.T) {
	dir := t.TempDir()
	source := `package p
type External interface{Run()}
func external(){}`
	if e := os.WriteFile(filepath.Join(dir, "main.go"), []byte(source), 0600); e != nil {
		t.Fatal(e)
	}
	calls := 0
	caller := func(_ context.Context, _ ModelConfig, _ string, _ interface{}, out interface{}) (Usage, error) {
		calls++
		out.(*ModelOutput).Findings = []ModelFinding{}
		return Usage{Requests: 1, CostKnownUSD: true}, nil
	}
	r, e := runUnified(context.Background(), Store{Root: t.TempDir()}, Request{Path: dir, Project: "complete-source222", Mode: "audit", Model: qualityTestConfig()}, caller)
	if e != nil || calls != 1 || r.Quality.Execution != "COMPLETE" || strings.Contains(string(JSON(r.Quality)), "source_implementation_gaps") {
		t.Fatalf("complete source misclassified e=%v calls=%d report=%s", e, calls, JSON(r))
	}
}
