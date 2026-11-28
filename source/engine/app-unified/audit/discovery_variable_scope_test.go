package audit

import (
	"context"
	"strings"
	"testing"
)

const variableScopeFixture = `package sample
var entries []string
func render() int {
	var entries []string
	return len(entries)
}`

func TestDiscoveryVariableScopeAndDistinctAssessment(t *testing.T) {
	_, s := testDetectionSnapshot(t, variableScopeFixture, "", "v2.3.4")
	discoverySourceChecks(&s)
	scope := s.discoveryVariableScope
	if scope == nil || len(scope.PackageVars) != 1 || scope.PackageVars[0] != "entries" || len(scope.localVarDecl) != 1 {
		t.Fatalf("wrong lexical inventory: %+v", scope)
	}
	local := scope.localVarDecl[0]
	for _, test := range []struct {
		name, category, reason string
		want                   bool
	}{
		{"asserted local global", "CM-G03", "The variable `entries` is a mutable package state.", true},
		{"asserted Chinese local global", "CM-G03", "变量 entries 是全局可变变量。", true},
		{"distinct package variable", "CM-G03", "The variable `other` is a package-level variable.", false},
		{"distinct durability concern", "CM-G03", "The variable entries is local but durability obligations are unknown.", false},
		{"permission category", "CM-G06", "The variable `entries` is a mutable package state.", false},
		{"quoted hypothetical", "CM-G03", `If "the variable entries is a global variable", trace its declaration.`, false},
	} {
		t.Run(test.name, func(t *testing.T) {
			f := Finding{Category: test.category, Evidence: local.Declaration, Reason: test.reason}
			got := strings.Contains(strings.Join(candidateChecks(s, f, detectionSDKForSnapshot(s)), " "), localPackageScopeCheck)
			if got != test.want {
				t.Fatalf("checked scope got %v, want %v", got, test.want)
			}
		})
	}
	other := local.Declaration
	other.Start = len("package sample\n")
	other.End = other.Start + len(other.Quote)
	other.StartLine, other.EndLine = 2, 2
	if err := ValidateEvidence(s, other); err != nil {
		t.Fatalf("fixture's package declaration was not cited correctly: %v", err)
	}
	if _, ok := localScopeForCandidate(s, Finding{Category: "CM-G03", Evidence: other}); ok {
		t.Fatal("same-named declaration at an unrelated location was classified as local")
	}
}

func TestDiscoveryVariableScopeThroughUnifiedReview(t *testing.T) {
	dir, s := testDetectionSnapshot(t, strings.Replace(variableScopeFixture, "var entries []string\n", "", 1), "", "v2.3.4")
	discoverySourceChecks(&s)
	local := s.discoveryVariableScope.localVarDecl[0]
	discovery, review := false, false
	caller := func(_ context.Context, _ ModelConfig, _ string, input, output interface{}) (Usage, error) {
		usage := Usage{Requests: 1, InputTokens: 10, OutputTokens: 10, CostKnownUSD: true}
		switch out := output.(type) {
		case *ModelOutput:
			discovery = true
			scope := input.(map[string]interface{})["go_declaration_scope"].(*sourceVariableScope)
			if len(scope.PackageVars) != 0 || len(scope.Files) != 1 {
				t.Fatal("unexpected scope across a local declaration")
			}
			out.Findings = []ModelFinding{{Category: "CM-G03", Evidence: local.Declaration, Reason: "The variable entries is a mutable package state.", Preconditions: "The renderer is called.", Suggestion: "Move its state out of package scope."}}
		case *ReviewOutput:
			review = true
			candidate := input.(map[string]interface{})["candidates"].([]map[string]interface{})[0]
			if candidate["host_local_variable_declaration"] != local {
				t.Fatal("candidate review lost its exact lexical counterevidence")
			}
			out.Decisions = []ReviewDecision{{ID: candidate["candidate_id"].(string), Disposition: "withdraw", Basis: "变量声明位于函数体内，该全局变量主张应撤销。", Claims: []EvidenceClaim{}}}
		default:
			t.Fatalf("unexpected output type %T", output)
		}
		return usage, nil
	}
	r, err := runUnified(context.Background(), Store{Root: t.TempDir()}, Request{Path: dir, Project: "lexical-scope", Mode: "audit", Model: qualityTestConfig()}, caller)
	if err != nil || !discovery || !review || len(r.Quality.Candidates) != 1 || r.Quality.Candidates[0].Disposition != "withdraw" || r.Quality.Execution != "COMPLETE" || len(r.Findings) != 0 {
		t.Fatalf("unified scope review was not completed: %v", err)
	}
}
