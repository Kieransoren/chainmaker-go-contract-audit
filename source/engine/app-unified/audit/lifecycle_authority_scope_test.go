package audit

import (
	"context"
	"strings"
	"testing"
)

const lifecycleHeader = "func (c *Catalog) InitContract() protogo.Response {"
const lifecycleFixture = `package app
import (
    "chainmaker.org/chainmaker/contract-sdk-go/v2/pb/protogo"
    "chainmaker.org/chainmaker/contract-sdk-go/v2/sdk"
)
type Catalog struct{}
` + lifecycleHeader + `
    return sdk.Success(nil)
}`

func lifecycleDiscoveryFixture(t *testing.T, policy string) (string, Snapshot, ModelFinding) {
	t.Helper()
	dir, s := testDetectionSnapshot(t, lifecycleFixture, policy, "v2.3.4")
	var ev Evidence
	for _, file := range s.Manifest.Files {
		if file.Path == "main.go" {
			start := strings.Index(string(file.Data), lifecycleHeader)
			line := strings.Count(string(file.Data[:start]), "\n") + 1
			ev = Evidence{file.Path, start, start + len(lifecycleHeader), line, line, lifecycleHeader}
		}
	}
	f := ModelFinding{Category: "CM-G06", Evidence: ev, Reason: "The InitContract method does not check the caller's organization.",
		Preconditions: "The caller is attempting to invoke the InitContract method.", Suggestion: "Check the caller organization before initialization."}
	return dir, s, f
}

func TestLifecyclePolicyScopeKeepsIndependentClaims(t *testing.T) {
	for _, test := range []struct {
		name, policy, reason, category string
		rejected                       bool
	}{
		{"unrelated policy", `{"protected_methods":{"publish":"onlyPublisher"}}`, "The InitContract method does not check the caller's organization.", "CM-G06", true},
		{"explicit lifecycle policy", `{"protected_methods":{"InitContract":"onlyPublisher"}}`, "The InitContract method does not check the caller's organization.", "CM-G06", false},
		{"declared route through shared code", `{"protected_methods":{"publish":"onlyPublisher"}}`, "The InitContract method is reused through protected publish.", "CM-G06", false},
		{"unrelated category", `{"protected_methods":{"publish":"onlyPublisher"}}`, "The InitContract method reads the environment.", "CM-G02", false},
	} {
		t.Run(test.name, func(t *testing.T) {
			_, s, proposed := lifecycleDiscoveryFixture(t, test.policy)
			proposed.Category, proposed.Reason = test.category, test.reason
			findings, diagnostics := ValidateModel(s, ModelOutput{Findings: []ModelFinding{proposed}})
			if len(findings) != 1 || len(diagnostics) != 0 {
				t.Fatalf("fixture should have exact evidence: %v", diagnostics)
			}
			if got := outOfPolicyLifecycleClaim(s, findings[0]) != ""; got != test.rejected {
				t.Fatalf("scope check rejected = %v, want %v", got, test.rejected)
			}
		})
	}
}

func TestLifecyclePolicyScopeRejectsBeforeReview(t *testing.T) {
	dir, _, proposed := lifecycleDiscoveryFixture(t, `{"protected_methods":{"publish":"onlyPublisher"}}`)
	calls := 0
	caller := func(_ context.Context, _ ModelConfig, _ string, input, output interface{}) (Usage, error) {
		calls++
		out, ok := output.(*ModelOutput)
		if !ok {
			t.Fatal("out-of-policy callback reached candidate review")
		}
		out.Findings = []ModelFinding{proposed}
		return Usage{Requests: 1, InputTokens: 10, OutputTokens: 10, CostKnownUSD: true}, nil
	}
	r, err := runUnified(context.Background(), Store{Root: t.TempDir()}, Request{Path: dir, Project: "lifecycle-context", Mode: "audit", Model: qualityTestConfig()}, caller)
	if err != nil || calls != 1 || len(r.Findings) != 0 || len(r.Quality.RejectedModel) != 1 || r.Quality.Execution != "PARTIAL" {
		t.Fatalf("rejected proposal was not preserved: %v, calls=%d", err, calls)
	}
	for _, d := range r.Diagnostics {
		if d.Code == lifecyclePolicyCheck {
			return
		}
	}
	t.Fatal("the report did not explain the rejection")
}
