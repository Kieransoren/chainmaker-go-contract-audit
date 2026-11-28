package audit

import (
	"context"
	"encoding/json"
	"strings"
	"testing"
)

const fixedRangeFixture = `package example
import "errors"
const maxPoints = int64(1_000_000_000)
func checkPoints(points int64) error {
    if points <= 0 || maxPoints < points {
        return errors.New("out of range")
    }
    return nil
}`

func TestDiscoveryFixedRangeRequiresImmutableBoundAndError(t *testing.T) {
	for _, test := range []struct {
		name, old, replacement string
		want                   bool
	}{
		{"typed constant and reversed upper bound", "", "", true},
		{"mutable bound", "const maxPoints", "var maxPoints", false},
		{"value accepted in the rejected branch", `return errors.New("out of range")`, "return nil", false},
		{"different operand", "maxPoints < points", "maxPoints < 1", false},
		{"both branches use lower bounds", "maxPoints < points", "points < maxPoints", false},
		{"conditional bound requires both comparisons", "||", "&&", false},
	} {
		t.Run(test.name, func(t *testing.T) {
			code := fixedRangeFixture
			if test.old != "" {
				code = strings.Replace(code, test.old, test.replacement, 1)
			}
			_, source := testDetectionSnapshot(t, code, "", "v2.3.4")
			discoverySourceChecks(&source)
			facts := source.discoveryFixedRanges
			if (len(facts) != 0) != test.want {
				t.Fatalf("wrong fixed range context: %+v", facts)
			}
			if test.want && (len(facts) != 1 || facts[0].Min != 1 || facts[0].Max != 1_000_000_000 ||
				facts[0].Condition != "points <= 0 || maxPoints < points" || facts[0].Guard.File != "main.go") {
				t.Fatalf("wrong range or source witness: %+v", facts)
			}
		})
	}
}

func TestDiscoveryFixedRangesThroughUnifiedAudit(t *testing.T) {
	dir, source := testDetectionSnapshot(t, fixedRangeFixture, "", "v2.3.4")
	discoverySourceChecks(&source)
	s := unifiedSession{source: source}
	input := map[string]interface{}{"files": []map[string]string{{"path": "main.go", "source": fixedRangeFixture}}}
	_, clipped := s.withDiscoveryFixedRanges("discovery", "", input, 60)
	if clipped["host_numeric_range_checks"] != nil || input["host_numeric_range_checks"] != nil {
		t.Fatal("optional numeric context should not displace complete source")
	}
	calls := 0
	caller := func(_ context.Context, _ ModelConfig, _ string, input, output interface{}) (Usage, error) {
		calls++
		wire, err := json.Marshal(input)
		if err != nil || !strings.Contains(string(wire), `"continuation_min_inclusive":1`) {
			t.Fatal("discovery did not receive the exact normalized range")
		}
		output.(*ModelOutput).Findings = []ModelFinding{}
		return Usage{Requests: 1, InputTokens: 10, OutputTokens: 10, CostKnownUSD: true}, nil
	}
	r, err := runUnified(context.Background(), Store{Root: t.TempDir()}, Request{Path: dir, Project: "checked-range", Mode: "audit", Model: qualityTestConfig()}, caller)
	if err != nil || calls != 1 || len(r.Findings) != 0 || r.Quality.Execution != "COMPLETE" {
		t.Fatalf("numeric observation changed the disposition or report scope: %v", err)
	}
}
