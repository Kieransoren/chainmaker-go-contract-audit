package audit

import (
	"encoding/json"
	"testing"
)

func TestDelegationViewRechecksSourceAndPreservesReport(t *testing.T) {
	_, s := delegationFixture(t, nestedFixtureSource())
	r := Report{ID: "view-fixture", SourceDigest: s.Digest, Manifest: s.Manifest, Quality: &QualityReport{BusinessChecks: checkReplayRequirements(s)}}
	before := Hash(JSON(r))
	view := ReplayDelegationViews(s, r)
	if len(view.Bindings) != 1 || view.Bindings[0].Status != "SOURCE_RECHECKED_REVIEW_REQUIRED" || len(view.Bindings[0].Proof.Operations) != 3 {
		t.Fatal(string(JSON(view)))
	}
	if before != Hash(JSON(r)) {
		t.Fatal("view mutated report")
	}
	for _, mode := range []string{"key", "flow", "statement", "scope", "proof_removed", "source", "policy", "duplicate", "foreign_version"} {
		t.Run(mode, func(t *testing.T) {
			var changed Report
			if e := json.Unmarshal(JSON(r), &changed); e != nil {
				t.Fatal(e)
			}
			copySource := s
			c := &changed.Quality.BusinessChecks[0]
			switch mode {
			case "key":
				c.Delegation.Operations[1].Arguments[1].Value = "forged"
			case "flow":
				c.Delegation.Operations[1].ErrorFlow = "DISCARDED_THEN_NIL"
			case "statement":
				c.Delegation.Operations[1].SDKCall.Quote = "forged"
			case "scope":
				c.Scope = "all source safe"
			case "proof_removed":
				c.Delegation = nil
			case "source":
				copySource.Digest = "foreign"
			case "policy":
				c.Requirement.Namespace = "foreign"
			case "duplicate":
				changed.Quality.BusinessChecks = append(changed.Quality.BusinessChecks, *c)
			case "foreign_version":
				c.ToolVersion = "business-replay-delegation/99.0"
			}
			v := ReplayDelegationViews(copySource, changed)
			if len(v.Bindings) == 0 {
				t.Fatal("missing failure record")
			}
			for _, b := range v.Bindings {
				if b.Status != "SOURCE_BINDING_UNAVAILABLE" || b.Proof != nil {
					t.Fatal("unbound operation exposed", string(JSON(v)))
				}
			}
		})
	}
}
