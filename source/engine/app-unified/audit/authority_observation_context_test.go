package audit

import (
	"context"
	"os"
	"path/filepath"
	"testing"
)

func authorityObservationFixture(t *testing.T) (string, Snapshot) {
	t.Helper()
	dir, _ := delegatedCoverageFixture(t, organizationAuditFixture)
	line := storeRoleSDK + " v2.3.4 " + delegatedOrganizationSDKSum + "\n"
	if err := os.WriteFile(filepath.Join(dir, "go.sum"), []byte(line), 0600); err != nil {
		t.Fatal(err)
	}
	source, err := SnapshotDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	return dir, source
}

func TestAuthorityContextRequiresSourceBoundObservation(t *testing.T) {
	_, source := authorityObservationFixture(t)
	paths := Scan(source).SecurityPaths
	if len(paths) != 1 {
		t.Fatalf("unexpected fixture paths: %+v", paths)
	}
	row := paths[0]
	context := sourceAuthorityContext(source, paths)
	if len(context.Observations) != 1 {
		t.Fatalf("expected a source-bound observation: %+v", context)
	}
	proof := context.Observations[0]
	if proof.Entry != "publish" || proof.PolicyGuard != "onlyPublisher" || proof.IdentityScope != "TRANSACTION_SENDER_ORGANIZATION" ||
		proof.DenyBeforeWrite != authorityLocation(row.Authorities[0].Decision) || len(proof.Writes) != 1 || proof.Writes[0] != authorityLocation(row.Effects[0]) {
		t.Fatalf("wrong projection: %+v", proof)
	}
	for _, test := range []struct {
		name string
		edit func(*SecurityPath)
	}{
		{"undeclared entry", func(p *SecurityPath) { p.Entry = "other" }},
		{"route without write", func(p *SecurityPath) { p.Effects = nil }},
		{"route without guard", func(p *SecurityPath) { p.Authorities = nil }},
		{"ordinary finding path", func(p *SecurityPath) { p.FindingID = "finding-0001" }},
		{"wrong source quote", func(p *SecurityPath) { p.Authorities[0].Decision.Quote += " " }},
	} {
		t.Run(test.name, func(t *testing.T) {
			modified := row
			modified.Authorities = append([]AuthorityBinding(nil), row.Authorities...)
			test.edit(&modified)
			if p := sourceAuthorityContext(source, []SecurityPath{modified}); len(p.Observations) != 0 {
				t.Fatalf("unsupported observation exposed: %+v", p)
			}
		})
	}
}

func TestAuthorityContextInUnifiedDiscovery(t *testing.T) {
	dir, _ := authorityObservationFixture(t)
	called := false
	caller := func(_ context.Context, _ ModelConfig, _ string, input, output interface{}) (Usage, error) {
		called = true
		data := input.(map[string]interface{})
		p := data["host_authority_observations"].(authoritySourceContext)
		if len(p.Observations) != 1 || p.Observations[0].Entry != "publish" {
			t.Fatalf("discovery did not receive its bound authority path: %+v", p)
		}
		output.(*ModelOutput).Findings = []ModelFinding{}
		return Usage{Requests: 1, InputTokens: 10, OutputTokens: 10, CostKnownUSD: true}, nil
	}
	r, err := runUnified(context.Background(), Store{Root: t.TempDir()}, Request{Path: dir, Project: "authority-context", Mode: "audit", Model: qualityTestConfig()}, caller)
	if err != nil || !called || len(r.Findings) != 0 || r.Quality.Execution != "PARTIAL" || len(r.Quality.SecurityPaths) != 1 || r.Quality.SecurityPaths[0].Status != delegatedAuthorityReview {
		t.Fatalf("review-only observation changed report disposition: %v", err)
	}
}

func TestAuthorityContextBudgetAndCandidateScope(t *testing.T) {
	_, source := authorityObservationFixture(t)
	s := unifiedSession{source: source, r: Report{Quality: &QualityReport{SecurityPaths: Scan(source).SecurityPaths}}}
	input := map[string]interface{}{"files": []map[string]string{{"path": "main.go", "source": "source context"}}}
	if _, result := s.withSourceAuthorityContext("discovery", "", input, 20); result["host_authority_observations"] != nil {
		t.Fatal("optional authority evidence exceeded input budget")
	}
	for _, stage := range []string{"candidate_review", "candidate_review_repair"} {
		for _, category := range []string{"CM-G06", "CM-G03"} {
			input["candidates"] = []map[string]interface{}{{"finding": Finding{Category: category}}}
			_, result := s.withSourceAuthorityContext(stage, "", input, qualityInputByteLimit)
			if (result["host_authority_observations"] != nil) != (category == "CM-G06") || input["host_authority_observations"] != nil {
				t.Fatalf("unexpected context for %s %s", stage, category)
			}
		}
	}
}
