package audit

import (
	"context"
	"encoding/json"
	"strings"
	"testing"
)

func TestSourceBoundDiscoveryRuleReferences(t *testing.T) {
	const policy = `{"protected_methods":{"publish":"@storemap-role/v2 Origin catalog/publisher catalog/$note"}}`
	source := strings.Replace(strings.Replace(storeRoleFixture, "ROLE_CHECK", "", 1),
		`[]string{"current"}`, `[]string{note}`, 1)
	_, snapshot := storeRoleFixtureSource(t, source, policy, true)
	scan := Scan(snapshot)
	ids := objectDiscoveryRuleIDs(scan, snapshot)
	if len(ids) != 1 {
		t.Fatalf("expected one eligible rule, got %v", ids)
	}
	ctx := context.WithValue(context.Background(), objectDiscoveryFormatKey{}, []string{"CM-G06"})
	ctx = context.WithValue(ctx, objectRuleReferenceKey{}, ids)
	encoded, err := json.Marshal(pathResponseFormat(ctx))
	if err != nil || !strings.Contains(string(encoded), `"existing_rule_ids"`) ||
		!strings.Contains(string(encoded), `"enum":["`+ids[0]+`"]`) {
		t.Fatalf("response schema missing its bound rule: %s %v", encoded, err)
	}
	for _, tc := range []struct {
		name     string
		refs     []string
		provider string
		ok       bool
	}{
		{"bound", ids, "ollama-local", true},
		{"empty", nil, "ollama-local", true},
		{"unknown", []string{"unbound"}, "ollama-local", false},
		{"duplicate", []string{ids[0], ids[0]}, "ollama-local", false},
		{"external-provider", ids, "other", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s := unifiedSession{scan: scan, source: snapshot}
			s.q.Model.ProviderLabel = tc.provider
			s.r.RulesetVersion = RuleVersion
			s.r.Findings = append([]Finding(nil), scan.Findings...)
			s.r.Quality = &QualityReport{}
			s.consumeDiscovery(ModelOutput{Findings: []ModelFinding{}}, nil)
			s.recordDiscoveryRuleReferences(tc.refs)
			if s.partial == tc.ok || len(s.r.Findings) != 1 || s.r.Findings[0].ID != ids[0] {
				t.Fatalf("unexpected result: partial=%v findings=%v", s.partial, s.r.Findings)
			}
		})
	}
}
