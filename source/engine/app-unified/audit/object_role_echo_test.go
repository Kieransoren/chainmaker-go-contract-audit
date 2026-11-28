package audit

import (
	"strings"
	"testing"
)

func TestObjectRoleVerbatimEcho(t *testing.T) {
	const policy = `{"protected_methods":{"publish":"@storemap-role/v2 Origin catalog/publisher catalog/$note"}}`
	base := strings.Replace(strings.Replace(storeRoleFixture, "ROLE_CHECK", "", 1),
		`[]string{"current"}`, `[]string{note}`, 1)
	repeated := base + `
func unrelated(state *sdk.StoreMap, note string) error {
	return state.Set([]string{note}, []byte(note))
}
`
	_, source := storeRoleFixtureSource(t, repeated, policy, true)
	_, unique := storeRoleFixtureSource(t, base, policy, true)
	scan := Scan(source)
	if len(scan.Findings) != 1 {
		t.Fatalf("missing source finding: %+v", scan.Findings)
	}
	f := scan.Findings[0]
	model := ModelFinding{Category: f.Category, Evidence: Evidence{File: f.Evidence.File, Quote: f.Evidence.Quote},
		Reason: f.Reason, Preconditions: f.Preconditions, Suggestion: f.Suggestion}
	if objectRoleEchoID(scan, source, model) != f.ID || objectRoleEchoID(Scan(unique), unique, model) != "" {
		t.Fatal("exact copied fields should resolve only the duplicate source-text case")
	}
	for _, alter := range []func(*ModelFinding){
		func(m *ModelFinding) { m.Evidence = f.Evidence },
		func(m *ModelFinding) { m.Evidence.Quote += " " },
		func(m *ModelFinding) { m.Category = "CM-G07" },
		func(m *ModelFinding) { m.Reason += " Different route." },
		func(m *ModelFinding) { m.Preconditions += " Different entry." },
		func(m *ModelFinding) { m.Suggestion += " Additional advice." },
	} {
		draft := model
		alter(&draft)
		if objectRoleEchoID(scan, source, draft) != "" {
			t.Fatal("accepted a different or explicitly located candidate as an echo")
		}
	}
	s := unifiedSession{scan: scan, source: source}
	s.q.Model.ProviderLabel = "ollama-local"
	s.r.RulesetVersion = RuleVersion
	s.r.Quality = &QualityReport{}
	s.r.Findings = append([]Finding(nil), scan.Findings...)
	s.consumeDiscovery(ModelOutput{Findings: []ModelFinding{model}}, nil)
	if s.partial || len(s.r.Quality.ObjectRoleEchoes) != 1 || len(s.r.Findings) != 1 {
		t.Fatalf("unexpected echo publication: partial=%v, report=%+v", s.partial, s.r)
	}
	stamps := s.r.Quality.ObjectRoleEchoes
	if !validObjectRoleEchoes(scan, source, RuleVersion, stamps) {
		t.Fatal("recorded echo did not revalidate")
	}
	stamps[0].Draft.Suggestion += "changed"
	if validObjectRoleEchoes(scan, source, RuleVersion, stamps) {
		t.Fatal("tampered echo survived readback")
	}
}
