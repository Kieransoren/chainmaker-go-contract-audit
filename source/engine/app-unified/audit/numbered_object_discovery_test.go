package audit

import (
	"context"
	"strings"
	"testing"
)

const numberedFixture = "package review\r\n\r\nfunc label() {\r\n\t// 复核记录\r\n\tprintln(\"审批\")\r\n\tprintln(\"审批\")\r\n}\r\n"

func TestR87NumberedDiscoveryBindsRepeatedTextAndRejectsUntrustedCoordinates(t *testing.T) {
	const path = "review.go"
	source := Snapshot{Digest: Hash([]byte(numberedFixture)), Manifest: Manifest{Files: []File{{Path: path, Data: []byte(numberedFixture)}}}}
	finding := func(line int) ModelFinding {
		return ModelFinding{Category: "CM-G03", Evidence: Evidence{File: path, StartLine: line},
			Reason: "Review the operation and its source.", Preconditions: "Entry is invoked.", Suggestion: "Preserve the required behavior."}
	}
	first, a := bindNumberedDiscoveryEvidence(source, finding(5), 0)
	second, b := bindNumberedDiscoveryEvidence(source, finding(6), 1)
	if a == nil || b == nil || first.Evidence.Start == second.Evidence.Start || first.Evidence.Quote != second.Evidence.Quote ||
		ValidateEvidence(source, second.Evidence) != nil || b.Original != finding(6) {
		t.Fatalf("a numbered reference did not select one exact physical line: %+v %+v", a, b)
	}
	for _, line := range []int{0, 2, 4, 9} {
		if _, row := bindNumberedDiscoveryEvidence(source, finding(line), 0); row != nil {
			t.Fatalf("blank, comment or unavailable line was bound: %d", line)
		}
	}
	wrong := finding(5)
	wrong.Evidence.Quote = first.Evidence.Quote
	if _, row := bindNumberedDiscoveryEvidence(source, wrong, 0); row != nil {
		t.Fatal("a numbered request contained a model-provided quote")
	}
	call := QualityCall{EvidenceProtocol: numberedDiscoveryPolicy, Stage: "discovery",
		RawOutput: string(JSON(ModelOutput{Findings: []ModelFinding{finding(5), finding(6)}}))}
	report := Report{Quality: &QualityReport{Calls: []QualityCall{call}, EvidenceBindings: []DiscoveryEvidenceBinding{*a, *b}}}
	if err := validateNumberedDiscoveryBindings(source, report); err != nil {
		t.Fatal(err)
	}
	report.Quality.EvidenceBindings[1].Bound = first.Evidence
	if validateNumberedDiscoveryBindings(source, report) == nil {
		t.Fatal("saved evidence accepted a different occurrence")
	}
}

func TestR87NumberedObjectWireUsesCompleteSnapshotAndRetainsRuleReferences(t *testing.T) {
	const path = "review.go"
	s := &unifiedSession{q: Request{Model: ModelConfig{ProviderLabel: "ollama-local"}},
		source: Snapshot{Manifest: Manifest{Files: []File{{Path: path, Data: []byte(numberedFixture)}}}}}
	ctx := context.WithValue(context.Background(), objectDiscoveryFormatKey{}, []string{"CM-G06"})
	ctx = context.WithValue(ctx, objectRuleReferenceKey{}, []string{"existing-id"})
	input := map[string]interface{}{"files": []map[string]string{{"path": path, "source": numberedFixture}}, "preserved": true}
	c, prompt, wire := s.numberedObjectDiscovery(ctx, "discovery", verifiedLineDiscoveryOutput, input, 4096)
	format := string(JSON(numberedDiscoveryFormat(c)))
	if numberedEvidenceProtocol(c) != numberedDiscoveryPolicy || !strings.Contains(format, `"start_line"`) ||
		strings.Contains(format, `"quote"`) || !strings.Contains(format, `"existing_rule_ids"`) || !strings.Contains(format, `"existing-id"`) ||
		strings.Contains(prompt, verifiedLineDiscoveryOutput) || wire.(map[string]interface{})["preserved"] != true {
		t.Fatalf("invalid numbered model request: %s", format)
	}
	files := input["files"].([]map[string]string)
	if files[0]["source"] != numberedFixture {
		t.Fatal("original input mutated")
	}
	files[0]["source"] = "package review"
	if alternate, _, _ := s.numberedObjectDiscovery(ctx, "discovery", verifiedLineDiscoveryOutput, input, 4096); numberedDiscoveryFormat(alternate) != nil {
		t.Fatal("numbering enabled for a truncated file")
	}
}
