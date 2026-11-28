package audit

import (
	"context"
	"encoding/json"
	"strings"
	"testing"
)

func TestR76OnlyMeteredIndexedLocalDiscoveryUsesConstrainedDecoder(t *testing.T) {
	packet := indexedDiscoveryPacket{evidenceCount: 123}
	config := ModelConfig{ProviderLabel: "ollama-local", LocalContextTokens: 20480}
	ctx := context.Background()
	encoded, err := json.Marshal(discoveryResponseFormat(ctx, config, packet, &scopedIndexedReply{}))
	if err != nil {
		t.Fatal(err)
	}
	actual := string(encoded)
	if !strings.Contains(actual, `"type":"json_schema"`) ||
		!strings.Contains(actual, `"enum":["CM-G01","CM-G02","CM-G03","CM-G04","CM-G05","CM-G06"]`) ||
		!strings.Contains(actual, `"evidence_id":{"maximum":123,"minimum":1,"type":"integer"}`) {
		t.Fatalf("response schema does not bind categories and evidence range: %s", actual)
	}
	request, err := json.Marshal(packet)
	if err != nil || strings.Contains(string(request), "evidenceCount") {
		t.Fatalf("local decoder metadata changed source packet: %s", request)
	}
	for _, input := range []struct {
		config ModelConfig
		output interface{}
	}{{ModelConfig{ProviderLabel: "ollama-local"}, &scopedIndexedReply{}},
		{ModelConfig{ProviderLabel: "deepseek-official", LocalContextTokens: 20480}, &scopedIndexedReply{}},
		{config, &ReviewOutput{}}, {config, &ModelOutput{}}} {
		format, err := json.Marshal(discoveryResponseFormat(ctx, input.config, packet, input.output))
		if err != nil || string(format) != `{"type":"json_object"}` {
			t.Fatalf("other stages or transports changed: %s", format)
		}
	}
	review := context.WithValue(ctx, pathResponseFormatKey{}, []string{"candidate-0001"})
	if actual := string(JSON(discoveryResponseFormat(review, config, packet, &ReviewOutput{}))); actual != string(JSON(pathResponseFormat(review))) {
		t.Fatalf("existing permission/reentry path review grammar changed: %s", actual)
	}
}

func TestR76DeclarationAnchorDoesNotReplaceExecutableEvidence(t *testing.T) {
	const input = "package sample\n\nimport \"time\"\n\ntype Handler struct {\n\tstatus int\n}\n\nvar count int\n\nfunc inspect() {\n\t_ = time.Now()\n}\n\nfunc now() { _ = time.Now() }\n"
	source := Snapshot{Manifest: Manifest{Files: []File{{Path: "main.go", Data: []byte(input)}}}}
	for _, c := range []struct {
		quote, category string
		held            bool
	}{
		{"package sample", "CM-G03", true},
		{"type Handler struct {", "CM-G03", true},
		{"func inspect() {", "CM-G01", true},
		{"func inspect() {", "CM-G06", false},
		{"func inspect() {", "CM-G07", false},
		{"var count int", "CM-G03", false},
		{"\t_ = time.Now()", "CM-G01", false},
		{"func now() { _ = time.Now() }", "CM-G01", false},
		{"var count int\n\nfunc inspect() {", "CM-G03", false},
	} {
		start := strings.Index(input, c.quote)
		line := strings.Count(input[:start], "\n") + 1
		e := Evidence{"main.go", start, start + len(c.quote), line, line + strings.Count(c.quote, "\n"), c.quote}
		f := Finding{Category: c.category, Evidence: e}
		if got := declarationOnlyDiscoveryEvidence(source, f); got != c.held {
			t.Errorf("%s %q: got %v, want %v", c.category, c.quote, got, c.held)
		}
	}
}
