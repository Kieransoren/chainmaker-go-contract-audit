package audit

import (
	"context"
	"fmt"
	"strings"
	"testing"
)

func TestScopedDiscoveryHandlesDerivedContextBudget(t *testing.T) {
	var text strings.Builder
	text.WriteString("package sample\n")
	for i := 0; i < 40; i++ {
		fmt.Fprintf(&text, "// Unit %d %s\nfunc derivedExample%d() string { return \"value\" }\n",
			i, strings.Repeat("a", 650), i)
	}
	_, source := qualityFixture(t, text.String())
	config := qualityTestConfig()
	config.ProviderLabel = "ollama-local"
	config.LocalContextTokens = 20480
	s := &unifiedSession{q: Request{Model: config}, source: source,
		r: Report{SourceDigest: source.Digest, RulesetVersion: RuleVersion,
			Quality: &QualityReport{SDK: detectionSDKForRules(source, RuleVersion), Execution: "PARTIAL"}}}
	data := sourceInput(s)
	if len(text.String()) >= qualityInputByteLimit || len(JSON(data)) <= qualityInputByteLimit {
		t.Fatal("fixture must fit as source while its complete derived context exceeds the budget")
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if !s.scopedDiscovery(ctx, "fixture", data) || !s.partial ||
		s.r.Quality.ScopedDiscoveryProtocol != standaloneIndexedDiscovery ||
		len(s.r.Quality.DiscoveryPackets) == 0 || len(s.r.Quality.Calls) != 0 ||
		!validateScopedDiscovery(source, s.r) {
		t.Fatal("derived-context overflow did not enter the bounded indexed path with valid pending receipts")
	}
}

func TestScopedDiscoveryKeepsWithinBudgetWholeRequest(t *testing.T) {
	_, source := qualityFixture(t, "package sample\nfunc small() string { return \"value\" }\n")
	config := qualityTestConfig()
	config.ProviderLabel = "ollama-local"
	config.LocalContextTokens = 20480
	s := &unifiedSession{q: Request{Model: config}, source: source,
		r: Report{SourceDigest: source.Digest, RulesetVersion: RuleVersion,
			Quality: &QualityReport{SDK: detectionSDKForRules(source, RuleVersion)}}}
	if s.scopedDiscovery(context.Background(), "fixture", sourceInput(s)) || s.partial ||
		len(s.r.Quality.DiscoveryPackets) != 0 || len(s.r.Quality.Calls) != 0 {
		t.Fatal("within-budget source left its normal whole-request route")
	}
}
