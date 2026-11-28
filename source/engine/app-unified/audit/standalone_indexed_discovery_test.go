package audit

import (
	"context"
	"fmt"
	"strconv"
	"strings"
	"testing"
)

func standaloneIndexedFixture(t *testing.T) (string, Snapshot, ModelConfig) {
	t.Helper()
	var text strings.Builder
	text.WriteString("package sample\r\n")
	for i := 0; i < 90; i++ {
		fmt.Fprintf(&text, "// Fixture declaration %d %s\r\nfunc example%d() string {\r\n\treturn \"文本\"\r\n}\r\n",
			i, strings.Repeat("a", 650), i)
	}
	dir, snapshot := qualityFixture(t, text.String())
	config := qualityTestConfig()
	config.ProviderLabel = "ollama-local"
	config.LocalContextTokens = 20480
	return dir, snapshot, config
}

func TestScopedDiscoveryStandaloneIndexedReadback(t *testing.T) {
	dir, snapshot, config := standaloneIndexedFixture(t)
	const target = "\treturn \"文本\"\r"
	var calls, chosenLine int
	caller := func(ctx context.Context, c ModelConfig, prompt string, input, output interface{}) (Usage, error) {
		if review, ok := output.(*ReviewOutput); ok {
			review.Decisions = []ReviewDecision{}
			return Usage{}, nil
		}
		reply, ok := output.(*scopedIndexedReply)
		packet, indexed := input.(indexedDiscoveryPacket)
		if !ok || !indexed || len(prompt)+len(JSON(input)) > qualityInputByteLimit ||
			discoveryResponseFormat(ctx, c, input, output) == nil {
			return Usage{}, fmt.Errorf("expected bounded indexed request")
		}
		calls++
		reply.Findings = []indexedDraft{}
		if calls == 1 {
			seen := 0
			for _, span := range packet.Primary {
				for _, line := range strings.Split(span.NumberedSource, "\n") {
					id, original, _ := strings.Cut(line, "\t")
					if original != target {
						continue
					}
					seen++
					if seen == 2 {
						chosenLine, _ = strconv.Atoi(id)
					}
				}
			}
			if chosenLine == 0 {
				return Usage{}, fmt.Errorf("fixture has no second citable copy")
			}
			draft := indexedDraft{"CM-G04", chosenLine, "fixture observation", "fixture input", "keep normal output"}
			missing := draft
			missing.EvidenceID = packet.evidenceCount + 1
			reply.Findings = append(reply.Findings, draft, missing)
		}
		ctx.Value(qualityRawOutputKey{}).(func(string))(string(JSON(reply)))
		return Usage{}, nil
	}
	store := Store{Root: t.TempDir()}
	report, err := runUnified(context.Background(), store, Request{
		Path: dir, Project: "standalone indexed fixture", Mode: "audit", Model: config,
	}, caller)
	if err != nil {
		t.Fatal(err)
	}
	got, _, err := store.Load(report.ID)
	if err != nil {
		t.Fatal(err)
	}
	q := got.Quality
	if calls < 2 || q.Execution != "PARTIAL" || q.ScopedDiscoveryProtocol != standaloneIndexedDiscovery ||
		!validateScopedDiscovery(snapshot, got) || len(q.IndexedDiscovery) != 2 {
		t.Fatalf("indexed report did not round-trip, calls=%d, execution=%s, diagnostics=%+v", calls, q.Execution, got.Diagnostics)
	}
	row, rejected := q.IndexedDiscovery[0], q.IndexedDiscovery[1]
	expectedOffset := strings.Index(string(snapshot.Manifest.Files[0].Data), "func example1()") + len("func example1() string {\r\n")
	if row.EvidenceID != chosenLine || row.Evidence == nil || row.Evidence.Quote != target ||
		row.Evidence.Start != expectedOffset || ValidateEvidence(snapshot, *row.Evidence) != nil {
		t.Fatalf("second duplicate line was not bound to its exact bytes: %+v", row)
	}
	if rejected.Evidence != nil || len(rejected.Checks) != 1 || rejected.Checks[0] != "SCOPED_EVIDENCE_ID_UNKNOWN" {
		t.Fatalf("unknown evidence ID was not held: %+v", rejected)
	}
	q.ScopedDiscoveryProtocol = ""
	if validateScopedDiscovery(snapshot, got) {
		t.Fatal("indexed packet history was read as legacy")
	}
	q.ScopedDiscoveryProtocol = "not-a-protocol"
	if validateScopedDiscovery(snapshot, got) {
		t.Fatal("unrecognized protocol was accepted")
	}
	q.ScopedDiscoveryProtocol = standaloneIndexedDiscovery
	row.Evidence.Start++
	if validateScopedDiscovery(snapshot, got) {
		t.Fatal("edited host evidence was accepted")
	}
}

func TestScopedDiscoveryStandaloneIndexedPreDispatchCancellation(t *testing.T) {
	_, source, config := standaloneIndexedFixture(t)
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	r := Report{SourceDigest: source.Digest, RulesetVersion: RuleVersion, Quality: &QualityReport{
		SDK: detectionSDKForRules(source, RuleVersion), Execution: "PARTIAL",
	}}
	s := &unifiedSession{q: Request{Model: config}, source: source, r: r}
	data := sourceInput(s)
	if !s.scopedDiscovery(ctx, "fixture", data) || !s.partial || s.r.AIStatus != "FAILED" ||
		len(r.Quality.Calls) != 0 || len(r.Quality.DiscoveryPackets) < 2 ||
		!validateScopedDiscovery(source, s.r) {
		t.Fatal("cancelled indexed planning did not retain its valid pending receipts")
	}
	for _, packet := range r.Quality.DiscoveryPackets {
		if packet.Status != "PENDING" {
			t.Fatal("cancelled packet was dispatched")
		}
	}
}
