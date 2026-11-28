package audit

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestScopedDiscoveryPartitionsOriginalSourceAndRevalidatesReceipt(t *testing.T) {
	root := t.TempDir()
	var contents strings.Builder
	contents.WriteString("package p\n\nfunc helper() int { return 1 }\n")
	for i := 0; i < 80; i++ {
		fmt.Fprintf(&contents, "// declaration %d %s\nfunc f%d() int { return helper() }\n", i, strings.Repeat("a", 770), i)
	}
	if err := os.WriteFile(filepath.Join(root, "main.go"), []byte(contents.String()), 0600); err != nil {
		t.Fatal(err)
	}
	source, err := SnapshotDir(root)
	if err != nil {
		t.Fatal(err)
	}
	packets := planScopedDiscovery(source, SDKReference{})
	if len(packets) < 2 || len(packets) > maxDiscoveryPackets {
		t.Fatal("unexpected number of packets", len(packets))
	}
	q := &QualityReport{Execution: "PARTIAL"}
	var primary strings.Builder
	related := false
	for _, packet := range packets {
		for _, span := range packet.Primary {
			primary.WriteString(span.Source)
		}
		for _, span := range packet.Related {
			related = related || strings.Contains(span.Source, "func helper()")
		}
		bytes := discoveryPacketBytes(packet)
		if bytes > qualityInputByteLimit {
			t.Fatal("oversized packet", bytes)
		}
		q.DiscoveryPackets = append(q.DiscoveryPackets, DiscoveryPacketReceipt{packetRanges(packet.Primary), packetRanges(packet.Related), packet.Omitted, bytes, "RECEIVED"})
		q.Calls = append(q.Calls, QualityCall{Stage: scopedDiscoveryStage, InputContextBytes: bytes, InputContextLimit: qualityInputByteLimit, PromptSHA: Hash([]byte(scopedDiscoveryPrompt))})
	}
	if primary.String() != contents.String() || !related {
		t.Fatal("partition lost original bytes or cross-packet helper source")
	}
	report := Report{SourceDigest: source.Digest, Quality: q}
	if !validateScopedDiscovery(source, report) {
		t.Fatal("valid receipt was rejected")
	}
	q.DiscoveryPackets[1].Primary[0].Digest = strings.Repeat("0", 64)
	if validateScopedDiscovery(source, report) {
		t.Fatal("modified byte-range receipt was accepted")
	}
}

func TestScopedDiscoveryRejectsCitationsOutsidePrimary(t *testing.T) {
	const text = "package p\nvar local = 1\n"
	s := &unifiedSession{source: Snapshot{Manifest: Manifest{Files: []File{{Path: "main.go", Data: []byte(text)}}}},
		r: Report{Quality: &QualityReport{}}}
	model := ModelOutput{Findings: []ModelFinding{{Category: "CM-G03", Evidence: Evidence{
		File: "main.go", Quote: "var local = 1", Start: len("package p\n"), End: len(text) - 1, StartLine: 2, EndLine: 2,
	}}}}
	if !s.consumeDiscovery(model, []DiscoverySourceSpan{{File: "main.go", Start: 0, End: len("package p\n")}}) ||
		len(s.r.Findings) != 0 || len(s.r.Quality.RejectedModel) != 1 || s.r.Diagnostics[0].Code != "SCOPED_EVIDENCE_OUTSIDE_PRIMARY" {
		t.Fatal("candidate citing another scope was not rejected")
	}
}
