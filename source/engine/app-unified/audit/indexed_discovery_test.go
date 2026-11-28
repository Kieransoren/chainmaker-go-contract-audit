package audit

import (
	"bytes"
	"strings"
	"testing"
)

func TestIndexedDiscoveryAnchorsAreOriginalBytes(t *testing.T) {
	// A semicolon can place two Go declarations on one physical line.
	// Those partial line fragments travel as context and receive no IDs.
	raw := []byte("package fixture\r\n\r\nvar a = 1; var b = 2\r\n\r\nfunc f() int { return a }\r\n")
	source := Snapshot{Manifest: Manifest{Files: []File{{Path: "f.go", Data: raw}}}}
	packets := planScopedDiscoveryMode(source, SDKReference{}, true, true)
	if len(packets) != 1 {
		t.Fatalf("expected a single small packet, got %d", len(packets))
	}
	wire, anchors := indexedDiscoveryInput(packets[0])
	var reconstructed bytes.Buffer
	for _, span := range wire.Primary {
		for _, line := range strings.SplitAfter(span.NumberedSource, "\n") {
			_, text, _ := strings.Cut(line, "\t")
			reconstructed.WriteString(text)
		}
	}
	if !bytes.Equal(reconstructed.Bytes(), raw) || len(anchors) != 2 {
		t.Fatalf("source changed or a split line was indexed: %+v", anchors)
	}
	for _, e := range anchors {
		if ValidateEvidence(source, e) != nil || e.Quote != string(raw[e.Start:e.End]) {
			t.Fatalf("could not verify original evidence: %+v", e)
		}
	}
}

func TestIndexedDiscoveryChecksExactErrorPathAndRejectsUnknownID(t *testing.T) {
	const text = `package fixture
import (
    "strconv"
    "chainmaker.org/chainmaker/contract-sdk-go/v2/sdk"
    "chainmaker.org/chainmaker/contract-sdk-go/v2/pb/protogo"
)
func parsedValue(input string) protogo.Response {
    parsed, err := strconv.Atoi(input)
    if err != nil {
        _ = err.Error()
        return sdk.Error("invalid value")
    }
    _ = parsed
    return sdk.Success(nil)
}
`
	source := sdk230Snapshot()
	source.Manifest.Files = append(source.Manifest.Files, File{Path: "test.go", Data: []byte(text)})
	ref := detectionSDKForRules(source, RuleVersion)
	packets := planScopedDiscoveryMode(source, ref, true, true)
	if len(packets) != 1 {
		t.Fatal("could not prepare fixture")
	}
	packet := packets[0]
	_, anchors := indexedDiscoveryInput(packet)
	lineID := 0
	for i, e := range anchors {
		if strings.Contains(e.Quote, "parsed, err := strconv.Atoi(input)") {
			lineID = i + 1
		}
	}
	if lineID == 0 {
		t.Fatal("parse site has no valid line ID")
	}
	draft := indexedDraft{"CM-G05", lineID, "The code does not handle the error returned by strconv.Atoi.", "input is text", "return an error for invalid text"}
	invalid := draft
	invalid.EvidenceID = len(anchors) + 1
	rows, output := verifyIndexedDrafts(source, ref, packet, 1, scopedIndexedReply{[]indexedDraft{draft, invalid}})
	if len(rows) != 2 || len(output.Findings) != 0 || !strings.Contains(strings.Join(rows[0].Checks, ","), scopedCheckedParse) ||
		len(rows[1].Checks) != 1 || rows[1].Checks[0] != "SCOPED_EVIDENCE_ID_UNKNOWN" {
		t.Fatalf("incorrect dispositions: %+v", rows)
	}
	withoutCheck := strings.Replace(text, "if err != nil", "if parsed != 0", 1)
	source.Manifest.Files[2].Data = []byte(withoutCheck)
	if checkedParserBranch(source, anchors[lineID-1], ref) {
		t.Fatal("unrelated branch was counted as an error guard")
	}
}

func TestIndexedDiscoveryDistinguishesCommentsFromStatements(t *testing.T) {
	const text = "package fixture\n// Review source comment\nvar value = 1 // inline note\n"
	source := Snapshot{Manifest: Manifest{Files: []File{{Path: "test.go", Data: []byte(text)}}}}
	packets := planScopedDiscoveryMode(source, SDKReference{}, true, true)
	if len(packets) != 1 {
		t.Fatal("fixture did not fit in one packet")
	}
	_, anchors := indexedDiscoveryInput(packets[0])
	if len(anchors) != 3 || !indexedCommentLine(source, anchors[1]) || indexedCommentLine(source, anchors[2]) {
		t.Fatal("comment eligibility did not follow the source tokenizer")
	}
}
