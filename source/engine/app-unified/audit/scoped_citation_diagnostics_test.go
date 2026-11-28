package audit

import "testing"

func TestScopedDiscoveryDistinguishesUnboundEvidence(t *testing.T) {
	const text = "package p\nvar sample = 1\n"
	const secondLine = len("package p\n")
	source := Snapshot{Manifest: Manifest{Files: []File{{Path: "main.go", Data: []byte(text)}}}}
	primary := []DiscoverySourceSpan{{File: "main.go", Start: 0, End: secondLine}}

	cases := []struct {
		name     string
		evidence Evidence
		want     string
	}{
		{"quote without matching source", Evidence{File: "main.go", Quote: "no matching line"}, "SCOPED_EVIDENCE_UNBOUND"},
		{"unaligned quote at outside offsets", Evidence{
			File: "main.go", Quote: "var sample = 2", Start: secondLine, End: len(text) - 1, StartLine: 2, EndLine: 2,
		}, "SCOPED_EVIDENCE_UNBOUND"},
		{"verified quote outside primary", Evidence{
			File: "main.go", Quote: "var sample = 1", Start: secondLine, End: len(text) - 1, StartLine: 2, EndLine: 2,
		}, "SCOPED_EVIDENCE_OUTSIDE_PRIMARY"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			s := &unifiedSession{source: source, r: Report{Quality: &QualityReport{}}}
			out := ModelOutput{Findings: []ModelFinding{{Category: "CM-G03", Evidence: tc.evidence}}}
			if !s.consumeDiscovery(out, primary) {
				t.Fatal("reported discovery processing failure")
			}
			if len(s.r.Quality.RejectedModel) != 1 || len(s.r.Findings) != 0 {
				t.Fatal("a rejected citation was lost or promoted")
			}
			if len(s.r.Diagnostics) != 1 || s.r.Diagnostics[0].Code != tc.want {
				t.Fatalf("diagnostics = %+v, want %s", s.r.Diagnostics, tc.want)
			}
		})
	}
}
