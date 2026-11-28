package audit

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestDiagnosticTimeWitnessHasClosedScopeAndSeparateActor(t *testing.T) {
	code := `package p
import("time";"strconv";"chainmaker.org/chainmaker/contract-sdk-go/v2/sdk")
func render(raw string)string{sdk.Instance.Log(strconv.FormatInt(time.Now().UnixNano(),10));return raw}`
	for _, tc := range []struct {
		name, source, version string
		want                  bool
	}{
		{"only log", code, "v2.3.4", true},
		{"returned time", strings.Replace(code, "return raw", "return strconv.FormatInt(time.Now().UnixNano(),10)", 1), "v2.3.4", false},
		{"extra write", strings.Replace(code, ";return raw", `;_ = sdk.Instance.PutState("k","f","x");return raw`, 1), "v2.3.4", false},
		{"different SDK", code, "v9.0.0", false},
		{"custom logger", strings.Replace(code, "sdk.Instance.Log", "customLog", 1), "v2.3.4", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dir, _ := qualityFixture(t, tc.source)
			os.WriteFile(filepath.Join(dir, "go.mod"), []byte("module test\ngo 1.18\nrequire chainmaker.org/chainmaker/contract-sdk-go/v2 "+tc.version+"\n"), 0600)
			s, e := SnapshotDir(dir)
			if e != nil {
				t.Fatal(e)
			}
			f := Finding{Category: "CM-G01", Reason: "仅用于日志，不构成CM-G01", Preconditions: "无业务影响", Suggestion: "无需修复"}
			for _, file := range s.Manifest.Files {
				if file.Path == "main.go" {
					start := strings.Index(string(file.Data), "time.Now()")
					line := strings.Count(string(file.Data[:start]), "\n") + 1
					f.Evidence = Evidence{File: file.Path, Start: start, End: start + len("time.Now()"), StartLine: line, EndLine: line, Quote: "time.Now()"}
				}
			}
			w := diagnosticTimeWitness(s, f)
			if (w != nil) != tc.want {
				t.Fatalf("witness=%+v", w)
			}
			if !tc.want {
				return
			}
			d := ReviewDecision{ID: "one", Disposition: "accept", Basis: "不构成CM-G01，仅日志"}
			out, err := applyReview(s, []CandidateRecord{{ID: "one", Original: f, Draft: f}}, ReviewOutput{Decisions: []ReviewDecision{d}}, sdkReference(s))
			if err != nil || out[0].Disposition != "withdraw" || out[0].Proposal.Disposition != "accept" || out[0].HostDecision == nil || out[0].HostDecision.SourceDigest != s.Digest {
				t.Fatalf("source actor/model provenance lost: %v %+v", err, out)
			}
		})
	}
}
