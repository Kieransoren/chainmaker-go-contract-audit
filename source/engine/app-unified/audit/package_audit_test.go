package audit

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func packageAgentFixture(t *testing.T) (string, Snapshot) {
	t.Helper()
	dir := t.TempDir()
	sources := map[string]string{
		"go.mod": "module example\ngo 1.18\nrequire chainmaker.org/chainmaker/contract-sdk-go/v2 v2.3.4\n",
		"main.go": `package shared
import ("time"; companion "example/lib")
func main(){_ = time.Now(); _ = companion.Marker}
`,
		"lib/lib.go": "package shared\nimport \"time\"\nconst Marker=1\nfunc elsewhere(){_ = time.Now()}\n",
	}
	if err := os.Mkdir(filepath.Join(dir, "lib"), 0700); err != nil {
		t.Fatal(err)
	}
	for name, content := range sources {
		if err := os.WriteFile(filepath.Join(dir, name), []byte(content), 0600); err != nil {
			t.Fatal(err)
		}
	}
	s, err := SnapshotDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	return dir, s
}

func TestR04PackageAgentUsesIsolatedCallsAndSharedJournal(t *testing.T) {
	dir, source := packageAgentFixture(t)
	store := Store{Root: t.TempDir()}
	request := Request{Path: dir, Project: "package-agent", Mode: "audit", Model: qualityTestConfig(), CheckpointID: NewID()}
	calls := 0
	caller := func(_ context.Context, _ ModelConfig, prompt string, data, out interface{}) (Usage, error) {
		calls++
		wire := string(JSON(data))
		root := calls == 1 || calls == 3
		if !strings.Contains(prompt, "Calls through imports are unresolved") ||
			root != strings.Contains(wire, "main.go") || root == strings.Contains(wire, "lib/lib.go") {
			t.Fatalf("unexpected source scope in call %d", calls)
		}
		switch v := out.(type) {
		case *ModelOutput:
			v.Findings = []ModelFinding{}
		case *ReviewOutput:
			// The package is part of the call and report binding. Each
			// partition can use the existing candidate-ID protocol.
			v.Decisions = []ReviewDecision{{ID: "candidate-0001", Disposition: "unresolved", Basis: "源码调用影响待复核"}}
		}
		return Usage{Requests: 1, InputTokens: 10, OutputTokens: 3, CostKnownUSD: true}, nil
	}
	first, err := runUnified(context.Background(), store, request, caller)
	if err != nil || len(first.Quality.Packages) != 2 || calls != 4 {
		t.Fatalf("package calls=%d, error=%v", calls, err)
	}
	if first.SourceDigest != source.Digest || first.AnalysisStatus != "PARTIAL" ||
		first.AIStatus != "OK" || first.Usage.Requests != 4 || first.Usage.InputTokens != 40 ||
		len(first.Quality.Packages[0].LocalImports) != 1 || first.Quality.Packages[0].LocalImports[0] != "lib" {
		t.Fatalf("unexpected report binding or usage: %+v", first)
	}
	for i, call := range first.Quality.Calls {
		if call.PackageDirectory != []string{".", "lib", ".", "lib"}[i] {
			t.Fatal("package calls out of order")
		}
	}
	if _, _, err := store.Load(first.ID); err != nil {
		t.Fatal("valid package report did not reload", err)
	}
	request.ResumeCheckpoint = true
	again, err := runUnified(context.Background(), store, request, caller)
	if err != nil || calls != 4 || again.Usage.Requests != 0 || again.Quality.Recovery.ReplayedCalls != 4 {
		t.Fatalf("journal replay requested provider again or lost calls: %d / %v", calls, err)
	}
	first.Quality.Packages[0].Quality.Candidates[0].Draft.Evidence = first.Quality.Packages[1].Quality.Candidates[0].Draft.Evidence
	if err := validateReportEffectScopes(source, first); err == nil {
		t.Fatal("foreign package quote accepted")
	}
}

func TestR04UnknownUsageStopsLaterPackages(t *testing.T) {
	dir, _ := packageAgentFixture(t)
	calls := 0
	r, err := runUnified(context.Background(), Store{Root: t.TempDir()},
		Request{Path: dir, Project: "package-unknown", Mode: "audit", Model: qualityTestConfig()},
		func(_ context.Context, _ ModelConfig, _ string, _ interface{}, out interface{}) (Usage, error) {
			calls++
			out.(*ModelOutput).Findings = []ModelFinding{}
			return Usage{Requests: 1, InputTokens: -1, OutputTokens: -1}, nil
		})
	if err != nil || calls != 1 || r.AnalysisStatus != "PARTIAL" || r.Usage.InputTokens != -1 {
		t.Fatalf("unknown usage did not halt other package calls: %d, %v", calls, err)
	}
}
