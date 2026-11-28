package audit

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

func recoveryKnownCaller(counter *int) qualityCaller {
	return func(ctx context.Context, c ModelConfig, p string, data, out interface{}) (Usage, error) {
		*counter++
		if v, ok := out.(*ModelOutput); ok {
			v.Findings = []ModelFinding{}
		} else {
			return Usage{}, fmt.Errorf("unexpected review")
		}
		if f, ok := ctx.Value(qualityRawOutputKey{}).(func(string)); ok {
			f(`{"findings":[]}`)
		}
		if f, ok := ctx.Value(qualityRequestHashKey{}).(func(string)); ok {
			f(Hash(JSON(data)))
		}
		return Usage{Requests: 1, InputTokens: 100, OutputTokens: 5, CostKnownUSD: true, CostEstimateUSD: 0.01}, nil
	}
}
func recoveryRequest(t *testing.T) (Store, Request) {
	t.Helper()
	dir, _ := qualityFixture(t, "package p\nfunc f()string{return \"value\"}\n")
	return Store{Root: filepath.Join(t.TempDir(), "runs")}, Request{Path: dir, Project: "recovery development", Version: "v1", Mode: "audit", Model: qualityTestConfig(), CheckpointID: NewID()}
}
func TestRecoveryWorkflowReusesExactCallsAndRunsGate(t *testing.T) {
	store, q := recoveryRequest(t)
	calls := 0
	first, e := runUnified(context.Background(), store, q, recoveryKnownCaller(&calls))
	if e != nil || calls != 1 || first.Usage.Requests != 1 || first.Usage.CostEstimateUSD != 0.01 {
		t.Fatal(e, calls, first.Usage)
	}
	q.ResumeCheckpoint = true
	second, e := runUnified(context.Background(), store, q, recoveryKnownCaller(&calls))
	if e != nil || calls != 1 || second.Usage.Requests != 0 || second.Usage.InputTokens != 0 || second.Usage.OutputTokens != 0 || second.Usage.CostEstimateUSD != 0 {
		t.Fatal(e, calls, second.Usage)
	}
	if second.Quality.Recovery == nil || second.Quality.Recovery.ReplayedCalls != 1 || !second.Quality.Recovery.Resumed {
		t.Fatal("no replay provenance")
	}
	if len(second.Quality.Calls) != 1 || second.Quality.Calls[0].Replay == nil || second.Quality.Calls[0].Replay.HistoricalUsage.Requests != 1 {
		t.Fatal("historical request omitted")
	}
	if second.Quality.Calls[0].Replay.HistoricalUsage.CostEstimateUSD != 0.01 {
		t.Fatal("historical charge omitted")
	}
	for _, name := range []string{"snapshot", "static", "discovery", "candidate_review", "quality_gate"} {
		found := false
		for _, stage := range second.Quality.Stages {
			if stage.Name == name {
				found = true
			}
		}
		if !found {
			t.Fatal("stage bypassed", name)
		}
	}
	if second.Gate != first.Gate || second.AnalysisStatus != first.AnalysisStatus || string(JSON(second.Findings)) != string(JSON(first.Findings)) || second.Quality.Semantics != "UNREVIEWED" || second.Quality.FixVerification != "NOT_TESTED" {
		t.Fatal("restored result bypassed policy")
	}
	for _, r := range []Report{first, second} {
		if _, _, e := store.Load(r.ID); e != nil {
			t.Fatal("report does not reload", e)
		}
	}
	entries, _ := os.ReadDir(filepath.Join(filepath.Dir(store.Root), "audit-checkpoints", q.CheckpointID))
	for _, v := range entries {
		b, _ := os.ReadFile(filepath.Join(filepath.Dir(store.Root), "audit-checkpoints", q.CheckpointID, v.Name()))
		if strings.Contains(string(b), q.Model.Key) {
			t.Fatal("credential persisted")
		}
	}
}
func TestRecoveryWorkflowBindingChangesPreventCalls(t *testing.T) {
	for _, change := range []string{"source", "project", "version", "model", "policy-switch", "resume-without-id", "non-audit"} {
		t.Run(change, func(t *testing.T) {
			store, q := recoveryRequest(t)
			calls := 0
			if _, e := runUnified(context.Background(), store, q, recoveryKnownCaller(&calls)); e != nil {
				t.Fatal(e)
			}
			q.ResumeCheckpoint = true
			switch change {
			case "source":
				if e := os.WriteFile(filepath.Join(q.Path, "main.go"), []byte("package p\nfunc f()string{return \"changed\"}\n"), 0600); e != nil {
					t.Fatal(e)
				}
			case "project":
				q.Project = "different"
			case "version":
				q.Version = "v2"
			case "model":
				q.Model.Model = "different-model"
			case "policy-switch":
				q.LegacyClaimEvidenceForEvaluation = true
			case "resume-without-id":
				q.CheckpointID = ""
			case "non-audit":
				q.Mode = "assist"
			}
			r, e := runUnified(context.Background(), store, q, recoveryKnownCaller(&calls))
			if calls != 1 {
				t.Fatal("provider reached after mismatch")
			}
			if e == nil && r.Quality.Execution != "PARTIAL" {
				t.Fatal("mismatch accepted")
			}
		})
	}
}
func TestRecoveryWorkflowUnknownUsageBlocksAllDispatch(t *testing.T) {
	store, q := recoveryRequest(t)
	calls := 0
	unknown := func(context.Context, ModelConfig, string, interface{}, interface{}) (Usage, error) {
		calls++
		return Usage{Requests: 1, InputTokens: -1, OutputTokens: -1}, fmt.Errorf("network result unknown")
	}
	first, e := runUnified(context.Background(), store, q, unknown)
	if e != nil || first.Quality.Execution != "PARTIAL" || calls != 1 {
		t.Fatal(e, calls)
	}
	q.ResumeCheckpoint = true
	second, e := runUnified(context.Background(), store, q, unknown)
	if e != nil || calls != 1 || second.Quality.Execution != "PARTIAL" || second.Usage.Requests != 0 {
		t.Fatal(e, calls, second.Usage)
	}
	if !second.Quality.Recovery.Blocked || second.Quality.Recovery.UnresolvedEffects != 1 {
		t.Fatal("historical unknown effect hidden by zero new requests")
	}
	directory := filepath.Join(filepath.Dir(store.Root), "audit-checkpoints", q.CheckpointID)
	if _, e = os.Stat(filepath.Join(directory, "call-001.unsettled.json")); e != nil {
		t.Fatal("lost unknown usage evidence", e)
	}
	if _, e = os.Stat(filepath.Join(directory, "call-001.result.json")); !os.IsNotExist(e) {
		t.Fatal("unknown became settled")
	}
}
func TestRecoveryWorkflowSubprocessCrashBoundary(t *testing.T) {
	store, q := recoveryRequest(t)
	// A static observation ensures a review follows a successfully recorded
	// discovery. The child then exits while the second effect is in flight.
	if e := os.WriteFile(filepath.Join(q.Path, "main.go"), []byte("package p\nvar counter int\nfunc f()int{counter++;return counter}\n"), 0600); e != nil {
		t.Fatal(e)
	}
	cmd := exec.Command(os.Args[0], "-test.run=^TestRecoveryWorkflowChild$")
	cmd.Env = append(os.Environ(), "BYNS_RECOVERY_CHILD=1", "BYNS_RECOVERY_SOURCE="+q.Path, "BYNS_RECOVERY_STORE="+store.Root, "BYNS_RECOVERY_ID="+q.CheckpointID)
	out, e := cmd.CombinedOutput()
	exit, ok := e.(*exec.ExitError)
	if !ok || exit.ExitCode() != 23 {
		t.Fatal("child did not stop in second call", e, string(out))
	}
	q.ResumeCheckpoint = true
	calls := 0
	report, e := runUnified(context.Background(), store, q, recoveryKnownCaller(&calls))
	if e != nil || calls != 0 || report.Quality.Recovery.ReplayedCalls != 1 || report.Quality.Execution != "PARTIAL" || report.Usage.Requests != 0 {
		t.Fatal("unsafe process resume", e, calls, report.Quality)
	}
	if len(report.Quality.Calls) < 2 || !strings.Contains(report.Quality.Calls[1].Error, "UNRESOLVED") {
		t.Fatal("unknown second call not exposed")
	}
}
func TestRecoveryWorkflowChild(t *testing.T) {
	if os.Getenv("BYNS_RECOVERY_CHILD") != "1" {
		return
	}
	q := Request{Path: os.Getenv("BYNS_RECOVERY_SOURCE"), Project: "recovery development", Version: "v1", Mode: "audit", Model: qualityTestConfig(), CheckpointID: os.Getenv("BYNS_RECOVERY_ID")}
	calls := 0
	known := recoveryKnownCaller(&calls)
	caller := func(ctx context.Context, c ModelConfig, p string, data, out interface{}) (Usage, error) {
		if calls == 1 {
			os.Exit(23)
		}
		return known(ctx, c, p, data, out)
	}
	_, e := runUnified(context.Background(), Store{Root: os.Getenv("BYNS_RECOVERY_STORE")}, q, caller)
	t.Fatal("child did not reach crash boundary", e)
}
func TestRecoveryWorkflowCompletedErrorReplaysWithoutCharge(t *testing.T) {
	store, q := recoveryRequest(t)
	calls := 0
	caller := func(ctx context.Context, c ModelConfig, p string, data, out interface{}) (Usage, error) {
		calls++
		return Usage{Requests: 1, InputTokens: 10, OutputTokens: 2, CostKnownUSD: true, CostEstimateUSD: .001}, fmt.Errorf("MODEL_SCHEMA_INVALID")
	}
	first, e := runUnified(context.Background(), store, q, caller)
	if e != nil || calls != 1 {
		t.Fatal(e, calls)
	}
	q.ResumeCheckpoint = true
	second, e := runUnified(context.Background(), store, q, caller)
	if e != nil || calls != 1 || second.Quality.Execution != first.Quality.Execution || second.Quality.Calls[0].Error != "MODEL_SCHEMA_INVALID" || second.Usage.Requests != 0 {
		t.Fatal(e, calls)
	}
}
func TestRecoveryWorkflowMetadataDoesNotPersistSecrets(t *testing.T) {
	store, q := recoveryRequest(t)
	calls := 0
	_, e := runUnified(context.Background(), store, q, recoveryKnownCaller(&calls))
	if e != nil {
		t.Fatal(e)
	}
	q.ResumeCheckpoint = true
	q.Model.Key = "rotated-unit-secret"
	report, e := runUnified(context.Background(), store, q, recoveryKnownCaller(&calls))
	if e != nil || calls != 1 || report.Quality.Recovery.ReplayedCalls != 1 {
		t.Fatal("credential rotation invalidates source binding", e, calls)
	}
	b, e := json.Marshal(report.Quality.Recovery)
	if e != nil || strings.Contains(string(b), q.Model.Key) {
		t.Fatal("key in report", e)
	}
}

func TestRecoveryWorkflowSettledPrefixContinuesNewReview(t *testing.T) {
	store, q := recoveryRequest(t)
	if e := os.WriteFile(filepath.Join(q.Path, "main.go"), []byte("package p\nvar counter int\nfunc f()int{counter++;return counter}\n"), 0600); e != nil {
		t.Fatal(e)
	}
	calls := 0
	caller := func(ctx context.Context, c ModelConfig, p string, data, out interface{}) (Usage, error) {
		calls++
		switch v := out.(type) {
		case *ModelOutput:
			v.Findings = []ModelFinding{}
		case *ReviewOutput:
			v.Decisions = []ReviewDecision{{ID: "candidate-0001", Disposition: "unresolved", Basis: "需要核对调用上下文与业务约束"}}
		default:
			t.Fatal("unexpected output type")
		}
		if f, ok := ctx.Value(qualityRawOutputKey{}).(func(string)); ok {
			f(string(JSON(out)))
		}
		if f, ok := ctx.Value(qualityRequestHashKey{}).(func(string)); ok {
			f(Hash(JSON(data)))
		}
		return Usage{Requests: 1, InputTokens: 100, OutputTokens: 5, CostKnownUSD: true, CostEstimateUSD: .01}, nil
	}
	full, e := runUnified(context.Background(), store, q, caller)
	if e != nil || calls != 2 {
		t.Fatal("full scripted control", e, calls)
	}
	// Construct the durable boundary after discovery settlement but before any
	// second intent. This is explicitly a prefix fixture, not a claimed crash.
	resumeStore := Store{Root: filepath.Join(t.TempDir(), "runs")}
	from := filepath.Join(filepath.Dir(store.Root), "audit-checkpoints", q.CheckpointID)
	to := filepath.Join(filepath.Dir(resumeStore.Root), "audit-checkpoints", q.CheckpointID)
	if e = os.MkdirAll(to, 0700); e != nil {
		t.Fatal(e)
	}
	for _, name := range []string{"binding.json", "call-001.intent.json", "call-001.result.json"} {
		b, err := os.ReadFile(filepath.Join(from, name))
		if err != nil {
			t.Fatal(err)
		}
		if err = os.WriteFile(filepath.Join(to, name), b, 0600); err != nil {
			t.Fatal(err)
		}
	}
	q.ResumeCheckpoint = true
	calls = 0
	restored, e := runUnified(context.Background(), resumeStore, q, caller)
	if e != nil || calls != 1 || restored.Usage.Requests != 1 || restored.Quality.Recovery.ReplayedCalls != 1 || restored.Quality.Recovery.Blocked {
		t.Fatal("prefix did not continue exactly one new review", e, calls)
	}
	if restored.Usage.CostEstimateUSD != .01 || full.Usage.CostEstimateUSD != .02 {
		t.Fatal("historical/new charges conflated")
	}
	if string(JSON(full.Findings)) != string(JSON(restored.Findings)) || string(JSON(full.Quality.Candidates)) != string(JSON(restored.Quality.Candidates)) || full.Gate != restored.Gate {
		t.Fatal("restored candidate or quality result differs")
	}
}
