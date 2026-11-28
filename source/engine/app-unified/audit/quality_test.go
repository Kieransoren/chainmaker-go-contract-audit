package audit

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func qualityFixture(t *testing.T, source string) (string, Snapshot) {
	t.Helper()
	dir := t.TempDir()
	if e := os.WriteFile(filepath.Join(dir, "main.go"), []byte(source), 0600); e != nil {
		t.Fatal(e)
	}
	s, e := SnapshotDir(dir)
	if e != nil {
		t.Fatal(e)
	}
	return dir, s
}
func qualityTestConfig() ModelConfig {
	return ModelConfig{Kind: "live", AllowLive: true, Endpoint: "http://127.0.0.1:1", Model: "test", Key: "unit-secret", ProviderLabel: "test", PriceSource: "unit-test free endpoint"}
}
func acceptDecision(c CandidateRecord) ReviewDecision {
	return ReviewDecision{ID: c.ID, Disposition: "accept", Basis: "source examined"}
}

func TestUnifiedAlwaysAnalyzesWholeSourceEvenWhenRulesQuiet(t *testing.T) {
	dir, _ := qualityFixture(t, "package p\nfunc f()string{return \"value\"}\n")
	calls := 0
	caller := func(_ context.Context, _ ModelConfig, p string, in, out interface{}) (Usage, error) {
		calls++
		if p != discoveryContract {
			t.Fatal("unexpected review")
		}
		if !strings.Contains(string(JSON(in)), "value") {
			t.Fatal("source not supplied")
		}
		out.(*ModelOutput).Findings = []ModelFinding{}
		return Usage{Requests: 1}, nil
	}
	r, e := runUnified(context.Background(), Store{Root: t.TempDir()}, Request{Path: dir, Project: "unknown quiet", Mode: "audit", Model: qualityTestConfig()}, caller)
	if e != nil || calls != 1 || r.Quality.Execution != "COMPLETE" || r.Gate != "REVIEW_REQUIRED" || r.Quality.SourceExecuted {
		t.Fatal(e, calls, r)
	}
	if len(r.Quality.Stages) != 6 || r.Quality.FixVerification != "NOT_TESTED" || r.Quality.Semantics != "UNREVIEWED" {
		t.Fatal("approval scope inflated")
	}
}

func TestUnifiedReviewWithdrawsButPreservesOriginalAndNeverApproves(t *testing.T) {
	dir, snapshot := qualityFixture(t, "package p\nimport (\"log\";\"time\")\nfunc f(){log.Print(time.Now())}\n")
	facts := Scan(snapshot).Findings
	if len(facts) != 1 {
		t.Fatal(facts)
	}
	calls := 0
	caller := func(_ context.Context, _ ModelConfig, p string, in, out interface{}) (Usage, error) {
		calls++
		if p == discoveryContract {
			out.(*ModelOutput).Findings = []ModelFinding{}
		} else {
			out.(*ReviewOutput).Decisions = []ReviewDecision{{ID: "candidate-0001", Disposition: "withdraw", Basis: "only logging; no replicated effect"}}
		}
		return Usage{Requests: 1}, nil
	}
	store := Store{Root: t.TempDir()}
	r, e := runUnified(context.Background(), store, Request{Path: dir, Project: "logging", Mode: "audit", Model: qualityTestConfig()}, caller)
	if e != nil || calls != 2 || len(r.Findings) != 0 || len(r.Quality.Candidates) != 1 || r.Quality.Candidates[0].Original.ID != facts[0].ID || r.Quality.Candidates[0].Disposition != "withdraw" {
		t.Fatal(e, r)
	}
	saved, _, e := store.Load(r.ID)
	if e != nil || saved.Gate != "REVIEW_REQUIRED" || saved.Quality.Semantics != "UNREVIEWED" {
		t.Fatal("withdrawal became human approval", e)
	}
}

func TestReviewFailureKeepsCandidatesAndUnknownUsage(t *testing.T) {
	dir, _ := qualityFixture(t, "package p\nimport \"time\"\nfunc f()int64{return time.Now().Unix()}\n")
	caller := func(_ context.Context, _ ModelConfig, p string, in, out interface{}) (Usage, error) {
		if p == discoveryContract {
			out.(*ModelOutput).Findings = []ModelFinding{}
			return Usage{Requests: 1, InputTokens: 3, OutputTokens: 2}, nil
		}
		return Usage{Requests: 1, InputTokens: -1, OutputTokens: -1}, fmt.Errorf("timeout")
	}
	r, e := runUnified(context.Background(), Store{Root: t.TempDir()}, Request{Path: dir, Project: "failure", Mode: "audit", Model: qualityTestConfig()}, caller)
	if e != nil || len(r.Findings) != 1 || r.Quality.Execution != "PARTIAL" || r.Usage.Requests != 2 || r.Usage.InputTokens != -1 || len(r.Quality.Candidates) != 1 {
		t.Fatal(e, r)
	}
}

func TestTypedReviewRejectsIdentityMutationAndExplicitAdviceGaps(t *testing.T) {
	_, s := qualityFixture(t, "package p\nimport \"chainmaker.org/chainmaker/contract-sdk-go/v2/sdk\"\nfunc f(){_=sdk.Instance.PutState(\"k\",\"f\",\"v\")}\n")
	f := Scan(s).Findings[0]
	ref := sdkReference(s)
	if len(ref.Methods) < 10 {
		t.Fatal("SDK reference missing")
	}
	record := CandidateRecord{ID: "one", Original: f}
	d := acceptDecision(record)
	for _, items := range [][]ReviewDecision{nil, {d, d}, {{ID: "foreign", Disposition: "accept", Basis: "b"}}} {
		if _, e := applyReview(s, []CandidateRecord{record}, ReviewOutput{Decisions: items}, ref); e == nil {
			t.Fatal("invalid binding accepted")
		}
	}
	changed := "changed"
	d.Patch = &ReviewPatch{Reason: &changed}
	if _, e := applyReview(s, []CandidateRecord{record}, ReviewOutput{Decisions: []ReviewDecision{d}}, ref); e == nil {
		t.Fatal("accept silently changed text")
	}
	d = acceptDecision(record)
	d.Disposition = "revise"
	advice := "使用 sdk.Instance.PutState(\"k\",\"f\",\"v\")"
	d.Patch = &ReviewPatch{Suggestion: &advice}
	out, e := applyReview(s, []CandidateRecord{record}, ReviewOutput{Decisions: []ReviewDecision{d}}, ref)
	if e != nil || out[0].Disposition != "unresolved" || !strings.Contains(strings.Join(out[0].Checks, ","), "ERROR_HANDLING") {
		t.Fatal(e, out)
	}
	advice = "检查 sdk.Instance.GetTxTime() 的错误"
	d.Patch = &ReviewPatch{Suggestion: &advice}
	out, e = applyReview(s, []CandidateRecord{record}, ReviewOutput{Decisions: []ReviewDecision{d}}, ref)
	if e != nil || out[0].Disposition != "unresolved" {
		t.Fatal("fabricated SDK call accepted", e)
	}
}

func TestNonnumericFieldDoesNotPassNumericOperationCheck(t *testing.T) {
	_, s := qualityFixture(t, "package p\nfunc f(params map[string]string)string{\nvalue:=params[\"file_hash\"]\nreturn value\n}\n")
	raw := s.Manifest.Files[0].Data
	a := strings.Index(string(raw), "value:=")
	b := a + len("value:=params[\"file_hash\"]")
	f := Finding{Category: "CM-G05", Evidence: Evidence{File: "main.go", Start: a, End: b, StartLine: 3, EndLine: 3, Quote: string(raw[a:b])}}
	if !strings.Contains(strings.Join(candidateChecks(s, f, sdkReference(s)), ","), "CATEGORY_EVIDENCE_OPERATION_MISMATCH") {
		t.Fatal("string field accepted as numeric finding")
	}
}

func TestGlobalDiagnosticsRecognitionRejectsBusinessReadsAndUnknownAliases(t *testing.T) {
	for _, body := range []struct {
		text       string
		diagnostic bool
	}{
		{"count++;log.Print(count);return \"value\"", true},
		{"count++;log.Print(count);return strconv.Itoa(count)", false},
		{"count++;log.Print(count);if count>2{return \"other\"};return \"value\"", false},
		{"count++;log.Print(strconv.Itoa(count));return \"value\"", false},
	} {
		_, s := qualityFixture(t, "package p\nimport (\"log\";\"strconv\")\nvar count int\nfunc f()string{"+body.text+"}\n")
		raw := s.Manifest.Files[0].Data
		a := strings.Index(string(raw), "count++")
		e := Evidence{File: "main.go", Start: a, End: a + len("count++"), StartLine: 4, EndLine: 4, Quote: "count++"}
		if got := diagnosticOnlyGlobal(s, e); got != body.diagnostic {
			t.Fatalf("diagnostic shape=%t expected=%t", got, body.diagnostic)
		}
	}
}

func TestReviewPatchPreservesUnchangedFieldsAndBindings(t *testing.T) {
	_, s := qualityFixture(t, "package p\nfunc f(){}\n")
	f := Finding{Category: "CM-G03", Reason: "original reason", Preconditions: "original trigger", Suggestion: "original action"}
	text := "new trigger"
	d := ReviewDecision{ID: "one", Disposition: "revise", Basis: "source-specific correction", Patch: &ReviewPatch{Preconditions: &text}}
	out, e := applyReview(s, []CandidateRecord{{ID: "one", Original: f, Draft: f}}, ReviewOutput{Decisions: []ReviewDecision{d}}, sdkReference(s))
	if e != nil {
		t.Fatal(e)
	}
	merged := patchFinding(out[0].Draft, out[0].Proposal.Patch)
	if merged.Reason != f.Reason || merged.Suggestion != f.Suggestion || merged.Preconditions != text || merged.Category != f.Category || merged.Evidence != f.Evidence {
		t.Fatal("patch changed unselected fields")
	}
}

func TestExcessStaticCandidatesRemainDownloadableWithoutPaidAnalysis(t *testing.T) {
	dir, _ := qualityFixture(t, "package p\nimport \"time\"\nfunc f(){\n"+strings.Repeat("_=time.Now()\n", 70)+"}\n")
	store := Store{Root: t.TempDir()}
	caller := func(context.Context, ModelConfig, string, interface{}, interface{}) (Usage, error) {
		t.Fatal("oversized result invoked model")
		return Usage{}, nil
	}
	r, e := runUnified(context.Background(), store, Request{Path: dir, Project: "overflow", Mode: "audit", Model: qualityTestConfig()}, caller)
	if e != nil || r.Quality.Execution != "PARTIAL" || r.Quality.StaticOverflow != 30 || len(r.Findings) != 40 || r.Usage.Requests != 0 {
		t.Fatal(e, r.Quality)
	}
	if _, _, e = store.Load(r.ID); e != nil {
		t.Fatal("bounded report is unreadable", e)
	}
	path, _ := store.Dir(r.ID)
	raw, e := os.ReadFile(filepath.Join(path, "raw-static-findings.json"))
	if e != nil || Hash(raw) != r.Quality.FullStaticSHA {
		t.Fatal("full findings were lost", e)
	}
}

func TestUnifiedReportRetainsDeployedRegistryWireStatusAndIntegrityChecks(t *testing.T) {
	dir, _ := qualityFixture(t, "package p\nfunc f(){}\n")
	store := Store{Root: t.TempDir()}
	caller := func(_ context.Context, _ ModelConfig, _ string, _ interface{}, out interface{}) (Usage, error) {
		out.(*ModelOutput).Findings = []ModelFinding{}
		return Usage{Requests: 1}, nil
	}
	r, e := runUnified(context.Background(), store, Request{Path: dir, Project: "wire-compat", Mode: "audit", Model: qualityTestConfig()}, caller)
	if e != nil || r.AnalysisStatus != "PATTERN_SCAN_COMPLETE" || r.Quality.Execution != "COMPLETE" {
		t.Fatal("wire status incompatible", e, r.AnalysisStatus)
	}
	ledger := MockLedger{Path: filepath.Join(t.TempDir(), "ledger.json")}
	receipt, e := Submit(context.Background(), store, r.ID, ledger)
	if e != nil || receipt.Status != "MOCK_CONFIRMED" {
		t.Fatal("deployed registry business logic rejected unified report", e, receipt)
	}
	_, raw, e := store.Load(r.ID)
	if e != nil {
		t.Fatal(e)
	}
	if Verify(context.Background(), raw, r.ID, ledger).Status != "MOCK_MATCH" {
		t.Fatal("original integrity failed")
	}
	changed := bytes.Replace(raw, []byte("wire-compat"), []byte("changed-compat"), 1)
	if Verify(context.Background(), changed, r.ID, ledger).Status != "MISMATCH" {
		t.Fatal("tampering undetected")
	}
}

func TestInvalidSourceRemainsPartialAndDoesNotInvokeModel(t *testing.T) {
	for _, kind := range []string{"live", "mock", "off"} {
		dir, _ := qualityFixture(t, "package p\nfunc {\n")
		c := qualityTestConfig()
		c.Kind = kind
		caller := func(context.Context, ModelConfig, string, interface{}, interface{}) (Usage, error) {
			t.Fatal("invalid source reached paid analysis")
			return Usage{}, nil
		}
		r, e := runUnified(context.Background(), Store{Root: t.TempDir()}, Request{Path: dir, Project: "invalid", Mode: "audit", Model: c}, caller)
		if e != nil || r.AnalysisStatus != "PARTIAL" || r.Quality.Execution != "PARTIAL" || r.Usage.Requests != 0 {
			t.Fatal("incomplete parse was masked", kind, e, r.AnalysisStatus, r.Quality.Execution)
		}
	}
}

func TestStateErrorCategoryCanReferenceUniquelyBoundHelperAcrossFiles(t *testing.T) {
	dir, s := qualityFixture(t, "package p\nfunc save(v string)error{return write(v)}\nfunc update(v string){_=save(v)}\n")
	helper := "package p\nimport \"chainmaker.org/chainmaker/contract-sdk-go/v2/sdk\"\nfunc write(v string)error{return sdk.Instance.PutState(\"k\",\"f\",v)}\n"
	if e := os.WriteFile(filepath.Join(dir, "helper.go"), []byte(helper), 0600); e != nil {
		t.Fatal(e)
	}
	s, e := SnapshotDir(dir)
	if e != nil {
		t.Fatal(e)
	}
	var raw []byte
	for _, file := range s.Manifest.Files {
		if file.Path == "main.go" {
			raw = file.Data
		}
	}
	a := strings.Index(string(raw), "save(v)")
	f := Finding{Category: "CM-G04", Evidence: Evidence{File: "main.go", Start: a, End: a + len("save(v)"), StartLine: 3, EndLine: 3, Quote: "save(v)"}, Suggestion: "检查错误并失败返回"}
	if strings.Contains(strings.Join(candidateChecks(s, f, sdkReference(s)), ","), "CATEGORY_EVIDENCE_OPERATION_MISMATCH") {
		t.Fatal("local state-call chain was ignored")
	}
}

func TestQualityProviderRejectsDuplicateFieldsAndConsumesWholeResponse(t *testing.T) {
	for _, raw := range []string{`{"decisions":[],"decisions":[]}`, `{"x":{"a":1,"a":2}}`, `{} {}`} {
		if rejectDuplicateKeys([]byte(raw)) == nil {
			t.Fatal("ambiguous JSON accepted")
		}
	}
	headers := make(chan struct{})
	release := make(chan struct{})
	done := make(chan error, 1)
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(200)
		w.(http.Flusher).Flush()
		close(headers)
		<-release
		json.NewEncoder(w).Encode(map[string]interface{}{"choices": []interface{}{map[string]interface{}{"message": map[string]string{"content": `{"findings":[]}`}, "finish_reason": "stop"}}, "usage": map[string]int{"prompt_tokens": 2, "completion_tokens": 3}})
	}))
	defer server.Close()
	c := qualityTestConfig()
	c.Endpoint = server.URL
	go func() {
		var out ModelOutput
		u, e := callQualityJSON(context.Background(), c, discoveryContract, map[string]string{"source": "package p"}, &out)
		if e == nil && (u.InputTokens != 2 || u.OutputTokens != 3) {
			e = fmt.Errorf("usage lost")
		}
		done <- e
	}()
	<-headers
	select {
	case <-done:
		t.Fatal("returned before body completion")
	default:
	}
	close(release)
	if e := <-done; e != nil {
		t.Fatal(e)
	}
}

func TestCancelledGraphJoinsInFlightStageBeforeSaving(t *testing.T) {
	dir, _ := qualityFixture(t, "package p\nfunc f(){}\n")
	entered := make(chan struct{})
	finish := make(chan struct{})
	done := make(chan Report, 1)
	caller := func(_ context.Context, _ ModelConfig, _ string, _ interface{}, out interface{}) (Usage, error) {
		close(entered)
		<-finish
		out.(*ModelOutput).Findings = []ModelFinding{}
		return Usage{Requests: 1}, nil
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go func() {
		r, _ := runUnified(ctx, Store{Root: t.TempDir()}, Request{Path: dir, Project: "cancel", Mode: "audit", Model: qualityTestConfig()}, caller)
		done <- r
	}()
	<-entered
	cancel()
	select {
	case <-done:
		t.Fatal("saved while stage still mutating")
	case <-time.After(25 * time.Millisecond):
	}
	if UnifiedResourceStats()["model"].Active < 1 {
		t.Fatal("lease released before caller completed")
	}
	close(finish)
	<-done
	if UnifiedResourceStats()["model"].Active != 0 {
		t.Fatal("model lease leaked")
	}
}
