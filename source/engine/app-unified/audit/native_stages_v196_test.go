package audit

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
)

func stageFixture196(t *testing.T) Snapshot {
	t.Helper()
	source := strings.Replace(transferTestSource(true, false), "senderBalance-=amount;", "amount++;senderBalance-=amount;", 1)
	return transferFixture(t, source)
}
func oneStageTrace196(t *testing.T, s Snapshot) NativeStageTrace196 {
	t.Helper()
	a := SourceNativeStages196(s)
	if len(a.Traces) != 1 {
		t.Fatalf("missing unique stage-bound path: %s", JSON(a))
	}
	return a.Traces[0]
}
func TestV196NativeStagesCompareAll16IndependentlyCompiledCases(t *testing.T) {
	root := os.Getenv("AUDIT_PROJECT_ROOT")
	if root == "" {
		t.Skip("requires pinned authored arithmetic oracle")
	}
	p := filepath.Join(root, "outputs", "arithmetic-stages-v196", "observations.json")
	raw, e := os.ReadFile(p)
	if e != nil {
		t.Fatal(e)
	}
	var oracle struct {
		Status string               `json:"status"`
		Rows   []NativeStageCase196 `json:"rows"`
	}
	if e = json.Unmarshal(raw, &oracle); e != nil {
		t.Fatal(e)
	}
	if len(oracle.Rows) != 16 || oracle.Status != "PASS_AUTHORED_NATIVE_ARITHMETIC_ONLY" {
		t.Fatal("unverified arithmetic data")
	}
	verified, e := os.ReadFile(filepath.Join(root, "outputs", "arithmetic-stages-v196", "oracle-verified.json"))
	if e != nil {
		t.Fatal(e)
	}
	var binding struct {
		SHA string `json:"observations_sha256"`
	}
	if json.Unmarshal(verified, &binding) != nil || Hash(raw) != binding.SHA {
		t.Fatal("oracle bytes changed")
	}
	trace := oneStageTrace196(t, stageFixture196(t))
	for _, want := range oracle.Rows {
		got := evaluateNativeStages196(trace.kernel, want.Input)
		if !reflect.DeepEqual(got, want) {
			t.Fatalf("operation stage differs from actual compiled Go: got=%s want=%s", JSON(got), JSON(want))
		}
	}
}
func TestV196NativeStageEvidenceAndOriginalVersusMutatedAmount(t *testing.T) {
	s := stageFixture196(t)
	trace := oneStageTrace196(t, s)
	if trace.SourceDigest != s.Digest || trace.Version != NativeStageVersion196 || !strings.HasPrefix(trace.ID, "ns_") {
		t.Fatal("unbound identity")
	}
	if len(trace.Stages) != 3 || !reflect.DeepEqual(trace.Stages[0].Inputs, []string{"A0", "1"}) || trace.Stages[0].Output != "A1" || !reflect.DeepEqual(trace.Stages[1].Inputs, []string{"S0", "A1"}) || !reflect.DeepEqual(trace.Stages[2].Inputs, []string{"R0", "A1"}) {
		t.Fatal("mutated amount version lost", trace.Stages)
	}
	for _, g := range trace.Guards {
		if g.Kind == "amount_below" || g.Kind == "insufficient_balance" || g.Kind == "receiver_upper_bound" {
			if g.AmountVersion != "A0" {
				t.Fatal("post-increment value incorrectly used in original guard", g)
			}
		}
		if e := ValidateEvidence(s, g.Evidence); e != nil {
			t.Fatal(e)
		}
	}
	for _, n := range trace.Stages {
		if e := ValidateEvidence(s, n.Evidence); e != nil {
			t.Fatal(e)
		}
	}
	for _, e := range append([]Evidence{trace.Evidence}, trace.SDKCalls...) {
		if err := ValidateEvidence(s, e); err != nil {
			t.Fatal(err)
		}
	}
	if len(trace.Cases) != 16 || len(trace.SDKCalls) != 5 {
		t.Fatal("conditional examples/operations missing", len(trace.Cases), len(trace.SDKCalls))
	}
}
func TestV196UnsupportedWidthNeverClaimsNativeArithmetic(t *testing.T) {
	got := evaluateNativeStages196(&transferKernel{}, NativeStageInput196{Bits: 16, Sender: "1", Receiver: "0", Amount: "0"})
	if got.Parsed || got.Allows || got.Rejected != "UNSUPPORTED_INT_WIDTH" || len(got.Steps) != 0 {
		t.Fatal(got)
	}
}
func TestV196UnsupportedMutationsRemainUnproved(t *testing.T) {
	base := strings.Replace(transferTestSource(true, false), "senderBalance-=amount;", "amount++;senderBalance-=amount;", 1)
	for name, source := range map[string]string{
		"no_increment":        transferTestSource(true, false),
		"double_increment":    strings.Replace(base, "amount++;", "amount++;amount++;", 1),
		"decrement":           strings.Replace(base, "amount++;", "amount--;", 1),
		"alias_mutation":      strings.Replace(base, "amount++;", "p:=&amount;(*p)++;", 1),
		"post_mutation_guard": strings.Replace(base, "amount++;", "amount++;if amount<0{return sdk.Error(\"new guard\")};", 1),
		"unchecked_write":     strings.Replace(base, transferSenderWrite, `_=sdk.Instance.PutStateFromKey(senderKey,strconv.Itoa(senderBalance));`, 1),
		"nonresponse":         strings.Replace(base, "func Move()protogo.Response", "func Move()string", 1),
	} {
		t.Run(name, func(t *testing.T) {
			if a := SourceNativeStages196(transferFixture(t, source)); len(a.Traces) != 0 {
				t.Fatalf("unsupported source promoted: %s", JSON(a))
			}
		})
	}
}
func TestV196RenamedAndAliasedSourceUsesObjectsNotNames(t *testing.T) {
	source := strings.Replace(transferTestSource(true, false), "senderBalance-=amount;", "amount++;senderBalance-=amount;", 1)
	source = strings.NewReplacer("senderBalance", "debit", "receiverBalance", "credit", "amount", "units", "sdk.", "cm.", `"chainmaker.org/chainmaker/contract-sdk-go/v2/sdk"`, `cm "chainmaker.org/chainmaker/contract-sdk-go/v2/sdk"`).Replace(source)
	trace := oneStageTrace196(t, transferFixture(t, source))
	if trace.Symbols["A0"] != "units" || trace.Symbols["S0"] != "debit" || trace.Symbols["R0"] != "credit" {
		t.Fatal(trace.Symbols)
	}
}

func TestV196UnifiedSnapshotUsesOneBoundAnalysisAndKeepsOriginal195Control(t *testing.T) {
	source := strings.Replace(transferTestSource(true, false), "senderBalance-=amount;", "amount++;senderBalance-=amount;", 1)
	dir, _ := qualityFixture(t, source)
	if e := os.WriteFile(filepath.Join(dir, "go.mod"), []byte("module test\ngo 1.18\nrequire chainmaker.org/chainmaker/contract-sdk-go/v2 v2.3.4\n"), 0600); e != nil {
		t.Fatal(e)
	}
	for _, legacy := range []bool{false, true} {
		s := &unifiedSession{q: Request{Path: dir, LegacyNativeStagesForEvaluation: legacy}, r: Report{Quality: &QualityReport{Semantics: "UNREVIEWED", FixVerification: "NOT_TESTED"}}}
		if e := snapshotStage(context.Background(), s); e != nil {
			t.Fatal(e)
		}
		before := JSON(s.r.Quality.NativeStages196)
		data := sourceInput(s)
		if legacy {
			if s.source.nativeStages196 != nil || s.r.Quality.NativeStages196 != nil || data["native_transfer_stages"] != nil || data["native_transfer_stage_obligations"] != nil {
				t.Fatal("new196 context leaked into original195 replay")
			}
		} else {
			if s.source.nativeStages196 == nil || s.source.nativeStages196 != s.r.Quality.NativeStages196 || len(s.source.nativeStages196.Traces) != 1 {
				t.Fatal("same request analysis not reused")
			}
			if data["native_transfer_stages"] == nil || data["native_transfer_stage_obligations"] != nativeStageObligations196 || !reflect.DeepEqual(before, JSON(s.r.Quality.NativeStages196)) {
				t.Fatal("actual model view absent or mutates full source facts")
			}
			encoded := string(JSON(data["native_transfer_stages"]))
			if strings.Contains(encoded, `"quote"`) {
				t.Fatal("duplicate function source inserted instead of exact spans")
			}
		}
		if s.r.Quality.Semantics != "UNREVIEWED" || s.r.Quality.FixVerification != "NOT_TESTED" || s.r.Quality.SourceExecuted {
			t.Fatal("source arithmetic promoted to execution/approval")
		}
	}
}
