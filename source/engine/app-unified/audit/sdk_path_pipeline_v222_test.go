package audit

import (
	"context"
	"strings"
	"testing"
)

func TestV222SDKPathWholeEntryRepair(t *testing.T) {
	source := `package p
import("chainmaker.org/chainmaker/contract-sdk-go/v2/sdk";"chainmaker.org/chainmaker/contract-sdk-go/v2/pb/protogo";"os")
func fee()string{if os.Getenv("ZONE")=="north"{return "A"};return "B"}
func record(raw string)protogo.Response{return persist(fee()+raw)}
func persist(value string)protogo.Response{if e:=sdk.Instance.PutState("n","k",value);e!=nil{return sdk.Error(e.Error())};return sdk.Success([]byte(value))}`
	for _, fix := range []bool{false, true} {
		t.Run(map[bool]string{false: "keeps_false_prerequisite_partial", true: "one_bound_correction"}[fix], func(t *testing.T) {
			old := flowSnapshot211(t, map[string]string{"main.go": source})
			s := currentSnapshot207(t, old)
			f := flowFinding211(t, s, "main.go", `os.Getenv("ZONE")`, "CM-G02")
			dir := t.TempDir()
			for _, v := range s.Manifest.Files {
				if e := AtomicWrite(dir+"/"+v.Path, v.Data); e != nil {
					t.Fatal(e)
				}
			}
			bad := `固定raw，节点的ZONE分别为north与south，fee正常返回。`
			good := bad + `sdk.Instance.PutState返回nil错误。`
			reason := `fee读取环境值，record最终经persist写入链上状态并作为响应返回。`
			suggestion := `record直接return persist(raw)，保留persist中PutState错误检查与失败拒绝。`
			calls := 0
			seenPath := false
			caller := func(_ context.Context, _ ModelConfig, prompt string, input, output interface{}) (Usage, error) {
				calls++
				if prompt == discoveryContract {
					output.(*ModelOutput).Findings = []ModelFinding{{Category: f.Category, Evidence: f.Evidence, Reason: reason, Preconditions: bad, Suggestion: suggestion}}
				} else {
					seenPath = seenPath || strings.Contains(string(JSON(input)), SDKSuccessPathPolicy222)
					for _, v := range input.(map[string]interface{})["candidates"].([]map[string]interface{}) {
						d := ReviewDecision{ID: v["candidate_id"].(string), Disposition: "accept", Basis: reason}
						if strings.Contains(prompt, reviewRepairContract) && fix {
							d.Disposition = "revise"
							d.Patch = &ReviewPatch{Preconditions: &good}
						}
						output.(*ReviewOutput).Decisions = append(output.(*ReviewOutput).Decisions, d)
					}
				}
				return Usage{Requests: 1, InputTokens: 10, OutputTokens: 10, CostKnownUSD: true}, nil
			}
			r, e := runUnified(context.Background(), Store{Root: t.TempDir()}, Request{Path: dir, Project: "sdk-path222", Mode: "audit", Model: qualityTestConfig()}, caller)
			want := "PARTIAL"
			if fix {
				want = "COMPLETE"
			}
			if e != nil || r.Quality == nil || r.Quality.Execution != want || calls != 3 || !seenPath || r.Quality.ReviewRepair == nil || r.Quality.ReviewRepair.CallsAdded != 1 || r.Quality.Semantics != "UNREVIEWED" || r.Quality.FixVerification != "NOT_TESTED" {
				t.Fatalf("e=%v calls=%d path=%t report=%s", e, calls, seenPath, JSON(r))
			}
			if fix {
				if len(r.Findings) != 1 || len(r.Quality.Candidates) != 1 {
					t.Fatal("current result shape")
				}
				binding := r.Quality.Candidates[0].EnvironmentConditions241
				if binding == nil || binding.Incoming != good || r.Findings[0].Preconditions != binding.Text || !strings.Contains(binding.Text, good) || binding.Contract.SourceDigest != r.SourceDigest {
					t.Fatal("corrected model condition and source qualifier not retained")
				}
				calls = 0
				seenPath = false
				original240, oe := runUnified(context.Background(), Store{Root: t.TempDir()}, Request{Path: dir, Project: "sdk-path222-original240", Mode: "audit", Model: qualityTestConfig(), LegacyEffectiveConditionsForEvaluation: true}, caller)
				if oe != nil || original240.Quality == nil || original240.Quality.Execution != "COMPLETE" || len(original240.Findings) != 1 || original240.Findings[0].Preconditions != good || calls != 3 || !seenPath {
					t.Fatal("original240 exact-field control changed", oe, calls)
				}
			}
		})
	}
}

func TestV222SDKPathBoundCallsAndPins(t *testing.T) {
	source := `package p
import("chainmaker.org/chainmaker/contract-sdk-go/v2/sdk";"chainmaker.org/chainmaker/contract-sdk-go/v2/pb/protogo")
type C struct{};func(*C)Save(raw string)protogo.Response{err:=sdk.Instance.PutStateByte("n","k",[]byte(raw));if err!=nil{return sdk.Error("write")};sdk.Instance.Debugf("after");return sdk.Success([]byte(raw))}`
	old := flowSnapshot211(t, map[string]string{"main.go": source})
	s := currentSnapshot207(t, old)
	f := flowFinding211(t, s, "main.go", `PutStateByte`, "CM-G05")
	d := sourceSDKDependency216(s, f)
	if d == nil {
		t.Fatal("path missing")
	}
	for _, c := range []struct {
		text     string
		positive bool
	}{
		{`sdk.Instance.PutStateByte("n","k",[]byte(raw))返回nil错误。`, true},
		{`PutStateByte返回nil错误。`, true},
		{`sdk.Instance.PutStateByte("wrong","k",[]byte(raw))返回nil错误。`, false},
		{`other.Instance.PutStateByte("n","k",[]byte(raw))返回nil错误。`, false},
		{`fake("PutStateByte返回nil错误")正常返回。`, false},
		{`不要求PutStateByte返回nil错误。`, false},
		{`可能PutStateByte返回nil错误。`, false},
	} {
		t.Run(c.text, func(t *testing.T) {
			positive, denied := sourceSDKSuccessSpecified216(c.text, *d)
			if (positive && !denied) != c.positive {
				t.Fatalf("positive=%t denied=%t", positive, denied)
			}
		})
	}
	// Tampering remains a source-pin failure; an evaluation control disables the new path.
	before := s
	s.sdkPaths222 = false
	if sourceSDKDependency216(s, f) != nil {
		t.Fatal("older policy unexpectedly gained receiver path")
	}
	s = before
	s.Manifest.Files[0].Data = append([]byte(" "), s.Manifest.Files[0].Data...)
	if sourceSDKDependency216(s, f) != nil {
		t.Fatal("stale source cache accepted")
	}
}

func TestV222SDKPathBodylessPrefix(t *testing.T) {
	// Isolate this path analyzer; a source prototype is not claimed to be a
	// complete compilable contract or proof about the other source analyzers.
	source := `package p
import("chainmaker.org/chainmaker/contract-sdk-go/v2/sdk";"chainmaker.org/chainmaker/contract-sdk-go/v2/pb/protogo")
func external()
type C struct{};func(*C)Save(raw string)protogo.Response{external();if e:=sdk.Instance.PutStateByte("n","k",[]byte(raw));e!=nil{return sdk.Error("write")};return sdk.Success([]byte(raw))}`
	dir := t.TempDir()
	if e := AtomicWrite(dir+"/main.go", []byte(source)); e != nil {
		t.Fatal(e)
	}
	s, e := SnapshotDir(dir)
	if e != nil {
		t.Fatal(e)
	}
	s.sdkPaths222 = true
	s.sourceDependencies216 = true
	s.sdkPathIndex222 = buildSDKPathIndex222(s)
	f := flowFinding211(t, s, "main.go", `PutStateByte`, "CM-G05")
	if d := sourceSDKDependency216(s, f); d != nil {
		t.Fatal("bodyless callee was silently treated as a closed source path")
	}
}
