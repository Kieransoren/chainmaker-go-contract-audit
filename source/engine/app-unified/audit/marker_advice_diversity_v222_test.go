package audit

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestV222MarkerSourceGuardDiversity(t *testing.T) {
	for _, tc := range []struct {
		name, prefix, suffix string
		blocked              bool
		status               string
	}{
		{"equal_empty", `if receiptID==""{return sdk.Error("empty")};`, "", false, "NONEMPTY_IDENTIFIER_GUARD"},
		{"length_empty", `if len(receiptID)==0{return sdk.Error("empty")};`, "", false, "NONEMPTY_IDENTIFIER_GUARD"},
		{"reversed_empty", `if ""==receiptID{return sdk.Error("empty")};`, "", false, "NONEMPTY_IDENTIFIER_GUARD"},
		{"negated_nonempty", `if !(receiptID!=""){return sdk.Error("empty")};`, "", false, "NONEMPTY_IDENTIFIER_GUARD"},
		{"either_empty", `if receiptID==""||value==""{return sdk.Error("empty")};`, "", false, "NONEMPTY_IDENTIFIER_GUARD"},
		{"only_payload_guard", `if value==""{return sdk.Error("payload")};`, "", true, "EMPTY_IDENTIFIER_ADMITTED_IN_BOUND_MODEL"},
		{"conditional_empty", `if receiptID==""&&value!=""{return sdk.Error("empty")};`, "", true, "EMPTY_IDENTIFIER_ADMITTED_IN_BOUND_MODEL"},
		{"dead_guard", `if false&&receiptID==""{return sdk.Error("empty")};`, "", true, "EMPTY_IDENTIFIER_ADMITTED_IN_BOUND_MODEL"},
		{"reject_nonempty", `if receiptID!=""{return sdk.Error("other")};`, "", true, "EMPTY_IDENTIFIER_ADMITTED_IN_BOUND_MODEL"},
		{"guard_after_write", "", `if receiptID==""{return sdk.Error("late")};`, true, "INPUT_DOMAIN_NOT_ESTABLISHED"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			_, old := businessFixture(t, tc.prefix+businessRead+strings.Replace(businessMark, `"1"`, `""`, 1)+tc.suffix+businessWrite)
			s := currentSnapshot207(t, old)
			checks := checkReplayRequirements(s)
			if len(checks) != 1 || checks[0].MarkerInputDomain222 == nil || checks[0].MarkerInputDomain222.Status != tc.status {
				t.Fatalf("domain %s", JSON(checks))
			}
			c := checks[0]
			d := BusinessDecision{ID: c.ID, Disposition: "candidate_violation", Basis: "原源码写入空标记，不能建立非空标记判重。", Preconditions: "假设SDK读写返回nil，原函数接受该输入。", Suggestion: `写入非空标记 PutState("used",receiptID,receiptID)，保留错误处理。`, EvidenceIDs: []string{c.ID}}
			for _, cause := range c.Causes {
				d.CauseIDs = append(d.CauseIDs, cause.ID)
				d.RepairActions = append(d.RepairActions, cause.Repair)
			}
			out, e := applyBusinessReview(s, checks, []BusinessDecision{d}, sdkReference(s))
			if (e != nil) != tc.blocked {
				t.Fatalf("blocked=%t want%t %s", e != nil, tc.blocked, JSON(out))
			}
			if tc.status == "EMPTY_IDENTIFIER_ADMITTED_IN_BOUND_MODEL" && len(out[0].MarkerAdvice222) > 0 && out[0].MarkerAdvice222[0].Counterexample["receiptID"] != "" {
				t.Fatal("wrong counterexample")
			}
		})
	}
}

func TestV222MarkerAdviceAdditionalTargetsAndPolarity(t *testing.T) {
	for _, tc := range []struct {
		name, text string
		blocked    bool
	}{
		{"literal_key", `写入非空标记 PutState("used","receiptID","1")，保留错误处理。`, true},
		{"wrong_empty_literal_key", `写入非空标记 PutState("used","","1")，保留错误处理。`, true},
		{"other_literal_target", `写入非空标记 PutState("other","new-key","1")，保留错误处理。`, true},
		{"existing_business_write", `写入非空标记 PutState("used",receiptID,"1")；保留PutState("settlements","item",value)和全部错误处理。`, false},
		{"later_bad_assertion", `主修复使用非空常量"1"并保留错误处理；不要用PutState("used",receiptID,receiptID)；最终写入PutState("used",receiptID,receiptID)。`, true},
		{"denied_quoted_criticism", `写入非空标记并保留错误处理；不能说原建议中“PutState("used",receiptID,receiptID)”表述不准确。`, true},
		{"denied_prose_warning", `写入非空标记并保留错误处理；不是不要用receiptID本身。`, true},
		{"plain_prose_warning", `使用非空常量"1"并保留错误处理；不要用receiptID本身。`, false},
		{"new_precondition_not_source_guard", `只在receiptID非空时才写入非空标记PutState("used",receiptID,receiptID)，保留错误处理。`, true},
		{"paren_expression", `写入非空标记PutState("used",receiptID,("x"+(receiptID)))，保留错误处理。`, false},
		{"unknown_parameter", `写入非空标记PutState("used",receiptID,missing)，保留错误处理。`, true},
		{"non_string_expression", `写入非空标记PutState("used",receiptID,1)，保留错误处理。`, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s, c, d := markerAdviceFixture222(t, false)
			d.Suggestion = tc.text
			out, e := applyBusinessReview(s, []BusinessCheck{c}, []BusinessDecision{d}, sdkReference(s))
			if (e != nil) != tc.blocked {
				t.Fatalf("blocked=%t want%t %s", e != nil, tc.blocked, JSON(out))
			}
		})
	}
}

func TestV222MarkerProofPinsAndLegacyBoundary(t *testing.T) {
	for _, kind := range []string{"forged_guard", "modified_evidence", "modified_source", "modified_policy", "legacy"} {
		t.Run(kind, func(t *testing.T) {
			s, c, d := markerAdviceFixture222(t, false)
			d.Suggestion = `写入非空标记PutState("used",receiptID,receiptID)，保留错误处理。`
			switch kind {
			case "forged_guard":
				c.MarkerInputDomain222.NonemptyGuard = c.Evidence
				c.MarkerInputDomain222.Status = "NONEMPTY_IDENTIFIER_GUARD"
			case "modified_evidence":
				copy := *c.Evidence
				copy.Quote = "fake"
				c.Evidence = &copy
			case "modified_source":
				s.Manifest.Files[0].Data = append(s.Manifest.Files[0].Data, ' ')
			case "modified_policy":
				s.Policy.Replays[c.Function] = ReplayRequirement{Identifier: "other", Namespace: "used"}
			case "legacy":
				s.sdkPaths222 = false
				c = checkReplayRequirements(s)[0]
			}
			out, e := applyBusinessReview(s, []BusinessCheck{c}, []BusinessDecision{d}, sdkReference(s))
			if kind == "legacy" {
				if e != nil || out[0].MarkerAdvice222 != nil || out[0].MarkerInputDomain222 != nil || strings.Contains(string(JSON(out)), "marker_advice222") {
					t.Fatal("legacy wire changed", e)
				}
				return
			}
			if e == nil || len(out) != 1 || out[0].Status != "UNRESOLVED" {
				t.Fatal("unbound proof accepted", kind, e)
			}
		})
	}
}

func TestV222MarkerAdviceFormalEntryAndSavedReport(t *testing.T) {
	for _, tc := range []struct {
		name, expression string
		guard, blocked   bool
	}{{"empty_id_bad", "receiptID", false, true}, {"constant_good", `"1"`, false, false}, {"guarded_id_good", "receiptID", true, false}} {
		t.Run(tc.name, func(t *testing.T) {
			s, c, d := markerAdviceFixture222(t, tc.guard)
			d.Suggestion = `写入非空标记PutState("used",receiptID,` + tc.expression + `)，保留错误处理与失败拒绝。`
			dir := t.TempDir()
			for _, f := range s.Manifest.Files {
				if e := AtomicWrite(filepath.Join(dir, f.Path), f.Data); e != nil {
					t.Fatal(e)
				}
			}
			calls := 0
			seenDomain := false
			caller := func(_ context.Context, _ ModelConfig, prompt string, input, output interface{}) (Usage, error) {
				calls++
				if prompt == discoveryContract {
					output.(*ModelOutput).Findings = []ModelFinding{}
					return Usage{Requests: 1}, nil
				}
				bs := input.(map[string]interface{})["business_checks"].([]BusinessCheck)
				seenDomain = len(bs) == 1 && bs[0].MarkerInputDomain222 != nil && bs[0].ID == c.ID
				output.(*ReviewOutput).Decisions = []ReviewDecision{}
				output.(*ReviewOutput).BusinessDecisions = []BusinessDecision{d}
				return Usage{Requests: 1}, nil
			}
			store := Store{Root: t.TempDir()}
			r, e := runUnified(context.Background(), store, Request{Project: "marker222", Path: dir, Mode: "audit", Model: qualityTestConfig()}, caller)
			want := "COMPLETE"
			if tc.blocked {
				want = "PARTIAL"
			}
			if e != nil || calls != 2 || !seenDomain || r.Quality.Execution != want || r.Gate != "REVIEW_REQUIRED" || r.Quality.Semantics != "UNREVIEWED" || r.Quality.FixVerification != "NOT_TESTED" {
				t.Fatalf("e=%v calls%d domain%t report=%s", e, calls, seenDomain, JSON(r))
			}
			loaded, raw, e := store.Load(r.ID)
			if e != nil || loaded.Quality.Execution != want {
				t.Fatal("saved report", e)
			}
			var decoded Report
			if json.Unmarshal(raw, &decoded) != nil || len(decoded.Quality.BusinessChecks) != 1 || len(decoded.Quality.BusinessChecks[0].MarkerAdvice222) != 1 {
				t.Fatal("saved typed proof missing")
			}
			w := decoded.Quality.BusinessChecks[0].MarkerAdvice222[0]
			if w.Quote != d.Suggestion[w.Start:w.End] || w.SuggestionDigest != Hash([]byte(d.Suggestion)) || w.SourceDigest != s.Digest {
				t.Fatal("model quote/source binding")
			}
			if tc.blocked && w.Status != "COUNTEREXAMPLE_EMPTY_MARKER" {
				t.Fatal("countermodel missing", w.Status)
			}
			savedDir, e := store.Dir(r.ID)
			if e != nil {
				t.Fatal(e)
			}
			for _, f := range s.Manifest.Files {
				source, e := os.ReadFile(filepath.Join(savedDir, "source", f.Path))
				if e != nil || Hash(source) != f.SHA256 {
					t.Fatal("source/report storage binding", f.Path, e)
				}
			}
		})
	}
}
