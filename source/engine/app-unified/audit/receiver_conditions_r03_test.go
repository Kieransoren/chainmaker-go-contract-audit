package audit

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// Scripted protocol fixture only. Production never completes model prose.
func receiverFixtureConditionsR03(c BusinessCheck, d BusinessDecision) BusinessDecision {
	if c.ConditionsR03 != nil {
		d.Preconditions = c.ConditionsR03.Preconditions
		d.ReceiverExplanationR03 = &ReceiverExplanationR03{ProofID: c.ConditionsR03.ProofID, ContractID: c.ConditionsR03.ID, ClaimKind: c.ConditionsR03.ClaimKind}
	}
	return d
}

func TestReceiverReplayR03CorrectReferencesCannotWashBadConditions(t *testing.T) {
	for _, mode := range []string{"no_reference", "foreign_proof", "foreign_contract", "wrong_scope", "first_call_only", "wrong_input", "missing_second_read", "extra_guarantee", "host_contract_removed", "host_contract_altered"} {
		t.Run(mode, func(t *testing.T) {
			s := receiverCurrentR02(t, receiverSourceR01, "")
			c := receiverCheckR02(t, s)
			d := receiverDecisionR02(c)
			switch mode {
			case "no_reference":
				d.ReceiverExplanationR03 = nil
			case "foreign_proof":
				d.ReceiverExplanationR03.ProofID = "foreign"
			case "foreign_contract":
				d.ReceiverExplanationR03.ContractID = "foreign"
			case "wrong_scope":
				d.ReceiverExplanationR03.ClaimKind = "source_pattern"
			case "first_call_only":
				d.Preconditions = "ticket非空；仅首次调用GetState/PutState返回nil错误；两次调用状态一致。"
			case "wrong_input":
				d.Preconditions = strings.Replace(d.Preconditions, `"ticket":"ticket"`, `"ticket":""`, 1)
			case "missing_second_read":
				d.Preconditions = strings.Replace(d.Preconditions, "，第二次标记读取仍为空", "", 1)
			case "extra_guarantee":
				d.Preconditions += "SDK返回nil即证明提交。"
			case "host_contract_removed":
				c.ConditionsR03 = nil
			case "host_contract_altered":
				c.ConditionsR03.Preconditions += "SDK返回nil即证明提交。"
			}
			before := string(JSON(d))
			out, e := applyBusinessReview(s, []BusinessCheck{c}, []BusinessDecision{d}, sdkReference(s))
			if e == nil || out[0].Status != "UNRESOLVED" || string(JSON(d)) != before {
				t.Fatal("missing/altered conditions approved or model text edited", mode, e, string(JSON(out)))
			}
		})
	}
}

func TestReceiverReplayR03SourcePatternIsNotFutureOutcome(t *testing.T) {
	s := receiverCurrentR02(t, strings.Replace(receiverSourceR01, `return strings.TrimSpace(value)`, `return "recorded"`, 1), "")
	c := receiverCheckR02(t, s)
	for _, extra := range []struct {
		text string
		bad  bool
	}{
		{"重复ticket会被拒绝。", true},
		{"后续重复ticket将被拒绝。", true},
		{"不保证重复ticket会被拒绝。", false},
		{"不得声称重复ticket会被拒绝。", false},
		{"不保证重复ticket会被拒绝。但是，重复ticket会被拒绝。", true},
		{"不能不保证重复ticket会被拒绝。", true},
		{"old非空时源码在两次写入之前返回sdk.Error。", false},
	} {
		d := receiverDecisionR02(c)
		d.Basis += extra.text
		out, e := applyBusinessReview(s, []BusinessCheck{c}, []BusinessDecision{d}, sdkReference(s))
		if extra.bad != (e != nil) || extra.bad != (out[0].Status == "UNRESOLVED") {
			t.Fatal(extra.text, e, string(JSON(out)))
		}
	}
}

func TestReceiverReplayR03NilIsNotCommitAcrossAllFields(t *testing.T) {
	s := receiverCurrentR02(t, receiverSourceR01, "")
	c := receiverCheckR02(t, s)
	for _, field := range []string{"basis", "suggestion"} {
		d := receiverDecisionR02(c)
		if field == "basis" {
			d.Basis += "PutState返回nil意味着已提交。"
		} else {
			d.Suggestion += "PutState返回nil意味着已提交。"
		}
		out, e := applyBusinessReview(s, []BusinessCheck{c}, []BusinessDecision{d}, sdkReference(s))
		if e == nil || out[0].Status != "UNRESOLVED" {
			t.Fatal(field, e, string(JSON(out)))
		}
	}
}

func TestReceiverReplayR03SingleCorrectionRetainsInitialText(t *testing.T) {
	for _, uncertain := range []bool{false, true} {
		base := receiverSnapshotR01(t, receiverSourceR01, "")
		dir := t.TempDir()
		for _, f := range base.Manifest.Files {
			if e := writeReceiverTestFileR02(filepath.Join(dir, f.Path), f.Data); e != nil {
				t.Fatal(e)
			}
		}
		calls := 0
		caller := func(_ context.Context, _ ModelConfig, p string, in, target interface{}) (Usage, error) {
			calls++
			u := Usage{Requests: 1, InputTokens: 10, OutputTokens: 1, CostKnownUSD: !uncertain}
			if p == discoveryContract {
				target.(*ModelOutput).Findings = []ModelFinding{}
				return u, nil
			}
			data := in.(map[string]interface{})
			cs := data["business_checks"].([]BusinessCheck)
			if len(cs) != 1 || cs[0].ConditionsR03 == nil {
				t.Fatal("condition protocol absent")
			}
			d := receiverDecisionR02(cs[0])
			if calls == 2 {
				d.Preconditions = "仅首次调用GetState/PutState返回nil错误。"
			} else {
				if calls != 3 || data["business_quality_failures227"] == nil || data["business_field_repair_plan229"] != nil || !strings.Contains(p, "receiver_explanation_r03") {
					t.Fatal("correction protocol or shared budget", calls, p)
				}
			}
			target.(*ReviewOutput).Decisions = []ReviewDecision{}
			target.(*ReviewOutput).BusinessDecisions = []BusinessDecision{d}
			return u, nil
		}
		r, e := runUnified(context.Background(), Store{Root: t.TempDir()}, Request{Project: "receiver-conditions-r03", Path: dir, Mode: "audit", Model: qualityTestConfig()}, caller)
		if uncertain {
			if calls != 2 || r.Quality.Execution != "PARTIAL" || r.Quality.BusinessRepair227 == nil || r.Quality.BusinessRepair227.Status != "SKIPPED_UNCERTAIN_REQUEST_OUTCOME" {
				t.Fatal(calls, e, string(JSON(r)))
			}
			continue
		}
		if e != nil || calls != 3 || r.Quality.Execution != "COMPLETE" || r.Quality.BusinessRepair227 == nil || !strings.Contains(string(JSON(r.Quality.BusinessRepair227.InitialOutput)), "仅首次调用") {
			t.Fatal(calls, e, string(JSON(r)))
		}
		c := r.Quality.BusinessChecks[0]
		if c.Proposal.Preconditions != c.ConditionsR03.Preconditions || r.Quality.Semantics != "UNREVIEWED" || r.Quality.FixVerification != "NOT_TESTED" {
			t.Fatal("false semantic/execution approval")
		}
	}
}

func TestReceiverReplayR03OldRawModelTextNotAutoCompleted(t *testing.T) {
	previous, corpus, out := os.Getenv("RECEIVER_R03_PREVIOUS_TRIAL"), os.Getenv("RECEIVER_R01_CORPUS"), os.Getenv("RECEIVER_R03_REPLAY_EVIDENCE")
	if previous == "" || corpus == "" {
		t.Skip("explicit old development replay paths required")
	}
	rows := []map[string]interface{}{}
	for _, block := range []string{"block-01", "block-02"} {
		p := filepath.Join(previous, block, "checkpoint/attempt/results.json")
		raw, e := os.ReadFile(p)
		if e != nil {
			t.Fatal(e)
		}
		before := Hash(raw)
		var data struct {
			Tasks []struct {
				ID     string `json:"case_id"`
				Report Report `json:"report"`
			} `json:"tasks"`
		}
		if e = json.Unmarshal(raw, &data); e != nil {
			t.Fatal(e)
		}
		for _, task := range data.Tasks {
			if task.ID != "6d86b5b150c1" && task.ID != "01883934bf77" {
				continue
			}
			s, e := SnapshotDir(filepath.Join(corpus, task.ID))
			if e != nil {
				t.Fatal(e)
			}
			s = currentSnapshot207(t, s)
			c := receiverCheckR02(t, s)
			d := *task.Report.Quality.BusinessChecks[0].Proposal
			if c.ID != d.ID || s.Digest != task.Report.SourceDigest {
				t.Fatal("old source not identical")
			}
			text := string(JSON(d))
			checked, e := applyBusinessReview(s, []BusinessCheck{c}, []BusinessDecision{d}, sdkReference(s))
			if e == nil || checked[0].Status != "UNRESOLVED" || string(JSON(d)) != text {
				t.Fatal("old text auto accepted or edited", string(JSON(checked)))
			}
			rows = append(rows, map[string]interface{}{"block": block, "case_id": task.ID, "old_execution": task.Report.Quality.Execution, "new_status": checked[0].Status, "checks": checked[0].Checks, "model_text_unchanged": true, "scope": "protocol replay only;not rescoring old study or new provider accuracy"})
		}
		after, e := os.ReadFile(p)
		if e != nil || Hash(after) != before {
			t.Fatal("old raw study changed")
		}
	}
	if len(rows) != 4 {
		t.Fatal("missing previous report", len(rows))
	}
	if out != "" {
		if e := os.WriteFile(out, JSON(map[string]interface{}{"rows": rows, "old_reports_edited": false, "provider_requests": 0, "model_accuracy_measured": false}), 0600); e != nil {
			t.Fatal(e)
		}
	}
}
