package audit

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

type capturedBusiness227 struct {
	CaseID string `json:"case_id"`
	Issue  string `json:"issue"`
	Report Report `json:"report"`
	Files  map[string]struct {
		SHA   string `json:"sha256"`
		Bytes []byte `json:"bytes"`
	} `json:"source_files"`
	Check    BusinessCheck    `json:"original_check"`
	Proposal BusinessDecision `json:"original_proposal"`
}

func capturedRows227(t *testing.T) []capturedBusiness227 {
	t.Helper()
	raw, err := os.ReadFile("testdata/v227/business-content.json")
	var rows []capturedBusiness227
	if err != nil || json.Unmarshal(raw, &rows) != nil || len(rows) != 4 {
		t.Fatal("four unchanged actual response fixtures", err)
	}
	return rows
}

func materializeBusiness227(t *testing.T, row capturedBusiness227, legacy bool) (string, Snapshot, BusinessCheck) {
	t.Helper()
	dir := t.TempDir()
	for name, f := range row.Files {
		if Hash(f.Bytes) != f.SHA || !SafeRelative(name) {
			t.Fatal("source pin", name)
		}
		if err := AtomicWrite(filepath.Join(dir, name), f.Bytes); err != nil {
			t.Fatal(err)
		}
	}
	session := &unifiedSession{q: Request{Path: dir, LegacyBusinessQualityForEvaluation: legacy, LegacyReplayCoverageForEvaluation: row.Report.Engine == "unified-audit-v2.2.5"}, r: Report{Quality: &QualityReport{}}}
	if err := snapshotStage(context.Background(), session); err != nil {
		t.Fatal(err)
	}
	if session.source.Digest != row.Report.SourceDigest || len(session.r.Quality.BusinessChecks) != 1 || session.r.Quality.BusinessChecks[0].ID != row.Check.ID {
		t.Fatal("original source/check identity drift")
	}
	return dir, session.source, session.r.Quality.BusinessChecks[0]
}

func TestV227FourCapturedBusinessProseFailuresKeepOriginals(t *testing.T) {
	codes := map[string]string{"AMBIGUOUS_MARKER_REPLACEMENT": "BUSINESS_MARKER_REPLACEMENT_ORDER_AMBIGUOUS:suggestion", "SUCCESS_ERROR_CONTRADICTION": "BUSINESS_SUCCESS_SDK_ERROR_CONTRADICTION:preconditions", "MISSING_MAP_KEY_REJECTION": "BUSINESS_ZERO_MAP_LOOKUP_CLAIM_UNSUPPORTED:suggestion", "DYNAMIC_DIGEST_AS_CONSTANT": "BUSINESS_DYNAMIC_MARKER_CONSTANT_UNPROVED:suggestion"}
	for _, row := range capturedRows227(t) {
		t.Run(row.Issue, func(t *testing.T) {
			_, s, c := materializeBusiness227(t, row, false)
			out, err := applyBusinessReview(s, []BusinessCheck{c}, []BusinessDecision{row.Proposal}, sdkReference(s))
			if err == nil || len(out) != 1 || out[0].Status != "UNRESOLVED" || !strings.Contains(strings.Join(out[0].Checks, "|"), codes[row.Issue]) || len(out[0].QualityClaims227) == 0 {
				t.Fatalf("captured error not gated: %v %s", err, JSON(out))
			}
			if string(JSON(out[0].Proposal)) != string(JSON(row.Proposal)) {
				t.Fatal("model text silently rewritten")
			}
			fields := map[string]string{"basis": row.Proposal.Basis, "preconditions": row.Proposal.Preconditions, "suggestion": row.Proposal.Suggestion}
			for _, w := range out[0].QualityClaims227 {
				text := fields[w.Field]
				if w.SourceDigest != s.Digest || w.CheckID != c.ID || w.TextDigest != Hash([]byte(text)) || w.Start < 0 || w.End > len(text) || w.Quote != text[w.Start:w.End] || len(w.Evidence) == 0 {
					t.Fatal("unbound prose witness")
				}
				for _, e := range w.Evidence {
					if ValidateEvidence(s, e) != nil {
						t.Fatal("invalid source evidence")
					}
				}
			}
			_, old, oldCheck := materializeBusiness227(t, row, true)
			legacy, legacyErr := applyBusinessReview(old, []BusinessCheck{oldCheck}, []BusinessDecision{row.Proposal}, sdkReference(old))
			if len(legacy) != 1 || len(legacy[0].QualityClaims227) != 0 || legacy[0].Status != row.Check.Status || strings.Contains(string(JSON(legacy)), "business_quality_claims227") {
				t.Fatal("original226 policy changed", legacyErr, string(JSON(legacy)))
			}
		})
	}
}

func TestV227BusinessQualityPositiveAndNegativeLanguageControls(t *testing.T) {
	rows := capturedRows227(t)
	for _, tc := range []struct {
		name, field, text string
		row               int
		blocked           bool
	}{
		{"sdk_nil", "preconditions", "GetState 与两次 PutState 均返回 nil 错误。", 1, false},
		{"sdk_success", "preconditions", "GetState 与两次 PutState 均成功；未验证链提交。", 1, false},
		{"sdk_conditional_error", "preconditions", "若GetState返回错误则应拒绝；成功路径要求SDK错误为nil。", 1, false},
		{"sdk_error_branch", "preconditions", "GetState返回错误时返回SDK错误；这里描述错误分支。", 1, false},
		{"sdk_error_value_nil", "preconditions", "GetState返回错误为nil，两次PutState均成功。", 1, false},
		{"sdk_nonnil", "preconditions", "GetState与两次PutState均返回非nil错误。", 1, true},
		{"sdk_actual_errors", "preconditions", "GetState 与两次 PutState 均按 SDK 语义返回错误。", 1, true},
		{"sdk_denies_errors", "preconditions", "GetState与两次PutState并非返回错误，而是成功返回nil。", 1, false},
		{"sdk_not_return_error", "preconditions", "GetState与两次PutState不返回错误。", 1, false},
		{"sdk_double_negative", "preconditions", "GetState与两次PutState不是不返回错误。", 1, true},
		{"sdk_double_negative_future", "preconditions", "GetState与两次PutState不是不会返回错误。", 1, true},
		{"sdk_current_not_hypothesis", "preconditions", "当前GetState与两次PutState返回错误。", 1, true},
		{"sdk_later_positive", "preconditions", "GetState不返回错误，PutState返回错误。", 1, true},
		{"sdk_quoted_critic", "preconditions", "原前提“GetState返回错误”不准确，相关SDK调用应成功返回nil。", 1, false},
		{"sdk_quoted_critic_denied", "preconditions", "不能说原前提“GetState返回错误”不准确。", 1, true},
		{"same_write_replaced", "suggestion", `将原PutState第三参数替换为非空常量"1"，保留原读写错误处理和写前查重。`, 0, false},
		{"new_write_before_old", "suggestion", `在 PutState 之前写入非空常量标记"1"，保留错误处理。`, 0, true},
		{"check_before_write", "suggestion", `在PutState之前检查标记非空，再保留原写入及全部错误检查。`, 0, false},
		{"ban_extra_write", "suggestion", `将标记值改为非空常量"1"并保留错误处理；不要在PutState之前写入非空标记。`, 0, false},
		{"double_negative_extra_write", "suggestion", `保留错误处理；不是不要在PutState之前写入非空标记。`, 0, true},
		{"quoted_extra_write_critic", "suggestion", `原建议“在PutState之前写入非空标记”不准确；将原值改为非空常量"1"并保留错误处理。`, 0, false},
		{"constant_alternative", "suggestion", `写入非空常量"1"或"used"，保留全部错误检查。`, 3, false},
		{"digest_not_constant", "suggestion", `写入非空标记，如"1"或payload摘要等非空常量，保留错误处理。`, 3, true},
		{"literal_named_digest", "suggestion", `写入非空常量"payload摘要"，保留错误处理。`, 3, false},
		{"missing_keys_preserved", "suggestion", `允许缺失键，保持空字符串输入语义及全部错误处理。`, 2, false},
		{"missing_not_panic", "basis", `缺失键的map读取和string转换不会panic。`, 2, false},
		{"missing_cannot_reject", "suggestion", `缺失键无需拒绝，按空字符串处理；保留错误处理。`, 2, false},
		{"missing_required_rejection", "suggestion", `缺失键时返回明确错误而非panic，并保留错误处理。`, 2, true},
		{"missing_panic_claim", "basis", `缺失键会导致panic，因此必须拒绝。`, 2, true},
		{"quoted_missing_critic", "suggestion", `原建议“缺失键应拒绝”不准确，保留当前空输入接受和错误处理。`, 2, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			_, s, c := materializeBusiness227(t, rows[tc.row], false)
			d := rows[tc.row].Proposal
			switch tc.field {
			case "basis":
				d.Basis = tc.text
			case "preconditions":
				d.Preconditions = tc.text
			case "suggestion":
				d.Suggestion = tc.text
			}
			w, _ := businessQualityChecks227(s, c, d)
			count := 0
			for _, x := range w {
				if x.Field == tc.field {
					count++
				}
			}
			if (count > 0) != tc.blocked {
				t.Fatalf("blocked want%t got %s", tc.blocked, JSON(w))
			}
		})
	}
}

func correctedBusiness227(row capturedBusiness227) BusinessDecision {
	d := row.Proposal
	if row.Issue == "SUCCESS_ERROR_CONTRADICTION" {
		d.Preconditions = "GetState与两次PutState均返回nil错误，使用同一稳定状态视图；未验证链上提交/回滚与并发。"
	}
	if row.Issue == "AMBIGUOUS_MARKER_REPLACEMENT" {
		d.Suggestion = `将原标记调用的值替换为非空常量：PutState("voucher_used",voucherID,"1")；保留原输入接受、payload返回、写前查重及所有SDK错误检查与传播。`
	}
	return d
}

func TestV227SelectiveBusinessRepairThroughSameRunAndSavedTrace(t *testing.T) {
	for _, row := range capturedRows227(t)[:2] {
		for _, mode := range []string{"corrected", "repair_disabled", "legacy", "still_bad", "foreign_id", "ordinary_fields", "unknown_usage", "transport_error"} {
			t.Run(row.Issue+"/"+mode, func(t *testing.T) {
				dir, _, _ := materializeBusiness227(t, row, false)
				calls := 0
				caller := func(ctx context.Context, _ ModelConfig, prompt string, input, output interface{}) (Usage, error) {
					calls++
					usage := Usage{Requests: 1, InputTokens: 10, OutputTokens: 10, CostKnownUSD: mode != "unknown_usage"}
					if calls <= 2 {
						raw := row.Report.Quality.Calls[calls-1].RawOutput
						if tap, ok := ctx.Value(qualityRawOutputKey{}).(func(string)); ok {
							tap(raw)
						}
						if err := json.Unmarshal([]byte(raw), output); err != nil {
							t.Fatal(err)
						}
						return usage, nil
					}
					if calls != 3 || prompt != businessRepairPrompt227 {
						t.Fatal("unbounded or wrong repair stage", calls)
					}
					data := input.(map[string]interface{})
					checks := data["business_checks"].([]BusinessCheck)
					if len(checks) != 1 || checks[0].ID != row.Check.ID || data["business_quality_failures227"] == nil || data["previous_business_decisions"] == nil || data["files"] == nil {
						t.Fatal("selective correction lacks complete source/bound feedback")
					}
					if mode == "transport_error" {
						return usage, errors.New("simulated transport failure; no resend")
					}
					d := correctedBusiness227(row)
					if mode == "still_bad" {
						d = row.Proposal
					}
					if mode == "foreign_id" {
						d.ID = "foreign"
					}
					result := ReviewOutput{Decisions: []ReviewDecision{}, BusinessDecisions: []BusinessDecision{d}}
					if mode == "ordinary_fields" {
						result.Decisions = []ReviewDecision{{ID: "foreign", Disposition: "withdraw"}}
					}
					if tap, ok := ctx.Value(qualityRawOutputKey{}).(func(string)); ok {
						tap(string(JSON(result)))
					}
					*output.(*ReviewOutput) = result
					return usage, nil
				}
				store := Store{Root: t.TempDir()}
				r, err := runUnified(context.Background(), store, Request{LegacyBusinessRepairNamespaceForEvaluation: true, Path: dir, Project: "business227", Mode: "audit", Model: qualityTestConfig(), DisableBusinessRepairForEvaluation: mode == "repair_disabled", LegacyBusinessQualityForEvaluation: mode == "legacy"}, caller)
				want, wantCalls := "PARTIAL", 3
				if mode == "corrected" || mode == "legacy" {
					want = "COMPLETE"
				}
				if mode == "legacy" || mode == "repair_disabled" || mode == "unknown_usage" {
					wantCalls = 2
				}
				if err != nil || calls != wantCalls || r.Quality.Execution != want || len(r.Quality.Calls) != wantCalls {
					t.Fatalf("want=%s calls%d err=%v report=%s", want, wantCalls, err, JSON(r))
				}
				if r.SourceDigest != row.Report.SourceDigest || r.Quality.Semantics != "UNREVIEWED" || r.Quality.FixVerification != "NOT_TESTED" || r.Quality.SourceExecuted || r.Gate != "REVIEW_REQUIRED" {
					t.Fatal("source or semantic/patch approval widened")
				}
				if r.Quality.Calls[1].RawOutput != row.Report.Quality.Calls[1].RawOutput {
					t.Fatal("original rejected raw output lost")
				}
				trace := r.Quality.BusinessRepair227
				if mode == "legacy" || mode == "repair_disabled" {
					if trace != nil {
						t.Fatal("disabled repair ran")
					}
				} else {
					if trace == nil || trace.SourceDigest != r.SourceDigest || len(trace.InitialChecks) != 1 || len(trace.InitialChecks[0].QualityClaims227) == 0 || string(JSON(trace.InitialOutput[0])) != string(JSON(row.Proposal)) || trace.CallsAdded != wantCalls-2 {
						t.Fatal("initial failures or repair accounting lost", string(JSON(trace)))
					}
					if mode == "corrected" && trace.Status != "SELECTED_PASSED_HOST_CHECKS_REVIEW_REQUIRED" {
						t.Fatal("successful correction trace missing")
					}
					if mode == "unknown_usage" && trace.Status != "SKIPPED_UNCERTAIN_REQUEST_OUTCOME" {
						t.Fatal("retried uncertain request")
					}
				}
				if mode == "corrected" && (!strings.Contains(Markdown(r), "业务建议追加复核") || !strings.Contains(Markdown(r), "不代表首次通过")) {
					t.Fatal("Markdown hides initial business correction failure")
				}
				loaded, raw, err := store.Load(r.ID)
				var saved Report
				if err != nil || json.Unmarshal(raw, &saved) != nil || loaded.Quality.Execution != want || string(JSON(saved.Quality.BusinessRepair227)) != string(JSON(trace)) {
					t.Fatal("saved correction provenance missing", err)
				}
			})
		}
	}
}

func TestV227BusinessQualityPinsAndSharedRepairBudget(t *testing.T) {
	row := capturedRows227(t)[0]
	for _, kind := range []string{"bytes", "digest", "policy", "evidence", "status", "id"} {
		t.Run("tamper_"+kind, func(t *testing.T) {
			_, s, c := materializeBusiness227(t, row, false)
			switch kind {
			case "bytes":
				s.Manifest.Files[0].Data = append(s.Manifest.Files[0].Data, ' ')
			case "digest":
				s.Digest = "fake"
			case "policy":
				s.Policy.Replays[c.Function] = ReplayRequirement{Identifier: "payload", Namespace: "voucher_used"}
			case "evidence":
				copy := *c.Evidence
				copy.Quote = "fake"
				c.Evidence = &copy
			case "status":
				c.SourceStatus = "UNSUPPORTED_FLOW"
			case "id":
				c.ID += "fake"
			}
			_, checks := businessQualityChecks227(s, c, row.Proposal)
			if len(checks) != 1 || checks[0] != "BUSINESS_QUALITY_SOURCE_UNBOUND" {
				t.Fatal("stale source licensed prose proof", checks)
			}
		})
	}
	for _, kind := range []string{"shared_budget", "cancelled", "unknown_usage", "request_error", "already_attempted"} {
		t.Run(kind, func(t *testing.T) {
			_, s, c := materializeBusiness227(t, row, false)
			checked, firstErr := applyBusinessReview(s, []BusinessCheck{c}, []BusinessDecision{row.Proposal}, sdkReference(s))
			if firstErr == nil {
				t.Fatal("fixture not gated")
			}
			known := Usage{Requests: 1, InputTokens: 10, OutputTokens: 10, CostKnownUSD: true}
			q := &QualityReport{Calls: []QualityCall{{Stage: "discovery", Usage: known}, {Stage: "candidate_review", Usage: known}}, SDK: sdkReference(s)}
			session := &unifiedSession{source: s, r: Report{Quality: q}, caller: func(context.Context, ModelConfig, string, interface{}, interface{}) (Usage, error) {
				t.Fatal("unexpected extra request")
				return Usage{}, nil
			}}
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			switch kind {
			case "shared_budget":
				q.ReviewRepair = &ReviewRepairTrace{Status: "STARTED"}
			case "cancelled":
				cancel()
			case "unknown_usage":
				q.Calls[1].Usage.CostKnownUSD = false
			case "request_error":
				q.Calls[1].Error = "MODEL_FAILED"
			case "already_attempted":
				q.BusinessRepair227 = &BusinessRepairTrace227{Status: "ALREADY_ATTEMPTED"}
			}
			out, err := session.repairBusinessReview227(ctx, []BusinessCheck{c}, []BusinessDecision{row.Proposal}, checked, firstErr)
			if err == nil || out[0].Status != "UNRESOLVED" || len(q.Calls) != 2 {
				t.Fatal("unsafe repair recovery or budget reuse")
			}
			if _, err = session.repairBusinessReview227(context.Background(), []BusinessCheck{c}, []BusinessDecision{row.Proposal}, out, err); err == nil || len(q.Calls) != 2 {
				t.Fatal("second correction attempted")
			}
		})
	}
}
