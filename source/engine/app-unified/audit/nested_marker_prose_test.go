package audit

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"strings"
	"testing"
)

func TestNestedMarkerReadPremises(t *testing.T) {
	for _, c := range []struct {
		name, text string
		missing    bool
	}{
		{"later error absent", "首次 GetState 无错误；后续 lookup 读到空标记。", true},
		{"write error only", "后续读取到空标记，PutState 无错误。", true},
		{"later read specified", "后续 lookup 读到空标记且无错误。", false},
		{"all reads specified", "两次 GetState 均返回 nil 错误；后续 lookup 读到空标记。", false},
		{"later attempt still unknown", "后续是否读取到空标记尚未确认。", false},
		{"only initial result", "首次读取到空标记且无错误。", false},
	} {
		t.Run(c.name, func(t *testing.T) {
			if found := len(laterMarkerReadErrorsUnspecified(c.text)) > 0; found != c.missing {
				t.Fatalf("diagnosed %v, expected %v", found, c.missing)
			}
		})
	}
}

func TestCurrentNestedMarkerProseReplay(t *testing.T) {
	tapes := os.Getenv("AUDIT_CURRENT_MARKER_PROSE_TAPES")
	if tapes == "" {
		t.Skip("requires sealed development model outputs")
	}
	t.Setenv("AUDIT_FOCUSED_PROSE_TAPES", tapes)
	cases := []struct {
		block     int
		id        string
		want      map[string]string
		corrected map[string]string
	}{
		{4, "e89a92542625", map[string]string{"basis": nestedLaterReadCode}, map[string]string{
			"basis": "策略绑定同一标识，实际标记读取和写入使用不同输入。更换业务输入只改变读取键。后续须读取到空标记且读取错误为 nil 才通过重复守卫，还须两次受检查的写入均返回 nil 才到达源码成功响应。此为条件性的静态判断。",
		}},
		{1, "eba843d677be", markerReplayObligations(), markerReplayCorrections()},
		{4, "eba843d677be", markerReplayObligations(), markerReplayCorrections()},
	}
	for _, item := range cases {
		t.Run(fmt.Sprintf("%d-%s", item.block, item.id), func(t *testing.T) {
			record, source := focusedReviewRecord(t, item.block, item.id)
			if len(record) != 2 || record[1].Stage != "candidate_review" {
				t.Fatal("expected sealed candidate review with no correction")
			}
			for _, repair := range []bool{false, true} {
				t.Run(fmt.Sprint(repair), func(t *testing.T) {
					calls := 0
					caller := func(ctx context.Context, _ ModelConfig, prompt string, input, output interface{}) (Usage, error) {
						calls++
						body, err := json.Marshal(input)
						if err != nil || len(body)+len(prompt) > 48000 || validateModelInput210(body) != nil {
							t.Fatal("complete source and repair exceed current input bounds", calls, len(body)+len(prompt))
						}
						usage := Usage{Requests: 1, InputTokens: 2, OutputTokens: 3, CostKnownUSD: true, Provider: "sealed-response"}
						if calls <= 2 {
							if recordRaw, ok := ctx.Value(qualityRawOutputKey{}).(func(string)); ok {
								recordRaw(record[calls-1].RawOutput)
							}
							return usage, json.Unmarshal([]byte(record[calls-1].RawOutput), output)
						}
						if !repair || calls != 3 {
							t.Fatal("unexpected review stage", calls)
						}
						plan, ok := input.(map[string]interface{})["business_field_repair_plan229"].(*BusinessFieldRepairPlan229)
						if !ok || len(plan.Items) != 1 || len(plan.Items[0].Targets) != len(item.want) {
							t.Fatal("wrong field correction plan")
						}
						entry := plan.Items[0]
						out := BusinessFieldCorrection229{
							CheckID: entry.CheckID, OriginalDecisionDigest: entry.OriginalDecisionDigest,
							Disposition: entry.SourceSupportedDisposition, EvidenceIDs: entry.CopyExactIdentifiers.EvidenceIDs,
							CauseIDs: entry.CopyExactIdentifiers.CauseIDs, RepairActions: entry.CopyExactIdentifiers.RepairActions,
						}
						for _, target := range entry.Targets {
							replacement, exists := item.corrected[target.Field]
							if !exists || target.OriginalTextDigest != Hash([]byte(target.PreviousText)) {
								t.Fatal("unexpected or unbound correction field", target.Field)
							}
							out.Edits = append(out.Edits, BusinessFieldEdit229{Field: target.Field, OriginalTextDigest: target.OriginalTextDigest, Replacement: replacement})
						}
						*output.(*BusinessFieldRepairOutput229) = BusinessFieldRepairOutput229{
							SourceDigest: plan.SourceDigest, PlanDigest: Hash(JSON(plan)), Corrections: []BusinessFieldCorrection229{out},
						}
						return usage, nil
					}
					r, err := runUnified(context.Background(), Store{Root: t.TempDir()},
						Request{Path: source, Mode: "audit", Project: "sealed marker prose", Model: qualityTestConfig(),
							DisableBusinessRepairForEvaluation: !repair}, caller)
					if err != nil || r.Quality == nil || r.Quality.SourceExecuted || r.Gate != "REVIEW_REQUIRED" ||
						r.Quality.Semantics != "UNREVIEWED" || len(r.Quality.BusinessChecks) != 1 {
						t.Fatal("offline workflow or semantic approval boundary changed", err, r.Diagnostics)
					}
					check := r.Quality.BusinessChecks[0]
					if repair {
						if calls != 3 || check.Status != "CANDIDATE_VIOLATION_REVIEW_REQUIRED" || len(check.Checks) != 0 {
							t.Fatal("bounded correction did not revalidate", calls, check.Status, check.Checks)
						}
						return
					}
					if calls != 2 || check.Status != "UNRESOLVED" || check.Proposal == nil {
						t.Fatal("recorded issue bypassed source gate", check.Status, check.Checks)
					}
					for field, code := range item.want {
						text, _ := businessFieldText229(*check.Proposal, field)
						found := false
						for _, witness := range check.QualityClaims227 {
							if witness.Field == field && witness.Code == code && witness.TextDigest == Hash([]byte(text)) &&
								strings.Contains(text, witness.Quote) && len(witness.Evidence) != 0 {
								found = true
							}
						}
						if !found {
							t.Fatal("missing source-bound witness", field, code, check.Checks)
						}
					}
				})
			}
		})
	}
}

func markerReplayObligations() map[string]string {
	return map[string]string{"preconditions": nestedLaterReadErrorCode, "suggestion": nestedMarkerAlternativeCode}
}

func markerReplayCorrections() map[string]string {
	return map[string]string{
		"preconditions": "首次请求的业务值为空、标记读取值为空且无错误，两次写入返回 nil。后一请求使用同一标识，假设一致的标记视图，后续标记读取到空值且无错误才能通过重复检查。未验证链上提交、回滚或并发。",
		"suggestion":    "把原标记写入的值替换为固定非空常量 \"1\"。保留空业务输入的已接受行为、标记键及命名空间、业务值原样写入和响应、读写错误检查与拒绝顺序。补丁未编译或执行验证。",
	}
}
