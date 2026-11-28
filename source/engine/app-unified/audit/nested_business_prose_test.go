package audit

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestNestedReadPremiseTemplates(t *testing.T) {
	p := &ReplayDelegationProof{Inputs: map[string]string{"content": "payload-key"}, Aliases: map[string]string{"body": "payload-key"}}
	pattern := laterReadClaim(p, &ReplayAttemptConditions{PayloadKey: "payload-key"})
	for _, tc := range []struct {
		label, text string
		want        bool
	}{
		{"unqualified change", "更换 content 后读到空标记。", true},
		{"bound alias", "改用新的 body 后读取的是空标记。", true},
		{"mere conjunction", "改变 content 并且会读到空标记。", true},
		{"condition limited to change", "若更换 content，后续会读到空标记。", true},
		{"read is conditional", "更换 content 后，若读取到空标记，再检查后续条件。", false},
		{"combined condition", "如果更换 content 且读取到空标记，仍需核对错误。", false},
		{"condition after result", "更换 content 并读到空标记的情况下，也要检查读错误。", false},
		{"possible read", "改变 content 后可能读到空标记。", false},
		{"criticized assertion", "不应声称更换 content 后读取到空标记。", false},
		{"necessary condition", "只有更换 content 后才会读到空标记。", false},
		{"unbound name prefix", "更换 contentHash 后读到空标记。", false},
		{"other result", "更换 content 后，展示函数返回空值。", false},
		{"independent sentence", "更换 content 后使用不同读取键。若读取到空标记，应继续核对错误。", false},
	} {
		t.Run(tc.label, func(t *testing.T) {
			flagged := false
			for _, loc := range pattern.FindAllStringSubmatchIndex(tc.text, -1) {
				flagged = flagged || (!laterReadOutcomeQualified(tc.text, loc) && assertedNestedProseSpan(tc.text, loc[0], loc[1]))
			}
			if flagged != tc.want {
				t.Fatalf("premise classification=%v want %v", flagged, tc.want)
			}
		})
	}
}

func TestNestedBusinessProseRetake(t *testing.T) {
	tapes := os.Getenv("AUDIT_MARKER_GATE_TAPES")
	sources := os.Getenv("AUDIT_NESTED_CONTEXT_ROOT")
	if tapes == "" || sources == "" {
		t.Skip("requires sealed model records and retired development inputs")
	}
	cases := []struct {
		block                        int
		id, code, field, replacement string
	}{
		{1, "e89a92542625", nestedReadSufficiencyCode, "basis",
			"判重读取与标记写入的键来源不同。后续读到空标记且错误为 nil 只通过判重，仍需后续两次状态写调用正常返回，才能得到源码成功响应。"},
		{4, "e89a92542625", nestedLaterReadCode, "basis",
			"判重读取与标记写入的键来源不同。不同 payload 时，若后续读取的是空标记且无错误，才通过判重；后续受检查的写入还必须都返回 nil。"},
		{4, "97b5feb63512", nestedSDKKeyValueCode, "suggestion",
			"保留原辅助函数签名，将标记写入的错误返回给调用方已有守卫。保留命名空间/键/值（consumed/receipt/used）、原有业务值、拒绝流程及所有读写错误检查。"},
	}
	for _, item := range cases {
		t.Run(fmt.Sprintf("%d-%s", item.block, item.field), func(t *testing.T) {
			path := filepath.Join(tapes, fmt.Sprintf("block-%02d", item.block), "checkpoint", "attempt", "results.json")
			raw, err := os.ReadFile(path)
			var results struct {
				Tasks []struct {
					ID     string `json:"case_id"`
					Report Report `json:"report"`
				} `json:"tasks"`
			}
			if err != nil || json.Unmarshal(raw, &results) != nil {
				t.Fatal("sealed batch missing", err)
			}
			var recorded Report
			for _, task := range results.Tasks {
				if task.ID == item.id {
					recorded = task.Report
				}
			}
			if recorded.Quality == nil || len(recorded.Quality.Calls) < 2 {
				t.Fatal("sealed report result missing")
			}
			controls := []struct{ name, replacement, requiredCode string }{
				{"recorded-contradiction", "", item.code},
				{"compatible-replacement", item.replacement, ""},
			}
			if item.code == nestedSDKKeyValueCode {
				controls = append(controls, struct{ name, replacement, requiredCode string }{
					"asserted-error-propagation", item.replacement + "所有读写错误均已处理。",
					"BUSINESS_NESTED_SDK_ERROR_PROPAGATION_CONTRADICTION",
				})
			}
			for _, control := range controls {
				t.Run(control.name, func(t *testing.T) {
					calls := 0
					caller := func(_ context.Context, _ ModelConfig, p string, input, output interface{}) (Usage, error) {
						calls++
						if calls > 2 {
							t.Fatal("unexpected model stage")
						}
						body, err := json.Marshal(input)
						if err != nil || validateModelInput210(body) != nil || len(p)+len(body) > 48000 {
							t.Fatal("scope exceeds existing production limits", len(p)+len(body), err)
						}
						err = json.Unmarshal([]byte(recorded.Quality.Calls[calls-1].RawOutput), output)
						if control.replacement != "" && calls == 2 && err == nil {
							d := &output.(*ReviewOutput).BusinessDecisions[0]
							setBusinessField229(d, item.field, control.replacement)
						}
						return Usage{Requests: 1, InputTokens: 1, OutputTokens: 1, CostKnownUSD: true,
							Provider: "offline-recorded-response"}, err
					}
					report, err := runUnified(context.Background(), Store{Root: t.TempDir()},
						Request{Path: filepath.Join(sources, "sources", item.id), Project: "business-prose-gate",
							Mode: "audit", Model: qualityTestConfig(), DisableBusinessRepairForEvaluation: true,
							DisableReviewRepairForEvaluation: true}, caller)
					if err != nil || calls != 2 || report.Quality == nil || report.Quality.SourceExecuted ||
						report.Gate != "REVIEW_REQUIRED" || len(report.Quality.BusinessChecks) != 1 {
						t.Fatal("offline workflow did not finish", err, calls, report.Diagnostics)
					}
					check := report.Quality.BusinessChecks[0]
					if control.requiredCode == "" {
						if check.Status != "CANDIDATE_VIOLATION_REVIEW_REQUIRED" || len(check.Checks) != 0 {
							t.Fatal("compatible prose rejected", check.Checks)
						}
						return
					}
					if check.Status != "UNRESOLVED" || !strings.Contains(strings.Join(check.Checks, " "), control.requiredCode+":"+item.field) {
						t.Fatal("recorded issue bypassed gate", check.Checks)
					}
					text, _ := businessFieldText229(*check.Proposal, item.field)
					for _, w := range check.QualityClaims227 {
						if w.Code == control.requiredCode && w.Field == item.field {
							if w.TextDigest != Hash([]byte(text)) || text[w.Start:w.End] != w.Quote || len(w.Evidence) == 0 {
								t.Fatal("witness not bound to source and field")
							}
							return
						}
					}
					t.Fatal("source witness missing")
				})
			}
		})
	}
}
