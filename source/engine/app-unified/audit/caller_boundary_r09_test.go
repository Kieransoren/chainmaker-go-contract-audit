package audit

import (
	"strings"
	"testing"
)

const liveCallerAdviceR09 = "在 Core 中于返回前增加接收方溢出检查：若 b > math.MaxInt64 - amount 则返回 errors.New(\"range\")，保持现有 a<0||b<0||amount<0||a<amount 检查与返回语义不变；submit 已检查 Core 返回的 err 并转为 chain.Error，无需改动调用方。该修复保留声明行为（拒绝接收方溢出、持久化精确转账金额、保持总额），不改变已接受的输入范围。"

func hasReturnBoundaryFailureR09(s Snapshot, f Finding) bool {
	for _, failure := range functionContractFailuresR05(s, f, "") {
		if failure.Check == "HELPER_SDK_RESPONSE_RETURN_CONTEXT_UNRESOLVED_R05" {
			return true
		}
	}
	return false
}

func TestCallerBoundaryR09AffirmativeSourceClauses(t *testing.T) {
	s, candidate, _ := contractCaseR05(t, "f2e2d550cf54")
	for name, suggestion := range map[string]string{
		"actual first proposal":       liveCallerAdviceR09,
		"actual revised proposal":     "在 Core 返回前增加接收方溢出检查：若 amount>0 且 b>math.MaxInt64-amount，则返回 errors.New(\"range\")，保持现有 a<0||b<0||amount<0||a<amount 检查与返回语义不变；submit 已检查 Core 返回的 err 并转为 chain.Error，无需改动调用方。",
		"bare checked caller":         "在 Core 中返回普通error；submit 检查 Core 返回的 err 后返回 chain.Error，保留全部读写错误。",
		"existing explicit caller":    correctedDecisionR05("f2e2d550cf54", ReviewDecision{}).PatchValueSuggestionR09(),
		"source checked constructor":  "在 Core 中返回普通error；由 submit 构造 chain.Error，保留全部读写错误。",
		"source caller response noun": "在 Core 中返回普通error；submit 检查 Core 返回的 err 后构造 chain.Error 响应。",
		"source caller joined noun":   "在 Core 中返回普通error；由 submit 检查后返回 chain.Error响应。",
	} {
		t.Run(name, func(t *testing.T) {
			f := candidate.Draft
			f.Suggestion = suggestion
			if hasReturnBoundaryFailureR09(s, f) {
				t.Fatal("affirmative current source caller was rejected")
			}
			w := functionContractForFindingR05(s, f)
			at := strings.Index(suggestion, "chain.Error")
			if w == nil || at < 0 || !callerErrorClauseR09(s, w, suggestion, at, "chain") {
				t.Fatal("clause was not actually recognized")
			}
		})
	}
}

// Keep the fixture conversion explicit; this method is test-only.
func (d ReviewDecision) PatchValueSuggestionR09() string { return *d.Patch.Suggestion }

func TestCallerBoundaryR09NamesAndPolarityDoNotAuthorize(t *testing.T) {
	s, candidate, _ := contractCaseR05(t, "f2e2d550cf54")
	w := functionContractForFindingR05(s, candidate.Draft)
	if w == nil {
		t.Fatal("source signature missing")
	}
	for name, clause := range map[string]string{
		"mere mention":                "供 submit 调用时直接返回 chain.Error",
		"object caller":               "由 submit 调用 Core 直接返回 chain.Error",
		"unchecked":                   "submit 未检查 Core 返回的 err 并转为 chain.Error",
		"does not handle":             "submit 不处理 Core err 并转为 chain.Error",
		"negated caller":              "不要由 submit 检查后返回 chain.Error",
		"hypothetical":                "假设 submit 检查 Core err 后返回 chain.Error",
		"conditional":                 "如果 submit 检查 Core err 后返回 chain.Error",
		"quoted":                      "“submit 已检查 Core 返回的 err 并转为 chain.Error”不是建议",
		"old clause":                  "旧建议 submit 检查后返回 chain.Error",
		"foreign caller":              "elsewhere 检查 Core err 后返回 chain.Error",
		"caller suffix":               "submitOther 检查 Core err 后返回 chain.Error",
		"qualified foreign caller":    "foreign.submit 检查 Core err 后返回 chain.Error",
		"object constructor by":       "在 Core 中直接返回由 submit 构造 chain.Error",
		"object constructor bare":     "在 Core 中直接返回 submit 构造 chain.Error",
		"embedded helper subject":     "submit 检查 Core err 后要求在 Core 中返回 chain.Error",
		"embedded by helper":          "submit 检查 Core err 后由 Core 返回 chain.Error",
		"embedded auxiliary command":  "submit 检查 Core err 后让该辅助函数返回 chain.Error",
		"embedded modifier":           "submit 检查 Core err 后要求将 Core 修改为返回 chain.Error",
		"unrelated comma clause":      "submit 检查了错误，Core 直接返回 chain.Error",
		"unrelated earlier sentence":  "submit 检查后返回普通error。在 Core 中返回 chain.Error",
		"unrelated earlier semicolon": "由 submit 检查后返回普通error；在 Core 中返回 chain.Error",
		"oversized span":              "submit 检查" + strings.Repeat("有界描述", 160) + "后返回 chain.Error",
	} {
		t.Run(name, func(t *testing.T) {
			at := strings.Index(clause, "chain.Error")
			if callerErrorClauseR09(s, w, clause, at, "chain") {
				t.Fatal("unrelated/negative clause authorized current SDK constructor")
			}
		})
	}
}

func TestCallerBoundaryR09EveryDirectHelperOccurrenceBlocked(t *testing.T) {
	s, candidate, _ := contractCaseR05(t, "f2e2d550cf54")
	for name, suggestion := range map[string]string{
		"caller's caller mention":     "在 Core 中供 submit 调用时直接返回 chain.Error。",
		"by caller mention":           "在 Core 中由 submit 调用时直接返回 chain.Error。",
		"invalid then valid":          "在 Core 中检查溢出并返回 chain.Error；由 submit 检查后返回 chain.Error。",
		"valid then invalid":          "在 Core 中返回普通error；submit 已检查 Core 返回的 err 并转为 chain.Error；然后在 Core 中直接返回 chain.Error。",
		"quoted then invalid":         "“submit 已检查 Core 返回的 err 并转为 chain.Error”是旧建议；在 Core 中直接返回 chain.Error。",
		"unchecked caller":            "在 Core 中返回普通error；submit 未检查 Core 返回的 err 并转为 chain.Error。",
		"object constructor by":       "在 Core 中直接返回由 submit 构造 chain.Error。",
		"object constructor bare":     "在 Core 中直接返回 submit 构造 chain.Error。",
		"same clause later invalid":   "在 Core 中返回普通error；submit 已检查 Core 返回的 err 并转为 chain.Error 然后 Core 直接返回 chain.Error。",
		"embedded helper subject":     "在 Core 中返回普通error；submit 检查 Core err 后要求在 Core 中返回 chain.Error。",
		"embedded by helper":          "在 Core 中返回普通error；submit 检查 Core err 后由 Core 返回 chain.Error。",
		"embedded auxiliary command":  "在 Core 中返回普通error；submit 检查 Core err 后让该辅助函数返回 chain.Error。",
		"embedded modifier":           "在 Core 中返回普通error；submit 检查 Core err 后要求将 Core 修改为返回 chain.Error。",
		"helper response noun":        "在 Core 中直接返回 chain.Error 响应。",
		"helper joined response noun": "在 Core 中直接返回 chain.Error响应。",
	} {
		t.Run(name, func(t *testing.T) {
			f := candidate.Draft
			f.Suggestion = suggestion
			if !hasReturnBoundaryFailureR09(s, f) {
				t.Fatal("a direct/unsupported helper constructor escaped")
			}
		})
	}
}

func TestCallerBoundaryR09SourceErrorsMustBeChecked(t *testing.T) {
	for name, mutate := range map[string]func(map[string]string){
		"guard removed": func(files map[string]string) {
			files["handler.go"] = strings.Replace(files["handler.go"], `left,right,err:=Core(a,b,amount);if err!=nil{return chain.Error(err.Error())};`, `left,right,err:=Core(a,b,amount);_ = err;`, 1)
		},
		"wrong error value": func(files map[string]string) {
			files["handler.go"] = strings.Replace(files["handler.go"], `left,right,err:=Core(a,b,amount);if err!=nil{return chain.Error(err.Error())};`, `left,right,err:=Core(a,b,amount);if err!=nil{return chain.Error("ignored")};`, 1)
		},
		"inverted guard": func(files map[string]string) {
			files["handler.go"] = strings.Replace(files["handler.go"], `left,right,err:=Core(a,b,amount);if err!=nil{return chain.Error(err.Error())};`, `left,right,err:=Core(a,b,amount);if err==nil{return chain.Error(err.Error())};`, 1)
		},
		"SDK import replaced": func(files map[string]string) {
			files["handler.go"] = strings.ReplaceAll(files["handler.go"], `chainmaker.org/chainmaker/contract-sdk-go/v2/sdk`, `example.invalid/sdk`)
		},
	} {
		t.Run(name, func(t *testing.T) {
			_, s := replayFixtureR04(t, "f2e2d550cf54", mutate)
			f := functionFindingR05(t, s, "Core")
			f.Suggestion = liveCallerAdviceR09
			w := functionContractForFindingR05(s, f)
			if w == nil {
				t.Fatal("fixture must still bind ordinary helper")
			}
			if callerErrorClauseR09(s, w, f.Suggestion, strings.Index(f.Suggestion, "chain.Error"), "chain") {
				t.Fatal("syntactic caller alone authorized an unsupported error boundary")
			}
		})
	}
}

func TestCallerBoundaryR09RenamedSourceIsolation(t *testing.T) {
	for _, pair := range [][2]string{{"ComputeA", "settleA"}, {"ComputeB", "settleB"}, {"ComputeC", "settleC"}, {"ComputeD", "settleD"}} {
		pair := pair
		t.Run(pair[0], func(t *testing.T) {
			t.Parallel()
			_, s := replayFixtureR04(t, "f2e2d550cf54", func(files map[string]string) {
				for name, text := range files {
					files[name] = strings.NewReplacer("Core", pair[0], "submit", pair[1], "chain ", "ledger ", "chain.", "ledger.").Replace(text)
				}
			})
			f := functionFindingR05(t, s, pair[0])
			f.Suggestion = strings.NewReplacer("Core", pair[0], "submit", pair[1], "chain.", "ledger.").Replace(liveCallerAdviceR09)
			if hasReturnBoundaryFailureR09(s, f) {
				t.Fatal("source-bound renamed caller rejected")
			}
			w := functionContractForFindingR05(s, f)
			if w == nil || !callerErrorClauseR09(s, w, f.Suggestion, strings.Index(f.Suggestion, "ledger.Error"), "ledger") {
				t.Fatal("renamed source boundary not recognized")
			}
			stale := strings.ReplaceAll(f.Suggestion, pair[1], "submit")
			if callerErrorClauseR09(s, w, stale, strings.Index(stale, "ledger.Error"), "ledger") {
				t.Fatal("another source caller name crossed parallel source isolation")
			}
		})
	}
}
