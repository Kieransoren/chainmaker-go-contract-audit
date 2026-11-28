package audit

import (
	"fmt"
	"go/ast"
	"go/parser"
	"reflect"
	"strings"
)

// Findings keep their model proposal in Candidates. This binding is emitted
// after review and can be reconstructed when opening the saved report.
type SourceRepair struct {
	Kind         string     `json:"kind"`
	SourceDigest string     `json:"source_digest"`
	FindingID    string     `json:"finding_id"`
	ResponseFailureGuard *Evidence `json:"response_failure_guard,omitempty"`
	PolicyGuard  string     `json:"policy_guard,omitempty"`
	Method       string     `json:"method,omitempty"`
	Evidence     []Evidence `json:"evidence"`
}

const writeSuccessRepair = "unchecked-write-success/1"
const conditionalPolicyRepair = "conditional-call-writeback/2"
const conditionalCallRepair = "conditional-call-writeback/1"

// ReadingText uses only host-selected operations and the checked locations.
// The reading view may use the shorter premise when a model revision failed.
func (b SourceRepair) ReadingText() (reason, premise, advice string) {
	switch b.Kind {
	case writeSuccessRepair:
		if !detectionWrite(b.Method) || len(b.Evidence) != 2 {
			return
		}
		line := b.Evidence[1].StartLine
		reason = fmt.Sprintf("程序丢弃 %s 的错误返回值。沿这条源码路径，即使写入返回错误，仍可能到达第 %d 行的成功响应。", b.Method, line)
		premise = fmt.Sprintf("已进入该函数，参数求值正常，%s 调用返回非空错误。", b.Method)
		advice = fmt.Sprintf("接收 %s 的 error 并立即检查。错误非空时返回合约错误响应，例如将 err.Error() 传给 SDK 的 Error 函数。写入成功时继续执行第 %d 行原有的成功返回，保留其响应载荷。", b.Method, line)
	case conditionalCallRepair, conditionalPolicyRepair, responseAwareConditionalRepair:
		if len(b.Evidence) != 3 {
			return
		}
		reason = "该入口的可追溯源码分支先读取状态，之后委托其他合约，最后请求写入同一状态位置。"
		premise = "需要核对实际 VM、被调用合约及已生效的防护，确认中间状态是否对再次进入同一业务路径可见。"
		if b.Kind == responseAwareConditionalRepair {
            advice = responseAwareWritebackAdvice(b)
            break
        }
		advice = fmt.Sprintf("在第 %d 行跨合约调用处核对响应状态。若业务要求该调用成功，失败时沿错误分支返回，跳过后续写入。若更新依赖调用前的读值，应在能观察嵌套修改的运行时，将版本校验和写入置于同一有效事务边界，冲突时拒绝旧值写回。若运行时无法提供这种可见性，应让被调方仅返回所需数据，由本入口统一更新该键，并核对其他写入入口。%s", b.Evidence[1].StartLine, repairBusinessConditions(b.Kind, b.PolicyGuard))
	}
	return
}

func repairBusinessConditions(kind, guard string) string {
        if kind == conditionalCallRepair { return "保留原有鉴权、读写错误处理和成功响应。" }
        if guard != "" { return fmt.Sprintf("在写入前落实业务策略指定的鉴权 %q，保留读写错误处理和成功响应。", guard) }
        return "与业务方核对该入口的鉴权要求，保留读写错误处理和成功响应。"
}

func repairPutCall(e Evidence) bool {
	expr, err := parser.ParseExpr(e.Quote)
	if err != nil {
		return false
	}
	call, ok := expr.(*ast.CallExpr)
	if !ok {
		return false
	}
	sel, ok := call.Fun.(*ast.SelectorExpr)
	return ok && strings.HasPrefix(sel.Sel.Name, "PutState") && detectionWrite(sel.Sel.Name)
}

func sourceRepairs(s Snapshot, r Report) map[string]*SourceRepair {
	if r.Quality == nil || len(r.Quality.Packages) > 0 || len(r.Quality.Candidates) == 0 {
		return nil
	}
	candidates := map[string]*CandidateRecord{}
	for i := range r.Quality.Candidates {
		c := &r.Quality.Candidates[i]
		id := c.Original.ID
		if _, seen := candidates[id]; seen {
			candidates[id] = nil
		} else {
			candidates[id] = c
		}
	}
	var paths *SDKSuccessPathAnalysis194
	found := map[string]*SourceRepair{}
	for _, f := range r.Findings {
		c := candidates[f.ID]
		if c == nil || c.Disposition != "unresolved" || c.Original.Origin != "RULE" || f.Origin != "RULE" ||
			c.Original.Category != f.Category || c.Original.Evidence != f.Evidence || c.Original.Fact != f.Fact ||
			c.Original.Function != f.Function || f.ID != FindingID(f) || ValidateEvidence(s, f.Evidence) != nil {
			continue
		}
		b := SourceRepair{SourceDigest: s.Digest, FindingID: f.ID}
		switch f.Category {
		case "CM-G04":
			if f.Kind != "EXACT" || c.Original.Reason != UncheckedSDKReason || c.Original.Suggestion != UncheckedSDKAdvice ||
				!retainedRulePatch(*c) || !sdkHasStringErrorHelper(sdkReference(s)) {
				continue
			}
			method := strings.TrimPrefix(f.Fact, "chainmaker.sdk.")
			if !detectionWrite(method) {
				continue
			}
			if paths == nil {
				analysis := SourceSDKSuccessPaths194(s)
				paths = &analysis
			}
			for _, p := range paths.Paths {
				if p.Function != f.Function || p.SourceDigest != s.Digest || len(p.Operations) != 1 || len(p.Guards) != 0 ||
					len(p.UnconstrainedErrors) != 1 {
					continue
				}
				op := p.Operations[0]
				if op.ID == p.UnconstrainedErrors[0] && !op.ErrorBound && op.Helper == "" && op.Method == method &&
					op.SDKCall == f.Evidence && op.CallerCall == f.Evidence && p.Success.File == f.Evidence.File &&
					p.Success.Start >= f.Evidence.End && ValidateEvidence(s, p.Success) == nil {
					if b.Kind != "" {
						b.Kind = ""
						break
					}
					b.Kind, b.Method, b.Evidence = writeSuccessRepair, method, []Evidence{op.SDKCall, p.Success}
				}
			}
		case "CM-G07":
			rows := pathsForFinding(r.Quality.SecurityPaths, f)
			if len(rows) != 1 || f.Kind != "HEURISTIC" || f.Fact != "entry-bound SDK source path" {
				continue
			}
			p := rows[0]
			if p.Category != "CM-G07" || p.Status != "RUNTIME_REACHABILITY_UNRESOLVED" || p.ReentryState != nil ||
				len(p.Effects) != 3 || p.Effects[1] != f.Evidence || p.SDKInterfaceSHA == "" {
				continue
			}
			// The existing projection validator reconstructs this ordered path
			// from the frozen module, including same-key identity across helpers.
			if ValidateEvidence(s, p.Effects[0]) != nil || ValidateEvidence(s, p.Effects[2]) != nil || !repairPutCall(p.Effects[2]) {
				continue
			}
			b.Kind, b.Evidence = conditionalCallRepair, p.Effects
            if usesRulesR63(r.RulesetVersion) {
                b.Kind = conditionalPolicyRepair
                if guard := s.Policy.Protected[p.Entry]; guard != "" {
                    if _, structured := parseStoreMapRole(guard); !structured { b.PolicyGuard = guard }
                }
            }
		}
        if b.Kind == conditionalPolicyRepair && (r.EngineDigest == EngineDigest() ||
            (f.SourceRepair != nil && f.SourceRepair.Kind == responseAwareConditionalRepair)) {
            b.Kind = responseAwareConditionalRepair
            b.ResponseFailureGuard = responseFailureGuard(s, b.Evidence[1])
        }

		if b.Kind != "" {
			found[f.ID] = &b
		}
	}
	return found
}

func attachSourceRepairs(s Snapshot, r *Report) {
	bindings := sourceRepairs(s, *r)
	for i := range r.Findings {
		f := &r.Findings[i]
		if b := bindings[f.ID]; b != nil {
			f.SourceRepair = b
			f.Reason, _, f.Suggestion = b.ReadingText()
		}
	}
}

func validateSourceRepairs(s Snapshot, r Report) error {
	if r.Quality == nil || len(r.Quality.Packages) > 0 {
		return nil
	}
	required := r.EngineDigest == EngineDigest() && r.Quality.EffectScopePolicy == EffectScopePolicy
	if !required {
		present := false
		for _, f := range r.Findings {
			present = present || f.SourceRepair != nil
		}
		if !present {
			return nil
		}
	}
	bindings := sourceRepairs(s, r)
	for _, f := range r.Findings {
		b := bindings[f.ID]
		if !reflect.DeepEqual(f.SourceRepair, b) {
			return fmt.Errorf("SOURCE_REPAIR_BINDING_INVALID")
		}
		if b != nil {
			reason, _, advice := b.ReadingText()
			if f.Reason != reason || f.Suggestion != advice {
				return fmt.Errorf("SOURCE_REPAIR_TEXT_INVALID")
			}
		}
	}
	return nil
}
