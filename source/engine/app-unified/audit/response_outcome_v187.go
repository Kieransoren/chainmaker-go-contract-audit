package audit

import (
	"fmt"
	"go/ast"
	"go/token"
	"sort"
	"strconv"
)

// These facts separate an attempted write from actual successful-response data.
// They never relabel a constant response as the current input.
type OutcomeWriteValue187 struct {
	Input      string     `json:"input_parameter"`
	Prefix     string     `json:"empty_prior_prefix"`
	Suffix     string     `json:"empty_prior_suffix"`
	Expression string     `json:"attempted_write_expression"`
	Globals    []Evidence `json:"globals_assumed_empty"`
}

type WriteInputCopy187 struct {
	Input          string     `json:"input_parameter"`
	Expression     string     `json:"attempted_write_expression"`
	Globals        []Evidence `json:"globals_confined_to_caller"`
	SuccessKind    string     `json:"success_payload_kind"`
	SuccessLiteral *string    `json:"success_literal,omitempty"`
}

const ResponseOutcomeVersion187 = "source-response-outcomes/1.0"

func outcomeStep187(c returnCallerState, flow ResponsePayloadFlowFact, state map[*ast.Object]string, input string, writeOK bool) (StringSequenceStep, bool) {
	step, ok := responseStringStep(c.fn, c.param, c.call, state, input, writeOK)
	if !ok {
		return step, false
	}
	if writeOK || flow.SDKErrorMode == "DISCARDED" {
		payload := step.Written
		if flow.SuccessLiteral != nil {
			payload = *flow.SuccessLiteral
		}
		step.Returned = &payload
	} else {
		step.Returned = nil
	}
	return step, true
}

func responseOutcomeConstraint187(s Snapshot, fn factFunction, flow ResponsePayloadFlowFact) (ReviewDecisionConstraint, bool) {
	bad := ReviewDecisionConstraint{}
	if s.legacyReturnContracts || !sequenceEnabled(s) {
		return bad, false
	}
	caller, ok := boundReturnCaller(s, fn)
	if !ok {
		return bad, false
	}
	globals := map[*ast.Object]string{}
	evidence := map[*ast.Object]Evidence{}
	for obj := range caller.globals {
		globals[obj] = ""
	}
	for _, decl := range fn.unit.tree.Decls {
		g, ok := decl.(*ast.GenDecl)
		if !ok || g.Tok != token.VAR {
			continue
		}
		for _, spec := range g.Specs {
			v := spec.(*ast.ValueSpec)
			for _, id := range v.Names {
				if _, yes := globals[id.Obj]; yes {
					evidence[id.Obj] = fn.unit.evidence(id)
				}
			}
		}
	}
	env := map[*ast.Object]stringAffine{caller.param.Obj: {raw: true}}
	deps := map[*ast.Object]stringDeps{caller.param.Obj: {}}
	for obj := range globals {
		env[obj] = stringAffine{prior: true}
		deps[obj] = stringDeps{obj: true}
	}
	written, ok := responseStringAssignments(fn, env, deps, globals)
	if !ok {
		return bad, false
	}
	v := caller.value
	used := expressionStringDeps(caller.call.Args[0], deps)
	if used == nil || !v.raw {
		return bad, false
	}
	condition := flow.SuccessReturn
	if flow.ErrorReturn != nil {
		condition = *flow.ErrorReturn
	}
	c := ReviewDecisionConstraint{PayloadForward: &flow, Kind: "closed_response_outcomes", SourceDigest: s.Digest, Evidence: flow.CallerDefinition, Operation: flow.Write, Condition: condition, Scope: "Closed bounded sequential caller and Response helper; source values only. Attempted write, SDK result and actual Success payload are separate. Initial listed strings empty, no external callbacks/global mutation; actual sharing, runtime, commit/rollback and repair validity remain unproved. Condition evidence binds an actual helper return, not an inferred SDK guarantee.", Obligation: "Use caller_statement_order: prior read/capture, global assignment, value construction and SDK call are different events. Preserve actual checked/discarded error mode and separate write/Success values. Copy required source-bound sequence cases. Do not infer nonempty history from arbitrary prior input or infer a vulnerability from a prefix alone. No source execution or business-policy approval."}
	for _, stmt := range fn.decl.Body.List {
		c.StatementOrder = append(c.StatementOrder, fn.unit.evidence(stmt))
	}
	refs := func(objects map[*ast.Object]bool) []Evidence {
		out := []Evidence{}
		for obj := range objects {
			if e, yes := evidence[obj]; yes {
				out = append(out, e)
			}
		}
		sort.Slice(out, func(i, j int) bool { return out[i].Start < out[j].Start })
		return out
	}
	if !v.prior && v.prefix == "" && v.suffix == "" && len(used) == 0 && len(written) > 0 {
		c.Kind = "sequential_write_input_copy"
		c.WriteInputCopy = &WriteInputCopy187{Input: caller.param.Name, Expression: caller.param.Name, Globals: refs(written), SuccessKind: flow.SuccessKind, SuccessLiteral: flow.SuccessLiteral}
		c.Obligation = "This closed sequential path attempts to write exactly the current input independently of earlier globals; the actual Success payload and checked/discarded error mode are separately bound. Do not retain CM-G03 historical residue based on hypothetical concurrency or future edits. An input-write copy does not prove that a constant response meets business requirements or that discarded errors are safe."
		return c, true
	}
	if !v.prior || len(used) == 0 {
		return bad, false
	}
	value := &OutcomeWriteValue187{Input: caller.param.Name, Prefix: v.prefix, Suffix: v.suffix, Globals: refs(used)}
	value.Expression = compactEmptyValue(&EmptyStringValueFact{Raw: caller.param.Name, Prefix: v.prefix, Suffix: v.suffix})
	c.OutcomeValue = value
	sequence := &StringSequenceFact{Version: ResponseOutcomeVersion187, Input: caller.param.Name, Cases: []StringSequenceCase{}, Required: []string{}}
	for _, spec := range []struct {
		kind, input string
		ok          bool
	}{{"PREVIOUS_EMPTY_INPUT", "", true}, {"PREVIOUS_NONEMPTY_INPUT", "prior", true}, {"PREVIOUS_EMPTY_INPUT_WRITE_FAILURE", "", false}, {"PREVIOUS_NONEMPTY_INPUT_WRITE_FAILURE", "prior", false}} {
		state := map[*ast.Object]string{}
		for obj := range caller.globals {
			state[obj] = ""
		}
		first, ok := outcomeStep187(caller, flow, state, spec.input, spec.ok)
		if !ok {
			return bad, false
		}
		last, ok := outcomeStep187(caller, flow, state, "current", true)
		if !ok {
			return bad, false
		}
		item := StringSequenceCase{Kind: spec.kind, Steps: []StringSequenceStep{first, last}}
		item.ID = "sc_" + Hash([]byte(ResponseOutcomeVersion187 + "\x00" + s.Digest + "\x00" + flow.ID + "\x00" + string(JSON(item))))[:32]
		sequence.Cases = append(sequence.Cases, item)
		if spec.ok {
			sequence.Required = append(sequence.Required, item.ID)
		}
	}
	c.Sequence = sequence
	if len(JSON(sequence)) > 8000 || len(responseOutcomePreconditions187(c)) > 7200 {
		return bad, false
	}
	return c, true
}

func responseOutcomePreconditions187(c ReviewDecisionConstraint, ids ...string) string {
	if len(ids) == 0 {
		ids = c.Sequence.Required
	}
	selected := map[string]bool{}
	for _, id := range ids {
		selected[id] = true
	}
	f := c.PayloadForward
	text := "来源：程序对固定源码的有界顺序条件计算。假设两次调用共享所列包变量、开始为空、没有额外SDK回调或其他路径改写；本次SDK写入成功。空历史时尝试写入表达式为 `" + c.OutcomeValue.Expression + "`。"
	text += " 已绑定 " + f.Caller + " -> " + f.Helper + "；SDK错误方式为 " + f.SDKErrorMode + "，尝试写入与成功响应载荷分别记录，不把Success当作写成功。"
	for _, item := range c.Sequence.Cases {
		if !selected[item.ID] {
			continue
		}
		first, last := item.Steps[0], item.Steps[1]
		previous := "SDK写入成功"
		if !first.WriteSucceeds {
			previous = "SDK写入失败"
			if first.Returned != nil {
				previous += "，丢弃错误后仍返回 Success，载荷为 " + strconv.Quote(*first.Returned)
			} else {
				previous += "，源码走错误返回"
			}
		}
		returned := "不产生Success"
		if last.Returned != nil {
			returned = strconv.Quote(*last.Returned)
		}
		text += fmt.Sprintf(" 条件记录 %s：前次 %s=%s、%s；本次开始包变量为 %s，本次 %s=%s，尝试写入 %s，成功响应载荷 %s。", item.ID, c.Sequence.Input, strconv.Quote(first.Input), previous, string(JSON(last.Before)), c.Sequence.Input, strconv.Quote(last.Input), strconv.Quote(last.Written), returned)
	}
	return text + " 前次输入是否非空以条件记录为准；源码赋值在辅助函数返回前发生，不证明VM是否回滚内存。未执行上传源码，实际路由/共享实例/并发、SDK运行、账本提交/回滚、外部业务策略与补丁仍未验证。"
}

// Separate diagnostic API: old equal-payload exports and case IDs stay stable.
func SourceResponseOutcomes(s Snapshot) []ReviewDecisionConstraint {
	if s.legacyReturnContracts {
		return nil
	}
	s.stringSequencesEnabled = true
	out := []ReviewDecisionConstraint{}
	for _, c := range buildDecisionProofs(s).constraints {
		if c.PayloadForward != nil {
			out = append(out, c)
		}
	}
	return out
}
