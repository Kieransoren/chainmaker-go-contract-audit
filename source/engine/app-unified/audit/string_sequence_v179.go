package audit

import (
	"fmt"
	"go/ast"
	"go/token"
	"sort"
	"strconv"
)

const StringSequenceVersion = "source-string-sequences/1.0"

// SourceStringSequences exposes the same read-only facts used by the audit
// session for deterministic diagnostics. It does not invoke a model or SDK.
func SourceStringSequences(source Snapshot) []ReviewDecisionConstraint {
	out := []ReviewDecisionConstraint{}
	for _, c := range SourceStringConditions(source) {
		if c.Sequence != nil {
			out = append(out, c)
		}
	}
	return out
}

// SourceStringConditions also exposes current-input-copy controls from the
// same production proof index. It never invokes source code, a model or SDK.
func SourceStringConditions(source Snapshot) []ReviewDecisionConstraint {
	source.stringSequencesEnabled = true
	out := []ReviewDecisionConstraint{}
	for _, c := range buildDecisionProofs(source).constraints {
		if c.PayloadForward == nil && (c.Sequence != nil || c.InputCopy != nil) {
			out = append(out, c)
		}
	}
	return out
}

type StringSequenceStep struct {
	Input         string            `json:"input"`
	WriteSucceeds bool              `json:"assumed_write_success"`
	Before        map[string]string `json:"globals_before"`
	After         map[string]string `json:"globals_after"`
	Written       string            `json:"attempted_write_payload"`
	Returned      *string           `json:"success_payload,omitempty"`
}
type StringSequenceCase struct {
	ID    string               `json:"case_id"`
	Kind  string               `json:"kind"`
	Steps []StringSequenceStep `json:"steps"`
}
type StringSequenceFact struct {
	Version  string               `json:"version"`
	Input    string               `json:"input_parameter"`
	Cases    []StringSequenceCase `json:"cases"`
	Required []string             `json:"required_precondition_case_ids"`
}
type PreconditionBinding struct {
	Actor        string   `json:"actor"`
	Policy       string   `json:"policy"`
	SourceDigest string   `json:"source_digest"`
	ConstraintID string   `json:"constraint_id"`
	CaseIDs      []string `json:"case_ids"`
	ModelText    string   `json:"original_model_preconditions"`
	Text         string   `json:"rendered_preconditions"`
}

func sequenceEnabled(s Snapshot) bool { return s.stringSequencesEnabled && modernTextBounds(s) }

// Runs only the already-proved small AST language. SDK success/failure is an
// explicit assumption; there is no target-code execution or SDK invocation.
func sequenceStep(fn factFunction, functions map[string][]factFunction, ref SDKReference, globals map[*ast.Object]string, input string, success bool) (StringSequenceStep, bool) {
	u, f := fn.unit, fn.decl
	env := map[*ast.Object]stringAffine{}
	step := StringSequenceStep{Input: input, WriteSucceeds: success, Before: map[string]string{}, After: map[string]string{}}
	for obj, value := range globals {
		env[obj] = stringAffine{prefix: value}
		step.Before[obj.Name] = value
	}
	env[f.Type.Params.List[0].Names[0].Obj] = stringAffine{prefix: input}
	finish := func() {
		for obj, value := range globals {
			step.After[obj.Name] = value
		}
	}
	seen := false
	for _, stmt := range f.Body.List {
		if a, ok := stmt.(*ast.AssignStmt); ok && !seen {
			if len(a.Lhs) != 1 || len(a.Rhs) != 1 {
				return step, false
			}
			id, ok := a.Lhs[0].(*ast.Ident)
			if !ok || id.Obj == nil {
				return step, false
			}
			value, ok := affineString(a.Rhs[0], env)
			if !ok || value.raw || value.prior || len(value.prefix)+len(value.suffix) > 4096 {
				return step, false
			}
			env[id.Obj] = value
			if _, ok := globals[id.Obj]; ok {
				globals[id.Obj] = value.prefix + value.suffix
			}
			continue
		}
		if call, ok := checkedCall(stmt, u); ok && !seen {
			value, ok := affineWrite(call, u, functions, ref, env)
			if !ok || value.raw || value.prior {
				return step, false
			}
			step.Written = value.prefix + value.suffix
			seen = true
			if !success {
				finish()
				return step, true
			}
			continue
		}
		ret, ok := stmt.(*ast.ReturnStmt)
		if !ok || !seen || len(ret.Results) != 1 {
			return step, false
		}
		call, ok := ret.Results[0].(*ast.CallExpr)
		if !ok || len(call.Args) != 1 {
			return step, false
		}
		bytes, ok := call.Args[0].(*ast.CallExpr)
		if !ok || len(bytes.Args) != 1 {
			return step, false
		}
		value, ok := affineString(bytes.Args[0], env)
		if !ok || value.raw || value.prior {
			return step, false
		}
		payload := value.prefix + value.suffix
		if payload != step.Written {
			return step, false
		}
		step.Returned = &payload
		finish()
		return step, true
	}
	return step, false
}

func buildStringSequence(s Snapshot, fn factFunction, functions map[string][]factFunction, ref SDKReference, c ReviewDecisionConstraint) *StringSequenceFact {
	if !sequenceEnabled(s) || c.ZeroValue == nil || len(c.ZeroValue.Globals) > 8 || len(fn.decl.Body.List) > 128 {
		return nil
	}
	globals := map[*ast.Object]string{}
	targets := map[*ast.Object]bool{}
	for _, d := range fn.unit.tree.Decls {
		g, ok := d.(*ast.GenDecl)
		if !ok || g.Tok != token.VAR {
			continue
		}
		for _, sp := range g.Specs {
			v := sp.(*ast.ValueSpec)
			typ, ok := v.Type.(*ast.Ident)
			if !ok || typ.Name != "string" || typ.Obj != nil || len(v.Values) != 0 {
				continue
			}
			for _, id := range v.Names {
				globals[id.Obj] = ""
				targets[id.Obj] = true
			}
		}
	}
	if len(globals) == 0 || len(globals) > 8 || !globalsConfinedToFunction(s, fn, targets) {
		return nil
	}
	result := &StringSequenceFact{Version: StringSequenceVersion, Input: c.ZeroValue.Raw, Cases: []StringSequenceCase{}, Required: []string{}}
	for _, spec := range []struct {
		kind, prior string
		ok          bool
	}{{"PREVIOUS_EMPTY_INPUT", "", true}, {"PREVIOUS_NONEMPTY_INPUT", "prior", true}, {"PREVIOUS_EMPTY_INPUT_WRITE_FAILURE", "", false}, {"PREVIOUS_NONEMPTY_INPUT_WRITE_FAILURE", "prior", false}} {
		state := map[*ast.Object]string{}
		for obj := range globals {
			state[obj] = ""
		}
		first, ok := sequenceStep(fn, functions, ref, state, spec.prior, spec.ok)
		if !ok {
			return nil
		}
		second, ok := sequenceStep(fn, functions, ref, state, "current", true)
		if !ok {
			return nil
		}
		item := StringSequenceCase{Kind: spec.kind, Steps: []StringSequenceStep{first, second}}
		item.ID = "sc_" + Hash([]byte(StringSequenceVersion + "\x00" + s.Digest + "\x00" + string(JSON(c.Evidence)) + "\x00" + string(JSON(item))))[:32]
		result.Cases = append(result.Cases, item)
		if spec.ok {
			result.Required = append(result.Required, item.ID)
		}
	}
	c.Sequence = result
	if len(JSON(result)) > 8000 || len(sequencePreconditions(c)) > 7200 {
		return nil
	}
	return result
}

func boundStringSequence(s Snapshot, f Finding) *ReviewDecisionConstraint {
	if !sequenceEnabled(s) || f.Category != "CM-G03" {
		return nil
	}
	var found *ReviewDecisionConstraint
	for _, c := range decisionConstraints(s, f) {
		if c.Sequence == nil {
			continue
		}
		if found != nil {
			return nil
		}
		value := c
		found = &value
	}
	return found
}

func sequencePreconditions(c ReviewDecisionConstraint, ids ...string) string {
	if c.OutcomeValue != nil && c.PayloadForward != nil {
		return responseOutcomePreconditions187(c, ids...)
	}
	if len(ids) == 0 {
		ids = c.Sequence.Required
	}
	selected := map[string]bool{}
	for _, id := range ids {
		selected[id] = true
	}
	text := "来源：程序对固定源码的条件求值。以下假设两次调用共享本函数的包级字符串变量，开始时这些变量为空；当前调用的 SDK 写入成功。空前值时，写入/返回表达式为 `" + c.ZeroValue.Expression + "`。"
	if c.ResponseForward != nil {
		text += " 已绑定 " + c.ResponseForward.Caller + " -> " + c.ResponseForward.Helper + "：由辅助函数检查 SDK 写入错误，调用方直接返回该 Response；这些顺序条件假设没有额外 SDK 回调或其他路径改写包变量。"
	}
	for _, item := range c.Sequence.Cases {
		if !selected[item.ID] {
			continue
		}
		first, last := item.Steps[0], item.Steps[1]
		status := "成功"
		if !first.WriteSucceeds {
			status = "失败并走错误返回；这里仅保留源码在返回前对包变量的赋值，VM 是否回滚该内存未知"
		}
		text += fmt.Sprintf(" 条件记录 %s：前次 %s=%s、SDK 写入%s；进入本次调用时包变量为 %s，本次 %s=%s，写入载荷和成功返回值均为 %s。", item.ID, c.Sequence.Input, strconv.Quote(first.Input), status, string(JSON(last.Before)), c.Sequence.Input, strconv.Quote(last.Input), strconv.Quote(*last.Returned))
	}
	return text + " 历史值是否为空以各条件记录中的状态为准。上述是有界顺序源码计算，未执行上传源码；路由、实际实例共享、并发、账本提交和回滚仍需另行验证。"
}

func bindSequencePreconditions(s Snapshot, f Finding, d ReviewDecision) (*PreconditionBinding, []string) {
	c := boundStringSequence(s, f)
	if c == nil {
		if len(d.PreconditionCases) > 0 {
			return nil, []string{"STRING_SEQUENCE_CASE_NOT_BOUND_TO_CANDIDATE"}
		}
		return nil, nil
	}
	if d.Disposition != "accept" && d.Disposition != "revise" {
		return nil, nil
	}
	known := map[string]bool{}
	for _, item := range c.Sequence.Cases {
		known[item.ID] = true
	}
	seen := map[string]bool{}
	checks := []string{}
	if len(d.PreconditionCases) > 4 {
		return nil, []string{"STRING_SEQUENCE_CASE_LIMIT"}
	}
	for _, id := range d.PreconditionCases {
		if !known[id] {
			checks = append(checks, "STRING_SEQUENCE_CASE_NOT_BOUND_TO_CANDIDATE")
		}
		if seen[id] {
			checks = append(checks, "DUPLICATE_STRING_SEQUENCE_CASE")
		}
		seen[id] = true
	}
	for _, id := range c.Sequence.Required {
		if !seen[id] {
			checks = append(checks, "REQUIRED_STRING_SEQUENCE_CASE_MISSING")
		}
	}
	if len(checks) > 0 {
		return nil, checks
	}
	ids := append([]string{}, d.PreconditionCases...)
	sort.Strings(ids)
	return &PreconditionBinding{Actor: "HOST_SOURCE_VERIFIER", Policy: c.Sequence.Version, SourceDigest: s.Digest, ConstraintID: c.ID, CaseIDs: ids, ModelText: f.Preconditions, Text: sequencePreconditions(*c, d.PreconditionCases...)}, nil
}

const stringSequenceReviewContract = ` STRING SEQUENCE PRECONDITIONS: candidates with source_decision_constraints.string_sequence require precondition_cases containing its two required_precondition_case_ids for accept/revise. Copy IDs exactly; two optional cases assume a previous SDK failure. The host recomputes these fixed conditional AST paths and renders the final preconditions, preserving your exact proposed text separately as original_model_preconditions with HOST provenance. Do not add preconditions patch solely to paraphrase these records. Fix reason, suggestion and basis when wrong. This does not change category or prove runtime execution, business validity, actual concurrency, ledger commit or tested fixes. Other candidates must omit precondition_cases. `
