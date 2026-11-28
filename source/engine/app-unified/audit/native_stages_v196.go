package audit

import (
	"go/ast"
	"go/token"
	"math/big"
	"strconv"
)

const NativeStageVersion196 = "native-transfer-stages/1.0"

type NativeStageInput196 struct {
	ID       string `json:"case_id"`
	Bits     int    `json:"int_bits"`
	Sender   string `json:"sender_input"`
	Receiver string `json:"receiver_input"`
	Amount   string `json:"amount_input"`
}
type NativeArithmeticStep196 struct {
	Operation    string `json:"operation"`
	Mathematical string `json:"mathematical_result"`
	Machine      string `json:"machine_result"`
	Wrap         bool   `json:"wrap"`
}
type NativeStageCase196 struct {
	Input    NativeStageInput196       `json:"input"`
	Parsed   bool                      `json:"all_parses_succeed"`
	Allows   bool                      `json:"guards_allow_arithmetic"`
	Rejected string                    `json:"rejected_by,omitempty"`
	A0       string                    `json:"original_amount,omitempty"`
	A1       string                    `json:"incremented_amount,omitempty"`
	Sender   string                    `json:"sender_write_payload,omitempty"`
	Receiver string                    `json:"receiver_write_payload,omitempty"`
	Steps    []NativeArithmeticStep196 `json:"steps"`
}
type NativeStageNode196 struct {
	Operation string   `json:"operation"`
	Inputs    []string `json:"input_versions"`
	Output    string   `json:"output_version"`
	Evidence  Evidence `json:"evidence"`
}
type NativeStageGuard196 struct {
	Kind          string   `json:"kind"`
	Threshold     int64    `json:"threshold"`
	AmountVersion string   `json:"amount_version,omitempty"`
	Evidence      Evidence `json:"evidence"`
}
type NativeStageTrace196 struct {
	Version      string                `json:"tool_version"`
	ID           string                `json:"trace_id"`
	SourceDigest string                `json:"source_digest"`
	Function     string                `json:"function"`
	Evidence     Evidence              `json:"function_evidence"`
	Symbols      map[string]string     `json:"source_symbols"`
	Guards       []NativeStageGuard196 `json:"guards"`
	Stages       []NativeStageNode196  `json:"arithmetic_stages"`
	WriteOrder   []string              `json:"checked_sdk_write_order"`
	SDKCalls     []Evidence            `json:"conditional_source_operations"`
	Cases        []NativeStageCase196  `json:"conditional_arithmetic_cases"`
	Scope        string                `json:"scope"`
	kernel       *transferKernel
}
type NativeStageAnalysis196 struct {
	Version      string                  `json:"version"`
	SourceDigest string                  `json:"source_digest"`
	Status       string                  `json:"status"`
	Traces       []NativeStageTrace196   `json:"traces"`
	Unsupported  []SDKPathUnsupported194 `json:"unsupported_functions"`
}

func SourceNativeStages196(s Snapshot) NativeStageAnalysis196 {
	out := NativeStageAnalysis196{Version: NativeStageVersion196, SourceDigest: s.Digest, Status: "BOUNDED_SOURCE_ANALYSIS_ONLY", Traces: []NativeStageTrace196{}, Unsupported: []SDKPathUnsupported194{}}
	if sdkReference(s).Status != "DECLARED_VERSION_MATCH" {
		out.Status = "UNSUPPORTED_SDK"
		return out
	}
	functions, units, ok := sdkPathFunctions194(s)
	if !ok {
		out.Status = "UNSUPPORTED_PARSE"
		return out
	}
	if len(functions) > 128 {
		out.Status = "UNSUPPORTED_BUDGET"
		return out
	}
	for _, fn := range functions {
		if !declaredSDKResponse(fn.factFunction) {
			continue
		}
		trace, yes := buildNativeStageTrace196(s, fn, units)
		if !yes {
			out.Unsupported = append(out.Unsupported, SDKPathUnsupported194{Function: fn.decl.Name.Name, Evidence: fn.unit.evidence(fn.decl), Reason: "Outside bounded direct parse/read/guard/one increment/two updates/two checked writes/Success language; no stage proof"})
			continue
		}
		if len(out.Traces) >= 8 {
			out.Status = "UNSUPPORTED_BUDGET"
			out.Traces = []NativeStageTrace196{}
			return out
		}
		out.Traces = append(out.Traces, trace)
	}
	return out
}

func buildNativeStageTrace196(s Snapshot, fn sdkPathFunction194, units []*factUnit) (NativeStageTrace196, bool) {
	empty := NativeStageTrace196{}
	f, u := fn.decl, fn.unit
	if fn.receiver != "" || f.Body == nil || len(f.Body.List) > 80 || len(f.Type.Params.List) != 0 || !replayEntryFound(units, f) {
		return empty, false
	}
	m := &transferMatch{u: u, f: f, keys: map[*ast.Object]string{}, errors: map[*ast.Object]bool{}, kernel: &transferKernel{}}
	guards := []NativeStageGuard196{}
	capture := func() bool {
		begin := m.pos
		if !m.guards() {
			return false
		}
		for _, stmt := range f.Body.List[begin:m.pos] {
			g := stmt.(*ast.IfStmt)
			parts, ok := m.guardParts(g.Cond)
			if !ok {
				return false
			}
			for _, part := range parts {
				// This tool describes both32/64-bit native int; do not fabricate
				// a32-bit case when a source guard literal cannot compile there.
				if part.value < -2147483648 || part.value > 2147483647 {
					return false
				}
				version := ""
				if part.kind == "amount_below" || part.kind == "amount_above" || part.kind == "insufficient_balance" || part.kind == "receiver_upper_bound" {
					version = "A0"
				}
				guards = append(guards, NativeStageGuard196{part.kind, part.value, version, u.evidence(g)})
			}
		}
		return true
	}
	if _, ok := m.prefix(); !ok || !capture() {
		return empty, false
	}
	from, fromKey, ok := m.balance()
	if !ok {
		return empty, false
	}
	m.from = from
	if !capture() {
		return empty, false
	}
	to, toKey, ok := m.balance()
	if !ok || from.Obj == to.Obj || fromKey.Obj == toKey.Obj || m.keys[fromKey.Obj] == m.keys[toKey.Obj] {
		return empty, false
	}
	m.to = to
	if !capture() {
		return empty, false
	}
	inc, ok := m.current().(*ast.IncDecStmt)
	if !ok || inc.Tok != token.INC || !boundID(inc.X, m.amount) {
		return empty, false
	}
	m.pos++
	subtract := m.current()
	if !m.update(from, token.SUB_ASSIGN) {
		return empty, false
	}
	addition := m.current()
	if !m.update(to, token.ADD_ASSIGN) {
		return empty, false
	}
	first, ok := m.write(fromKey, toKey)
	if !ok {
		return empty, false
	}
	last, ok := m.write(fromKey, toKey)
	if !ok || first == last || !m.success() {
		return empty, false
	}
	m.kernel.writeOrder = []string{first, last}
	calls := []Evidence{}
	ast.Inspect(f.Body, func(n ast.Node) bool {
		call, yes := n.(*ast.CallExpr)
		if !yes {
			return true
		}
		name := sdkCallName(call, u.imports)
		if name == "GetArgs" || name == "GetStateFromKey" || name == "PutStateFromKey" {
			calls = append(calls, u.evidence(call))
		}
		return true
	})
	if len(calls) != 5 {
		return empty, false
	}
	trace := NativeStageTrace196{Version: NativeStageVersion196, SourceDigest: s.Digest, Function: f.Name.Name, Evidence: u.evidence(f), Symbols: map[string]string{"A0": m.amount.Name, "A1": m.amount.Name, "S0": from.Name, "S1": from.Name, "R0": to.Name, "R1": to.Name}, Guards: guards, Stages: []NativeStageNode196{{"AMOUNT_INCREMENT", []string{"A0", "1"}, "A1", u.evidence(inc)}, {"SENDER_SUBTRACT", []string{"S0", "A1"}, "S1", u.evidence(subtract)}, {"RECEIVER_ADD", []string{"R0", "A1"}, "R1", u.evidence(addition)}}, WriteOrder: []string{first, last}, SDKCalls: calls, Cases: []NativeStageCase196{}, Scope: "Read-only bounded native int source arithmetic. A0 is the successfully parsed original amount used in all shown pre-increment amount guards; A1 is the machine value after exactly one increment. The sender subtraction and receiver addition each use A1, not A1+1. Cases assume distinct account keys, the shown entry, successful SDK reads/parses and both checked writes where reached.32/64-bit widths are explicit alternatives, not a detected deployment architecture. Mathematical and machine values and wrap are separate for every operation. Write payloads are conditional source values, not observed ledger state. No uploaded code execution, arbitrary SSA/alias/loop proof, SDK effect/commit/rollback, trust, patch or whole-business approval.", kernel: m.kernel}
	for _, input := range nativeStageInputs196() {
		trace.Cases = append(trace.Cases, evaluateNativeStages196(trace.kernel, input))
	}
	trace.ID = "ns_" + Hash([]byte(NativeStageVersion196 + "\x00" + s.Digest + "\x00" + string(JSON(trace))))[:32]
	return trace, true
}

func evaluateNativeStages196(k *transferKernel, input NativeStageInput196) NativeStageCase196 {
	r := NativeStageCase196{Input: input, Steps: []NativeArithmeticStep196{}}
	if input.Bits != 32 && input.Bits != 64 {
		r.Rejected = "UNSUPPORTED_INT_WIDTH"
		return r
	}
	if k == nil {
		r.Rejected = "UNPROVED_SOURCE_KERNEL"
		return r
	}
	numbers := []*big.Int{}
	for _, text := range []string{input.Sender, input.Receiver, input.Amount} {
		if len(text) == 0 || len(text) > 24 {
			r.Rejected = "INTEGER_PARSE_ERROR"
			return r
		}
		value, e := strconv.ParseInt(text, 10, input.Bits)
		if e != nil {
			r.Rejected = "INTEGER_PARSE_ERROR"
			return r
		}
		numbers = append(numbers, big.NewInt(value))
	}
	sender, receiver, a0 := numbers[0], numbers[1], numbers[2]
	r.Parsed = true
	r.A0 = a0.String()
	originalGuards := k.evaluate(input.Bits, input.Sender, input.Receiver, input.Amount, false)
	if !originalGuards.Allows {
		r.Rejected = originalGuards.RejectedBy
		return r
	}
	r.Allows = true
	operation := func(name string, exact *big.Int) *big.Int {
		machine := signedWrap(exact, input.Bits)
		r.Steps = append(r.Steps, NativeArithmeticStep196{name, exact.String(), machine.String(), machine.Cmp(exact) != 0})
		return machine
	}
	a1 := operation("AMOUNT_INCREMENT", new(big.Int).Add(a0, big.NewInt(1)))
	afterSender := operation("SENDER_SUBTRACT", new(big.Int).Sub(sender, a1))
	afterReceiver := operation("RECEIVER_ADD", new(big.Int).Add(receiver, a1))
	r.A1 = a1.String()
	r.Sender = afterSender.String()
	r.Receiver = afterReceiver.String()
	return r
}

func nativeStageInputs196() []NativeStageInput196 {
	out := []NativeStageInput196{}
	for _, bits := range []int{32, 64} {
		_, high := signedBounds(bits)
		values := []struct{ name, sender, receiver, amount string }{
			{"normal", "20", "40", "10"}, {"zero", "0", "0", "0"},
			{"max", high.String(), "0", high.String()},
			{"near_max", high.String(), "0", new(big.Int).Sub(high, big.NewInt(1)).String()},
			{"receiver_boundary", "20", new(big.Int).Sub(high, big.NewInt(10)).String(), "10"},
			{"insufficient", "9", "40", "10"}, {"negative", "20", "40", "-1"},
			{"parse_overflow", high.String(), "0", new(big.Int).Add(high, big.NewInt(1)).String()},
		}
		for _, v := range values {
			out = append(out, NativeStageInput196{v.name + "_" + strconv.Itoa(bits), bits, v.sender, v.receiver, v.amount})
		}
	}
	return out
}

const nativeStageObligations196 = `NATIVE TRANSFER STAGES are conditional SOURCE arithmetic, not execution, a full transfer safety proof or eligible claims.fact_id. Local trace_id/case_id belong only to this version/source. A0 is the successfully parsed original amount used in all pre-increment guards. A1 is the signed machine value after exactly one amount++; sender subtraction and receiver addition both use A1, not A1+1. Separate each operation's mathematical_result, machine_result and wrap. In particular at original MaxInt, increment wraps to MinInt, sender MaxInt-MIN wraps to-1, but receiver0+MIN does NOT overflow again. At original<MaxInt with a receiver bound equality, receiver addition may instead wrap. Do not claim actual transfer universally equals mathematical A0+1 or call increment wrap receiver-addition wrap. Cases are finite, conditional on successful parses/SDK operations and distinct keys; parse/guard fields describe these assumptions and are not evidence of real routing, VM width, ledger mutation/commit/rollback or a tested patch. Preserve original source variable/order and advice; unknown functions and models remain unproved.`

func nativeStageInput196(a NativeStageAnalysis196) map[string]interface{} {
	traces := []map[string]interface{}{}
	for _, t := range a.Traces {
		guards := []map[string]interface{}{}
		for _, g := range t.Guards {
			guards = append(guards, map[string]interface{}{"kind": g.Kind, "threshold": g.Threshold, "amount_version": g.AmountVersion, "evidence": evidenceInput187(g.Evidence, false)})
		}
		stages := []map[string]interface{}{}
		for _, n := range t.Stages {
			stages = append(stages, map[string]interface{}{"operation": n.Operation, "input_versions": n.Inputs, "output_version": n.Output, "evidence": evidenceInput187(n.Evidence, false)})
		}
		operations := []map[string]interface{}{}
		for _, e := range t.SDKCalls {
			operations = append(operations, evidenceInput187(e, false))
		}
		traces = append(traces, map[string]interface{}{"tool_version": t.Version, "trace_id": t.ID, "source_digest": t.SourceDigest, "function": t.Function, "function_evidence": evidenceInput187(t.Evidence, false), "source_symbols": t.Symbols, "guards": guards, "arithmetic_stages": stages, "checked_sdk_write_order": t.WriteOrder, "conditional_source_operations": operations, "conditional_arithmetic_cases": t.Cases, "scope": t.Scope})
	}
	unknown := []map[string]interface{}{}
	for _, u := range a.Unsupported {
		unknown = append(unknown, map[string]interface{}{"function": u.Function, "function_evidence": evidenceInput187(u.Evidence, false), "reason": u.Reason})
	}
	return map[string]interface{}{"version": a.Version, "source_digest": a.SourceDigest, "status": a.Status, "traces": traces, "unsupported_functions": unknown}
}
