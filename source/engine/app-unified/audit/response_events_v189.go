package audit

import (
	"go/ast"
	"go/scanner"
	"go/token"
	"regexp"
	"sort"
	"strings"
)

const ResponseEventVersion189 = "source-response-events/1.0"

// A bounded source evaluation order, not a trace from a VM or ledger.
type ResponseEvent189 struct {
	Ordinal   int      `json:"ordinal"`
	Kind      string   `json:"kind"`
	Target    string   `json:"target,omitempty"`
	RHS       string   `json:"rhs,omitempty"`
	Evidence  Evidence `json:"evidence"`
	Condition string   `json:"condition"`
}
type ResponseEventTrace189 struct {
	Version      string             `json:"version"`
	ID           string             `json:"trace_id"`
	SourceDigest string             `json:"source_digest"`
	FlowID       string             `json:"payload_fact_id"`
	Caller       string             `json:"caller"`
	Helper       string             `json:"helper"`
	Events       []ResponseEvent189 `json:"events"`
	Scope        string             `json:"scope"`
}

func responseExplanationsEnabled189(s Snapshot) bool {
	return returnAdviceEnabled188(s) && !s.legacyExplanation189 && !s.legacyReviewBounds && !s.legacyDomainReview && !s.legacyResponsePayloads
}

func buildResponseEvents189(s Snapshot, functions map[string][]factFunction, flows []ResponsePayloadFlowFact) []ResponseEventTrace189 {
	if !responseExplanationsEnabled189(s) {
		return nil
	}
	out := []ResponseEventTrace189{}
	for _, flow := range flows {
		fs := functions[flow.Caller]
		if len(fs) != 1 {
			continue
		}
		caller, ok := boundReturnCaller(s, fs[0])
		if !ok {
			continue
		}
		trace := ResponseEventTrace189{Version: ResponseEventVersion189, SourceDigest: s.Digest, FlowID: flow.ID, Caller: flow.Caller, Helper: flow.Helper, Events: []ResponseEvent189{}, Scope: "Closed, straight-line source caller followed by its uniquely bound Response helper. RHS reads precede assignment writes. Helper Success is path-conditional. Assumes well-typed source and no external callbacks. No source execution, shared-instance lifetime, concurrency, successful persistence, ledger commit/rollback, business authority or patch verification."}
		add := func(kind, target, rhs string, e Evidence, condition string) {
			trace.Events = append(trace.Events, ResponseEvent189{len(trace.Events) + 1, kind, target, rhs, e, condition})
		}
		reads := func(expr ast.Expr) {
			ast.Inspect(expr, func(n ast.Node) bool {
				if id, yes := n.(*ast.Ident); yes {
					if _, global := caller.globals[id.Obj]; global {
						add("GLOBAL_READ", id.Name, "", caller.fn.unit.evidence(id), "CALLER_REACHED")
					}
				}
				return true
			})
		}
		for _, stmt := range caller.fn.decl.Body.List[:len(caller.fn.decl.Body.List)-1] {
			// boundReturnCaller validated every assignment and actual object binding.
			a := stmt.(*ast.AssignStmt)
			id := a.Lhs[0].(*ast.Ident)
			reads(a.Rhs[0])
			kind := "LOCAL_ASSIGN"
			if _, global := caller.globals[id.Obj]; global {
				kind = "GLOBAL_ASSIGN"
			}
			add(kind, id.Name, caller.fn.unit.evidence(a.Rhs[0]).Quote, caller.fn.unit.evidence(a), "CALLER_REACHED")
		}
		reads(caller.call.Args[0])
		add("CALL_RESPONSE_HELPER", flow.Helper, "", flow.Call, "CALLER_REACHED")
		add("SDK_WRITE_ATTEMPT", "PutState", "", flow.Write, "HELPER_REACHED")
		successCondition := "SDK_WRITE_SUCCEEDS"
		if flow.SDKErrorMode == "DISCARDED" {
			successCondition = "ANY_SDK_WRITE_RESULT"
		}
		add("SUCCESS_RESPONSE", "Success", "", flow.SuccessReturn, successCondition)
		if len(trace.Events) > 64 {
			continue
		}
		trace.ID = "se_" + Hash([]byte(ResponseEventVersion189 + "\x00" + string(JSON(trace))))[:32]
		if len(JSON(trace)) <= 16000 {
			out = append(out, trace)
		}
	}
	if len(out) > 8 || len(JSON(out)) > 48000 {
		return nil
	}
	return out
}

func SourceResponseEvents(s Snapshot) []ResponseEventTrace189 {
	if !responseExplanationsEnabled189(s) {
		return nil
	}
	index := s.decisionProofs
	if index == nil {
		index = buildDecisionProofs(s)
	}
	return append([]ResponseEventTrace189(nil), index.events...)
}

// Tokens retain literal contents; whitespace between Go tokens is flexible.
// Neither source nor user text is globally stripped of spaces inside literals.
func goTextPattern189(source string) string {
	fs := token.NewFileSet()
	f := fs.AddFile("snippet", -1, len(source))
	var sc scanner.Scanner
	sc.Init(f, []byte(source), nil, 0)
	parts := []string{}
	for {
		_, tok, lit := sc.Scan()
		if tok == token.EOF {
			break
		}
		if tok == token.SEMICOLON && lit == "\n" {
			continue
		}
		if lit == "" {
			lit = tok.String()
		}
		parts = append(parts, regexp.QuoteMeta(lit))
	}
	return strings.Join(parts, `[ \t\r\n]*`)
}

type eventMention189 struct{ start, end, ordinal int }

func eventMentions189(trace ResponseEventTrace189, text string) []eventMention189 {
	counts := map[string]int{}
	for _, e := range trace.Events {
		if e.Kind == "GLOBAL_ASSIGN" || e.Kind == "LOCAL_ASSIGN" {
			counts[e.Target]++
		}
	}
	out := []eventMention189{}
	for _, e := range trace.Events {
		target := regexp.QuoteMeta(e.Target)
		patterns := []string{}
		switch e.Kind {
		case "GLOBAL_ASSIGN", "LOCAL_ASSIGN":
			// Multiple definitions of the same spelling cannot bind a free-form mention.
			if counts[e.Target] != 1 {
				continue
			}
			patterns = append(patterns, goTextPattern189(e.Evidence.Quote))
			if e.Kind == "GLOBAL_ASSIGN" {
				rhs := goTextPattern189(e.RHS)
				patterns = append(patterns, `(?:把|将)?[ \t]*`+target+`[ \t]*(?:覆盖|赋值|更新|设|置)(?:为|成)[ \t]*`+rhs, `(?:把|将)[ \t]*`+rhs+`[ \t]*赋给[ \t]*`+target)
			} else {
				patterns = append(patterns, `(?:构造|拼接|拼入|组装|计算|形成)(?:持久化|写入)?`+target)
				if strings.Contains(e.RHS, "+") {
					patterns = append(patterns, `(?:拼入|拼接|构造|组装|计算|形成)[^。；;\n，,]{0,48}`+goTextPattern189(e.RHS))
				}
			}
		case "CALL_RESPONSE_HELPER":
			patterns = append(patterns, goTextPattern189(e.Evidence.Quote))
		case "SDK_WRITE_ATTEMPT":
			patterns = append(patterns, `(?:调用|执行)(?:[A-Za-z_][A-Za-z0-9_]*\.)*(?:PutState)\b`)
		}
		for _, p := range patterns {
			if p == "" {
				continue
			}
			for _, loc := range regexp.MustCompile(p).FindAllStringIndex(text, -1) {
				// Avoid a shorter identifier/code example matching inside another token.
				ascii := func(b byte) bool {
					return b >= 'a' && b <= 'z' || b >= 'A' && b <= 'Z' || b >= '0' && b <= '9' || b == '_'
				}
				if loc[0] > 0 && ascii(text[loc[0]-1]) || loc[1] < len(text) && ascii(text[loc[1]]) {
					continue
				}
				out = append(out, eventMention189{loc[0], loc[1], e.Ordinal})
			}
		}
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].start != out[j].start {
			return out[i].start < out[j].start
		}
		return out[i].end > out[j].end
	})
	unique := []eventMention189{}
	for _, m := range out {
		if len(unique) > 0 && m.start < unique[len(unique)-1].end {
			if m.ordinal == unique[len(unique)-1].ordinal && m.end > unique[len(unique)-1].end {
				unique[len(unique)-1].end = m.end
			}
			continue
		}
		unique = append(unique, m)
	}
	return unique
}

func negatedEventClause189(text string, start, end int) bool {
	if attributedBoundsCriticismConfigured(text, start, end, false) {
		return true
	}
	before := text[:start]
	boundary := 0
	for _, separator := range []string{"。", "；", ";", "\n", "，", ","} {
		if at := strings.LastIndex(before, separator); at >= 0 && at+len(separator) > boundary {
			boundary = at + len(separator)
		}
	}
	clause := before[boundary:]
	// An explicit hypothesis/criticism governs only its own first ordered clause.
	closest := -1
	for _, prefix := range []string{"不能说", "不应声称", "不代表", "未声称", "并非", "不是", "若", "如果", "假设", "仅当"} {
		if loc := strings.LastIndex(clause, prefix); loc > closest {
			closest = loc
		}
	}
	if closest < 0 {
		return false
	}
	stem := clause[:closest]
	for _, d := range []string{"不是", "并非", "不能说", "不要"} {
		if strings.HasSuffix(stem, d) {
			return false
		}
	}
	return true
}

var eventAfterConnector189 = regexp.MustCompile(`^[，,]?[ \t]*(?:并)?(?:随后|然后|再|最后|之后|接着)(?:又|才|立即)?[ \t]*(?:执行|调用)?$`)
var eventBeforeSuffix189 = regexp.MustCompile(`^(?:发生|出现在|发生在)?(?:构造|执行|调用)?$`)

func eventOrderContradicted189(trace ResponseEventTrace189, text string) bool {
	return eventOrderFromMentions189(text, eventMentions189(trace, text))
}

func eventOrderFromMentions189(text string, mentions []eventMention189) bool {
	for i := 1; i < len(mentions); i++ {
		a, b := mentions[i-1], mentions[i]
		if a.ordinal == b.ordinal || b.start-a.end > 120 {
			continue
		}
		between := strings.TrimSpace(strings.ReplaceAll(text[a.end:b.start], "`", ""))
		before := strings.TrimRight(text[:a.start], " `\t")
		after := text[b.end:]
		order := 0
		if eventAfterConnector189.MatchString(between) || strings.HasSuffix(before, "先") && regexp.MustCompile(`^[，,]?(?:再|然后|随后)(?:执行|调用)?$`).MatchString(between) {
			order = 1
		}
		if eventBeforeSuffix189.MatchString(between) {
			if strings.HasPrefix(after, "之前") {
				order = 1
			}
			if strings.HasPrefix(after, "之后") {
				order = -1
			}
		}
		// 先构造... may have an expression/parenthetical between the operation and 随后.
		if order == 0 && !strings.ContainsAny(between, "。；;\n") && len(between) < 100 {
			if loc := strings.LastIndex(between, "随后"); loc >= 0 && regexp.MustCompile(`^(?:又|才|立即)?[ \t]*(?:执行|调用)?$`).MatchString(between[loc+len("随后"):]) {
				order = 1
			}
		}
		if order != 0 && ((order == 1 && a.ordinal > b.ordinal) || (order == -1 && a.ordinal < b.ordinal)) && !negatedEventClause189(text, a.start, b.end) {
			return true
		}
	}
	return false
}

var globalLifetimeClaim189 = regexp.MustCompile(`(?:未|不会|不再|不能)(?:在)?(?:调用之间|跨调用)(?:保留|保存|持久|共享)|(?:每次调用后|调用结束后)(?:自动)?(?:清空|销毁|重置)`)

func responseExplanationFieldFailures189(s Snapshot, f Finding, basis string) []RepairFieldFailure {
	if !responseExplanationsEnabled189(s) {
		return nil
	}
	bound := map[string]bool{}
	for _, flow := range responsePayloadsForFinding(s, f) {
		bound[flow.ID] = true
	}
	out := []RepairFieldFailure{}
	for _, trace := range SourceResponseEvents(s) {
		if !bound[trace.FlowID] {
			continue
		}
		hasGlobal := false
		for _, e := range trace.Events {
			hasGlobal = hasGlobal || e.Kind == "GLOBAL_ASSIGN"
		}
		for _, v := range []struct{ field, text string }{{"reason", f.Reason}, {"preconditions", f.Preconditions}, {"basis", basis}} {
			contradicted := false
			if contentPolarityEnabled205(s) {
				contradicted = eventOrderContradicted205(trace, v.text)
			} else {
				contradicted = eventOrderContradicted189(trace, v.text)
			}
			if contradicted {
				out = append(out, RepairFieldFailure{v.field, "SOURCE_STATEMENT_ORDER_CONTRADICTED", v.text})
			}
			if hasGlobal {
				for _, loc := range globalLifetimeClaim189.FindAllStringIndex(v.text, -1) {
					if !negatedEventClause189(v.text, loc[0], loc[1]) {
						out = append(out, RepairFieldFailure{v.field, "SOURCE_GLOBAL_MEMORY_LIFETIME_UNVERIFIED", v.text})
						break
					}
				}
			}
		}
	}
	return out
}

func responseEventInput189(traces []ResponseEventTrace189) []ResponseEventTrace189 {
	out := append([]ResponseEventTrace189(nil), traces...)
	for i := range out {
		out[i].Events = append([]ResponseEvent189(nil), out[i].Events...)
		for j := range out[i].Events {
			out[i].Events[j].Evidence.Quote = ""
		}
	}
	return out
}

const responseEventGuide189 = ` SOURCE EVENT ORDER: source_response_event_traces give the actual ordered AST events for THIS source. Read each ordinal: global RHS reads precede assignment writes; argument construction may be BEFORE or AFTER a global assignment in different sources. Do not reuse another case's order. CALL_RESPONSE_HELPER precedes SDK_WRITE_ATTEMPT; SUCCESS_RESPONSE has its actual write-result condition. These are source facts, not VM traces, lifecycle/concurrency guarantees, successful ledger commits or tested patches. Input-copy independence does not mean package memory is cleared or not retained across calls. se_ IDs and event ordinals are context only, not claims.fact_id or precondition_cases. Check final explanation AND withdrawal basis. Keep source-stated return policy separate; a persistence-only comment does not specify a required response. `

func sourceEventPrompt189(s Snapshot, base string) string {
	if len(SourceResponseEvents(s)) > 0 {
		return appendResponseGuide191(s, base, responseEventGuide189)
	}
	return base
}
