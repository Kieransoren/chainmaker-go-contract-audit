package audit

import (
	"go/ast"
	"go/token"
	"regexp"
	"strings"
)

const businessQualityPolicy227 = "source-bound-business-prose/1.0"
const businessQualityScope227 = "Bounded source and specific asserted prose spans only. Normal SDK/GetArgs return and ordinary evaluation are assumptions, not execution. Empty-map indexing to a byte slice and string conversion do not establish overall entry reachability, concurrency safety, persistence/rollback or a tested patch. Unproved advice stays unresolved."

type BusinessQualityWitness227 struct {
	ReplayCountermodel *ReplayAttemptScenario `json:"replay_attempt_countermodel,omitempty"`
	ProtectedInput230  string                 `json:"protected_input_parameter230,omitempty"`
	Countermodel230    map[string]string      `json:"admitted_input_countermodel230,omitempty"`
	Policy             string                 `json:"policy"`
	SourceDigest       string                 `json:"source_digest"`
	CheckID            string                 `json:"check_id"`
	Field              string                 `json:"field"`
	TextDigest         string                 `json:"text_digest"`
	Start              int                    `json:"start_byte"`
	End                int                    `json:"end_byte"`
	Quote              string                 `json:"quote"`
	Code               string                 `json:"code"`
	Evidence           []Evidence             `json:"source_evidence"`
	Scope              string                 `json:"scope"`
}

func boundBusinessFunction227(s Snapshot, c BusinessCheck) (factFunction, bool) {
	x := s.sdkPathIndex222
	if x == nil || x.digest != s.Digest || !sourceFixPins217(s) || Hash(JSON(s.Manifest)) != s.Digest ||
		!boundReplayCheckVersion226(s, c) || c.Evidence == nil || s.Policy.Replays[c.Function] != c.Requirement {
		return factFunction{}, false
	}
	var found factFunction
	count := 0
	for _, f := range x.functions {
		if f.decl.Name.Name == c.Function {
			found = f
			count++
		}
	}
	if count != 1 || found.decl.Body == nil || ValidateEvidence(s, *c.Evidence) != nil || string(JSON(found.unit.evidence(found.decl))) != string(JSON(c.Evidence)) {
		return factFunction{}, false
	}
	for _, actual := range checkReplayRequirements(s) {
		if actual.ID == c.ID && actual.SourceStatus == c.SourceStatus && actual.ToolVersion == c.ToolVersion {
			return found, true
		}
	}
	return factFunction{}, false
}

func stringParams227(f factFunction) (map[string]*ast.Ident, []string, bool) {
	params, order := map[string]*ast.Ident{}, []string{}
	if f.decl.Type.Params == nil {
		return nil, nil, false
	}
	for _, field := range f.decl.Type.Params.List {
		typ, ok := field.Type.(*ast.Ident)
		if !ok || typ.Obj != nil || typ.Name != "string" {
			return nil, nil, false
		}
		for _, id := range field.Names {
			if id.Obj == nil || id.Name == "_" || params[id.Name] != nil {
				return nil, nil, false
			}
			params[id.Name] = id
			order = append(order, id.Name)
		}
	}
	return params, order, len(order) > 0 && len(order) <= 8
}

// Bind a literal-key map lookup/string conversion directly to the declared
// SDK GetArgs signature. Source parameters or arbitrary maps cannot supply it.
func zeroLookupEvidence227(s Snapshot, c BusinessCheck, target factFunction) []Evidence {
	if c.ReceiverR02 != nil && receiverBusinessCanonicalR02(s, c) {
		return c.ReceiverR02.Evidence
	}
	if c.Delegation != nil && delegatedReplayCanonical(s, c) && c.Evidence != nil && string(JSON(target.unit.evidence(target.decl))) == string(JSON(c.Evidence)) {
		return c.Delegation.Evidence
	}
	if a := replayHelperFunctionR04(s, target); a != nil {
		return []Evidence{a.root.unit.evidence(a.args), a.root.unit.evidence(a.lookup)}
	}
	ref := sdkReference(s)
	signature := strings.ReplaceAll(ref.Methods["GetArgs"], " ", "")
	if ref.Status != "DECLARED_VERSION_MATCH" || !strings.Contains(signature, "map[string][]byte") {
		return nil
	}
	_, order, ok := stringParams227(target)
	if !ok {
		return nil
	}
	for _, caller := range s.sdkPathIndex222.functions {
		if caller.decl.Name.Name != "InvokeContract" || caller.decl.Body == nil || len(caller.decl.Body.List) > 128 {
			continue
		}
		for _, stmt := range caller.decl.Body.List {
			a, ok := stmt.(*ast.AssignStmt)
			if !ok || a.Tok != token.DEFINE || len(a.Lhs) != 1 || len(a.Rhs) != 1 {
				continue
			}
			id, iok := a.Lhs[0].(*ast.Ident)
			get, gok := a.Rhs[0].(*ast.CallExpr)
			if !iok || id.Obj == nil || id.Name == "_" || !gok || len(get.Args) != 0 || sdkCallName(get, caller.unit.imports) != "GetArgs" {
				continue
			}
			stable := true
			ast.Inspect(caller.decl.Body, func(n ast.Node) bool {
				if _, ok := n.(*ast.FuncLit); ok {
					stable = false
					return false
				}
				if other, ok := n.(*ast.AssignStmt); ok && other != a {
					for _, lhs := range other.Lhs {
						if x, ok := lhs.(*ast.Ident); ok && x.Obj == id.Obj {
							stable = false
						}
					}
				}
				if x, ok := n.(*ast.UnaryExpr); ok && x.Op == token.AND {
					if value, ok := x.X.(*ast.Ident); ok && value.Obj == id.Obj {
						stable = false
					}
				}
				return true
			})
			if !stable {
				continue
			}
			for _, last := range caller.decl.Body.List {
				ret, ok := last.(*ast.ReturnStmt)
				if !ok || len(ret.Results) != 1 || ret.Pos() < a.End() {
					continue
				}
				call, ok := ret.Results[0].(*ast.CallExpr)
				if !ok || call.Ellipsis.IsValid() || len(call.Args) != len(order) {
					continue
				}
				bound := false
				if target.decl.Recv == nil {
					f, ok := call.Fun.(*ast.Ident)
					bound = ok && f.Name == target.decl.Name.Name && (f.Obj == nil || f.Obj.Kind == ast.Fun)
				} else if sel, ok := call.Fun.(*ast.SelectorExpr); ok && sel.Sel.Name == target.decl.Name.Name && replayReceiverType(target.decl) == replayReceiverType(caller.decl) && caller.decl.Recv != nil && len(caller.decl.Recv.List[0].Names) == 1 {
					f, ok := sel.X.(*ast.Ident)
					bound = ok && f.Obj == caller.decl.Recv.List[0].Names[0].Obj
				}
				if !bound {
					continue
				}
				evidence := []Evidence{caller.unit.evidence(get), caller.unit.evidence(call)}
				for _, arg := range call.Args {
					convert, ok := arg.(*ast.CallExpr)
					if !ok || len(convert.Args) != 1 || convert.Ellipsis.IsValid() {
						bound = false
						break
					}
					typ, ok := convert.Fun.(*ast.Ident)
					lookup, yes := convert.Args[0].(*ast.IndexExpr)
					if !ok || typ.Name != "string" || typ.Obj != nil || !yes {
						bound = false
						break
					}
					variable, ok := lookup.X.(*ast.Ident)
					_, literal := literalString(lookup.Index)
					if !ok || variable.Obj != id.Obj || !literal {
						bound = false
						break
					}
					evidence = append(evidence, caller.unit.evidence(convert))
				}
				if bound {
					return evidence
				}
			}
		}
	}
	return nil
}

var businessErrorOutcome227 = regexp.MustCompile(`(?i)(?:GetState|PutState)[^。；;\n]{0,180}?(?:返回|return)(?:了)?[ \t]*(?:非[ \t]*nil[ \t]*错误|错误|error)`)
var businessPreWrite227 = regexp.MustCompile(`(?i)(?:在|于)[ \t]*(?:原(?:有)?[ \t]*)?(?:[a-z_][a-z0-9_]*\.)*PutState[ \t]*(?:调用[ \t]*)?(?:之前|前)[ \t]*(?:先|首先)?[ \t]*写入[ \t]*(?:非空|(?:固定)?常量|标记)`)
var businessMissingReject227 = regexp.MustCompile(`(?i)(?:缺失键|缺失参数|缺少参数|键不存在|未传参数|missing[ \t]+key)[^。；;\n]{0,80}(?:返回[^。；;\n]{0,15}错误|拒绝|reject|panic)`)
var businessMissingPanic227 = regexp.MustCompile(`(?i)(?:缺失键|缺失参数|缺少参数|键不存在|missing[ \t]+key)[^。；;\n]{0,80}(?:panic|崩溃)`)
var businessBan227 = regexp.MustCompile(`(?:不要|不应|不得|禁止|避免)(?:再)?[ \t]*$`)
var businessString227 = regexp.MustCompile("`[^`]*`|\"(?:[^\"\\\\]|\\\\.)*\"")
var businessNegationChain227 = regexp.MustCompile(`(?:(?:不能说|不能认为|并非|不是|不会|没有|未|不)[ \t]*)+$`)
var businessNegationWord227 = regexp.MustCompile(`不能说|不能认为|并非|不是|不会|没有|未|不`)
var businessHypothesis227 = regexp.MustCompile(`^(?:若|如果|当(?:[^前]|$)|一旦|只有当)`)
var businessAttribution227 = regexp.MustCompile(`原[ \t]*(?:成立前提|前提)[ \t]*(?:中|称|提到|声称|写道|的)?[ \t]*(?:[:：][ \t]*)?$`)

func businessQuotedCriticism227(text string, start, end int) (bool, bool) {
	for _, pair := range [][2]string{{"“", "”"}, {"「", "」"}, {"`", "`"}, {"\"", "\""}} {
		positions := quotePositions215(text[:start], pair[0])
		if len(positions) == 0 || pair[0] == pair[1] && len(positions)%2 == 0 {
			continue
		}
		open := positions[len(positions)-1]
		if start-open > 512 || pair[0] != pair[1] && strings.LastIndex(text[:start], pair[1]) > open {
			continue
		}
		content := open + len(pair[0])
		closing := quotePositions215(text[content:], pair[1])
		if len(closing) == 0 {
			continue
		}
		close := content + closing[0]
		if close < end || close-end > 512 || strings.ContainsAny(text[content:close], "。；;\n") {
			continue
		}
		prefix := afterBoundary215(text[:open], "。；;\n，,")
		attribution := businessAttribution227.FindStringIndex(prefix)
		if attribution != nil && correctionSuffix222.MatchString(strings.TrimSpace(text[close+len(pair[1]):])) {
			return true, criticismNegated215(prefix[:attribution[0]])
		}
	}
	return false, false
}

func businessOutcomeDenied227(prefix string) bool {
	prefix = strings.TrimRight(prefix, " \t\r\n")
	if loc := businessNegationChain227.FindStringIndex(prefix); loc != nil {
		words := businessNegationWord227.FindAllStringIndex(prefix[loc[0]:loc[1]], -1)
		return len(words) <= 4 && len(words)%2 == 1
	}
	return false
}

func assertedBusinessSpan227(text string, start, end int) bool {
	if critic, denied := businessQuotedCriticism227(text, start, end); critic {
		return denied
	}
	if critic, denied := quotedCriticismScope207(text, start, end); critic {
		return denied
	}
	prefix := afterBoundary215(text[:start], "。；;\n，,")
	if loc := businessBan227.FindStringIndex(prefix); loc != nil && !criticismNegated215(prefix[:loc[0]]) {
		return false
	}
	return true
}

func terminalBusinessSuccess227(f factFunction) bool {
	if f.decl.Body == nil || len(f.decl.Body.List) == 0 {
		return false
	}
	ret, ok := f.decl.Body.List[len(f.decl.Body.List)-1].(*ast.ReturnStmt)
	if !ok || len(ret.Results) != 1 {
		return false
	}
	call, ok := ret.Results[0].(*ast.CallExpr)
	if !ok || len(call.Args) != 1 || call.Ellipsis.IsValid() {
		return false
	}
	sel, ok := call.Fun.(*ast.SelectorExpr)
	if !ok || sel.Sel.Name != "Success" {
		return false
	}
	pkg, ok := sel.X.(*ast.Ident)
	return ok && pkg.Obj == nil && f.unit.imports[pkg.Name] == "chainmaker.org/chainmaker/contract-sdk-go/v2/sdk"
}

func businessQualityChecks227(s Snapshot, c BusinessCheck, d BusinessDecision) ([]BusinessQualityWitness227, []string) {
	if !s.businessQuality227 {
		return nil, nil
	}
	f, bound := boundBusinessFunction227(s, c)
	if !bound {
		return nil, []string{"BUSINESS_QUALITY_SOURCE_UNBOUND"}
	}
	witnesses, checks := []BusinessQualityWitness227{}, []string{}
	add := func(field, text string, start, end int, code string, extra []Evidence) {
		if start < 0 || end > len(text) || start >= end || !assertedBusinessSpan227(text, start, end) {
			return
		}
		ev := append([]Evidence{f.unit.evidence(f.decl)}, extra...)
		for _, e := range ev {
			if ValidateEvidence(s, e) != nil {
				return
			}
		}
		scope := businessQualityScope227
		if code == businessCheckedOrderCode {
			scope = "Keep the bound source order explicit: handle read error, reject duplicate, then check each write error after its own SDK call."
		}
		witnesses = append(witnesses, BusinessQualityWitness227{Policy: businessQualityPolicy227, SourceDigest: s.Digest, CheckID: c.ID, Field: field, TextDigest: Hash([]byte(text)), Start: start, End: end, Quote: text[start:end], Code: code, Evidence: ev, Scope: scope})
		checks = append(checks, code+":"+field)
	}
	if c.SourceStatus != "UNSUPPORTED_FLOW" && d.Disposition != "unresolved" && terminalBusinessSuccess227(f) {
		marker := boundDiscardedMarkerOperation(c)
		markerErrorDeclared := false
		for _, loc := range businessErrorOutcome227.FindAllStringIndex(d.Preconditions, -1) {
			prefix := afterBoundary215(d.Preconditions[:loc[0]], "。；;\n，,")
			matched := d.Preconditions[loc[0]:loc[1]]
			clause := prefix + matched
			after := d.Preconditions[loc[1]:]
			returnAt := strings.LastIndex(clause, "返回")
			if returnAt < 0 {
				returnAt = strings.LastIndex(strings.ToLower(clause), "return")
			}
			denied := returnAt >= 0 && businessOutcomeDenied227(clause[:returnAt])
			if marker != nil && !denied && assertedBusinessSpan227(d.Preconditions, loc[0], loc[1]) &&
				explicitNonNilPutState.MatchString(matched) && boundMarkerRolePhrase(*marker, prefix) {
				markerErrorDeclared = true
				continue
			}
			if strings.HasPrefix(after, "为nil") || strings.HasPrefix(after, "为 nil") || strings.HasPrefix(after, "时") || strings.HasPrefix(after, "则") || businessHypothesis227.MatchString(strings.TrimSpace(clause)) || denied {
				continue
			}
			add("preconditions", d.Preconditions, loc[0], loc[1], "BUSINESS_SUCCESS_SDK_ERROR_CONTRADICTION", c.Observations)
		}
		if marker != nil && markerErrorDeclared {
			for _, loc := range explicitNilPutState.FindAllStringIndex(d.Preconditions, -1) {
				prefix := afterBoundary215(d.Preconditions[:loc[0]], "。；;\n，,")
				if boundMarkerRolePhrase(*marker, prefix) {
					add("preconditions", d.Preconditions, loc[0], loc[1], "BUSINESS_MARKER_ERROR_PRECONDITION_CONFLICT",
						[]Evidence{marker.SDKCall, *marker.Discard})
				}
			}
		}
		if marker != nil && !markerErrorDeclared {
			const code = "BUSINESS_DISCARDED_MARKER_ERROR_PRECONDITION_REQUIRED"
			// Missing required text has no claim span. Bind the entire field
			// to the operation so the correction cannot target another clause.
			if text := d.Preconditions; strings.TrimSpace(text) != "" && len(text) <= 7200 {
				witnesses = append(witnesses, BusinessQualityWitness227{
					Policy: businessQualityPolicy227, SourceDigest: s.Digest, CheckID: c.ID,
					Field: "preconditions", TextDigest: Hash([]byte(text)), Start: 0, End: len(text), Quote: text,
					Code: code, Evidence: []Evidence{marker.SDKCall, *marker.Discard},
					Scope: "Name the source-bound marker write that returns a non-nil SDK error. The wrapper discards that error; keep all earlier checked operations and independent ledger assumptions separate.",
				})
			}
			checks = append(checks, code+":preconditions")
		}
	}
	if emptyMarkerCause222(c) && d.Disposition != "unresolved" {
		for _, loc := range businessPreWrite227.FindAllStringIndex(d.Suggestion, -1) {
			add("suggestion", d.Suggestion, loc[0], loc[1], "BUSINESS_MARKER_REPLACEMENT_ORDER_AMBIGUOUS", c.Observations)
		}
		_, order, ok := stringParams227(f)
		if ok {
			for _, name := range order {
				pattern := regexp.MustCompile(`(?i)\b` + regexp.QuoteMeta(name) + `[ \t]*(?:的)?(?:摘要|哈希|hash|digest)[^。；;\n]{0,40}(?:常量|constant)`)
				for _, loc := range pattern.FindAllStringIndex(d.Suggestion, -1) {
					quoted := false
					for _, span := range businessString227.FindAllStringIndex(d.Suggestion, -1) {
						quoted = quoted || span[0] <= loc[0] && loc[0] < span[1]
					}
					if !quoted {
						add("suggestion", d.Suggestion, loc[0], loc[1], "BUSINESS_DYNAMIC_MARKER_CONSTANT_UNPROVED", c.Observations)
					}
				}
			}
		}
	}
	if d.Disposition == "candidate_violation" && directReplayKeyRepair(c) && len(d.Suggestion) <= 8192 {
		for _, loc := range combinedErrorsBeforeDuplicate.FindAllStringIndex(d.Suggestion, 8) {
			add("suggestion", d.Suggestion, loc[0], loc[1], businessCheckedOrderCode, c.Delegation.Evidence)
		}
	}
	if lookup := zeroLookupEvidence227(s, c, f); len(lookup) > 0 {
		params, _, ok := stringParams227(f)
		helperAdmitted := false
		if a := replayHelperFunctionR04(s, f); a != nil {
			params, ok = replayHelperInputParametersR04(s, f)
			helperAdmitted = true
		}
		empty := map[string]string{}
		for name := range params {
			empty[name] = ""
		}
		admitted := ok && (helperAdmitted || c.Delegation != nil && c.Delegation.EmptyIdentifierGuard == nil || c.Delegation == nil && markerAdmitted222(f, params, empty))
		for _, field := range []struct{ name, text string }{{"basis", d.Basis}, {"preconditions", d.Preconditions}, {"suggestion", d.Suggestion}} {
			pattern := businessMissingPanic227
			if field.name == "suggestion" && admitted {
				pattern = businessMissingReject227
			}
			for _, loc := range pattern.FindAllStringIndex(field.text, -1) {
				quote := field.text[loc[0]:loc[1]]
				if strings.Contains(quote, "不会") || strings.Contains(quote, "不应拒绝") || strings.Contains(quote, "无需拒绝") || strings.Contains(quote, "不返回错误") {
					continue
				}
				add(field.name, field.text, loc[0], loc[1], "BUSINESS_ZERO_MAP_LOOKUP_CLAIM_UNSUPPORTED", lookup)
			}
		}
	}
	more, failures := replayOriginQuality237(s, c, d)
	witnesses = append(witnesses, more...)
	checks = append(checks, failures...)
	more, failures = nestedSDKQualityChecks(s, c, d)
	witnesses = append(witnesses, more...)
	checks = append(checks, failures...)
	more, failures = replayAttemptQualityChecks(s, c, d)
	witnesses = append(witnesses, more...)
	checks = append(checks, failures...)
	more, failures = ambiguousMarkerInputChecks233(s, c, d)
	witnesses = append(witnesses, more...)
	checks = append(checks, failures...)
	more, failures = businessInputPreservationChecks230(s, c, d)
	witnesses = append(witnesses, more...)
	checks = append(checks, failures...)
	more, failures = receiverConditionChecksR03(s, c, d)
	witnesses = append(witnesses, more...)
	checks = append(checks, failures...)
	return witnesses, checks
}
