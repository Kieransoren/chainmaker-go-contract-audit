package audit

import (
	"go/ast"
	"go/parser"
	"go/token"
	"regexp"
	"strings"
)

const nestedLaterWriteReachabilityCode = "BUSINESS_NESTED_LATER_WRITE_REACHABILITY_UNSPECIFIED"

type laterWriteFailure struct {
	start, end int
	evidence   []Evidence
}

// Recheck the concrete guard in the regenerated source proof before using it
// to refute a claim that the following operation is unconditionally reachable.
func guardedWriteName(s Snapshot, op NestedSDKOperation) (string, Evidence) {
	if op.Method != "PutState" || op.ErrorFlow != "PROPAGATED" || op.Discard != nil || ValidateEvidence(s, op.Call) != nil {
		return "", Evidence{}
	}
	expr, err := parser.ParseExpr(op.Call.Quote)
	if err != nil {
		return "", Evidence{}
	}
	call, ok := expr.(*ast.CallExpr)
	if !ok {
		return "", Evidence{}
	}
	name, ok := call.Fun.(*ast.Ident)
	if !ok {
		return "", Evidence{}
	}
	for _, ev := range op.Evidence {
		if ValidateEvidence(s, ev) != nil || ev.File != op.Call.File || ev.Start > op.Call.Start || ev.End < op.Call.End {
			continue
		}
		file, err := parser.ParseFile(token.NewFileSet(), "guard.go", "package bound\nfunc bound(){"+ev.Quote+"}", 0)
		if err != nil {
			continue
		}
		body := file.Decls[0].(*ast.FuncDecl).Body.List
		if len(body) != 1 {
			continue
		}
		guard, ok := body[0].(*ast.IfStmt)
		if !ok || guard.Else != nil || len(guard.Body.List) != 1 {
			continue
		}
		init, ok := guard.Init.(*ast.AssignStmt)
		if !ok || len(init.Lhs) != 1 || len(init.Rhs) != 1 {
			continue
		}
		lhs, lok := init.Lhs[0].(*ast.Ident)
		rhs, rok := init.Rhs[0].(*ast.CallExpr)
		cond, cok := guard.Cond.(*ast.BinaryExpr)
		if !lok || !rok || !cok || cond.Op != token.NEQ {
			continue
		}
		fun, fok := rhs.Fun.(*ast.Ident)
		x, xok := cond.X.(*ast.Ident)
		y, yok := cond.Y.(*ast.Ident)
		_, returns := guard.Body.List[0].(*ast.ReturnStmt)
		if fok && fun.Name == name.Name && xok && yok && x.Name == lhs.Name && y.Name == "nil" && returns {
			return name.Name, ev
		}
	}
	return "", Evidence{}
}

var laterWriteAttempt = regexp.MustCompile(`(?:后续|第二次|再次|后一次|随后同一)[^。；;\n]{0,500}`)
var everyAttemptWriteNil = regexp.MustCompile(`(?:两次|前后两次|每次|各次)[^，,。；;\n]{0,18}(?:SDK(?:调用|读写)?|PutState|写入|写操作)[^，,。；;\n]{0,18}(?:均|都|皆)[ \t]*(?:返回[ \t]*nil[ \t]*(?:错误|error)|成功|无错误)`)
var uncertainWriteClaim = regexp.MustCompile(`(?:可能|尝试|是否|无法确定|未确认|不一定)`)
var deniedWriteClaim = regexp.MustCompile(`(?:不能|不会|不得|不再|不应|无需)[ \t]*$`)

// This bounded recognizer uses actual guarded call names, not example names.
// A first-attempt write or a read-only success is not a later write premise.
func laterWriteReachabilityFailures(s Snapshot, p *ReplayDelegationProof, text string) []laterWriteFailure {
	if p == nil || len(p.Operations) != 3 || len(text) > 7200 {
		return nil
	}
	before, guard := guardedWriteName(s, p.Operations[1])
	after, _ := guardedWriteName(s, p.Operations[2])
	if before == "" || after == "" || before == after {
		return nil
	}
	for _, loc := range everyAttemptWriteNil.FindAllStringIndex(text, -1) {
		if assertedNestedProseSpan(text, loc[0], loc[1]) && !nestedUnprovedReadSuccess.MatchString(text[loc[0]:loc[1]]) {
			return nil
		}
	}
	callSuffix := `[ \t]*(?:\([^()\n]{0,100}\))?[ \t]*`
	nilResult := `(?:返回[ \t]*nil(?:[ \t]*(?:错误|error))?|成功(?:返回)?|(?:错误|err)[ \t]*(?:为|==)[ \t]*nil|无错误)`
	single := regexp.MustCompile(`\b` + regexp.QuoteMeta(before) + `\b` + callSuffix + `(?:的[ \t]*)?(?:(?:PutState|SDK|写入|调用)[ \t]*){0,2}` + nilResult)
	joint := regexp.MustCompile(`\b` + regexp.QuoteMeta(before) + `\b` + callSuffix + `(?:与|和|及|、)[ \t]*` + regexp.QuoteMeta(after) + `\b` + callSuffix + `(?:的[ \t]*)?(?:(?:PutState|SDK|写入|调用)[ \t]*){0,2}(?:均|都)[ \t]*` + nilResult)
	reach := regexp.MustCompile(`(?:继续执行|继续调用|执行|调用|到达|进入)[^。；;\n]{0,60}?\b` + regexp.QuoteMeta(after) + `\b`)
	var out []laterWriteFailure
	for _, attempt := range laterWriteAttempt.FindAllStringIndex(text, -1) {
		segment := text[attempt[0]:attempt[1]]
		for _, claim := range reach.FindAllStringIndex(segment, -1) {
			start, end := attempt[0]+claim[0], attempt[0]+claim[1]
			clause := afterBoundary215(text[attempt[0]:start], "，,。；;\n")
			if uncertainWriteClaim.MatchString(clause) || !assertedNestedProseSpan(text, start, end) {
				continue
			}
			if denial := deniedWriteClaim.FindStringIndex(clause); denial != nil && !criticismNegated215(clause[:denial[0]]) {
				continue
			}
			proved := false
			for _, pattern := range []*regexp.Regexp{single, joint} {
				for _, loc := range pattern.FindAllStringIndex(segment, -1) {
					prefix := afterBoundary215(segment[:loc[0]], "，,。；;\n")
					if !nestedUnprovedReadSuccess.MatchString(prefix) && !strings.Contains(prefix, "首次") && !strings.Contains(prefix, "第一次") && assertedNestedProseSpan(text, attempt[0]+loc[0], attempt[0]+loc[1]) {
						proved = true
					}
				}
			}
			if !proved {
				out = append(out, laterWriteFailure{start, end, []Evidence{guard, p.Operations[1].SDKCall, p.Operations[2].Call}})
			}
		}
	}
	return out
}
