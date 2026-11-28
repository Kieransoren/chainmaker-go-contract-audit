package audit

import (
	"go/ast"
	"regexp"
)

const readAbsenceErrorUnproved = "SOURCE_GETSTATE_ABSENCE_ERROR_UNPROVED"
const numericCommitIsUnproved = "SOURCE_NUMERIC_ROUTE_COMMIT_UNPROVED"
const numericWriteCheckIsAbsent = "ADVICE_NUMERIC_ROUTE_WRITE_CHECK_ABSENT"

// The discarded function value neither assigns a package binding nor calls
// the imported function. Other initializers still fail closed.
func inertBlankInitializer(unit *factUnit, id *ast.Ident) bool {
	if id.Obj == nil {
		return false
	}
	spec, ok := id.Obj.Decl.(*ast.ValueSpec)
	if !ok || spec.Type != nil || len(spec.Names) != 1 || len(spec.Values) != 1 || spec.Names[0] != id {
		return false
	}
	sel, ok := spec.Values[0].(*ast.SelectorExpr)
	if !ok || sel.Sel.Name != "TrimSpace" {
		return false
	}
	pkg, ok := sel.X.(*ast.Ident)
	return ok && pkg.Obj == nil && unit.imports[pkg.Name] == "strings"
}

var missingStateErrorExample = regexp.MustCompile(`(?:非[ \t]*nil[ \t]*(?:的)?(?:错误|error)|读取(?:失败|错误))[ \t]*[（(][ \t]*(?:例如|比如|如)[：: \t]*(?:缓存|状态|目标|该)?键(?:值)?不存在|(?:缓存|状态|目标|该)?键(?:值)?不存在[ \t]*(?:时)?(?:会|就|必然|导致|即)[^，,。；;\n]{0,12}(?:非[ \t]*nil[ \t]*(?:错误|error)|读取错误|返回错误)`)

func readAbsenceErrorWitnesses(s Snapshot, f Finding, basis string) []SemanticGuardWitness218 {
	if f.Category != "CM-G04" || !s.successConditions240 {
		return nil
	}
	var out []SemanticGuardWitness218
	var proof *SDKGuardProof218
	for _, field := range []struct{ name, text string }{{"reason", f.Reason}, {"preconditions", f.Preconditions}, {"basis", basis}} {
		if len(field.text) > 8192 {
			continue
		}
		for _, m := range missingStateErrorExample.FindAllStringIndex(field.text, 12) {
			if !sourceConditionOccurrence218(field.text, m[0], m[1]) {
				continue
			}
			if proof == nil {
				proof = readDiscardWriteGuard(s, f)
				if proof == nil {
					return nil
				}
			}
			w := semanticWitness218(s, field.name, field.text, m[0], m[1], readAbsenceErrorUnproved,
				[]Evidence{f.Evidence, proof.Call, proof.Guard},
				"Use a non-nil error returned by the bound SDK read as the condition. An absent key is not source evidence that this error is non-nil; preserve a nil-error empty read and the separate later write outcome.")
			w.SDKGuard = proof
			out = append(out, w)
		}
	}
	return out
}

var numericActualPersistence = regexp.MustCompile(`(?:被持久化|已持久化|持久化成功|成功持久化|账本提交成功|已提交到账本)`)
var numericClaimedWriteCheck = regexp.MustCompile(`(?:保留|维持)[^。；;\n]{0,96}?(?:现有|原有|既有|当前)[^。；;\n]{0,18}?(?:PutState|状态写入|写入|写状态)(?:的|及其|及现有)?[ \t]*(?:错误(?:处理|检查|传播)|err[ \t]*检查)`)

func numericRouteTextWitnesses(s Snapshot, f Finding, basis string) []SemanticGuardWitness218 {
	if f.Category != "CM-G05" || !s.claimScope220 {
		return nil
	}
	var out []SemanticGuardWitness218
	var route *unsignedRouteProof
	for _, field := range []struct{ name, text string }{{"reason", f.Reason}, {"preconditions", f.Preconditions}, {"basis", basis}, {"suggestion", f.Suggestion}} {
		if len(field.text) > 8192 {
			continue
		}
		pattern, code, correction := numericActualPersistence, numericCommitIsUnproved,
			"The source-bound numeric route reaches a write request only. Describe the parsed/converted value reaching the SDK call, without asserting persistent state or a chain commit."
		if field.name == "suggestion" {
			pattern, code, correction = numericClaimedWriteCheck, numericWriteCheckIsAbsent,
				"The bound PutState error is discarded in the original source. Do not say an existing write-error check can be preserved. Keep parsing and normal output intact and explicitly coordinate any new write-error handling."
		}
		for _, m := range pattern.FindAllStringIndex(field.text, 12) {
			if !sourceConditionOccurrence218(field.text, m[0], m[1]) || immediateNegation207(field.text[:m[0]]) {
				continue
			}
			if route == nil {
				route = unsignedRouteForFinding(s, f)
				if route == nil {
					return nil
				}
			}
			if field.name == "suggestion" && !route.writeErrorDiscarded {
				continue
			}
			out = append(out, semanticWitness218(s, field.name, field.text, m[0], m[1], code,
				[]Evidence{f.Evidence, route.write}, correction))
		}
	}
	return out
}
