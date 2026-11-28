package audit

import (
	"go/ast"
	"go/parser"
	"go/token"
	"regexp"
	"strconv"
	"strings"
)

func modernTextBounds(s Snapshot) bool {
	return !s.legacyScopedText && !s.legacySemanticBounds && !s.legacyReviewBounds && !s.legacyDomainReview && !s.legacyHostValidation
}

// Recover an explicitly parenthesized input before a named conversion type.
// The width in int8 is an identifier suffix, never the input value 8.
var inputBeforeType = regexp.MustCompile(`(?:^|[^A-Za-z0-9_])([+-]?[0-9]{1,24})[（(]\s*int$`)

func numericMappingInput(s Snapshot, n NumericTrace, field string, loc []int) (string, string, bool) {
	m := numericMapping.FindStringSubmatch(field[loc[0]:loc[1]])
	if modernTextBounds(s) && strings.HasSuffix(field[:loc[0]], "int") {
		if m[1] != strconv.Itoa(n.Bits) {
			return m[1], m[2], true // An unmatched conversion remains a checked claim.
		}
		if before := inputBeforeType.FindStringSubmatch(field[:loc[0]]); len(before) == 2 {
			return before[1], m[2], true
		}
		return "", "", false
	}
	return m[1], m[2], true
}

func explicitPriorInputNonempty(text, raw string) bool {
	// The extra form binds “该次” to an explicitly earlier call in this clause.
	pattern := `先(?:成功)?执行过?一次[^。；;\n]{0,70}且该次` + regexp.QuoteMeta(raw) + `(?:为|是)?(?:非空字符串|非空|不为空)`
	return regexp.MustCompile(pattern).MatchString(text)
}

func inferredGlobalNonempty(c ReviewDecisionConstraint, text string) bool {
	tree, err := parser.ParseFile(token.NewFileSet(), "bound.go", "package p\n"+c.Evidence.Quote, 0)
	if err != nil {
		return false
	}
	for _, e := range c.ZeroValue.Globals {
		writes, fromInput := 0, false
		ast.Inspect(tree, func(node ast.Node) bool {
			a, ok := node.(*ast.AssignStmt)
			if !ok || len(a.Lhs) != 1 || len(a.Rhs) != 1 || a.Tok != token.ASSIGN {
				return true
			}
			left, ok := a.Lhs[0].(*ast.Ident)
			if !ok || left.Name != e.Quote {
				return true
			}
			writes++
			if right, ok := a.Rhs[0].(*ast.Ident); ok && right.Name == c.ZeroValue.Raw {
				fromInput = true
			}
			return true
		})
		if writes == 1 && fromInput && regexp.MustCompile(`(?:使|此时|因此|所以|故)`+regexp.QuoteMeta(e.Quote)+`(?:为|必定|必然)?(?:非空|不为空)`).MatchString(text) {
			return true
		}
	}
	return false
}

func scopedEmptyCase(text string, f *EmptyStringValueFact) bool {
	// Accept a single prose-escaped representation of exactly the bound Go
	// expression. Never remove arbitrary backslashes or accept its suffix.
	escaped := strings.ReplaceAll(f.Expression, `"`, `\"`)
	if escaped != f.Expression {
		text = strings.ReplaceAll(text, escaped, f.Expression)
	}
	for _, e := range f.Globals {
		text = strings.ReplaceAll(text, e.Quote+"初始为空", e.Quote+"为空")
		text = strings.ReplaceAll(text, e.Quote+"初始值为空", e.Quote+"为空")
	}
	return independentEmptyValueCase(text, f)
}

var immediateReadCondition = regexp.MustCompile(`GetState(?:调用|读取)?[；;]若(?:该|此|上述)读取成功(?:[（(](?:err|error)==nil[）)])?[，,]`)

func scopedReadSuccessSpecified(text string) bool {
	if readSuccessSpecified(text) {
		return true
	}
	text = strings.NewReplacer(" ", "", "`", "", "\t", "").Replace(text)
	text, ok := normalizedReadCalls(text)
	// A single named read plus an immediate conditional reference. Other reads
	// or nonlocal references stay unproved rather than borrowing this condition.
	return ok && strings.Count(text, "GetState") == 1 && immediateReadCondition.MatchString(text)
}
