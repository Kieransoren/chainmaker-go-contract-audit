package audit

import (
	"bytes"
	"go/ast"
	"go/format"
	"go/parser"
	"go/token"
	"regexp"
	"sort"
	"strings"
)

func contentPolarityEnabled205(s Snapshot) bool {
	return s.contentPolarity205 && !s.legacyHostValidation && !s.legacyLanguageValidation && !s.legacyReviewBounds
}

// A complete, list-local negative statement. Every listed input is still
// recomputed below; a passing input described as rejected remains an error.
// No trailing affirmative statement, double negative or other list is licensed.
var directRejectedListSuffix205 = regexp.MustCompile(`^[）)][ \t]*(?:会|均会|都会|均|都|全部)?被(?:范围检查|范围校验|范围守卫|检查|守卫)?拒绝[，,][ \t]*(?:不构成绕过|不能构成绕过|无法绕过|不是绕过)[ \t]*$`)

func directRejectedExampleList205(sentence string, loc []int) bool {
	if len(loc) < 4 || loc[0] < 0 || loc[1] < loc[0] || loc[1] > len(sentence) || !directRejectedListSuffix205.MatchString(sentence[loc[1]:]) {
		return false
	}
	before := []rune(sentence[:loc[0]])
	if len(before) > 96 {
		before = before[len(before)-96:]
	}
	for _, denial := range []string{"不能说", "不能声称", "不应声称", "并非", "不是"} {
		if strings.Contains(string(before), denial) {
			return false
		}
	}
	return true
}

// Preserve exact source argument tokens, including string literal contents.
// Only the qualifier of a source-bound SDK method may be omitted in prose.
func sourceSDKCallPattern205(event ResponseEvent189) string {
	expr, err := parser.ParseExpr(event.Evidence.Quote)
	if err != nil {
		return ""
	}
	call, ok := expr.(*ast.CallExpr)
	if !ok || call.Ellipsis.IsValid() {
		return ""
	}
	sel, ok := call.Fun.(*ast.SelectorExpr)
	if !ok || sel.Sel.Name != event.Target {
		return ""
	}
	var out bytes.Buffer
	if format.Node(&out, token.NewFileSet(), &ast.CallExpr{Fun: ast.NewIdent(event.Target), Args: call.Args}) != nil {
		return ""
	}
	return goTextPattern189(out.String())
}

func eventOrderContradicted205(trace ResponseEventTrace189, text string) bool {
	mentions := eventMentions189(trace, text)
	counts := make(map[string]int)
	for _, event := range trace.Events {
		if event.Kind == "GLOBAL_ASSIGN" {
			counts[event.Target]++
		}
	}
	for _, event := range trace.Events {
		pattern := ""
		if event.Kind == "GLOBAL_ASSIGN" && counts[event.Target] == 1 {
			pattern = `(?:把|将)[ \t]*` + goTextPattern189(event.RHS) + `[ \t]*(?:赋回|写回)[ \t]*` + regexp.QuoteMeta(event.Target)
		} else if event.Kind == "SDK_WRITE_ATTEMPT" {
			pattern = sourceSDKCallPattern205(event)
		}
		if pattern == "" {
			continue
		}
		for _, loc := range regexp.MustCompile(pattern).FindAllStringIndex(text, -1) {
			ascii := func(b byte) bool {
				return b >= 'a' && b <= 'z' || b >= 'A' && b <= 'Z' || b >= '0' && b <= '9' || b == '_'
			}
			if loc[0] > 0 && ascii(text[loc[0]-1]) || loc[1] < len(text) && ascii(text[loc[1]]) {
				continue
			}
			mentions = append(mentions, eventMention189{loc[0], loc[1], event.Ordinal})
		}
	}
	sort.Slice(mentions, func(i, j int) bool {
		if mentions[i].start != mentions[j].start {
			return mentions[i].start < mentions[j].start
		}
		return mentions[i].end > mentions[j].end
	})
	unique := []eventMention189{}
	for _, m := range mentions {
		if len(unique) > 0 && m.start < unique[len(unique)-1].end {
			if m.ordinal == unique[len(unique)-1].ordinal && m.end > unique[len(unique)-1].end {
				unique[len(unique)-1].end = m.end
			}
			continue
		}
		unique = append(unique, m)
	}
	return eventOrderFromMentions189(text, unique)
}
