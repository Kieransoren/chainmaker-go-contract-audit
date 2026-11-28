package audit

import (
	"go/ast"
	"go/parser"
	"go/token"
	"regexp"
	"strings"
	"unicode"
)

type InputCopyValueFact struct {
	Input      string     `json:"input_parameter"`
	Globals    []Evidence `json:"globals_written_only_in_this_function"`
	Expression string     `json:"written_and_success_payload_expression"`
}

// Every reference to the written package variables is confined to this exact
// function/declaration. An unresolved same-name identifier in another file is
// unknown, even if it could have been a harmless shadow. No runtime model is inferred.
func globalsConfinedToFunction(s Snapshot, fn factFunction, targets map[*ast.Object]bool) bool {
	if len(targets) == 0 {
		return false
	}
	names := map[string]bool{}
	for obj := range targets {
		names[obj.Name] = true
	}
	for _, file := range s.Manifest.Files {
		if !strings.HasSuffix(file.Path, ".go") {
			continue
		}
		tree := fn.unit.tree
		if file.Path != fn.unit.file.Path {
			var err error
			tree, err = parser.ParseFile(token.NewFileSet(), file.Path, file.Data, 0)
			if err != nil {
				return false
			}
		}
		valid := true
		ast.Inspect(tree, func(n ast.Node) bool {
			id, ok := n.(*ast.Ident)
			if !ok || !names[id.Name] {
				return true
			}
			if file.Path != fn.unit.file.Path {
				valid = false
				return false
			}
			if !targets[id.Obj] {
				return true
			}
			decl := id.Obj.Decl.(*ast.ValueSpec)
			isDeclaration := false
			for _, name := range decl.Names {
				isDeclaration = isDeclaration || name == id
			}
			if !isDeclaration && (id.Pos() < fn.decl.Pos() || id.End() > fn.decl.End()) {
				valid = false
			}
			return true
		})
		if !valid {
			return false
		}
	}
	return true
}

func independentEmptyValueCase(text string, f *EmptyStringValueFact) bool {
	text = strings.NewReplacer(" ", "", "`", "", "\t", "").Replace(text)
	for _, clause := range strings.FieldsFunc(text, func(r rune) bool { return r == '。' || r == '；' || r == '\n' }) {
		context := strings.Contains(clause, "空前值") || strings.Contains(clause, "首次") || strings.Contains(clause, "初次")
		for _, name := range append(append([]string{}, f.EmptyAliases...), func() []string {
			out := []string{}
			for _, e := range f.Globals {
				out = append(out, e.Quote)
			}
			return out
		}()...) {
			context = context || strings.Contains(clause, name+"为空") || strings.Contains(clause, name+"为空串")
		}
		if !context {
			continue
		}
		for at := 0; at < len(clause); {
			i := strings.Index(clause[at:], f.Expression)
			if i < 0 {
				break
			}
			start := at + i
			end := start + len(f.Expression)
			at = end
			before := strings.TrimRight(clause[:start], "(")
			after := strings.TrimLeft(clause[end:], ")")
			bad := false
			if before != "" {
				r := []rune(before)
				c := r[len(r)-1]
				bad = c < 128 && (unicode.IsLetter(c) || unicode.IsDigit(c) || strings.ContainsRune("_+*/-\"'<>!],", c))
				bad = bad || strings.HasSuffix(before, "不是") || strings.HasSuffix(before, "不等于") || strings.HasSuffix(before, "!=")
			}
			if after != "" {
				r := []rune(after)[0]
				bad = bad || (r < 128 && (unicode.IsLetter(r) || unicode.IsDigit(r) || strings.ContainsRune("_+*/-[", r)))
			}
			if !bad {
				return true
			}
		}
	}
	return false
}

func semanticReviewChecks(s Snapshot, f Finding, d ReviewDecision) []string {
	if s.legacySemanticBounds || s.legacyReviewBounds || s.legacyDomainReview {
		return nil
	}
	if d.Disposition != "accept" && d.Disposition != "revise" {
		return nil
	}
	out := []string{}
	for _, c := range decisionConstraints(s, f) {
		if c.WriteInputCopy != nil {
			out = append(out, "SEQUENTIAL_WRITE_INPUT_COPY_DOES_NOT_ESTABLISH_HISTORY_DEFECT")
			break
		}
		if c.InputCopy != nil {
			out = append(out, "SEQUENTIAL_INPUT_COPY_DOES_NOT_ESTABLISH_GLOBAL_DEFECT")
			break
		}
	}
	return out
}

func categoryExclusionChecks(f Finding, d ReviewDecision) []string {
	if d.Disposition != "accept" && d.Disposition != "revise" {
		return nil
	}
	pattern := regexp.MustCompile(`(?:符合|属于)` + regexp.QuoteMeta(f.Category) + `(?:的)?排除条件|(?:不构成|不属于|不成立)` + regexp.QuoteMeta(f.Category))
	for _, text := range []string{f.Reason, d.Basis} {
		text = strings.ReplaceAll(text, " ", "")
		for _, loc := range pattern.FindAllStringIndex(text, -1) {
			before := text[:loc[0]]
			if strings.HasSuffix(before, "不") || strings.HasSuffix(before, "未") || attributedBoundsCriticism(text, loc[0], loc[1]) {
				continue
			}
			return []string{"REVIEW_RISK_DISPOSITION_CONTRADICTS_EXCLUSION"}
		}
	}
	return nil
}

var scopedRangeRejection = regexp.MustCompile(`^[）)](?:均|全部)被范围(?:检查|校验|守卫)拒绝(?:[，,](?:不构成绕过|不能构成绕过|无法绕过))?$`)

const semanticBoundsContract = ` SOURCE VALUE/POLARITY CONSTRAINTS: accept/revise KEEPS a risk in the final report. If the current category is excluded (e.g. diagnostic-only), use withdraw, not accept with a benign explanation. A sequential_input_copy proof shows this closed current source path writes/returns the input independently of earlier values; hypothetical future edits or an unverified SDK concurrency model do not establish a present defect in the declared sequential scope. Withdraw within that scope or unresolved for unknown deployment impact. For an empty-value case, final reason/preconditions must explicitly describe the empty-prior condition and a standalone supplied expression, never a suffix of a longer historical expression. Source facts remain conditional, not execution or chain-commit approval. `
