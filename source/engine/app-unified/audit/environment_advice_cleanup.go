package audit

import (
	"go/ast"
	"path"
	"regexp"
	"strings"
)

const environmentImportAdviceCheck = "SOURCE_ADVICE_ENVIRONMENT_IMPORT_CLEANUP_UNSPECIFIED"
const environmentArgumentCheck = "SOURCE_ENV_INPUT_PRESENCE_UNPROVEN"
const adviceQuotedSpace = "[ \t“”\"'`]*"

type EnvironmentAdviceCleanup struct {
	Alias    string   `json:"import_alias"`
	Import   Evidence `json:"import"`
	Read     Evidence `json:"only_package_use"`
	Selector string   `json:"selector"`
}

// Inspect the whole source file because Go imports are scoped per file. A
// shadowed identifier is not a use of the imported standard-library package.
func environmentAdviceCleanup(s Snapshot, f Finding) (*EnvironmentAdviceCleanup, factFunction) {
	if !s.sourceRepairs242 || !s.runtimeLanguage234 || f.Category != "CM-G02" {
		return nil, factFunction{}
	}
	_, owner, ok := semanticOwner218(s, f)
	if !ok {
		return nil, factFunction{}
	}
	unit := owner.unit
	for _, spec := range unit.tree.Imports {
		path, literal := literalString(spec.Path)
		if !literal || path != "os" {
			continue
		}
		alias := "os"
		if spec.Name != nil {
			alias = spec.Name.Name
		}
		if alias == "_" || alias == "." || unit.imports[alias] != "os" {
			continue
		}
		uses := 0
		var read Evidence
		var selector string
		ast.Inspect(unit.tree, func(node ast.Node) bool {
			sel, ok := node.(*ast.SelectorExpr)
			if !ok {
				return true
			}
			id, ok := sel.X.(*ast.Ident)
			if !ok || id.Obj != nil || id.Name != alias {
				return true
			}
			uses++
			span := unit.evidence(sel)
			if span.Start >= f.Evidence.Start && span.End <= f.Evidence.End &&
				(sel.Sel.Name == "Getenv" || sel.Sel.Name == "LookupEnv") {
				read = span
				selector = alias + "." + sel.Sel.Name
			}
			return true
		})
		if uses == 1 && read.Quote != "" {
			return &EnvironmentAdviceCleanup{Alias: alias, Import: unit.evidence(spec), Read: read, Selector: selector}, owner
		}
	}
	return nil, factFunction{}
}

func positiveAdviceMatch(text string, pattern *regexp.Regexp) bool {
	for _, span := range pattern.FindAllStringIndex(text, 16) {
		if advicePositiveAction(text, span[0], span[1]) {
			return true
		}
	}
	return false
}

func environmentImportFailure(f Finding, proof *EnvironmentAdviceCleanup) *RepairFieldFailure {
	text := f.Suggestion
	if len(text) > 8192 {
		return nil
	}
	removeRead := regexp.MustCompile(`(?i)(?:删除|移除|删掉|去掉|remove|delete|drop)` + adviceQuotedSpace + `(?:对` + adviceQuotedSpace + `)?` +
		regexp.QuoteMeta(proof.Selector) + `\b`)
	if !positiveAdviceMatch(text, removeRead) {
		return nil
	}
	// Require an actual cleanup action for this import, not a second mention
	// of the selector or an unrelated import change.
	pkg := `(?:os|` + regexp.QuoteMeta(proof.Alias) + `)\b`
	action := `(?:删除|移除|删掉|去掉|清理|remove|delete|drop)`
	unused := `(?:(?:因此|因而|由此|随之)?不再使用的|未使用的|无用的|多余的|the unused|the now-unused|unused)?`
	file := regexp.QuoteMeta(proof.Import.File)
	if base := path.Base(proof.Import.File); base != proof.Import.File {
		file = `(?:` + file + `|` + regexp.QuoteMeta(base) + `)`
	}
	// Qualifiers stay within the same clause. A named edit must refer to the
	// bound file, even when the location precedes the removal verb.
	location := `(?:(?:(?:该|此|当前|同一|上述)文件|` + file + `)` + adviceQuotedSpace + `(?:中|内)?(?:的)?[ \t]*)?`
	removeImport := regexp.MustCompile(`(?i)` + action + adviceQuotedSpace + location + unused + adviceQuotedSpace +
		`(?:(?:import|导入|引入)` + adviceQuotedSpace + pkg + `|(?:对` + adviceQuotedSpace + `)?` + pkg + adviceQuotedSpace + `(?:包)?(?:的)?(?:import|导入|引入))`)
	for _, span := range removeImport.FindAllStringIndex(text, 16) {
		prefix := afterBoundary215(text[:span[0]], "。；;\n，,")
		area := explicitImportEditLocation.FindStringSubmatch(prefix)
		if len(area) > 0 && area[1] != proof.Import.File && area[1] != path.Base(proof.Import.File) {
			continue
		}
		if !strings.HasPrefix(text[span[1]:], ".") && advicePositiveAction(text, span[0], span[1]) {
			return nil
		}
	}
	return &RepairFieldFailure{"suggestion", environmentImportAdviceCheck, text}
}

var explicitImportEditLocation = regexp.MustCompile(`(?:在|于)[ \t"` + "`" + `“]*([A-Za-z0-9_./-]+\.go)[ \t"` + "`" + `”]*(?:中|内)?[ \t]*(?:也|同时|一并)?[ \t]*$`)

// Recognize only one bound map parameter used solely in single-value string
// conversions, and no conditional return in its body. The source does not
// establish required key presence for that local path or SDK acceptance.
func environmentPlainInputKeys(owner factFunction) (string, map[string]bool) {
	params, kinds, ok := delegationParameters(owner)
	if !ok || len(params) != 1 || kinds[0] != "args" {
		return "", nil
	}
	param := params[0]
	recognized := map[*ast.Ident]bool{}
	keys := map[string]bool{}
	bound := true
	ast.Inspect(owner.decl.Body, func(node ast.Node) bool {
		switch v := node.(type) {
		case *ast.SwitchStmt, *ast.TypeSwitchStmt, *ast.ForStmt, *ast.RangeStmt, *ast.SelectStmt:
			bound = false
		case *ast.IfStmt:
			ast.Inspect(v.Body, func(n ast.Node) bool {
				switch n.(type) {
				case *ast.FuncLit:
					return false
				case *ast.ReturnStmt:
					bound = false
				}
				return true
			})
			if v.Else != nil {
				bound = false
			}
		case *ast.CallExpr:
			if !namedBuiltinR03(v.Fun, "string") || len(v.Args) != 1 || v.Ellipsis.IsValid() {
				return true
			}
			index, ok := v.Args[0].(*ast.IndexExpr)
			if !ok {
				return true
			}
			id, ok := index.X.(*ast.Ident)
			key, literal := literalString(index.Index)
			if ok && id.Obj == param.Obj && literal {
				recognized[id] = true
				keys[key] = true
			}
		case *ast.Ident:
			if v.Obj == param.Obj && !recognized[v] {
				bound = false
			}
		}
		return bound
	})
	if !bound || len(keys) == 0 {
		return "", nil
	}
	return param.Name, keys
}

var environmentInputPresence = regexp.MustCompile(`(?i)\b([A-Za-z_][A-Za-z0-9_]*)[ \t]*(?:必须含(?:有)?|须含(?:有)?|含(?:有)?|包含)[ \t` + "`" + `]*([A-Za-z_][A-Za-z0-9_]*)(?:[ \t]*/[ \t]*([A-Za-z_][A-Za-z0-9_]*))?`)

const environmentIndexSelector = `\b([A-Za-z_][A-Za-z0-9_]*)[ \t]*\[[ \t]*"([^"\r\n\\]+)"[ \t]*\]`

var environmentIndexedPresence = regexp.MustCompile(environmentIndexSelector +
	`(?:` + adviceQuotedSpace + `(?:与|和|及|、)` + adviceQuotedSpace + environmentIndexSelector + `)?` +
	adviceQuotedSpace + `(?:必须|需要|应当|须)?(?:都|均|已)?(?:存在|提供|传入)`)

func assertedEnvironmentPresence(text string, start, end int) bool {
	if !sourceConditionOccurrence218(text, start, end) {
		return false
	}
	prefix := afterBoundary215(text[:start], "。；;\n，,")
	return !strings.Contains(prefix, "若") && !strings.Contains(prefix, "如果") &&
		!strings.Contains(prefix, "假设") && !strings.Contains(prefix, "例如") &&
		!strings.Contains(prefix, "仅在此例") && !strings.Contains(prefix, "无需") &&
		!strings.Contains(prefix, "不要求") && !strings.HasPrefix(text[end:], "与否")
}

func environmentArgumentFailure(f Finding, owner factFunction) *RepairFieldFailure {
	text := f.Preconditions
	if len(text) > 8192 || (!environmentInputPresence.MatchString(text) && !environmentIndexedPresence.MatchString(text)) {
		return nil
	}
	param, keys := environmentPlainInputKeys(owner)
	for _, loc := range environmentInputPresence.FindAllStringSubmatchIndex(text, 8) {
		if text[loc[2]:loc[3]] != param || !keys[text[loc[4]:loc[5]]] ||
			(loc[6] >= 0 && !keys[text[loc[6]:loc[7]]]) {
			continue
		}
		if assertedEnvironmentPresence(text, loc[0], loc[1]) {
			return &RepairFieldFailure{"preconditions", environmentArgumentCheck, text[loc[0]:loc[1]]}
		}
	}
	for _, loc := range environmentIndexedPresence.FindAllStringSubmatchIndex(text, 8) {
		if text[loc[2]:loc[3]] != param || !keys[text[loc[4]:loc[5]]] ||
			(loc[6] >= 0 && (text[loc[6]:loc[7]] != param || !keys[text[loc[8]:loc[9]]])) {
			continue
		}
		if assertedEnvironmentPresence(text, loc[0], loc[1]) {
			return &RepairFieldFailure{"preconditions", environmentArgumentCheck, text[loc[0]:loc[1]]}
		}
	}
	return nil
}
