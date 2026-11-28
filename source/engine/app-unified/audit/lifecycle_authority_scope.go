package audit

import (
	"go/ast"
	"go/parser"
	"go/token"
	"regexp"
	"strings"
)

const lifecyclePolicyCheck = "LIFECYCLE_CALLBACK_OUTSIDE_DECLARED_POLICY"

var directLifecycleClaim = regexp.MustCompile(`(?i)^(?:the\s+)?(InitContract|UpgradeContract)(?:\s+method\b|\s*入口|\s*方法)`)

// Identify a claim about the callback declaration itself. A claim that names
// a protected route through shared code is left for route and guard review.
func outOfPolicyLifecycleClaim(s Snapshot, finding Finding) string {
	if finding.Category != "CM-G06" || len(s.Policy.Protected) == 0 {
		return ""
	}
	match := directLifecycleClaim.FindStringSubmatch(strings.TrimSpace(finding.Reason))
	if len(match) != 2 || !strings.Contains(finding.Evidence.Quote, match[1]+"(") {
		return ""
	}
	text := finding.Reason + "\n" + finding.Preconditions + "\n" + finding.Suggestion
	for method := range s.Policy.Protected {
		if strings.EqualFold(method, match[1]) || strings.Contains(text, method) {
			return ""
		}
	}
	for _, file := range s.Manifest.Files {
		if file.Path != finding.Evidence.File {
			continue
		}
		fs := token.NewFileSet()
		tree, err := parser.ParseFile(fs, file.Path, file.Data, 0)
		if err != nil {
			return ""
		}
		unit := factUnit{file, tree, fs, factImports(tree)}
		for _, decl := range tree.Decls {
			fn, ok := decl.(*ast.FuncDecl)
			if !ok || fn.Name.Name != match[1] || fn.Recv == nil || fn.Body == nil || fn.Type.Params.NumFields() != 0 || !responseType222(factFunction{&unit, fn}) {
				continue
			}
			start, end := fs.PositionFor(fn.Pos(), false).Offset, fs.PositionFor(fn.Body.Lbrace, false).Offset+1
			if finding.Evidence.Start <= start && finding.Evidence.End >= end &&
				strings.TrimSpace(finding.Evidence.Quote) == string(file.Data[start:end]) {
				return fn.Name.Name
			}
		}
		return ""
	}
	return ""
}
