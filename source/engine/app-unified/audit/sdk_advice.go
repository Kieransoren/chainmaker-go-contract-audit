package audit

import (
	"go/ast"
	"go/parser"
	"go/token"
	"strings"
)

const sdkAdviceArgument = "SDK_ERROR_ADVICE_REQUIRES_STRING"
const sdkAdviceReason = "RULE_EXPLANATION_REPLACED_BY_REPAIR_INSTRUCTION"

// The upstream response.go files for these indexed releases are byte-identical
// (90cadc98...dad9). Error(msg string) is a package function in each release.
func sdkHasStringErrorHelper(ref SDKReference) bool {
	if ref.Status != "DECLARED_VERSION_MATCH" {
		return false
	}
	switch ref.DeclaredVersion {
	case "v2.3.4":
		return ref.InterfaceSHA == "4348db60ae76133e972ff05a465ba281f05e1ed36c906636ff09110e3e052a23"
	case "v2.3.5":
		return ref.InterfaceSHA == "b92a07886ff5b884677ae3171c245aa7b4c58c60ddaee58fb58129da46f1765f"
	case "v2.3.9":
		return ref.InterfaceSHA == sdkInterface240SHA
	case sdk230Version:
        return ref.InterfaceSHA == sdk230InterfaceSHA
    case "v2.3.6", "v2.3.8":
		return ref.InterfaceSHA == sdkInterface236SHA
	}
	return false
}

// Select the SDK alias used by a genuine SDK operation in the cited source span.
func sdkAdviceImports(s Snapshot, e Evidence) map[string]string {
	for _, f := range s.Manifest.Files {
		if f.Path != e.File {
			continue
		}
		fs := token.NewFileSet()
		tree, err := parser.ParseFile(fs, f.Path, f.Data, 0)
		if err != nil {
			return nil
		}
		imports := factImports(tree)
		bound := map[string]string{}
		ast.Inspect(tree, func(n ast.Node) bool {
			call, ok := n.(*ast.CallExpr)
			if ok && sdkCallName(call, imports) != "" && fs.PositionFor(call.Pos(), false).Offset < e.End &&
				fs.PositionFor(call.End(), false).Offset > e.Start {
				instance := call.Fun.(*ast.SelectorExpr).X.(*ast.SelectorExpr)
				name := instance.X.(*ast.Ident).Name
				bound[name] = imports[name]
			}
			return true
		})
		return bound
	}
	return nil
}

// Resolve the actual identifier declaration in the Go snippet. Same-spelled names
// in inner blocks and package aliases hidden by a local declaration are distinct.
func sdkErrorResult(arg *ast.Ident, imports map[string]string, ref SDKReference) bool {
	if arg.Obj == nil {
		return false
	}
	binding, ok := arg.Obj.Decl.(*ast.AssignStmt)
	if !ok || binding.Tok != token.DEFINE || len(binding.Rhs) != 1 {
		return false
	}
	call, ok := unparen217(binding.Rhs[0]).(*ast.CallExpr)
	if !ok {
		return false
	}
	method := sdkCallName(call, imports)
	signature := ref.Methods[method]
	if method == "" || !strings.HasPrefix(signature, method+"(") {
		return false
	}
	expr, err := parser.ParseExpr("func" + strings.TrimPrefix(signature, method))
	ft, ok := expr.(*ast.FuncType)
	if err != nil || !ok || ft.Results == nil || ft.Results.NumFields() != len(binding.Lhs) {
		return false
	}
	index := 0
	for _, field := range ft.Results.List {
		count := len(field.Names)
		if count == 0 {
			count = 1
		}
		for j := 0; j < count; j++ {
			name, bound := binding.Lhs[index].(*ast.Ident)
			t, simple := field.Type.(*ast.Ident)
			if bound && name.Obj == arg.Obj {
				return simple && t.Name == "error"
			}
			index++
		}
	}
	return false
}

func invalidSDKErrorAdvice(s Snapshot, e Evidence, text string, ref SDKReference) bool {
	if !sdkHasStringErrorHelper(ref) || !strings.Contains(text, "Error") || ValidateEvidence(s, e) != nil {
		return false
	}
	text = strings.TrimSpace(text)
	if strings.HasPrefix(text, "```go\n") && strings.HasSuffix(text, "\n```") {
		text = strings.TrimSuffix(strings.TrimPrefix(text, "```go\n"), "\n```")
	}
	tree, err := parser.ParseFile(token.NewFileSet(), "advice.go", "package advice\nfunc patch(){\n"+text+"\n}", 0)
	if err != nil || len(tree.Decls) != 1 {
		return false
	}
	imports := sdkAdviceImports(s, e)
	invalid := false
	ast.Inspect(tree.Decls[0], func(n ast.Node) bool {
		call, ok := n.(*ast.CallExpr)
		if !ok || len(call.Args) != 1 {
			return !invalid
		}
		sel, ok := call.Fun.(*ast.SelectorExpr)
		if !ok || sel.Sel.Name != "Error" {
			return !invalid
		}
		alias, ok := sel.X.(*ast.Ident)
		arg, ident := unparen217(call.Args[0]).(*ast.Ident)
		if ok && alias.Obj == nil && imports[alias.Name] != "" && ident && sdkErrorResult(arg, imports, ref) {
			invalid = true
		}
		return !invalid
	})
	return invalid
}

func checkedRulePatch(s Snapshot, original Finding, p *ReviewPatch, ref SDKReference) []string {
	if p == nil || original.Origin != "RULE" || original.ID != FindingID(original) || ValidateEvidence(s, original.Evidence) != nil {
		return nil
	}
	var checks []string
	if p.Suggestion != nil && invalidSDKErrorAdvice(s, original.Evidence, *p.Suggestion, ref) {
		checks = append(checks, sdkAdviceArgument)
	}
	if original.Category == "CM-G04" && p.Reason != nil {
		reason := strings.Trim(*p.Reason, " \r\n\t。.!！")
		parts := strings.FieldsFunc(original.Suggestion, func(r rune) bool { return strings.ContainsRune("，,。.;；", r) })
		if len(parts) > 0 && reason != "" && reason == strings.TrimSpace(parts[0]) && reason != strings.TrimSpace(original.Reason) {
			checks = append(checks, sdkAdviceReason)
		}
	}
	return checks
}

func retainedRulePatch(c CandidateRecord) bool {
	for _, check := range c.Checks {
		if check == sdkAdviceArgument || check == sdkAdviceReason {
			return true
		}
	}
	return false
}

const SDKAdviceArgumentCheck = sdkAdviceArgument
const SDKAdviceReasonCheck = sdkAdviceReason
