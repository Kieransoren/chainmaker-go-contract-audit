package audit

import (
	"go/ast"
	"go/parser"
	"go/token"
	"strings"
)

const (
	permissionDeclarationOnly = "PERMISSION_DRAFT_DECLARATION_ONLY"
	permissionGuardConflict   = "PERMISSION_DRAFT_GUARD_CONFLICT_PENDING"
	permissionPolicyUnbound   = "PERMISSION_DRAFT_POLICY_UNBOUND_PENDING"
)

// A hold limits the model review of one source anchor. It neither clears the
// source path for other findings nor suppresses a statically detected issue.
func permissionDraftHold(s Snapshot, paths []SecurityPath, finding Finding) (code, detail string) {
	if finding.Category != "CM-G06" || finding.Origin != "LLM" || ValidateEvidence(s, finding.Evidence) != nil {
		return "", ""
	}
	anchor := finding.Evidence
	var guarded string
	for _, row := range paths {
		if row.Category != "CM-G06" || len(row.Route) == 0 || len(row.Effects) == 0 || !permissionPathContains(row, anchor) {
			continue
		}
		if row.FindingID != "" || row.Status != storeRolePathPresent || row.StoreRole == nil || len(row.Authorities) != 1 ||
			row.SDKVersion == "" || row.SDKInterfaceSHA == "" || row.Entry == "" ||
			ValidateEvidence(s, row.Authorities[0].Decision) != nil || s.Policy.Protected[row.Entry] == "" {
			return "", ""
		}
		if guarded != "" && guarded != row.Entry {
			return "", ""
		}
		guarded = row.Entry
	}
	if guarded != "" {
		return permissionGuardConflict, guarded + "：源码已绑定本路径的比较和拒绝分支。该草稿需先补充与此守卫冲突的证据。"
	}
	return permissionLexicalHold(s, anchor)
}

func permissionPathContains(row SecurityPath, anchor Evidence) bool {
	points := row.Route[len(row.Route)-1:]
	for _, list := range [][]Evidence{points, row.Effects} {
		for _, point := range list {
			if anchor.File != point.File || anchor.Start > point.Start || anchor.End < point.End {
				continue
			}
			quote := strings.TrimSpace(anchor.Quote)
			if quote == point.Quote || quote == "return "+point.Quote {
				return true
			}
		}
	}
	return false
}

func permissionLexicalHold(s Snapshot, anchor Evidence) (string, string) {
	for _, f := range s.Manifest.Files {
		if f.Path != anchor.File || !strings.HasSuffix(f.Path, ".go") {
			continue
		}
		set := token.NewFileSet()
		tree, err := parser.ParseFile(set, f.Path, f.Data, 0)
		if err != nil {
			return "", ""
		}
		pos := set.File(tree.Pos())
		first := anchor.Start + len(anchor.Quote) - len(strings.TrimLeft(anchor.Quote, " \r\t\n"))
		last := anchor.Start + len(strings.TrimRight(anchor.Quote, " \r\t\n"))
		for _, decl := range tree.Decls {
			if typ, ok := decl.(*ast.GenDecl); ok && typ.Tok == token.TYPE && first >= pos.Offset(typ.Pos()) && last <= pos.Offset(typ.End()) {
				return permissionDeclarationOnly, "候选引用类型声明。复核需要可执行路径与受保护操作。"
			}
			fn, ok := decl.(*ast.FuncDecl)
			if !ok || first < pos.Offset(fn.Pos()) || last > pos.Offset(fn.End()) {
				continue
			}
			entry := literalPermissionEntry(f, tree, set, fn, first, last)
			_, callerRequirement := s.Policy.Callers[entry]
			if entry != "" && len(s.Policy.Protected) != 0 && s.Policy.Protected[entry] == "" && !callerRequirement {
				return permissionPolicyUnbound, entry + "：候选入口未绑定已声明的权限策略，需核对入口及其下游操作。"
			}
		}
		return "", ""
	}
	return "", ""
}

func literalPermissionEntry(f File, tree *ast.File, set *token.FileSet, fn *ast.FuncDecl, first, last int) string {
	if fn.Name.Name != "InvokeContract" || receiverType(fn) == "" || fn.Body == nil || len(fn.Body.List) == 0 ||
		len(fn.Type.Params.List) != 1 || len(fn.Type.Params.List[0].Names) != 1 {
		return ""
	}
	// Match a source-level entry arm. Shared callees and unresolved or compound
	// dispatch stay on the normal review path.
	unit := &factUnit{f, tree, set, factImports(tree)}
	if !responseType222(factFunction{unit, fn}) || !unconditionalGoFile(f, set.Position(tree.Package).Offset) {
		return ""
	}
	switcher, ok := fn.Body.List[len(fn.Body.List)-1].(*ast.SwitchStmt)
	if !ok || switcher.Init != nil || !sameID211(switcher.Tag, fn.Type.Params.List[0].Names[0]) {
		return ""
	}
	pos := set.File(tree.Pos())
	for _, stmt := range switcher.Body.List {
		arm := stmt.(*ast.CaseClause)
		if len(arm.List) != 1 || first < pos.Offset(arm.Colon)+1 || last > pos.Offset(arm.End()) {
			continue
		}
		if name, known := literalString(arm.List[0]); known {
			return name
		}
	}
	return ""
}
