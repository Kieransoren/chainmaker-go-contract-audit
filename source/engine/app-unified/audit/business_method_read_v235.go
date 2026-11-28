package audit

import (
	"go/ast"
	"go/token"
	"path/filepath"
)

const ReplayMethodsVersion235 = "business-replay/1.5"
const replayMethodPolicy235 = "source-bound-stateless-method-read/1.0"
const replayMethodScope235 = "One local empty-struct value receiver, a side-effect-free literal initialization, and exactly one direct method use. The unique method returns canonical SDK GetState(namespace, unchanged string parameter) and its error directly. No interfaces, pointer/promoted methods, stateful receivers, constructors, arbitrary inlining, source execution, transaction or whole-business proof."

type ReplayReceiverWitness235 struct {
	Policy       string   `json:"policy"`
	SourceDigest string   `json:"source_digest"`
	TypeName     string   `json:"type_name"`
	Type         Evidence `json:"type_declaration"`
	Initializer  Evidence `json:"receiver_initializer"`
	Scope        string   `json:"scope"`
}

// Resolve the source type, not an inferred type supplied by the model/report.
func emptyReceiverType235(owner *factUnit, id *ast.Ident, units []*factUnit) (Evidence, bool) {
	var declaration *ast.TypeSpec
	var evidence Evidence
	count := 0
	for _, unit := range units {
		if unit.tree.Name.Name != owner.tree.Name.Name || filepath.Dir(unit.file.Path) != filepath.Dir(owner.file.Path) {
			continue
		}
		for _, decl := range unit.tree.Decls {
			gen, ok := decl.(*ast.GenDecl)
			if !ok || gen.Tok != token.TYPE {
				continue
			}
			for _, spec := range gen.Specs {
				typ, ok := spec.(*ast.TypeSpec)
				if !ok || typ.Name.Name != id.Name {
					continue
				}
				count++
				declaration, evidence = typ, unit.evidence(typ)
			}
		}
	}
	if count != 1 || declaration.Assign.IsValid() || declaration.TypeParams != nil || id.Obj != nil && id.Obj.Decl != declaration {
		return Evidence{}, false
	}
	structure, ok := declaration.Type.(*ast.StructType)
	return evidence, ok && structure.Fields != nil && len(structure.Fields.List) == 0
}

func transparentMethodReplayRead235(s Snapshot, owner factFunction, call *ast.CallExpr, parameter *ast.Ident, functions map[string][]factFunction, units []*factUnit) (boundReplayRead, bool) {
	var empty boundReplayRead
	if !s.replayMethods235 || call.Ellipsis.IsValid() || len(call.Args) != 1 || !boundID(call.Args[0], parameter) || owner.decl.Body == nil {
		return empty, false
	}
	sel, ok := call.Fun.(*ast.SelectorExpr)
	if !ok {
		return empty, false
	}
	variable, ok := sel.X.(*ast.Ident)
	if !ok || variable.Obj == nil || variable.Obj.Kind != ast.Var {
		return empty, false
	}
	init, ok := variable.Obj.Decl.(*ast.AssignStmt)
	if !ok || init.Tok != token.DEFINE || len(init.Lhs) != 1 || len(init.Rhs) != 1 || init.End() >= call.Pos() {
		return empty, false
	}
	lhs, ok := init.Lhs[0].(*ast.Ident)
	if !ok || lhs.Obj != variable.Obj || lhs.Name == "_" {
		return empty, false
	}
	// Reject ordinary SDK/free calls before hashing every snapshot byte. A
	// receiver-shaped candidate still requires all source/policy pins and digest.
	if !sourceFixPins217(s) || Hash(JSON(s.Manifest)) != s.Digest {
		return empty, false
	}
	topLevel := false
	for _, stmt := range owner.decl.Body.List {
		if stmt == init {
			topLevel = true
		}
	}
	literal, ok := init.Rhs[0].(*ast.CompositeLit)
	if !topLevel || !ok || len(literal.Elts) != 0 {
		return empty, false
	}
	typeID, ok := literal.Type.(*ast.Ident)
	if !ok {
		return empty, false
	}
	typeEvidence, ok := emptyReceiverType235(owner.unit, typeID, units)
	if !ok {
		return empty, false
	}
	// No alias, reassignment, escape, closure capture or second use can borrow
	// this initialization proof. Each accepted use has exactly these two AST IDs.
	uses := 0
	ast.Inspect(owner.decl.Body, func(node ast.Node) bool {
		if id, ok := node.(*ast.Ident); ok && id.Obj == variable.Obj {
			uses++
		}
		return true
	})
	if uses != 2 {
		return empty, false
	}
	var target factFunction
	count := 0
	for _, f := range functions[sel.Sel.Name] {
		if f.decl.Recv == nil || replayReceiverType(f.decl) != typeID.Name ||
			f.unit.tree.Name.Name != owner.unit.tree.Name.Name || filepath.Dir(f.unit.file.Path) != filepath.Dir(owner.unit.file.Path) {
			continue
		}
		count++
		target = f
	}
	if count != 1 {
		return empty, false
	}
	f, unit := target.decl, target.unit
	if len(f.Recv.List) != 1 || len(f.Recv.List[0].Names) > 1 || f.Type.TypeParams != nil || f.Body == nil || len(f.Body.List) != 1 ||
		f.Type.Params == nil || len(f.Type.Params.List) != 1 || len(f.Type.Params.List[0].Names) != 1 ||
		f.Type.Results == nil || len(f.Type.Results.List) != 2 {
		return empty, false
	}
	receiverType, ok := f.Recv.List[0].Type.(*ast.Ident)
	if !ok || receiverType.Name != typeID.Name {
		return empty, false
	}
	param := f.Type.Params.List[0]
	stringType, ok := param.Type.(*ast.Ident)
	if !ok || stringType.Obj != nil || stringType.Name != "string" {
		return empty, false
	}
	for i, want := range []string{"string", "error"} {
		result := f.Type.Results.List[i]
		id, ok := result.Type.(*ast.Ident)
		if !ok || id.Name != want || id.Obj != nil || len(result.Names) > 1 {
			return empty, false
		}
	}
	ret, ok := f.Body.List[0].(*ast.ReturnStmt)
	if !ok || len(ret.Results) != 1 {
		return empty, false
	}
	read, ok := ret.Results[0].(*ast.CallExpr)
	if !ok || read.Ellipsis.IsValid() || sdkCallName(read, unit.imports) != "GetState" || len(read.Args) != 2 || !boundID(read.Args[1], param.Names[0]) {
		return empty, false
	}
	namespace, ok := literalString(read.Args[0])
	if !ok {
		return empty, false
	}
	witness := ReplayReadWitness{Function: f.Name.Name, Namespace: namespace, Call: owner.unit.evidence(call), Helper: unit.evidence(f), SDKRead: unit.evidence(read),
		Receiver235: &ReplayReceiverWitness235{Policy: replayMethodPolicy235, SourceDigest: s.Digest, TypeName: typeID.Name,
			Type: typeEvidence, Initializer: owner.unit.evidence(init), Scope: replayMethodScope235}}
	return boundReplayRead{namespace: namespace, key: call.Args[0], witness: witness, receiverInit235: init}, true
}
