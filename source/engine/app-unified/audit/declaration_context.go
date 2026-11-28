package audit

import (
	"go/ast"
	"go/parser"
	"go/token"
	"strconv"
	"strings"
)

type declarationScope struct {
	Files     int `json:"go_files"`
	Types     int `json:"type_declarations"`
	Constants int `json:"constant_names"`
}

// Describe only the files the host actually received. Imported packages can
// have their own initialization behavior and implementations outside this view.
func packageDeclarationScope(s Snapshot) (declarationScope, bool) {
	scope := declarationScope{}
	pkg := ""
	for _, file := range s.Manifest.Files {
		if !strings.HasSuffix(file.Path, ".go") {
			continue
		}
		fs := token.NewFileSet()
		tree, err := parser.ParseFile(fs, file.Path, file.Data, parser.ParseComments|parser.DeclarationErrors)
		if err != nil || (pkg != "" && tree.Name.Name != pkg) || !unconditionalGoFile(file, fs.PositionFor(tree.Package, false).Offset) {
			return declarationScope{}, false
		}
		for _, group := range tree.Comments {
			for _, c := range group.List {
				if strings.HasPrefix(c.Text, "//go:") || strings.HasPrefix(c.Text, "//line ") || strings.HasPrefix(c.Text, "/*line ") {
					return declarationScope{}, false
				}
			}
		}
		for _, im := range tree.Imports {
			path, err := strconv.Unquote(im.Path.Value)
			if err != nil || path == "C" || path == "unsafe" || (im.Name != nil && (im.Name.Name == "." || im.Name.Name == "_")) {
				return declarationScope{}, false
			}
		}
		pkg = tree.Name.Name
		scope.Files++
		for _, decl := range tree.Decls {
			g, ok := decl.(*ast.GenDecl)
			if !ok {
				return declarationScope{}, false
			}
			switch g.Tok {
			case token.IMPORT:
				continue
			case token.TYPE:
				scope.Types += len(g.Specs)
			case token.CONST:
				for _, node := range g.Specs {
					scope.Constants += len(node.(*ast.ValueSpec).Names)
				}
			default:
				return declarationScope{}, false
			}
			hasCall := false
			ast.Inspect(g, func(n ast.Node) bool {
				switch n.(type) {
				case *ast.CallExpr, *ast.FuncLit:
					hasCall = true
				}
				return !hasCall
			})
			if hasCall {
				return declarationScope{}, false
			}
		}
	}
	return scope, scope.Files > 0 && scope.Types+scope.Constants > 0
}

const packageDeclarationPrompt = " Host syntax inventory covers every submitted Go file of this package. It contains only imports and type or constant declarations. There are no variable declarations, executable function bodies or call expressions here. Imported implementations and their initialization remain outside this observation. Cite an actual operation for any claim about behavior. A type name, interface signature or iota declaration alone provides no such evidence. Return an empty findings array when these files support no finding."

func declarationDiscoveryContext(s Snapshot, stage, prompt string, data interface{}, limit int) (string, interface{}) {
	input, ok := data.(map[string]interface{})
	if stage == "discovery" && ok {
		if scope, known := packageDeclarationScope(s); known {
			context := make(map[string]interface{}, len(input)+2)
			for key, value := range input {
				context[key] = value
			}
			context["host_package_declarations"] = scope
			if sdk := s.localSDKInterface; sdk != nil {
				context["sdk_source_identity"] = map[string]string{"version": sdk.Version, "module": sdk.Module, "interface_sha256": sdk.InterfaceSHA}
			}
			if packageContextFits(prompt+packageDeclarationPrompt, context, limit) {
				return prompt + packageDeclarationPrompt, context
			}
		}
	}
	return addLocalPackageContext(s, prompt, data, limit)
}
