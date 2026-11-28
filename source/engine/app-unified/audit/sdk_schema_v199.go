package audit

import (
	_ "embed"
	"go/ast"
	"go/parser"
	"go/token"
	"sync"
)

type immutableSDKSchema199 struct {
	digest  string
	valid   bool
	methods map[string]string
}

var embeddedSDKSchemaOnce199 sync.Once
var embeddedSDKSchemaValue199 immutableSDKSchema199
var embeddedSDKSchemaOnce235 sync.Once
var embeddedSDKSchemaValue235 immutableSDKSchema199

//go:embed sdk_reference_2_3_2.txt
var sdkReferenceSource232 []byte

var embeddedSDKSchemaOnce232 sync.Once
var embeddedSDKSchemaValue232 immutableSDKSchema199

// Only fixed binary-embedded reference bytes enter this process-global cache.
// User declarations are checked on each sdkReference call; the cached map is
// private and is never returned through SDKReference, tools, reports or models.
func embeddedSDKSchema199() immutableSDKSchema199 {
	embeddedSDKSchemaOnce199.Do(func() {
		embeddedSDKSchemaValue199 = parseSDKSchema(sdkReferenceSource)
	})
	return embeddedSDKSchemaValue199
}

func embeddedSDKSchema235() immutableSDKSchema199 {
	embeddedSDKSchemaOnce235.Do(func() {
		embeddedSDKSchemaValue235 = parseSDKSchema(sdkReferenceSource235)
	})
	return embeddedSDKSchemaValue235
}

func embeddedSDKSchema232() immutableSDKSchema199 {
	embeddedSDKSchemaOnce232.Do(func() {
		embeddedSDKSchemaValue232 = parseSDKSchema(sdkReferenceSource232)
	})
	return embeddedSDKSchemaValue232
}

func parseSDKSchema(source []byte) immutableSDKSchema199 {
	value := immutableSDKSchema199{digest: Hash(source), methods: map[string]string{}}
	fs := token.NewFileSet()
	tree, err := parser.ParseFile(fs, "sdk_interface.go", source, 0)
	if err != nil {
		return value
	}
	ast.Inspect(tree, func(n ast.Node) bool {
		t, ok := n.(*ast.TypeSpec)
		if !ok || t.Name.Name != "SDKInterface" {
			return true
		}
		if in, ok := t.Type.(*ast.InterfaceType); ok {
			for _, field := range in.Methods.List {
				if len(field.Names) > 0 {
					a, b := fs.Position(field.Pos()).Offset, fs.Position(field.End()).Offset
					value.methods[field.Names[0].Name] = string(source[a:b])
				}
			}
		}
		return false
	})
	value.valid = len(value.methods) != 0
	return value
}
