package stringproof

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"go/ast"
	"go/parser"
	"go/token"
	"io"

	"github.com/cloudwego/eino/components/tool"
	"github.com/cloudwego/eino/schema"
)

type Binding struct {
	ID           string `json:"binding_id"`
	Policy       string `json:"policy"`
	SourceSHA256 string `json:"source_sha256"`
	Function     string `json:"function"`
	Parameter    string `json:"parameter"`
	Start        int    `json:"start_byte"`
	End          int    `json:"end_byte"`
	Quote        string `json:"quote"`
}
type Proposal struct {
	BindingID  string `json:"binding_id"`
	Expression string `json:"expression"`
}
type Output struct {
	Binding    Binding `json:"binding"`
	Expression string  `json:"expression"`
	Proof      Result  `json:"proof"`
}
type BoundTool struct{ binding Binding }

var _ tool.InvokableTool = (*BoundTool)(nil)

func digest(raw []byte) string { h := sha256.Sum256(raw); return hex.EncodeToString(h[:]) }

func NewBoundTool(source []byte, function, parameter string) (*BoundTool, error) {
	if len(source) > 256*1024 || !token.IsIdentifier(function) || !token.IsIdentifier(parameter) || parameter == "_" {
		return nil, errors.New("SOURCE_BINDING_ARGUMENT_INVALID")
	}
	fs := token.NewFileSet()
	tree, err := parser.ParseFile(fs, "source.go", source, 0)
	if err != nil {
		return nil, errors.New("SOURCE_PARSE_INVALID")
	}
	var found *ast.FuncDecl
	count := 0
	for _, decl := range tree.Decls {
		if f, ok := decl.(*ast.FuncDecl); ok && f.Name.Name == function {
			found = f
			count++
		}
	}
	if count != 1 || found.Recv != nil || found.Body == nil || found.Type.TypeParams != nil || found.Type.Params == nil {
		return nil, errors.New("SOURCE_FUNCTION_NOT_UNIQUE_OR_SUPPORTED")
	}
	params := 0
	for _, field := range found.Type.Params.List {
		for _, id := range field.Names {
			if id.Name == parameter {
				typ, ok := field.Type.(*ast.Ident)
				if ok && typ.Name == "string" && typ.Obj == nil && id.Obj != nil {
					params++
				}
			}
		}
	}
	if params != 1 {
		return nil, errors.New("SOURCE_STRING_PARAMETER_NOT_BOUND")
	}
	a, b := fs.Position(found.Pos()).Offset, fs.Position(found.End()).Offset
	if a < 0 || b <= a || b > len(source) || b-a > 16384 {
		return nil, errors.New("SOURCE_FUNCTION_BYTES_LIMIT")
	}
	binding := Binding{Policy: Policy, SourceSHA256: digest(source), Function: function, Parameter: parameter, Start: a, End: b, Quote: string(source[a:b])}
	raw, _ := json.Marshal(binding)
	binding.ID = digest(raw)
	return &BoundTool{binding: binding}, nil
}
func (t *BoundTool) Binding() Binding { return t.binding }
func (t *BoundTool) Info(ctx context.Context) (*schema.ToolInfo, error) {
	if ctx == nil {
		return nil, errors.New("CONTEXT_REQUIRED")
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	return &schema.ToolInfo{Name: "verify_bound_string_identity", Desc: "Read-only exact expression check. HOST binding_id=" + t.binding.ID + ". Identity is symbolic; a counterexample is mathematical, not an admitted business input or executed patch.", ParamsOneOf: schema.NewParamsOneOfByParams(map[string]*schema.ParameterInfo{"binding_id": {Type: schema.String, Required: true}, "expression": {Type: schema.String, Required: true}})}, nil
}
func (t *BoundTool) InvokableRun(ctx context.Context, arguments string, _ ...tool.Option) (string, error) {
	if ctx == nil {
		return "", errors.New("CONTEXT_REQUIRED")
	}
	if err := ctx.Err(); err != nil {
		return "", err
	}
	if len(arguments) > 16384 {
		return "", errors.New("TOOL_ARGUMENT_BYTES_LIMIT")
	}
	d := json.NewDecoder(bytes.NewBufferString(arguments))
	first, err := d.Token()
	if err != nil || first != json.Delim('{') {
		return "", errors.New("TOOL_OBJECT_REQUIRED")
	}
	seen := map[string]bool{}
	values := map[string]string{}
	for d.More() {
		key, err := d.Token()
		name, ok := key.(string)
		if err != nil || !ok || seen[name] || (name != "binding_id" && name != "expression") {
			return "", errors.New("TOOL_DUPLICATE_OR_UNKNOWN_FIELD")
		}
		seen[name] = true
		var raw json.RawMessage
		var value string
		if d.Decode(&raw) != nil || len(raw) == 0 || raw[0] != '"' || json.Unmarshal(raw, &value) != nil {
			return "", errors.New("TOOL_STRING_FIELD_REQUIRED")
		}
		values[name] = value
	}
	last, err := d.Token()
	if err != nil || last != json.Delim('}') || !seen["binding_id"] || !seen["expression"] {
		return "", errors.New("TOOL_REQUIRED_FIELDS_MISSING")
	}
	var extra interface{}
	if d.Decode(&extra) != io.EOF {
		return "", errors.New("TOOL_TRAILING_DATA")
	}
	if values["binding_id"] != t.binding.ID {
		return "", errors.New("TOOL_SOURCE_BINDING_MISMATCH")
	}
	proof, err := Prove(ctx, t.binding.Parameter, values["expression"])
	if err != nil {
		return "", err
	}
	if err := ctx.Err(); err != nil {
		return "", err
	}
	raw, err := json.Marshal(Output{Binding: t.binding, Expression: values["expression"], Proof: proof})
	return string(raw), err
}
